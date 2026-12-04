"""Load merged peer sightings into the DB (openspec peer-observer-altbitnodes-merge).

Per (address, port):
- the node is created when missing (network, ``peer-sightings`` tag), with no
  Shodan, geo or reputation data — overlay networks included;
- one ``node_sightings`` row per source is upserted; ``last_seen`` only ever
  moves forward, ``first_seen`` is set on insert;
- ``nodes.last_reachable_at`` becomes the newest sighting;
- ``nodes.user_agent`` takes the newest sighting's user-agent when that
  sighting is newer than the node's Shodan data (``shodan_checked_at``, or
  ``last_seen`` for rows imported before that column existed): a fresh
  handshake beats a cached banner;
- the classification is recomputed with the shared rule.

Every node write goes through an UPDATE that pins ``last_seen`` to itself, so
``last_seen`` keeps meaning "last Shodan/scan observation" and
``last_reachable_at`` means "answered a handshake".
"""
from __future__ import annotations

import ipaddress
import json
import logging
from collections import Counter, defaultdict
from datetime import datetime, timezone
from typing import Dict, Iterable, List, Optional, Tuple

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from ..analyzer import compute_risk_level, is_dev_core_version, node_has_exposed_rpc
from ..example_ips import is_example_ip
from ..peers.sightings import Sighting
from .importer import is_vulnerable_node, merge_tag
from .models import Node, NodeSighting
from .repositories.scan_repository import ScanRepository

logger = logging.getLogger(__name__)

TAG = "peer-sightings"
BATCH = 1000


def _open_ports(open_ports_json: Optional[str]) -> List[int]:
    try:
        services = json.loads(open_ports_json) if open_ports_json else []
    except (TypeError, ValueError):
        return []
    if not isinstance(services, list):
        return []
    return [s["port"] for s in services if isinstance(s, dict) and isinstance(s.get("port"), int)]


def _ip_numeric(address: str, network: str) -> Optional[int]:
    if network != "ipv4":
        return None
    return int(ipaddress.IPv4Address(address))


def classify(port: int, user_agent: Optional[str], banner: Optional[str] = None,
             version: Optional[str] = None, open_ports_json: Optional[str] = None) -> dict:
    evidence = {"port": port, "banner": banner, "user_agent": user_agent, "version": version,
                "enrichment": {"all_ports": _open_ports(open_ports_json)}}
    level, _ = compute_risk_level(evidence)
    return {
        "risk_level": level,
        "is_vulnerable": is_vulnerable_node(evidence),
        "has_exposed_rpc": node_has_exposed_rpc(evidence),
        "is_dev_version": is_dev_core_version(evidence),
    }


def _group(sightings: Iterable[Sighting]) -> Dict[Tuple[str, int], List[Sighting]]:
    grouped: Dict[Tuple[str, int], List[Sighting]] = defaultdict(list)
    for s in sightings:
        grouped[(s.address, s.port)].append(s)
    return grouped


def _batches(items: List, size: int):
    for i in range(0, len(items), size):
        yield items[i:i + size]


def import_sightings(session: Session, sightings: Iterable[Sighting],
                     now: Optional[datetime] = None, dry_run: bool = False) -> dict:
    """Apply the sightings. The caller commits (or rolls back for a dry run)."""
    now = now or datetime.now(timezone.utc).replace(tzinfo=None)
    grouped = _group(sightings)
    stats = {"created": Counter(), "updated": Counter(), "ua_changed": 0,
             "sightings_new": 0, "sightings_updated": 0}
    sources = sorted({s.source for group in grouped.values() for s in group})
    risk = Counter()
    vulnerable = 0

    for batch in _batches(sorted(grouped), BATCH):
        ips = list({a for a, _ in batch})
        existing = {
            (n.ip, n.port): n for n in session.scalars(select(Node).where(Node.ip.in_(ips))).all()
        }
        node_ids: Dict[Tuple[str, int], int] = {}
        for key in batch:
            group = grouped[key]
            address, port = key
            network = group[0].network
            newest = max(s.seen_at for s in group)
            with_ua = [s for s in group if s.user_agent]
            ua_s = max(with_ua, key=lambda s: s.seen_at) if with_ua else None
            node = existing.get(key)
            if node is None:
                cls = classify(port, ua_s.user_agent if ua_s else None)
                risk[cls["risk_level"]] += 1
                vulnerable += cls["is_vulnerable"]
                stats["created"][network] += 1
                if dry_run:
                    continue
                node = Node(
                    ip=address, port=port, network=network,
                    ip_numeric=_ip_numeric(address, network),
                    user_agent=ua_s.user_agent if ua_s else None,
                    protocol_version=ua_s.protocol_version if ua_s else None,
                    services=ua_s.services if ua_s else None,
                    tags_json=json.dumps([TAG]),
                    is_example=is_example_ip(address),
                    first_seen=now, last_seen=now, last_reachable_at=newest,
                    **cls,
                )
                session.add(node)
                session.flush()
                node_ids[key] = node.id
                continue

            values = {}
            if node.network is None:
                values["network"] = network
            if node.last_reachable_at is None or newest > node.last_reachable_at:
                values["last_reachable_at"] = newest
            user_agent = node.user_agent
            # Shodan data time: the last lookup; for rows imported before that
            # column existed, last_seen if they carry a banner. A node with no
            # Shodan data at all always follows its newest handshake.
            shodan_time = node.shodan_checked_at or (node.last_seen if node.banner else None)
            if ua_s and ua_s.user_agent != node.user_agent and (
                    shodan_time is None or ua_s.seen_at > shodan_time):
                user_agent = ua_s.user_agent
                values.update(user_agent=user_agent,
                              protocol_version=ua_s.protocol_version or node.protocol_version,
                              services=ua_s.services or node.services)
                stats["ua_changed"] += 1
            cls = classify(port, user_agent, node.banner, node.version, node.open_ports_json)
            risk[cls["risk_level"]] += 1
            vulnerable += cls["is_vulnerable"]
            for k, v in cls.items():
                if getattr(node, k) != v:
                    values[k] = v
            if TAG not in (node.tags_json or ""):
                values["tags_json"] = merge_tag(node.tags_json, TAG)
            if values:
                stats["updated"][node.network or network] += 1
                if not dry_run:
                    session.execute(
                        update(Node).where(Node.id == node.id)
                        .values(**values, last_seen=Node.last_seen)
                        .execution_options(synchronize_session=False)
                    )
            node_ids[key] = node.id

        if dry_run or not node_ids:
            continue
        rows = {
            (r.node_id, r.source): r for r in session.scalars(
                select(NodeSighting).where(NodeSighting.node_id.in_(list(node_ids.values())))
            ).all()
        }
        for key, node_id in node_ids.items():
            for s in grouped[key]:
                row = rows.get((node_id, s.source))
                if row is None:
                    session.add(NodeSighting(
                        node_id=node_id, source=s.source, first_seen=s.seen_at,
                        last_seen=s.seen_at, user_agent=s.user_agent,
                        protocol_version=s.protocol_version, services=s.services,
                        height=s.height,
                    ))
                    stats["sightings_new"] += 1
                elif s.seen_at > row.last_seen:
                    row.last_seen = s.seen_at
                    row.user_agent = s.user_agent or row.user_agent
                    row.protocol_version = s.protocol_version or row.protocol_version
                    row.services = s.services or row.services
                    row.height = s.height or row.height
                    stats["sightings_updated"] += 1
        session.flush()

    if not dry_run:
        ScanRepository(session).record_import(
            file_name=f"sightings:{','.join(sources)}",
            total_nodes=sum(stats["created"].values()) + sum(stats["updated"].values()),
            critical_nodes=risk["CRITICAL"], high_risk_nodes=risk["HIGH"],
            vulnerable_nodes=vulnerable, timestamp=now,
        )
    return {
        "addresses": len(grouped),
        "sources": sources,
        "created": dict(stats["created"]),
        "updated": dict(stats["updated"]),
        "user_agent_changed": stats["ua_changed"],
        "sightings_new": stats["sightings_new"],
        "sightings_updated": stats["sightings_updated"],
        "risk": dict(risk),
        "vulnerable": vulnerable,
        "dry_run": dry_run,
    }
