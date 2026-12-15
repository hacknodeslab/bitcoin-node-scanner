"""Load merged peer sightings into the DB (openspec peer-observer-altbitnodes-merge).

Per (address, port):
- the node is created when missing (network, ``peer-sightings`` tag), with no
  Shodan, geo or reputation data — overlay networks included;
- one ``node_sightings`` row per source is upserted; ``last_seen`` only ever
  moves forward, ``first_seen`` is set on insert;
- ``nodes.last_reachable_at`` becomes the newest sighting;
- ``nodes.user_agent`` takes the newest sighting's user-agent when that
  sighting is newer than both the stored handshake (``last_reachable_at``)
  and the Shodan banner capture (``banner_seen_at``): a fresh handshake beats
  a cached banner; ``version`` is derived from the winning user-agent;
- the classification is recomputed with the shared rule.

The input is not trusted: addresses are re-normalised (network recomputed),
rows outside the freshness window are dropped and repeated rows collapse to
the newest per (address, port, source).

``last_seen`` keeps meaning "last Shodan/scan observation": updates pin it to
itself. A node created here has no scan yet, so its first/last_seen start at
its sightings; later sightings never move it.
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
from ..node_identity import client_family, core_version
from ..peers.sightings import MAX_SOURCE, Sighting, clip_fields, fresh_cutoff, merge, normalise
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


def _newest_with_user_agent(group: List[Sighting]) -> Optional[Sighting]:
    with_ua = [s for s in group if s.user_agent]
    return max(with_ua, key=lambda s: s.seen_at) if with_ua else None


def _shodan_time(node: Node) -> Optional[datetime]:
    """When Shodan captured the stored banner (``banner_seen_at``, its own
    timestamp — not when we looked it up). Rows imported before that column
    existed fall back to last_seen if they carry a banner. A node with no
    Shodan data at all has no banner time."""
    if not node.banner:
        return None
    return node.banner_seen_at or node.last_seen


def _takes_user_agent(node: Node, ua_s: Optional[Sighting]) -> bool:
    """The sighting's user-agent replaces the stored one only when it is newer
    than every piece of evidence behind the stored one: the last handshake
    (``last_reachable_at``) and the Shodan banner capture."""
    if ua_s is None or ua_s.user_agent == node.user_agent:
        return False
    newer_than = [t for t in (node.last_reachable_at, _shodan_time(node)) if t is not None]
    return all(ua_s.seen_at >= t for t in newer_than)


def _version_from(user_agent: Optional[str], fallback: Optional[str]) -> Optional[str]:
    """The Core version a user-agent states (``/Satoshi:28.1.0/`` → ``28.1.0``)."""
    return core_version(user_agent, None) or fallback


def clean_sightings(sightings: Iterable[Sighting], cutoff: datetime,
                    rejected: Counter) -> List[Sighting]:
    """Re-validate a sightings file: normalise each address (recomputing its
    network), drop rows outside the window, keep the newest row per
    (address, port, source)."""
    good: List[Sighting] = []
    for s in sightings:
        if s.seen_at < cutoff:
            rejected["stale"] += 1
            continue
        if not s.source or len(s.source) > MAX_SOURCE:
            rejected["bad_source"] += 1
            continue
        norm, reason = normalise(s.address, s.port)
        if norm is None:
            rejected[reason] += 1
            continue
        address, port, network = norm
        fields = clip_fields({"user_agent": s.user_agent, "services": s.services})
        good.append(Sighting(address, port, network, s.seen_at, s.source, fields["user_agent"],
                             s.protocol_version, fields["services"], s.height))
    return merge([good])


class _SightingsImport:
    """One import run: per batch of addresses, create or update the nodes,
    then upsert their per-source sightings."""

    def __init__(self, session: Session, now: datetime, dry_run: bool):
        self.session = session
        self.now = now
        self.dry_run = dry_run
        self.created: Counter = Counter()
        self.updated: Counter = Counter()
        self.risk: Counter = Counter()
        self.vulnerable = 0
        self.ua_changed = 0
        self.sightings_new = 0
        self.sightings_updated = 0

    def _count(self, cls: dict) -> None:
        self.risk[cls["risk_level"]] += 1
        self.vulnerable += cls["is_vulnerable"]

    def _new_node(self, key: Tuple[str, int], group: List[Sighting]) -> Optional[Node]:
        address, port = key
        network = group[0].network
        ua_s = _newest_with_user_agent(group)
        user_agent = ua_s.user_agent if ua_s else None
        cls = classify(port, user_agent)
        self._count(cls)
        self.created[network] += 1
        if self.dry_run:
            return None
        return Node(
            ip=address, port=port, network=network,
            ip_numeric=_ip_numeric(address, network),
            user_agent=user_agent,
            client=client_family(user_agent, None),
            version=_version_from(user_agent, None),
            protocol_version=ua_s.protocol_version if ua_s else None,
            services=ua_s.services if ua_s else None,
            tags_json=json.dumps([TAG]),
            is_example=is_example_ip(address),
            # No scan observed this node: first/last_seen start at its
            # sightings so period stats don't count it as scanned "now".
            first_seen=min(s.seen_at for s in group),
            last_seen=max(s.seen_at for s in group),
            last_reachable_at=max(s.seen_at for s in group),
            **cls,
        )

    def _changes(self, node: Node, group: List[Sighting]) -> dict:
        values = {}
        if node.network is None:
            values["network"] = group[0].network
        newest = max(s.seen_at for s in group)
        user_agent = node.user_agent
        ua_s = _newest_with_user_agent(group)
        if _takes_user_agent(node, ua_s):
            user_agent = ua_s.user_agent
            values.update(user_agent=user_agent,
                          client=client_family(user_agent, None),
                          version=_version_from(user_agent, node.version),
                          protocol_version=ua_s.protocol_version or node.protocol_version,
                          services=ua_s.services or node.services)
            self.ua_changed += 1
        if node.last_reachable_at is None or newest > node.last_reachable_at:
            values["last_reachable_at"] = newest
        cls = classify(node.port, user_agent, node.banner, node.version, node.open_ports_json)
        self._count(cls)
        values.update({k: v for k, v in cls.items() if getattr(node, k) != v})
        if TAG not in (node.tags_json or ""):
            values["tags_json"] = merge_tag(node.tags_json, TAG)
        return values

    def _update(self, node: Node, group: List[Sighting]) -> int:
        values = self._changes(node, group)
        if values:
            self.updated[node.network or group[0].network] += 1
            if not self.dry_run:
                # Pin last_seen: a sighting is not a scan observation.
                self.session.execute(
                    update(Node).where(Node.id == node.id)
                    .values(**values, last_seen=Node.last_seen)
                    .execution_options(synchronize_session=False)
                )
        return node.id

    def _upsert_sightings(self, node_ids: Dict[Tuple[str, int], int],
                          grouped: Dict[Tuple[str, int], List[Sighting]]) -> None:
        rows = {
            (r.node_id, r.source): r for r in self.session.scalars(
                select(NodeSighting).where(NodeSighting.node_id.in_(list(node_ids.values())))
            ).all()
        }
        for key, node_id in node_ids.items():
            for s in grouped[key]:
                self._upsert_one(rows, node_id, s)
        self.session.flush()

    def _upsert_one(self, rows: Dict[Tuple[int, str], NodeSighting], node_id: int,
                    s: Sighting) -> None:
        row = rows.get((node_id, s.source))
        if row is None:
            row = NodeSighting(
                node_id=node_id, source=s.source, first_seen=s.seen_at,
                last_seen=s.seen_at, user_agent=s.user_agent,
                protocol_version=s.protocol_version, services=s.services, height=s.height,
            )
            self.session.add(row)
            rows[(node_id, s.source)] = row  # a repeat in this run updates, not inserts
            self.sightings_new += 1
        elif s.seen_at > row.last_seen:  # never move back
            row.last_seen = s.seen_at
            row.user_agent = s.user_agent or row.user_agent
            row.protocol_version = s.protocol_version or row.protocol_version
            row.services = s.services or row.services
            row.height = s.height or row.height
            self.sightings_updated += 1

    def batch(self, keys: List[Tuple[str, int]],
              grouped: Dict[Tuple[str, int], List[Sighting]]) -> None:
        ips = list({a for a, _ in keys})
        existing = {
            (n.ip, n.port): n
            for n in self.session.scalars(select(Node).where(Node.ip.in_(ips))).all()
        }
        node_ids: Dict[Tuple[str, int], int] = {}
        new_nodes: Dict[Tuple[str, int], Node] = {}
        for key in keys:
            node = existing.get(key)
            if node is not None:
                node_ids[key] = self._update(node, grouped[key])
                continue
            created = self._new_node(key, grouped[key])
            if created is not None:
                self.session.add(created)
                new_nodes[key] = created
        if self.dry_run:
            return
        if new_nodes:
            self.session.flush()  # one flush per batch assigns every new id
            node_ids.update({key: n.id for key, n in new_nodes.items()})
        if node_ids:
            self._upsert_sightings(node_ids, grouped)


def import_sightings(session: Session, sightings: Iterable[Sighting],
                     now: Optional[datetime] = None, dry_run: bool = False) -> dict:
    """Apply the sightings. The caller commits (or rolls back for a dry run)."""
    now = now or datetime.now(timezone.utc).replace(tzinfo=None)
    rejected: Counter = Counter()
    grouped = _group(clean_sightings(sightings, fresh_cutoff(now), rejected))
    sources = sorted({s.source for group in grouped.values() for s in group})
    run = _SightingsImport(session, now, dry_run)
    for keys in _batches(sorted(grouped), BATCH):
        run.batch(keys, grouped)

    if not dry_run:
        ScanRepository(session).record_import(
            file_name=f"sightings:{','.join(sources)}",
            total_nodes=sum(run.created.values()) + sum(run.updated.values()),
            critical_nodes=run.risk["CRITICAL"], high_risk_nodes=run.risk["HIGH"],
            vulnerable_nodes=run.vulnerable, timestamp=now,
        )
    return {
        "addresses": len(grouped),
        "sources": sources,
        "created": dict(run.created),
        "updated": dict(run.updated),
        "user_agent_changed": run.ua_changed,
        "sightings_new": run.sightings_new,
        "sightings_updated": run.sightings_updated,
        "risk": dict(run.risk),
        "vulnerable": run.vulnerable,
        "rejected": dict(rejected),
        "dry_run": dry_run,
    }
