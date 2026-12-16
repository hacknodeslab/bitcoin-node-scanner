"""
Shared JSON-dump node import logic.

Single code path used by both the CLI (`db-import`, via
scripts/import_json_to_db.py) and the REST endpoint
(`POST /api/v1/import`). Handles deduplication by (ip, port), preserves
first_seen on updates, and derives risk/vulnerability flags the same way
for every caller.
"""
import json
import logging
import re
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from sqlalchemy import or_, update
from sqlalchemy.orm import Session

from ..analyzer import (
    compute_risk_level,
    is_dev_core_version,
    is_vulnerable_core_version,
    is_vulnerable_version_string,
    node_has_exposed_rpc,
    _default_config,
)
from ..node_identity import client_family, core_version, protocol_version_from, stored_core_version
from ..peers.sightings import network_of
from .repositories import NodeRepository, ScanRepository

logger = logging.getLogger(__name__)

# Same pattern as scanner._SOURCE_TAG_RE — duplicated to keep the db layer
# free of scanner imports. Dumps come from files/operators, so validate.
_SOURCE_TAG_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,39}$")


def vuln_id_list(value: Any) -> List[str]:
    """CVE ids from Shodan's two vulns shapes: banner-level `vulns` is an
    object keyed by CVE id, host-level vulns and our own dumps are lists.
    Always returns a plain list of id strings — NodeOut.vulns is List[str],
    so storing a dict would break reads of the row."""
    if isinstance(value, dict):
        return sorted(str(k) for k in value)
    if isinstance(value, list):
        return [str(v) for v in value]
    return []


def _ports_from_open_ports_json(open_ports_json: Optional[str]) -> List[int]:
    """Port numbers from a stored open_ports_json ([] when absent/unparseable)."""
    try:
        services = json.loads(open_ports_json) if open_ports_json else []
    except (TypeError, ValueError):
        return []
    if not isinstance(services, list):
        return []
    return [s.get("port") for s in services
            if isinstance(s, dict) and s.get("port") is not None]


def merge_tag(tags_json: Optional[str], tag: str) -> str:
    """Return tags_json with `tag` added (idempotent, preserves existing)."""
    try:
        tags = json.loads(tags_json) if tags_json else []
        if not isinstance(tags, list):
            tags = []
    except (ValueError, TypeError):
        tags = []
    if tag not in tags:
        tags.append(tag)
    return json.dumps(tags)


def is_vulnerable_version(version: str) -> bool:
    """Check if version is known vulnerable (whole-version comparison)."""
    return is_vulnerable_version_string(version, _default_config()[0])


def analyze_risk_level(node_data: Dict[str, Any]) -> str:
    """Determine risk level for a node (single rule: ``analyzer.compute_risk_level``)."""
    return compute_risk_level(node_data)[0]


def is_vulnerable_node(node_data: Dict[str, Any]) -> bool:
    """Known-vulnerable Bitcoin Core version; False for any non-Core service."""
    cv = core_version(node_data.get("product") or node_data.get("user_agent"), node_data.get("banner"))
    return is_vulnerable_core_version(cv, _default_config()[0])


def _parse_ts(value: Any) -> Optional[datetime]:
    """ISO timestamp (Shodan's ``timestamp``, a lookup's ``at``) → naive UTC."""
    if not value or not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is not None:
        parsed = parsed.astimezone(timezone.utc).replace(tzinfo=None)
    return parsed


def _provenance_tag(node_data: Dict[str, Any]) -> Optional[str]:
    """Tag for records from the --ips host-lookup mode (``query`` of
    ``ip-list:<file>``): the operator-supplied ``source_tag``, or ``ip-list``."""
    if not str(node_data.get("query", "")).startswith("ip-list:"):
        return None
    tag = str(node_data.get("source_tag") or "ip-list")
    if _SOURCE_TAG_RE.match(tag):
        return tag
    # A crafted tag (e.g. `not"tor`) would smuggle substrings into tags_json
    # that the tor risk filter matches but the classifier does not —
    # normalize to the neutral fallback instead. Do not log the raw tag: it is
    # operator/dump-controlled input (log injection).
    logger.warning("invalid source_tag in dump record; using 'ip-list'")
    return "ip-list"


def _p2p_user_agent_is_fresher(existing: Any, node_data: Dict[str, Any]) -> bool:
    """A fresh P2P handshake beats a cached Shodan banner: keep the stored
    user-agent when a peer source saw the node answer after Shodan's banner
    was captured (openspec peer-observer-altbitnodes-merge, D6)."""
    if existing is None or existing.last_reachable_at is None or not existing.user_agent:
        return False
    banner_at = _parse_ts(node_data.get("timestamp_shodan"))
    return banner_at is not None and existing.last_reachable_at > banner_at


def extract_lookups(data: Any) -> List[Dict[str, Any]]:
    """The ``lookups`` list of an ``--ips`` dump envelope (``[]`` otherwise)."""
    if isinstance(data, dict) and isinstance(data.get("lookups"), list):
        return [x for x in data["lookups"] if isinstance(x, dict) and x.get("ip")]
    return []


def stamp_shodan_checks(session: Session, lookups: List[Dict[str, Any]]) -> int:
    """Set ``nodes.shodan_checked_at`` for every address the run looked up,
    hit or miss, without moving ``last_seen``. Addresses with no node row are
    skipped (a miss for an address nobody has sighted is not worth a row)."""
    from .models import Node

    stamped = 0
    for item in lookups:
        at = _parse_ts(item.get("at"))
        if at is None:
            continue
        result = session.execute(
            update(Node)
            .where(Node.ip == str(item["ip"]))
            .where(or_(Node.shodan_checked_at.is_(None), Node.shodan_checked_at < at))
            .values(shodan_checked_at=at, last_seen=Node.last_seen)
            .execution_options(synchronize_session=False)
        )
        stamped += result.rowcount or 0
    return stamped


def extract_nodes(data: Any) -> List[Dict[str, Any]]:
    """Extract the node list from a dump in any of the accepted formats.

    Accepts a {"nodes": [...]} envelope (the shape `GET /api/v1/export`
    and `db-export` produce), a single-node object ({"ip": ...}), an
    arbitrary {key: node} mapping, or a bare list of node objects.
    """
    if isinstance(data, dict):
        if "nodes" in data:
            return data["nodes"]
        if "ip" in data:
            return [data]
        return list(data.values())
    if isinstance(data, list):
        return data
    return []


def import_node(
    node_repo: NodeRepository,
    node_data: Dict[str, Any],
    file_timestamp: Optional[datetime] = None,
) -> Tuple[str, Optional[str], bool]:
    """
    Import a single node, handling deduplication.

    Returns a tuple of (result, risk_level, is_vulnerable) where
    result is 'imported', 'updated', or 'skipped'.
    """
    ip = node_data.get("ip")
    if not ip:
        return "skipped", None, False

    port = node_data.get("port", 8333)

    # Check if node exists
    existing = node_repo.find_by_ip_port(ip, port)

    # Shodan per-host enrichment: all_services from `enrichment` (ip-list
    # host lookups and enriched query scans), per-banner vulns/cpe otherwise.
    # None means "absent from this dump" and — on update — keeps the stored
    # value (the setattr loop below skips Nones).
    enrichment = node_data.get("enrichment") or {}
    all_services = enrichment.get("all_services") or []
    vulns = vuln_id_list(node_data.get("vulns") or enrichment.get("vulns"))
    cpe = node_data.get("cpe") or []

    # Prepare data
    db_data = {
        "ip": ip,
        "port": port,
        "network": network_of(str(ip)),
        "country_code": node_data.get("country_code"),
        "country_name": node_data.get("country") or node_data.get("country_name"),
        "city": node_data.get("city"),
        "asn": node_data.get("asn"),
        "asn_name": node_data.get("organization") or node_data.get("isp") or node_data.get("asn_name"),
        # The Core version comes only from the P2P user-agent (stored or in the
        # banner). Shodan's `version` is the P2P *protocol* version (70016) for
        # Bitcoin nodes — it goes to protocol_version, never to version (#127).
        "version": stored_core_version(node_data.get("product") or node_data.get("user_agent"),
                                       node_data.get("banner")),
        "protocol_version": protocol_version_from(node_data.get("version")),
        "client": client_family(node_data.get("product") or node_data.get("user_agent"),
                                node_data.get("banner")),
        # Scanner dumps call the P2P user-agent `product`; db-export dumps
        # call it `user_agent`. Persist whichever is present, so the stored
        # row carries the same evidence the classification used.
        "user_agent": node_data.get("product") or node_data.get("user_agent"),
        "banner": node_data.get("banner"),
        "isp": node_data.get("isp") or None,
        "org": node_data.get("organization") or None,
        "os_info": enrichment.get("os") or node_data.get("os") or None,
        "open_ports_json": json.dumps(all_services) if all_services else None,
        "vulns_json": json.dumps(vulns) if vulns else None,
        "cpe_json": json.dumps(cpe) if cpe else None,
    }

    banner_at = _parse_ts(node_data.get("timestamp_shodan")) if db_data["banner"] else None
    db_data["banner_seen_at"] = banner_at
    replay = (existing is not None and existing.banner_seen_at is not None
              and banner_at is not None and banner_at < existing.banner_seen_at)
    if replay:
        # Replaying an older capture: keep the stored banner and the identity
        # read from it together with their timestamp (None = keep stored).
        # vulns/cpe are per-banner data: they stay with the stored banner too.
        for key in ("banner", "banner_seen_at", "user_agent", "version", "client",
                    "vulns_json", "cpe_json"):
            db_data[key] = None
    if _p2p_user_agent_is_fresher(existing, node_data):
        # The P2P handshake is the newer identity evidence: keep its
        # user-agent and the Core version it states.
        db_data["user_agent"] = existing.user_agent
        db_data["version"] = core_version(existing.user_agent, None)
        db_data["client"] = client_family(existing.user_agent, None)
    if existing is not None and not replay:
        # Classify the identity the row will hold after this write: the update
        # loop keeps stored fields this dump omits (None), so a stored P2P
        # user-agent still wins over a banner-only dump — the same order the
        # snapshot and db-reclassify read (CodeRabbit #133).
        held_ua = db_data["user_agent"] or existing.user_agent
        held_banner = db_data["banner"] or existing.banner
        db_data["version"] = stored_core_version(held_ua, held_banner)
        db_data["client"] = client_family(held_ua, held_banner)
    if existing is not None and existing.protocol_version is not None:
        # A protocol version from a P2P handshake is first-hand: keep it.
        db_data["protocol_version"] = None
    elif existing is not None and db_data["protocol_version"] is None:
        # A legacy row may hold the protocol version in `version` (70016):
        # move it before `version` is replaced, or it is lost (#127).
        db_data["protocol_version"] = protocol_version_from(existing.version)
    # The update loop skips None ("absent from this dump"). A derived None is
    # different when this write sets the identity: the dump carries a
    # user-agent or banner that is not Core, so a stored Core version must go.
    sets_identity = (existing is not None and not replay
                     and bool(db_data["user_agent"] or db_data["banner"]))
    clear_version = sets_identity and db_data["version"] is None
    clear_client = sets_identity and db_data["client"] is None

    # Classify the evidence the row will hold after this write: on an update,
    # fields omitted from the dump (None) keep their stored values.
    evidence = {
        "port": port,
        "version": db_data["version"],
        "user_agent": db_data["user_agent"],
        "banner": db_data["banner"],
        "enrichment": node_data.get("enrichment"),
    }
    if existing is not None:
        for key in ("version", "user_agent", "banner"):
            if evidence[key] is None:
                evidence[key] = getattr(existing, key)
        # The row keeps the stored open_ports_json when the dump carries no
        # enrichment: classify on the services the row will actually hold.
        enr = evidence["enrichment"]
        if not (isinstance(enr, dict) and enr.get("all_ports")):
            stored_ports = _ports_from_open_ports_json(existing.open_ports_json)
            if stored_ports:
                evidence["enrichment"] = {"all_ports": stored_ports}
    db_data["risk_level"] = analyze_risk_level(evidence)
    db_data["is_vulnerable"] = is_vulnerable_node(evidence)
    db_data["has_exposed_rpc"] = node_has_exposed_rpc(evidence)
    db_data["is_dev_version"] = is_dev_core_version(evidence)

    # Provenance marker: records from the --ips host-lookup mode carry a
    # `query` of "ip-list:<file>" and the operator-supplied `source_tag`
    # (`--source-tag`, e.g. "peer-observer"). Add that tag so these nodes stay
    # distinguishable from query-discovered ones (the Node table has no
    # dedicated source column). Dumps written before `source_tag` existed
    # fall back to the neutral "ip-list". Tags are merged, never clobbered.
    prov_tag = _provenance_tag(node_data)

    if existing:
        # Update existing node, preserve first_seen
        for key, value in db_data.items():
            if key not in ("id", "first_seen") and value is not None:
                setattr(existing, key, value)
        if clear_version:
            existing.version = None
        if clear_client:
            existing.client = None
        if prov_tag:
            existing.tags_json = merge_tag(existing.tags_json, prov_tag)
        existing.last_seen = file_timestamp or datetime.now(timezone.utc).replace(tzinfo=None)
        return "updated", db_data["risk_level"], db_data["is_vulnerable"]
    else:
        # Create new node
        if prov_tag:
            db_data["tags_json"] = json.dumps([prov_tag])
        node_repo.upsert(db_data)
        return "imported", db_data["risk_level"], db_data["is_vulnerable"]


def _import_nodes(
    node_repo: NodeRepository,
    nodes: List[Dict[str, Any]],
    timestamp: Optional[datetime],
    stats: Dict[str, int],
) -> Tuple[Dict[str, int], int]:
    """Import each node, counting results into ``stats``; returns the risk
    counts and the number of vulnerable nodes among imported/updated ones."""
    risk_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    vulnerable_count = 0
    for node_data in nodes:
        try:
            result, risk_level, is_vulnerable = import_node(node_repo, node_data, timestamp)
        except Exception:
            stats["errors"] += 1
            continue
        if result in stats:
            stats[result] += 1
        if result not in ("imported", "updated"):
            continue
        if risk_level in risk_counts:
            risk_counts[risk_level] += 1
        vulnerable_count += bool(is_vulnerable)
    return risk_counts, vulnerable_count


def import_dump(
    data: Any,
    session: Session,
    source_name: str = "api-import",
    timestamp: Optional[datetime] = None,
) -> Dict[str, int]:
    """
    Import all nodes from a parsed JSON dump and record a Scan provenance row.

    Args:
        data: Parsed JSON (any shape accepted by extract_nodes()).
        session: Open database session; the caller commits.
        source_name: Provenance label recorded as `json-import:<source_name>`.
        timestamp: Timestamp for last_seen on updated nodes and the Scan row.

    Returns:
        Counts: {"imported", "updated", "skipped", "errors"}.
    """
    stats = {"imported": 0, "updated": 0, "skipped": 0, "errors": 0}
    nodes = extract_nodes(data)
    lookups = extract_lookups(data)
    if not nodes:
        if lookups:
            stamp_shodan_checks(session, lookups)
            ScanRepository(session).record_import(file_name=source_name, timestamp=timestamp)
        return stats

    risk_counts, vulnerable_count = _import_nodes(
        NodeRepository(session), nodes, timestamp, stats
    )

    if lookups:
        session.flush()
        stamp_shodan_checks(session, lookups)

    # Record the import as a Scan row (provenance marker) in the same
    # transaction as the nodes, so a failed import leaves no completed
    # scan behind.
    scan_repo = ScanRepository(session)
    scan_repo.record_import(
        file_name=source_name,
        total_nodes=stats["imported"] + stats["updated"],
        critical_nodes=risk_counts["CRITICAL"],
        high_risk_nodes=risk_counts["HIGH"],
        vulnerable_nodes=vulnerable_count,
        timestamp=timestamp,
    )

    return stats
