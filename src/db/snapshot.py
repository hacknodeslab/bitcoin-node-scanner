"""Daily aggregate snapshot computation (openspec add-aggregated-time-series).

Aggregates only — no addresses or per-node identifiers (docs/data-policy.md).
Snapshot semantics: the row for day D reflects the DB state at compute time;
recomputing the same day upserts it (design D2).
"""
import json
import logging
from collections import Counter
from datetime import datetime, timedelta, timezone
from typing import Dict, Optional

from sqlalchemy import text
from sqlalchemy.exc import OperationalError, ProgrammingError
from sqlalchemy.orm import Session

from ..node_distro import fingerprint, has_identity_fields, is_tarpit, load_rules, tarpit_threshold
from ..node_identity import client_family, core_version, knots_build
from ..peers.sightings import fresh_hours
from .repositories import SnapshotRepository

logger = logging.getLogger(__name__)

_FRESH_DAYS = 7
_TOP_N = 10
_UNKNOWN_VERSION = "unknown"


def _utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _scalar(session: Session, sql: str, params: Optional[Dict] = None) -> int:
    return session.execute(text(sql), params or {}).scalar() or 0


def _previous_reachable(session: Session, day: str) -> Optional[int]:
    """Reachable count of the latest snapshot before `day`.

    None when there is no earlier row or when the database predates the
    daily_snapshot table (e.g. computing against an old backup).
    """
    try:
        return session.execute(text(
            "SELECT reachable_48h FROM daily_snapshot WHERE date < :day "
            "ORDER BY date DESC LIMIT 1"
        ), {"day": day}).scalar()
    except (OperationalError, ProgrammingError):
        session.rollback()
        return None


def _distro_counts(session: Session, reach_cutoff: str) -> Optional[Dict]:
    """Distribution / exposure fingerprint counts (openspec
    node-distro-fingerprint): reachable nodes with Shodan service data,
    tarpits excluded, verified rules only, no zero entries. None (keys left
    out) if the rules cannot be loaded — a bad config must not break the
    snapshot — or if no base node carries identity fields yet."""
    try:
        rules = [r for r in load_rules() if r["verified"]]
    except Exception as exc:
        logger.warning("fingerprint rules unavailable, distro keys skipped: %s", exc)
        return None
    threshold = tarpit_threshold()
    dist: Counter = Counter()
    base = tarpits = coverage = 0
    rows = session.execute(text(
        "SELECT open_ports_json FROM nodes "
        "WHERE last_reachable_at >= :c AND open_ports_json IS NOT NULL"
    ), {"c": reach_cutoff}).fetchall()
    for (raw,) in rows:
        try:
            services = json.loads(raw)
        except ValueError:
            continue
        if not isinstance(services, list):
            continue
        if is_tarpit(services, threshold):
            tarpits += 1
            continue
        base += 1
        if has_identity_fields(services):
            coverage += 1
        dist.update(fingerprint(services, rules, threshold))
    if coverage == 0:
        # No base node carries a title, server or certificate yet: either the
        # DB predates this feature (a backfill from an old backup) or no
        # host has been looked up since the deploy. Leave the keys out so the
        # history starts with real evidence, never with a port-only count.
        return None
    return {
        "distro_dist": dict(dist.most_common()),
        "distro_base": base,
        "tarpit_count": tarpits,
        "distro_fields_coverage": coverage,
    }


def compute_snapshot_values(session: Session, now: Optional[datetime] = None) -> Dict:
    """Compute the aggregate row for the UTC day of `now` (no write).

    Returns the row values (dict keyed like DailySnapshot columns).
    """
    now = now or _utcnow()
    day = now.strftime("%Y-%m-%d")
    day_start = f"{day} 00:00:00"
    fresh_cutoff = (now - timedelta(days=_FRESH_DAYS)).strftime("%Y-%m-%d %H:%M:%S")
    reach_cutoff = (now - timedelta(hours=fresh_hours())).strftime("%Y-%m-%d %H:%M:%S")

    nodes_total = _scalar(session, "SELECT COUNT(*) FROM nodes")
    fresh_7d = _scalar(session, "SELECT COUNT(*) FROM nodes WHERE last_seen >= :c",
                       {"c": fresh_cutoff})
    reachable_48h = _scalar(
        session, "SELECT COUNT(*) FROM nodes WHERE last_reachable_at >= :c",
        {"c": reach_cutoff})

    by_network = dict(session.execute(text(
        "SELECT COALESCE(network, 'unknown'), COUNT(*) FROM nodes GROUP BY 1"
    )).fetchall())
    by_risk = dict(session.execute(text(
        "SELECT COALESCE(risk_level, 'unknown'), COUNT(*) FROM nodes GROUP BY 1"
    )).fetchall())

    vulnerable_count = _scalar(session, "SELECT COUNT(*) FROM nodes WHERE is_vulnerable")
    rpc_verified_count = _scalar(session, "SELECT COUNT(*) FROM nodes WHERE has_exposed_rpc")
    dev_version_count = _scalar(session, "SELECT COUNT(*) FROM nodes WHERE is_dev_version")
    blocklisted_count = _scalar(session, (
        "SELECT COUNT(*) FROM nodes n JOIN ip_reputation r ON r.ip = n.ip "
        "WHERE r.blocklists_json IS NOT NULL AND r.blocklists_json NOT IN ('[]', 'null')"))
    churn_new = _scalar(session, "SELECT COUNT(*) FROM nodes WHERE first_seen >= :d",
                        {"d": day_start})

    # Version distribution over reachable nodes, same evidence rules as the
    # classifier/CVE linker (design D4); explicit 'unknown' bucket so the
    # buckets always sum to reachable_48h. version_dist_by_net breaks the same
    # counts down by network in the same loop, so the per-network buckets sum
    # to version_dist by construction (COALESCE keeps NULL-network nodes in
    # an 'unknown' network bucket).
    version_dist: Counter = Counter()
    version_dist_by_net: Dict[str, Counter] = {}
    # Implementation split (#132): same rows and evidence; version_dist keeps
    # merging Core and Knots (base version), version_dist_by_client splits it.
    client_dist: Counter = Counter()
    version_dist_by_client: Dict[str, Counter] = {}
    # Knots builds per network ("<base>/<build>"), same rows: the exposure
    # series uses them to apply Knots-specific fixes (#134,
    # config/knots_fixes.json) that the base version alone cannot express.
    knots_build_dist_by_net: Dict[str, Counter] = {}
    rows = session.execute(text(
        "SELECT COALESCE(network, 'unknown'), user_agent, banner FROM nodes "
        "WHERE last_reachable_at >= :c"
    ), {"c": reach_cutoff}).fetchall()
    for net, user_agent, banner in rows:
        version = core_version(user_agent, banner) or _UNKNOWN_VERSION
        version_dist[version] += 1
        version_dist_by_net.setdefault(net, Counter())[version] += 1
        client = client_family(user_agent, banner) or _UNKNOWN_VERSION
        client_dist[client] += 1
        version_dist_by_client.setdefault(client, Counter())[version] += 1
        kb = knots_build(user_agent, banner) if client == "knots" else None
        # Only builds whose base is the version counted above: the series
        # subtracts these from the affected count, so they must be a subset
        # of the nodes that count went over (same evidence, #134).
        if kb and kb[0] == version:
            knots_build_dist_by_net.setdefault(net, Counter())[f"{kb[0]}/{kb[1]}"] += 1

    # Concentration maps: same reachable base as version_dist, known values
    # only — most reachable nodes are onion/I2P with no geo/ASN, so an
    # 'unknown' key would dominate without saying anything. concentration_base
    # marks the base change so consumers omit days computed over all nodes.
    asn_top10 = dict(Counter(dict(session.execute(text(
        "SELECT asn_name, COUNT(*) FROM nodes "
        "WHERE last_reachable_at >= :c AND asn_name IS NOT NULL GROUP BY 1"
    ), {"c": reach_cutoff}).fetchall())).most_common(_TOP_N))
    country_top10 = dict(Counter(dict(session.execute(text(
        "SELECT COALESCE(geo_country_code, country_code), COUNT(*) FROM nodes "
        "WHERE last_reachable_at >= :c "
        "AND COALESCE(geo_country_code, country_code) IS NOT NULL GROUP BY 1"
    ), {"c": reach_cutoff}).fetchall())).most_common(_TOP_N))

    previous = _previous_reachable(session, day)
    reachable_delta = (reachable_48h - previous) if previous is not None else None

    # Fleet metrics from addr gossip (openspec addr-gossip-export): 7-day
    # distinct-address counts per configured fleet port, anchored to `now` so
    # backfills compute their own day. Old backups without the table (or no
    # gossip imported yet) leave the key out instead of failing.
    addr_gossip_fleets = None
    try:
        from .repositories.addr_gossip_repository import fleets_summary
        from ..peers.addr_gossip import fleet_ports, window_days
        summary = fleets_summary(session, window_days(), fleet_ports(), now=now)
        addr_gossip_fleets = {
            "window_days": summary["window_days"],
            "fleets": summary["fleets"],
            "last_import": (summary["last_import"].isoformat()
                            if summary["last_import"] else None),
        }
    except Exception as exc:
        logger.debug("addr-gossip fleet summary unavailable: %s", exc)

    distro = _distro_counts(session, reach_cutoff)

    payload = {
        "version_dist": dict(version_dist.most_common()),
        "version_dist_by_net": {
            net: dict(counts.most_common())
            for net, counts in sorted(version_dist_by_net.items())
        },
        "client_dist": dict(client_dist.most_common()),
        "version_dist_by_client": {
            client: dict(counts.most_common())
            for client, counts in sorted(version_dist_by_client.items())
        },
        "knots_build_dist_by_net": {
            net: dict(counts.most_common())
            for net, counts in sorted(knots_build_dist_by_net.items())
        },
        "asn_top10": asn_top10,
        "country_top10": country_top10,
        "concentration_base": "reachable",
        "reachable_delta": reachable_delta,
        "fresh_hours": fresh_hours(),
    }
    if addr_gossip_fleets is not None:
        payload["addr_gossip_fleets"] = addr_gossip_fleets
    if distro is not None:
        payload.update(distro)

    values = {
        "date": day,
        "nodes_total": nodes_total,
        "fresh_7d": fresh_7d,
        "reachable_48h": reachable_48h,
        "net_ipv4": by_network.get("ipv4", 0),
        "net_ipv6": by_network.get("ipv6", 0),
        "net_onion": by_network.get("onion", 0),
        "net_i2p": by_network.get("i2p", 0),
        "net_cjdns": by_network.get("cjdns", 0),
        "risk_critical": by_risk.get("CRITICAL", 0),
        "risk_high": by_risk.get("HIGH", 0),
        "risk_medium": by_risk.get("MEDIUM", 0),
        "risk_low": by_risk.get("LOW", 0),
        "vulnerable_count": vulnerable_count,
        "rpc_verified_count": rpc_verified_count,
        "dev_version_count": dev_version_count,
        "blocklisted_count": blocklisted_count,
        "churn_new": churn_new,
        "payload_json": json.dumps(payload, sort_keys=True),
        "created_at": now,
    }
    return values


def upsert_snapshot(session: Session, values: Dict) -> None:
    """Insert or replace the row for values['date'] (idempotent per day)."""
    SnapshotRepository(session).upsert(values)


def compute_snapshot(session: Session, now: Optional[datetime] = None) -> Dict:
    """Compute and upsert the aggregate row for the UTC day of `now`."""
    values = compute_snapshot_values(session, now)
    upsert_snapshot(session, values)
    return values
