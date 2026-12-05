"""Run every enabled peer source, merge the fresh sightings and pick the
Shodan candidates (openspec peer-observer-altbitnodes-merge).

Outputs (under INPUT_DIR, written atomically, only when at least one source
succeeded):
- ``peers/sightings.jsonl``: newest sighting per (address, port, source);
- ``peers/shodan-candidates.txt``: fresh clearnet ``host:port`` for ``--ips``,
  never-checked first, then oldest ``shodan_checked_at``; addresses checked
  within ``SHODAN_RECHECK_DAYS`` (default 7) and example IPs are left out.
  After them come clearnet nodes Shodan already knows whose last lookup is
  older than that (``known_rechecks``), so Shodan-only nodes stay current.
"""
from __future__ import annotations

import json
import logging
import os
from datetime import datetime, timedelta
from pathlib import Path
from typing import Callable, Dict, Iterable, List, Optional, Tuple

from ..example_ips import is_example_ip
from ..node_freshness import stale_threshold_days
from ..safe_paths import input_root, safe_input_write
from . import alt_bitnodes, bitnodes_csv, peer_observer
from .alt_bitnodes import format_entry
from .sightings import (IP_NETWORKS, Sighting, SourceReport, atomic_write_text, merge,
                        utcnow, write_jsonl, fresh_hours)

logger = logging.getLogger(__name__)

DEFAULT_RECHECK_DAYS = 7


def recheck_days() -> int:
    try:
        return max(0, int(os.getenv("SHODAN_RECHECK_DAYS", DEFAULT_RECHECK_DAYS)))
    except ValueError:
        return DEFAULT_RECHECK_DAYS


def sightings_path() -> Path:
    return input_root() / "peers" / "sightings.jsonl"


def candidates_path() -> Path:
    return input_root() / "peers" / "shodan-candidates.txt"


def _run(source: str, fn: Callable[[SourceReport], List[Sighting]]):
    report = SourceReport(source)
    try:
        sightings = fn(report)
    except (bitnodes_csv.SchemaMismatch, peer_observer.SchemaMismatch) as exc:
        report.status, report.detail, sightings = "schema-mismatch", str(exc), []
    except Exception as exc:  # one source down never stops the others
        logger.warning("peer source %s failed: %s", source, exc)
        report.status, report.detail, sightings = "failed", str(exc), []
    return report, sightings


def collect_all(now: datetime, hours: int) -> Tuple[List[SourceReport], List[List[Sighting]]]:
    reports: List[SourceReport] = []
    groups: List[List[Sighting]] = []

    rep, s = _run(alt_bitnodes.SOURCE_NAME,
                  lambda r: alt_bitnodes.collect_sightings(r, now=now, hours=hours))
    reports.append(rep)
    groups.append(s)

    if bitnodes_csv.enabled():
        rep, s = _run(bitnodes_csv.SOURCE_NAME,
                      lambda r: bitnodes_csv.collect_sightings(r, now=now, hours=hours))
    else:
        rep, s = SourceReport(bitnodes_csv.SOURCE_NAME, status="disabled"), []
    reports.append(rep)
    groups.append(s)

    try:
        sites = peer_observer.collect_sightings(now=now, hours=hours)
    except Exception as exc:  # bad config, boto3 missing
        sites = [(SourceReport(peer_observer.SOURCE_PREFIX, status="failed", detail=str(exc)), [])]
    if not sites:
        sites = [(SourceReport(peer_observer.SOURCE_PREFIX, status="disabled"), [])]
    for rep, s in sites:
        reports.append(rep)
        groups.append(s)
    return reports, groups


def fetch_status_path() -> Path:
    return input_root() / "peers" / "fetch-status.json"


def shodan_checks(addresses: List[Tuple[str, int]]) -> Optional[Dict[str, Optional[datetime]]]:
    """Newest ``shodan_checked_at`` per IP (Shodan host lookups are per IP, so
    every port of an IP shares it). ``None`` when the DB can't be read (down,
    pre-011 schema): the caller then sends nothing to Shodan rather than
    everything."""
    out: Dict[str, Optional[datetime]] = {}
    try:
        _fill_checks(sorted({ip for ip, _ in addresses}), out)
    except Exception as exc:
        logger.warning("shodan_checked_at unavailable (%s); no Shodan candidates this run", exc)
        return None
    return out


def _fill_checks(ips: List[str], out: Dict[str, Optional[datetime]]) -> None:
    from sqlalchemy import func, select

    from ..db.connection import get_db_session
    from ..db.models import Node

    with get_db_session() as session:
        if session is None:
            return
        for i in range(0, len(ips), 500):
            rows = session.execute(
                select(Node.ip, func.max(Node.shodan_checked_at))
                .where(Node.ip.in_(ips[i:i + 500]))
                .group_by(Node.ip)
            ).all()
            out.update(dict(rows))


def select_candidates(sightings: List[Sighting], now: datetime,
                      checks: Optional[Dict[str, Optional[datetime]]] = None,
                      recheck: Optional[int] = None) -> Optional[List[str]]:
    """Fresh clearnet ``host:port`` due for a Shodan lookup, never-checked IPs
    first. ``None`` when the check times could not be read."""
    addrs = sorted({(s.address, s.port) for s in sightings if s.network in IP_NETWORKS})
    addrs = [a for a in addrs if not is_example_ip(a[0])]
    checks = shodan_checks(addrs) if checks is None else checks
    if checks is None:
        return None
    days = recheck_days() if recheck is None else recheck
    cutoff = now - timedelta(days=days)
    keep = []
    for ip, port in addrs:
        checked = checks.get(ip)
        if checked is not None and checked >= cutoff:
            continue
        keep.append((checked is not None, checked or datetime.min, (ip, port)))
    keep.sort()
    return [format_entry(*addr) for _, _, addr in keep]


def known_recheck_days(recheck: int, stale_days: int) -> int:
    """Days after which a known Shodan node is looked up again: no later than
    ``SHODAN_RECHECK_DAYS`` and one day before scan freshness expires, so a
    daily run refreshes it before ``STALE_THRESHOLD_DAYS`` (the lookup time
    can trail the scan's ``last_seen`` by minutes, which would otherwise make
    it due one run too late)."""
    return max(1, min(recheck, stale_days - 1))


def known_rechecks(session, now: datetime, recheck: int,
                   exclude_ips: Iterable[str] = ()) -> List[Tuple[str, int]]:
    """Clearnet nodes Shodan already knows (they carry a banner) whose last
    lookup is older than ``recheck`` days: never-checked IPs first, then the
    oldest. Every known port of an IP is listed so the scanner accepts each
    service; ``read_ip_list`` merges them into one host lookup. Without this,
    nodes no P2P crawler sees (exposed RPC on 8332) would go stale even while
    Shodan still has them (openspec dashboard-fresh-by-default)."""
    from sqlalchemy import or_, select

    from ..db.models import Node

    cutoff = now - timedelta(days=recheck)
    rows = session.execute(
        select(Node.ip, Node.port, Node.shodan_checked_at, Node.last_seen)
        .where(Node.banner.is_not(None),
               or_(Node.network.in_(IP_NETWORKS), Node.network.is_(None)),
               or_(Node.shodan_checked_at.is_(None), Node.shodan_checked_at < cutoff))
    ).all()
    skip = set(exclude_ips)
    order: Dict[str, tuple] = {}
    ports: Dict[str, set] = {}
    for ip, port, checked, seen in rows:
        if ip in skip or is_example_ip(ip):
            continue
        key = (checked is not None, checked or datetime.min, seen or datetime.min)
        if ip not in order or key < order[ip]:
            order[ip] = key
        ports.setdefault(ip, set()).add(port)
    return [(ip, port) for ip in sorted(order, key=lambda i: (order[i], i))
            for port in sorted(ports[ip])]


def shodan_rechecks(now: datetime, exclude_ips: Iterable[str]) -> Optional[List[str]]:
    """``known_rechecks`` as ``--ips`` entries; ``None`` when the DB can't be read."""
    from ..db.connection import get_db_session

    try:
        with get_db_session() as session:
            if session is None:
                return []
            days = known_recheck_days(recheck_days(), stale_threshold_days())
            addrs = known_rechecks(session, now, days, exclude_ips)
    except Exception as exc:
        logger.warning("known-node Shodan rechecks unavailable (%s); skipped this run", exc)
        return None
    return [format_entry(ip, port) for ip, port in addrs]


def _record_fetch_status(reports: List[SourceReport], now: datetime) -> None:
    """Per-source fetch outcome for the freshness report: last attempt, its
    status and fresh count, and the last successful fetch (kept across runs,
    including successful fetches that found nothing)."""
    path = fetch_status_path()
    try:
        previous = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        previous = {}
    stamp = now.strftime("%Y-%m-%dT%H:%M:%S")
    for r in reports:
        entry = previous.get(r.source, {})
        entry.update(last_attempt=stamp, status=r.status, fresh=r.fresh)
        if r.status == "ok":
            entry["last_success"] = stamp
        previous[r.source] = entry
    path.parent.mkdir(parents=True, exist_ok=True)
    atomic_write_text(path, lambda fh: json.dump(previous, fh, indent=2, sort_keys=True))


def _by_network(merged: List[Sighting]) -> Dict[str, int]:
    seen: Dict[Tuple[str, int], str] = {(s.address, s.port): s.network for s in merged}
    out: Dict[str, int] = {}
    for network in seen.values():
        out[network] = out.get(network, 0) + 1
    return out


def run(dry_run: bool = False, now: Optional[datetime] = None,
        hours: Optional[int] = None) -> Tuple[int, dict]:
    now = now or utcnow()
    if hours is not None and hours < 1:
        raise ValueError("hours must be >= 1")
    hours = hours or fresh_hours()
    s_path = safe_input_write(str(sightings_path()))
    c_path = safe_input_write(str(candidates_path()))
    reports, groups = collect_all(now, hours)
    if not dry_run:
        _record_fetch_status(reports, now)
    merged = merge(groups)
    candidates = select_candidates(merged, now) if merged else []
    rechecks = (shodan_rechecks(now, {s.address for s in merged})
                if merged and candidates is not None else [])
    summary = {
        "window_hours": hours,
        "sources": [r.to_dict() for r in reports],
        "sightings": len(merged),
        "addresses": len({(s.address, s.port) for s in merged}),
        "by_network": _by_network(merged),
        "shodan_candidates": len(candidates or []),
        "shodan_rechecks": len(rechecks or []),
        "dry_run": dry_run,
    }
    if candidates is None:
        summary["warning"] = "shodan_checked_at unreadable: no Shodan candidates this run"
        candidates = []
    if rechecks is None:
        summary["warning"] = "known-node rechecks unreadable: only peer candidates this run"
        rechecks = []
    if not any(r.status == "ok" for r in reports):
        summary["error"] = "no peer source succeeded; previous outputs left untouched"
        return 1, summary
    if not merged:
        summary["error"] = "no fresh sightings from any source; previous outputs left untouched"
        return 1, summary
    if not dry_run:
        s_path.parent.mkdir(parents=True, exist_ok=True)
        write_jsonl(s_path, merged)
        header = (f"# fresh clearnet peers (last {hours} h), then known Shodan nodes; none checked "
                  f"in Shodan in the last {recheck_days()} days; generated {now:%Y-%m-%d %H:%M} UTC\n")
        # Peers first: INGESTION_MAX_IPS truncates from the end.
        lines = candidates + rechecks
        atomic_write_text(c_path, lambda fh: fh.write(header + "".join(c + "\n" for c in lines)))
        summary["sightings_file"] = str(s_path)
        summary["candidates_file"] = str(c_path)
    return 0, summary
