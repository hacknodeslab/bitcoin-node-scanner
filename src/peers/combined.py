"""Run every enabled peer source, merge the fresh sightings and pick the
Shodan candidates (openspec peer-observer-altbitnodes-merge).

Outputs (under INPUT_DIR, written atomically, only when at least one source
succeeded):
- ``peers/sightings.jsonl``: newest sighting per (address, port, source);
- ``peers/shodan-candidates.txt``: fresh clearnet ``host:port`` for ``--ips``,
  never-checked first, then oldest ``shodan_checked_at``; addresses checked
  within ``SHODAN_RECHECK_DAYS`` (default 7) and example IPs are left out.
"""
from __future__ import annotations

import logging
import os
from datetime import datetime, timedelta
from pathlib import Path
from typing import Callable, Dict, List, Optional, Tuple

from ..example_ips import is_example_ip
from ..safe_paths import input_root, safe_input_write
from . import alt_bitnodes, bitnodes_csv, peer_observer
from .alt_bitnodes import format_entry
from .sightings import (IP_NETWORKS, Sighting, SourceReport, merge, utcnow,
                        write_jsonl, fresh_hours)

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


def shodan_checks(addresses: List[Tuple[str, int]]) -> Dict[Tuple[str, int], Optional[datetime]]:
    """``shodan_checked_at`` for the addresses already in the DB. On any DB
    error (down, pre-011 schema) every address is treated as due."""
    out: Dict[Tuple[str, int], Optional[datetime]] = {}
    try:
        _fill_checks(addresses, out)
    except Exception as exc:
        logger.warning("shodan_checked_at unavailable (%s); treating all candidates as due", exc)
        return {}
    return out


def _fill_checks(addresses: List[Tuple[str, int]],
                 out: Dict[Tuple[str, int], Optional[datetime]]) -> None:
    from sqlalchemy import select

    from ..db.connection import get_db_session
    from ..db.models import Node

    with get_db_session() as session:
        if session is None:
            return
        for i in range(0, len(addresses), 500):
            chunk = addresses[i:i + 500]
            ips = list({a for a, _ in chunk})
            rows = session.execute(
                select(Node.ip, Node.port, Node.shodan_checked_at).where(Node.ip.in_(ips))
            ).all()
            wanted = set(chunk)
            out.update({(ip, port): checked for ip, port, checked in rows if (ip, port) in wanted})


def select_candidates(sightings: List[Sighting], now: datetime,
                      checks: Optional[Dict[Tuple[str, int], Optional[datetime]]] = None,
                      recheck: Optional[int] = None) -> List[str]:
    addrs = sorted({(s.address, s.port) for s in sightings if s.network in IP_NETWORKS})
    addrs = [a for a in addrs if not is_example_ip(a[0])]
    checks = shodan_checks(addrs) if checks is None else checks
    days = recheck_days() if recheck is None else recheck
    cutoff = now - timedelta(days=days)
    keep = []
    for addr in addrs:
        checked = checks.get(addr)
        if checked is not None and checked >= cutoff:
            continue
        keep.append((checked is not None, checked or datetime.min, addr))
    keep.sort()
    return [format_entry(*addr) for _, _, addr in keep]


def run(dry_run: bool = False, now: Optional[datetime] = None,
        hours: Optional[int] = None) -> Tuple[int, dict]:
    now = now or utcnow()
    if hours is not None and hours < 1:
        raise ValueError("hours must be >= 1")
    hours = hours or fresh_hours()
    s_path = safe_input_write(str(sightings_path()))
    c_path = safe_input_write(str(candidates_path()))
    reports, groups = collect_all(now, hours)
    active = [r for r in reports if r.status != "disabled"]
    succeeded = [r for r in active if r.status in ("ok", "stale")]
    merged = merge(groups)
    candidates = select_candidates(merged, now) if merged else []
    summary = {
        "window_hours": hours,
        "sources": [r.to_dict() for r in reports],
        "sightings": len(merged),
        "addresses": len({(s.address, s.port) for s in merged}),
        "by_network": {},
        "shodan_candidates": len(candidates),
        "dry_run": dry_run,
    }
    for s in merged:
        summary["by_network"][s.network] = summary["by_network"].get(s.network, 0)
    seen = set()
    for s in merged:
        if (s.address, s.port) not in seen:
            seen.add((s.address, s.port))
            summary["by_network"][s.network] += 1
    if not succeeded:
        summary["error"] = "every enabled peer source failed; previous outputs left untouched"
        return 1, summary
    if not dry_run:
        s_path.parent.mkdir(parents=True, exist_ok=True)
        write_jsonl(s_path, merged)
        tmp = c_path.with_name(f".{c_path.name}.tmp")
        header = (f"# fresh clearnet peers (last {hours} h), not checked in Shodan in the last "
                  f"{recheck_days()} days; generated {now:%Y-%m-%d %H:%M} UTC\n")
        tmp.write_text(header + "".join(c + "\n" for c in candidates), encoding="utf-8")
        os.replace(tmp, c_path)
        summary["sightings_file"] = str(s_path)
        summary["candidates_file"] = str(c_path)
    return 0, summary
