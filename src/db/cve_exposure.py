"""Per-CVE exposure series derived from daily snapshot payloads.

Derivation at request time, not persistence (openspec time-series-phase-2,
design D3): the series is computed from payload_json.version_dist ×
cve_entries.affected_versions with the same CVEMatcher the linker uses, so
catalog corrections (new advisories, fixed ranges) apply retroactively. The
trade-off is that the same request can return different numbers after a
catalog correction — the response carries `catalog_version` so a cited figure
can be pinned to the catalog that produced it.

Denominator: reachable Core nodes with a known version. The `unknown` bucket
mixes non-Core nodes (btcd, ...) with Core nodes whose version we cannot
derive, so it is excluded from both numerator and denominator — same
convention as scripts/validate_cve_exposure.sh.
"""
import json
from typing import Dict, List, Optional

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..nvd.matcher import CVEMatcher
from .models import CVEEntry, DailySnapshot

# By default only advisories-derived entries are served: NVD-only ranges have
# erratic formats (e.g. end_exc "0.30.0"). NVD-only entries require an
# explicit opt-in and carry a warning.
ADVISORY_SOURCES = ("bitcoincore", "both")
NVD_ONLY_WARNING = (
    "Ranges come from NVD only (no bitcoincore.org advisory); they are known "
    "to be erratic (short forms, wrong bounds). Treat the series as indicative."
)

_UNKNOWN_VERSION = "unknown"
_CLEARNET = ("ipv4", "ipv6")


def catalog_version(session: Session) -> Optional[str]:
    """max(cve_entries.fetched_at) — the catalog version the series derives from."""
    value = session.execute(select(func.max(CVEEntry.fetched_at))).scalar()
    return value.isoformat() if value else None


def _dist_for_network(payload: Dict, network: str) -> Optional[Dict[str, int]]:
    by_net = payload.get("version_dist_by_net")
    # Only a missing breakdown omits the day (legacy rows). A present but
    # empty breakdown — or one without the requested network — means zero
    # known-Core nodes there: a null point with reachable_core 0.
    if by_net is None:
        return None
    if network == "clearnet":
        merged: Dict[str, int] = {}
        for net in _CLEARNET:
            for version, count in by_net.get(net, {}).items():
                merged[version] = merged.get(version, 0) + count
        return merged
    return by_net.get(network, {})


def find_entry(session: Session, cve_id: str) -> Optional[CVEEntry]:
    """Catalog entry by id, ignoring case.

    CVE ids are upper-case, but synthetic advisory ids end in a lower-case
    hex hash (BCADV-20241008-f9553), so an upper-cased lookup misses them.
    """
    entry = session.get(CVEEntry, cve_id)
    if entry is not None:
        return entry
    return session.scalars(
        select(CVEEntry).where(func.upper(CVEEntry.cve_id) == cve_id.upper()).limit(1)
    ).first()


def exposure_series(
    session: Session,
    cve_id: str,
    days: int,
    network: Optional[str] = None,
    include_nvd_only: bool = False,
) -> Optional[Dict]:
    """Exposure series for one CVE, or None when the CVE is not servable.

    Not servable: unknown id, or NVD-only without include_nvd_only (the router
    maps both to 404).
    """
    entry = find_entry(session, cve_id)
    if entry is None:
        return None
    if entry.source not in ADVISORY_SOURCES and not include_nvd_only:
        return None

    matcher = CVEMatcher([entry])
    matchable = matcher.cve_count > 0
    try:
        ranges = json.loads(entry.affected_versions) if entry.affected_versions else []
    except (TypeError, ValueError):
        ranges = []

    result = {
        "cve": entry.cve_id,
        "published": entry.published.isoformat() if entry.published else None,
        "source": entry.source,
        "advisory_url": entry.advisory_url,
        "fix_released": entry.fix_released.isoformat() if entry.fix_released else None,
        "affected_ranges": ranges,
        "matchable": matchable,
        "catalog_version": catalog_version(session),
        "warning": NVD_ONLY_WARNING if entry.source not in ADVISORY_SOURCES else None,
        "points": [],
    }
    if not matchable:
        return result

    rows = session.execute(
        select(DailySnapshot.date, DailySnapshot.payload_json)
        .order_by(DailySnapshot.date.desc())
        .limit(days)
    ).all()

    points: List[Dict] = []
    for date, payload_json in reversed(rows):
        payload = json.loads(payload_json) if payload_json else {}
        dist = (
            _dist_for_network(payload, network)
            if network
            else payload.get("version_dist")
        )
        if dist is None:
            continue  # day without the required breakdown: omit, no hole-filling
        reachable_core = sum(c for v, c in dist.items() if v != _UNKNOWN_VERSION)
        if reachable_core == 0:
            points.append({"date": date, "affected_pct": None, "reachable_core": 0})
            continue
        affected = sum(
            c for v, c in dist.items()
            if v != _UNKNOWN_VERSION and matcher.matches_for(v)
        )
        points.append({
            "date": date,
            "affected_pct": round(100.0 * affected / reachable_core, 1),
            "reachable_core": reachable_core,
        })
    result["points"] = points
    return result
