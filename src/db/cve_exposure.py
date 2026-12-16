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

from ..knots_fixes import knots_fixed, load_fixes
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


def _knots_builds(payload: Dict, network: Optional[str]) -> Optional[Dict[str, int]]:
    """Knots "<base>/<build>" counts for the scope; None on days before #134."""
    by_net = payload.get("knots_build_dist_by_net")
    if by_net is None:
        return None
    nets = _CLEARNET if network == "clearnet" else ((network,) if network else tuple(by_net))
    merged: Dict[str, int] = {}
    for net in nets:
        for key, count in by_net.get(net, {}).items():
            merged[key] = merged.get(key, 0) + count
    return merged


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
    client: Optional[str] = None,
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
        "client": client,
        "knots_fix": None,
        "points": [],
    }
    # Knots shipped this fix on a base Core lists as affected (#134): such
    # Knots nodes are taken out of the numerator, from the first day whose
    # snapshot records Knots builds (earlier days cannot tell builds apart).
    knots_fixed_from = load_fixes().get(entry.cve_id.upper())
    applies_knots = knots_fixed_from is not None and client in (None, "knots")
    if applies_knots:
        base, build = knots_fixed_from
        # The boundary is the first snapshot that records Knots builds, found
        # independently of the requested window and of any empty population.
        first_with_builds = session.execute(
            select(func.min(DailySnapshot.date))
            .where(DailySnapshot.payload_json.like('%"knots_build_dist_by_net"%'))
        ).scalar()
        shown_base = ".".join(map(str, base[:3] if base[3:] == (0,) else base))
        result["knots_fix"] = {
            "fixed_from": f"{shown_base}/{build}",
            "applied_from": first_with_builds,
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
        if client:
            by_client = payload.get("version_dist_by_client")
            dist = None if by_client is None else by_client.get(client, {})
        else:
            dist = (
                _dist_for_network(payload, network)
                if network
                else payload.get("version_dist")
            )
        if dist is None:
            continue  # day without the required breakdown: omit, no hole-filling
        reachable_core = sum(c for v, c in dist.items() if v != _UNKNOWN_VERSION)
        builds = _knots_builds(payload, network) if applies_knots else None
        # Per point: coverage need not be contiguous (a backfill can add
        # builds to an older day), so applied_from alone cannot say which
        # days carry the Knots correction. Omitted when no Knots fix applies.
        flag = {"knots_corrected": builds is not None} if applies_knots else {}
        if reachable_core == 0:
            points.append({"date": date, "affected_pct": None, "reachable_core": 0, **flag})
            continue
        affected = sum(
            c for v, c in dist.items()
            if v != _UNKNOWN_VERSION and matcher.matches_for(v)
        )
        if builds is not None:
            affected -= sum(
                c for key, c in builds.items()
                if "/" in key
                and matcher.matches_for(key.split("/", 1)[0])
                and knots_fixed(entry.cve_id, *key.split("/", 1))
            )
            # Defensive: a build can only be subtracted if its node was
            # counted (the snapshot guarantees it); never report below zero.
            affected = max(affected, 0)
        points.append({
            "date": date,
            "affected_pct": round(100.0 * affected / reachable_core, 1),
            "reachable_core": reachable_core,
            **flag,
        })
    result["points"] = points
    return result
