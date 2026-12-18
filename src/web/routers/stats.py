"""
GET /api/v1/stats — aggregate scan statistics.

`period_stats` mirrors the CLI `stats` output over the last `days` days; the
computation is shared with the CLI via
src/db/analysis.py:compute_summary_statistics.
"""
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Annotated, Dict, List, Literal, Optional, Union

from fastapi import APIRouter, Depends, Query, Response
from ..auth import require_api_key
from pydantic import BaseModel, model_serializer
from sqlalchemy.orm import Session

from ...db.analysis import compute_summary_statistics
from ...db.freshness import collect_freshness
from ...node_freshness import fresh_rule
from ...db.repositories import NodeRepository, ScanRepository
from .nodes import get_db


router = APIRouter()


def _resolve_commit() -> Optional[str]:
    env = os.getenv("GIT_COMMIT")
    if env:
        return env.strip()[:7] or None
    git_dir = Path(__file__).resolve().parents[3] / ".git"
    head = git_dir / "HEAD"
    if not head.is_file():
        return None
    try:
        ref = head.read_text().strip()
        if ref.startswith("ref:"):
            ref_path = git_dir / ref.split(" ", 1)[1]
            if ref_path.is_file():
                return ref_path.read_text().strip()[:7] or None
            packed = git_dir / "packed-refs"
            if packed.is_file():
                target = ref.split(" ", 1)[1]
                for line in packed.read_text().splitlines():
                    if line and not line.startswith("#") and line.endswith(target):
                        return line.split(" ", 1)[0][:7] or None
            return None
        return ref[:7] or None
    except OSError:
        return None


_COMMIT = _resolve_commit()


class TopAsn(BaseModel):
    asn: Optional[str] = None
    count: int


class PeriodStats(BaseModel):
    """Period-scoped statistics, mirroring the CLI `db-stats` output."""

    period: str
    days: int
    total_nodes: int
    vulnerable_nodes: int
    critical_nodes: int
    new_nodes: int
    exposed_rpc: int
    dev_versions: int
    unique_countries: int
    vulnerability_rate: float
    exposed_rpc_rate: float
    dev_version_rate: float
    top_asns: List[TopAsn]


class FreshnessOut(BaseModel):
    """How current each data source is (shared with scripts/freshness_report.py).

    Timestamps are ISO strings (UTC, naive); clients compute ages from them.
    File-based sources map filename → mtime.
    """

    last_scan_at: Optional[str] = None
    nodes_total: int
    nodes_fresh_7d: int
    cve_catalog_at: Optional[str] = None
    ip_reputation_at: Optional[str] = None
    geoip_dbs: Dict[str, str]
    blocklist_cache: Dict[str, str]


class FreshRuleOut(BaseModel):
    """The fresh rule applied (src/node_freshness.py)."""

    reachable_hours: int
    scanned_days: int


class StatsOut(BaseModel):
    # openspec dashboard-fresh-by-default: with scope=fresh the node counts
    # below (total, by_*, vulnerable, exposed, tor, ok) cover fresh nodes
    # only; stale_count is the nodes left out in either scope.
    scope: Literal["fresh", "all"] = "all"
    fresh_rule: Optional[FreshRuleOut] = None
    total_nodes: int
    by_risk_level: Dict[str, int]
    by_country: Dict[str, int]
    vulnerable_nodes_count: int
    # Strip tokens — see frontend StatsStrip (§8.3). EXPOSED/STALE/TOR/OK use
    # positive criteria; OK is strict (LOW + not exposed + fresh) and is not
    # the inverse of the other three.
    exposed_count: int
    stale_count: int
    tor_count: int
    ok_count: int
    stale_threshold_days: int
    # Peer sightings (openspec peer-observer-altbitnodes-merge): nodes per
    # network and nodes a peer source saw answer within PEER_FRESH_HOURS.
    by_network: Dict[str, int] = {}
    reachable_count: int = 0
    reachable_window_hours: int = 48
    last_scan_at: Optional[str] = None
    commit: Optional[str] = None
    # CLI db-stats parity: period-scoped metrics over the last `days` days.
    # Note the counts above (total_nodes, vulnerable_nodes_count, ...) are
    # all-time; the same-named fields inside period_stats are period-scoped.
    period_stats: PeriodStats
    freshness: FreshnessOut


def _compute_period_stats(db: Session, days: int) -> PeriodStats:
    """Period-scoped stats via the shared compute_summary_statistics()."""
    end_date = datetime.now(timezone.utc).replace(tzinfo=None)
    start_date = end_date - timedelta(days=days)
    return PeriodStats(days=days, **compute_summary_statistics(db, start_date, end_date))


@router.get("/stats", response_model=StatsOut, dependencies=[Depends(require_api_key)])
def get_stats(
    db: Annotated[Session, Depends(get_db)],
    days: Annotated[int, Query(ge=1, le=3650, description="Period (days) for period_stats")] = 30,
    scope: Annotated[Literal["fresh", "all"], Query(description="fresh: count only nodes reachable within PEER_FRESH_HOURS or scanned within STALE_THRESHOLD_DAYS")] = "all",
):
    node_repo = NodeRepository(db)
    scan_repo = ScanRepository(db)

    now = datetime.now(timezone.utc).replace(tzinfo=None)
    rule = fresh_rule()
    fresh_at = now if scope == "fresh" else None

    total = node_repo.count_all(fresh_at)
    by_risk = node_repo.count_by_risk_level(fresh_at)
    by_country_all = node_repo.count_by_country(fresh_at)

    # Top 10 countries
    top_countries = dict(
        sorted(by_country_all.items(), key=lambda x: x[1], reverse=True)[:10]
    )

    vulnerable_count = node_repo.count_vulnerable(fresh_at)
    exposed_count = node_repo.count_exposed(fresh_at)
    stale_count = node_repo.count_stale(now)
    tor_count = node_repo.count_tor(fresh_at)
    ok_count = node_repo.count_ok(now)
    reachable_count = node_repo.count_reachable(now - timedelta(hours=rule.reachable_hours))

    # Last completed scan timestamp
    last_scan_at = None
    latest_scan = scan_repo.get_latest()
    if latest_scan:
        last_scan_at = latest_scan.timestamp.isoformat()

    freshness_raw = collect_freshness(db)
    freshness = FreshnessOut(
        last_scan_at=freshness_raw["last_scan"]["when"],
        nodes_total=freshness_raw["nodes"]["total"],
        nodes_fresh_7d=freshness_raw["nodes"]["fresh_7d"],
        cve_catalog_at=freshness_raw["cve_catalog"],
        ip_reputation_at=freshness_raw["ip_reputation"],
        geoip_dbs=freshness_raw["geoip_dbs"],
        blocklist_cache=freshness_raw["blocklist_cache"],
    )

    return StatsOut(
        scope=scope,
        fresh_rule=FreshRuleOut(reachable_hours=rule.reachable_hours,
                                scanned_days=rule.scanned_days),
        total_nodes=total,
        by_risk_level=by_risk,
        by_country=top_countries,
        vulnerable_nodes_count=vulnerable_count,
        exposed_count=exposed_count,
        stale_count=stale_count,
        tor_count=tor_count,
        ok_count=ok_count,
        stale_threshold_days=rule.scanned_days,
        by_network=node_repo.count_by_network(fresh_at),
        reachable_count=reachable_count,
        reachable_window_hours=rule.reachable_hours,
        last_scan_at=last_scan_at,
        commit=_COMMIT,
        period_stats=_compute_period_stats(db, days),
        freshness=freshness,
    )


class SeriesPoint(BaseModel):
    date: str  # YYYY-MM-DD (UTC)
    value: int


class SeriesOut(BaseModel):
    """Aggregated daily time series (openspec add-aggregated-time-series).

    Aggregates only, so the endpoint is public: no API key, no risk token —
    per-IP exploitability gating does not apply to day-level counters
    (docs/data-policy.md).
    """

    metric: str
    days: int
    points: List[SeriesPoint]


@router.get("/stats/series", response_model=SeriesOut,
            responses={400: {"description": "Unknown metric (response lists available metrics)"}})
def get_series(
    db: Annotated[Session, Depends(get_db)],
    metric: Annotated[str, Query(description="One of the snapshot metrics")],
    days: Annotated[int, Query(ge=1, le=365, description="Days back; no interpolation")] = 90,
):
    from fastapi import HTTPException

    from ...db.repositories.snapshot_repository import SERIES_METRICS, SnapshotRepository

    repo = SnapshotRepository(db)
    try:
        points = repo.series(metric, days)
    except ValueError:
        raise HTTPException(
            status_code=400,
            detail={"error": f"unknown metric: {metric}",
                    "available_metrics": list(SERIES_METRICS)},
        )
    return SeriesOut(metric=metric, days=days,
                     points=[SeriesPoint(**p) for p in points])


# --- time-series-phase-2: map series, per-CVE exposure, bulk export --------
# All three serve aggregates only and are therefore public (docs/data-policy.md).

ATTRIBUTION_MAXMIND = "MaxMind GeoLite2 (https://www.maxmind.com/en/geolite2)"
ATTRIBUTION_BITNODES = "bitnod.es (ayeowch/bitnodes crawler)"
ATTRIBUTION_PEER_SOURCES = "alt-bitnodes / peer-observer connectivity exports (own peer sources)"
ATTRIBUTION_SHODAN = "Shodan host data (https://www.shodan.io), aggregated"

_MAP_ATTRIBUTION = {
    "version_dist": [ATTRIBUTION_BITNODES, ATTRIBUTION_PEER_SOURCES],
    "client_dist": [ATTRIBUTION_BITNODES, ATTRIBUTION_PEER_SOURCES],
    "distro_dist": [ATTRIBUTION_SHODAN, ATTRIBUTION_BITNODES, ATTRIBUTION_PEER_SOURCES],
    "asn_top10": [ATTRIBUTION_MAXMIND],
    "country_top10": [ATTRIBUTION_MAXMIND],
}
# The bulk export payload contains both geo maps, version_dist and the
# Shodan-derived distribution counts (distro_dist).
_EXPORT_ATTRIBUTION = [ATTRIBUTION_MAXMIND, ATTRIBUTION_BITNODES, ATTRIBUTION_SHODAN]

NetworkFilter = Literal["ipv4", "ipv6", "onion", "i2p", "cjdns", "clearnet"]


class MapSeriesPoint(BaseModel):
    date: str
    values: Dict[str, int]


class MapsSeriesOut(BaseModel):
    """Map-shaped aggregate series (payload maps over time)."""

    name: str
    days: int
    attribution: List[str]
    points: List[MapSeriesPoint]


@router.get("/stats/series/maps", response_model=MapsSeriesOut,
            responses={400: {"description": "Unknown map (response lists available maps), "
                                            "or network used with a map other than version_dist"}})
def get_series_maps(
    db: Annotated[Session, Depends(get_db)],
    name: Annotated[str, Query(description="One of the payload maps")],
    days: Annotated[int, Query(ge=1, le=365, description="Days back; no interpolation")] = 90,
    network: Annotated[Optional[NetworkFilter],
                       Query(description="Only valid with name=version_dist")] = None,
):
    from fastapi import HTTPException

    from ...db.repositories.snapshot_repository import SERIES_MAPS, SnapshotRepository

    if name not in SERIES_MAPS:
        raise HTTPException(
            status_code=400,
            detail={"error": f"unknown map: {name}",
                    "available_maps": list(SERIES_MAPS)},
        )
    if network is not None and name != "version_dist":
        raise HTTPException(
            status_code=400,
            detail={"error": "network is only valid with name=version_dist"},
        )
    repo = SnapshotRepository(db)
    points = repo.map_series(name, days, network)
    return MapsSeriesOut(name=name, days=days, attribution=_MAP_ATTRIBUTION[name],
                         points=[MapSeriesPoint(**p) for p in points])


class CveExposurePoint(BaseModel):
    date: str
    # None when the day has no reachable Core node with a known version.
    affected_pct: Optional[float] = None
    reachable_core: int
    # Only for CVEs with a Knots fix (#134): whether this day's snapshot let
    # the series take fixed Knots builds out. Omitted otherwise.
    knots_corrected: Optional[bool] = None

    @model_serializer(mode="wrap")
    def _omit_unset_flag(self, handler):
        data = handler(self)
        if data.get("knots_corrected") is None:
            data.pop("knots_corrected", None)
        return data


class CveExposureOut(BaseModel):
    """Per-day share of reachable Core nodes in the CVE's affected ranges.

    Derived at request time from snapshot version distributions × the current
    catalog ranges; catalog_version pins the catalog the series was computed
    with.
    """

    cve: str
    published: Optional[str] = None
    source: str
    advisory_url: Optional[str] = None
    fix_released: Optional[str] = None  # first release with the fix (advisory timeline), #80
    affected_ranges: List[Union[Dict, str]]  # dicts; legacy rows may hold raw CPE strings
    matchable: bool
    catalog_version: Optional[str] = None
    warning: Optional[str] = None
    # Implementation the series is restricted to (#134); None = all.
    client: Optional[str] = None
    # Knots fixed this CVE on a base Core lists as affected (#134): the
    # first fixed Knots build and the first day the correction applies.
    knots_fix: Optional[Dict[str, Optional[str]]] = None
    points: List[CveExposurePoint]


@router.get("/stats/series/cve-exposure", response_model=CveExposureOut,
            responses={404: {"description": "CVE not in the catalog (or NVD-only "
                                            "without include_nvd_only=true)"}})
def get_cve_exposure(
    db: Annotated[Session, Depends(get_db)],
    cve: Annotated[str, Query(description="CVE id (case-insensitive)")],
    days: Annotated[int, Query(ge=1, le=365, description="Days back; no interpolation")] = 90,
    network: Annotated[Optional[NetworkFilter], Query()] = None,
    include_nvd_only: Annotated[bool, Query(
        description="Serve NVD-only entries (erratic ranges) with a warning")] = False,
    client: Annotated[Optional[Literal["core", "knots"]], Query(
        description="Only this implementation (#134); not combinable with network")] = None,
):
    from fastapi import HTTPException

    from ...db.cve_exposure import exposure_series

    if client is not None and network is not None:
        raise HTTPException(
            status_code=400,
            detail={"error": "client and network cannot be combined"},
        )
    result = exposure_series(db, cve.strip(), days, network, include_nvd_only, client)
    if result is None:
        raise HTTPException(
            status_code=404,
            detail={"error": f"CVE not servable: {cve}",
                    "hint": "only bitcoincore/both sources by default; "
                            "pass include_nvd_only=true for NVD-only entries"},
        )
    return CveExposureOut(**result)


class SnapshotRowOut(BaseModel):
    """One full daily snapshot row with the payload parsed to an object."""

    date: str
    nodes_total: int
    fresh_7d: int
    reachable_48h: int
    net_ipv4: int
    net_ipv6: int
    net_onion: int
    net_i2p: int
    net_cjdns: int
    risk_critical: int
    risk_high: int
    risk_medium: int
    risk_low: int
    vulnerable_count: int
    rpc_verified_count: int
    dev_version_count: int
    blocklisted_count: int
    churn_new: int
    payload: Dict


class SnapshotsExportOut(BaseModel):
    """Bulk export of daily snapshots (aggregates only; public per data-policy)."""

    snapshots: List[SnapshotRowOut]
    attribution: List[str]


@router.get("/stats/snapshots", response_model=SnapshotsExportOut)
def get_snapshots(
    db: Annotated[Session, Depends(get_db)],
    response: Response,
    days: Annotated[int, Query(ge=1, le=365, description="Days back")] = 90,
):
    import json as _json

    from ...db.repositories.snapshot_repository import SnapshotRepository

    rows = SnapshotRepository(db).range(days)
    response.headers["Cache-Control"] = "public, max-age=3600"
    return SnapshotsExportOut(
        snapshots=[
            SnapshotRowOut(
                date=row.date,
                nodes_total=row.nodes_total,
                fresh_7d=row.fresh_7d,
                reachable_48h=row.reachable_48h,
                net_ipv4=row.net_ipv4,
                net_ipv6=row.net_ipv6,
                net_onion=row.net_onion,
                net_i2p=row.net_i2p,
                net_cjdns=row.net_cjdns,
                risk_critical=row.risk_critical,
                risk_high=row.risk_high,
                risk_medium=row.risk_medium,
                risk_low=row.risk_low,
                vulnerable_count=row.vulnerable_count,
                rpc_verified_count=row.rpc_verified_count,
                dev_version_count=row.dev_version_count,
                blocklisted_count=row.blocklisted_count,
                churn_new=row.churn_new,
                payload=_json.loads(row.payload_json) if row.payload_json else {},
            )
            for row in rows
        ],
        attribution=_EXPORT_ATTRIBUTION,
    )
