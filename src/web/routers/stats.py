"""
GET /api/v1/stats — aggregate scan statistics.

`period_stats` mirrors the CLI `stats` output over the last `days` days; the
computation is shared with the CLI via
src/db/analysis.py:compute_summary_statistics.
"""
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Annotated, Dict, List, Literal, Optional

from fastapi import APIRouter, Depends, Query
from ..auth import require_api_key
from pydantic import BaseModel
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
    asn: Optional[str]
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

    last_scan_at: Optional[str]
    nodes_total: int
    nodes_fresh_7d: int
    cve_catalog_at: Optional[str]
    ip_reputation_at: Optional[str]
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
    last_scan_at: Optional[str]
    commit: Optional[str]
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
