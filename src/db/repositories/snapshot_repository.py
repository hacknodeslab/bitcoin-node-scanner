"""
Repository for DailySnapshot operations (openspec add-aggregated-time-series).
"""
from typing import Dict, List, Optional

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..models import DailySnapshot

# Metrics the public series API may serve (typed counters only; map-shaped
# payload data is not exposed point-wise). Keep in sync with the columns of
# DailySnapshot.
SERIES_METRICS = (
    "nodes_total",
    "fresh_7d",
    "reachable_48h",
    "net_ipv4",
    "net_ipv6",
    "net_onion",
    "net_i2p",
    "net_cjdns",
    "risk_critical",
    "risk_high",
    "risk_medium",
    "risk_low",
    "vulnerable_count",
    "rpc_verified_count",
    "dev_version_count",
    "blocklisted_count",
    "churn_new",
)


class SnapshotRepository:
    """Repository for DailySnapshot upsert and series reads."""

    def __init__(self, session: Session):
        self.session = session

    def upsert(self, values: Dict) -> DailySnapshot:
        """Insert or replace the row for values['date'] (idempotent per day)."""
        row = self.session.get(DailySnapshot, values["date"])
        if row is None:
            row = DailySnapshot(**values)
            self.session.add(row)
        else:
            for key, value in values.items():
                setattr(row, key, value)
        self.session.flush()
        return row

    def get_dates(self) -> List[str]:
        stmt = select(DailySnapshot.date).order_by(DailySnapshot.date)
        return list(self.session.scalars(stmt).all())

    def series(self, metric: str, days: int) -> List[Dict]:
        """[{date, value}] ascending for one typed metric, last `days` rows.

        Days without a snapshot row are omitted (no interpolation).
        """
        if metric not in SERIES_METRICS:
            raise ValueError(f"unknown metric: {metric}")
        stmt = (
            select(DailySnapshot.date, getattr(DailySnapshot, metric))
            .order_by(DailySnapshot.date.desc())
            .limit(days)
        )
        rows = self.session.execute(stmt).all()
        return [{"date": date, "value": value} for date, value in reversed(rows)]
