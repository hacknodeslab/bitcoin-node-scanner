"""
Repository for DailySnapshot operations (openspec add-aggregated-time-series;
map series and bulk export added in time-series-phase-2).
"""
import json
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

# Payload maps the public map-series API may serve. version_dist also accepts
# a network filter (served from payload.version_dist_by_net).
SERIES_MAPS = ("version_dist", "client_dist", "distro_dist", "asn_top10", "country_top10")

# Networks a series can be filtered by; "clearnet" is an alias for ipv4+ipv6.
NETWORKS = ("ipv4", "ipv6", "onion", "i2p", "cjdns")
_CLEARNET = ("ipv4", "ipv6")

# Concentration maps changed base on 2026-12 (all nodes → reachable nodes with
# known values). Days whose payload lacks this marker were computed on the old
# base and are omitted from concentration series so the chart shows no jump.
CONCENTRATION_BASE = "reachable"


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

    def map_series(self, name: str, days: int,
                   network: Optional[str] = None) -> List[Dict]:
        """[{date, values: {key: count}}] ascending for one payload map.

        - `version_dist` accepts `network` (one of NETWORKS or the alias
          "clearnet" = ipv4+ipv6) and is then served from
          payload.version_dist_by_net; days without that key are omitted.
        - `asn_top10`/`country_top10` omit days whose payload lacks
          concentration_base == "reachable" (those were computed over all
          nodes, not the reachable base).
        """
        if name not in SERIES_MAPS:
            raise ValueError(f"unknown map: {name}")
        if network is not None and name != "version_dist":
            raise ValueError("network filter is only valid for version_dist")
        if network is not None and network != "clearnet" and network not in NETWORKS:
            raise ValueError(f"unknown network: {network}")

        stmt = (
            select(DailySnapshot.date, DailySnapshot.payload_json)
            .order_by(DailySnapshot.date.desc())
            .limit(days)
        )
        rows = self.session.execute(stmt).all()

        points: List[Dict] = []
        for date, payload_json in reversed(rows):
            payload = json.loads(payload_json) if payload_json else {}
            values = self._map_values(payload, name, network)
            if values is None:
                continue
            points.append({"date": date, "values": values})
        return points

    @staticmethod
    def _map_values(payload: Dict, name: str,
                    network: Optional[str]) -> Optional[Dict[str, int]]:
        if name == "version_dist":
            if network is None:
                return payload.get("version_dist")
            by_net = payload.get("version_dist_by_net")
            # Only a missing breakdown omits the day (legacy rows). A present
            # breakdown without this network means zero nodes there — serve {}.
            if by_net is None:
                return None
            if network == "clearnet":
                merged: Dict[str, int] = {}
                for net in _CLEARNET:
                    for version, count in by_net.get(net, {}).items():
                        merged[version] = merged.get(version, 0) + count
                return merged
            return by_net.get(network, {})
        if name in ("client_dist", "distro_dist"):
            # client_dist starts with #132, distro_dist with
            # node-distro-fingerprint; earlier days have no key and are omitted.
            return payload.get(name)
        # Concentration maps: only days computed on the reachable base.
        if payload.get("concentration_base") != CONCENTRATION_BASE:
            return None
        return payload.get(name)

    def range(self, days: int) -> List[DailySnapshot]:
        """Full rows for the last `days` days, ascending by date."""
        stmt = (
            select(DailySnapshot)
            .order_by(DailySnapshot.date.desc())
            .limit(days)
        )
        return list(reversed(self.session.scalars(stmt).all()))
