"""Tests for src/db/snapshot.py (openspec add-aggregated-time-series)."""
import json
from datetime import datetime, timedelta, timezone

from src.db.models import Node, IpReputation, DailySnapshot
from src.db.snapshot import compute_snapshot

NOW = datetime(2026, 12, 5, 12, 0, 0)  # naive UTC, like the schema


def _naive(dt):
    return dt.replace(tzinfo=None)


def _make_node(db_session, ip, network="ipv4", risk="LOW", reachable=True,
               ua="/Satoshi:29.1/", first_seen=None, vulnerable=False,
               rpc=False, dev=False):
    now = NOW
    node = Node(
        ip=ip,
        port=8333,
        network=network,
        risk_level=risk,
        user_agent=ua,
        is_vulnerable=vulnerable,
        has_exposed_rpc=rpc,
        is_dev_version=dev,
        first_seen=first_seen if first_seen is not None else now - timedelta(days=30),
        last_seen=now,
        last_reachable_at=now if reachable else now - timedelta(days=10),
    )
    db_session.add(node)
    return node


class TestComputeSnapshot:
    def test_counters_and_payload(self, db_session):
        _make_node(db_session, "1.1.1.1", network="ipv4", ua="/Satoshi:29.1/",
                   vulnerable=True, first_seen=NOW)
        _make_node(db_session, "2.2.2.2", network="ipv6", ua="/Satoshi:30.0/",
                   rpc=True, dev=True)
        _make_node(db_session,
                   "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion",
                   network="onion", ua="/Satoshi:30.0/")
        _make_node(db_session, "3.3.3.3", network="ipv4", risk="HIGH",
                   reachable=False, ua=None)
        db_session.add(IpReputation(ip="2.2.2.2", blocklists_json='["spamhaus_drop"]'))
        db_session.commit()

        snap = compute_snapshot(db_session, now=NOW)

        assert snap["date"] == "2026-12-05"
        assert snap["nodes_total"] == 4
        assert snap["net_ipv4"] == 2
        assert snap["net_ipv6"] == 1
        assert snap["net_onion"] == 1
        assert snap["net_i2p"] == 0
        assert snap["net_cjdns"] == 0
        assert snap["reachable_48h"] == 3  # the HIGH node is not reachable
        assert snap["fresh_7d"] == 4
        assert snap["risk_high"] == 1
        assert snap["risk_low"] == 3
        assert snap["vulnerable_count"] == 1
        assert snap["rpc_verified_count"] == 1
        assert snap["dev_version_count"] == 1
        assert snap["blocklisted_count"] == 1
        assert snap["churn_new"] == 1  # first_seen=NOW on one node

        payload = json.loads(snap["payload_json"])
        assert payload["version_dist"] == {"29.1": 1, "30.0": 2}
        assert sum(payload["version_dist"].values()) == snap["reachable_48h"]
        assert payload["reachable_delta"] is None  # no previous snapshot

    def test_unknown_version_bucket_for_undecidable_ua(self, db_session):
        _make_node(db_session, "1.1.1.1", ua=None)
        _make_node(db_session, "2.2.2.2", ua="/Satoshi:29.1/")
        db_session.commit()

        snap = compute_snapshot(db_session, now=NOW)
        payload = json.loads(snap["payload_json"])
        assert payload["version_dist"] == {"unknown": 1, "29.1": 1}
        assert sum(payload["version_dist"].values()) == snap["reachable_48h"]

    def test_same_day_recompute_upserts(self, db_session):
        _make_node(db_session, "1.1.1.1")
        db_session.commit()
        compute_snapshot(db_session, now=NOW)
        db_session.commit()

        # A second run the same day with one more node: same date, updated count.
        _make_node(db_session, "2.2.2.2")
        db_session.commit()
        snap = compute_snapshot(db_session, now=NOW)
        db_session.commit()

        rows = db_session.query(DailySnapshot).all()
        assert len(rows) == 1
        assert rows[0].nodes_total == 2
        assert snap["nodes_total"] == 2

    def test_reachable_delta_against_previous_day(self, db_session):
        db_session.add(DailySnapshot(date="2026-12-04", reachable_48h=10))
        _make_node(db_session, "1.1.1.1")
        db_session.commit()

        snap = compute_snapshot(db_session, now=NOW)
        payload = json.loads(snap["payload_json"])
        assert payload["reachable_delta"] == 1 - 10


class TestSnapshotRepository:
    def test_series_ascending_and_skips_missing_days(self, db_session):
        from src.db.repositories import SnapshotRepository

        repo = SnapshotRepository(db_session)
        repo.upsert({"date": "2026-12-03", "nodes_total": 1, "created_at": NOW})
        repo.upsert({"date": "2026-12-05", "nodes_total": 3, "created_at": NOW})
        db_session.commit()

        points = repo.series("nodes_total", days=90)
        assert points == [
            {"date": "2026-12-03", "value": 1},
            {"date": "2026-12-05", "value": 3},
        ]  # 2026-12-04 omitted, no interpolation

    def test_series_unknown_metric_raises(self, db_session):
        from src.db.repositories import SnapshotRepository

        repo = SnapshotRepository(db_session)
        try:
            repo.series("foo", days=10)
            assert False, "expected ValueError"
        except ValueError:
            pass

    def test_series_days_limit(self, db_session):
        from src.db.repositories import SnapshotRepository

        repo = SnapshotRepository(db_session)
        for i in range(1, 6):
            repo.upsert({"date": f"2026-12-0{i}", "nodes_total": i, "created_at": NOW})
        db_session.commit()

        points = repo.series("nodes_total", days=2)
        assert [p["date"] for p in points] == ["2026-12-04", "2026-12-05"]
