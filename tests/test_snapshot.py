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

    def test_client_dist_and_version_by_client(self, db_session):
        """#132: implementation split over the same reachable rows."""
        _make_node(db_session, "1.1.1.1", network="ipv4", ua="/Satoshi:29.3.0/")
        _make_node(db_session, "2.2.2.2", network="ipv4", ua="/Satoshi:29.3.0/Knots:20260210/")
        _make_node(db_session, "3.3.3.3", network="ipv4", ua="/btcwire:0.5.0/btcd:0.24.2/")
        _make_node(db_session, "4.4.4.4", network="ipv4", reachable=False, ua="/Satoshi:28.0/")
        db_session.commit()

        payload = json.loads(compute_snapshot(db_session, now=NOW)["payload_json"])
        assert payload["client_dist"] == {"core": 1, "knots": 1, "btcd": 1}
        assert sum(payload["client_dist"].values()) == sum(payload["version_dist"].values())
        assert payload["version_dist_by_client"]["knots"] == {"29.3.0": 1}
        assert payload["version_dist_by_client"]["core"] == {"29.3.0": 1}
        # version_dist still merges Core and Knots on the base version
        assert payload["version_dist"]["29.3.0"] == 2

    def test_version_dist_by_net_sums_to_version_dist(self, db_session):
        # openspec time-series-phase-2: per-network breakdown, computed in the
        # same loop so the equality holds by construction — NULL network lands
        # in the 'unknown' bucket.
        _make_node(db_session, "1.1.1.1", network="ipv4", ua="/Satoshi:29.1/")
        _make_node(db_session, "2.2.2.2", network="ipv6", ua="/Satoshi:30.0/")
        _make_node(db_session,
                   "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion",
                   network="onion", ua="/Satoshi:30.0/")
        _make_node(db_session, "3.3.3.3", network=None, ua="/Satoshi:29.1/")
        _make_node(db_session, "4.4.4.4", network="ipv4", reachable=False,
                   ua="/Satoshi:28.0/")
        db_session.commit()

        snap = compute_snapshot(db_session, now=NOW)
        payload = json.loads(snap["payload_json"])

        assert payload["version_dist"] == {"29.1": 2, "30.0": 2}
        by_net = payload["version_dist_by_net"]
        assert by_net["ipv4"] == {"29.1": 1}
        assert by_net["ipv6"] == {"30.0": 1}
        assert by_net["onion"] == {"30.0": 1}
        assert by_net["unknown"] == {"29.1": 1}  # network NULL
        for version, count in payload["version_dist"].items():
            assert sum(net.get(version, 0) for net in by_net.values()) == count

    def test_concentration_maps_reachable_known_values_only(self, db_session):
        # openspec time-series-phase-2: concentration maps share the reachable
        # base of version_dist and never contain an 'unknown' key (most
        # reachable nodes are onion/I2P with no geo/ASN).
        reachable_geo = _make_node(db_session, "1.1.1.1", network="ipv4")
        reachable_geo.asn_name = "AS-EXAMPLE"
        reachable_geo.geo_country_code = "DE"
        _make_node(db_session,
                   "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb.onion",
                   network="onion")  # reachable but no geo/ASN: no 'unknown' key
        stale_geo = _make_node(db_session, "2.2.2.2", network="ipv4",
                               reachable=False)
        stale_geo.asn_name = "AS-STALE"
        stale_geo.geo_country_code = "US"
        db_session.commit()

        snap = compute_snapshot(db_session, now=NOW)
        payload = json.loads(snap["payload_json"])

        assert payload["asn_top10"] == {"AS-EXAMPLE": 1}  # stale node excluded
        assert payload["country_top10"] == {"DE": 1}
        assert "unknown" not in payload["asn_top10"]
        assert "unknown" not in payload["country_top10"]
        assert payload["concentration_base"] == "reachable"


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


class TestMapSeries:
    """openspec time-series-phase-2: map-shaped series from payload_json."""

    def _seed(self, repo, db_session):
        old_payload = {  # pre-phase-2 row: no by_net, old concentration base
            "version_dist": {"29.1": 5},
            "asn_top10": {"AS-OLD": 100},
            "country_top10": {"DE": 100},
        }
        new_payload = {
            "version_dist": {"29.1": 3, "30.0": 2},
            "version_dist_by_net": {
                "ipv4": {"29.1": 2, "30.0": 1},
                "ipv6": {"29.1": 1},
                "onion": {"30.0": 1},
            },
            "asn_top10": {"AS-NEW": 3},
            "country_top10": {"DE": 2},
            "concentration_base": "reachable",
        }
        repo.upsert({"date": "2026-12-04", "nodes_total": 1,
                     "payload_json": json.dumps(old_payload), "created_at": NOW})
        repo.upsert({"date": "2026-12-05", "nodes_total": 2,
                     "payload_json": json.dumps(new_payload), "created_at": NOW})
        db_session.commit()

    def test_version_dist_global_includes_all_days(self, db_session):
        from src.db.repositories import SnapshotRepository

        repo = SnapshotRepository(db_session)
        self._seed(repo, db_session)

        points = repo.map_series("version_dist", days=90)
        assert points == [
            {"date": "2026-12-04", "values": {"29.1": 5}},
            {"date": "2026-12-05", "values": {"29.1": 3, "30.0": 2}},
        ]

    def test_version_dist_by_network_omits_days_without_breakdown(self, db_session):
        from src.db.repositories import SnapshotRepository

        repo = SnapshotRepository(db_session)
        self._seed(repo, db_session)

        points = repo.map_series("version_dist", days=90, network="onion")
        assert points == [{"date": "2026-12-05", "values": {"30.0": 1}}]

    def test_version_dist_clearnet_alias_merges_ipv4_and_ipv6(self, db_session):
        from src.db.repositories import SnapshotRepository

        repo = SnapshotRepository(db_session)
        self._seed(repo, db_session)

        points = repo.map_series("version_dist", days=90, network="clearnet")
        assert points == [{"date": "2026-12-05", "values": {"29.1": 3, "30.0": 1}}]

    def test_concentration_maps_omit_days_without_base_marker(self, db_session):
        from src.db.repositories import SnapshotRepository

        repo = SnapshotRepository(db_session)
        self._seed(repo, db_session)

        # 2026-12-04 was computed on the old base (all nodes): omitted.
        assert repo.map_series("asn_top10", days=90) == [
            {"date": "2026-12-05", "values": {"AS-NEW": 3}}
        ]
        assert repo.map_series("country_top10", days=90) == [
            {"date": "2026-12-05", "values": {"DE": 2}}
        ]

    def test_present_breakdown_without_network_serves_empty(self, db_session):
        # openspec time-series-phase-2 review: only a MISSING breakdown omits
        # the day; a breakdown without the network means zero nodes there.
        from src.db.repositories import SnapshotRepository

        repo = SnapshotRepository(db_session)
        repo.upsert({"date": "2026-12-05", "nodes_total": 1,
                     "payload_json": json.dumps({
                         "version_dist": {"29.1": 2},
                         "version_dist_by_net": {"onion": {"29.1": 2}},
                     }), "created_at": NOW})
        db_session.commit()

        assert repo.map_series("version_dist", days=90, network="ipv4") == [
            {"date": "2026-12-05", "values": {}}
        ]
        assert repo.map_series("version_dist", days=90, network="cjdns") == [
            {"date": "2026-12-05", "values": {}}
        ]

    def test_unknown_map_and_network_misuse_raise(self, db_session):
        from src.db.repositories import SnapshotRepository

        repo = SnapshotRepository(db_session)
        for bad_call in (
            lambda: repo.map_series("foo", days=10),
            lambda: repo.map_series("asn_top10", days=10, network="onion"),
            lambda: repo.map_series("version_dist", days=10, network="mars"),
        ):
            try:
                bad_call()
                assert False, "expected ValueError"
            except ValueError:
                pass
