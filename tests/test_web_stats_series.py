"""Integration tests for GET /api/v1/stats/series (openspec add-aggregated-time-series)."""
import os
from datetime import date, datetime

os.environ["WEB_API_KEY"] = "integration-test-key"
os.environ["DATABASE_URL"] = "sqlite://"

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from src.db.models import Base, DailySnapshot
from src.web.routers.nodes import get_db

NOW = datetime(2026, 12, 5, 12, 0, 0)


@pytest.fixture
def db_engine():
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(bind=engine)
    yield engine
    Base.metadata.drop_all(bind=engine)
    engine.dispose()


@pytest.fixture
def db_session(db_engine):
    factory = sessionmaker(bind=db_engine)
    session = factory()
    yield session
    session.close()


@pytest.fixture
def client(db_session):
    from src.web.main import app

    def override_get_db():
        yield db_session

    app.dependency_overrides[get_db] = override_get_db
    yield TestClient(app, raise_server_exceptions=True)
    app.dependency_overrides.clear()


def _seed(db_session):
    for day, total in (("2026-12-03", 1), ("2026-12-05", 3)):
        db_session.add(DailySnapshot(
            date=day, nodes_total=total, net_onion=total * 10, created_at=NOW))
    db_session.commit()


class TestStatsSeries:
    def test_valid_metric_ascending_skips_missing_days(self, client, db_session):
        _seed(db_session)
        resp = client.get("/api/v1/stats/series?metric=nodes_total&days=90")
        assert resp.status_code == 200
        body = resp.json()
        assert body["metric"] == "nodes_total"
        assert body["days"] == 90
        assert body["points"] == [
            {"date": "2026-12-03", "value": 1},
            {"date": "2026-12-05", "value": 3},
        ]  # 2026-12-04 omitted: no interpolation

    def test_unknown_metric_400_lists_available(self, client, db_session):
        resp = client.get("/api/v1/stats/series?metric=foo")
        assert resp.status_code == 400
        detail = resp.json()["detail"]
        assert "nodes_total" in detail["available_metrics"]
        assert "net_onion" in detail["available_metrics"]

    def test_anonymous_access(self, client, db_session):
        _seed(db_session)
        # No X-API-Key header at all: aggregates are public per data-policy.
        resp = client.get("/api/v1/stats/series?metric=net_onion")
        assert resp.status_code == 200
        assert resp.json()["points"][0] == {"date": "2026-12-03", "value": 10}

    def test_days_cap(self, client, db_session):
        resp = client.get("/api/v1/stats/series?metric=nodes_total&days=1000")
        assert resp.status_code == 422  # strict validation: days <= 365

    def test_empty_table_returns_empty_points(self, client, db_session):
        resp = client.get("/api/v1/stats/series?metric=nodes_total")
        assert resp.status_code == 200
        assert resp.json()["points"] == []


# --- time-series-phase-2 -----------------------------------------------------

import json

from src.db.models import CVEEntry

NEW_PAYLOAD = {
    "version_dist": {"29.1": 3, "30.0": 2},
    "version_dist_by_net": {"ipv4": {"29.1": 2, "30.0": 1},
                            "ipv6": {"29.1": 1}, "onion": {"30.0": 1}},
    "asn_top10": {"AS-NEW": 3},
    "country_top10": {"DE": 2},
    "concentration_base": "reachable",
    "distro_dist": {"lnd-api-exposed": 2, "raspiblitz": 1},
    "client_dist": {"core": 4, "knots": 1},
}
OLD_PAYLOAD = {  # pre-phase-2: old concentration base, no by_net
    "version_dist": {"29.1": 5},
    "asn_top10": {"AS-OLD": 100},
    "country_top10": {"DE": 100},
}


def _seed_snapshots(db_session):
    db_session.add(DailySnapshot(date="2026-12-04", nodes_total=1,
                                 payload_json=json.dumps(OLD_PAYLOAD),
                                 created_at=NOW))
    db_session.add(DailySnapshot(date="2026-12-05", nodes_total=2,
                                 payload_json=json.dumps(NEW_PAYLOAD),
                                 created_at=NOW))
    db_session.commit()


def _seed_cve(db_session, source="both", affected='[{"end_exc": "30.0"}]'):
    db_session.add(CVEEntry(
        cve_id="CVE-2025-62861", source=source, severity="HIGH",
        published=datetime(2026, 11, 6), fetched_at=datetime(2026, 12, 3, 6, 0),
        fix_released=date(2025, 10, 10),
        affected_versions=affected,
        advisory_url="https://bitcoincore.org/en/2026/11/06/disclose-cve-2025-62861/",
    ))
    db_session.commit()


class TestStatsSeriesMaps:
    def test_valid_map_ascending(self, client, db_session):
        _seed_snapshots(db_session)
        resp = client.get("/api/v1/stats/series/maps?name=version_dist&days=30")
        assert resp.status_code == 200
        body = resp.json()
        assert body["name"] == "version_dist"
        assert body["points"] == [
            {"date": "2026-12-04", "values": {"29.1": 5}},
            {"date": "2026-12-05", "values": {"29.1": 3, "30.0": 2}},
        ]
        assert any("bitnod.es (ayeowch/bitnodes crawler)" in a
                   for a in body["attribution"])

    def test_client_dist_series_starts_with_the_key(self, client, db_session):
        """#132: days before the key existed are omitted, not zero."""
        _seed_snapshots(db_session)
        body = client.get("/api/v1/stats/series/maps?name=client_dist&days=30").json()
        assert body["points"] == [{"date": "2026-12-05", "values": {"core": 4, "knots": 1}}]
        assert client.get("/api/v1/stats/series/maps?name=client_dist&network=ipv4").status_code == 400

    def test_distro_dist_series_starts_with_the_key(self, client, db_session):
        """node-distro-fingerprint: older days are omitted; Shodan is credited."""
        _seed_snapshots(db_session)
        body = client.get("/api/v1/stats/series/maps?name=distro_dist&days=30").json()
        assert body["points"] == [
            {"date": "2026-12-05", "values": {"lnd-api-exposed": 2, "raspiblitz": 1}}]
        assert any("Shodan" in a for a in body["attribution"])

    def test_unknown_map_400_lists_available(self, client, db_session):
        resp = client.get("/api/v1/stats/series/maps?name=foo")
        assert resp.status_code == 400
        detail = resp.json()["detail"]
        assert "version_dist" in detail["available_maps"]

    def test_days_out_of_range_422(self, client, db_session):
        assert client.get("/api/v1/stats/series/maps?name=version_dist&days=0").status_code == 422
        assert client.get("/api/v1/stats/series/maps?name=version_dist&days=366").status_code == 422

    def test_invalid_network_422(self, client, db_session):
        resp = client.get("/api/v1/stats/series/maps?name=version_dist&network=mars")
        assert resp.status_code == 422

    def test_network_with_non_version_map_400(self, client, db_session):
        resp = client.get("/api/v1/stats/series/maps?name=asn_top10&network=onion")
        assert resp.status_code == 400

    def test_concentration_maps_omit_old_base_days(self, client, db_session):
        _seed_snapshots(db_session)
        resp = client.get("/api/v1/stats/series/maps?name=country_top10")
        assert resp.status_code == 200
        body = resp.json()
        assert body["points"] == [{"date": "2026-12-05", "values": {"DE": 2}}]
        assert any("MaxMind GeoLite2" in a for a in body["attribution"])

    def test_network_filter_omits_days_without_breakdown(self, client, db_session):
        _seed_snapshots(db_session)
        resp = client.get("/api/v1/stats/series/maps?name=version_dist&network=onion")
        assert resp.status_code == 200
        assert resp.json()["points"] == [
            {"date": "2026-12-05", "values": {"30.0": 1}}
        ]

    def test_anonymous_access(self, client, db_session):
        _seed_snapshots(db_session)
        resp = client.get("/api/v1/stats/series/maps?name=version_dist")
        assert resp.status_code == 200


class TestCveExposure:
    def test_advisory_cve_series(self, client, db_session):
        _seed_snapshots(db_session)
        _seed_cve(db_session)
        resp = client.get("/api/v1/stats/series/cve-exposure?cve=CVE-2025-62861")
        assert resp.status_code == 200
        body = resp.json()
        assert body["cve"] == "CVE-2025-62861"
        assert body["published"] == "2026-11-06T00:00:00"
        assert body["advisory_url"].endswith("disclose-cve-2025-62861/")
        assert body["fix_released"] == "2025-10-10"
        assert body["catalog_version"] == "2026-12-03T06:00:00"
        assert body["matchable"] is True
        assert body["warning"] is None
        # 29.1 affected (<30.0), 30.0 not; unknown-free dists
        assert body["points"][0] == {"date": "2026-12-04", "affected_pct": 100.0,
                                     "reachable_core": 5}
        assert body["points"][1] == {"date": "2026-12-05", "affected_pct": 60.0,
                                     "reachable_core": 5}

    def test_client_and_network_cannot_combine(self, client, db_session):
        """#134: the per-implementation split is over all networks only."""
        r = client.get("/api/v1/stats/series/cve-exposure?cve=CVE-2025-62861&client=core&network=ipv4")
        assert r.status_code == 400

    def test_unknown_client_422(self, client, db_session):
        r = client.get("/api/v1/stats/series/cve-exposure?cve=CVE-2025-62861&client=btcd")
        assert r.status_code == 422

    def test_unknown_cve_404(self, client, db_session):
        resp = client.get("/api/v1/stats/series/cve-exposure?cve=CVE-0000-00000")
        assert resp.status_code == 404

    def test_lowercase_id_normalized(self, client, db_session):
        _seed_cve(db_session)
        resp = client.get("/api/v1/stats/series/cve-exposure?cve=cve-2025-62861")
        assert resp.status_code == 200
        assert resp.json()["cve"] == "CVE-2025-62861"

    def test_synthetic_advisory_id_with_lowercase_hash(self, client, db_session):
        """BCADV ids end in a lower-case hash; any casing must find them."""
        _seed_snapshots(db_session)
        db_session.add(CVEEntry(
            cve_id="BCADV-20241008-f9553", source="bitcoincore", severity="MEDIUM",
            published=datetime(2024, 10, 8), fetched_at=datetime(2026, 12, 3, 6, 0),
            affected_versions='[{"end_exc": "30.0"}]',
        ))
        db_session.commit()
        for query in ("BCADV-20241008-f9553", "BCADV-20241008-F9553", "bcadv-20241008-f9553"):
            resp = client.get(f"/api/v1/stats/series/cve-exposure?cve={query}")
            assert resp.status_code == 200, query
            assert resp.json()["cve"] == "BCADV-20241008-f9553"
            assert resp.json()["points"]
        resp = client.get(
            "/api/v1/stats/series/cve-exposure?cve=BCADV-20241008-f9553&network=clearnet")
        assert resp.status_code == 200

    def test_nvd_only_gated_behind_flag(self, client, db_session):
        _seed_cve(db_session, source="nvd")
        assert client.get(
            "/api/v1/stats/series/cve-exposure?cve=CVE-2025-62861").status_code == 404
        resp = client.get(
            "/api/v1/stats/series/cve-exposure?cve=CVE-2025-62861&include_nvd_only=true")
        assert resp.status_code == 200
        assert resp.json()["warning"]

    def test_unmatchable_cve_empty_points(self, client, db_session):
        _seed_cve(db_session, affected="[]")
        resp = client.get("/api/v1/stats/series/cve-exposure?cve=CVE-2025-62861")
        assert resp.status_code == 200
        body = resp.json()
        assert body["matchable"] is False
        assert body["affected_ranges"] == []
        assert body["points"] == []

    def test_network_filter(self, client, db_session):
        _seed_snapshots(db_session)
        _seed_cve(db_session)
        resp = client.get(
            "/api/v1/stats/series/cve-exposure?cve=CVE-2025-62861&network=onion")
        assert resp.status_code == 200
        # onion only has 30.0 → not affected; 2026-12-04 has no breakdown
        assert resp.json()["points"] == [
            {"date": "2026-12-05", "affected_pct": 0.0, "reachable_core": 1}
        ]

    def test_days_out_of_range_422(self, client, db_session):
        assert client.get(
            "/api/v1/stats/series/cve-exposure?cve=CVE-2025-62861&days=366").status_code == 422

    def test_anonymous_access(self, client, db_session):
        _seed_cve(db_session)
        resp = client.get("/api/v1/stats/series/cve-exposure?cve=CVE-2025-62861")
        assert resp.status_code == 200

    def test_legacy_cpe_string_ranges_do_not_500(self, client, db_session):
        # Catalog rows cached before the structured format hold raw CPE 2.3
        # strings; the response model accepts both representations.
        _seed_cve(db_session, affected='["cpe:2.3:a:bitcoin:bitcoin:0.21.0:*"]')
        resp = client.get("/api/v1/stats/series/cve-exposure?cve=CVE-2025-62861")
        assert resp.status_code == 200
        body = resp.json()
        assert body["matchable"] is True
        assert body["affected_ranges"] == ["cpe:2.3:a:bitcoin:bitcoin:0.21.0:*"]


class TestSnapshotsExport:
    def test_anonymous_full_rows_with_attribution(self, client, db_session):
        _seed_snapshots(db_session)
        resp = client.get("/api/v1/stats/snapshots")
        assert resp.status_code == 200
        body = resp.json()
        assert [s["date"] for s in body["snapshots"]] == ["2026-12-04", "2026-12-05"]
        row = body["snapshots"][1]
        assert row["nodes_total"] == 2
        assert row["payload"]["version_dist_by_net"]["onion"] == {"30.0": 1}
        assert any("MaxMind GeoLite2" in a for a in body["attribution"])
        assert any("bitnod.es (ayeowch/bitnodes crawler)" in a
                   for a in body["attribution"])
        # node-distro-fingerprint: the payload carries Shodan-derived counts.
        assert any("Shodan" in a for a in body["attribution"])

    def test_cache_control_header(self, client, db_session):
        resp = client.get("/api/v1/stats/snapshots")
        assert resp.headers["Cache-Control"] == "public, max-age=3600"

    def test_days_out_of_range_422(self, client, db_session):
        assert client.get("/api/v1/stats/snapshots?days=366").status_code == 422
        assert client.get("/api/v1/stats/snapshots?days=0").status_code == 422
