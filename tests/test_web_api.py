"""
Integration tests for /api/v1/nodes, /api/v1/stats, /api/v1/scans.

Uses FastAPI TestClient with an in-memory SQLite database.
"""
import asyncio
import json
import os
import uuid
from datetime import datetime, timedelta, timezone
from unittest.mock import patch, AsyncMock, MagicMock

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

# Configure env before importing web modules
os.environ["WEB_API_KEY"] = "integration-test-key"
os.environ["DATABASE_URL"] = "sqlite://"  # in-memory

from src.db.models import Base, CVEEntry, Node, NodeVulnerability, ScanJob
from src.web.routers.nodes import get_db

# Re-assert after imports: src/__init__.py triggers scanner.py which calls
# load_dotenv(override=True), overwriting env vars set above if .env has them.
os.environ["WEB_API_KEY"] = "integration-test-key"
os.environ["DATABASE_URL"] = "sqlite://"

API_KEY = "integration-test-key"
ADMIN_API_KEY = "integration-admin-key"
HEADERS = {"X-API-Key": API_KEY}
ADMIN_HEADERS = {"X-API-Key": ADMIN_API_KEY}
RISK_HEADERS = {"X-API-Key": "risk-token"}


@pytest.fixture(autouse=True)
def _pin_api_key(monkeypatch):
    # Another module's import can re-run load_dotenv(override=True) and clobber
    # WEB_API_KEY before these tests run; pin it per test (as test_web_nostr does).
    monkeypatch.setenv("WEB_API_KEY", API_KEY)
    monkeypatch.setenv("ADMIN_API_KEY", ADMIN_API_KEY)


@pytest.fixture(scope="function")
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


@pytest.fixture(scope="function")
def db_session(db_engine):
    factory = sessionmaker(bind=db_engine)
    session = factory()
    yield session
    session.close()


@pytest.fixture(scope="function")
def client(db_session):
    """TestClient with the DB dependency overridden to use the test session."""
    from src.web.main import app

    def override_get_db():
        yield db_session

    app.dependency_overrides[get_db] = override_get_db
    yield TestClient(app, raise_server_exceptions=True)
    app.dependency_overrides.clear()


def _make_node(
    ip="1.2.3.4",
    port=8333,
    risk_level="LOW",
    version="0.21.0",
    has_exposed_rpc=False,
    last_seen=None,
    tags_json=None,
    hostname=None,
    is_example=False,
):
    return Node(
        ip=ip,
        port=port,
        version=version,
        risk_level=risk_level,
        is_vulnerable=False,
        has_exposed_rpc=has_exposed_rpc,
        is_example=is_example,
        first_seen=datetime.now(timezone.utc).replace(tzinfo=None),
        last_seen=last_seen or datetime.now(timezone.utc).replace(tzinfo=None),
        tags_json=tags_json,
        hostname=hostname,
    )


class TestNodesEndpoint:
    def test_returns_empty_list(self, client):
        r = client.get("/api/v1/nodes", headers=HEADERS)
        assert r.status_code == 200
        assert r.json() == []

    def test_returns_nodes(self, client, db_session):
        db_session.add(_make_node("1.1.1.1", risk_level="HIGH"))
        db_session.add(_make_node("2.2.2.2", risk_level="LOW"))
        db_session.commit()

        r = client.get("/api/v1/nodes", headers=HEADERS)
        assert r.status_code == 200
        assert len(r.json()) == 2

    def test_filter_by_risk_level(self, client, db_session, monkeypatch):
        monkeypatch.setenv("RISK_ACCESS_TOKENS", "risk-token")
        db_session.add(_make_node("1.1.1.1", risk_level="CRITICAL"))
        db_session.add(_make_node("2.2.2.2", risk_level="LOW"))
        db_session.commit()

        r = client.get("/api/v1/nodes?risk_level=CRITICAL", headers=RISK_HEADERS)
        assert r.status_code == 200
        data = r.json()
        assert len(data) == 1
        assert data[0]["risk_level"] == "CRITICAL"

    def test_accessible_without_api_key(self, client):
        r = client.get("/api/v1/nodes")
        assert r.status_code == 200

    def test_filter_by_exposed_true(self, client, db_session, monkeypatch):
        monkeypatch.setenv("RISK_ACCESS_TOKENS", "risk-token")
        db_session.add(_make_node("1.1.1.1", has_exposed_rpc=True))
        db_session.add(_make_node("2.2.2.2", has_exposed_rpc=False))
        db_session.commit()

        r = client.get("/api/v1/nodes?exposed=true", headers=RISK_HEADERS)
        assert r.status_code == 200
        data = r.json()
        assert len(data) == 1
        assert data[0]["ip"] == "1.1.1.1"

    def test_filter_by_exposed_false(self, client, db_session, monkeypatch):
        monkeypatch.setenv("RISK_ACCESS_TOKENS", "risk-token")
        db_session.add(_make_node("1.1.1.1", has_exposed_rpc=True))
        db_session.add(_make_node("2.2.2.2", has_exposed_rpc=False))
        db_session.commit()

        r = client.get("/api/v1/nodes?exposed=false", headers=RISK_HEADERS)
        assert r.status_code == 200
        data = r.json()
        assert len(data) == 1
        assert data[0]["ip"] == "2.2.2.2"

    def test_filter_by_ip(self, client, db_session):
        db_session.add(_make_node("9.9.9.9", port=8333))
        db_session.add(_make_node("10.10.10.10", port=8333))
        db_session.commit()

        r = client.get("/api/v1/nodes?ip=9.9.9.9", headers=HEADERS)
        assert r.status_code == 200
        data = r.json()
        assert len(data) == 1
        assert data[0]["ip"] == "9.9.9.9"

    def test_filter_by_port(self, client, db_session):
        db_session.add(_make_node("1.1.1.1", port=8333))
        db_session.add(_make_node("2.2.2.2", port=8332))
        db_session.commit()

        r = client.get("/api/v1/nodes?port=8332", headers=HEADERS)
        assert r.status_code == 200
        data = r.json()
        assert len(data) == 1
        assert data[0]["ip"] == "2.2.2.2"
        assert data[0]["port"] == 8332

    def test_filter_by_tor_true_matches_tag_or_onion(self, client, db_session):
        db_session.add(_make_node("1.1.1.1", tags_json='["tor","other"]'))
        db_session.add(_make_node("2.2.2.2", hostname="abc.onion"))
        db_session.add(_make_node("3.3.3.3"))
        db_session.commit()

        r = client.get("/api/v1/nodes?tor=true", headers=HEADERS)
        assert r.status_code == 200
        ips = sorted(n["ip"] for n in r.json())
        assert ips == ["1.1.1.1", "2.2.2.2"]

    def test_filter_by_tor_false_returns_400(self, client):
        r = client.get("/api/v1/nodes?tor=false", headers=HEADERS)
        assert r.status_code == 400

    def test_x_total_count_unfiltered(self, client, db_session):
        for i in range(3):
            db_session.add(_make_node(f"10.0.0.{i}"))
        db_session.commit()

        r = client.get("/api/v1/nodes?limit=2", headers=HEADERS)
        assert r.status_code == 200
        assert r.headers["X-Total-Count"] == "3"
        assert len(r.json()) == 2

    def test_x_total_count_filtered(self, client, db_session):
        db_session.add(_make_node("1.1.1.1", port=8333))
        db_session.add(_make_node("2.2.2.2", port=8333))
        db_session.add(_make_node("3.3.3.3", port=8332))
        db_session.commit()

        r = client.get("/api/v1/nodes?port=8333&limit=1", headers=HEADERS)
        assert r.status_code == 200
        assert r.headers["X-Total-Count"] == "2"
        assert len(r.json()) == 1

    def test_x_total_count_zero(self, client):
        r = client.get("/api/v1/nodes?country=Narnia", headers=HEADERS)
        assert r.status_code == 200
        assert r.headers["X-Total-Count"] == "0"
        assert r.json() == []

    def test_x_total_count_is_string_integer(self, client, db_session):
        db_session.add(_make_node("1.1.1.1"))
        db_session.commit()

        r = client.get("/api/v1/nodes", headers=HEADERS)
        assert r.headers["X-Total-Count"].isdigit()

    def test_response_includes_is_example_field(self, client, db_session):
        db_session.add(_make_node("1.1.1.1", is_example=False))
        db_session.add(_make_node("192.0.2.7", is_example=True))
        db_session.commit()

        r = client.get("/api/v1/nodes", headers=HEADERS)
        assert r.status_code == 200
        data = r.json()
        by_ip = {n["ip"]: n for n in data}
        assert by_ip["1.1.1.1"]["is_example"] is False
        assert by_ip["192.0.2.7"]["is_example"] is True

    def test_filter_is_example_false_excludes_examples(self, client, db_session):
        db_session.add(_make_node("1.1.1.1", is_example=False))
        db_session.add(_make_node("192.0.2.7", is_example=True))
        db_session.commit()

        r = client.get("/api/v1/nodes?is_example=false", headers=HEADERS)
        assert r.status_code == 200
        data = r.json()
        assert len(data) == 1
        assert data[0]["ip"] == "1.1.1.1"

    def test_filter_is_example_true_returns_only_examples(self, client, db_session):
        db_session.add(_make_node("1.1.1.1", is_example=False))
        db_session.add(_make_node("192.0.2.7", is_example=True))
        db_session.commit()

        r = client.get("/api/v1/nodes?is_example=true", headers=HEADERS)
        assert r.status_code == 200
        data = r.json()
        assert len(data) == 1
        assert data[0]["ip"] == "192.0.2.7"

    def test_filter_is_example_invalid_returns_422(self, client):
        r = client.get("/api/v1/nodes?is_example=maybe", headers=HEADERS)
        assert r.status_code == 422

    def test_filter_combines_risk_level_and_is_example(self, client, db_session, monkeypatch):
        monkeypatch.setenv("RISK_ACCESS_TOKENS", "risk-token")
        db_session.add(_make_node("1.1.1.1", risk_level="CRITICAL", is_example=False))
        db_session.add(_make_node("192.0.2.7", risk_level="CRITICAL", is_example=True))
        db_session.add(_make_node("2.2.2.2", risk_level="LOW", is_example=False))
        db_session.commit()

        r = client.get(
            "/api/v1/nodes?risk_level=CRITICAL&is_example=false",
            headers=RISK_HEADERS,
        )
        assert r.status_code == 200
        data = r.json()
        assert [n["ip"] for n in data] == ["1.1.1.1"]

    def test_sort_by_cve_count_desc(self, client, db_session, monkeypatch):
        monkeypatch.setenv("RISK_ACCESS_TOKENS", "risk-token")
        node_2cves = _make_node("1.1.1.1", risk_level="HIGH")
        node_1cve = _make_node("2.2.2.2", risk_level="MEDIUM")
        node_0cves = _make_node("3.3.3.3", risk_level="LOW")
        db_session.add_all([node_2cves, node_1cve, node_0cves])
        db_session.commit()
        db_session.add(NodeVulnerability(node_id=node_2cves.id, cve_id="CVE-2023-AAAA"))
        db_session.add(NodeVulnerability(node_id=node_2cves.id, cve_id="CVE-2023-BBBB"))
        db_session.add(NodeVulnerability(node_id=node_1cve.id, cve_id="CVE-2023-CCCC"))
        db_session.commit()

        r = client.get("/api/v1/nodes?sort_by=cve_count&sort_dir=desc", headers=RISK_HEADERS)
        assert r.status_code == 200
        data = r.json()
        assert [n["cve_count"] for n in data] == [2, 1, 0]

    def test_sort_by_cve_count_asc(self, client, db_session, monkeypatch):
        monkeypatch.setenv("RISK_ACCESS_TOKENS", "risk-token")
        node_2cves = _make_node("1.1.1.1", risk_level="HIGH")
        node_0cves = _make_node("3.3.3.3", risk_level="LOW")
        db_session.add_all([node_2cves, node_0cves])
        db_session.commit()
        db_session.add(NodeVulnerability(node_id=node_2cves.id, cve_id="CVE-2023-AAAA"))
        db_session.commit()

        r = client.get("/api/v1/nodes?sort_by=cve_count&sort_dir=asc", headers=RISK_HEADERS)
        assert r.status_code == 200
        data = r.json()
        assert [n["cve_count"] for n in data] == [0, 1]


class TestStatsEndpoint:
    def test_returns_zero_counts_for_empty_db(self, client):
        r = client.get("/api/v1/stats", headers=HEADERS)
        assert r.status_code == 200
        d = r.json()
        assert d["total_nodes"] == 0
        assert d["vulnerable_nodes_count"] == 0

    def test_counts_by_risk_level(self, client, db_session):
        db_session.add(_make_node("1.1.1.1", risk_level="CRITICAL"))
        db_session.add(_make_node("2.2.2.2", risk_level="CRITICAL"))
        db_session.add(_make_node("3.3.3.3", risk_level="HIGH"))
        db_session.commit()

        r = client.get("/api/v1/stats", headers=HEADERS)
        assert r.status_code == 200
        d = r.json()
        assert d["total_nodes"] == 3
        assert d["by_risk_level"].get("CRITICAL") == 2
        assert d["by_risk_level"].get("HIGH") == 1

    def test_requires_api_key(self, client):
        r = client.get("/api/v1/stats")
        assert r.status_code == 401

    def test_strip_token_counts(self, client, db_session):
        # 11 days ago: stale by the default 7-day threshold.
        old = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(days=11)
        # 1 fresh, exposed, LOW → EXPOSED, not OK (exposed disqualifies)
        db_session.add(_make_node("1.1.1.1", risk_level="LOW", has_exposed_rpc=True))
        # 1 stale, LOW, not exposed → STALE, not OK (last_seen too old)
        db_session.add(_make_node("2.2.2.2", risk_level="LOW", last_seen=old))
        # 1 fresh, LOW, .onion hostname → TOR + OK (no exposed, fresh)
        db_session.add(_make_node("3.3.3.3", risk_level="LOW", hostname="abc.onion"))
        # 1 fresh, MEDIUM, tor in tags → TOR, not OK (LOW required)
        db_session.add(_make_node("4.4.4.4", risk_level="MEDIUM", tags_json='["tor"]'))
        # 1 fresh, LOW, clean → OK
        db_session.add(_make_node("5.5.5.5", risk_level="LOW"))
        db_session.commit()

        r = client.get("/api/v1/stats", headers=HEADERS)
        assert r.status_code == 200
        d = r.json()
        assert d["total_nodes"] == 5
        assert d["exposed_count"] == 1
        assert d["stale_count"] == 1
        assert d["tor_count"] == 2
        assert d["ok_count"] == 2
        assert d["stale_threshold_days"] == 7

    def test_freshness_block(self, client, db_session):
        # Mirrors scripts/freshness_report.py via the shared collect_freshness().
        from src.db.models import IpReputation, Scan
        now = datetime.now(timezone.utc).replace(tzinfo=None)
        db_session.add(_make_node("1.1.1.1", risk_level="LOW"))
        db_session.add(_make_node(
            "2.2.2.2", risk_level="LOW", last_seen=now - timedelta(days=30)
        ))
        db_session.add(Scan(timestamp=now - timedelta(days=10), total_nodes=2,
                            status="completed"))
        db_session.add(CVEEntry(cve_id="CVE-2099-0001",
                                fetched_at=now - timedelta(hours=3)))
        db_session.add(IpReputation(ip="1.1.1.1",
                                    blocklists_checked_at=now - timedelta(hours=1)))
        db_session.commit()

        r = client.get("/api/v1/stats", headers=HEADERS)
        assert r.status_code == 200
        f = r.json()["freshness"]
        assert f["last_scan_at"] is not None
        assert f["nodes_total"] == 2
        assert f["nodes_fresh_7d"] == 1  # only the fresh node
        assert f["cve_catalog_at"] is not None
        assert f["ip_reputation_at"] is not None
        assert isinstance(f["geoip_dbs"], dict)
        assert isinstance(f["blocklist_cache"], dict)

    def test_freshness_block_empty_db(self, client):
        r = client.get("/api/v1/stats", headers=HEADERS)
        assert r.status_code == 200
        f = r.json()["freshness"]
        assert f["last_scan_at"] is None
        assert f["nodes_total"] == 0
        assert f["nodes_fresh_7d"] == 0
        assert f["cve_catalog_at"] is None
        assert f["ip_reputation_at"] is None


def _csrf_headers(client, base_headers=None):
    token = client.get("/api/v1/csrf-token").json()["csrfToken"]
    return {**(base_headers if base_headers is not None else ADMIN_HEADERS), "X-CSRF-Token": token}


class TestScansEndpoint:
    def test_trigger_scan_returns_202(self, client, db_session):
        headers = _csrf_headers(client)
        with patch("src.web.background.run_scan_job", new_callable=AsyncMock):
            r = client.post("/api/v1/scans", headers=headers)
        assert r.status_code == 202
        d = r.json()
        assert d["status"] == "pending"
        assert "job_id" in d

    def test_concurrent_scan_returns_409(self, client, db_session):
        # Insert an active job directly
        job = ScanJob(id=str(uuid.uuid4()), status="running", created_at=datetime.now(timezone.utc).replace(tzinfo=None))
        db_session.add(job)
        db_session.commit()

        headers = _csrf_headers(client)
        with patch("src.web.background.run_scan_job", new_callable=AsyncMock):
            r = client.post("/api/v1/scans", headers=headers)
        assert r.status_code == 409

    def test_get_job_status_found(self, client, db_session):
        job_id = str(uuid.uuid4())
        job = ScanJob(
            id=job_id,
            status="completed",
            started_at=datetime.now(timezone.utc).replace(tzinfo=None),
            finished_at=datetime.now(timezone.utc).replace(tzinfo=None),
            result_summary=json.dumps({"total_nodes": 5}),
            created_at=datetime.now(timezone.utc).replace(tzinfo=None),
        )
        db_session.add(job)
        db_session.commit()

        r = client.get(f"/api/v1/scans/{job_id}", headers=HEADERS)
        assert r.status_code == 200
        d = r.json()
        assert d["status"] == "completed"
        assert d["result_summary"]["total_nodes"] == 5

    def test_get_job_status_not_found(self, client):
        r = client.get(f"/api/v1/scans/{uuid.uuid4()}", headers=HEADERS)
        assert r.status_code == 404

    def test_get_job_status_reaps_stale_pending_job(self, client, db_session, monkeypatch):
        """Polling a job orphaned 'pending' (worker died before starting)
        returns 'failed' once it passes the staleness cutoff, not 'pending'
        forever."""
        monkeypatch.setenv("SCAN_JOB_STALE_PENDING_MINUTES", "30")
        job_id = str(uuid.uuid4())
        stale = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(hours=2)
        db_session.add(ScanJob(id=job_id, status="pending", created_at=stale))
        db_session.commit()

        r = client.get(f"/api/v1/scans/{job_id}", headers=HEADERS)
        assert r.status_code == 200
        d = r.json()
        assert d["status"] == "failed"
        assert "reaped" in d["result_summary"]["error"]

    def test_requires_api_key(self, client):
        r = client.post("/api/v1/scans")
        assert r.status_code == 401


class TestNodeGeoEndpoint:
    def _geo_node(self, db_session):
        node = Node(
            ip="8.8.8.8",
            port=8333,
            country_code="US",
            country_name="United States",
            city="Mountain View",
            latitude=37.386,
            longitude=-122.0838,
            asn="AS15169",
            asn_name="Google LLC",
            is_vulnerable=False,
            first_seen=datetime.now(timezone.utc).replace(tzinfo=None),
            last_seen=datetime.now(timezone.utc).replace(tzinfo=None),
        )
        db_session.add(node)
        db_session.commit()
        return node

    def test_returns_geo_for_known_node(self, client, db_session, monkeypatch):
        monkeypatch.setenv("RISK_ACCESS_TOKENS", "risk-token")
        node = self._geo_node(db_session)
        r = client.get(f"/api/v1/nodes/{node.id}/geo", headers=RISK_HEADERS)
        assert r.status_code == 200
        d = r.json()
        assert d["ip"] == "8.8.8.8"
        assert d["country_code"] == "US"
        assert d["city"] == "Mountain View"
        assert d["latitude"] == pytest.approx(37.386)
        assert d["asn"] == "AS15169"

    def test_precise_location_gated_without_risk_token(self, client, db_session, monkeypatch):
        monkeypatch.setenv("RISK_ACCESS_TOKENS", "risk-token")
        node = self._geo_node(db_session)
        r = client.get(f"/api/v1/nodes/{node.id}/geo", headers=HEADERS)
        assert r.status_code == 200
        d = r.json()
        assert d["country_code"] == "US" and d["asn"] == "AS15169"
        for field in ("city", "subdivision", "latitude", "longitude"):
            assert field not in d, field
        # Vary is a list (CORS may add Origin): X-API-Key must be one of them.
        vary = {v.strip().lower() for v in r.headers["Vary"].split(",")}
        assert "x-api-key" in vary

    def test_returns_404_for_unknown_node(self, client):
        r = client.get("/api/v1/nodes/99999/geo", headers=HEADERS)
        assert r.status_code == 404

    def test_accessible_without_api_key_returns_404(self, client, db_session):
        r = client.get("/api/v1/nodes/99999/geo")
        assert r.status_code == 404  # public endpoint, no such node


class TestNodeSortingAndFiltering:
    def _add_nodes(self, db_session):
        db_session.add(_make_node("1.1.1.1", risk_level="HIGH", version="0.20.0"))
        db_session.add(Node(
            ip="2.2.2.2", port=8333, risk_level="LOW", version="0.21.0",
            country_name="Germany", is_vulnerable=False,
            first_seen=datetime.now(timezone.utc).replace(tzinfo=None), last_seen=datetime.now(timezone.utc).replace(tzinfo=None),
        ))
        db_session.add(Node(
            ip="3.3.3.3", port=8333, risk_level="LOW", version="0.22.0",
            country_name="France", is_vulnerable=False,
            first_seen=datetime.now(timezone.utc).replace(tzinfo=None), last_seen=datetime.now(timezone.utc).replace(tzinfo=None),
        ))
        db_session.commit()

    def test_sort_by_ip_asc(self, client, db_session):
        self._add_nodes(db_session)
        r = client.get("/api/v1/nodes?sort_by=ip&sort_dir=asc", headers=HEADERS)
        assert r.status_code == 200
        ips = [n["ip"] for n in r.json()]
        assert ips == sorted(ips)

    def test_sort_by_last_seen_desc_default(self, client, db_session):
        self._add_nodes(db_session)
        r = client.get("/api/v1/nodes", headers=HEADERS)
        assert r.status_code == 200
        assert len(r.json()) == 3

    def test_invalid_sort_by_falls_back(self, client, db_session):
        self._add_nodes(db_session)
        r = client.get("/api/v1/nodes?sort_by=nonexistent", headers=HEADERS)
        assert r.status_code == 200
        assert len(r.json()) == 3

    def test_country_filter_returns_matching_nodes(self, client, db_session):
        self._add_nodes(db_session)
        r = client.get("/api/v1/nodes?country=Germany", headers=HEADERS)
        assert r.status_code == 200
        data = r.json()
        assert len(data) == 1
        assert data[0]["country_name"] == "Germany"

    def test_country_filter_case_insensitive(self, client, db_session):
        self._add_nodes(db_session)
        r = client.get("/api/v1/nodes?country=germany", headers=HEADERS)
        assert r.status_code == 200
        assert len(r.json()) == 1

    def test_country_and_risk_level_combined(self, client, db_session, monkeypatch):
        monkeypatch.setenv("RISK_ACCESS_TOKENS", "risk-token")
        self._add_nodes(db_session)
        r = client.get("/api/v1/nodes?country=Germany&risk_level=HIGH", headers=RISK_HEADERS)
        assert r.status_code == 200
        assert len(r.json()) == 0  # Germany node is LOW

    def test_country_no_match_returns_empty(self, client, db_session):
        self._add_nodes(db_session)
        r = client.get("/api/v1/nodes?country=Narnia", headers=HEADERS)
        assert r.status_code == 200
        assert r.json() == []


class TestCountriesEndpoint:
    def test_returns_sorted_countries(self, client, db_session):
        db_session.add(Node(
            ip="1.1.1.1", port=8333, country_name="Germany", is_vulnerable=False,
            first_seen=datetime.now(timezone.utc).replace(tzinfo=None), last_seen=datetime.now(timezone.utc).replace(tzinfo=None),
        ))
        db_session.add(Node(
            ip="2.2.2.2", port=8333, country_name="France", is_vulnerable=False,
            first_seen=datetime.now(timezone.utc).replace(tzinfo=None), last_seen=datetime.now(timezone.utc).replace(tzinfo=None),
        ))
        db_session.add(Node(
            ip="3.3.3.3", port=8333, country_name="Germany", is_vulnerable=False,
            first_seen=datetime.now(timezone.utc).replace(tzinfo=None), last_seen=datetime.now(timezone.utc).replace(tzinfo=None),
        ))
        db_session.commit()

        r = client.get("/api/v1/nodes/countries", headers=HEADERS)
        assert r.status_code == 200
        data = r.json()
        assert data == ["France", "Germany"]  # distinct, sorted

    def test_returns_empty_when_no_nodes(self, client):
        r = client.get("/api/v1/nodes/countries", headers=HEADERS)
        assert r.status_code == 200
        assert r.json() == []

    def test_accessible_without_api_key(self, client):
        r = client.get("/api/v1/nodes/countries")
        assert r.status_code == 200


class TestRootRedirect:
    def test_root_redirects_to_frontend_origin(self, client):
        r = client.get("/", follow_redirects=False)
        assert r.status_code == 302
        # FRONTEND_ORIGIN defaults to http://localhost:3000 when unset.
        assert r.headers["location"].startswith("http://localhost:3000")


class TestNodeDetailEndpoint:
    def _seed(self, db_session):
        node_a = _make_node("10.0.0.1", risk_level="HIGH")
        node_b = _make_node("10.0.0.2", risk_level="LOW")
        db_session.add_all([node_a, node_b])
        db_session.add(CVEEntry(
            cve_id="CVE-2023-AAAA",
            severity="CRITICAL",
            cvss_score=9.8,
            description="Critical bug",
            affected_versions="[]",
        ))
        db_session.add(CVEEntry(
            cve_id="CVE-2023-BBBB",
            severity="MEDIUM",
            cvss_score=5.5,
            affected_versions="[]",
        ))
        db_session.commit()
        return node_a, node_b

    def test_returns_node_with_cves(self, client, db_session, monkeypatch):
        monkeypatch.setenv("RISK_ACCESS_TOKENS", "risk-token")
        node_a, _ = self._seed(db_session)
        db_session.add(NodeVulnerability(node_id=node_a.id, cve_id="CVE-2023-AAAA"))
        db_session.add(NodeVulnerability(node_id=node_a.id, cve_id="CVE-2023-BBBB"))
        db_session.commit()

        r = client.get(f"/api/v1/nodes/{node_a.id}", headers=RISK_HEADERS)
        assert r.status_code == 200
        body = r.json()
        assert body["id"] == node_a.id
        assert body["cve_count"] == 2
        assert body["top_cve"]["cve_id"] == "CVE-2023-AAAA"
        cves = body["cves"]
        assert [c["cve_id"] for c in cves] == ["CVE-2023-AAAA", "CVE-2023-BBBB"]

    def test_returns_node_without_cves(self, client, db_session, monkeypatch):
        monkeypatch.setenv("RISK_ACCESS_TOKENS", "risk-token")
        _, node_b = self._seed(db_session)

        r = client.get(f"/api/v1/nodes/{node_b.id}", headers=RISK_HEADERS)
        assert r.status_code == 200
        body = r.json()
        assert body["cve_count"] == 0
        assert body["top_cve"] is None
        assert body["cves"] == []

    def test_404_when_unknown_node(self, client, db_session):
        r = client.get("/api/v1/nodes/9999", headers=HEADERS)
        assert r.status_code == 404

    def test_include_resolved(self, client, db_session, monkeypatch):
        monkeypatch.setenv("RISK_ACCESS_TOKENS", "risk-token")
        node_a, _ = self._seed(db_session)
        active = NodeVulnerability(node_id=node_a.id, cve_id="CVE-2023-AAAA")
        resolved = NodeVulnerability(
            node_id=node_a.id,
            cve_id="CVE-2023-BBBB",
            resolved_at=datetime.now(timezone.utc).replace(tzinfo=None),
        )
        db_session.add_all([active, resolved])
        db_session.commit()

        r = client.get(f"/api/v1/nodes/{node_a.id}", headers=RISK_HEADERS)
        assert r.status_code == 200
        assert r.json()["cve_count"] == 1
        assert len(r.json()["cves"]) == 1

        r = client.get(
            f"/api/v1/nodes/{node_a.id}?include_resolved=true",
            headers=RISK_HEADERS,
        )
        body = r.json()
        assert body["cve_count"] == 1
        cves = body["cves"]
        assert len(cves) == 2
        assert cves[0]["resolved_at"] is None
        assert cves[1]["resolved_at"] is not None


class TestNodesListCVESummary:
    def test_list_includes_cve_count_and_top_cve(self, client, db_session, monkeypatch):
        monkeypatch.setenv("RISK_ACCESS_TOKENS", "risk-token")
        node_a = _make_node("10.0.0.1", risk_level="HIGH")
        node_b = _make_node("10.0.0.2", risk_level="LOW")
        db_session.add_all([node_a, node_b])
        db_session.add(CVEEntry(
            cve_id="CVE-X1", severity="HIGH", cvss_score=7.0, affected_versions="[]",
        ))
        db_session.add(CVEEntry(
            cve_id="CVE-X2", severity="CRITICAL", cvss_score=9.5, affected_versions="[]",
        ))
        db_session.commit()
        db_session.add(NodeVulnerability(node_id=node_a.id, cve_id="CVE-X1"))
        db_session.add(NodeVulnerability(node_id=node_a.id, cve_id="CVE-X2"))
        db_session.commit()

        r = client.get("/api/v1/nodes", headers=RISK_HEADERS)
        assert r.status_code == 200
        items = {n["ip"]: n for n in r.json()}
        assert items["10.0.0.1"]["cve_count"] == 2
        assert items["10.0.0.1"]["top_cve"]["cve_id"] == "CVE-X2"
        assert items["10.0.0.2"]["cve_count"] == 0
        assert items["10.0.0.2"]["top_cve"] is None


class TestVulnerabilitiesAffectedNodes:
    def test_returns_affected_nodes(self, client, db_session, monkeypatch):
        monkeypatch.setenv("RISK_ACCESS_TOKENS", "risk-token")
        node = _make_node("10.0.0.5", risk_level="HIGH")
        db_session.add(node)
        db_session.add(CVEEntry(
            cve_id="CVE-FOO", severity="HIGH", affected_versions="[]",
        ))
        db_session.commit()
        db_session.add(NodeVulnerability(node_id=node.id, cve_id="CVE-FOO"))
        db_session.commit()

        r = client.get("/api/v1/vulnerabilities/CVE-FOO/nodes", headers=RISK_HEADERS)
        assert r.status_code == 200
        body = r.json()
        assert body["cve_id"] == "CVE-FOO"
        assert body["total"] == 1
        assert body["nodes"][0]["ip"] == "10.0.0.5"

    def test_401_without_risk_token(self, client, db_session, monkeypatch):
        monkeypatch.delenv("RISK_ACCESS_TOKENS", raising=False)
        r = client.get("/api/v1/vulnerabilities/CVE-FOO/nodes", headers=HEADERS)
        assert r.status_code == 401

    def test_404_for_unknown_cve(self, client, db_session, monkeypatch):
        monkeypatch.setenv("RISK_ACCESS_TOKENS", "risk-token")
        r = client.get("/api/v1/vulnerabilities/CVE-NOPE/nodes", headers=RISK_HEADERS)
        assert r.status_code == 404


class TestVulnerabilitiesCatalog:
    def test_catalog_includes_affected_node_count(self, client, db_session):
        node_a = _make_node("10.1.0.1")
        node_b = _make_node("10.1.0.2")
        db_session.add_all([node_a, node_b])
        db_session.add(CVEEntry(cve_id="CVE-LINKED", severity="HIGH", affected_versions="[]"))
        db_session.add(CVEEntry(cve_id="CVE-UNLINKED", severity="LOW", affected_versions="[]"))
        db_session.commit()
        db_session.add(NodeVulnerability(node_id=node_a.id, cve_id="CVE-LINKED"))
        db_session.add(NodeVulnerability(node_id=node_b.id, cve_id="CVE-LINKED"))
        db_session.commit()

        r = client.get("/api/v1/vulnerabilities", headers=HEADERS)
        assert r.status_code == 200
        items = {i["cve_id"]: i for i in r.json()["items"]}
        assert items["CVE-LINKED"]["affected_node_count"] == 2
        assert items["CVE-UNLINKED"]["affected_node_count"] == 0
        # `source` lets clients match the cve-exposure advisories-only policy.
        assert items["CVE-LINKED"]["source"] == "nvd"

    def test_catalog_exposes_advisory_url(self, client, db_session):
        """Advisory-sourced CVEs may not exist in NVD: clients need the
        advisory_url to link somewhere with content."""
        db_session.add(CVEEntry(
            cve_id="CVE-ADV", severity="HIGH", affected_versions="[]",
            source="bitcoincore",
            advisory_url="https://bitcoincore.org/en/2026/11/10/disclose-cve-adv/",
        ))
        db_session.commit()
        r = client.get("/api/v1/vulnerabilities", headers=HEADERS)
        assert r.status_code == 200
        items = {i["cve_id"]: i for i in r.json()["items"]}
        assert items["CVE-ADV"]["advisory_url"] == \
            "https://bitcoincore.org/en/2026/11/10/disclose-cve-adv/"


class TestNodeDetailReputation:
    """Per-IP reputation is gated: present only with a risk token."""

    @pytest.fixture(autouse=True)
    def _risk_tokens(self, monkeypatch):
        monkeypatch.setenv("RISK_ACCESS_TOKENS", "risk-token")

    def test_reputation_null_when_never_enriched(self, client, db_session):
        node = _make_node(ip="10.1.1.1")
        db_session.add(node)
        db_session.commit()
        r = client.get(f"/api/v1/nodes/{node.id}", headers=RISK_HEADERS)
        assert r.status_code == 200
        assert r.json()["reputation"] is None
        assert r.json()["ip"] == "10.1.1.1"

    def test_reputation_omitted_without_risk_token(self, client, db_session, monkeypatch):
        from src.db.models import IpReputation
        monkeypatch.delenv("RISK_ACCESS_TOKENS", raising=False)
        node = _make_node(ip="10.1.1.4")
        db_session.add(node)
        db_session.add(IpReputation(
            ip="10.1.1.4",
            abuse_confidence_score=82,
            blocklists_json=json.dumps(["feodo"]),
        ))
        db_session.commit()
        r = client.get(f"/api/v1/nodes/{node.id}", headers=HEADERS)
        assert r.status_code == 200
        assert "reputation" not in r.json()

    def test_reputation_populated_and_shared_across_ports(self, client, db_session):
        from src.db.models import IpReputation
        a = _make_node(ip="10.1.1.2", port=8333)
        b = _make_node(ip="10.1.1.2", port=8332)
        db_session.add_all([a, b])
        db_session.add(IpReputation(
            ip="10.1.1.2",
            abuse_confidence_score=82,
            abuse_total_reports=41,
            blocklists_json=json.dumps(["feodo"]),
            sources_json=json.dumps({
                "abuseipdb": {"status": "ok", "data": {"isp": "secret-ish"}},
                "blocklists": {"status": "ok"},
            }),
            reputation_enriched_at=datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(days=10),
        ))
        db_session.commit()
        for node in (a, b):
            rep = client.get(f"/api/v1/nodes/{node.id}", headers=RISK_HEADERS).json()["reputation"]
            assert rep["abuse_confidence_score"] == 82
            assert rep["blocklists"] == ["feodo"]
            assert rep["stale"] is True
            assert rep["sources"] == {"abuseipdb": "ok", "blocklists": "ok"}
            assert "data" not in json.dumps(rep)

    def test_list_endpoint_has_no_reputation(self, client, db_session):
        db_session.add(_make_node(ip="10.1.1.3"))
        db_session.commit()
        rows = client.get("/api/v1/nodes", headers=RISK_HEADERS).json()
        assert "reputation" not in rows[0]


class TestEnrichmentEndpoint:
    def test_trigger_returns_202_with_job_type(self, client):
        headers = _csrf_headers(client)
        with patch("src.web.background.run_enrichment_job", new_callable=AsyncMock) as run:
            r = client.post("/api/v1/enrichment/run", headers=headers, json={"limit": 10})
        assert r.status_code == 202
        assert r.json()["job_type"] == "enrichment"
        assert run.await_args.args[1:] == (10, None)

    def test_default_body(self, client):
        headers = _csrf_headers(client)
        with patch("src.web.background.run_enrichment_job", new_callable=AsyncMock) as run:
            r = client.post("/api/v1/enrichment/run", headers=headers)
        assert r.status_code == 202
        assert run.await_args.args[1:] == (100, None)

    def test_requires_csrf(self, client, db_session):
        r = client.post("/api/v1/enrichment/run", headers=ADMIN_HEADERS)
        assert r.status_code == 403
        assert db_session.query(ScanJob).count() == 0

    def test_409_when_enrichment_active(self, client, db_session):
        db_session.add(ScanJob(id=str(uuid.uuid4()), job_type="enrichment", status="running",
                               created_at=datetime.now(timezone.utc).replace(tzinfo=None)))
        db_session.commit()
        headers = _csrf_headers(client)
        with patch("src.web.background.run_enrichment_job", new_callable=AsyncMock):
            r = client.post("/api/v1/enrichment/run", headers=headers)
        assert r.status_code == 409

    @pytest.mark.parametrize("body", [{"limit": 5000}, {"limit": 0}, {"source": "greynoise"}])
    def test_invalid_body_422(self, client, body):
        headers = _csrf_headers(client)
        r = client.post("/api/v1/enrichment/run", headers=headers, json=body)
        assert r.status_code == 422

    def test_running_enrichment_does_not_block_scan(self, client, db_session):
        db_session.add(ScanJob(id=str(uuid.uuid4()), job_type="enrichment", status="running",
                               created_at=datetime.now(timezone.utc).replace(tzinfo=None)))
        db_session.commit()
        headers = _csrf_headers(client)
        with patch("src.web.background.run_scan_job", new_callable=AsyncMock):
            r = client.post("/api/v1/scans", headers=headers)
        assert r.status_code == 202
        assert r.json()["job_type"] == "scan"

    def test_job_status_exposes_job_type(self, client, db_session):
        job_id = str(uuid.uuid4())
        db_session.add(ScanJob(id=job_id, job_type="enrichment", status="completed",
                               created_at=datetime.now(timezone.utc).replace(tzinfo=None)))
        db_session.commit()
        r = client.get(f"/api/v1/scans/{job_id}", headers=HEADERS)
        assert r.json()["job_type"] == "enrichment"


class TestNodeBlocklistFilters:
    """Reputation filters are gated: they require a risk token (401 without)."""

    @pytest.fixture(autouse=True)
    def _risk_tokens(self, monkeypatch):
        monkeypatch.setenv("RISK_ACCESS_TOKENS", "risk-token")

    def _seed(self, db_session):
        from src.db.models import IpReputation
        db_session.add_all([
            _make_node(ip="10.2.0.1", port=8333),
            _make_node(ip="10.2.0.1", port=8332),  # same IP, second port
            _make_node(ip="10.2.0.2"),
            _make_node(ip="10.2.0.3"),
            _make_node(ip="10.2.0.4"),  # never enriched
        ])
        db_session.add_all([
            IpReputation(ip="10.2.0.1", blocklists_json=json.dumps(["firehol_level1", "spamhaus_drop"])),
            IpReputation(ip="10.2.0.2", blocklists_json=json.dumps(["tor_exit"])),
            IpReputation(ip="10.2.0.3", blocklists_json="[]"),
        ])
        db_session.commit()

    def _ips(self, r):
        return sorted({n["ip"] for n in r.json()})

    def test_filters_401_without_risk_token(self, client, monkeypatch):
        monkeypatch.delenv("RISK_ACCESS_TOKENS", raising=False)
        for query in ("blocklisted=true", "blocklist=spamhaus_drop", "abuse_min=75", "reported=true"):
            assert client.get(f"/api/v1/nodes?{query}", headers=HEADERS).status_code == 401
            assert client.get(f"/api/v1/nodes?{query}").status_code == 401

    def test_blocklisted_true(self, client, db_session):
        self._seed(db_session)
        r = client.get("/api/v1/nodes?blocklisted=true", headers=RISK_HEADERS)
        assert r.status_code == 200
        assert self._ips(r) == ["10.2.0.1", "10.2.0.2"]
        assert r.headers["X-Total-Count"] == "3"  # both ports of 10.2.0.1

    def test_blocklist_by_id(self, client, db_session):
        self._seed(db_session)
        r = client.get("/api/v1/nodes?blocklist=spamhaus_drop", headers=RISK_HEADERS)
        assert self._ips(r) == ["10.2.0.1"]
        r = client.get("/api/v1/nodes?blocklist=tor_exit", headers=RISK_HEADERS)
        assert self._ips(r) == ["10.2.0.2"]
        r = client.get("/api/v1/nodes?blocklist=feodo", headers=RISK_HEADERS)
        assert r.json() == []

    def test_unknown_blocklist_422(self, client, db_session):
        r = client.get("/api/v1/nodes?blocklist=%25", headers=RISK_HEADERS)
        assert r.status_code == 422

    def test_blocklisted_false_400(self, client):
        r = client.get("/api/v1/nodes?blocklisted=false", headers=RISK_HEADERS)
        assert r.status_code == 400

    def test_combines_with_other_filters(self, client, db_session):
        self._seed(db_session)
        r = client.get("/api/v1/nodes?blocklisted=true&port=8332", headers=RISK_HEADERS)
        assert [(n["ip"], n["port"]) for n in r.json()] == [("10.2.0.1", 8332)]


class TestNodeAbuseFilters:
    @pytest.fixture(autouse=True)
    def _risk_tokens(self, monkeypatch):
        monkeypatch.setenv("RISK_ACCESS_TOKENS", "risk-token")

    def _seed(self, db_session):
        from src.db.models import IpReputation
        db_session.add_all([
            _make_node(ip="10.3.0.1"),
            _make_node(ip="10.3.0.2"),
            _make_node(ip="10.3.0.3"),
            _make_node(ip="10.3.0.4"),  # never checked by AbuseIPDB
        ])
        db_session.add_all([
            IpReputation(ip="10.3.0.1", abuse_confidence_score=90, abuse_total_reports=40),
            IpReputation(ip="10.3.0.2", abuse_confidence_score=30, abuse_total_reports=2),
            IpReputation(ip="10.3.0.3", abuse_confidence_score=0, abuse_total_reports=0),
        ])
        db_session.commit()

    def _ips(self, r):
        return sorted(n["ip"] for n in r.json())

    def test_abuse_min(self, client, db_session):
        self._seed(db_session)
        assert self._ips(client.get("/api/v1/nodes?abuse_min=75", headers=RISK_HEADERS)) == ["10.3.0.1"]
        assert self._ips(client.get("/api/v1/nodes?abuse_min=25", headers=RISK_HEADERS)) == ["10.3.0.1", "10.3.0.2"]
        r = client.get("/api/v1/nodes?abuse_min=0", headers=RISK_HEADERS)
        assert self._ips(r) == ["10.3.0.1", "10.3.0.2", "10.3.0.3"]  # unchecked IP excluded

    def test_abuse_min_out_of_range(self, client):
        assert client.get("/api/v1/nodes?abuse_min=101", headers=RISK_HEADERS).status_code == 422

    def test_reported(self, client, db_session):
        self._seed(db_session)
        r = client.get("/api/v1/nodes?reported=true", headers=RISK_HEADERS)
        assert self._ips(r) == ["10.3.0.1", "10.3.0.2"]
        assert r.headers["X-Total-Count"] == "2"

    def test_reported_false_400(self, client):
        assert client.get("/api/v1/nodes?reported=false", headers=RISK_HEADERS).status_code == 400

    def test_ip_exact_match_returns_all_ports(self, client, db_session):
        db_session.add_all([_make_node(ip="10.3.1.1", port=8333), _make_node(ip="10.3.1.1", port=8332),
                            _make_node(ip="10.3.1.10")])
        db_session.commit()
        r = client.get("/api/v1/nodes?ip=10.3.1.1", headers=HEADERS)
        assert sorted(n["port"] for n in r.json()) == [8332, 8333]


class TestJobAdmissionRace:
    @pytest.mark.parametrize("path,runner", [
        ("/api/v1/enrichment/run", "run_enrichment_job"),
        ("/api/v1/scans", "run_scan_job"),
        ("/api/v1/enrich-geo", "run_geo_enrichment_job"),
    ])
    def test_db_guard_returns_409_when_check_is_raced(self, client, db_session, path, runner):
        # Simulate the race: an active job exists but the pre-check missed it.
        job_type = "scan" if path == "/api/v1/scans" else "enrichment"
        db_session.add(ScanJob(id=str(uuid.uuid4()), job_type=job_type, status="pending",
                               created_at=datetime.now(timezone.utc).replace(tzinfo=None)))
        db_session.commit()
        headers = _csrf_headers(client)
        with patch("src.db.repositories.scan_job_repository.ScanJobRepository.get_active_job",
                   return_value=None), \
             patch(f"src.web.background.{runner}", new_callable=AsyncMock) as run:
            r = client.post(path, headers=headers)
        assert r.status_code == 409
        run.assert_not_called()
        assert db_session.query(ScanJob).filter_by(job_type=job_type).count() == 1


class TestTrendsEndpoint:
    def test_returns_buckets_and_summary(self, client, db_session):
        db_session.add(_make_node("1.1.1.1", risk_level="CRITICAL"))
        node = _make_node("2.2.2.2", risk_level="HIGH")
        node.is_vulnerable = True
        db_session.add(node)
        db_session.commit()

        r = client.get("/api/v1/trends?days=30&granularity=day", headers=HEADERS)
        assert r.status_code == 200
        d = r.json()
        assert d["granularity"] == "day"
        assert d["days"] == 30
        assert d["summary"]["total_nodes"] == 2
        assert d["summary"]["total_vulnerable"] == 1
        today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
        assert d["data"][today] == {"total": 2, "vulnerable": 1, "critical": 1, "high": 1}

    def test_defaults(self, client, db_session):
        db_session.add(_make_node("1.1.1.1"))
        db_session.commit()
        r = client.get("/api/v1/trends", headers=HEADERS)
        assert r.status_code == 200
        assert r.json()["granularity"] == "day"

    def test_week_and_month_granularity(self, client, db_session):
        db_session.add(_make_node("1.1.1.1"))
        db_session.commit()
        for gran, fmt in (("week", "%Y-W%W"), ("month", "%Y-%m")):
            r = client.get(f"/api/v1/trends?granularity={gran}", headers=HEADERS)
            assert r.status_code == 200
            assert datetime.now(timezone.utc).strftime(fmt) in r.json()["data"]

    def test_old_nodes_outside_window_excluded(self, client, db_session):
        old = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(days=60)
        db_session.add(_make_node("1.1.1.1", last_seen=old))
        db_session.commit()
        r = client.get("/api/v1/trends?days=30", headers=HEADERS)
        assert r.status_code == 200
        assert r.json()["summary"]["total_nodes"] == 0

    def test_requires_api_key(self, client):
        r = client.get("/api/v1/trends")
        assert r.status_code == 401

    def test_invalid_granularity_returns_422(self, client):
        r = client.get("/api/v1/trends?granularity=hourly", headers=HEADERS)
        assert r.status_code == 422

    def test_invalid_days_returns_422(self, client):
        assert client.get("/api/v1/trends?days=0", headers=HEADERS).status_code == 422
        assert client.get("/api/v1/trends?days=abc", headers=HEADERS).status_code == 422


class TestCreditsEndpoint:
    def _write_log(self, tmp_path, entries):
        log_file = tmp_path / "credit_usage.json"
        log_file.write_text(json.dumps(entries))
        return log_file

    def test_returns_local_usage(self, client, tmp_path, monkeypatch):
        now = datetime.now()
        entries = [
            {"timestamp": now.isoformat(), "query_credits_used": 5,
             "scan_credits_used": 2, "scan_type": "quick", "notes": ""},
            {"timestamp": now.isoformat(), "query_credits_used": 3,
             "scan_credits_used": 0, "scan_type": "full", "notes": ""},
        ]
        monkeypatch.setenv("CREDIT_USAGE_LOG", str(self._write_log(tmp_path, entries)))

        r = client.get("/api/v1/credits", headers=HEADERS)
        assert r.status_code == 200
        d = r.json()
        assert d["source"] == "local"
        assert d["tracked_entries"] == 2
        assert d["today"]["query_credits_used"] == 8
        assert d["today"]["scan_credits_used"] == 2
        assert d["month"]["query_credits_used"] == 8
        assert d["month"]["total_scans"] == 2
        assert d["month"]["scan_type_breakdown"] == {"quick": 1, "full": 1}
        # Default plan limit 100, remaining derived locally (no Shodan call)
        assert d["query_credits"]["remaining"] == 92
        assert d["query_credits"]["limit"] == 100
        assert d["scan_credits"]["remaining"] == 98
        assert d["last_entry_at"] == entries[-1]["timestamp"]

    def test_missing_log_returns_zeros(self, client, tmp_path, monkeypatch):
        monkeypatch.setenv("CREDIT_USAGE_LOG", str(tmp_path / "nonexistent.json"))
        r = client.get("/api/v1/credits", headers=HEADERS)
        assert r.status_code == 200
        d = r.json()
        assert d["tracked_entries"] == 0
        assert d["today"]["query_credits_used"] == 0
        assert d["query_credits"]["remaining"] == 100
        assert d["last_entry_at"] is None

    def test_requires_api_key(self, client):
        r = client.get("/api/v1/credits")
        assert r.status_code == 401


class TestExportEndpoint:
    """Export dumps per-IP exploitability data, so it requires a risk token."""

    @pytest.fixture(autouse=True)
    def _risk_tokens(self, monkeypatch):
        monkeypatch.setenv("RISK_ACCESS_TOKENS", "risk-token")

    def test_export_shape_matches_cli(self, client, db_session):
        db_session.add(_make_node("9.9.9.9", risk_level="LOW"))
        db_session.commit()

        r = client.get("/api/v1/export", headers=RISK_HEADERS)
        assert r.status_code == 200
        assert "attachment" in r.headers.get("content-disposition", "")
        d = r.json()
        assert set(d.keys()) == {"export_date", "period", "summary", "nodes", "scans"}
        assert set(d["period"].keys()) == {"start", "end"}
        assert d["summary"] == {"total_nodes": 1, "total_scans": 0}
        node = d["nodes"][0]
        assert set(node.keys()) == {
            "ip", "port", "country_code", "country_name", "city", "asn", "asn_name",
            "version", "risk_level", "is_vulnerable", "has_exposed_rpc",
            "first_seen", "last_seen",
        }
        assert node["ip"] == "9.9.9.9"

    def test_days_param_limits_window(self, client, db_session):
        old = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(days=60)
        db_session.add(_make_node("9.9.9.9", last_seen=old))
        db_session.commit()
        r = client.get("/api/v1/export?days=30", headers=RISK_HEADERS)
        assert r.json()["summary"]["total_nodes"] == 0

    def test_401_without_any_key(self, client):
        r = client.get("/api/v1/export")
        assert r.status_code == 401

    def test_401_with_web_api_key_only(self, client):
        # WEB_API_KEY is embedded in the public dashboard bundle; it must not
        # be enough to dump the DB.
        r = client.get("/api/v1/export", headers=HEADERS)
        assert r.status_code == 401


class TestImportEndpoint:
    def _dump(self, *ips):
        return {
            "export_date": datetime.now(timezone.utc).isoformat(),
            "period": {"start": "2026-01-01", "end": "2026-01-02"},
            "summary": {"total_nodes": len(ips), "total_scans": 0},
            "nodes": [
                {"ip": ip, "port": 8333, "country_name": "Germany",
                 "asn_name": "Example Corp", "version": "/Satoshi:30.0.0/"}
                for ip in ips
            ],
            "scans": [],
        }

    def test_imports_export_shaped_dump(self, client, db_session):
        r = client.post("/api/v1/import", headers=_csrf_headers(client),
                        json=self._dump("8.8.8.8", "8.8.4.4"))
        assert r.status_code == 200
        d = r.json()
        assert d == {"imported": 2, "updated": 0, "skipped": 0, "errors": 0}
        # Export-shape field names (country_name/asn_name) are honoured.
        from src.db.repositories import NodeRepository
        node = NodeRepository(db_session).find_by_ip_port("8.8.8.8", 8333)
        assert node.country_name == "Germany"
        assert node.asn_name == "Example Corp"

    def test_reimport_updates_existing(self, client, db_session):
        headers = _csrf_headers(client)
        client.post("/api/v1/import", headers=headers, json=self._dump("8.8.8.8"))
        r = client.post("/api/v1/import", headers=headers, json=self._dump("8.8.8.8"))
        assert r.status_code == 200
        assert r.json()["updated"] == 1
        assert r.json()["imported"] == 0

    def test_records_provenance_scan_row(self, client, db_session):
        from src.db.models import Scan
        client.post("/api/v1/import", headers=_csrf_headers(client), json=self._dump("8.8.8.8"))
        scans = db_session.query(Scan).all()
        assert len(scans) == 1
        assert scans[0].queries_executed == "json-import:api-import"
        assert scans[0].status == "completed"

    def test_bare_list_body_accepted(self, client, db_session):
        r = client.post("/api/v1/import", headers=_csrf_headers(client),
                        json=[{"ip": "7.7.7.7", "port": 8333}])
        assert r.status_code == 200
        assert r.json()["imported"] == 1

    def test_scalar_body_returns_400(self, client):
        r = client.post("/api/v1/import", headers=_csrf_headers(client), json=42)
        assert r.status_code == 400

    def test_requires_api_key(self, client):
        r = client.post("/api/v1/import", json=self._dump("8.8.8.8"))
        assert r.status_code == 401

    def test_requires_csrf(self, client, db_session):
        r = client.post("/api/v1/import", headers=ADMIN_HEADERS, json=self._dump("8.8.8.8"))
        assert r.status_code == 403
        assert db_session.query(Node).count() == 0


class TestStatsPeriodStats:
    def test_period_stats_fields_present(self, client, db_session):
        node = _make_node("1.1.1.1", risk_level="CRITICAL", has_exposed_rpc=True)
        node.asn = "AS12345"
        db_session.add(node)
        db_session.commit()

        r = client.get("/api/v1/stats", headers=HEADERS)
        assert r.status_code == 200
        ps = r.json()["period_stats"]
        assert ps["days"] == 30
        assert ps["total_nodes"] == 1
        assert ps["critical_nodes"] == 1
        assert ps["exposed_rpc"] == 1
        assert ps["new_nodes"] == 1
        assert ps["top_asns"] == [{"asn": "AS12345", "count": 1}]
        for field in ("period", "vulnerable_nodes", "dev_versions", "unique_countries",
                      "vulnerability_rate", "exposed_rpc_rate", "dev_version_rate"):
            assert field in ps

    def test_period_stats_zero_on_empty_db(self, client):
        r = client.get("/api/v1/stats", headers=HEADERS)
        assert r.status_code == 200
        ps = r.json()["period_stats"]
        assert ps["total_nodes"] == 0
        assert ps["top_asns"] == []

    def test_days_param(self, client, db_session):
        old = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(days=60)
        db_session.add(_make_node("1.1.1.1", last_seen=old))
        db_session.commit()
        r = client.get("/api/v1/stats?days=90", headers=HEADERS)
        assert r.json()["period_stats"]["total_nodes"] == 1
        r = client.get("/api/v1/stats?days=30", headers=HEADERS)
        assert r.json()["period_stats"]["total_nodes"] == 0

    def test_invalid_days_returns_422(self, client):
        assert client.get("/api/v1/stats?days=0", headers=HEADERS).status_code == 422


class TestEnrichGeoEndpoint:
    def test_trigger_returns_202_with_job_id(self, client):
        headers = _csrf_headers(client)
        with patch("src.web.background.run_geo_enrichment_job", new_callable=AsyncMock) as run:
            r = client.post("/api/v1/enrich-geo", headers=headers)
        assert r.status_code == 202
        d = r.json()
        assert d["status"] == "pending"
        assert d["job_type"] == "enrichment"
        assert "job_id" in d
        run.assert_awaited_once()

    def test_409_when_enrichment_job_active(self, client, db_session):
        # Shared single-flight with /enrichment/run: any active 'enrichment'
        # job (reputation or geo) blocks a new geo run.
        db_session.add(ScanJob(id=str(uuid.uuid4()), job_type="enrichment", status="running",
                               created_at=datetime.now(timezone.utc).replace(tzinfo=None)))
        db_session.commit()
        headers = _csrf_headers(client)
        with patch("src.web.background.run_geo_enrichment_job", new_callable=AsyncMock):
            r = client.post("/api/v1/enrich-geo", headers=headers)
        assert r.status_code == 409

    def test_running_scan_does_not_block_geo_enrichment(self, client, db_session):
        db_session.add(ScanJob(id=str(uuid.uuid4()), job_type="scan", status="running",
                               created_at=datetime.now(timezone.utc).replace(tzinfo=None)))
        db_session.commit()
        headers = _csrf_headers(client)
        with patch("src.web.background.run_geo_enrichment_job", new_callable=AsyncMock):
            r = client.post("/api/v1/enrich-geo", headers=headers)
        assert r.status_code == 202

    def test_requires_api_key(self, client):
        r = client.post("/api/v1/enrich-geo")
        assert r.status_code == 401

    def test_requires_csrf(self, client, db_session):
        r = client.post("/api/v1/enrich-geo", headers=ADMIN_HEADERS)
        assert r.status_code == 403
        assert db_session.query(ScanJob).count() == 0


class TestAdminAuthEnforcement:
    """All four mutating admin routes must require ADMIN_API_KEY and fail closed."""

    ROUTES = [
        ("/api/v1/import", [{"ip": "198.51.100.1", "port": 8333, "version": "27.0.0"}], 200, None),
        ("/api/v1/scans", None, 202, "run_scan_job"),
        ("/api/v1/enrichment/run", {"limit": 1, "source": "abuseipdb"}, 202, "run_enrichment_job"),
        ("/api/v1/enrich-geo", None, 202, "run_geo_enrichment_job"),
    ]

    def _post(self, client, path, headers, body, runner):
        kwargs = {"headers": headers}
        if body is not None:
            kwargs["json"] = body
        if runner:
            with patch(f"src.web.background.{runner}", new_callable=AsyncMock) as mock_run:
                resp = client.post(path, **kwargs)
            return resp, mock_run
        return client.post(path, **kwargs), None

    @pytest.mark.parametrize("path,body,expected_ok,runner", ROUTES)
    def test_web_api_key_rejected_with_401(self, client, db_session, path, body, expected_ok, runner):
        headers = _csrf_headers(client, base_headers=HEADERS)
        r, mock_run = self._post(client, path, headers, body, runner)
        assert r.status_code == 401
        assert db_session.query(Node).count() == 0
        assert db_session.query(ScanJob).count() == 0
        if mock_run is not None:
            mock_run.assert_not_called()

    @pytest.mark.parametrize("path,body,expected_ok,runner", ROUTES)
    def test_risk_token_rejected_with_401(self, client, db_session, monkeypatch, path, body, expected_ok, runner):
        monkeypatch.setenv("RISK_ACCESS_TOKENS", "risk-token")
        headers = _csrf_headers(client, base_headers=RISK_HEADERS)
        r, mock_run = self._post(client, path, headers, body, runner)
        assert r.status_code == 401
        assert db_session.query(Node).count() == 0
        assert db_session.query(ScanJob).count() == 0
        if mock_run is not None:
            mock_run.assert_not_called()

    @pytest.mark.parametrize("path,body,expected_ok,runner", ROUTES)
    def test_unset_admin_key_fails_closed(self, client, db_session, monkeypatch, path, body, expected_ok, runner):
        monkeypatch.delenv("ADMIN_API_KEY", raising=False)
        headers = _csrf_headers(client, base_headers=HEADERS)
        r, mock_run = self._post(client, path, headers, body, runner)
        assert r.status_code == 503
        assert db_session.query(Node).count() == 0
        assert db_session.query(ScanJob).count() == 0
        if mock_run is not None:
            mock_run.assert_not_called()

    @pytest.mark.parametrize("path,body,expected_ok,runner", ROUTES)
    def test_empty_admin_key_fails_closed(self, client, db_session, monkeypatch, path, body, expected_ok, runner):
        monkeypatch.setenv("ADMIN_API_KEY", "")
        headers = _csrf_headers(client, base_headers=HEADERS)
        r, mock_run = self._post(client, path, headers, body, runner)
        assert r.status_code == 503
        assert db_session.query(Node).count() == 0
        assert db_session.query(ScanJob).count() == 0
        if mock_run is not None:
            mock_run.assert_not_called()

    @pytest.mark.parametrize("path,body,expected_ok,runner", ROUTES)
    def test_valid_admin_key_accepted(self, client, db_session, path, body, expected_ok, runner):
        headers = _csrf_headers(client, base_headers=ADMIN_HEADERS)
        r, mock_run = self._post(client, path, headers, body, runner)
        assert r.status_code == expected_ok
        if mock_run is not None:
            mock_run.assert_awaited_once()


class TestEnrichmentRunValidSource:
    def test_known_source_accepted_and_forwarded(self, client):
        headers = _csrf_headers(client)
        with patch("src.web.background.run_enrichment_job", new_callable=AsyncMock) as run:
            r = client.post("/api/v1/enrichment/run", headers=headers, json={"source": "blocklists"})
        assert r.status_code == 202
        assert run.await_args.args[1:] == (100, "blocklists")


class TestCreditsEndpointConfig:
    def test_invalid_plan_limit_env_falls_back_to_100(self, client, tmp_path, monkeypatch):
        monkeypatch.setenv("SHODAN_PLAN_LIMIT", "not-a-number")
        monkeypatch.setenv("CREDIT_USAGE_LOG", str(tmp_path / "missing.json"))
        r = client.get("/api/v1/credits", headers=HEADERS)
        assert r.status_code == 200
        d = r.json()
        assert d["plan_limit"] == 100
        assert d["query_credits"]["limit"] == 100

    def test_custom_plan_limit_env(self, client, tmp_path, monkeypatch):
        monkeypatch.setenv("SHODAN_PLAN_LIMIT", "250")
        monkeypatch.setenv("CREDIT_USAGE_LOG", str(tmp_path / "missing.json"))
        r = client.get("/api/v1/credits", headers=HEADERS)
        assert r.status_code == 200
        d = r.json()
        assert d["plan_limit"] == 250
        assert d["query_credits"]["remaining"] == 250

    def test_default_relative_log_path_resolves(self, client, monkeypatch):
        # Without CREDIT_USAGE_LOG the default relative path is resolved
        # against the project root (repo ships output/logs/credit_usage.json,
        # so only structural assertions are safe here).
        monkeypatch.delenv("CREDIT_USAGE_LOG", raising=False)
        r = client.get("/api/v1/credits", headers=HEADERS)
        assert r.status_code == 200
        d = r.json()
        assert d["source"] == "local"
        assert isinstance(d["tracked_entries"], int)


class TestImportBodyShapes:
    def test_single_node_object_body(self, client, db_session):
        r = client.post("/api/v1/import", headers=_csrf_headers(client),
                        json={"ip": "6.6.6.6", "port": 8333})
        assert r.status_code == 200
        assert r.json()["imported"] == 1

    def test_arbitrary_key_mapping_body(self, client, db_session):
        r = client.post("/api/v1/import", headers=_csrf_headers(client),
                        json={"a": {"ip": "6.6.6.7"}, "b": {"ip": "6.6.6.8"}})
        assert r.status_code == 200
        assert r.json()["imported"] == 2


# ---------------------------------------------------------------------------
# Background job executor (src/web/background.py) — the coroutines are driven
# directly with asyncio.run against the same in-memory SQLite engine, with
# get_session_factory patched to the test session factory.
# ---------------------------------------------------------------------------

def _patch_session_factory(monkeypatch, db_engine):
    factory = sessionmaker(bind=db_engine)
    monkeypatch.setattr("src.web.background.get_session_factory", lambda: factory)
    return factory


def _make_fake_geoip(records, available=True):
    from src.geoip import GeoIPService

    class FakeGeoIPService(GeoIPService):
        def __init__(self, db_dir=None):
            super().__init__(db_dir=db_dir)
            self._availability = available

        def _init_readers(self):
            self._initialized = True
            self._available = self._availability

        def lookup(self, ip):
            record = records.get(ip)
            if isinstance(record, Exception):
                raise record
            return record

        def close(self):
            self._available = False
            self._initialized = False

    return FakeGeoIPService


def _full_geo_record():
    from src.geoip import GeoRecord
    return GeoRecord(
        country_code="DE", country_name="Germany", city="Berlin",
        subdivision="Bavaria", latitude=48.1, longitude=11.6,
        asn="AS123", asn_name="MaxMind Org",
    )


def _empty_geo_record():
    from src.geoip import GeoRecord
    return GeoRecord(
        country_code=None, country_name=None, city=None, subdivision=None,
        latitude=None, longitude=None, asn=None, asn_name=None,
    )


def _add_job(db_session, job_type):
    job = ScanJob(id=str(uuid.uuid4()), job_type=job_type, status="pending",
                  created_at=datetime.now(timezone.utc).replace(tzinfo=None))
    db_session.add(job)
    db_session.commit()
    return job.id


def _fetch_job(factory, job_id):
    session = factory()
    try:
        return session.get(ScanJob, job_id)
    finally:
        session.close()


class TestBackgroundGeoEnrichmentJob:
    def test_happy_path_gap_filling_precedence_and_status(self, db_engine, db_session, monkeypatch):
        from src.web.background import run_geo_enrichment_job

        # A: no geo at all → fully filled from MaxMind
        node_a = _make_node("10.0.0.1")
        # B: Shodan-provided values present → preserved; MaxMind-only fields set
        node_b = _make_node("10.0.0.2")
        node_b.country_code = "US"
        node_b.country_name = "United States"
        node_b.city = "New York"
        node_b.asn = "AS1"
        node_b.asn_name = "Shodan Org"
        # C: lookup returns None → no_match
        node_c = _make_node("10.0.0.3")
        # D: lookup returns an all-empty record → nothing to change → skipped
        node_d = _make_node("10.0.0.4")
        db_session.add_all([node_a, node_b, node_c, node_d])
        job_id = _add_job(db_session, "enrichment")

        records = {
            "10.0.0.1": _full_geo_record(),
            "10.0.0.2": _full_geo_record(),
            "10.0.0.4": _empty_geo_record(),
        }
        monkeypatch.setattr("src.geoip.GeoIPService", _make_fake_geoip(records))
        factory = _patch_session_factory(monkeypatch, db_engine)

        asyncio.run(run_geo_enrichment_job(job_id))

        job = _fetch_job(factory, job_id)
        assert job.status == "completed"
        assert job.started_at is not None
        assert job.finished_at is not None
        summary = json.loads(job.result_summary)
        assert summary == {"kind": "geo", "total": 4, "updated": 2, "skipped": 1, "no_match": 1}

        session = factory()
        try:
            a = session.query(Node).filter_by(ip="10.0.0.1").one()
            assert a.country_code == "DE"
            assert a.city == "Berlin"
            assert a.asn == "AS123"
            assert a.subdivision == "Bavaria"
            assert a.latitude == pytest.approx(48.1)
            assert a.longitude == pytest.approx(11.6)
            assert a.geo_country_code == "DE"
            assert a.geo_country_name == "Germany"

            b = session.query(Node).filter_by(ip="10.0.0.2").one()
            # Shodan-provided values win
            assert b.country_code == "US"
            assert b.country_name == "United States"
            assert b.city == "New York"
            assert b.asn == "AS1"
            assert b.asn_name == "Shodan Org"
            # MaxMind-only fields are always set
            assert b.subdivision == "Bavaria"
            assert b.latitude == pytest.approx(48.1)
            assert b.geo_country_code == "DE"
        finally:
            session.close()

    def test_missing_mmdb_fails_job_fast(self, db_engine, db_session, monkeypatch):
        from src.web.background import run_geo_enrichment_job

        db_session.add(_make_node("10.0.1.1"))
        job_id = _add_job(db_session, "enrichment")

        monkeypatch.setattr("src.geoip.GeoIPService", _make_fake_geoip({}, available=False))
        factory = _patch_session_factory(monkeypatch, db_engine)

        asyncio.run(run_geo_enrichment_job(job_id))

        job = _fetch_job(factory, job_id)
        assert job.status == "failed"
        assert "MaxMind" in json.loads(job.result_summary)["error"]

    def test_lookup_exception_marks_job_failed(self, db_engine, db_session, monkeypatch):
        from src.web.background import run_geo_enrichment_job

        db_session.add(_make_node("10.0.2.1"))
        job_id = _add_job(db_session, "enrichment")

        records = {"10.0.2.1": RuntimeError("lookup exploded")}
        monkeypatch.setattr("src.geoip.GeoIPService", _make_fake_geoip(records))
        factory = _patch_session_factory(monkeypatch, db_engine)

        asyncio.run(run_geo_enrichment_job(job_id))

        job = _fetch_job(factory, job_id)
        assert job.status == "failed"
        assert "lookup exploded" in json.loads(job.result_summary)["error"]

    def test_no_session_factory_leaves_job_pending(self, db_session, monkeypatch, caplog):
        from src.web.background import run_geo_enrichment_job

        job_id = _add_job(db_session, "enrichment")
        monkeypatch.setattr("src.web.background.get_session_factory", lambda: None)

        asyncio.run(run_geo_enrichment_job(job_id))

        db_session.expire_all()
        assert db_session.get(ScanJob, job_id).status == "pending"

    def test_progress_callback_invoked_per_batch(self, db_session):
        from src.db.geo_enrichment import enrich_nodes_geo

        db_session.add(_make_node("10.0.5.1"))
        db_session.commit()

        calls = []
        fake_geoip = _make_fake_geoip({"10.0.5.1": _full_geo_record()})()
        result = enrich_nodes_geo(
            db_session, fake_geoip, progress=lambda done, total: calls.append((done, total))
        )

        assert result == {"total": 1, "updated": 1, "skipped": 0, "no_match": 0}
        assert calls == [(1, 1)]


class TestBackgroundScanJob:
    def test_run_scan_job_maps_statistics_into_summary(self, db_engine, db_session, monkeypatch):
        from src.web.background import run_scan_job

        scanner = MagicMock()
        scanner.generate_statistics.return_value = {
            "total_results": 5,
            "risk_distribution": {"CRITICAL": 1, "HIGH": 2, "MEDIUM": 1},
            "vulnerable_nodes": 3,
        }
        create = MagicMock(return_value=scanner)
        monkeypatch.setattr("src.db.scanner_integration.create_db_scanner", create)
        factory = _patch_session_factory(monkeypatch, db_engine)
        job_id = _add_job(db_session, "scan")

        asyncio.run(run_scan_job(job_id))

        create.assert_called_once_with(use_optimized=False)
        scanner.run_full_scan.assert_called_once_with()

        job = _fetch_job(factory, job_id)
        assert job.status == "completed"
        assert json.loads(job.result_summary) == {
            "total_nodes": 5, "critical": 1, "high": 2, "medium": 1, "low": 0, "vulnerable": 3,
        }

    def test_run_scan_job_failure_marks_failed(self, db_engine, db_session, monkeypatch):
        from src.web.background import run_scan_job

        scanner = MagicMock()
        scanner.run_full_scan.side_effect = RuntimeError("shodan down")
        monkeypatch.setattr("src.db.scanner_integration.create_db_scanner", MagicMock(return_value=scanner))
        factory = _patch_session_factory(monkeypatch, db_engine)
        job_id = _add_job(db_session, "scan")

        asyncio.run(run_scan_job(job_id))

        job = _fetch_job(factory, job_id)
        assert job.status == "failed"
        assert "shodan down" in json.loads(job.result_summary)["error"]


class TestBackgroundEnrichmentJob:
    def test_run_enrichment_job_commits_stats(self, db_engine, db_session, monkeypatch):
        from src.web.background import run_enrichment_job

        stats = {"candidates": 2, "ips_processed": 2, "sources": {"blocklists": {"ok": 2, "error": 0, "unavailable": False}}}
        run = MagicMock(return_value=stats)
        monkeypatch.setattr("src.enrichers.service.run_enrichment", run)
        factory = _patch_session_factory(monkeypatch, db_engine)
        job_id = _add_job(db_session, "enrichment")

        asyncio.run(run_enrichment_job(job_id, 10, "blocklists"))

        assert run.call_args.kwargs == {"limit": 10, "source": "blocklists"}
        job = _fetch_job(factory, job_id)
        assert job.status == "completed"
        assert json.loads(job.result_summary) == stats

    def test_run_enrichment_job_error_marks_failed(self, db_engine, db_session, monkeypatch):
        from src.web.background import run_enrichment_job

        run = MagicMock(side_effect=ValueError("quota exhausted"))
        monkeypatch.setattr("src.enrichers.service.run_enrichment", run)
        factory = _patch_session_factory(monkeypatch, db_engine)
        job_id = _add_job(db_session, "enrichment")

        asyncio.run(run_enrichment_job(job_id, 10))

        job = _fetch_job(factory, job_id)
        assert job.status == "failed"
        assert "quota exhausted" in json.loads(job.result_summary)["error"]


class TestUpdateJobStatus:
    def test_no_factory_returns_silently(self, monkeypatch):
        from src.web.background import _update_job_status

        monkeypatch.setattr("src.web.background.get_session_factory", lambda: None)
        _update_job_status("nonexistent", "running", None)  # must not raise

    def test_unknown_job_is_a_noop(self, db_engine, monkeypatch):
        from src.web.background import _update_job_status

        _patch_session_factory(monkeypatch, db_engine)
        _update_job_status("nonexistent", "running", None)  # must not raise

    def test_commit_failure_rolls_back_and_raises(self, monkeypatch):
        from src.web.background import _update_job_status

        session = MagicMock()
        session.get.return_value = MagicMock(status="pending")  # a "job"
        session.execute.return_value.rowcount = 1  # conditional UPDATE matched
        session.commit.side_effect = RuntimeError("db gone")
        monkeypatch.setattr("src.web.background.get_session_factory", lambda: lambda: session)

        with pytest.raises(RuntimeError, match="db gone"):
            _update_job_status("job-1", "running", None)
        session.rollback.assert_called_once_with()
        session.close.assert_called_once_with()


class TestRiskClassificationGating:
    """Gated risk classification on /nodes (openspec add-risk-classification)."""

    RISK_HEADERS = {"X-API-Key": "risk-token"}

    def _seed(self, db_session):
        from src.db.models import IpReputation
        n_ir = _make_node("10.9.0.1")
        n_ir.geo_country_code = "IR"
        n_clean = _make_node("10.9.0.2")
        n_clean.geo_country_code = "US"
        db_session.add_all([n_ir, n_clean])
        db_session.add(IpReputation(
            ip="10.9.0.1",
            abuse_confidence_score=80,
            abuse_total_reports=5,
            blocklists_json=json.dumps(["firehol_level1"]),
            reputation_enriched_at=datetime.now(timezone.utc).replace(tzinfo=None),
        ))
        db_session.commit()
        return n_ir, n_clean

    def test_no_risk_fields_without_token(self, client, db_session, monkeypatch):
        monkeypatch.delenv("RISK_ACCESS_TOKENS", raising=False)
        self._seed(db_session)
        r = client.get("/api/v1/nodes", headers=HEADERS)
        assert r.status_code == 200
        for node in r.json():
            assert "risk_flags" not in node
            assert "risk_score" not in node

    def test_risk_fields_with_token(self, client, db_session, monkeypatch):
        monkeypatch.setenv("RISK_ACCESS_TOKENS", "risk-token")
        self._seed(db_session)
        r = client.get("/api/v1/nodes", headers=self.RISK_HEADERS)
        assert r.status_code == 200
        data = {n["ip"]: n for n in r.json()}

        ir = data["10.9.0.1"]
        flags = {f["name"] for f in ir["risk_flags"]}
        assert {"high_risk_jurisdiction", "blocklisted", "abuse_reported"} <= flags
        confidences = {f["name"]: f["confidence"] for f in ir["risk_flags"]}
        assert confidences["abuse_reported"] == "medium"
        assert confidences["high_risk_jurisdiction"] == "high"
        # jurisdiction 25 + blocklisted 40 + abuse 80→20 = 85
        assert ir["risk_score"] == 85
        assert ir["risk_updated_at"]

        us = data["10.9.0.2"]
        assert us["risk_score"] == 0
        assert us["risk_flags"] == []

    def test_risk_filters_401_without_token(self, client, monkeypatch):
        monkeypatch.delenv("RISK_ACCESS_TOKENS", raising=False)
        assert client.get("/api/v1/nodes?risk_flag=blocklisted", headers=HEADERS).status_code == 401
        assert client.get("/api/v1/nodes?risk_min=60", headers=HEADERS).status_code == 401

    def test_risk_flag_filter(self, client, db_session, monkeypatch):
        monkeypatch.setenv("RISK_ACCESS_TOKENS", "risk-token")
        self._seed(db_session)
        r = client.get(
            "/api/v1/nodes?risk_flag=high_risk_jurisdiction",
            headers=self.RISK_HEADERS,
        )
        assert r.status_code == 200
        assert [n["ip"] for n in r.json()] == ["10.9.0.1"]

    def test_risk_min_filter(self, client, db_session, monkeypatch):
        monkeypatch.setenv("RISK_ACCESS_TOKENS", "risk-token")
        self._seed(db_session)
        r = client.get("/api/v1/nodes?risk_min=60", headers=self.RISK_HEADERS)
        assert r.status_code == 200
        assert [n["ip"] for n in r.json()] == ["10.9.0.1"]
        assert r.headers["X-Total-Count"] == "1"

    def test_unknown_flag_422(self, client, monkeypatch):
        monkeypatch.setenv("RISK_ACCESS_TOKENS", "risk-token")
        r = client.get("/api/v1/nodes?risk_flag=darkmarket", headers=self.RISK_HEADERS)
        assert r.status_code == 422

    def test_revoked_token_loses_risk(self, client, db_session, monkeypatch):
        monkeypatch.setenv("RISK_ACCESS_TOKENS", "other-token")
        self._seed(db_session)
        r = client.get("/api/v1/nodes", headers=self.RISK_HEADERS)
        assert r.status_code == 200
        for node in r.json():
            assert "risk_flags" not in node

    def test_detail_gated(self, client, db_session, monkeypatch):
        monkeypatch.setenv("RISK_ACCESS_TOKENS", "risk-token")
        n_ir, _ = self._seed(db_session)
        r = client.get(f"/api/v1/nodes/{n_ir.id}", headers=self.RISK_HEADERS)
        assert r.status_code == 200
        assert r.json()["risk_score"] == 85

        monkeypatch.delenv("RISK_ACCESS_TOKENS", raising=False)
        r2 = client.get(f"/api/v1/nodes/{n_ir.id}", headers=self.RISK_HEADERS)
        assert "risk_score" not in r2.json()


    def test_non_ascii_key_returns_false_no_typeerror(self, monkeypatch):
        """compare_digest must not raise on non-ASCII headers (review fix)."""
        from src.web.auth import is_risk_token
        monkeypatch.setenv("RISK_ACCESS_TOKENS", "risk-token")
        assert is_risk_token("kéy-é") is False

    def test_tor_filter_requires_exact_tag(self, client, db_session, monkeypatch):
        """'monitor' must not match risk_flag=tor (review fix)."""
        monkeypatch.setenv("RISK_ACCESS_TOKENS", "risk-token")
        db_session.add(_make_node("10.8.0.1", tags_json='["monitor"]'))
        db_session.add(_make_node("10.8.0.2", tags_json='["tor"]'))
        db_session.commit()
        r = client.get("/api/v1/nodes?risk_flag=tor", headers=self.RISK_HEADERS)
        assert [n["ip"] for n in r.json()] == ["10.8.0.2"]

    def test_jurisdiction_filter_matches_lowercase(self, client, db_session, monkeypatch):
        """A lowercase geo_country_code still matches (review fix)."""
        monkeypatch.setenv("RISK_ACCESS_TOKENS", "risk-token")
        n = _make_node("10.8.0.3")
        n.geo_country_code = "ir"
        db_session.add(n)
        db_session.commit()
        r = client.get(
            "/api/v1/nodes?risk_flag=high_risk_jurisdiction",
            headers=self.RISK_HEADERS,
        )
        assert [n["ip"] for n in r.json()] == ["10.8.0.3"]

    def test_blocklists_null_excluded(self, client, db_session, monkeypatch):
        """A blocklists_json of 'null' raises no flag and passes no filter (review fix)."""
        from src.db.models import IpReputation
        monkeypatch.setenv("RISK_ACCESS_TOKENS", "risk-token")
        db_session.add(_make_node("10.8.0.4"))
        db_session.add(IpReputation(ip="10.8.0.4", blocklists_json="null"))
        db_session.commit()
        r = client.get("/api/v1/nodes?risk_flag=blocklisted", headers=self.RISK_HEADERS)
        assert r.json() == []


class TestExploitabilityGating:
    """Per-IP exploitability (has_exposed_rpc, cve_count, top_cve, cves) is
    omitted without a RISK_ACCESS_TOKENS key, and gated params fail loudly."""

    def _seed(self, db_session):
        node = _make_node("10.7.0.1", has_exposed_rpc=True)
        db_session.add(node)
        db_session.add(CVEEntry(
            cve_id="CVE-G1", severity="HIGH", cvss_score=7.5, affected_versions="[]",
        ))
        db_session.commit()
        db_session.add(NodeVulnerability(node_id=node.id, cve_id="CVE-G1"))
        db_session.commit()
        return node

    def test_public_list_omits_exploitability_fields(self, client, db_session, monkeypatch):
        monkeypatch.delenv("RISK_ACCESS_TOKENS", raising=False)
        self._seed(db_session)
        r = client.get("/api/v1/nodes", headers=HEADERS)
        assert r.status_code == 200
        for node in r.json():
            assert "has_exposed_rpc" not in node
            assert "cve_count" not in node
            assert "top_cve" not in node

    def test_token_list_includes_exploitability_fields(self, client, db_session, monkeypatch):
        monkeypatch.setenv("RISK_ACCESS_TOKENS", "risk-token")
        self._seed(db_session)
        r = client.get("/api/v1/nodes", headers=RISK_HEADERS)
        assert r.status_code == 200
        node = r.json()[0]
        assert node["has_exposed_rpc"] is True
        assert node["cve_count"] == 1
        assert node["top_cve"]["cve_id"] == "CVE-G1"

    def test_exposed_filter_401_without_token(self, client, monkeypatch):
        monkeypatch.delenv("RISK_ACCESS_TOKENS", raising=False)
        assert client.get("/api/v1/nodes?exposed=true", headers=HEADERS).status_code == 401
        assert client.get("/api/v1/nodes?exposed=false").status_code == 401

    def test_cve_count_sort_401_without_token(self, client, monkeypatch):
        monkeypatch.delenv("RISK_ACCESS_TOKENS", raising=False)
        assert client.get("/api/v1/nodes?sort_by=cve_count", headers=HEADERS).status_code == 401

    def test_revoked_token_loses_exploitability(self, client, db_session, monkeypatch):
        monkeypatch.setenv("RISK_ACCESS_TOKENS", "other-token")
        self._seed(db_session)
        r = client.get("/api/v1/nodes", headers=RISK_HEADERS)
        assert r.status_code == 200
        for node in r.json():
            assert "cve_count" not in node

    def test_public_detail_omits_cves_and_exploitability(self, client, db_session, monkeypatch):
        monkeypatch.delenv("RISK_ACCESS_TOKENS", raising=False)
        node = self._seed(db_session)
        r = client.get(f"/api/v1/nodes/{node.id}", headers=HEADERS)
        assert r.status_code == 200
        body = r.json()
        assert "cves" not in body
        assert "has_exposed_rpc" not in body
        assert "cve_count" not in body
        assert "top_cve" not in body
        # include_resolved has no effect without a token
        r2 = client.get(
            f"/api/v1/nodes/{node.id}?include_resolved=true", headers=HEADERS,
        )
        assert "cves" not in r2.json()

    def test_token_detail_includes_cves(self, client, db_session, monkeypatch):
        monkeypatch.setenv("RISK_ACCESS_TOKENS", "risk-token")
        node = self._seed(db_session)
        r = client.get(f"/api/v1/nodes/{node.id}", headers=RISK_HEADERS)
        body = r.json()
        assert body["has_exposed_rpc"] is True
        assert body["cve_count"] == 1
        assert [c["cve_id"] for c in body["cves"]] == ["CVE-G1"]


class TestShodanFieldGating:
    """Shodan per-IP enrichment (open_ports, vulns, cpe, banner, os_info, isp,
    org) is omitted without a RISK_ACCESS_TOKENS key; tags/hostname stay public
    (they carry the Tor signal)."""

    GATED_FIELDS = ("open_ports", "vulns", "cpe", "banner", "os_info", "isp", "org")

    def _seed(self, db_session):
        node = _make_node("10.6.0.1", tags_json='["tor"]', hostname="example.onion")
        node.banner = "Bitcoin ABC"
        node.os_info = "Linux"
        node.isp = "Example ISP"
        node.org = "Example Org"
        node.open_ports_json = json.dumps([
            {"port": 8333},
            {"port": 443, "http_title": "RaspiBlitz No WebUI",
             "tls_subject_o": "lnd autogenerated cert"},
        ])
        node.vulns_json = json.dumps(["CVE-2023-0001"])
        node.cpe_json = json.dumps(["cpe:/a:bitcoin:bitcoin_core"])
        db_session.add(node)
        db_session.commit()
        return node

    def test_public_list_omits_shodan_fields(self, client, db_session, monkeypatch):
        monkeypatch.delenv("RISK_ACCESS_TOKENS", raising=False)
        self._seed(db_session)
        r = client.get("/api/v1/nodes", headers=HEADERS)
        assert r.status_code == 200
        node = r.json()[0]
        for field in self.GATED_FIELDS:
            assert field not in node
        assert node["tags"] == ["tor"]
        assert node["hostname"] == "example.onion"

    def test_token_list_includes_shodan_fields(self, client, db_session, monkeypatch):
        monkeypatch.setenv("RISK_ACCESS_TOKENS", "risk-token")
        self._seed(db_session)
        r = client.get("/api/v1/nodes", headers=RISK_HEADERS)
        assert r.status_code == 200
        node = r.json()[0]
        assert node["open_ports"][0] == {"port": 8333}
        assert node["vulns"] == ["CVE-2023-0001"]
        assert node["cpe"] == ["cpe:/a:bitcoin:bitcoin_core"]
        assert node["banner"] == "Bitcoin ABC"
        assert node["os_info"] == "Linux"
        assert node["isp"] == "Example ISP"
        assert node["org"] == "Example Org"
        assert node["tags"] == ["tor"]
        assert node["hostname"] == "example.onion"

    def test_public_detail_omits_shodan_fields(self, client, db_session, monkeypatch):
        monkeypatch.delenv("RISK_ACCESS_TOKENS", raising=False)
        node = self._seed(db_session)
        r = client.get(f"/api/v1/nodes/{node.id}", headers=HEADERS)
        assert r.status_code == 200
        body = r.json()
        for field in self.GATED_FIELDS:
            assert field not in body
        # node-distro-fingerprint: titles and certificates ride in open_ports only
        assert "RaspiBlitz" not in r.text and "lnd autogenerated" not in r.text
        assert body["tags"] == ["tor"]
        assert body["hostname"] == "example.onion"

    def test_token_detail_includes_shodan_fields(self, client, db_session, monkeypatch):
        monkeypatch.setenv("RISK_ACCESS_TOKENS", "risk-token")
        node = self._seed(db_session)
        r = client.get(f"/api/v1/nodes/{node.id}", headers=RISK_HEADERS)
        assert r.status_code == 200
        body = r.json()
        assert body["open_ports"][1]["http_title"] == "RaspiBlitz No WebUI"
        assert body["vulns"] == ["CVE-2023-0001"]
        assert body["banner"] == "Bitcoin ABC"


class TestNodePublicFieldsAlwaysPresent:
    """/nodes and /nodes/{id} use response_model_exclude_unset: an absent key
    means "gated" to the dashboard, null means "no data". Public fields must
    therefore always be emitted, even when null — their `= None` defaults
    (SonarCloud python:S8396) must never turn a forgotten kwarg into a
    silently missing key."""

    PUBLIC = {
        "id", "ip", "port", "network", "version", "user_agent", "client", "protocol_version",
        "services", "is_dev_version", "is_example",
        "country_code", "country_name", "asn", "asn_name",
        "geo_country_code", "geo_country_name",
        "first_seen", "last_seen", "last_reachable_at", "hostname", "tags",
    }
    # Per-IP exploitability, risk, precise location and Shodan data
    # (docs/data-policy.md): only with a RISK_ACCESS_TOKENS token.
    GATED = {
        "risk_level", "is_vulnerable",
        "city", "subdivision", "latitude", "longitude",
        "banner", "os_info", "isp", "org", "open_ports", "vulns", "cpe",
        "has_exposed_rpc", "cve_count", "top_cve",
        "risk_flags", "risk_score", "risk_details", "risk_updated_at",
    }
    # Detail-only, gated too.
    DETAIL_GATED = {"cves", "reputation", "sightings"}

    def test_every_model_field_is_classified(self):
        """A new field must be put in PUBLIC or GATED (and in the data
        policy) before it can ship."""
        from src.web.routers.nodes import NodeDetailOut, NodeGeoOut, NodeOut
        assert set(NodeOut.model_fields) == self.PUBLIC | self.GATED
        assert set(NodeDetailOut.model_fields) == self.PUBLIC | self.GATED | self.DETAIL_GATED
        assert set(NodeGeoOut.model_fields) <= self.PUBLIC | self.GATED
        assert not self.PUBLIC & self.GATED

    def test_list_with_risk_token_emits_gated_fields(self, client, db_session, monkeypatch):
        monkeypatch.setenv("RISK_ACCESS_TOKENS", "risk-token")
        self._bare_node(db_session)
        r = client.get("/api/v1/nodes", headers=RISK_HEADERS)
        assert r.status_code == 200
        node = r.json()[0]
        assert self.PUBLIC | self.GATED <= set(node), (self.PUBLIC | self.GATED) - set(node)

    def test_detail_with_risk_token_emits_gated_fields(self, client, db_session, monkeypatch):
        monkeypatch.setenv("RISK_ACCESS_TOKENS", "risk-token")
        node = self._bare_node(db_session)
        r = client.get(f"/api/v1/nodes/{node.id}", headers=RISK_HEADERS)
        assert r.status_code == 200
        body = r.json()
        want = self.PUBLIC | self.GATED | self.DETAIL_GATED
        assert want <= set(body), want - set(body)

    def test_anonymous_risk_filter_and_sort_are_refused(self, client, db_session, monkeypatch):
        monkeypatch.setenv("RISK_ACCESS_TOKENS", "risk-token")
        self._bare_node(db_session)
        for q in ("risk_level=HIGH", "sort_by=risk_level"):
            r = client.get(f"/api/v1/nodes?{q}", headers=HEADERS)
            assert r.status_code == 401, q
            assert "risk access token" in r.json()["detail"]
        assert client.get("/api/v1/nodes?sort_by=risk_level", headers=RISK_HEADERS).status_code == 200

    def _bare_node(self, db_session):
        node = Node(ip="10.9.0.1", port=8333, is_vulnerable=False,
                    has_exposed_rpc=False, is_example=False)
        db_session.add(node)
        db_session.commit()
        return node

    def test_list_emits_every_public_field_even_when_null(self, client, db_session, monkeypatch):
        monkeypatch.delenv("RISK_ACCESS_TOKENS", raising=False)
        self._bare_node(db_session)
        r = client.get("/api/v1/nodes", headers=HEADERS)
        assert r.status_code == 200
        node = r.json()[0]
        assert self.PUBLIC <= set(node), self.PUBLIC - set(node)
        assert not (self.GATED & set(node)), self.GATED & set(node)
        assert node["version"] is None and node["country_code"] is None

    def test_detail_emits_every_public_field_even_when_null(self, client, db_session, monkeypatch):
        monkeypatch.delenv("RISK_ACCESS_TOKENS", raising=False)
        node = self._bare_node(db_session)
        r = client.get(f"/api/v1/nodes/{node.id}", headers=HEADERS)
        assert r.status_code == 200
        body = r.json()
        assert self.PUBLIC <= set(body), self.PUBLIC - set(body)
        assert not (self.GATED & set(body)), self.GATED & set(body)


class TestClientDimension:
    """#132: implementation (core / knots / …) per node, public, filterable."""

    def _nodes(self, db_session):
        for ip, impl, ua in (("1.1.1.1", "core", "/Satoshi:29.0.0/"),
                             ("2.2.2.2", "knots", "/Satoshi:29.3.0/Knots:20260210/"),
                             ("3.3.3.3", "btcd", "/btcwire:0.5.0/btcd:0.24.2/")):
            node = _make_node(ip)
            node.client, node.user_agent = impl, ua
            db_session.add(node)
        db_session.commit()

    def test_client_is_public_in_the_payload(self, client, db_session):
        self._nodes(db_session)
        rows = client.get("/api/v1/nodes", headers=HEADERS).json()
        assert {r["ip"]: r["client"] for r in rows} == {
            "1.1.1.1": "core", "2.2.2.2": "knots", "3.3.3.3": "btcd"}

    def test_filter_by_client(self, client, db_session):
        self._nodes(db_session)
        r = client.get("/api/v1/nodes?client=knots,btcd", headers=HEADERS)
        assert r.status_code == 200
        assert sorted(n["ip"] for n in r.json()) == ["2.2.2.2", "3.3.3.3"]

    def test_unknown_client_is_422(self, client, db_session):
        assert client.get("/api/v1/nodes?client=geth", headers=HEADERS).status_code == 422


class TestCveFilter:
    """#83: `cve=` lists the nodes with an active link to a CVE (gated)."""

    def _seed(self, db_session):
        a = _make_node("10.8.0.1")
        b = _make_node("10.8.0.2")
        c = _make_node("10.8.0.3")
        db_session.add_all([a, b, c])
        db_session.add_all([
            CVEEntry(cve_id="CVE-2025-62861", severity="HIGH", fetched_at=datetime(2026, 12, 3)),
            CVEEntry(cve_id="BCADV-20241008-f9553", severity="LOW", fetched_at=datetime(2026, 12, 3)),
        ])
        db_session.commit()
        db_session.add_all([
            NodeVulnerability(node_id=a.id, cve_id="CVE-2025-62861"),
            NodeVulnerability(node_id=b.id, cve_id="CVE-2025-62861",
                              resolved_at=datetime(2026, 12, 10)),
            NodeVulnerability(node_id=c.id, cve_id="BCADV-20241008-f9553"),
        ])
        db_session.commit()

    def test_active_links_only(self, client, db_session, monkeypatch):
        monkeypatch.setenv("RISK_ACCESS_TOKENS", "risk-token")
        self._seed(db_session)
        r = client.get("/api/v1/nodes?cve=cve-2025-62861", headers=RISK_HEADERS)
        assert r.status_code == 200
        assert [n["ip"] for n in r.json()] == ["10.8.0.1"]
        assert r.headers["X-Total-Count"] == "1"

    def test_advisory_id_any_case(self, client, db_session, monkeypatch):
        monkeypatch.setenv("RISK_ACCESS_TOKENS", "risk-token")
        self._seed(db_session)
        r = client.get("/api/v1/nodes?cve=BCADV-20241008-F9553", headers=RISK_HEADERS)
        assert [n["ip"] for n in r.json()] == ["10.8.0.3"]

    def test_gated_without_token(self, client, db_session, monkeypatch):
        monkeypatch.delenv("RISK_ACCESS_TOKENS", raising=False)
        self._seed(db_session)
        r = client.get("/api/v1/nodes?cve=CVE-2025-62861", headers=HEADERS)
        assert r.status_code == 401

    def test_malformed_id_422(self, client, db_session, monkeypatch):
        monkeypatch.setenv("RISK_ACCESS_TOKENS", "risk-token")
        r = client.get("/api/v1/nodes?cve=DROP%20TABLE", headers=RISK_HEADERS)
        assert r.status_code == 422
