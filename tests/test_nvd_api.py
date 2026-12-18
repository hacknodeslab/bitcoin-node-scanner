"""
Integration tests for GET /api/v1/vulnerabilities.

Uses FastAPI TestClient with an in-memory SQLite database.
"""
import json
import os
from datetime import datetime, timezone
from unittest.mock import MagicMock, patch

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

# Configure env before importing web modules
os.environ["WEB_API_KEY"] = "integration-test-key"
os.environ["DATABASE_URL"] = "sqlite://"

from src.db.models import Base, CVEEntry as CVEEntryModel
from src.nvd.models import NVDAPIError
from src.web.routers.nodes import get_db

# Re-assert after imports: scanner.py calls load_dotenv(override=True)
# which can overwrite env vars set above if a .env file is present.
os.environ["WEB_API_KEY"] = "integration-test-key"
os.environ["DATABASE_URL"] = "sqlite://"

API_KEY = "integration-test-key"
HEADERS = {"X-API-Key": API_KEY}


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
    from src.web.main import app

    def override_get_db():
        yield db_session

    app.dependency_overrides[get_db] = override_get_db
    yield TestClient(app, raise_server_exceptions=True)
    app.dependency_overrides.clear()


def _cached_cve(cve_id: str, cvss_score: float = 7.5) -> CVEEntryModel:
    return CVEEntryModel(
        cve_id=cve_id,
        published=datetime(2023, 1, 15),
        last_modified=datetime(2023, 6, 1),
        severity="HIGH",
        cvss_score=cvss_score,
        description=f"Test vulnerability {cve_id}",
        affected_versions=json.dumps(["cpe:2.3:a:bitcoin:bitcoin:0.21.0:*"]),
        fetched_at=datetime.now(timezone.utc).replace(tzinfo=None),
    )


class TestVulnerabilitiesEndpoint:
    def test_returns_200_with_cached_data(self, client, db_session):
        db_session.add(_cached_cve("CVE-2023-0001"))
        db_session.add(_cached_cve("CVE-2023-0002", cvss_score=9.8))
        db_session.commit()

        r = client.get("/api/v1/vulnerabilities", headers=HEADERS)
        assert r.status_code == 200
        data = r.json()
        assert data["total"] == 2
        # Should be sorted by cvss_score DESC
        assert data["items"][0]["cvss_score"] == 9.8

    def test_accessible_without_api_key(self, client, db_session):
        db_session.add(_cached_cve("CVE-2023-0001"))
        db_session.commit()
        r = client.get("/api/v1/vulnerabilities")
        assert r.status_code == 200

    def test_returns_503_when_nvd_unavailable_and_cache_empty(self, client, db_session):
        with patch("src.nvd.service.NVDClient") as MockClient:
            MockClient.return_value.fetch_bitcoin_cves.side_effect = NVDAPIError(
                "NVD API unreachable", status_code=503
            )
            r = client.get("/api/v1/vulnerabilities", headers=HEADERS)

        assert r.status_code == 503
        assert "NVD API unavailable" in r.json()["detail"]

    def test_response_shape(self, client, db_session):
        db_session.add(_cached_cve("CVE-2023-0001"))
        db_session.commit()

        r = client.get("/api/v1/vulnerabilities", headers=HEADERS)
        assert r.status_code == 200
        item = r.json()["items"][0]
        assert "cve_id" in item
        assert "severity" in item
        assert "cvss_score" in item
        assert "published" in item
        assert "description" in item
        assert "affected_versions" in item
        assert "fetched_at" in item

    def test_affected_versions_deserialized_as_list(self, client, db_session):
        db_session.add(_cached_cve("CVE-2023-0001"))
        db_session.commit()

        r = client.get("/api/v1/vulnerabilities", headers=HEADERS)
        item = r.json()["items"][0]
        assert isinstance(item["affected_versions"], list)

    def test_triggers_fetch_on_empty_cache(self, client, db_session):
        new_entry = MagicMock()
        new_entry.cve_id = "CVE-FRESH-001"
        new_entry.published = datetime(2024, 1, 1)
        new_entry.last_modified = datetime(2024, 1, 2)
        new_entry.severity = "CRITICAL"
        new_entry.cvss_score = 9.8
        new_entry.description = "Fresh CVE"
        new_entry.affected_versions = []

        with patch("src.nvd.service.NVDClient") as MockClient:
            MockClient.return_value.fetch_bitcoin_cves.return_value = [new_entry]
            r = client.get("/api/v1/vulnerabilities", headers=HEADERS)

        assert r.status_code == 200
        MockClient.return_value.fetch_bitcoin_cves.assert_called_once()


class TestVulnerabilitiesConcurrency:
    """Regression tests ensuring concurrent unauthenticated GETs never storm NVD."""

    @pytest.fixture(scope="function")
    def threaded_client(self, tmp_path):
        from src.web.main import app

        db_file = tmp_path / "nvd_api_concurrency.db"
        engine = create_engine(
            f"sqlite:///{db_file}",
            connect_args={"check_same_thread": False},
        )
        Base.metadata.create_all(bind=engine)
        factory = sessionmaker(bind=engine)

        def override_get_db():
            session = factory()
            try:
                yield session
            finally:
                session.close()

        app.dependency_overrides[get_db] = override_get_db
        yield TestClient(app, raise_server_exceptions=True), factory
        app.dependency_overrides.clear()
        engine.dispose()

    def test_concurrent_unauthenticated_gets_on_empty_db_refresh_at_most_once(self, threaded_client):
        import threading
        import time
        from concurrent.futures import ThreadPoolExecutor
        from src.nvd.models import CVEEntry

        client, _factory = threaded_client
        num_requests = 4
        barrier = threading.Barrier(num_requests)
        lock = threading.Lock()
        nvd_calls = 0
        nvd_in_flight = 0
        nvd_max_concurrent = 0
        advisory_calls = 0

        def fake_fetch():
            nonlocal nvd_calls, nvd_in_flight, nvd_max_concurrent
            with lock:
                nvd_calls += 1
                nvd_in_flight += 1
                nvd_max_concurrent = max(nvd_max_concurrent, nvd_in_flight)
            try:
                time.sleep(0.05)
                return [
                    CVEEntry(
                        cve_id="CVE-2024-CONCURRENT",
                        published=datetime(2024, 1, 1),
                        last_modified=datetime(2024, 1, 2),
                        severity="HIGH",
                        cvss_score=8.1,
                        description="Concurrent test CVE",
                        affected_versions=[{"version": "0.21.0"}],
                    )
                ]
            finally:
                with lock:
                    nvd_in_flight -= 1

        def fake_advisories(_session):
            nonlocal advisory_calls
            with lock:
                advisory_calls += 1
            return 0

        def _fetch(_idx):
            barrier.wait(timeout=5.0)
            return client.get("/api/v1/vulnerabilities")

        with patch("src.nvd.service.NVDClient") as MockClient, patch(
            "src.nvd.service.refresh_advisories", side_effect=fake_advisories
        ):
            MockClient.return_value.fetch_bitcoin_cves.side_effect = fake_fetch
            with ThreadPoolExecutor(max_workers=num_requests) as pool:
                responses = list(pool.map(_fetch, range(num_requests)))

        assert nvd_calls <= 1
        assert nvd_max_concurrent <= 1
        assert advisory_calls <= 1
        for resp in responses:
            assert resp.status_code == 200
            data = resp.json()
            assert data["total"] == 1
            assert data["items"][0]["cve_id"] == "CVE-2024-CONCURRENT"

    def test_concurrent_unauthenticated_gets_on_stale_db_serve_cached_without_refresh(self, threaded_client):
        import threading
        from concurrent.futures import ThreadPoolExecutor
        from datetime import timedelta

        client, factory = threaded_client
        seed = factory()
        stale_entry = _cached_cve("CVE-2023-STALE", cvss_score=7.5)
        stale_entry.fetched_at = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(hours=48)
        seed.add(stale_entry)
        seed.commit()
        seed.close()

        num_requests = 4
        barrier = threading.Barrier(num_requests)

        def _fetch(_idx):
            barrier.wait(timeout=5.0)
            return client.get("/api/v1/vulnerabilities")

        with patch("src.nvd.service.NVDClient") as MockClient, patch(
            "src.nvd.service.refresh_advisories"
        ) as mock_advisories:
            with ThreadPoolExecutor(max_workers=num_requests) as pool:
                responses = list(pool.map(_fetch, range(num_requests)))

        MockClient.return_value.fetch_bitcoin_cves.assert_not_called()
        mock_advisories.assert_not_called()
        for resp in responses:
            assert resp.status_code == 200
            data = resp.json()
            assert data["total"] == 1
            assert data["items"][0]["cve_id"] == "CVE-2023-STALE"

    def test_concurrent_unauthenticated_gets_on_empty_db_upstream_error_triggers_cooldown(self, threaded_client):
        import threading
        import time
        from concurrent.futures import ThreadPoolExecutor

        client, _factory = threaded_client
        num_requests = 4
        barrier = threading.Barrier(num_requests)
        lock = threading.Lock()
        nvd_calls = 0

        def failing_fetch():
            nonlocal nvd_calls
            with lock:
                nvd_calls += 1
            time.sleep(0.05)
            raise NVDAPIError("Upstream 429", status_code=429)

        def _fetch(_idx):
            barrier.wait(timeout=5.0)
            return client.get("/api/v1/vulnerabilities")

        with patch("src.nvd.service.NVDClient") as MockClient:
            MockClient.return_value.fetch_bitcoin_cves.side_effect = failing_fetch
            with ThreadPoolExecutor(max_workers=num_requests) as pool:
                responses = list(pool.map(_fetch, range(num_requests)))

        assert nvd_calls == 1
        for resp in responses:
            assert resp.status_code == 503
