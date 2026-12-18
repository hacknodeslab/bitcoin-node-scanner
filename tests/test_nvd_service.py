"""
Unit tests for NVDService — cache logic (fresh, stale, empty).
"""
import json
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock, patch

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from src.db.models import Base, CVEEntry as CVEEntryModel
from src.nvd.models import CVEEntry, NVDAPIError
from src.nvd.service import NVDService


@pytest.fixture
def db_session():
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    Session = sessionmaker(bind=engine)
    session = Session()
    yield session
    session.close()
    engine.dispose()


def _sample_cve_entry(cve_id: str = "CVE-2023-0001", fetched_at: datetime = None) -> CVEEntryModel:
    return CVEEntryModel(
        cve_id=cve_id,
        published=datetime(2023, 1, 15),
        last_modified=datetime(2023, 6, 1),
        severity="HIGH",
        cvss_score=7.5,
        description="Test vulnerability",
        affected_versions=json.dumps(["cpe:2.3:a:bitcoin:bitcoin:0.21.0:*"]),
        fetched_at=fetched_at or datetime.now(timezone.utc).replace(tzinfo=None),
    )


def _mock_client_entries() -> list:
    return [
        CVEEntry(
            cve_id="CVE-2023-NEW",
            published=datetime(2023, 3, 1),
            last_modified=datetime(2023, 3, 2),
            severity="CRITICAL",
            cvss_score=9.8,
            description="New critical vuln",
            affected_versions=[{"cpe": "cpe:2.3:a:bitcoin:bitcoin:0.22.0:*", "version": "0.22.0"}],
        )
    ]


class TestNVDServiceCache:
    def test_fresh_cache_skips_fetch(self, db_session):
        """When cache is fresh, NVD API should NOT be called."""
        db_session.add(_sample_cve_entry(fetched_at=datetime.now(timezone.utc).replace(tzinfo=None)))
        db_session.commit()

        with patch("src.nvd.service.NVDClient") as MockClient:
            service = NVDService(db_session)
            result = service.get_vulnerabilities()

        MockClient.return_value.fetch_bitcoin_cves.assert_not_called()
        assert len(result) == 1

    def test_stale_cache_triggers_fetch(self, db_session):
        """When cache is older than TTL, NVD API should be called."""
        old_time = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(hours=25)
        db_session.add(_sample_cve_entry(fetched_at=old_time))
        db_session.commit()

        with patch("src.nvd.service.NVDClient") as MockClient:
            MockClient.return_value.fetch_bitcoin_cves.return_value = _mock_client_entries()
            service = NVDService(db_session)
            result = service.get_vulnerabilities()

        MockClient.return_value.fetch_bitcoin_cves.assert_called_once()
        # The upserted entry should now be present
        assert any(e.cve_id == "CVE-2023-NEW" for e in result)

    def test_ttl_hours_overrides_env(self, db_session, monkeypatch):
        """An explicit ttl_hours wins over NVD_CACHE_TTL_HOURS (daily ingestion
        refreshes a catalog that is 13 h old even with the 24 h default)."""
        monkeypatch.setenv("NVD_CACHE_TTL_HOURS", "24")
        old_time = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(hours=13)
        db_session.add(_sample_cve_entry(fetched_at=old_time))
        db_session.commit()

        with patch("src.nvd.service.NVDClient") as MockClient:
            MockClient.return_value.fetch_bitcoin_cves.return_value = _mock_client_entries()
            NVDService(db_session).get_vulnerabilities()
            MockClient.return_value.fetch_bitcoin_cves.assert_not_called()
            NVDService(db_session, ttl_hours=12).get_vulnerabilities()
            MockClient.return_value.fetch_bitcoin_cves.assert_called_once()

    def test_empty_cache_triggers_fetch(self, db_session):
        """When cache is empty, NVD API must be called before returning."""
        with patch("src.nvd.service.NVDClient") as MockClient:
            MockClient.return_value.fetch_bitcoin_cves.return_value = _mock_client_entries()
            service = NVDService(db_session)
            result = service.get_vulnerabilities()

        MockClient.return_value.fetch_bitcoin_cves.assert_called_once()
        assert len(result) == 1
        assert result[0].cve_id == "CVE-2023-NEW"

    def test_upsert_updates_existing_record(self, db_session):
        """Refresh should update an existing CVE entry rather than duplicate it."""
        db_session.add(_sample_cve_entry(
            cve_id="CVE-2023-0001",
            fetched_at=datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(hours=25),
        ))
        db_session.commit()

        updated_entry = CVEEntry(
            cve_id="CVE-2023-0001",
            published=datetime(2023, 1, 15),
            last_modified=datetime(2023, 9, 1),
            severity="CRITICAL",  # changed
            cvss_score=9.1,       # changed
            description="Updated description",
            affected_versions=[{"cpe": "cpe:2.3:a:bitcoin:bitcoin:0.21.0:*", "version": "0.21.0"}],
        )
        with patch("src.nvd.service.NVDClient") as MockClient:
            MockClient.return_value.fetch_bitcoin_cves.return_value = [updated_entry]
            service = NVDService(db_session)
            service.get_vulnerabilities()

        entries = db_session.query(CVEEntryModel).filter_by(cve_id="CVE-2023-0001").all()
        assert len(entries) == 1
        assert entries[0].severity == "CRITICAL"
        assert entries[0].cvss_score == 9.1

    def test_sort_order_cvss_desc_nulls_last(self, db_session):
        """Results must be sorted by cvss_score DESC with NULLs last."""
        db_session.add(_sample_cve_entry("CVE-A", fetched_at=datetime.now(timezone.utc).replace(tzinfo=None)))
        db_session.query(CVEEntryModel).filter_by(cve_id="CVE-A").update({"cvss_score": 5.0})

        e_high = CVEEntryModel(
            cve_id="CVE-B", severity="CRITICAL", cvss_score=9.8,
            description="High", affected_versions="[]",
            fetched_at=datetime.now(timezone.utc).replace(tzinfo=None),
        )
        e_null = CVEEntryModel(
            cve_id="CVE-C", severity="UNKNOWN", cvss_score=None,
            description="No score", affected_versions="[]",
            fetched_at=datetime.now(timezone.utc).replace(tzinfo=None),
        )
        db_session.add_all([e_high, e_null])
        db_session.commit()

        with patch("src.nvd.service.NVDClient"):
            service = NVDService(db_session)
            result = service.get_vulnerabilities()

        scores = [e.cvss_score for e in result]
        non_null = [s for s in scores if s is not None]
        assert non_null == sorted(non_null, reverse=True), "Non-null scores must be DESC"
        assert scores[-1] is None, "NULL score must be last"

    def test_nvd_error_raised_when_cache_empty(self, db_session):
        """If NVD API fails and cache is empty, NVDAPIError propagates."""
        with patch("src.nvd.service.NVDClient") as MockClient:
            MockClient.return_value.fetch_bitcoin_cves.side_effect = NVDAPIError("NVD down", 503)
            service = NVDService(db_session)
            with pytest.raises(NVDAPIError):
                service.get_vulnerabilities()


class TestNVDServiceConcurrency:
    @pytest.fixture
    def session_factory(self, tmp_path):
        db_file = tmp_path / "nvd_concurrency.db"
        engine = create_engine(
            f"sqlite:///{db_file}",
            connect_args={"check_same_thread": False},
        )
        Base.metadata.create_all(engine)
        factory = sessionmaker(bind=engine)
        yield factory
        engine.dispose()

    def test_concurrent_empty_cache_runs_single_refresh(self, session_factory):
        """Concurrent cold-start callers serialize and trigger at most one upstream refresh."""
        import threading
        import time
        from concurrent.futures import ThreadPoolExecutor

        num_threads = 4
        barrier = threading.Barrier(num_threads)
        counter_lock = threading.Lock()
        nvd_calls = 0
        nvd_in_flight = 0
        nvd_max_concurrent = 0
        advisory_calls = 0

        def fake_fetch():
            nonlocal nvd_calls, nvd_in_flight, nvd_max_concurrent
            with counter_lock:
                nvd_calls += 1
                nvd_in_flight += 1
                nvd_max_concurrent = max(nvd_max_concurrent, nvd_in_flight)
            try:
                time.sleep(0.05)
                return _mock_client_entries()
            finally:
                with counter_lock:
                    nvd_in_flight -= 1

        def fake_advisories(_session):
            nonlocal advisory_calls
            with counter_lock:
                advisory_calls += 1
            return 0

        def worker(_idx):
            session = session_factory()
            try:
                barrier.wait(timeout=5.0)
                return [e.cve_id for e in NVDService(session).get_vulnerabilities()]
            finally:
                session.close()

        with patch("src.nvd.service.NVDClient") as MockClient, patch(
            "src.nvd.service.refresh_advisories", side_effect=fake_advisories
        ):
            MockClient.return_value.fetch_bitcoin_cves.side_effect = fake_fetch
            with ThreadPoolExecutor(max_workers=num_threads) as pool:
                results = list(pool.map(worker, range(num_threads)))

        assert nvd_calls == 1
        assert nvd_max_concurrent == 1
        assert advisory_calls == 1
        for cve_ids in results:
            assert cve_ids == ["CVE-2023-NEW"]

    def test_concurrent_empty_cache_with_zero_stored_rows_runs_once(self, session_factory):
        """Even if upstream returns no applicable CVEs, concurrent callers do not storm upstream."""
        import threading
        import time
        from concurrent.futures import ThreadPoolExecutor

        num_threads = 4
        barrier = threading.Barrier(num_threads)
        nvd_calls = 0
        lock = threading.Lock()

        def fake_fetch():
            nonlocal nvd_calls
            with lock:
                nvd_calls += 1
            time.sleep(0.05)
            return []

        def worker(_idx):
            session = session_factory()
            try:
                barrier.wait(timeout=5.0)
                return NVDService(session).get_vulnerabilities()
            finally:
                session.close()

        with patch("src.nvd.service.NVDClient") as MockClient, patch(
            "src.nvd.service.refresh_advisories", return_value=0
        ):
            MockClient.return_value.fetch_bitcoin_cves.side_effect = fake_fetch
            with ThreadPoolExecutor(max_workers=num_threads) as pool:
                results = list(pool.map(worker, range(num_threads)))

        assert nvd_calls == 1
        assert all(r == [] for r in results)

    def test_stale_cache_serves_existing_rows_while_refresh_in_progress(self, session_factory):
        """While one caller holds the refresh lock on stale rows, others return stale rows immediately."""
        import threading
        from concurrent.futures import ThreadPoolExecutor

        seed = session_factory()
        seed.add(
            _sample_cve_entry(
                cve_id="CVE-2023-STALE",
                fetched_at=datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(hours=48),
            )
        )
        seed.commit()
        seed.close()

        refresh_started = threading.Event()
        release_refresh = threading.Event()
        nvd_calls = 0

        def blocking_fetch():
            nonlocal nvd_calls
            nvd_calls += 1
            refresh_started.set()
            assert release_refresh.wait(timeout=5.0)
            return _mock_client_entries()

        def run_first():
            s = session_factory()
            try:
                return [e.cve_id for e in NVDService(s).get_vulnerabilities(allow_refresh=True)]
            finally:
                s.close()

        with patch("src.nvd.service.NVDClient") as MockClient, patch(
            "src.nvd.service.refresh_advisories", return_value=0
        ):
            MockClient.return_value.fetch_bitcoin_cves.side_effect = blocking_fetch
            with ThreadPoolExecutor(max_workers=1) as pool:
                fut = pool.submit(run_first)
                assert refresh_started.wait(timeout=5.0)

                # Second caller arrives while first holds the lock: must NOT block.
                s2 = session_factory()
                try:
                    stale_result = [
                        e.cve_id for e in NVDService(s2).get_vulnerabilities(allow_refresh=True)
                    ]
                finally:
                    s2.close()

                release_refresh.set()
                first_result = fut.result(timeout=5.0)

        assert nvd_calls == 1
        assert stale_result == ["CVE-2023-STALE"]
        assert "CVE-2023-NEW" in first_result

    def test_allow_refresh_false_serves_stale_without_fetching(self, db_session):
        """HTTP callers (allow_refresh=False) serve stale cached rows without hitting NVD."""
        old_time = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(hours=48)
        db_session.add(_sample_cve_entry(cve_id="CVE-2023-STALE", fetched_at=old_time))
        db_session.commit()

        with patch("src.nvd.service.NVDClient") as MockClient:
            result = NVDService(db_session).get_vulnerabilities(allow_refresh=False)

        MockClient.return_value.fetch_bitcoin_cves.assert_not_called()
        assert [e.cve_id for e in result] == ["CVE-2023-STALE"]

    def test_failure_cooldown_prevents_retry_storm_on_empty_cache(self, session_factory):
        """Upstream 429/503 failure activates cooldown so concurrent and immediate retries do not hammer NVD."""
        import threading
        import time
        from concurrent.futures import ThreadPoolExecutor

        num_threads = 4
        barrier = threading.Barrier(num_threads)
        nvd_calls = 0
        lock = threading.Lock()

        def failing_fetch():
            nonlocal nvd_calls
            with lock:
                nvd_calls += 1
            time.sleep(0.05)
            raise NVDAPIError("Rate limited", status_code=429)

        def worker(_idx):
            s = session_factory()
            try:
                barrier.wait(timeout=5.0)
                with pytest.raises(NVDAPIError):
                    NVDService(s).get_vulnerabilities(allow_refresh=False)
                return "raised"
            finally:
                s.close()

        with patch("src.nvd.service.NVDClient") as MockClient:
            MockClient.return_value.fetch_bitcoin_cves.side_effect = failing_fetch
            with ThreadPoolExecutor(max_workers=num_threads) as pool:
                outcomes = list(pool.map(worker, range(num_threads)))

            # Immediate follow-up request during cooldown also skips NVDClient
            s_after = session_factory()
            try:
                with pytest.raises(NVDAPIError):
                    NVDService(s_after).get_vulnerabilities(allow_refresh=False)
            finally:
                s_after.close()

        assert outcomes == ["raised"] * num_threads
        assert nvd_calls == 1
