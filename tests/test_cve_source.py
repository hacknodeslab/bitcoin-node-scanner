"""cve_entries.source / advisory_url: migration 010, runtime migration, NVD refresh."""
import importlib.util
import json
import os
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

import pytest
import sqlalchemy as sa
from alembic.operations import Operations
from alembic.runtime.migration import MigrationContext
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from src.db.connection import _migrate_schema
from src.db.models import Base, CVEEntry as CVEEntryModel
from src.nvd.models import CVEEntry
from src.nvd.service import NVDService

LEGACY_CVE_TABLE = (
    "CREATE TABLE cve_entries (cve_id VARCHAR(20) PRIMARY KEY, published DATETIME, "
    "last_modified DATETIME, severity VARCHAR(20) NOT NULL, cvss_score FLOAT, "
    "description TEXT, affected_versions TEXT, fetched_at DATETIME NOT NULL)"
)


def _load_migration():
    path = os.path.join(os.path.dirname(__file__), "..", "migrations", "versions",
                        "010_add_cve_source.py")
    spec = importlib.util.spec_from_file_location("mig010", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture
def legacy_conn():
    engine = sa.create_engine("sqlite:///:memory:")
    with engine.begin() as c:
        c.execute(sa.text(LEGACY_CVE_TABLE))
        c.execute(sa.text(
            "INSERT INTO cve_entries (cve_id, severity, fetched_at) "
            "VALUES ('CVE-2018-17144', 'CRITICAL', '2026-06-17 09:40:23')"
        ))
    with engine.begin() as c:
        yield c
    engine.dispose()


def _run(conn, fn_name):
    ctx = MigrationContext.configure(conn)
    with Operations.context(ctx):
        getattr(_load_migration(), fn_name)()


def _cols(conn):
    return {c["name"] for c in sa.inspect(conn).get_columns("cve_entries")}


class TestMigration010:
    def test_upgrade_backfills_existing_rows_as_nvd(self, legacy_conn):
        _run(legacy_conn, "upgrade")
        assert {"source", "advisory_url"} <= _cols(legacy_conn)
        row = legacy_conn.execute(sa.text(
            "SELECT source, advisory_url FROM cve_entries"
        )).one()
        assert row == ("nvd", None)

    def test_idempotent_and_downgrade_reverts(self, legacy_conn):
        _run(legacy_conn, "upgrade")
        _run(legacy_conn, "upgrade")
        _run(legacy_conn, "downgrade")
        assert not {"source", "advisory_url"} & _cols(legacy_conn)
        assert legacy_conn.execute(sa.text("SELECT count(*) FROM cve_entries")).scalar() == 1


def test_runtime_migrate_schema_adds_columns(legacy_conn):
    _migrate_schema(legacy_conn)
    assert {"source", "advisory_url"} <= _cols(legacy_conn)
    assert legacy_conn.execute(sa.text("SELECT source FROM cve_entries")).scalar() == "nvd"


@pytest.fixture
def db_session():
    engine = sa.create_engine(
        "sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool
    )
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine)()
    yield session
    session.close()
    engine.dispose()


def _stale():
    return datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(hours=25)


def _nvd(cve_id, severity="HIGH", cvss=7.5, versions=None):
    return CVEEntry(
        cve_id=cve_id, published=datetime(2025, 1, 1), last_modified=datetime(2025, 2, 1),
        severity=severity, cvss_score=cvss, description=f"{cve_id} from NVD",
        affected_versions=versions or [{"cpe": "cpe:2.3:a:bitcoin:bitcoin_core:*", "end_exc": "29.0"}],
    )


def _refresh(session, entries):
    with patch("src.nvd.service.NVDClient") as client, \
         patch("src.nvd.service.refresh_advisories", return_value=0):
        client.return_value.fetch_bitcoin_cves.return_value = entries
        NVDService(session).get_vulnerabilities()


def test_nvd_refresh_marks_new_rows_nvd(db_session):
    _refresh(db_session, [_nvd("CVE-2025-0001")])
    row = db_session.get(CVEEntryModel, "CVE-2025-0001")
    assert row.source == "nvd"
    assert row.advisory_url is None


def test_nvd_refresh_keeps_advisory_ranges_and_severity(db_session):
    advisory_ranges = json.dumps([{"end_exc": "30.0"}])
    db_session.add(CVEEntryModel(
        cve_id="CVE-2025-46598", severity="LOW", affected_versions=advisory_ranges,
        source="bitcoincore", advisory_url="https://bitcoincore.org/en/2025/10/24/disclose-cve-2025-46598/",
        fetched_at=_stale(),
    ))
    db_session.commit()

    _refresh(db_session, [_nvd("CVE-2025-46598", severity="MEDIUM", cvss=5.3)])

    row = db_session.get(CVEEntryModel, "CVE-2025-46598")
    db_session.refresh(row)
    assert row.source == "both"
    # NVD writes its severity; the advisory merge that follows in a real
    # refresh (stubbed here) re-applies the advisory's stated one.
    assert row.severity == "MEDIUM"
    assert row.affected_versions == advisory_ranges
    assert row.cvss_score == 5.3
    assert row.description == "CVE-2025-46598 from NVD"
    assert row.advisory_url.endswith("disclose-cve-2025-46598/")
