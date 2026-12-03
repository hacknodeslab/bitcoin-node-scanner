"""Regressions for the code-review findings on fix-data-quality-cve-critical."""
import argparse
import json
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock, patch

import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from src.advisories.parser import ranges_from_fixed
from src.analyzer import is_vulnerable_version_string
from src.db.cli import cmd_reclassify
from src.db.models import Base, CVEEntry as CVEEntryModel, Node
from src.db.repositories.vulnerability_repository import upsert_cve_entry
from src.nvd.models import CVEEntry
from src.nvd.service import NVDService


@pytest.fixture
def factory():
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False},
                           poolclass=StaticPool)
    Base.metadata.create_all(engine)
    yield sessionmaker(bind=engine)
    engine.dispose()


# 1. db-reclassify keeps the multiple-services factor from stored host data
def test_reclassify_uses_stored_open_ports(factory):
    ports = [{"port": p, "transport": "tcp"} for p in (22, 80, 443)]
    with factory() as s:
        s.add(Node(ip="10.9.0.1", port=8333, user_agent="/Satoshi:0.18.0/", version="70015",
                   banner="", risk_level="HIGH", open_ports_json=json.dumps(ports)))
        s.commit()

    @contextmanager
    def fake_session():
        s = factory()
        try:
            yield s
        finally:
            s.close()

    with patch("src.db.cli.is_database_configured", return_value=True), \
         patch("src.db.cli.init_db"), \
         patch("src.db.cli.get_db_session", fake_session):
        cmd_reclassify(argparse.Namespace(dry_run=False))

    with factory() as s:
        assert s.scalar(select(Node.risk_level)) == "HIGH"


# 2. an advisory without severity falls back to NVD's; a stated one wins
def _stale():
    return datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(hours=25)


def _nvd(cve_id, severity):
    return CVEEntry(cve_id=cve_id, published=datetime(2019, 1, 1), last_modified=datetime(2019, 1, 2),
                    severity=severity, cvss_score=7.5, description="nvd",
                    affected_versions=[{"cpe": "cpe:2.3:a:bitcoin:bitcoin_core:*", "end_exc": "0.15.1"}])


def test_nvd_severity_fills_advisory_without_one(factory):
    with factory() as s:
        s.add_all([
            CVEEntryModel(cve_id="CVE-2017-18350", severity="UNKNOWN", source="bitcoincore",
                          affected_versions=json.dumps([{"end_exc": "0.15.1"}]), fetched_at=_stale()),
            CVEEntryModel(cve_id="CVE-2025-46598", severity="LOW", source="bitcoincore",
                          affected_versions=json.dumps([{"end_exc": "30.0"}]), fetched_at=_stale()),
        ])
        s.commit()
        with patch("src.nvd.service.NVDClient") as client:
            client.return_value.fetch_bitcoin_cves.return_value = [
                _nvd("CVE-2017-18350", "HIGH"), _nvd("CVE-2025-46598", "MEDIUM"),
            ]
            NVDService(s).get_vulnerabilities()
        s.expire_all()
        assert s.get(CVEEntryModel, "CVE-2017-18350").severity == "HIGH"
        assert s.get(CVEEntryModel, "CVE-2025-46598").severity == "LOW"
        assert s.get(CVEEntryModel, "CVE-2017-18350").affected_versions == json.dumps([{"end_exc": "0.15.1"}])


# 3. whole-version comparison, never substring
@pytest.mark.parametrize("version,expected", [
    ("Satoshi:30.10.0", False),
    ("Satoshi:10.10.0", False),
    ("Satoshi:0.10.0", True),
    ("0.16.3", True),
    ("Bitcoin Core:23.0", False),
    ("70016", False),
    ("", False),
])
def test_vulnerable_version_string_is_whole_version(version, expected):
    assert is_vulnerable_version_string(version, ["0.10.0", "0.16.3", "25.0"]) is expected


# 4. since/after bounds clip every range, not only an open-ended first one
def test_after_bound_inside_a_fixed_series():
    assert ranges_from_fixed(["0.16.3", "0.17.1"], ("start_exc", "0.16.0")) == [
        {"start_exc": "0.16.0", "end_exc": "0.16.3"},
        {"start_inc": "0.17.0", "end_exc": "0.17.1"},
    ]


def test_since_bound_inside_a_fixed_series():
    assert ranges_from_fixed(["0.16.3", "0.17.1"], ("start_inc", "0.16.1")) == [
        {"start_inc": "0.16.1", "end_exc": "0.16.3"},
        {"start_inc": "0.17.0", "end_exc": "0.17.1"},
    ]


def test_bound_below_everything_still_prefixes_open_range():
    assert ranges_from_fixed(["29.0"], ("start_exc", "0.14.0")) == [
        {"start_exc": "0.14.0", "end_exc": "29.0"},
    ]


# 5. advisory failures of any kind never fail the NVD refresh; inserts are atomic
@pytest.mark.advisory_source
def test_unexpected_advisory_error_does_not_fail_nvd_refresh(factory):
    with factory() as s:
        with patch("src.nvd.service.NVDClient") as client, \
             patch("src.nvd.service.refresh_advisories", MagicMock(side_effect=TypeError("bad override"))):
            client.return_value.fetch_bitcoin_cves.return_value = [_nvd("CVE-2025-0001", "HIGH")]
            result = NVDService(s).get_vulnerabilities()
        assert [r.cve_id for r in result] == ["CVE-2025-0001"]


def test_upsert_cve_entry_is_idempotent(factory):
    values = {"cve_id": "BCADV-20241008-1", "severity": "MEDIUM", "source": "bitcoincore",
              "affected_versions": "[]", "fetched_at": datetime(2026, 12, 3)}
    with factory() as s:
        upsert_cve_entry(s, values)
        upsert_cve_entry(s, {**values, "severity": "HIGH"})
        s.commit()
        assert s.get(CVEEntryModel, "BCADV-20241008-1").severity == "HIGH"
