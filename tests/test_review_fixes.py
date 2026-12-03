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


def test_severity_follows_nvd_unless_the_advisory_states_one(factory):
    from datetime import date
    from src.advisories.parser import Advisory
    from src.advisories.service import merge_into_catalog

    def refresh(s, severity):
        with patch("src.nvd.service.NVDClient") as client:
            client.return_value.fetch_bitcoin_cves.return_value = [
                _nvd("CVE-2017-18350", severity), _nvd("CVE-2025-46598", severity),
            ]
            NVDService(s)._refresh()
        merge_into_catalog(s, {
            "CVE-2017-18350": Advisory(url="/en/2019/11/08/a/", published=date(2019, 11, 8),
                                       title="t", cve_id="CVE-2017-18350", severity="UNKNOWN",
                                       affected_versions=[{"end_exc": "0.15.1"}]),
            "CVE-2025-46598": Advisory(url="/en/2025/10/24/b/", published=date(2025, 10, 24),
                                       title="t", cve_id="CVE-2025-46598", severity="LOW",
                                       affected_versions=[{"end_exc": "30.0"}]),
        })
        s.expire_all()

    with factory() as s:
        refresh(s, "HIGH")
        assert s.get(CVEEntryModel, "CVE-2017-18350").severity == "HIGH"
        assert s.get(CVEEntryModel, "CVE-2025-46598").severity == "LOW"
        # A later NVD change still reaches the advisory without a severity.
        refresh(s, "MEDIUM")
        assert s.get(CVEEntryModel, "CVE-2017-18350").severity == "MEDIUM"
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


# ---------------------------------------------------------------------------
# CodeRabbit round on 148d88c
# ---------------------------------------------------------------------------

def _run_reclassify(factory):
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


def test_reclassify_keeps_last_seen(factory):
    seen = datetime(2026, 6, 28, 23, 45)
    with factory() as s:
        s.add(Node(ip="10.8.0.1", port=8332, user_agent="OpenSSH", version="7.4",
                   banner="SSH-2.0-OpenSSH_7.4", risk_level="CRITICAL",
                   has_exposed_rpc=True, last_seen=seen))
        s.commit()
    _run_reclassify(factory)
    with factory() as s:
        node = s.scalar(select(Node))
        assert (node.risk_level, node.has_exposed_rpc) == ("LOW", False)
        assert node.last_seen == seen


def test_link_cves_keeps_last_seen(factory):
    from src.db.cli import cmd_link_cves
    seen = datetime(2026, 6, 28, 23, 45)
    with factory() as s:
        s.add(Node(ip="10.8.0.2", port=8333, user_agent="/Satoshi:0.21.0/", version="70016",
                   is_vulnerable=False, last_seen=seen))
        s.add(CVEEntryModel(cve_id="CVE-RANGE", severity="HIGH", fetched_at=seen,
                            affected_versions=json.dumps([{"start_inc": "0.20.0", "end_exc": "0.22.0"}])))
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
        cmd_link_cves(argparse.Namespace(scan_id=None))
    with factory() as s:
        node = s.scalar(select(Node))
        assert node.is_vulnerable is True
        assert node.last_seen == seen


@pytest.mark.parametrize("banner,verified", [
    ('HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm="jsonrpc"\r\n', True),
    ('HTTP/1.1 401 Unauthorized\nwww-authenticate: basic realm="JSONRPC"\n', True),
    ('HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm="jsonrpc-other"\r\n', False),
    ('HTTP/1.1 200 OK\r\n\r\n{"hint": "realm=jsonrpc"}', False),
    ('HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Digest realm="jsonrpc"\r\n', False),
])
def test_jsonrpc_signature_is_the_exact_challenge(banner, verified):
    from src.node_identity import has_jsonrpc_signature
    assert has_jsonrpc_signature(banner) is verified


def test_four_component_core_versions():
    from src.analyzer import is_vulnerable_core_version
    from src.node_identity import core_version
    assert core_version("/Satoshi:0.19.0.1/") == "0.19.0.1"
    assert is_vulnerable_core_version("0.19.0.1", []) is True        # < 0.21
    assert is_vulnerable_core_version("0.19.0.1", ["0.19.0.1"]) is True
    assert is_vulnerable_core_version("0.21.0.1", ["0.21.0"]) is False


def test_report_does_not_label_other_products_vulnerable(tmp_path):
    from src.scanner import BitcoinNodeScanner
    scanner = BitcoinNodeScanner.__new__(BitcoinNodeScanner)
    labels = {}
    for version in ("SimpleHTTPServer:0.6", "Satoshi:0.16.3"):
        is_core = version.startswith("Satoshi:")
        labels[version] = is_core and scanner.is_vulnerable_version(version)
    assert labels == {"SimpleHTTPServer:0.6": False, "Satoshi:0.16.3": True}


def test_importer_persists_user_agent_key_and_classifies_kept_evidence(factory):
    from src.db.importer import import_node
    from src.db.repositories import NodeRepository
    jsonrpc = 'HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm="jsonrpc"\r\n'
    with factory() as s:
        repo = NodeRepository(s)
        # db-export shape: `user_agent`, not `product`
        import_node(repo, {"ip": "10.7.0.1", "port": 8333, "user_agent": "/Satoshi:0.16.3/"})
        # existing verified-RPC row re-imported without a banner keeps it
        import_node(repo, {"ip": "10.7.0.2", "port": 8332, "banner": jsonrpc})
        s.commit()
        import_node(repo, {"ip": "10.7.0.2", "port": 8332})
        s.commit()
        a = repo.find_by_ip_port("10.7.0.1", 8333)
        b = repo.find_by_ip_port("10.7.0.2", 8332)
        assert a.user_agent == "/Satoshi:0.16.3/"
        assert a.is_vulnerable is True
        assert (b.risk_level, b.has_exposed_rpc) == ("CRITICAL", True)


def test_full_db_scan_classifies_the_stored_banner():
    from scripts import full_db_scan
    from tests.test_full_db_scan import StubScanner, make_match
    late = "x" * 600 + '\r\nWWW-Authenticate: Basic realm="jsonrpc"\r\n'
    node = full_db_scan.map_match(make_match(port=8332, version=late), StubScanner())
    assert len(node["banner"]) == 500
    assert node["has_exposed_rpc"] is False   # same verdict db-reclassify reaches


def test_full_db_scan_is_vulnerable_uses_core_version():
    from scripts import full_db_scan
    from tests.test_full_db_scan import make_match
    from src.scanner import BitcoinNodeScanner
    scanner = BitcoinNodeScanner.__new__(BitcoinNodeScanner)
    banner = "Bitcoin:\n  User-Agent: /Satoshi:0.16.3/\n  Version: 70015"
    m = make_match(port=8333, version=banner)
    m["product"] = "/Satoshi:0.16.3/"
    m["version"] = "70015"
    assert full_db_scan.map_match(m, scanner)["is_vulnerable"] is True
    m2 = make_match(port=8080, version="HTTP/1.0 200 OK")
    m2["product"], m2["version"] = "SimpleHTTPServer", "0.6"
    assert full_db_scan.map_match(m2, scanner)["is_vulnerable"] is False
