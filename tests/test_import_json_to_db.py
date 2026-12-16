"""
Tests for scripts/import_json_to_db.py

Covers: ProgressBar, JSONImporter (file/dir import, node logic, risk analysis,
version detection, timestamp extraction) and the main() CLI entry point.
Target: ≥80% line coverage on the script.
"""
import importlib.util
import json
import os
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

# ---------------------------------------------------------------------------
# Load the script module (it lives outside a package, so use importlib)
# ---------------------------------------------------------------------------

def _load_script():
    script_path = Path(__file__).resolve().parent.parent / "scripts" / "import_json_to_db.py"
    spec = importlib.util.spec_from_file_location(
        "import_json_to_db",
        script_path,
        submodule_search_locations=[],
    )
    mod = importlib.util.module_from_spec(spec)
    # Register in sys.modules so coverage.py can track it
    sys.modules.setdefault("import_json_to_db", mod)
    spec.loader.exec_module(mod)
    return mod


_script = _load_script()
ProgressBar = _script.ProgressBar
JSONImporter = _script.JSONImporter

# ---------------------------------------------------------------------------
# DB fixture — injects a shared in-memory SQLite engine into the connection
# globals so that get_db_session() uses it transparently.
# ---------------------------------------------------------------------------

import src.db.connection as _db_conn
from src.db import importer as db_importer
from src.db.models import Base
from src.db.repositories import NodeRepository


@pytest.fixture()
def db_setup(monkeypatch):
    """Inject an in-memory SQLite engine into the db connection globals."""
    engine = create_engine(
        "sqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    session_factory = sessionmaker(autocommit=False, autoflush=False, bind=engine)

    monkeypatch.setattr(_db_conn, "_engine", engine)
    monkeypatch.setattr(_db_conn, "_SessionLocal", session_factory)
    monkeypatch.setenv("DATABASE_URL", "sqlite:///:memory:")

    yield engine

    engine.dispose()


# ---------------------------------------------------------------------------
# Helper factory
# ---------------------------------------------------------------------------

JSONRPC_401 = 'HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm="jsonrpc"\r\n'


def make_node_dict(ip, port=8333, version="/Satoshi:30.0.0/", **kwargs):
    data = {
        "ip": ip,
        "port": port,
        "version": version,
        "country_code": "US",
        "country": "United States",
        "city": "New York",
        "asn": "AS12345",
        "organization": "Example Corp",
        "banner": "Bitcoin v25",
    }
    # Shodan stores the P2P user-agent in `product` — the only Core evidence.
    if version and version.startswith("/Satoshi:"):
        data["product"] = version
    data.update(kwargs)
    return data


# ===========================================================================
# Section 2 — ProgressBar
# ===========================================================================

class TestProgressBar:
    def test_update_no_arg_increments_current(self, capsys):
        pb = ProgressBar(total=10)
        pb.update()
        assert pb.current == 1

    def test_update_explicit_current(self, capsys):
        pb = ProgressBar(total=10)
        pb.update(current=5)
        assert pb.current == 5

    def test_update_zero_total_no_division_error(self):
        pb = ProgressBar(total=0)
        pb.update()  # must not raise ZeroDivisionError

    def test_finish_prints_newline(self, capsys):
        pb = ProgressBar(total=5)
        pb.finish()
        captured = capsys.readouterr()
        assert "\n" in captured.out


# ===========================================================================
# Section 3 — JSONImporter file parsing
# ===========================================================================

class TestImportFile:
    def test_list_format_three_nodes_imported(self, db_setup, tmp_path):
        nodes = [make_node_dict(f"1.2.3.{i}") for i in range(3)]
        f = tmp_path / "nodes.json"
        f.write_text(json.dumps(nodes))

        importer = JSONImporter(verbose=False)
        stats = importer.import_file(str(f))

        assert stats["imported"] == 3
        assert stats["errors"] == 0

    def test_lookups_only_dump_counts_as_processed(self, db_setup, tmp_path):
        f = tmp_path / "nodes_misses.json"
        f.write_text(json.dumps({"nodes": [], "lookups": [{"ip": "9.9.9.9", "at": "2026-12-04T10:00:00"}]}))
        importer = JSONImporter(verbose=False)
        importer.import_file(str(f))
        assert importer.stats["files_processed"] == 1

    def test_second_import_updates_not_re_inserts(self, db_setup, tmp_path):
        nodes = [make_node_dict(f"1.2.3.{i}") for i in range(3)]
        f = tmp_path / "nodes.json"
        f.write_text(json.dumps(nodes))

        importer = JSONImporter(verbose=False)
        importer.import_file(str(f))
        stats2 = importer.import_file(str(f))

        assert stats2["updated"] == 3
        assert stats2["imported"] == 0

    def test_dict_nodes_key_envelope(self, db_setup, tmp_path):
        payload = {"nodes": [make_node_dict("10.0.0.1"), make_node_dict("10.0.0.2")]}
        f = tmp_path / "wrapped.json"
        f.write_text(json.dumps(payload))

        importer = JSONImporter(verbose=False)
        stats = importer.import_file(str(f))

        assert stats["imported"] == 2

    def test_single_node_dict_with_ip_key(self, db_setup, tmp_path):
        node = make_node_dict("192.168.1.1")
        f = tmp_path / "single.json"
        f.write_text(json.dumps(node))

        importer = JSONImporter(verbose=False)
        stats = importer.import_file(str(f))

        assert stats["imported"] == 1

    def test_arbitrary_key_dict_envelope(self, db_setup, tmp_path):
        payload = {"a": make_node_dict("5.5.5.5"), "b": make_node_dict("6.6.6.6")}
        f = tmp_path / "bykey.json"
        f.write_text(json.dumps(payload))

        importer = JSONImporter(verbose=False)
        stats = importer.import_file(str(f))

        assert stats["imported"] == 2

    def test_nonexistent_file_returns_zero_stats(self, db_setup):
        importer = JSONImporter(verbose=False)
        stats = importer.import_file("/does/not/exist.json")

        assert stats == {"imported": 0, "updated": 0, "skipped": 0, "errors": 0}

    def test_invalid_json_returns_error_count_one(self, db_setup, tmp_path):
        f = tmp_path / "bad.json"
        f.write_text("{ not valid json }")

        importer = JSONImporter(verbose=False)
        stats = importer.import_file(str(f))

        assert stats["errors"] == 1

    def test_empty_list_returns_zero_stats(self, db_setup, tmp_path):
        f = tmp_path / "empty.json"
        f.write_text("[]")

        importer = JSONImporter(verbose=False)
        stats = importer.import_file(str(f))

        assert stats == {"imported": 0, "updated": 0, "skipped": 0, "errors": 0}

    def test_session_none_returns_zero_stats(self, tmp_path, monkeypatch):
        """When get_db_session yields None the importer exits gracefully."""
        from contextlib import contextmanager

        @contextmanager
        def _null_session():
            yield None

        monkeypatch.setattr(_script, "get_db_session", _null_session)

        nodes = [make_node_dict("9.9.9.9")]
        f = tmp_path / "nodes.json"
        f.write_text(json.dumps(nodes))

        importer = JSONImporter(verbose=False)
        stats = importer.import_file(str(f))

        assert stats == {"imported": 0, "updated": 0, "skipped": 0, "errors": 0}


# ===========================================================================
# Section 3b — Import records a Scan provenance row
# ===========================================================================

class TestImportRecordsScan:
    def test_successful_import_creates_completed_scan_row(self, db_setup, tmp_path):
        from src.db.models import Scan

        nodes = [make_node_dict(f"1.2.3.{i}") for i in range(3)]
        f = tmp_path / "nodes_20260513_213234.json"
        f.write_text(json.dumps(nodes))

        JSONImporter(verbose=False).import_file(str(f))

        with _script.get_db_session() as session:
            scans = session.query(Scan).all()
            assert len(scans) == 1
            scan = scans[0]
            assert scan.status == "completed"
            assert scan.credits_used == 0
            assert scan.queries_executed == "json-import:nodes_20260513_213234.json"
            assert scan.total_nodes == 3

    def test_failed_import_leaves_no_completed_scan_row(self, db_setup, tmp_path):
        from src.db.models import Scan

        f = tmp_path / "bad.json"
        f.write_text("{not valid json")

        JSONImporter(verbose=False).import_file(str(f))

        with _script.get_db_session() as session:
            completed = session.query(Scan).filter(Scan.status == "completed").count()
            assert completed == 0


# ===========================================================================
# Section 4 — _import_node and _analyze_risk_level
# ===========================================================================

class TestImportNode:
    def test_skip_when_ip_missing(self, db_setup):
        importer = JSONImporter(verbose=False)
        from src.db.connection import get_db_session
        with get_db_session() as session:
            repo = NodeRepository(session)
            result, _, _ = importer._import_node(repo, {"port": 8333})
        assert result == "skipped"

    def test_rpc_port_sets_critical_and_exposed(self, db_setup):
        importer = JSONImporter(verbose=False)
        from src.db.connection import get_db_session
        node_data = make_node_dict("7.7.7.7", port=8332, product="", banner=JSONRPC_401)
        with get_db_session() as session:
            repo = NodeRepository(session)
            result, _, _ = importer._import_node(repo, node_data)
        assert result == "imported"
        # Verify stored values via a fresh session
        with get_db_session() as session:
            repo = NodeRepository(session)
            node = repo.find_by_ip_port("7.7.7.7", 8332)
            assert node is not None
            assert node.has_exposed_rpc is True
            assert node.risk_level == "CRITICAL"

    def test_analyze_risk_level_critical_for_rpc_port(self):
        importer = JSONImporter(verbose=False)
        assert importer._analyze_risk_level({"port": 8332, "banner": JSONRPC_401}) == "CRITICAL"

    def test_analyze_risk_level_unverified_rpc_port_is_medium(self):
        importer = JSONImporter(verbose=False)
        assert importer._analyze_risk_level({"port": 8332, "banner": ""}) == "MEDIUM"

    def test_analyze_risk_level_other_service_on_rpc_port_is_low(self):
        importer = JSONImporter(verbose=False)
        node = {"port": 8332, "product": "OpenSSH", "version": "7.4",
                "banner": "SSH-2.0-OpenSSH_7.4"}
        assert importer._analyze_risk_level(node) == "LOW"

    def test_other_service_on_rpc_port_stored_low_not_exposed(self, db_setup):
        importer = JSONImporter(verbose=False)
        from src.db.connection import get_db_session
        node_data = make_node_dict("7.7.7.8", port=8332, version="7.4",
                                   product="OpenSSH", banner="SSH-2.0-OpenSSH_7.4")
        with get_db_session() as session:
            importer._import_node(NodeRepository(session), node_data)
        with get_db_session() as session:
            node = NodeRepository(session).find_by_ip_port("7.7.7.8", 8332)
            assert node.risk_level == "LOW"
            assert node.has_exposed_rpc is False
            assert node.is_vulnerable is False

    def test_enrichment_fields_persisted(self, db_setup):
        """Shodan per-host enrichment rides through db-import into the gated
        columns (previously dropped: open_ports/vulns/cpe/isp/org stayed null)."""
        importer = JSONImporter(verbose=False)
        from src.db.connection import get_db_session
        node_data = make_node_dict(
            "8.8.8.8",
            isp="Example ISP",
            cpe=["cpe:2.3:a:bitcoin:bitcoin_core:30.0.0:*:*:*:*:*:*:*"],
            enrichment={
                "all_ports": [8333, 22, 80],
                "all_services": [
                    {"port": 8333, "transport": "tcp", "service": "bitcoin",
                     "product": "Bitcoin", "version": "30.0.0"},
                    {"port": 22, "transport": "tcp", "service": "ssh",
                     "product": "OpenSSH", "version": ""},
                    {"port": 80, "transport": "tcp", "service": "http",
                     "product": "Apache", "version": ""},
                ],
                "vulns": ["CVE-2099-0001"],
                "os": "Linux",
            },
        )
        with get_db_session() as session:
            result, _, _ = importer._import_node(NodeRepository(session), node_data)
        assert result == "imported"
        with get_db_session() as session:
            node = NodeRepository(session).find_by_ip_port("8.8.8.8", 8333)
            assert node.isp == "Example ISP"
            assert node.org == "Example Corp"          # from `organization`
            assert node.os_info == "Linux"
            assert json.loads(node.vulns_json) == ["CVE-2099-0001"]
            assert json.loads(node.cpe_json) == ["cpe:2.3:a:bitcoin:bitcoin_core:30.0.0:*:*:*:*:*:*:*"]
            services = json.loads(node.open_ports_json)
            assert [s["port"] for s in services] == [8333, 22, 80]

    def test_update_without_enrichment_keeps_stored_fields(self, db_setup):
        """A later dump without enrichment must not wipe the stored columns."""
        importer = JSONImporter(verbose=False)
        from src.db.connection import get_db_session
        enriched = make_node_dict("8.8.8.9", enrichment={
            "all_ports": [8333],
            "all_services": [{"port": 8333, "transport": "tcp", "service": "bitcoin",
                              "product": "Bitcoin", "version": "30.0.0"}],
            "vulns": ["CVE-2099-0002"],
        })
        with get_db_session() as session:
            importer._import_node(NodeRepository(session), enriched)
        with get_db_session() as session:
            importer._import_node(NodeRepository(session), make_node_dict("8.8.8.9"))
        with get_db_session() as session:
            node = NodeRepository(session).find_by_ip_port("8.8.8.9", 8333)
            assert json.loads(node.vulns_json) == ["CVE-2099-0002"]
            assert node.open_ports_json is not None

    def test_enrichment_multiple_high_risk_services_raise_risk(self, db_setup):
        """all_ports feeds the classifier: >2 high-risk services = one factor."""
        importer = JSONImporter(verbose=False)
        from src.db.connection import get_db_session
        node_data = make_node_dict("8.8.8.10",
                                   enrichment={"all_ports": [8333, 22, 80, 443]})
        with get_db_session() as session:
            result, risk_level, _ = importer._import_node(NodeRepository(session), node_data)
        assert result == "imported"
        assert risk_level == "MEDIUM"   # the multiple-services factor alone

    def test_banner_vulns_dict_normalized_to_id_list(self, db_setup):
        """Shodan banner `vulns` is an object keyed by CVE id; storing it
        raw would break NodeOut.vulns (List[str]) on authorized reads."""
        importer = JSONImporter(verbose=False)
        from src.db.connection import get_db_session
        node_data = make_node_dict(
            "8.8.8.11",
            vulns={"CVE-2099-0002": {"cvss": 7.5}, "CVE-2099-0001": {"cvss": 5.0}},
        )
        with get_db_session() as session:
            importer._import_node(NodeRepository(session), node_data)
        with get_db_session() as session:
            node = NodeRepository(session).find_by_ip_port("8.8.8.11", 8333)
            assert json.loads(node.vulns_json) == ["CVE-2099-0001", "CVE-2099-0002"]

    def test_shodan_protocol_version_never_becomes_core_version(self, db_setup):
        """#127: a host lookup has Shodan's `version` = 70016 (protocol) and the
        user-agent only in the banner. version comes from the UA; 70016 goes
        to protocol_version."""
        importer = JSONImporter(verbose=False)
        from src.db.connection import get_db_session
        node_data = make_node_dict(
            "8.8.8.14", version="70016",
            banner="Bitcoin:\n  User-Agent: /Satoshi:27.0.0/\n  Version: 70016\n  Lastblock: 979947\n",
        )
        assert "product" not in node_data
        with get_db_session() as session:
            importer._import_node(NodeRepository(session), node_data)
        with get_db_session() as session:
            node = NodeRepository(session).find_by_ip_port("8.8.8.14", 8333)
            assert (node.version, node.protocol_version) == ("27.0.0", 70016)

    def test_non_core_service_stores_no_core_version(self, db_setup):
        importer = JSONImporter(verbose=False)
        from src.db.connection import get_db_session
        node_data = make_node_dict("8.8.8.15", port=8080, version="0.6",
                                   product="SimpleHTTPServer", banner="HTTP/1.0 200 OK")
        with get_db_session() as session:
            importer._import_node(NodeRepository(session), node_data)
        with get_db_session() as session:
            node = NodeRepository(session).find_by_ip_port("8.8.8.15", 8080)
            assert (node.version, node.protocol_version) == (None, None)

    def test_non_core_identity_clears_a_stored_core_version(self, db_setup):
        """CodeRabbit #130: a row that turns out not to be Core loses its
        Core version (the update loop skips None, so it is cleared explicitly)."""
        importer = JSONImporter(verbose=False)
        from src.db.connection import get_db_session
        with get_db_session() as session:
            importer._import_node(NodeRepository(session), make_node_dict("8.8.8.16", port=8332))
        with get_db_session() as session:
            assert NodeRepository(session).find_by_ip_port("8.8.8.16", 8332).version == "30.0.0"
        ssh = make_node_dict("8.8.8.16", port=8332, version="7.4", product="OpenSSH",
                             banner="SSH-2.0-OpenSSH_7.4")
        with get_db_session() as session:
            importer._import_node(NodeRepository(session), ssh)
        with get_db_session() as session:
            assert NodeRepository(session).find_by_ip_port("8.8.8.16", 8332).version is None

    def test_banner_only_dump_keeps_the_stored_p2p_identity(self, db_setup):
        """CodeRabbit #133: a stored P2P user-agent (bcoin) stays on the row
        when a dump brings only a Knots banner; client and version must be
        read from that retained identity, as snapshots and db-reclassify do."""
        from src.db.connection import get_db_session
        from src.db.models import Node
        with get_db_session() as session:
            session.add(Node(ip="8.8.8.20", port=8333, user_agent="/bcoin:2.2.0/",
                             client="bcoin", is_vulnerable=False))
        node_data = make_node_dict(
            "8.8.8.20", banner="Bitcoin:\n  User-Agent: /Satoshi:28.1.0/Knots:20250305/\n")
        node_data.pop("product", None)
        node_data.pop("version", None)
        with get_db_session() as session:
            JSONImporter(verbose=False)._import_node(NodeRepository(session), node_data)
        with get_db_session() as session:
            node = NodeRepository(session).find_by_ip_port("8.8.8.20", 8333)
            assert (node.user_agent, node.client, node.version) == ("/bcoin:2.2.0/", "bcoin", None)

    def test_non_bitcoin_identity_clears_a_stored_client(self, db_setup):
        """A row that turns out not to be a Bitcoin node loses its
        implementation too (the update loop skips None)."""
        from src.db.connection import get_db_session
        with get_db_session() as session:
            importer = JSONImporter(verbose=False)
            importer._import_node(NodeRepository(session), make_node_dict("8.8.8.21", port=8332))
        with get_db_session() as session:
            assert NodeRepository(session).find_by_ip_port("8.8.8.21", 8332).client == "core"
        ssh = make_node_dict("8.8.8.21", port=8332, version="7.4", product="OpenSSH",
                             banner="SSH-2.0-OpenSSH_7.4")
        with get_db_session() as session:
            JSONImporter(verbose=False)._import_node(NodeRepository(session), ssh)
        with get_db_session() as session:
            assert NodeRepository(session).find_by_ip_port("8.8.8.21", 8332).client is None

    def test_legacy_protocol_value_in_version_moves_to_protocol_version(self, db_setup):
        """CodeRabbit #130: a legacy row with version='70015' keeps 70015 as
        protocol_version when an import replaces version with the Core one."""
        from src.db.connection import get_db_session
        from src.db.models import Node
        with get_db_session() as session:
            session.add(Node(ip="8.8.8.17", port=8333, version="70015", is_vulnerable=False))
        node_data = make_node_dict("8.8.8.17")
        node_data.pop("version")
        with get_db_session() as session:
            JSONImporter(verbose=False)._import_node(NodeRepository(session), node_data)
        with get_db_session() as session:
            node = NodeRepository(session).find_by_ip_port("8.8.8.17", 8333)
            assert (node.version, node.protocol_version) == ("30.0.0", 70015)

    def test_upsert_never_overwrites_a_stored_protocol_version(self, db_setup):
        """CodeRabbit #130: scanner saves go through upsert(); a missing or a
        Shodan protocol value must not replace a handshake one."""
        from src.db.connection import get_db_session
        with get_db_session() as session:
            repo = NodeRepository(session)
            for ip, proto in (("8.8.8.18", 70015), ("8.8.8.18", None), ("8.8.8.18", 70016),
                              ("8.8.8.19", None), ("8.8.8.19", 70016)):
                repo.upsert({"ip": ip, "port": 8333, "protocol_version": proto})
                session.flush()
        with get_db_session() as session:
            repo = NodeRepository(session)
            assert repo.find_by_ip_port("8.8.8.18", 8333).protocol_version == 70015
            assert repo.find_by_ip_port("8.8.8.19", 8333).protocol_version == 70016

    def test_older_replay_keeps_vulns_and_cpe_of_newer_banner(self, db_setup):
        """The freshness guard keeps banner+identity on old replays; the
        per-banner vulns/cpe must stay with the stored banner too."""
        importer = JSONImporter(verbose=False)
        from src.db.connection import get_db_session
        newer = make_node_dict("8.8.8.12", timestamp_shodan="2026-12-07T00:00:00",
                               vulns=["CVE-2099-0003"], cpe=["cpe:2.3:a:bitcoin:bitcoin_core:30.0.0:*:*:*:*:*:*:*"])
        older = make_node_dict("8.8.8.12", timestamp_shodan="2026-12-01T00:00:00",
                               vulns=["CVE-2099-0099"], cpe=["cpe:2.3:a:old:old:1:*:*:*:*:*:*:*"])
        with get_db_session() as session:
            importer._import_node(NodeRepository(session), newer)
        with get_db_session() as session:
            importer._import_node(NodeRepository(session), older)
        with get_db_session() as session:
            node = NodeRepository(session).find_by_ip_port("8.8.8.12", 8333)
            assert json.loads(node.vulns_json) == ["CVE-2099-0003"]
            assert json.loads(node.cpe_json) == ["cpe:2.3:a:bitcoin:bitcoin_core:30.0.0:*:*:*:*:*:*:*"]

    def test_update_without_enrichment_keeps_stored_risk_level(self, db_setup):
        """An enrichment-free update reclassifies with the stored services:
        the row keeps its open_ports_json, so the level must not drop."""
        importer = JSONImporter(verbose=False)
        from src.db.connection import get_db_session
        enriched = make_node_dict("8.8.8.13", enrichment={
            "all_ports": [8333, 22, 80, 443],
            "all_services": [{"port": p, "transport": "tcp", "service": "", "product": "",
                              "version": ""} for p in (8333, 22, 80, 443)],
        })
        with get_db_session() as session:
            _, risk_level, _ = importer._import_node(NodeRepository(session), enriched)
        assert risk_level == "MEDIUM"
        with get_db_session() as session:
            _, risk_level, _ = importer._import_node(
                NodeRepository(session), make_node_dict("8.8.8.13"))
        assert risk_level == "MEDIUM"

    def test_non_core_service_version_is_not_vulnerable(self):
        node = {"port": 8080, "product": "SimpleHTTPServer", "version": "0.6"}
        assert db_importer.is_vulnerable_node(node) is False
        assert db_importer.analyze_risk_level(node) == "LOW"

    def test_analyze_risk_level_medium_vulnerable_only(self):
        importer = JSONImporter(verbose=False)
        # /Satoshi:0.18.1/ is vulnerable but no dev flag
        result = importer._analyze_risk_level(
            {"port": 8333, "product": "/Satoshi:0.18.1/", "version": "70015"}
        )
        assert result == "MEDIUM"

    def test_analyze_risk_level_high_vulnerable_plus_dev(self):
        importer = JSONImporter(verbose=False)
        result = importer._analyze_risk_level(
            {"port": 8333, "product": "/Satoshi:0.18.99/", "version": "70015"}
        )
        assert result == "HIGH"

    def test_analyze_risk_level_low_safe_node(self):
        importer = JSONImporter(verbose=False)
        result = importer._analyze_risk_level(
            {"port": 8333, "version": "/Satoshi:30.0.0/"}
        )
        assert result == "LOW"


# ===========================================================================
# Section 5 — _is_vulnerable_version
# ===========================================================================

class TestIsVulnerableVersion:
    def test_old_version_is_vulnerable(self):
        importer = JSONImporter(verbose=False)
        assert importer._is_vulnerable_version("/Satoshi:0.18.1/") is True

    def test_modern_version_not_vulnerable(self):
        importer = JSONImporter(verbose=False)
        assert importer._is_vulnerable_version("/Satoshi:30.0.0/") is False

    def test_garbage_string_not_vulnerable(self):
        importer = JSONImporter(verbose=False)
        assert importer._is_vulnerable_version("garbage") is False

    def test_empty_string_not_vulnerable(self):
        importer = JSONImporter(verbose=False)
        assert importer._is_vulnerable_version("") is False

    def test_malformed_satoshi_version_no_raise(self):
        importer = JSONImporter(verbose=False)
        # Triggers the except branch in the version parsing
        assert importer._is_vulnerable_version("/Satoshi:0.abc/") is False


# ===========================================================================
# Section 6 — _extract_timestamp
# ===========================================================================

class TestExtractTimestamp:
    def test_full_datetime_filename(self):
        importer = JSONImporter(verbose=False)
        result = importer._extract_timestamp("nodes_20240115_120000.json")
        assert result == datetime(2024, 1, 15, 12, 0, 0)

    def test_date_only_filename(self):
        importer = JSONImporter(verbose=False)
        result = importer._extract_timestamp("nodes_20240115.json")
        assert result.year == 2024
        assert result.month == 1
        assert result.day == 15

    def test_no_date_returns_recent_time(self):
        importer = JSONImporter(verbose=False)
        before = datetime.now(timezone.utc).replace(tzinfo=None)
        result = importer._extract_timestamp("nodes.json")
        after = datetime.now(timezone.utc).replace(tzinfo=None)
        assert before - timedelta(seconds=5) <= result <= after + timedelta(seconds=5)


# ===========================================================================
# Section 7 — import_directory
# ===========================================================================

class TestImportDirectory:
    def test_two_files_imports_all_nodes(self, db_setup, tmp_path):
        for idx in range(2):
            nodes = [make_node_dict(f"{idx}.0.0.{i}") for i in range(3)]
            (tmp_path / f"file{idx}.json").write_text(json.dumps(nodes))

        importer = JSONImporter(verbose=False)
        stats = importer.import_directory(str(tmp_path))

        assert stats["files_processed"] == 2
        assert stats["nodes_imported"] == 6

    def test_nonexistent_directory_returns_empty_stats(self, db_setup):
        importer = JSONImporter(verbose=False)
        stats = importer.import_directory("/nonexistent/dir/path")
        assert stats["files_processed"] == 0


# ===========================================================================
# Section 8 — main() CLI entry point
# ===========================================================================

class TestMain:
    """All main() tests mock DB functions to avoid real DB access."""

    def _patch_db(self, monkeypatch, configured=True, init_ok=True):
        monkeypatch.setattr(_script, "is_database_configured", lambda: configured)
        monkeypatch.setattr(_script, "init_db", lambda: init_ok)

    def test_no_argv_raises_exit_1(self, monkeypatch):
        self._patch_db(monkeypatch)
        monkeypatch.setattr(sys, "argv", ["import_json_to_db.py"])
        with pytest.raises(SystemExit) as exc:
            _script.main()
        assert exc.value.code == 1

    def test_database_not_configured_exits_1(self, monkeypatch, tmp_path):
        self._patch_db(monkeypatch, configured=False)
        monkeypatch.setattr(sys, "argv", ["prog", str(tmp_path / "f.json")])
        with pytest.raises(SystemExit) as exc:
            _script.main()
        assert exc.value.code == 1

    def test_init_db_failure_exits_1(self, monkeypatch, tmp_path):
        self._patch_db(monkeypatch, configured=True, init_ok=False)
        monkeypatch.setattr(sys, "argv", ["prog", str(tmp_path / "f.json")])
        with pytest.raises(SystemExit) as exc:
            _script.main()
        assert exc.value.code == 1

    def test_all_flag_calls_import_directory(self, monkeypatch):
        self._patch_db(monkeypatch)
        monkeypatch.setattr(sys, "argv", ["prog", "--all"])

        mock_importer = MagicMock()
        mock_importer.stats = {"files_processed": 0, "nodes_imported": 0,
                               "nodes_updated": 0, "nodes_skipped": 0, "errors": 0}
        with patch.object(_script, "JSONImporter", return_value=mock_importer):
            _script.main()

        mock_importer.import_directory.assert_called_once_with("output/raw_data")

    def test_dir_flag_calls_import_directory_with_path(self, monkeypatch):
        self._patch_db(monkeypatch)
        monkeypatch.setattr(sys, "argv", ["prog", "--dir", "/tmp/testdir"])

        mock_importer = MagicMock()
        mock_importer.stats = {"files_processed": 0, "nodes_imported": 0,
                               "nodes_updated": 0, "nodes_skipped": 0, "errors": 0}
        with patch.object(_script, "JSONImporter", return_value=mock_importer):
            _script.main()

        mock_importer.import_directory.assert_called_once_with("/tmp/testdir")

    def test_file_arg_calls_import_file(self, monkeypatch):
        self._patch_db(monkeypatch)
        monkeypatch.setattr(sys, "argv", ["prog", "/tmp/nodes.json"])

        mock_importer = MagicMock()
        mock_importer.stats = {"files_processed": 0, "nodes_imported": 0,
                               "nodes_updated": 0, "nodes_skipped": 0, "errors": 0}
        with patch.object(_script, "JSONImporter", return_value=mock_importer):
            _script.main()

        mock_importer.import_file.assert_called_once_with("/tmp/nodes.json")


class TestIpListProvenanceTag:
    def _tags(self, ip, port=8333):
        from src.db.connection import get_db_session
        with get_db_session() as session:
            node = NodeRepository(session).find_by_ip_port(ip, port)
            return json.loads(node.tags_json or "[]")

    def _import(self, node_data):
        importer = JSONImporter(verbose=False)
        from src.db.connection import get_db_session
        with get_db_session() as session:
            importer._import_node(NodeRepository(session), node_data)

    def test_source_tag_from_dump_is_used(self, db_setup):
        self._import(make_node_dict("7.7.7.1", query="ip-list:peers.txt", source_tag="peer-observer"))
        assert self._tags("7.7.7.1") == ["peer-observer"]

    def test_legacy_dump_without_source_tag_gets_neutral_tag(self, db_setup):
        self._import(make_node_dict("7.7.7.2", query="ip-list:peers.txt"))
        assert self._tags("7.7.7.2") == ["ip-list"]

    def test_query_scan_gets_no_provenance_tag(self, db_setup):
        self._import(make_node_dict("7.7.7.3", query="product:Satoshi"))
        assert self._tags("7.7.7.3") == []

    def test_reimport_merges_tags(self, db_setup):
        self._import(make_node_dict("7.7.7.4", query="ip-list:a.txt", source_tag="peer-observer"))
        self._import(make_node_dict("7.7.7.4", query="ip-list:b.txt", source_tag="getnodeaddresses"))
        assert self._tags("7.7.7.4") == ["peer-observer", "getnodeaddresses"]

    def test_invalid_source_tag_falls_back_to_neutral(self, db_setup):
        # A crafted tag such as `not"tor` would smuggle the substring `"tor"`
        # into tags_json, where the tor risk filter matches it but the
        # classifier does not. The importer normalizes it instead.
        self._import(make_node_dict("7.7.7.5", query="ip-list:hosts.txt", source_tag='not"tor'))
        assert self._tags("7.7.7.5") == ["ip-list"]


# ===========================================================================
# Section 9 — shared importer module (src/db/importer.py)
# ===========================================================================

class TestSharedImporterHelpers:
    def test_merge_tag_invalid_json_resets(self):
        assert json.loads(db_importer.merge_tag("{not json", "x")) == ["x"]

    def test_merge_tag_non_list_json_resets(self):
        assert json.loads(db_importer.merge_tag('{"a": 1}', "x")) == ["x"]

    def test_merge_tag_existing_tag_not_duplicated(self):
        assert json.loads(db_importer.merge_tag('["x"]', "x")) == ["x"]

    def test_is_vulnerable_version_without_scanner_config(self, monkeypatch):
        # Force the `from src.scanner import Config` ImportError branch; the
        # fallback heuristic must still classify the version.
        monkeypatch.setitem(sys.modules, "src.scanner", None)
        assert db_importer.is_vulnerable_version("/Satoshi:0.18.1/") is True

    def test_extract_nodes_single_object(self):
        assert db_importer.extract_nodes({"ip": "1.2.3.4"}) == [{"ip": "1.2.3.4"}]

    def test_extract_nodes_arbitrary_mapping(self):
        data = {"a": {"ip": "1.1.1.1"}, "b": {"ip": "2.2.2.2"}}
        assert db_importer.extract_nodes(data) == [{"ip": "1.1.1.1"}, {"ip": "2.2.2.2"}]

    def test_extract_nodes_scalar_returns_empty(self):
        assert db_importer.extract_nodes(42) == []


class TestImportDump:
    def test_empty_dump_returns_zero_stats_without_scan_row(self, db_setup):
        from src.db.connection import get_db_session
        from src.db.models import Scan

        with get_db_session() as session:
            stats = db_importer.import_dump({"nodes": []}, session)
        assert stats == {"imported": 0, "updated": 0, "skipped": 0, "errors": 0}
        with get_db_session() as session:
            assert session.query(Scan).count() == 0

    def test_vulnerable_nodes_counted_in_scan_row(self, db_setup):
        from src.db.connection import get_db_session
        from src.db.models import Scan

        with get_db_session() as session:
            stats = db_importer.import_dump(
                {"nodes": [make_node_dict("1.2.3.4", version="/Satoshi:0.18.1/")]},
                session,
            )
        assert stats["imported"] == 1
        with get_db_session() as session:
            scan = session.query(Scan).one()
            assert scan.vulnerable_nodes == 1

    def test_node_error_counted_and_import_continues(self, db_setup, monkeypatch):
        from src.db.connection import get_db_session

        monkeypatch.setattr(
            db_importer, "import_node", MagicMock(side_effect=RuntimeError("boom"))
        )
        with get_db_session() as session:
            stats = db_importer.import_dump(
                {"nodes": [{"ip": "1.2.3.4"}, make_node_dict("5.6.7.8")]},
                session,
            )
        assert stats == {"imported": 0, "updated": 0, "skipped": 0, "errors": 2}


# ===========================================================================
# Section 10 — __main__ entry point guard
# ===========================================================================

class TestMainGuard:
    def test_dunder_main_executes_main(self, monkeypatch):
        import runpy

        monkeypatch.setattr("src.db.connection.is_database_configured", lambda: True)
        monkeypatch.setattr("src.db.connection.init_db", lambda: True)
        monkeypatch.setattr(sys, "argv", ["import_json_to_db.py"])

        script_path = Path(__file__).resolve().parent.parent / "scripts" / "import_json_to_db.py"
        with pytest.raises(SystemExit) as exc:
            runpy.run_path(str(script_path), run_name="__main__")
        assert exc.value.code == 1
