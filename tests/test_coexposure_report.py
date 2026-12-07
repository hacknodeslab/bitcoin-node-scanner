"""Tests for scripts/coexposure_report.py — aggregate co-exposure report."""
import json
import sqlite3
import sys
from datetime import datetime
from pathlib import Path

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))

import coexposure_report as cr  # noqa: E402
from src.db.models import Base, Node  # noqa: E402

TEST_IP_PREFIX = "198.51.100."  # TEST-NET-2, never a real node


def _svc(port, service, product="", version=""):
    return {"port": port, "transport": "tcp", "service": service,
            "product": product, "version": version}


@pytest.fixture
def db_file(tmp_path):
    path = tmp_path / "nodes.db"
    engine = create_engine(f"sqlite:///{path}")
    Base.metadata.create_all(engine)
    nodes = [
        # Core node with SSH + HTTP besides P2P, and Shodan host vulns
        dict(port=8333, user_agent="/Satoshi:28.1.0/", network="ipv4", os_info="Linux",
             open_ports_json=json.dumps([
                 _svc(8333, "bitcoin"),
                 _svc(22, "ssh", "OpenSSH", "8.9p1 Ubuntu-3ubuntu0.10"),
                 _svc(80, "http", "Apache httpd", "2.4.52"),
             ]),
             vulns_json=json.dumps(["CVE-2024-6387", "CVE-2023-38408"]),
             shodan_checked_at=datetime(2026, 12, 1, 10), last_reachable_at=datetime(2026, 12, 7, 10)),
        # P2P only
        dict(port=8333, user_agent="/Satoshi:29.0.0/", network="ipv4",
             open_ports_json=json.dumps([_svc(8333, "bitcoin")]),
             shodan_checked_at=datetime(2026, 12, 5, 10)),
        # Non-Core node, SSH with no banner on 22, https panel
        dict(port=8333, user_agent="/btcd:0.24.2/", network="ipv6",
             open_ports_json=json.dumps([_svc(22, "ssh"), _svc(443, "https", "nginx")]),
             vulns_json=json.dumps(["CVE-2024-6387"])),
        # Never enriched — counted in total only
        dict(port=8333, user_agent="/Satoshi:27.0.0/", network="ipv4"),
        # Corrupt JSON is skipped, not fatal
        dict(port=8333, user_agent="/Satoshi:27.0.0/", network="ipv4",
             open_ports_json="{not json", vulns_json="nope"),
        # Excluded: onion and example nodes
        dict(port=8333, user_agent="/Satoshi:28.0.0/", network="onion",
             open_ports_json=json.dumps([_svc(22, "ssh")])),
        dict(port=8333, user_agent="/Satoshi:28.0.0/", network="ipv4", is_example=True,
             open_ports_json=json.dumps([_svc(22, "ssh")])),
    ]
    with Session(engine) as session:
        for i, kw in enumerate(nodes):
            kw.setdefault("is_example", False)
            session.add(Node(ip=f"{TEST_IP_PREFIX}{i + 1}", **kw))
        session.commit()
    engine.dispose()
    return path


def test_openssh_bucket():
    assert cr.openssh_bucket("OpenSSH 8.9p1 Ubuntu-3ubuntu0.10") == "8.9"
    assert cr.openssh_bucket("OpenSSH 10.0p2") == "10.0"
    assert cr.openssh_bucket("OpenSSH 7.4") == "other"
    assert cr.openssh_bucket("1" * 100_000) == "other"


def test_open_readonly_refuses_writes(db_file):
    con = cr.open_readonly(str(db_file))
    with pytest.raises(sqlite3.OperationalError):
        con.execute("delete from nodes")
    con.close()


def test_open_readonly_cannot_inject_uri_params(tmp_path):
    with pytest.raises(FileNotFoundError):
        cr.open_readonly(str(tmp_path / "x.db?mode=rwc"))
    assert list(tmp_path.iterdir()) == []  # nothing created


def test_open_readonly_rejects_directory(tmp_path):
    with pytest.raises(FileNotFoundError):
        cr.open_readonly(str(tmp_path))


def test_summarise(db_file):
    con = cr.open_readonly(str(db_file))
    s = cr.summarise(cr.load_rows(con))
    con.close()

    assert s["total"] == 5            # onion + example excluded
    assert s["with_ports"] == 4       # never-enriched node excluded
    assert s["core"] == 3
    assert s["reachable"] == 1
    assert s["checked_range"] == ("2026-12-01", "2026-12-05")
    assert s["any_extra"] == 2
    assert s["extra_count"] == {2: 2, 0: 1}  # corrupt JSON row skipped
    assert s["svc_nodes"] == {"ssh": 2, "http": 1, "https": 1}
    assert s["port_nodes"] == {22: 2, 80: 1, 443: 1}
    assert s["ssh_ver"] == {"OpenSSH 8.9p1 Ubuntu-3ubuntu0.10": 1, "(no banner)": 1}
    assert s["openssh"] == {"8.9": 1, "other": 1}
    assert s["http_prod"] == {"Apache httpd": 1, "nginx": 1}
    assert s["vuln_nodes"] == 2
    assert s["vulns"] == {"CVE-2024-6387": 2, "CVE-2023-38408": 1}
    assert s["os"]["Linux"] == 1


def test_summarise_empty():
    s = cr.summarise([])
    assert s["total"] == 0 and s["checked_range"] is None
    assert "clearnet nodes: 0" in cr.render(s)  # no division by zero


def test_main_prints_aggregates_only(db_file, capsys):
    assert cr.main(["coexposure_report.py", str(db_file)]) == 0
    out = capsys.readouterr().out
    assert "clearnet nodes: 5" in out
    assert "shodan_checked_at range: 2026-12-01 .. 2026-12-05" in out
    assert "CVE-2024-6387" in out
    assert TEST_IP_PREFIX not in out  # never prints IPs


def test_main_missing_db(tmp_path, capsys):
    assert cr.main(["coexposure_report.py", str(tmp_path / "missing.db")]) == 1
    assert "error:" in capsys.readouterr().err
