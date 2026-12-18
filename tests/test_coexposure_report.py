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
    assert cr.openssh_bucket("OpenSSH 7.4") == "7.4"          # no portable suffix
    assert cr.openssh_bucket("OpenSSH 8.9.1") == "other"      # longer dotted number
    assert cr.openssh_bucket("OpenSSH 1.8.9p1") == "other"
    assert cr.openssh_bucket("OpenSSH") == "other"
    assert cr.openssh_bucket("Dropbear sshd 2022.83") == "non-OpenSSH"
    assert cr.openssh_bucket("(no banner)") == "non-OpenSSH"
    assert cr.openssh_bucket("OpenSSH " + "1" * 100_000) == "other"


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
    assert s["sig_nodes"] == {(22, 80): 1, (22, 443): 1}
    assert s["svc_nodes"] == {"ssh": 2, "http": 1, "https": 1}
    assert s["port_nodes"] == {22: 2, 80: 1, 443: 1}
    assert s["ssh_ver"] == {"OpenSSH 8.9p1 Ubuntu-3ubuntu0.10": 1, "(no banner)": 1}
    assert s["openssh"] == {"8.9": 1, "non-OpenSSH": 1}
    assert s["http_prod"] == {"Apache httpd": 1, "nginx": 1}
    assert s["vuln_nodes"] == 2
    assert s["vulns"] == {"CVE-2024-6387": 2, "CVE-2023-38408": 1}
    assert s["os"]["Linux"] == 1


def test_tarpits_excluded_and_rules_counted():
    """node-distro-fingerprint: a >100-port host is left out of every count;
    rules are counted (unverified ones marked), aggregates only."""
    def row(services, ua="/Satoshi:29.2.0/"):
        return (8333, ua, json.dumps(services), None, None, None, None)

    raspiblitz = [_svc(8333, "bitcoin"),
                  dict(_svc(443, "https", "nginx"), http_title="RaspiBlitz No WebUI"),
                  _svc(8080, "https"), _svc(10009, "auto")]
    btcpay = [_svc(8333, "bitcoin"), dict(_svc(80, "http"), http_title="BTCPay Server")]
    tarpit = [_svc(p, "auto") for p in range(1, 300)]
    s = cr.summarise([row(raspiblitz), row(btcpay), row(tarpit)])
    assert s["tarpits"] == 1
    assert s["with_ports"] == 2
    assert s["sig_nodes"] == {(443, 8080, 10009): 1, (80,): 1}  # no tarpit signature
    assert s["rule_nodes"] == {"lnd-port-pair": 1, "raspiblitz": 1, "btcpay": 1}
    assert s["identity_fields"] == 2
    out = cr.render(s)
    assert "tarpits excluded (>100 open ports): 1" in out
    assert "BTCPay Server *" in out and "RaspiBlitz *" not in out


def test_tarpit_threshold_read_from_dotenv(tmp_path, monkeypatch):
    """CodeRabbit #137: the standalone report honours .env like DATABASE_URL."""
    monkeypatch.delenv("FINGERPRINT_TARPIT_PORTS", raising=False)
    monkeypatch.chdir(tmp_path)
    (tmp_path / ".env").write_text("FINGERPRINT_TARPIT_PORTS=2\n")
    three = (8333, "/Satoshi:29.2.0/", json.dumps([_svc(p, "auto") for p in (1, 2, 3)]),
             None, None, None, None)
    s = cr.summarise([three], rules=[])
    assert s["tarpits"] == 1 and s["tarpit_threshold"] == 2
    monkeypatch.setenv("FINGERPRINT_TARPIT_PORTS", "50")   # environment wins
    assert cr.summarise([three], rules=[])["tarpits"] == 0


def test_summarise_empty():
    s = cr.summarise([])
    assert s["total"] == 0 and s["checked_range"] is None
    assert "clearnet nodes: 0" in cr.render(s)  # no division by zero


@pytest.fixture
def no_db_env(monkeypatch, tmp_path):
    """Run from an empty cwd with no DATABASE_URL in the environment."""
    monkeypatch.delenv("DATABASE_URL", raising=False)
    monkeypatch.chdir(tmp_path)
    return tmp_path


def test_main_prints_aggregates_only(db_file, capsys, monkeypatch):
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{db_file}")
    assert cr.main(["coexposure_report.py"]) == 0
    out = capsys.readouterr().out
    assert "clearnet nodes: 5" in out
    assert "shodan_checked_at range: 2026-12-01 .. 2026-12-05" in out
    assert "CVE-2024-6387" in out
    assert "22+80" in out and "22+443" in out  # port-set signatures
    assert TEST_IP_PREFIX not in out  # never prints IPs


def test_main_rejects_path_arguments(db_file, capsys):
    assert cr.main(["coexposure_report.py", str(db_file)]) == 2
    assert "no arguments" in capsys.readouterr().err


def test_main_missing_db(no_db_env, capsys):
    assert cr.main(["coexposure_report.py"]) == 1     # default ./bitcoin_scanner.db absent
    assert "error:" in capsys.readouterr().err
    assert list(no_db_env.iterdir()) == []            # nothing created


def test_main_rejects_non_sqlite(capsys, monkeypatch):
    monkeypatch.setenv("DATABASE_URL", "postgresql://u:secret@db/scanner")
    assert cr.main(["coexposure_report.py"]) == 1
    err = capsys.readouterr().err
    assert "only SQLite" in err and "secret" not in err  # never echoes credentials


def test_database_url_precedence(no_db_env, monkeypatch):
    assert cr.database_url() == cr.DEFAULT_DATABASE_URL
    (no_db_env / ".env").write_text(
        "# comment\nOTHER=1\nexport DATABASE_URL='sqlite:///./from_env_file.db'\n")
    assert cr.database_url() == "sqlite:///./from_env_file.db"
    monkeypatch.setenv("DATABASE_URL", "sqlite:///./from_environ.db")
    assert cr.database_url() == "sqlite:///./from_environ.db"


def test_sqlite_path(tmp_path):
    assert cr.sqlite_path("sqlite:///./x.db", cwd=tmp_path) == tmp_path / "x.db"
    assert cr.sqlite_path("sqlite:////abs/x.db?timeout=5") == Path("/abs/x.db")
    with pytest.raises(ValueError):
        cr.sqlite_path("mysql://h/db")


def test_main_reads_dotenv_in_cwd(db_file, no_db_env, capsys):
    (no_db_env / ".env").write_text(f"DATABASE_URL=sqlite:///{db_file}\n")
    assert cr.main(["coexposure_report.py"]) == 0
    assert "clearnet nodes: 5" in capsys.readouterr().out
