"""db-reclassify: recompute risk_level / has_exposed_rpc / is_dev_version in place."""
import argparse
from contextlib import contextmanager
from unittest.mock import patch

import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from src.db.cli import cmd_reclassify, main
from src.db.models import Base, Node

JSONRPC_401 = 'HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm="jsonrpc"\r\n'


@pytest.fixture
def Session():
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False},
                           poolclass=StaticPool)
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine)
    with factory() as s:
        # Stored with the old rule: anything on 8332 = CRITICAL + exposed.
        s.add_all([
            Node(ip="10.0.0.1", port=8332, user_agent="OpenSSH", version="7.4",
                 banner="SSH-2.0-OpenSSH_7.4", risk_level="CRITICAL", has_exposed_rpc=True),
            Node(ip="10.0.0.2", port=8332, user_agent=None, version=None, banner="",
                 risk_level="CRITICAL", has_exposed_rpc=True),
            Node(ip="10.0.0.3", port=8332, user_agent=None, banner=JSONRPC_401,
                 risk_level="CRITICAL", has_exposed_rpc=True),
            Node(ip="10.0.0.4", port=8080, user_agent="SimpleHTTPServer", version="0.6",
                 banner="HTTP/1.0 200 OK", risk_level="LOW", has_exposed_rpc=False),
            Node(ip="10.0.0.5", port=8333, user_agent="/Satoshi:0.18.0/", version="70015",
                 banner="", risk_level="LOW", has_exposed_rpc=False),
        ])
        s.commit()
    yield factory
    engine.dispose()


def _run(Session, dry_run):
    @contextmanager
    def fake_session():
        s = Session()
        try:
            yield s
        finally:
            s.close()

    with patch("src.db.cli.is_database_configured", return_value=True), \
         patch("src.db.cli.init_db"), \
         patch("src.db.cli.get_db_session", fake_session):
        return cmd_reclassify(argparse.Namespace(dry_run=dry_run))


def _levels(Session):
    with Session() as s:
        return {n.ip: (n.risk_level, n.has_exposed_rpc) for n in s.scalars(select(Node))}


def test_dry_run_reports_without_writing(Session, capsys):
    stored = _levels(Session)
    assert _run(Session, dry_run=True) == 0
    assert _levels(Session) == stored
    out = capsys.readouterr().out
    assert "dry run" in out
    assert "CRITICAL         3       1" in out
    # risk changes on .1 .2 .5, version fixes on .1 .4 .5 → 4 distinct nodes
    assert "Version fixed: 3" in out
    assert "Nodes changed: 4" in out


def test_apply_rewrites_stale_classifications(Session, capsys):
    assert _run(Session, dry_run=False) == 0
    assert _levels(Session) == {
        "10.0.0.1": ("LOW", False),        # OpenSSH on 8332
        "10.0.0.2": ("MEDIUM", False),     # silent 8332: unverified
        "10.0.0.3": ("CRITICAL", True),    # JSON-RPC signature
        "10.0.0.4": ("LOW", False),        # SimpleHTTPServer 0.6
        "10.0.0.5": ("MEDIUM", False),     # Core 0.18.0: vulnerable version
    }
    # #127: version holds only the Core version from the user-agent; Shodan's
    # protocol version moves to protocol_version, non-Core services get None.
    with Session() as sess:
        rows = {n.ip: (n.version, n.protocol_version) for n in sess.scalars(select(Node))}
    assert rows["10.0.0.5"] == ("0.18.0", 70015)
    assert rows["10.0.0.1"] == (None, None)       # OpenSSH "7.4" is not a Core version
    assert rows["10.0.0.4"] == (None, None)       # SimpleHTTPServer "0.6"
    # Idempotent
    capsys.readouterr()
    _run(Session, dry_run=False)
    assert "Nodes changed: 0" in capsys.readouterr().out


def test_cli_entrypoint_dispatches(Session):
    with patch("src.db.cli.cmd_reclassify", return_value=0) as cmd, \
         patch("sys.argv", ["cli", "db-reclassify", "--dry-run"]):
        assert main() == 0
    assert cmd.call_args[0][0].dry_run is True


def test_requires_database(capsys):
    with patch("src.db.cli.is_database_configured", return_value=False):
        assert cmd_reclassify(argparse.Namespace(dry_run=True)) == 1


def test_reclassify_reads_version_from_banner_user_agent(Session, capsys):
    """Shodan host lookup: no stored user_agent, the UA is only in the banner."""
    with Session() as s:
        s.add(Node(ip="10.0.0.6", port=8333, user_agent=None, version="70016",
                   banner="Bitcoin:\n  User-Agent: /Satoshi:27.0.0/\n  Version: 70016\n  Lastblock: 979947\n",
                   risk_level="LOW", has_exposed_rpc=False))
        s.commit()
    assert _run(Session, dry_run=False) == 0
    with Session() as s:
        node = s.scalars(select(Node).where(Node.ip == "10.0.0.6")).one()
        assert (node.version, node.protocol_version) == ("27.0.0", 70016)


def test_reclassify_sets_the_implementation(Session, capsys):
    """#132: db-reclassify fills nodes.client from the user-agent/banner."""
    with Session() as s:
        s.add(Node(ip="10.0.0.7", port=8333, user_agent="/Satoshi:29.3.0/Knots:20260210/",
                   risk_level="LOW", has_exposed_rpc=False))
        s.commit()
    assert _run(Session, dry_run=False) == 0
    with Session() as s:
        clients = {n.ip: n.client for n in s.scalars(select(Node))}
    assert clients["10.0.0.7"] == "knots"
    assert clients["10.0.0.5"] == "core"      # /Satoshi:0.18.0/
    assert clients["10.0.0.1"] is None        # "OpenSSH" is not a P2P user-agent: no implementation
    assert clients["10.0.0.2"] is None        # nothing to read
