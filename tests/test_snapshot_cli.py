"""CLI-level tests for db-snapshot and the freshness snapshot block."""
import argparse
import os
from contextlib import contextmanager
from datetime import datetime
from unittest.mock import patch

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from src.db.models import Base, DailySnapshot, Node


def _make_backup(path, timestamp="20261203T060000"):
    """Create a minimal backup DB file with one node (as in test_snapshot_backfill)."""
    engine = create_engine(f"sqlite:///{path}")
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine)()
    now = datetime(2026, 12, 5, 12, 0, 0)
    session.add(Node(ip="1.1.1.1", port=8333, network="ipv4",
                     user_agent="/Satoshi:29.1/",
                     first_seen=now, last_seen=now, last_reachable_at=now))
    session.commit()
    session.close()
    engine.dispose()
    target = os.path.join(os.path.dirname(path), f"bitcoin_scanner-{timestamp}.db")
    os.rename(path, target)
    return target


@pytest.fixture
def cli_env(db_session, tmp_path, monkeypatch):
    """Point src.db.cli at the in-memory test session."""
    monkeypatch.setenv("BLOCKLIST_CACHE_DIR", str(tmp_path / "bl"))
    monkeypatch.setenv("BACKUP_DIR", str(tmp_path))

    @contextmanager
    def _session():
        yield db_session

    with patch("src.db.cli.is_database_configured", return_value=True), \
         patch("src.db.cli.init_db"), \
         patch("src.db.cli.get_db_session", _session):
        yield db_session


def _snapshot_args(**kwargs):
    defaults = {"date": None, "from_db": None, "backfill": None}
    defaults.update(kwargs)
    return argparse.Namespace(**defaults)


def _seed_node(db_session):
    now = datetime(2026, 12, 5, 12, 0, 0)
    db_session.add(Node(ip="9.9.9.9", port=8333, network="ipv4",
                        user_agent="/Satoshi:29.1/",
                        first_seen=now, last_seen=now, last_reachable_at=now))
    db_session.commit()


class TestCmdSnapshot:
    def test_today_row(self, cli_env, capsys):
        from src.db.cli import cmd_snapshot

        _seed_node(cli_env)
        result = cmd_snapshot(_snapshot_args())
        assert result == 0
        out = capsys.readouterr().out
        assert "Snapshot upserted" in out
        row = cli_env.query(DailySnapshot).one()
        assert row.nodes_total == 1

    def test_backfill_report(self, cli_env, tmp_path, capsys):
        from src.db.cli import cmd_snapshot

        backup_dir = tmp_path / "backups"
        backup_dir.mkdir()
        _make_backup(backup_dir / "tmp.db")
        result = cmd_snapshot(_snapshot_args(backfill=str(backup_dir)))
        assert result == 0
        out = capsys.readouterr().out
        assert "SNAPSHOT BACKFILL COMPLETE" in out
        assert "Inserted:            1" in out

    def test_date_from_backup_insert_then_skip(self, cli_env, tmp_path, capsys):
        from src.db.cli import cmd_snapshot

        backup = _make_backup(tmp_path / "tmp.db")
        args = _snapshot_args(date="2026-12-03", from_db=backup)
        assert cmd_snapshot(args) == 0
        assert "Inserted snapshot for 2026-12-03" in capsys.readouterr().out
        # Same date again: additive-only → skipped.
        assert cmd_snapshot(args) == 0
        assert "never overwritten" in capsys.readouterr().out

    def test_bad_date_and_missing_from_db(self, cli_env, capsys):
        from src.db.cli import cmd_snapshot

        assert cmd_snapshot(_snapshot_args(date="not-a-date", from_db="x.db")) == 1
        assert "YYYY-MM-DD" in capsys.readouterr().out
        assert cmd_snapshot(_snapshot_args(date="2026-12-03")) == 1
        assert "requires --from-db" in capsys.readouterr().out

    def test_unreadable_backup(self, cli_env, capsys):
        from src.db.cli import cmd_snapshot

        result = cmd_snapshot(_snapshot_args(date="2026-12-03", from_db="/nope.db"))
        assert result == 1
        assert "cannot read backup" in capsys.readouterr().out


class TestFreshnessSnapshotBlock:
    def test_reports_latest_row(self, db_session):
        from src.db.freshness import collect_freshness

        db_session.add(DailySnapshot(
            date="2026-12-05", nodes_total=1,
            created_at=datetime(2026, 12, 5, 12, 0, 0)))
        db_session.commit()
        data = collect_freshness(db_session)
        assert data["snapshot"]["date"] == "2026-12-05"
        assert data["snapshot"]["created_at"] is not None

    def test_missing_table_reports_none(self, db_session):
        from sqlalchemy import text
        from src.db.freshness import collect_freshness

        db_session.execute(text("DROP TABLE daily_snapshot"))
        data = collect_freshness(db_session)
        assert data["snapshot"] is None


class TestSnapshotRepositoryDates:
    def test_get_dates(self, db_session):
        from src.db.repositories import SnapshotRepository

        repo = SnapshotRepository(db_session)
        repo.upsert({"date": "2026-12-01", "created_at": datetime(2026, 12, 1)})
        repo.upsert({"date": "2026-12-02", "created_at": datetime(2026, 12, 2)})
        db_session.commit()
        assert repo.get_dates() == ["2026-12-01", "2026-12-02"]


class TestAddrGossipSnapshotPayload:
    def test_fleets_error_omits_key(self, db_session, monkeypatch):
        """Old backups / broken gossip table: the key is omitted, not fatal."""
        import src.db.repositories.addr_gossip_repository as ag_repo
        from src.db import snapshot

        def boom(*args, **kwargs):
            raise RuntimeError("no table")
        monkeypatch.setattr(ag_repo, "fleets_summary", boom)
        values = snapshot.compute_snapshot_values(db_session)
        assert "addr_gossip_fleets" not in __import__("json").loads(
            values["payload_json"])

    def test_fleets_populated(self, db_session, monkeypatch):
        import json
        from src.db import snapshot
        values = snapshot.compute_snapshot_values(db_session)
        payload = json.loads(values["payload_json"])
        fleets = payload["addr_gossip_fleets"]
        assert fleets["window_days"] == 7
        assert fleets["last_import"] is None
        assert {f["port"] for f in fleets["fleets"]} == {
            58333, 39388, 9333, 28333}
