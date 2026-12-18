"""Tests for src/db/snapshot_backfill.py (openspec add-aggregated-time-series)."""
import json
import os
from datetime import datetime

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from src.db.models import Base, Node, DailySnapshot
from src.db.snapshot import compute_snapshot_values, upsert_snapshot
from src.db.snapshot_backfill import (
    backfill_snapshots, compute_from_backup, _backup_timestamp,
)

NOW = datetime(2026, 12, 5, 12, 0, 0)


@pytest.fixture(autouse=True)
def _backup_dir(tmp_path, monkeypatch):
    monkeypatch.setenv("BACKUP_DIR", str(tmp_path))


def _make_backup(path, timestamp="20261203T060000"):
    """Create a minimal backup DB file with one node."""
    engine = create_engine(f"sqlite:///{path}")
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine)()
    session.add(Node(ip="1.1.1.1", port=8333, network="ipv4",
                     user_agent="/Satoshi:29.1/",
                     first_seen=NOW, last_seen=NOW, last_reachable_at=NOW))
    session.commit()
    session.close()
    engine.dispose()
    # Filename carries the capture timestamp, like run_ingestion.py backups.
    target = os.path.join(os.path.dirname(path), f"bitcoin_scanner-{timestamp}.db")
    os.rename(path, target)
    return target


class TestBackupTimestamp:
    def test_filename_timestamp_wins(self, tmp_path):
        backup = _make_backup(tmp_path / "tmp.db", "20261204T152927")
        assert _backup_timestamp(backup) == datetime(2026, 12, 4, 15, 29, 27)

    def test_mtime_fallback(self, tmp_path):
        path = tmp_path / "weird-name.db"
        path.write_bytes(b"")
        assert _backup_timestamp(str(path)) == datetime.fromtimestamp(
            os.path.getmtime(str(path)))


class TestComputeFromBackup:
    def test_computes_and_pins_date(self, tmp_path):
        backup = _make_backup(tmp_path / "tmp.db")
        values = compute_from_backup(backup, compute_snapshot_values, "2026-12-03")
        assert values["date"] == "2026-12-03"
        assert values["nodes_total"] == 1
        assert values["reachable_48h"] == 1

    def test_missing_file_raises(self, tmp_path):
        with pytest.raises(OSError):
            compute_from_backup(str(tmp_path / "nope.db"), compute_snapshot_values)

    def test_corrupt_file_raises(self, tmp_path):
        bad = tmp_path / "bitcoin_scanner-20261203T060000.db"
        bad.write_bytes(b"not a sqlite database")
        with pytest.raises(ValueError):
            compute_from_backup(str(bad), compute_snapshot_values)

    def test_backup_without_snapshot_table_computes(self, tmp_path):
        """Regression: backups taken before migration 012 have no
        daily_snapshot table; the delta must be None, not an error."""
        engine = create_engine(f"sqlite:///{tmp_path / 'tmp.db'}")
        tables = [t for t in Base.metadata.sorted_tables
                  if t.name != "daily_snapshot"]
        Base.metadata.create_all(engine, tables=tables)
        session = sessionmaker(bind=engine)()
        session.add(Node(ip="1.1.1.1", port=8333, network="ipv4",
                         user_agent="/Satoshi:29.1/",
                         first_seen=NOW, last_seen=NOW, last_reachable_at=NOW))
        session.commit()
        session.close()
        engine.dispose()
        backup = tmp_path / "bitcoin_scanner-20261204T152927.db"
        os.rename(tmp_path / "tmp.db", backup)

        values = compute_from_backup(str(backup), compute_snapshot_values)

        assert values["nodes_total"] == 1
        assert json.loads(values["payload_json"])["reachable_delta"] is None


class TestBackfillSnapshots:
    def test_additive_only_and_reports(self, db_session, tmp_path):
        backup = _make_backup(tmp_path / "tmp.db")
        # Existing row for that date: must be skipped, never overwritten.
        upsert_snapshot(db_session, {
            "date": "2026-12-03", "nodes_total": 99, "reachable_48h": 42,
            "created_at": NOW,
        })
        db_session.commit()

        report = backfill_snapshots(
            db_session, str(tmp_path),
            compute_fn=compute_snapshot_values, write_fn=upsert_snapshot)

        assert report["inserted"] == 0
        assert report["skipped"] == 1
        assert report["errors"] == 0
        row = db_session.get(DailySnapshot, "2026-12-03")
        assert row.nodes_total == 99  # untouched

    def test_inserts_missing_date_and_continues_after_corrupt(self, db_session, tmp_path):
        backup = _make_backup(tmp_path / "tmp.db")
        bad = tmp_path / "bitcoin_scanner-20261204T010203.db"
        bad.write_bytes(b"junk")

        report = backfill_snapshots(
            db_session, str(tmp_path),
            compute_fn=compute_snapshot_values, write_fn=upsert_snapshot)

        assert report["inserted"] == 1
        assert report["errors"] == 1
        assert report["error_detail"][0][0].endswith("20261204T010203.db")
        row = db_session.get(DailySnapshot, "2026-12-03")
        assert row is not None
        assert row.nodes_total == 1
