"""Tests for src.safe_paths and its use at every CLI file entry point."""
import json
import os

import pytest

from src.safe_paths import (
    UnsafePathError,
    safe_backup_dir,
    safe_backup_file,
    safe_input_file,
    safe_input_write,
    safe_output_dir,
    safe_output_file,
    safe_output_write,
)


@pytest.fixture
def roots(tmp_path, monkeypatch):
    inp, out, outside = tmp_path / "data", tmp_path / "output", tmp_path / "elsewhere"
    backups = tmp_path / "backups"
    for d in (inp, out, outside, backups):
        d.mkdir()
    monkeypatch.setenv("INPUT_DIR", str(inp))
    monkeypatch.setenv("OUTPUT_DIR", str(out))
    monkeypatch.setenv("BACKUP_DIR", str(backups))
    return inp, out, outside


@pytest.fixture
def backup_roots(roots, tmp_path):
    _, _, outside = roots
    return tmp_path / "backups", outside


class TestSafePaths:
    def test_file_inside_root_is_allowed(self, roots):
        inp, out, _ = roots
        (inp / "peers.txt").write_text("1.1.1.1\n")
        (out / "nodes.json").write_text("[]")
        assert safe_input_file(str(inp / "peers.txt")) == (inp / "peers.txt").resolve()
        assert safe_output_file(str(out / "nodes.json")) == (out / "nodes.json").resolve()

    def test_relative_path_resolves_against_cwd(self, roots, monkeypatch):
        inp, _, _ = roots
        (inp / "peers.txt").write_text("1.1.1.1\n")
        monkeypatch.chdir(inp.parent)
        assert safe_input_file("data/peers.txt").name == "peers.txt"

    @pytest.mark.parametrize("make", [
        lambda inp, outside: str(outside / "secret.txt"),               # absolute, outside
        lambda inp, outside: str(inp / ".." / "elsewhere" / "secret.txt"),  # dot-dot escape
    ])
    def test_escape_is_rejected(self, roots, make):
        inp, _, outside = roots
        (outside / "secret.txt").write_text("10.0.0.1\n")
        with pytest.raises(UnsafePathError, match="INPUT_DIR"):
            safe_input_file(make(inp, outside))

    def test_symlink_pointing_outside_is_rejected(self, roots):
        inp, _, outside = roots
        (outside / "secret.txt").write_text("x")
        (inp / "link.txt").symlink_to(outside / "secret.txt")
        with pytest.raises(UnsafePathError):
            safe_input_file(str(inp / "link.txt"))

    def test_system_file_rejected(self, roots):
        with pytest.raises(UnsafePathError):
            safe_input_file("/etc/hosts")

    def test_directory_and_missing_rejected(self, roots):
        inp, _, _ = roots
        (inp / "sub").mkdir()
        with pytest.raises(UnsafePathError, match="regular file"):
            safe_input_file(str(inp / "sub"))
        with pytest.raises(FileNotFoundError):
            safe_input_file(str(inp / "missing.txt"))

    def test_size_cap(self, roots):
        inp, _, _ = roots
        (inp / "big.txt").write_text("x" * 100)
        with pytest.raises(UnsafePathError, match="larger"):
            safe_input_file(str(inp / "big.txt"), max_bytes=10)

    def test_write_targets(self, roots):
        inp, out, outside = roots
        assert safe_output_write(str(out / "new.json")).name == "new.json"
        assert safe_input_write(str(inp / "relays.txt")).name == "relays.txt"
        with pytest.raises(UnsafePathError):
            safe_output_write(str(outside / "x.json"))
        with pytest.raises(UnsafePathError):
            safe_output_write(os.path.expanduser("~/.bashrc"))

    def test_output_dir(self, roots):
        _, out, outside = roots
        assert safe_output_dir(str(out)) == out.resolve()
        with pytest.raises(UnsafePathError):
            safe_output_dir(str(outside))

    def test_backup_file_allowed_and_confined(self, backup_roots, monkeypatch):
        backups, outside = backup_roots
        good = backups / "bitcoin_scanner-20261203T060000.db"
        good.write_bytes(b"sqlite")
        (outside / "secret.db").write_bytes(b"secret")

        assert safe_backup_file(str(good)) == good.resolve()
        monkeypatch.chdir(backups.parent)
        assert safe_backup_file("backups/bitcoin_scanner-20261203T060000.db") == good.resolve()

        with pytest.raises(UnsafePathError, match="BACKUP_DIR"):
            safe_backup_file(str(outside / "secret.db"))
        with pytest.raises(UnsafePathError, match="BACKUP_DIR"):
            safe_backup_file(str(backups / ".." / "elsewhere" / "secret.db"))

        escape = backups / "escape.db"
        escape.symlink_to(outside / "secret.db")
        with pytest.raises(UnsafePathError, match="BACKUP_DIR"):
            safe_backup_file(str(escape))

        with pytest.raises(FileNotFoundError):
            safe_backup_file(str(backups / "missing.db"))
        with pytest.raises(UnsafePathError, match="regular file"):
            safe_backup_file(str(backups))
        with pytest.raises(UnsafePathError, match="larger"):
            safe_backup_file(str(good), max_bytes=2)

    def test_backup_dir_allowed_and_confined(self, backup_roots):
        backups, outside = backup_roots
        sub = backups / "daily"
        sub.mkdir()
        (backups / "notadir.db").write_bytes(b"x")
        escape_dir = backups / "escape_dir"
        escape_dir.symlink_to(outside)

        assert safe_backup_dir(str(backups)) == backups.resolve()
        assert safe_backup_dir(str(sub)) == sub.resolve()

        with pytest.raises(UnsafePathError, match="BACKUP_DIR"):
            safe_backup_dir(str(outside))
        with pytest.raises(UnsafePathError, match="BACKUP_DIR"):
            safe_backup_dir(str(backups / ".." / "elsewhere"))
        with pytest.raises(UnsafePathError, match="BACKUP_DIR"):
            safe_backup_dir(str(escape_dir))
        with pytest.raises(UnsafePathError, match="not a directory"):
            safe_backup_dir(str(backups / "notadir.db"))


class TestEntryPointsRefuseOutsidePaths:
    def test_ip_list(self, roots):
        from src.ip_list import read_ip_list
        _, _, outside = roots
        (outside / "peers.txt").write_text("1.1.1.1\n")
        with pytest.raises(UnsafePathError):
            read_ip_list(str(outside / "peers.txt"))

    def test_nostr_relay_list(self, roots):
        from src.nostr.scanner import read_hosts
        _, _, outside = roots
        (outside / "relays.txt").write_text("wss://relay.example\n")
        with pytest.raises(UnsafePathError):
            read_hosts(str(outside / "relays.txt"))

    def test_nostr_json_output(self, roots, monkeypatch):
        from src.nostr import scanner as nostr_scanner
        inp, _, outside = roots
        (inp / "relays.txt").write_text("wss://relay.example\n")
        monkeypatch.setattr(nostr_scanner, "build_provider_nets", lambda: {})
        with pytest.raises(UnsafePathError):
            nostr_scanner.main([str(inp / "relays.txt"), "--json", str(outside / "dump.json")])
        assert not (outside / "dump.json").exists()

    def test_extract_relays_output(self, roots):
        from src.nostr.extract_relays import extract
        inp, _, outside = roots
        (inp / "export.xlsx").write_bytes(b"not used")
        with pytest.raises(UnsafePathError):
            extract(str(inp / "export.xlsx"), str(outside / "relays.txt"))

    def test_db_import_file(self, roots):
        import importlib.util
        import sys
        from pathlib import Path
        spec = importlib.util.spec_from_file_location(
            "import_json_to_db",
            Path(__file__).resolve().parent.parent / "scripts" / "import_json_to_db.py",
        )
        mod = importlib.util.module_from_spec(spec)
        sys.modules.setdefault("import_json_to_db", mod)
        spec.loader.exec_module(mod)
        _, _, outside = roots
        (outside / "nodes.json").write_text(json.dumps([{"ip": "1.1.1.1", "port": 8333}]))
        importer = mod.JSONImporter(verbose=False)
        stats = importer.import_file(str(outside / "nodes.json"))
        assert stats["errors"] == 1 and stats["imported"] == 0
        before = dict(importer.stats)
        importer.import_directory(str(outside))
        assert importer.stats["nodes_imported"] == before["nodes_imported"]

    def test_db_import_nostr(self, roots, capsys):
        import argparse
        from unittest.mock import patch
        from src.db.cli import cmd_import_nostr
        _, _, outside = roots
        (outside / "dump.json").write_text("{}")
        with patch("src.db.cli.is_database_configured", return_value=True), \
             patch("src.db.cli.init_db"):
            assert cmd_import_nostr(argparse.Namespace(file=str(outside / "dump.json"))) == 1
        assert "OUTPUT_DIR" in capsys.readouterr().out


class TestDbExportAndImportCommands:
    def _cli_patches(self):
        from unittest.mock import patch
        return (patch("src.db.cli.is_database_configured", return_value=True),
                patch("src.db.cli.init_db"))

    def test_db_export_refuses_output_outside(self, roots, capsys):
        import argparse
        from src.db.cli import cmd_export
        _, _, outside = roots
        p1, p2 = self._cli_patches()
        with p1, p2:
            rc = cmd_export(argparse.Namespace(output=str(outside / "x.json"), days=30))
        assert rc == 1
        assert "OUTPUT_DIR" in capsys.readouterr().out
        assert not (outside / "x.json").exists()

    def test_db_import_refuses_outside_and_option_like_values(self, roots, capsys):
        import argparse
        from unittest.mock import patch
        from src.db.cli import cmd_import
        _, _, outside = roots
        (outside / "nodes.json").write_text("[]")
        with patch("subprocess.run") as run:
            assert cmd_import(argparse.Namespace(file=str(outside / "nodes.json"))) == 1
            assert cmd_import(argparse.Namespace(file="--all")) == 1
        run.assert_not_called()

    def test_db_import_passes_absolute_path_after_double_dash(self, roots):
        import argparse
        from unittest.mock import MagicMock, patch
        from src.db.cli import cmd_import
        _, out, _ = roots
        (out / "nodes.json").write_text("[]")
        with patch("subprocess.run", return_value=MagicMock(returncode=0)) as run:
            assert cmd_import(argparse.Namespace(file=str(out / "nodes.json"))) == 0
        argv = run.call_args.args[0]
        assert argv[-2:] == ["--", str((out / "nodes.json").resolve())]


class TestDbSnapshotBackupConfinement:
    @staticmethod
    def _make_sqlite_backup(path):
        from datetime import datetime
        from sqlalchemy import create_engine
        from sqlalchemy.orm import sessionmaker
        from src.db.models import Base, Node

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

    def _run_snapshot(self, db_session, **kwargs):
        import argparse
        from contextlib import contextmanager
        from unittest.mock import patch
        from src.db.cli import cmd_snapshot

        defaults = {"date": None, "from_db": None, "backfill": None}
        defaults.update(kwargs)

        @contextmanager
        def _session():
            yield db_session

        with patch("src.db.cli.is_database_configured", return_value=True), \
             patch("src.db.cli.init_db"), \
             patch("src.db.cli.get_db_session", _session):
            return cmd_snapshot(argparse.Namespace(**defaults))

    def test_from_db_refuses_outside_traversal_and_symlink(
        self, backup_roots, db_session, capsys
    ):
        from src.db.models import DailySnapshot

        backups, outside = backup_roots
        outside_db = outside / "bitcoin_scanner-20261203T060000.db"
        self._make_sqlite_backup(outside_db)
        symlink_db = backups / "bitcoin_scanner-20261203T060000.db"
        symlink_db.symlink_to(outside_db)

        for candidate in (
            str(outside_db),
            str(backups / ".." / "elsewhere" / outside_db.name),
            str(symlink_db),
        ):
            rc = self._run_snapshot(
                db_session, date="2026-12-03", from_db=candidate
            )
            assert rc == 1
            out = capsys.readouterr().out
            assert "outside" in out and "BACKUP_DIR" in out

        assert db_session.query(DailySnapshot).count() == 0

    def test_backfill_refuses_outside_dir_and_traversal(
        self, backup_roots, db_session, capsys
    ):
        from src.db.models import DailySnapshot

        backups, outside = backup_roots
        self._make_sqlite_backup(outside / "bitcoin_scanner-20261203T060000.db")

        for candidate in (str(outside), str(backups / ".." / "elsewhere")):
            rc = self._run_snapshot(db_session, backfill=candidate)
            assert rc == 1
            out = capsys.readouterr().out
            assert "outside" in out and "BACKUP_DIR" in out

        assert db_session.query(DailySnapshot).count() == 0

    def test_backfill_rejects_escaping_symlink_entry(
        self, backup_roots, db_session, capsys
    ):
        from src.db.models import DailySnapshot

        backups, outside = backup_roots
        outside_db = outside / "bitcoin_scanner-20261203T060000.db"
        self._make_sqlite_backup(outside_db)
        (backups / "bitcoin_scanner-20261203T060000.db").symlink_to(outside_db)

        rc = self._run_snapshot(db_session, backfill=str(backups))
        assert rc == 0
        out = capsys.readouterr().out
        assert "Inserted:            0" in out
        assert "Errors:              1" in out
        assert "outside" in out
        assert db_session.query(DailySnapshot).count() == 0
