"""CLI tests for `python -m src.peers.fetch peers` (the daily pipeline entry point)
and the small env/path helpers of src/peers/fetch.py.

`combined.run` is stubbed: its own behaviour is covered elsewhere; here we
check argument validation, exit codes and what the CLI prints.
"""
import json

import pytest

from src.peers import fetch
from src.safe_paths import UnsafePathError


def _source(name, status="ok", fresh=10, stale=2, rejected=None, by_network=None, detail=""):
    return {
        "source": name, "status": status, "fresh": fresh, "stale": stale,
        "rejected": rejected or {}, "by_network": by_network or {}, "detail": detail,
    }


def _summary(**over):
    s = {
        "window_hours": 48,
        "sources": [
            _source("alt-bitnodes", by_network={"ipv4": 7, "onion": 3}, rejected={"bad_port": 1}),
            _source("peer-observer", status="error", fresh=0, stale=0, detail="S3 access denied"),
        ],
        "sightings": 12,
        "addresses": 10,
        "by_network": {"ipv4": 7, "onion": 3},
        "shodan_candidates": 5,
        "shodan_rechecks": 2,
        "dry_run": False,
        "sightings_file": "data/peers/sightings.jsonl",
        "candidates_file": "data/peers/shodan-candidates.txt",
    }
    s.update(over)
    return s


@pytest.fixture
def stub_run(monkeypatch):
    calls = []

    def install(code=0, summary=None, exc=None):
        def fake_run(dry_run=False, hours=None):
            calls.append({"dry_run": dry_run, "hours": hours})
            if exc:
                raise exc
            return code, summary if summary is not None else _summary(dry_run=dry_run)
        monkeypatch.setattr(fetch.combined, "run", fake_run)
        return calls
    return install


class TestPeersCommand:
    def test_success_prints_summary_and_next_step(self, stub_run, capsys, monkeypatch):
        monkeypatch.delenv("PEERS_SUMMARY_JSON", raising=False)
        calls = stub_run()
        assert fetch.main(["peers"]) == 0
        assert calls == [{"dry_run": False, "hours": None}]
        out = capsys.readouterr().out
        assert "PEER SIGHTINGS — last 48 h" in out
        assert "(dry run)" not in out
        assert "alt-bitnodes" in out and "[ipv4 7, onion 3]" in out
        assert "rejected     1" in out
        assert "S3 access denied" in out            # per-source detail line
        assert "Unique addresses:      10  [ipv4 7, onion 3]" in out
        assert "Shodan candidates:     5" in out
        assert "Known-node rechecks:   2" in out
        assert "db-import-sightings data/peers/sightings.jsonl" in out
        assert "WARNING" not in out and "ERROR" not in out

    def test_dry_run_writes_no_paths(self, stub_run, capsys):
        calls = stub_run()
        assert fetch.main(["peers", "--dry-run", "--hours", "24"]) == 0
        assert calls == [{"dry_run": True, "hours": 24}]
        out = capsys.readouterr().out
        assert "(dry run)" in out
        assert "Sightings:" not in out and "Next:" not in out

    def test_hours_must_be_positive(self, stub_run, capsys):
        calls = stub_run()
        assert fetch.main(["peers", "--hours", "0"]) == 1
        assert calls == []                           # never reaches combined.run
        assert "--hours must be >= 1" in capsys.readouterr().out

    def test_unsafe_path_is_an_error(self, stub_run, capsys):
        stub_run(exc=UnsafePathError("outside INPUT_DIR"))
        assert fetch.main(["peers"]) == 1
        assert "ERROR: outside INPUT_DIR" in capsys.readouterr().out

    def test_error_summary_propagates_exit_code_and_skips_next(self, stub_run, capsys):
        stub_run(code=1, summary=_summary(error="no peer source succeeded", by_network={}))
        assert fetch.main(["peers"]) == 1
        out = capsys.readouterr().out
        assert "ERROR: no peer source succeeded" in out
        assert "Unique addresses:      10  [-]" in out  # empty breakdown renders as "-"
        assert "Next:" not in out

    def test_warning_is_printed_but_run_succeeds(self, stub_run, capsys):
        stub_run(summary=_summary(warning="shodan_checked_at unreadable"))
        assert fetch.main(["peers"]) == 0
        out = capsys.readouterr().out
        assert "WARNING: shodan_checked_at unreadable" in out
        assert "Next:" in out

    def test_missing_rechecks_defaults_to_zero(self, stub_run, capsys):
        s = _summary()
        del s["shodan_rechecks"]
        stub_run(summary=s)
        assert fetch.main(["peers"]) == 0
        assert "Known-node rechecks:   0" in capsys.readouterr().out

    def test_summary_json_when_requested(self, stub_run, capsys, monkeypatch):
        monkeypatch.setenv("PEERS_SUMMARY_JSON", "1")
        stub_run()
        assert fetch.main(["peers"]) == 0
        last = capsys.readouterr().out.strip().splitlines()[-1]
        assert json.loads(last)["addresses"] == 10


class TestHelpers:
    def test_env_int(self, monkeypatch):
        monkeypatch.setenv("X_INT", "12")
        assert fetch._env_int("X_INT", 8) == 12
        monkeypatch.setenv("X_INT", "twelve")
        assert fetch._env_int("X_INT", 8) == 8
        monkeypatch.delenv("X_INT")
        assert fetch._env_int("X_INT", 8) == 8

    def test_env_float(self, monkeypatch):
        monkeypatch.setenv("X_FLOAT", "0.5")
        assert fetch._env_float("X_FLOAT", 1.0) == 0.5
        monkeypatch.setenv("X_FLOAT", "slow")
        assert fetch._env_float("X_FLOAT", 1.0) == 1.0

    def test_display_falls_back_when_relpath_fails(self, monkeypatch):
        # os.path.relpath raises ValueError across Windows drives
        def boom(_path):
            raise ValueError("different drives")
        monkeypatch.setattr(fetch.os.path, "relpath", boom)
        assert fetch._display("D:/data/peers.txt") == "D:/data/peers.txt"

    def test_invalid_env_does_not_break_cli_defaults(self, monkeypatch):
        monkeypatch.setenv("ALT_BITNODES_WINDOW_DAYS", "eight")
        with pytest.raises(SystemExit) as exc:
            fetch.main(["--help"])
        assert exc.value.code == 0
