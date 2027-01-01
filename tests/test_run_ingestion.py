"""Tests for scripts/run_ingestion.py — sequencing, failure isolation, cap, lock."""
import fcntl
import json
import os
import sys
import threading
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))

import run_ingestion  # noqa: E402


class FakeProc:
    def __init__(self, returncode=0, stdout="{}", stderr=""):
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr


@pytest.fixture
def env(tmp_path, monkeypatch):
    logs = tmp_path / "logs"
    raw = tmp_path / "raw"
    raw.mkdir()
    monkeypatch.setattr(run_ingestion, "LOG_DIR", logs)
    monkeypatch.setattr(run_ingestion, "RAW_DIR", raw)
    nostr_out = tmp_path / "nostr_out"
    nostr_out.mkdir()
    monkeypatch.setattr(run_ingestion, "NOSTR_OUT_DIR", nostr_out)
    monkeypatch.setattr(run_ingestion, "BACKUP_DIR", tmp_path / "backups")
    monkeypatch.setattr(run_ingestion, "LOCK_FILE", logs / ".ingestion.lock")
    # Never touch the repo's real SQLite DB during tests.
    monkeypatch.setenv("DATABASE_URL", "sqlite:///:memory:")
    monkeypatch.delenv("INGESTION_MAX_IPS", raising=False)
    # fetch-peers writes its outputs under INPUT_DIR (absolute → used as is).
    monkeypatch.setenv("INPUT_DIR", str(tmp_path / "data"))
    return tmp_path


def make_fake(calls, fail_markers=(), raw_dir=None, candidates=("1.2.3.4:8333",),
              nostr_dir=None):
    """subprocess.run stand-in: records calls, fails on marker commands.
    A successful fetch-peers writes the Shodan candidate list."""
    def fake_run(cmd, **kwargs):
        joined = " ".join(cmd)
        calls.append(cmd)
        rc = 1 if any(m in joined for m in fail_markers) else 0
        if "src.peers.fetch" in joined and rc == 0:
            out = Path(os.environ["INPUT_DIR"]) / "peers"
            out.mkdir(parents=True, exist_ok=True)
            (out / "sightings.jsonl").write_text("")
            (out / "shodan-candidates.txt").write_text(
                "# header\n" + "".join(c + "\n" for c in candidates)
            )
        if "src.nostr.scanner" in joined and nostr_dir is not None:
            (nostr_dir / "nostr_relays_fake.json").write_text("{}")
        elif "src.scanner" in joined and raw_dir is not None:
            (raw_dir / "nodes_fake.json").write_text("[]")
        return FakeProc(returncode=rc)
    return fake_run


def _summary(capsys):
    return json.loads(capsys.readouterr().out.strip().splitlines()[-1])


class TestSequencing:
    def test_happy_path_exit_zero(self, env, monkeypatch, capsys):
        raw_dir = env / "raw"
        calls = []
        monkeypatch.setattr(
            run_ingestion.subprocess, "run",
            make_fake(calls, raw_dir=raw_dir),
        )
        assert run_ingestion.run() == 0
        summary = _summary(capsys)
        assert summary["ok"] is True
        assert summary["failed"] == []
        # fetch-peers → import-sightings → scan → import → reclassify →
        # link-cves → geo → enrich → freshness order
        cmds = [" ".join(c) for c in calls]
        assert cmds[0].endswith("src.peers.fetch peers")
        assert "db-import-sightings" in cmds[1]
        assert cmds[1].endswith("sightings.jsonl")
        assert "src.scanner --ips" in cmds[2]
        assert "shodan-candidates.txt" in cmds[2]
        assert "--source-tag peer-sightings" in cmds[2]
        assert any(c.endswith("db-import " + str(raw_dir / "nodes_fake.json")) for c in cmds)
        assert any("db-reclassify" in c for c in cmds)
        assert any("db-link-cves" in c for c in cmds)
        assert any("enrich-geo" in c for c in cmds)
        assert any("db-enrich-ips" in c for c in cmds)
        # reclassify runs after import and before link-cves
        stage_index = {
            name: next(i for i, c in enumerate(cmds) if name in c)
            for name in ("db-import", "db-reclassify", "db-link-cves")
        }
        assert stage_index["db-import"] < stage_index["db-reclassify"] < stage_index["db-link-cves"]
        # freshness JSON written to the log dir
        assert list((env / "logs").glob("ingestion-*-freshness.json"))

    def test_fetch_failure_skips_scan_and_import_but_runs_rest(
        self, env, monkeypatch, capsys
    ):
        calls = []
        monkeypatch.setattr(
            run_ingestion.subprocess, "run",
            make_fake(calls, fail_markers=("src.peers.fetch",)),
        )
        assert run_ingestion.run() == 1
        summary = _summary(capsys)
        assert summary["failed"] == ["fetch-peers"]
        assert set(summary["skipped"]) == {
            "import-sightings", "import-addr-gossip", "scan-ips", "db-import",
            # nostr fetch "succeeds" (not a fail marker) but writes no list,
            # so the nostr scan runs against nothing and finds no dump.
            "nostr-import",
        }
        cmds = [" ".join(c) for c in calls]
        # independent stages still run on the existing data
        assert any("db-reclassify" in c for c in cmds)
        assert any("db-link-cves" in c for c in cmds)
        assert any("enrich-geo" in c for c in cmds)
        assert any("db-enrich-ips" in c for c in cmds)
        assert not any("src.scanner --ips" in c for c in cmds)

    def test_scan_failure_skips_import_exit_nonzero(self, env, monkeypatch, capsys):
        calls = []
        monkeypatch.setattr(
            run_ingestion.subprocess, "run",
            make_fake(calls, fail_markers=("src.scanner",)),
        )
        assert run_ingestion.run() == 1
        summary = _summary(capsys)
        assert summary["failed"] == ["scan-ips"]
        # The nostr scan is unaffected (the marker doesn't match its module);
        # its fake run succeeds but writes no dump, so only nostr-import skips.
        assert summary["skipped"] == ["import-addr-gossip", "db-import", "nostr-import"]
        # Shodan down: the sightings still landed, DB-side stages still ran
        cmds = [" ".join(c) for c in calls]
        assert any("db-import-sightings" in c for c in cmds)
        assert any("db-link-cves" in c for c in cmds)

    def test_no_candidates_skips_scan_exit_zero(self, env, monkeypatch, capsys):
        calls = []
        monkeypatch.setattr(
            run_ingestion.subprocess, "run",
            make_fake(calls, raw_dir=env / "raw", candidates=()),
        )
        assert run_ingestion.run() == 0
        summary = _summary(capsys)
        assert {"scan-ips", "db-import"} <= set(summary["skipped"])
        cmds = [" ".join(c) for c in calls]
        assert not any("src.scanner" in c for c in cmds)
        assert any("db-import-sightings" in c for c in cmds)

    def test_scan_ok_but_no_dump_skips_import(self, env, monkeypatch, capsys):
        calls = []
        monkeypatch.setattr(
            run_ingestion.subprocess, "run",
            make_fake(calls, raw_dir=None),  # fake scan writes no dump
        )
        assert run_ingestion.run() == 0  # no failed stage, just a skipped one
        summary = _summary(capsys)
        assert "db-import" in summary["skipped"]

    def test_daily_snapshot_after_enrich_before_freshness(self, env, monkeypatch, capsys):
        calls = []
        monkeypatch.setattr(
            run_ingestion.subprocess, "run",
            make_fake(calls, raw_dir=env / "raw"),
        )
        assert run_ingestion.run() == 0
        cmds = [" ".join(c) for c in calls]
        idx_enrich = next(i for i, c in enumerate(cmds) if "db-enrich-ips" in c)
        idx_snapshot = next(i for i, c in enumerate(cmds) if "db-snapshot" in c)
        idx_freshness = next(
            i for i, c in enumerate(cmds) if "freshness_report.py" in c)
        assert idx_enrich < idx_snapshot < idx_freshness

    def test_daily_snapshot_failure_isolated(self, env, monkeypatch, capsys):
        calls = []
        monkeypatch.setattr(
            run_ingestion.subprocess, "run",
            make_fake(calls, raw_dir=env / "raw", fail_markers=("db-snapshot",)),
        )
        assert run_ingestion.run() == 1
        summary = _summary(capsys)
        assert summary["failed"] == ["daily-snapshot"]
        # The failure does not mask earlier stages and freshness still runs.
        cmds = [" ".join(c) for c in calls]
        assert any("db-enrich-ips" in c for c in cmds)
        assert any("freshness_report.py" in c for c in cmds)


class TestNostrRefresh:
    def test_nostr_stages_after_snapshot_before_freshness(self, env, monkeypatch, capsys):
        calls = []
        monkeypatch.setattr(
            run_ingestion.subprocess, "run",
            make_fake(calls, raw_dir=env / "raw"),
        )
        assert run_ingestion.run() == 0
        cmds = [" ".join(c) for c in calls]
        idx = {
            name: next(i for i, c in enumerate(cmds) if needle in c)
            for name, needle in (
                ("snapshot", "db-snapshot"),
                ("fetch", "src.nostr.fetch_relays"),
                ("scan", "src.nostr.scanner"),
                ("freshness", "freshness_report.py"),
            )
        }
        assert idx["snapshot"] < idx["fetch"] < idx["scan"] < idx["freshness"]

    def test_fetch_failure_falls_back_to_previous_list(self, env, monkeypatch, capsys):
        (env / "data").mkdir()
        (env / "data" / "relays.txt").write_text("wss://relay.example\n")
        calls = []
        monkeypatch.setattr(
            run_ingestion.subprocess, "run",
            make_fake(calls, fail_markers=("src.nostr.fetch_relays",)),
        )
        assert run_ingestion.run() == 0  # non-fatal: exit code unaffected
        summary = _summary(capsys)
        assert summary["failed"] == []
        assert "nostr-fetch-relays" in summary["skipped"]
        # the scan still runs, against the previous list
        cmds = [" ".join(c) for c in calls]
        assert any("src.nostr.scanner" in c and "relays.txt" in c for c in cmds)
        assert any("freshness_report.py" in c for c in cmds)

    def test_fetch_failure_without_previous_list_skips_stage(self, env, monkeypatch, capsys):
        calls = []
        monkeypatch.setattr(
            run_ingestion.subprocess, "run",
            make_fake(calls, fail_markers=("src.nostr.fetch_relays",)),
        )
        assert run_ingestion.run() == 0
        summary = _summary(capsys)
        assert summary["failed"] == []
        assert "nostr-scan" in summary["skipped"]
        assert "nostr-import" in summary["skipped"]
        cmds = [" ".join(c) for c in calls]
        assert not any("src.nostr.scanner" in c for c in cmds)
        assert not any("db-import-nostr" in c for c in cmds)

    def test_scan_failure_skips_import(self, env, monkeypatch, capsys):
        calls = []
        monkeypatch.setattr(
            run_ingestion.subprocess, "run",
            make_fake(calls, fail_markers=("src.nostr.scanner",)),
        )
        assert run_ingestion.run() == 0  # non-fatal
        summary = _summary(capsys)
        assert summary["failed"] == []
        assert "nostr-scan" in summary["skipped"]
        assert "nostr-import" in summary["skipped"]
        cmds = [" ".join(c) for c in calls]
        assert not any("db-import-nostr" in c for c in cmds)
        # Bitcoin stages completed normally
        assert any("db-link-cves" in c for c in cmds)

    def test_success_imports_new_dump(self, env, monkeypatch, capsys):
        calls = []
        monkeypatch.setattr(
            run_ingestion.subprocess, "run",
            make_fake(calls, raw_dir=env / "raw",
                      nostr_dir=run_ingestion.NOSTR_OUT_DIR),
        )
        assert run_ingestion.run() == 0
        summary = _summary(capsys)
        assert summary["failed"] == []
        assert "nostr-import" not in summary["skipped"]
        cmds = [" ".join(c) for c in calls]
        dump = run_ingestion.NOSTR_OUT_DIR / "nostr_relays_fake.json"
        assert any(c.endswith(f"db-import-nostr {dump}") for c in cmds)

    def test_dry_run_runs_nothing(self, env, monkeypatch):
        calls = []
        monkeypatch.setattr(
            run_ingestion.subprocess, "run",
            make_fake(calls),
        )
        assert run_ingestion.run(dry_run=True) == 0
        assert calls == []  # not even the freshness report


class TestVolumeCap:
    def test_cap_appended_when_env_set(self, env, monkeypatch):
        monkeypatch.setenv("INGESTION_MAX_IPS", "500")
        calls = []
        monkeypatch.setattr(
            run_ingestion.subprocess, "run",
            make_fake(calls, raw_dir=env / "raw"),
        )
        run_ingestion.run()
        scan_cmd = next(" ".join(c) for c in calls if "src.scanner" in " ".join(c))
        assert "--max-ips 500" in scan_cmd

    def test_full_ignores_cap(self, env, monkeypatch):
        monkeypatch.setenv("INGESTION_MAX_IPS", "500")
        calls = []
        monkeypatch.setattr(
            run_ingestion.subprocess, "run",
            make_fake(calls, raw_dir=env / "raw"),
        )
        run_ingestion.run(full=True)
        scan_cmd = next(" ".join(c) for c in calls if "src.scanner" in " ".join(c))
        assert "--max-ips" not in scan_cmd


class TestScanTimeBudget:
    """Issue #105: the scan stage must never eat the whole unit timeout."""

    def _capture(self, calls, kwargs_seen, raw_dir, scan_raises=None):
        base = make_fake(calls, raw_dir=raw_dir)

        def fake_run(cmd, **kwargs):
            kwargs_seen.append((" ".join(cmd), kwargs))
            if scan_raises is not None and "src.scanner" in " ".join(cmd):
                calls.append(cmd)
                raise scan_raises
            return base(cmd, **kwargs)
        return fake_run

    def test_default_deadline_and_backstop(self, env, monkeypatch):
        monkeypatch.delenv("INGESTION_SCAN_MINUTES", raising=False)
        calls, seen = [], []
        monkeypatch.setattr(run_ingestion.subprocess, "run",
                            self._capture(calls, seen, env / "raw"))
        run_ingestion.run()
        cmd, kwargs = next((c, k) for c, k in seen if "src.scanner" in c)
        assert f"--deadline-minutes {run_ingestion.DEFAULT_SCAN_MINUTES}" in cmd
        assert kwargs["timeout"] == (run_ingestion.DEFAULT_SCAN_MINUTES
                                     + run_ingestion.SCAN_BACKSTOP_MINUTES) * 60
        # well inside the unit's TimeoutStartSec=3h
        assert kwargs["timeout"] < 3 * 3600

    def test_env_overrides_deadline(self, env, monkeypatch):
        monkeypatch.setenv("INGESTION_SCAN_MINUTES", "30")
        calls, seen = [], []
        monkeypatch.setattr(run_ingestion.subprocess, "run",
                            self._capture(calls, seen, env / "raw"))
        run_ingestion.run()
        cmd, kwargs = next((c, k) for c, k in seen if "src.scanner" in c)
        assert "--deadline-minutes 30" in cmd
        assert kwargs["timeout"] == 40 * 60

    def test_invalid_env_falls_back(self, env, monkeypatch):
        monkeypatch.setenv("INGESTION_SCAN_MINUTES", "soon")
        assert run_ingestion.scan_minutes_from_env() == run_ingestion.DEFAULT_SCAN_MINUTES

    def test_budget_is_capped_below_unit_timeout(self, env, monkeypatch):
        monkeypatch.setenv("INGESTION_SCAN_MINUTES", "180")
        assert run_ingestion.scan_minutes_from_env() == run_ingestion.MAX_SCAN_MINUTES
        assert (run_ingestion.MAX_SCAN_MINUTES + run_ingestion.SCAN_BACKSTOP_MINUTES) * 60 < 3 * 3600

    def test_stage_output_streams_to_log_while_running(self, env, tmp_path):
        log_path = tmp_path / "run.log"
        with open(log_path, "w") as log_file:
            log_file.write("before\n")
            proc = run_ingestion._run(
                [sys.executable, "-c",
                 "import pathlib,sys; print('child'); sys.stdout.flush();"
                 f" print('seen' if 'child' in pathlib.Path({str(log_path)!r}).read_text() else 'buffered')"],
                log_file,
            )
        assert proc.returncode == 0
        assert log_path.read_text().splitlines() == ["before", "child", "seen"]

    def test_timed_out_stage_keeps_its_output(self, env, tmp_path):
        log_path = tmp_path / "run.log"
        with open(log_path, "w") as log_file:
            with pytest.raises(run_ingestion.subprocess.TimeoutExpired):
                run_ingestion._run(
                    [sys.executable, "-c",
                     "import time; print('progress', flush=True); time.sleep(30)"],
                    log_file, timeout=2,
                )
        assert "progress" in log_path.read_text()

    def test_stage_output_is_unbuffered(self, env, monkeypatch):
        calls, seen = [], []
        monkeypatch.setattr(run_ingestion.subprocess, "run",
                            self._capture(calls, seen, env / "raw"))
        run_ingestion.run()
        for _cmd, kwargs in seen:
            if "env" in kwargs:  # freshness report runs outside _run
                assert kwargs["env"]["PYTHONUNBUFFERED"] == "1"
        assert any("env" in k for _c, k in seen)

    def test_scan_timeout_still_runs_snapshot(self, env, monkeypatch, capsys):
        calls, seen = [], []
        timeout = run_ingestion.subprocess.TimeoutExpired(cmd="scanner", timeout=1, output="partial")
        monkeypatch.setattr(run_ingestion.subprocess, "run",
                            self._capture(calls, seen, env / "raw", scan_raises=timeout))
        rc = run_ingestion.run()
        summary = _summary(capsys)
        assert rc != 0
        assert "scan-ips" in summary["failed"]
        cmds = [" ".join(c) for c in calls]
        idx_scan = next(i for i, c in enumerate(cmds) if "src.scanner" in c)
        later = cmds[idx_scan + 1:]
        assert not any("db-import " in c and "nodes_" in c for c in later)  # no dump to import
        for marker in ("db-reclassify", "db-link-cves", "db-snapshot"):
            assert any(marker in c for c in later), marker


class TestLock:
    def _hold(self):
        lock = run_ingestion.LOCK_FILE
        lock.parent.mkdir(parents=True, exist_ok=True)
        fd = open(lock, "w")
        fcntl.flock(fd, fcntl.LOCK_EX)
        return fd

    def test_held_lock_times_out_with_tempfail(self, env, monkeypatch):
        calls = []
        monkeypatch.setattr(run_ingestion.subprocess, "run", make_fake(calls))
        fd = self._hold()
        try:
            rc = run_ingestion.main(["--lock-wait-minutes", "0"])
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN)
            fd.close()
        # A missed run must not look like a success to systemd.
        assert rc == run_ingestion.EXIT_LOCK_TIMEOUT != 0
        assert calls == []

    def test_waits_for_the_lock_then_runs(self, env, monkeypatch):
        calls = []
        monkeypatch.setattr(run_ingestion.subprocess, "run", make_fake(calls))
        monkeypatch.setattr(run_ingestion, "LOCK_POLL_SECONDS", 0.01)
        fd = self._hold()
        released = threading.Timer(0.2, lambda: (fcntl.flock(fd, fcntl.LOCK_UN), fd.close()))
        released.start()
        try:
            rc = run_ingestion.main(["--dry-run", "--lock-wait-minutes", "1"])
        finally:
            released.join()
        assert rc != run_ingestion.EXIT_LOCK_TIMEOUT

    def test_negative_wait_rejected(self, env):
        with pytest.raises(SystemExit):
            run_ingestion.main(["--lock-wait-minutes", "-1"])


class TestBackup:
    def test_backup_copies_sqlite_db(self, env, monkeypatch, tmp_path):
        repo = tmp_path / "repo"
        repo.mkdir()
        (repo / "bitcoin_scanner.db").write_text("db")
        monkeypatch.setattr(run_ingestion, "REPO", repo)
        monkeypatch.setattr(run_ingestion, "BACKUP_DIR", tmp_path / "backups")
        monkeypatch.setenv("DATABASE_URL", "sqlite:///./bitcoin_scanner.db")
        dest = run_ingestion._backup_db("20260101T000000")
        assert dest is not None and dest.exists()
        assert dest.read_text() == "db"

    def test_backup_skipped_for_postgres(self, env, monkeypatch):
        monkeypatch.setenv("DATABASE_URL", "postgresql://u:p@host/db")
        assert run_ingestion._backup_db("20260101T000000") is None


class TestRefreshNvd:
    def test_main_uses_nvd_service(self, env, monkeypatch, db_session, capsys):
        from contextlib import contextmanager
        from unittest.mock import MagicMock
        import refresh_nvd

        svc = MagicMock()
        svc.get_vulnerabilities.return_value = ["CVE-1", "CVE-2"]
        monkeypatch.setattr(refresh_nvd, "NVDService", MagicMock(return_value=svc))

        @contextmanager
        def fake_session():
            yield db_session
        monkeypatch.setattr(refresh_nvd, "get_db_session", fake_session)

        assert refresh_nvd.main([]) == 0
        assert "2 CVE entries" in capsys.readouterr().out
        refresh_nvd.NVDService.assert_called_once_with(db_session, ttl_hours=None)

    def test_max_age_hours_is_passed_as_ttl(self, env, monkeypatch, db_session):
        from contextlib import contextmanager
        from unittest.mock import MagicMock
        import refresh_nvd

        svc = MagicMock()
        svc.get_vulnerabilities.return_value = []
        ctor = MagicMock(return_value=svc)
        monkeypatch.setattr(refresh_nvd, "NVDService", ctor)

        @contextmanager
        def fake_session():
            yield db_session
        monkeypatch.setattr(refresh_nvd, "get_db_session", fake_session)

        assert refresh_nvd.main(["--max-age-hours", "12"]) == 0
        ctor.assert_called_once_with(db_session, ttl_hours=12.0)
        svc.get_vulnerabilities.assert_called_once_with(allow_refresh=True)

    def test_negative_max_age_rejected(self):
        import refresh_nvd
        with pytest.raises(SystemExit):
            refresh_nvd.main(["--max-age-hours", "-1"])


class TestRefreshCvesStage:
    def test_runs_between_reclassify_and_link_cves(self, env, monkeypatch, capsys):
        calls = []
        monkeypatch.setattr(
            run_ingestion.subprocess, "run",
            make_fake(calls, raw_dir=env / "raw"),
        )
        assert run_ingestion.run() == 0
        cmds = [" ".join(c) for c in calls]
        idx = {
            name: next(i for i, c in enumerate(cmds) if name in c)
            for name in ("db-reclassify", "refresh_nvd.py", "db-link-cves")
        }
        assert idx["db-reclassify"] < idx["refresh_nvd.py"] < idx["db-link-cves"]
        refresh = cmds[idx["refresh_nvd.py"]]
        assert refresh.endswith(
            f"--max-age-hours {run_ingestion.REFRESH_CVES_MAX_AGE_HOURS}")

    def test_failure_is_non_fatal(self, env, monkeypatch, capsys):
        calls = []
        monkeypatch.setattr(
            run_ingestion.subprocess, "run",
            make_fake(calls, raw_dir=env / "raw", fail_markers=("refresh_nvd.py",)),
        )
        assert run_ingestion.run() == 0
        summary = _summary(capsys)
        assert summary["ok"] is True
        assert "refresh-cves" in summary["skipped"]
        assert any("db-link-cves" in " ".join(c) for c in calls)


class TestNewScanDump:
    """The dump lookup must not depend on clock granularity or the host TZ."""

    def test_dump_with_mtime_slightly_before_start_is_found(self, env):
        raw = run_ingestion.RAW_DIR
        raw.mkdir(parents=True, exist_ok=True)
        dump = raw / "nodes_x.json"
        dump.write_text("[]")
        started = run_ingestion._mtime_utc(dump) + run_ingestion.timedelta(milliseconds=5)
        assert run_ingestion._new_scan_dump(started) == dump

    def test_old_dump_is_ignored_whatever_the_timezone(self, env, monkeypatch):
        import time
        raw = run_ingestion.RAW_DIR
        raw.mkdir(parents=True, exist_ok=True)
        old = raw / "nodes_old.json"
        old.write_text("[]")
        hour_ago = time.time() - 3000  # 50 min: newer than "now" if read as Madrid time
        os.utime(old, (hour_ago, hour_ago))
        monkeypatch.setenv("TZ", "Europe/Madrid")
        time.tzset()
        try:
            assert run_ingestion._new_scan_dump(run_ingestion._now()) is None
        finally:
            monkeypatch.delenv("TZ")
            time.tzset()


class TestAddrGossipStage:
    """openspec addr-gossip-export: optional, skipped unconfigured, non-fatal."""

    def test_unconfigured_stage_is_skipped(self, env, monkeypatch, capsys):
        monkeypatch.delenv("ADDR_GOSSIP_DIR", raising=False)
        monkeypatch.delenv("PEER_OBSERVER_S3_PREFIXES", raising=False)
        calls = []
        monkeypatch.setattr(run_ingestion.subprocess, "run",
                            make_fake(calls, raw_dir=env / "raw"))
        assert run_ingestion.run() == 0
        summary = _summary(capsys)
        assert "import-addr-gossip" in summary["skipped"]
        assert summary["failed"] == []
        cmds = [" ".join(c) for c in calls]
        assert not any("db-import-addr-gossip" in c for c in cmds)

    def test_configured_via_dir_stage_runs(self, env, monkeypatch, capsys):
        data_dir = env / "data"
        data_dir.mkdir()
        monkeypatch.setenv("ADDR_GOSSIP_DIR", str(data_dir))
        calls = []
        monkeypatch.setattr(run_ingestion.subprocess, "run",
                            make_fake(calls, raw_dir=env / "raw"))
        assert run_ingestion.run() == 0
        cmds = [" ".join(c) for c in calls]
        assert any("db-import-addr-gossip" in c for c in cmds)

    def test_configured_via_s3_prefix(self, env, monkeypatch):
        monkeypatch.delenv("ADDR_GOSSIP_DIR", raising=False)
        monkeypatch.setenv("PEER_OBSERVER_S3_PREFIXES",
                           "s3://bucket/node01/")
        assert run_ingestion._addr_gossip_configured() is True
        monkeypatch.setenv("PEER_OBSERVER_S3_PREFIXES", "ftp://x, s3://b/y/")
        assert run_ingestion._addr_gossip_configured() is True
        monkeypatch.setenv("PEER_OBSERVER_S3_PREFIXES", "ftp://x")
        assert run_ingestion._addr_gossip_configured() is False

    def test_failure_is_non_fatal(self, env, monkeypatch, capsys):
        data_dir = env / "data"
        data_dir.mkdir()
        monkeypatch.setenv("ADDR_GOSSIP_DIR", str(data_dir))
        calls = []
        monkeypatch.setattr(
            run_ingestion.subprocess, "run",
            make_fake(calls, raw_dir=env / "raw",
                      fail_markers=("db-import-addr-gossip",)))
        assert run_ingestion.run() == 0  # gossip failure does not fail the run
        summary = _summary(capsys)
        assert summary["failed"] == []
        assert "import-addr-gossip" in summary["skipped"]
        cmds = [" ".join(c) for c in calls]
        # the pipeline keeps going afterwards
        assert any("db-link-cves" in c for c in cmds)
