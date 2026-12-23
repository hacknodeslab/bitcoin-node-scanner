"""The weekly geoip unit must wait for the daily ingestion's lock.

Both write to the same SQLite DB, which allows a single writer; when a long
Sunday ingestion was still running at 05:23 both failed with
"database is locked". The geoip unit now runs its steps under flock on the
orchestrator's lock file — these tests keep the two paths in sync.
"""
import importlib.util
import shlex
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
UNITS = REPO / "scripts" / "systemd"
DEPLOY_ROOT = "/home/deploy/bitcoin-node-scanner"


def _load_run_ingestion():
    spec = importlib.util.spec_from_file_location(
        "run_ingestion_for_units", REPO / "scripts" / "run_ingestion.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _exec_starts(unit: Path) -> list[str]:
    """ExecStart= values with systemd's backslash line continuations joined."""
    joined = unit.read_text().replace("\\\n", " ")
    return [
        line.split("=", 1)[1].strip()
        for line in joined.splitlines()
        if line.startswith("ExecStart=")
    ]


def _timeout_seconds(unit: Path) -> int:
    value = next(
        line.split("=", 1)[1].strip()
        for line in unit.read_text().splitlines()
        if line.startswith("TimeoutStartSec=")
    )
    # Accept the compact forms used in our units: "3h", "30min", "3h30min".
    total, rest = 0, value
    for suffix, factor in (("h", 3600), ("min", 60), ("s", 1)):
        if suffix in rest:
            number, rest = rest.split(suffix, 1)
            total += int(number) * factor
    return total


def test_geoip_unit_runs_everything_under_the_ingestion_lock():
    starts = _exec_starts(UNITS / "bitcoin-scanner-geoip.service")
    assert len(starts) == 1, "every step must run inside the single flock"
    argv = shlex.split(starts[0])
    assert argv[0] == "/usr/bin/flock"
    assert "--wait" in argv

    lock_file = _load_run_ingestion().LOCK_FILE
    expected = f"{DEPLOY_ROOT}/{lock_file.relative_to(REPO).as_posix()}"
    assert expected in argv

    script = argv[-1]
    for step in ("download_geoip_dbs.sh", "enrich-geo", "refresh_nvd.py"):
        assert step in script


def test_geoip_timeout_covers_the_lock_wait():
    unit = UNITS / "bitcoin-scanner-geoip.service"
    argv = shlex.split(_exec_starts(unit)[0])
    wait = int(argv[argv.index("--wait") + 1])
    # Leave the three steps at least the hour they shared before.
    assert _timeout_seconds(unit) >= wait + 3600


def test_geoip_creates_the_lock_directory_first():
    text = (UNITS / "bitcoin-scanner-geoip.service").read_text()
    assert f"ExecStartPre=/bin/mkdir -p {DEPLOY_ROOT}/output/logs" in text


def test_geoip_is_ordered_after_ingestion():
    after = [
        line.split("=", 1)[1].split()
        for line in (UNITS / "bitcoin-scanner-geoip.service").read_text().splitlines()
        if line.startswith("After=")
    ]
    assert any("bitcoin-scanner-ingest.service" in a for a in after)


def test_ingest_timeout_covers_the_lock_wait():
    work_budget = 3 * 3600
    wait = int(_load_run_ingestion().DEFAULT_LOCK_WAIT_MINUTES * 60)
    assert _timeout_seconds(UNITS / "bitcoin-scanner-ingest.service") >= work_budget + wait
