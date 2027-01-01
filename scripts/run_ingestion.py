"""Run the full ingestion chain unattended (openspec automate-ingestion-pipeline).

Stages, in order: fetch-peers (alt-bitnodes, bitnod.es, peer-observer; only
sightings within PEER_FRESH_HOURS) → backup → import-sightings (nodes straight
from P2P handshakes, overlay networks included, no Shodan) → Shodan --ips scan
of the fresh clearnet candidates (source tag peer-sightings) → db-import →
db-reclassify → refresh-cves → db-link-cves → enrich-geo → db-enrich-ips → daily-snapshot →
nostr-refresh (fetch the online relay list from nostr.watch v2, scan it,
import it) → freshness report (openspec peer-observer-altbitnodes-merge,
add-aggregated-time-series). Each stage logs its outcome;
dependents are skipped when their input stage failed, independent stages
always run, and the process exits non-zero if any required stage failed. A
flock on output/logs/.ingestion.lock serialises runs with each other and with
the weekly geoip job (which holds the same lock): a fire that finds it taken
waits up to --lock-wait-minutes, then gives up with exit 75 so systemd marks
the missed run as failed instead of a silent success. Before import-sightings, the SQLite DB is copied to backups/
for rollback. db-reclassify recomputes risk_level / has_exposed_rpc with the
current rules so stored nodes stay coherent when the rules change (no-op
when nothing changed). refresh-cves refreshes the NVD + bitcoincore.org
catalog when it is older than REFRESH_CVES_MAX_AGE_HOURS (one NVD request);
it is non-fatal, so an NVD outage leaves yesterday's catalog in place.

The identical chain can be launched manually for backfills (--full ignores
the INGESTION_MAX_IPS cap).

Usage:
    python scripts/run_ingestion.py
    python scripts/run_ingestion.py --full
    python scripts/run_ingestion.py --dry-run
"""
import argparse
import fcntl
import json
import logging
import os
import shutil
import subprocess
import sys
import time
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import List, Optional

REPO = Path(__file__).resolve().parent.parent
LOG_DIR = REPO / "output" / "logs"
RAW_DIR = REPO / "output" / "raw_data"
NOSTR_OUT_DIR = REPO / os.getenv("OUTPUT_DIR", "output")
BACKUP_DIR = REPO / "backups"
LOCK_FILE = LOG_DIR / ".ingestion.lock"
# The weekly geoip job holds LOCK_FILE for a few minutes; after downtime both
# persistent timers fire together and it may win the race. Wait for it rather
# than skip the day.
DEFAULT_LOCK_WAIT_MINUTES = 30.0
LOCK_POLL_SECONDS = 10.0
EXIT_LOCK_TIMEOUT = 75  # EX_TEMPFAIL

logger = logging.getLogger("run_ingestion")

DB_CLI = "src.db.cli"


@dataclass
class StageResult:
    name: str
    ok: bool
    skipped: bool = False
    detail: str = ""


def _now() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


# The scan stage gets a deadline well inside the unit's 3h work budget
# (TimeoutStartSec=3h30min = 3h + the lock wait), so
# the stages after it (db-import, reclassify, link-cves, enrichment and the
# daily snapshot) always run (issue #105). The scanner stops itself at the
# deadline and still writes its dump; the subprocess timeout is a backstop for
# a scanner stuck outside its lookup loop.
DEFAULT_SCAN_MINUTES = 100
SCAN_BACKSTOP_MINUTES = 10
# refresh-cves refreshes the CVE catalog when it is older than this (hours).
REFRESH_CVES_MAX_AGE_HOURS = 12
# Upper bound for INGESTION_SCAN_MINUTES: scan + backstop must leave the stages
# before the scan (fetch, import-sightings) and after it room inside the
# unit's 180 minutes.
MAX_SCAN_MINUTES = 120


def scan_minutes_from_env() -> int:
    raw = os.getenv("INGESTION_SCAN_MINUTES", "").strip()
    if not raw:
        return DEFAULT_SCAN_MINUTES
    try:
        minutes = max(1, int(raw))
    except ValueError:
        logger.warning("invalid INGESTION_SCAN_MINUTES=%r; using %d", raw, DEFAULT_SCAN_MINUTES)
        return DEFAULT_SCAN_MINUTES
    if minutes > MAX_SCAN_MINUTES:
        logger.warning("INGESTION_SCAN_MINUTES=%d exceeds %d; capping (unit timeout is 3h)",
                       minutes, MAX_SCAN_MINUTES)
        return MAX_SCAN_MINUTES
    return minutes


def _stage_env() -> dict:
    # Unbuffered child output: a stage killed mid-run must not lose its log
    # lines (they used to vanish with the pipe buffer).
    return {**os.environ, "PYTHONUNBUFFERED": "1"}


def _run(cmd: List[str], log_file, timeout: Optional[float] = None) -> subprocess.CompletedProcess:
    """Run a stage command with stdout/stderr written straight to the run log.

    The child writes into the log file itself, so its progress lines are
    visible while it runs and survive a timeout or a kill.
    """
    logger.info("stage cmd: %s", " ".join(cmd))
    log_file.flush()  # keep our earlier lines ahead of the child's
    try:
        return subprocess.run(
            cmd, cwd=REPO, stdout=log_file, stderr=subprocess.STDOUT,
            text=True, timeout=timeout, env=_stage_env(),
        )
    finally:
        log_file.flush()


def _py(*args: str) -> List[str]:
    return [sys.executable, *args]


# File mtimes come from the kernel's coarse clock and can trail
# datetime.now() by a few milliseconds; a dump written right after `started`
# must still count.
DUMP_MTIME_SLACK = timedelta(seconds=2)


def _mtime_utc(path: Path) -> datetime:
    # Naive UTC, like _now(): a local-time mtime would be hours off on a host
    # whose timezone is not UTC.
    return datetime.fromtimestamp(path.stat().st_mtime, timezone.utc).replace(tzinfo=None)


def _new_scan_dump(started: datetime) -> Optional[Path]:
    """The nodes_*.json written by the scan stage after `started`."""
    dumps = sorted(RAW_DIR.glob("nodes_*.json"), key=lambda p: p.stat().st_mtime)
    for path in reversed(dumps):
        if _mtime_utc(path) >= started - DUMP_MTIME_SLACK:
            return path
    return None


def _new_nostr_dump(started: datetime) -> Optional[Path]:
    """The nostr_relays_*.json written by the nostr-scan stage after `started`."""
    if not NOSTR_OUT_DIR.is_dir():
        return None
    dumps = sorted(NOSTR_OUT_DIR.glob("nostr_relays_*.json"),
                   key=lambda p: p.stat().st_mtime, reverse=True)
    for path in dumps:
        if _mtime_utc(path) >= started - DUMP_MTIME_SLACK:
            return path
    return None


def _has_entries(path: Path) -> bool:
    """True when an --ips list holds at least one non-comment line."""
    try:
        with open(path, encoding="utf-8") as fh:
            return any(ln.strip() and not ln.startswith("#") for ln in fh)
    except OSError:
        return False


def _input_path(name: str) -> Path:
    """A path inside INPUT_DIR, with ~ expanded like src.safe_paths does."""
    root = Path(os.getenv("INPUT_DIR", "data")).expanduser()
    return root / name if root.is_absolute() else REPO / root / name


def _addr_gossip_configured() -> bool:
    """An addr-gossip source exists: ADDR_GOSSIP_DIR or an s3:// peer-observer prefix."""
    if (os.getenv("ADDR_GOSSIP_DIR") or "").strip():
        return True
    prefixes = os.getenv("PEER_OBSERVER_S3_PREFIXES") or ""
    return any(p.strip().startswith("s3://") for p in prefixes.split(","))


def _backup_db(ts: str) -> Optional[Path]:
    """Copy the SQLite DB before import; skip when DATABASE_URL is not sqlite."""
    db_url = os.getenv("DATABASE_URL", "sqlite:///./bitcoin_scanner.db")
    if not db_url.startswith("sqlite:///"):
        logger.info("DATABASE_URL is not sqlite (%s); skipping backup", db_url.split("://")[0])
        return None
    db_path = (REPO / db_url[len("sqlite:///"):]).resolve()
    if not db_path.exists():
        logger.warning("DB file %s not found; skipping backup", db_path)
        return None
    BACKUP_DIR.mkdir(exist_ok=True)
    dest = BACKUP_DIR / f"{db_path.stem}-{ts}.db"
    shutil.copy2(db_path, dest)
    logger.info("DB backup: %s", dest)
    return dest


def max_ips_from_env() -> Optional[int]:
    raw = os.getenv("INGESTION_MAX_IPS", "").strip()
    if not raw:
        return None
    try:
        return max(1, int(raw))
    except ValueError:
        logger.warning("invalid INGESTION_MAX_IPS=%r; ignoring", raw)
        return None


def run(dry_run: bool = False, full: bool = False, now=None) -> int:
    """Execute the chain. Returns 0 when every required stage succeeded."""
    now = now or _now()
    ts = now.strftime("%Y%m%dT%H%M%S")
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    log_path = LOG_DIR / f"ingestion-{ts}.log"

    results: List[StageResult] = []
    max_ips = None if full else max_ips_from_env()

    with open(log_path, "w") as log_file:
        logger.info("ingestion run %s started (log %s)", ts, log_path)

        def stage(name: str, cmd: List[str], skip_reason: Optional[str] = None,
                  timeout: Optional[float] = None) -> bool:
            """Run one stage; record the outcome; return ok."""
            if skip_reason:
                results.append(StageResult(name, ok=False, skipped=True, detail=skip_reason))
                logger.warning("stage %s skipped: %s", name, skip_reason)
                return False
            if dry_run:
                logger.info("stage %s dry-run: %s", name, " ".join(cmd))
                results.append(StageResult(name, ok=True, detail="dry-run"))
                return True
            try:
                proc = _run(cmd, log_file, timeout=timeout)
                ok = proc.returncode == 0
            except Exception as exc:  # timeout/OS errors count as failed
                logger.error("stage %s crashed: %s", name, exc)
                results.append(StageResult(name, ok=False, detail=str(exc)))
                return False
            results.append(StageResult(name, ok=ok, detail=f"exit {proc.returncode}"))
            (logger.info if ok else logger.error)(
                "stage %s %s", name, "ok" if ok else f"FAILED (exit {proc.returncode})"
            )
            return ok

        # 1. fetch every peer source; keep only fresh sightings
        fetch_ok = stage("fetch-peers", _py("-m", "src.peers.fetch", "peers"))
        peers_dir = _input_path("peers")
        sightings_file = peers_dir / "sightings.jsonl"
        ips_file = peers_dir / "shodan-candidates.txt"

        # 2. backup, then nodes straight from the P2P handshakes (no Shodan)
        if fetch_ok and not dry_run:
            _backup_db(ts)
        stage("import-sightings",
              _py("-m", DB_CLI, "db-import-sightings", str(sightings_file)),
              None if fetch_ok else "fetch-peers failed")

        # 2b. peer-observer addr-gossip export (openspec addr-gossip-export):
        # optional; skipped when unconfigured and non-fatal when it fails.
        addr_gossip_skip = None
        if not dry_run and not _addr_gossip_configured():
            addr_gossip_skip = "no addr-gossip source configured"
        gossip_ok = stage("import-addr-gossip",
                          _py("-m", DB_CLI, "db-import-addr-gossip"),
                          addr_gossip_skip)
        if not gossip_ok and not addr_gossip_skip:
            results[-1].skipped = True
            logger.warning("addr-gossip import failed; continuing (non-fatal)")

        # 3. Shodan host lookups of the fresh clearnet candidates (credit-free,
        # rate-limited by the scanner); skipped when nothing is due.
        scan_cmd = _py("-m", "src.scanner", "--ips", str(ips_file),
                       "--source-tag", "peer-sightings")
        if max_ips:
            scan_cmd += ["--max-ips", str(max_ips)]
        scan_minutes = scan_minutes_from_env()
        scan_cmd += ["--deadline-minutes", str(scan_minutes)]
        if not fetch_ok:
            scan_skip = "fetch-peers failed"
        elif not dry_run and not _has_entries(ips_file):
            scan_skip = "no Shodan candidates due"
        else:
            scan_skip = None
        scan_started = _now()
        scan_ok = stage("scan-ips", scan_cmd, scan_skip,
                        timeout=(scan_minutes + SCAN_BACKSTOP_MINUTES) * 60)

        # 4. db-import of the dump written by the scan
        dump = _new_scan_dump(scan_started) if scan_ok else None
        if scan_ok and dump:
            stage("db-import", _py("-m", DB_CLI, "db-import", str(dump)))
        elif scan_ok:
            logger.warning("scan ok but no new dump found; skipping db-import")
            results.append(StageResult("db-import", ok=False, skipped=True,
                                       detail="no new dump"))
        else:
            stage("db-import", _py("-m", DB_CLI, "db-import", "?"),
                  skip_reason="scan-ips did not run")

        # 4-7. independent DB-side stages: always safe to run on existing
        # data. db-reclassify runs before db-link-cves so links are built on
        # the freshly recomputed classification (no-op when rules are
        # unchanged and no old nodes need repair).
        stage("db-reclassify", _py("-m", DB_CLI, "db-reclassify"))
        # CVE catalog refresh (the public API never refreshes it). 12 h, not
        # the 24 h TTL: runs are ~24 h apart and a run whose scan finished
        # sooner than yesterday's would otherwise find the cache "fresh" and
        # skip every other day. Non-fatal: on an NVD outage the stale catalog
        # stays and db-link-cves still runs on it.
        cves_ok = stage("refresh-cves",
                        _py(str(REPO / "scripts" / "refresh_nvd.py"),
                            "--max-age-hours", str(REFRESH_CVES_MAX_AGE_HOURS)))
        if not cves_ok:
            results[-1].skipped = True
            logger.warning("CVE catalog refresh failed; linking on the cached catalog")
        stage("db-link-cves", _py("-m", DB_CLI, "db-link-cves"))
        stage("enrich-geo", _py("-m", DB_CLI, "enrich-geo"))
        stage("db-enrich-ips", _py("-m", DB_CLI, "db-enrich-ips"))

        # 8. daily aggregate snapshot (openspec add-aggregated-time-series):
        # after the DB-side stages so it captures the final state of the day;
        # its date is reported in the freshness JSON. It deliberately excludes
        # Nostr data, so nostr-refresh runs after it.
        stage("daily-snapshot", _py("-m", DB_CLI, "db-snapshot"))

        # 9. Nostr relay CDN-recon refresh (openspec nostr-daily-refresh):
        # fetch the online relay list (nostr.watch API v2), scan it, import
        # the dump. Non-fatal like import-addr-gossip/refresh-cves: failures
        # are downgraded to skipped so the exit code is unaffected. A failed
        # fetch falls back to yesterday's list when one exists; with no list
        # at all the scan/import sub-stages are skipped.
        relays_file = _input_path("relays.txt")
        nostr_fetch_ok = stage("nostr-fetch-relays", _py("-m", "src.nostr.fetch_relays"))
        if not nostr_fetch_ok:
            results[-1].skipped = True
            logger.warning(
                "nostr relay-list fetch failed; %s",
                "scanning the previous list (degraded)" if _has_entries(relays_file)
                else "no previous relay list exists",
            )
        nostr_list_ok = nostr_fetch_ok or _has_entries(relays_file)
        nostr_scan_started = _now()
        nostr_scan_ok = stage(
            "nostr-scan",
            _py("-m", "src.nostr.scanner", str(relays_file),
                "--workers", "100", "--timeout", "4"),
            None if nostr_list_ok else "no relay list to scan",
            # ~90 s observed for ~1.8k hosts; the bound keeps a hung resolver
            # from stalling the freshness report.
            timeout=20 * 60,
        )
        if nostr_list_ok and not nostr_scan_ok:
            results[-1].skipped = True
            logger.warning("nostr scan failed; continuing (non-fatal)")
        nostr_dump = _new_nostr_dump(nostr_scan_started) if nostr_scan_ok else None
        if nostr_scan_ok and nostr_dump:
            nostr_import_ok = stage(
                "nostr-import", _py("-m", DB_CLI, "db-import-nostr", str(nostr_dump)))
            if not nostr_import_ok:
                results[-1].skipped = True
                logger.warning("nostr import failed; continuing (non-fatal)")
        elif nostr_scan_ok:
            logger.warning("nostr scan ok but no new dump found; skipping import")
            results.append(StageResult("nostr-import", ok=False, skipped=True,
                                       detail="no new dump"))
        else:
            stage("nostr-import", _py("-m", DB_CLI, "db-import-nostr", "?"),
                  skip_reason="nostr-scan did not run")

        # 10. freshness report: the verification surface of the run
        freshness_path = LOG_DIR / f"ingestion-{ts}-freshness.json"
        if dry_run:
            logger.info("stage freshness dry-run → %s", freshness_path)
        else:
            out = subprocess.run(
                _py(str(REPO / "scripts" / "freshness_report.py"), "--json"),
                cwd=REPO, capture_output=True, text=True,
            )
            log_file.write(out.stdout + out.stderr)
            log_file.flush()
            if out.returncode == 0:
                freshness_path.write_text(out.stdout)
                logger.info("freshness report: %s", freshness_path)
            results.append(StageResult("freshness", ok=out.returncode == 0,
                                       detail=f"exit {out.returncode}"))

    failed = [r for r in results if not r.ok and not r.skipped]
    skipped = [r for r in results if r.skipped]
    summary = {
        "run": ts,
        "ok": not failed,
        "failed": [r.name for r in failed],
        "skipped": [r.name for r in skipped],
    }
    logger.info("ingestion run %s finished: %s", ts, summary)
    print(json.dumps(summary))
    return 1 if failed else 0


def _acquire_lock(lock_fd, wait_seconds: float) -> bool:
    deadline = time.monotonic() + wait_seconds
    waiting_logged = False
    while True:
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return True
        except BlockingIOError:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return False
            if not waiting_logged:
                logger.warning("lock %s is held; waiting up to %.0f s", LOCK_FILE, wait_seconds)
                waiting_logged = True
            time.sleep(min(LOCK_POLL_SECONDS, remaining))


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--dry-run", action="store_true", help="Log stages without running them")
    parser.add_argument("--full", action="store_true",
                        help="Backfill mode: ignore INGESTION_MAX_IPS")
    parser.add_argument("--lock-wait-minutes", type=float, default=DEFAULT_LOCK_WAIT_MINUTES,
                        help="How long to wait for another run or the geoip job "
                             f"to release the lock (default {DEFAULT_LOCK_WAIT_MINUTES:g})")
    args = parser.parse_args(argv)
    if args.lock_wait_minutes < 0:
        parser.error("--lock-wait-minutes must be >= 0")

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(message)s",
        stream=sys.stdout,
    )

    LOCK_FILE.parent.mkdir(parents=True, exist_ok=True)
    lock_fd = open(LOCK_FILE, "w")
    if not _acquire_lock(lock_fd, args.lock_wait_minutes * 60):
        lock_fd.close()
        logger.error(
            "lock %s still held after %.0f min (another ingestion run or the "
            "geoip job); this run did not happen", LOCK_FILE, args.lock_wait_minutes,
        )
        return EXIT_LOCK_TIMEOUT
    try:
        return run(dry_run=args.dry_run, full=args.full)
    finally:
        fcntl.flock(lock_fd, fcntl.LOCK_UN)
        lock_fd.close()


if __name__ == "__main__":
    sys.exit(main())
