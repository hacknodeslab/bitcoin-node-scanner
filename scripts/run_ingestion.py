"""Run the full ingestion chain unattended (openspec automate-ingestion-pipeline).

Stages, in order: fetch the alt-bitnodes snapshot union → Shodan --ips scan
(source tag alt-bitnodes) → db-import → db-reclassify → db-link-cves →
enrich-geo → db-enrich-ips → freshness report. Each stage logs its outcome;
dependents are skipped when their input stage failed, independent stages
always run, and the process exits non-zero if any required stage failed. A
flock on output/logs/.ingestion.lock makes overlapping timer fires skip
instead of stack. Before db-import, the SQLite DB is copied to backups/ for
rollback. db-reclassify recomputes risk_level / has_exposed_rpc with the
current rules so stored nodes stay coherent when the rules change (no-op
when nothing changed).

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
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Optional

REPO = Path(__file__).resolve().parent.parent
LOG_DIR = REPO / "output" / "logs"
RAW_DIR = REPO / "output" / "raw_data"
BACKUP_DIR = REPO / "backups"
LOCK_FILE = LOG_DIR / ".ingestion.lock"

logger = logging.getLogger("run_ingestion")


@dataclass
class StageResult:
    name: str
    ok: bool
    skipped: bool = False
    detail: str = ""


def _now() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _run(cmd: List[str], log_file) -> subprocess.CompletedProcess:
    """Run a stage command; stdout/stderr go to the run log (and journal)."""
    logger.info("stage cmd: %s", " ".join(cmd))
    proc = subprocess.run(
        cmd, cwd=REPO, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        text=True, timeout=None,
    )
    log_file.write(proc.stdout or "")
    log_file.flush()
    return proc


def _py(*args: str) -> List[str]:
    return [sys.executable, *args]


def _new_scan_dump(started: datetime) -> Optional[Path]:
    """The nodes_*.json written by the scan stage after `started`."""
    dumps = sorted(RAW_DIR.glob("nodes_*.json"), key=lambda p: p.stat().st_mtime)
    for path in reversed(dumps):
        if datetime.fromtimestamp(path.stat().st_mtime) >= started:
            return path
    return None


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

        def stage(name: str, cmd: List[str], skip_reason: Optional[str] = None) -> bool:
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
                proc = _run(cmd, log_file)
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

        # 1. fetch the snapshot union
        fetch_ok = stage("fetch-alt-bitnodes", _py("-m", "src.peers.fetch", "alt-bitnodes"))
        ips_file = None
        if fetch_ok:
            ips_file = REPO / os.getenv("INPUT_DIR", "data") / "peers" / "alt-bitnodes.txt"

        # 2. Shodan host lookups (credit-free; rate-limited by the scanner)
        scan_cmd = _py("-m", "src.scanner", "--ips", str(ips_file or "?"),
                       "--source-tag", "alt-bitnodes")
        if max_ips:
            scan_cmd += ["--max-ips", str(max_ips)]
        scan_started = _now()
        scan_ok = stage("scan-ips", scan_cmd,
                        None if fetch_ok else "fetch-alt-bitnodes failed")

        # 3. backup + db-import of the dump written by the scan
        dump = _new_scan_dump(scan_started) if scan_ok else None
        import_ok = False
        if scan_ok and dump:
            if not dry_run:
                _backup_db(ts)
            import_ok = stage("db-import", _py("-m", "src.db.cli", "db-import", str(dump)))
        elif scan_ok:
            logger.warning("scan ok but no new dump found; skipping db-import")
            results.append(StageResult("db-import", ok=False, skipped=True,
                                       detail="no new dump"))
        else:
            stage("db-import", _py("-m", "src.db.cli", "db-import", "?"),
                  skip_reason="scan-ips failed")

        # 4-7. independent DB-side stages: always safe to run on existing
        # data. db-reclassify runs before db-link-cves so links are built on
        # the freshly recomputed classification (no-op when rules are
        # unchanged and no old nodes need repair).
        stage("db-reclassify", _py("-m", "src.db.cli", "db-reclassify"))
        stage("db-link-cves", _py("-m", "src.db.cli", "db-link-cves"))
        stage("enrich-geo", _py("-m", "src.db.cli", "enrich-geo"))
        stage("db-enrich-ips", _py("-m", "src.db.cli", "db-enrich-ips"))

        # 8. freshness report: the verification surface of the run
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


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--dry-run", action="store_true", help="Log stages without running them")
    parser.add_argument("--full", action="store_true",
                        help="Backfill mode: ignore INGESTION_MAX_IPS")
    args = parser.parse_args(argv)

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(message)s",
        stream=sys.stdout,
    )

    LOCK_FILE.parent.mkdir(parents=True, exist_ok=True)
    lock_fd = open(LOCK_FILE, "w")
    try:
        fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        logger.warning("another ingestion run holds the lock; skipping this fire")
        return 0
    try:
        return run(dry_run=args.dry_run, full=args.full)
    finally:
        fcntl.flock(lock_fd, fcntl.LOCK_UN)
        lock_fd.close()


if __name__ == "__main__":
    sys.exit(main())
