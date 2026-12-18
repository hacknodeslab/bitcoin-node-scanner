"""Rebuild past daily snapshots from SQLite backups (design D5).

Additive only: dates that already have a row are never overwritten. Backups
are opened read-only; an unreadable/incompatible file is reported and skipped.
"""
import logging
import os
import re
import shutil
import tempfile
from datetime import datetime
from typing import Callable, Dict, List, Optional

from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker

from ..safe_paths import safe_backup_dir, safe_backup_file
from .models import DailySnapshot

logger = logging.getLogger(__name__)

_BACKUP_TS_RE = re.compile(r"(\d{8})T(\d{6})")


def _backup_timestamp(path: str) -> datetime:
    """Backup capture time: filename timestamp when parseable, else file mtime."""
    m = _BACKUP_TS_RE.search(os.path.basename(path))
    if m:
        try:
            return datetime.strptime(m.group(1) + m.group(2), "%Y%m%d%H%M%S")
        except ValueError:
            pass
    return datetime.fromtimestamp(os.path.getmtime(path))


def compute_from_backup(
    backup_path: str,
    compute_fn: Callable[..., Dict],
    date: Optional[str] = None,
) -> Dict:
    """Compute snapshot values against a SQLite backup.

    The backup is copied to a temp file first, so the original is never
    opened writable (SQLAlchemy's sqlite dialect can't open `file:` URIs).
    `date` pins the row date; otherwise the backup's capture date is used.
    Raises OSError/ValueError on unreadable or incompatible files.
    """
    resolved_path = safe_backup_file(backup_path)
    try:
        tmp_dir = tempfile.mkdtemp(prefix="bns-snapshot-backfill-")
        tmp_path = os.path.join(tmp_dir, "backup.db")
        shutil.copy2(resolved_path, tmp_path)
    except OSError as exc:
        raise OSError(f"cannot copy backup {backup_path}: {exc}") from exc
    engine = create_engine(f"sqlite:///{tmp_path}")
    try:
        make_session = sessionmaker(bind=engine)
        with make_session() as session:
            values = compute_fn(session, _backup_timestamp(str(resolved_path)))
    except Exception as exc:  # SQLAlchemy wraps driver errors; surface one type
        raise ValueError(f"cannot compute from {backup_path}: {exc}") from exc
    finally:
        engine.dispose()
        shutil.rmtree(tmp_dir, ignore_errors=True)
    if date is not None:
        values["date"] = date
    return values


def backfill_snapshots(
    session: Session,
    backup_dir: str,
    compute_fn: Callable[..., Dict],
    write_fn: Callable[[Session, Dict], None],
) -> Dict:
    """Insert snapshot rows for every backup in `backup_dir` whose date is
    still missing from daily_snapshot (design D5: additive only)."""
    resolved_dir = safe_backup_dir(backup_dir)
    existing = set(session.query(DailySnapshot.date).all())
    existing = {row[0] for row in existing}

    report: Dict = {"inserted": 0, "skipped": 0, "errors": 0, "error_detail": []}
    files = sorted(
        os.path.join(str(resolved_dir), name)
        for name in os.listdir(resolved_dir)
        if name.endswith(".db")
    )
    for path in files:
        try:
            safe_path = safe_backup_file(path)
            date = _backup_timestamp(str(safe_path)).strftime("%Y-%m-%d")
            if date in existing:
                report["skipped"] += 1
                continue
            values = compute_from_backup(str(safe_path), compute_fn, date)
        except (OSError, ValueError) as exc:
            logger.warning("backfill: skipping %s: %s", path, exc)
            report["errors"] += 1
            report["error_detail"].append((path, str(exc)))
            continue
        write_fn(session, values)
        existing.add(date)
        report["inserted"] += 1
    return report
