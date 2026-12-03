"""Data freshness per source — shared logic.

One implementation behind three consumers: `scripts/freshness_report.py`
(human/JSON CLI output), `GET /api/v1/stats` (the `freshness` block), and
ad-hoc investigation. Uses the SQLAlchemy session so it works on SQLite and
PostgreSQL.
"""
import os
from datetime import datetime, timedelta, timezone

from sqlalchemy import text


def _to_naive(ts):
    """Accept datetime or ISO string; return naive UTC datetime or None."""
    if ts is None:
        return None
    if isinstance(ts, str):
        ts = datetime.fromisoformat(ts)
    if ts.tzinfo is not None:
        ts = ts.astimezone(timezone.utc).replace(tzinfo=None)
    return ts


def _age_days(ts, now):
    ts = _to_naive(ts)
    if ts is None:
        return None
    # Clamp: a file written just after `now` was captured yields -1.
    return max(0, (now - ts).days)


def collect_freshness(session, now=None):
    """Gather freshness timestamps/counts from the DB and the filesystem."""
    now = now or datetime.now(timezone.utc).replace(tzinfo=None)
    data = {}

    row = session.execute(text(
        "SELECT timestamp, total_nodes, status FROM scans ORDER BY id DESC LIMIT 1"
    )).fetchone()
    data["last_scan"] = {
        "when": _to_naive(row[0]).isoformat() if row else None,
        "total_nodes": row[1] if row else 0,
        "status": row[2] if row else None,
    }

    cutoff = (now - timedelta(days=7)).strftime("%Y-%m-%d %H:%M:%S")
    row = session.execute(text(
        "SELECT MAX(last_seen), COUNT(*), "
        "SUM(CASE WHEN last_seen >= :cutoff THEN 1 ELSE 0 END) FROM nodes"
    ), {"cutoff": cutoff}).fetchone()
    max_seen, total, fresh7 = row[0], row[1] or 0, row[2] or 0
    data["nodes"] = {
        "max_last_seen": _to_naive(max_seen).isoformat() if max_seen else None,
        "total": total,
        "fresh_7d": fresh7,
    }

    row = session.execute(text("SELECT MAX(fetched_at) FROM cve_entries")).fetchone()
    data["cve_catalog"] = _to_naive(row[0]).isoformat() if row[0] else None

    row = session.execute(text(
        "SELECT MAX(COALESCE(abuseipdb_checked_at, blocklists_checked_at)) "
        "FROM ip_reputation"
    )).fetchone()
    data["ip_reputation"] = _to_naive(row[0]).isoformat() if row[0] else None

    def _dir_mtimes(env_var, default):
        root = os.getenv(env_var, default)
        out = {}
        if os.path.isdir(root):
            for name in sorted(os.listdir(root)):
                path = os.path.join(root, name)
                if os.path.isfile(path):
                    mtime = datetime.fromtimestamp(
                        os.path.getmtime(path), tz=timezone.utc
                    ).replace(tzinfo=None)
                    out[name] = mtime.isoformat()
        return out

    data["geoip_dbs"] = _dir_mtimes("GEOIP_DB_DIR", "geoip_dbs")
    data["blocklist_cache"] = _dir_mtimes("BLOCKLIST_CACHE_DIR", ".blocklist_cache")
    return data
