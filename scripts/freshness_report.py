"""Freshness report: how current each data source is.

One number per source so you can tell at a glance whether the dataset is
alive enough for research: last scan, node last_seen spread, CVE catalog,
IP reputation, blocklist cache files and GeoIP DB files. Works against
SQLite or PostgreSQL through the project's DB session (DATABASE_URL).

Usage:
    python scripts/freshness_report.py
    python scripts/freshness_report.py --json
"""
import argparse
import json
import os
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

from sqlalchemy import text

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from src.db.connection import get_db_session  # noqa: E402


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


def _fmt(ts_iso, now):
    """Human label for an ISO timestamp (or None)."""
    if ts_iso is None:
        return "nunca"
    days = _age_days(datetime.fromisoformat(ts_iso), now)
    return "hoy" if days == 0 else f"hace {days} días"


def format_report(data, now=None):
    now = now or datetime.now(timezone.utc).replace(tzinfo=None)
    lines = []
    scan = data["last_scan"]
    lines.append(
        f"Último scan:         {_fmt(scan['when'], now)} "
        f"({scan['total_nodes']} nodos, {scan['status'] or 'sin scans'})"
    )
    nodes = data["nodes"]
    lines.append(f"Nodos last_seen máx: {_fmt(nodes['max_last_seen'], now)}")
    total = max(nodes["total"], 1)
    pct = 100 * nodes["fresh_7d"] // total
    lines.append(f"Nodos vistos <7d: {nodes['fresh_7d']}/{nodes['total']} ({pct}%)")
    lines.append(f"CVE catalog:         {_fmt(data['cve_catalog'], now)}")
    lines.append(f"Reputación (IPs):    {_fmt(data['ip_reputation'], now)}")
    for name, mtime in data["geoip_dbs"].items():
        lines.append(f"GeoIP {name}: {_fmt(mtime, now)}")
    for name, mtime in data["blocklist_cache"].items():
        lines.append(f"Blocklist {name}: {_fmt(mtime, now)}")
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--json", action="store_true", help="Emit JSON instead of text")
    args = parser.parse_args(argv)
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    with get_db_session() as session:
        data = collect_freshness(session, now=now)
    if args.json:
        print(json.dumps(data, indent=2))
    else:
        print(format_report(data, now=now))


if __name__ == "__main__":
    main()
