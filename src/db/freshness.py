"""Data freshness per source — shared logic.

One implementation behind three consumers: `scripts/freshness_report.py`
(human/JSON CLI output), `GET /api/v1/stats` (the `freshness` block), and
ad-hoc investigation. Uses the SQLAlchemy session so it works on SQLite and
PostgreSQL.
"""
import os
from datetime import datetime, timedelta, timezone

from sqlalchemy import text
from sqlalchemy.exc import OperationalError, ProgrammingError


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

    data["peers"] = _peer_freshness(session, now)

    # Daily aggregate snapshot (openspec add-aggregated-time-series): the row
    # the pipeline wrote at the end of the run, so a missing block = stage
    # didn't run. Guarded for pre-012 schemas.
    try:
        row = session.execute(text(
            "SELECT date, created_at FROM daily_snapshot ORDER BY date DESC LIMIT 1"
        )).fetchone()
        snapshot = None
        if row:
            created = _to_naive(row[1])
            snapshot = {"date": row[0],
                        "created_at": created.isoformat() if created else None}
        data["snapshot"] = snapshot
    except (OperationalError, ProgrammingError):
        session.rollback()
        data["snapshot"] = None

    data["geoip_dbs"] = _dir_mtimes("GEOIP_DB_DIR", "geoip_dbs")
    data["blocklist_cache"] = _dir_mtimes("BLOCKLIST_CACHE_DIR", ".blocklist_cache")
    return data


def _fetch_status() -> dict:
    """Per-source fetch outcomes written by ``python -m src.peers.fetch peers``
    (last attempt, status, last successful fetch — including empty ones)."""
    import json

    from ..safe_paths import input_root

    try:
        return json.loads((input_root() / "peers" / "fetch-status.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def _peer_freshness(session, now):
    """Peer sightings: nodes per network, nodes reachable within the freshness
    window, and per source the last fetch (status, last success) plus the
    newest stored handshake and the fresh count
    (openspec peer-observer-altbitnodes-merge)."""
    from sqlalchemy.exc import OperationalError, ProgrammingError

    from ..peers.sightings import fresh_hours

    hours = fresh_hours()
    cutoff = (now - timedelta(hours=hours)).strftime("%Y-%m-%d %H:%M:%S")
    out = {"window_hours": hours, "by_network": {}, "reachable": None, "sources": {}}
    for source, status in _fetch_status().items():
        out["sources"][source] = {
            "last_fetch": status.get("last_attempt"),
            "fetch_status": status.get("status"),
            "last_success": status.get("last_success"),
            "last_sighting": None,
            "fresh": 0,
        }
    try:
        by_network = session.execute(text(
            "SELECT COALESCE(network, 'unknown'), COUNT(*) FROM nodes GROUP BY 1"
        )).fetchall()
        reachable = session.execute(text(
            "SELECT COUNT(*) FROM nodes WHERE last_reachable_at >= :cutoff"
        ), {"cutoff": cutoff}).scalar() or 0
        per_source = session.execute(text(
            "SELECT source, MAX(last_seen), "
            "SUM(CASE WHEN last_seen >= :cutoff THEN 1 ELSE 0 END) "
            "FROM node_sightings GROUP BY source ORDER BY source"
        ), {"cutoff": cutoff}).fetchall()
    except (OperationalError, ProgrammingError):
        # Pre-011 schema (no network column / node_sightings table): report
        # the peer block as unavailable rather than as zeros.
        session.rollback()
        out["unavailable"] = "schema before migration 011"
        return out
    out["by_network"] = dict(by_network)
    out["reachable"] = reachable
    for source, newest, fresh in per_source:
        entry = out["sources"].setdefault(source, {"last_fetch": None, "fetch_status": None,
                                                   "last_success": None})
        entry["last_sighting"] = _to_naive(newest).isoformat() if newest else None
        entry["fresh"] = fresh or 0
    return out
