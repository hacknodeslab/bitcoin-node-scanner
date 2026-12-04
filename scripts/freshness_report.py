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
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from src.db.connection import get_db_session  # noqa: E402
from src.db.freshness import _age_days, collect_freshness  # noqa: E402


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
    peers = data.get("peers") or {}
    if peers.get("unavailable"):
        lines.append(f"Fuentes P2P:         no disponible ({peers['unavailable']})")
    if peers.get("by_network"):
        nets = ", ".join(f"{k} {v}" for k, v in sorted(peers["by_network"].items()))
        lines.append(f"Nodos por red:       {nets}")
        lines.append(f"Alcanzables <{peers['window_hours']}h:   {peers['reachable']}")
    for name, src in (peers.get("sources") or {}).items():
        lines.append(f"Fuente {name}: fetch {_fmt(src.get('last_fetch'), now)} "
                     f"({src.get('fetch_status') or '?'}), último éxito "
                     f"{_fmt(src.get('last_success'), now)}, último avistamiento "
                     f"{_fmt(src.get('last_sighting'), now)} ({src.get('fresh', 0)} frescos)")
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
