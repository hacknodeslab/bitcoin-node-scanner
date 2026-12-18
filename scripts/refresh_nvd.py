"""Guaranteed NVD catalog refresh (openspec automate-ingestion-pipeline).

The public API only serves the cached catalog (it never refreshes on a
read), so this script is what keeps it current: the daily ingestion runs it
with ``--max-age-hours 12`` and the weekly GeoIP timer runs it with the
default TTL. Reuses NVDService, so a fresh cache is a no-op and auto-relink
rebuilds node→CVE links when the catalog changed. One refresh is one NVD
request (the Bitcoin catalog fits in a single 2,000-result page) plus the
bitcoincore.org advisory index.

Usage:
    python scripts/refresh_nvd.py
    python scripts/refresh_nvd.py --max-age-hours 12
"""
import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from src.db.connection import get_db_session  # noqa: E402
from src.nvd.service import NVDService  # noqa: E402


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--max-age-hours", type=float, default=None,
        help="Refresh when the catalog is older than this (default: NVD_CACHE_TTL_HOURS, 24)",
    )
    args = parser.parse_args(argv)
    if args.max_age_hours is not None and args.max_age_hours < 0:
        parser.error("--max-age-hours must be >= 0")
    with get_db_session() as session:
        service = NVDService(session, ttl_hours=args.max_age_hours)
        entries = service.get_vulnerabilities(allow_refresh=True)
        print(f"NVD catalog: {len(entries)} CVE entries")
    return 0


if __name__ == "__main__":
    sys.exit(main())
