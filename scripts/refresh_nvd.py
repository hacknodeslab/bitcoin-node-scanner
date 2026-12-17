"""Guaranteed NVD catalog refresh (openspec automate-ingestion-pipeline).

The API path refreshes the catalog lazily on reads past TTL; calling this
weekly removes the dependency on traffic. Reuses NvdService, so a fresh
cache is a no-op and auto-relink rebuilds node→CVE links after a refresh.

Usage:
    python scripts/refresh_nvd.py
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from src.db.connection import get_db_session  # noqa: E402
from src.nvd.service import NVDService  # noqa: E402


def main() -> int:
    with get_db_session() as session:
        entries = NVDService(session).get_vulnerabilities(allow_refresh=True)
        print(f"NVD catalog: {len(entries)} CVE entries")
    return 0


if __name__ == "__main__":
    sys.exit(main())
