"""Fetch a peer list for the scanner's ``--ips`` mode.

    python -m src.peers.fetch alt-bitnodes [--days N] [--output PATH]
    python -m src.peers.fetch peers [--dry-run] [--hours N]

``peers`` runs every enabled sightings source (alt-bitnodes, bitnod.es,
peer-observer), keeps what was seen within PEER_FRESH_HOURS (48) and writes
``<INPUT_DIR>/peers/sightings.jsonl`` (load with ``db-import-sightings``) and
``<INPUT_DIR>/peers/shodan-candidates.txt`` (fresh clearnet, for ``--ips``).

Writes ``<INPUT_DIR>/peers/alt-bitnodes.txt`` by default and prints the
follow-up scan command. Environment: ``ALT_BITNODES_URL``,
``ALT_BITNODES_WINDOW_DAYS``, ``ALT_BITNODES_DELAY``.
"""
from __future__ import annotations

import argparse
import json
import logging
import os
import sys
from typing import List, Optional

from ..safe_paths import UnsafePathError
from . import alt_bitnodes, combined


def _env_int(name: str, default: int) -> int:
    try:
        return int(os.getenv(name, str(default)))
    except ValueError:
        return default


def _env_float(name: str, default: float) -> float:
    try:
        return float(os.getenv(name, str(default)))
    except ValueError:
        return default


def _display(path: str) -> str:
    try:
        return os.path.relpath(path)
    except ValueError:
        return path


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Fetch a node IP list for `src.scanner --ips`")
    parser.add_argument("source", choices=[alt_bitnodes.SOURCE_NAME, "peers"])
    parser.add_argument(
        "--days", type=int,
        default=_env_int("ALT_BITNODES_WINDOW_DAYS", alt_bitnodes.DEFAULT_WINDOW_DAYS),
        help="Union of the snapshots in the last N days (default: %(default)s)",
    )
    parser.add_argument("--output", default=None,
                        help="Output file under INPUT_DIR (default: <INPUT_DIR>/peers/alt-bitnodes.txt)")
    parser.add_argument("--dry-run", action="store_true",
                        help="peers: print per-source counts and write no outputs "
                             "(the per-source download caches are still refreshed)")
    parser.add_argument("--hours", type=int, default=None,
                        help="peers: freshness window (default PEER_FRESH_HOURS, 48)")
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.WARNING, format="%(levelname)s %(message)s")

    if args.source == "peers":
        return _peers(args)

    if args.days < 1:
        print("ERROR: --days must be >= 1")
        return 1

    client = alt_bitnodes.AltBitnodesClient(
        base_url=os.getenv("ALT_BITNODES_URL") or alt_bitnodes.DEFAULT_URL,
        delay=_env_float("ALT_BITNODES_DELAY", alt_bitnodes.DEFAULT_DELAY),
    )
    try:
        s = alt_bitnodes.build_union(days=args.days, output=args.output, client=client)
    except (alt_bitnodes.FetchError, UnsafePathError) as exc:
        print(f"ERROR: {exc}")
        return 1

    skipped = ", ".join(f"{k}={v}" for k, v in sorted(s["skipped"].items())) or "none"
    out = _display(s["output"])
    print("=" * 60)
    print(f"ALT-BITNODES PEER LIST — last {s['days']} days")
    print("=" * 60)
    print(f"  Snapshots in window:  {s['snapshots_listed']}"
          f"  (cache {s['from_cache']}, downloaded {s['downloaded']}, failed {s['failed']})")
    print(f"  Cache pruned:         {s['pruned']}")
    print(f"  Unique IPs:           {s['unique_ips']}"
          f"  (IPv4 {s['unique_ipv4']}, IPv6 {s['unique_ipv6']}; {s['entries']} host:port)")
    print(f"  Skipped keys:         {skipped}")
    print(f"  Output:               {out}")
    print()
    print("Next:")
    print(f"  python -m src.scanner --ips {out} --source-tag {alt_bitnodes.SOURCE_NAME}")
    return 0


def _peers(args) -> int:
    if args.hours is not None and args.hours < 1:
        print("ERROR: --hours must be >= 1")
        return 1
    try:
        code, summary = combined.run(dry_run=args.dry_run, hours=args.hours)
    except UnsafePathError as exc:
        print(f"ERROR: {exc}")
        return 1
    print("=" * 60)
    print(f"PEER SIGHTINGS — last {summary['window_hours']} h"
          + (" (dry run)" if summary["dry_run"] else ""))
    print("=" * 60)
    for src in summary["sources"]:
        nets = ", ".join(f"{k} {v}" for k, v in sorted(src["by_network"].items())) or "-"
        rej = sum(src["rejected"].values())
        line = (f"  {src['source']:<22} {src['status']:<15} fresh {src['fresh']:>6}  "
                f"stale {src['stale']:>6}  rejected {rej:>5}  [{nets}]")
        print(line)
        if src["detail"]:
            print(f"  {'':<22} {src['detail']}")
    nets = ", ".join(f"{k} {v}" for k, v in sorted(summary["by_network"].items())) or "-"
    print(f"  Unique addresses:      {summary['addresses']}  [{nets}]")
    print(f"  Shodan candidates:     {summary['shodan_candidates']}")
    print(f"  Known-node rechecks:   {summary.get('shodan_rechecks', 0)}")
    if "warning" in summary:
        print(f"WARNING: {summary['warning']}")
    if "error" in summary:
        print(f"ERROR: {summary['error']}")
    elif not summary["dry_run"]:
        print(f"  Sightings:             {_display(summary['sightings_file'])}")
        print(f"  Candidates:            {_display(summary['candidates_file'])}")
        print()
        print("Next:")
        print(f"  python -m src.db.cli db-import-sightings {_display(summary['sightings_file'])}")
    if os.getenv("PEERS_SUMMARY_JSON"):
        print(json.dumps(summary))
    return code


if __name__ == "__main__":
    sys.exit(main())
