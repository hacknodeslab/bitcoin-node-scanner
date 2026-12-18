#!/usr/bin/env python3
"""
Database CLI commands for Bitcoin Node Scanner.

Provides subcommands for database operations:
- stats: Show database statistics (`db-stats` remains as a deprecated alias)
- db-trends: Analyze vulnerability trends
- db-export: Export historical data
- db-import: Import JSON data
- db-enrich-ips: Passive IP-reputation enrichment

Usage:
    python -m src.db.cli stats
    python -m src.db.cli db-trends --days 30
    python -m src.db.cli db-export --output export.json
    python -m src.db.cli db-import path/to/file.json
"""
import argparse
import json
import sys
import os
from datetime import datetime, timedelta, timezone
from typing import Optional

from dotenv import load_dotenv, find_dotenv

# Add project root to path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

# Load environment variables from .env file (same as scanner.py / web.main)
load_dotenv(find_dotenv(), override=True)

from src.db.connection import is_database_configured, init_db, get_db_session
from src.db.analysis import HistoricalAnalyzer
from src.db.repositories import NodeRepository, VulnerabilityRepository, NostrRepository

_DRY_RUN_NOTE = "(dry run — nothing written)"


def cmd_stats(args):
    """Show database statistics."""
    if not is_database_configured():
        print("Error: DATABASE_URL not configured")
        return 1

    init_db()

    days = args.days or 30
    start_date = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(days=days)

    analyzer = HistoricalAnalyzer()
    stats = analyzer.get_summary_statistics(start_date)

    if "error" in stats:
        print(f"Error: {stats['error']}")
        return 1

    print("\n" + "=" * 60)
    print("BITCOIN NODE SCANNER - DATABASE STATISTICS")
    print("=" * 60)
    print(f"Period: {stats['period']}")
    print()
    print(f"Total Nodes:        {stats['total_nodes']:,}")
    print(f"Vulnerable Nodes:   {stats['vulnerable_nodes']:,} ({stats['vulnerability_rate']:.1f}%)")
    print(f"Critical Nodes:     {stats['critical_nodes']:,}")
    print(f"New Nodes:          {stats['new_nodes']:,}")
    print(f"Exposed RPC:        {stats['exposed_rpc']:,} ({stats['exposed_rpc_rate']:.1f}%)")
    print(f"Dev Versions:       {stats['dev_versions']:,} ({stats['dev_version_rate']:.1f}%)")
    print(f"Unique Countries:   {stats['unique_countries']}")
    print()
    print("Top ASNs:")
    for asn_info in stats.get('top_asns', []):
        print(f"  {asn_info['asn']}: {asn_info['count']:,} nodes")
    print("=" * 60)

    return 0


def cmd_trends(args):
    """Analyze vulnerability trends."""
    if not is_database_configured():
        print("Error: DATABASE_URL not configured")
        return 1

    init_db()

    days = args.days or 30
    granularity = args.granularity or "day"
    start_date = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(days=days)

    analyzer = HistoricalAnalyzer()
    trends = analyzer.get_vulnerability_trends(start_date, granularity=granularity)

    if "error" in trends:
        print(f"Error: {trends['error']}")
        return 1

    print("\n" + "=" * 60)
    print("VULNERABILITY TRENDS")
    print("=" * 60)
    print(f"Period: {trends['period']}")
    print(f"Granularity: {trends['granularity']}")
    print()

    print(f"{'Date':<15} {'Total':>8} {'Vulnerable':>12} {'Critical':>10} {'High':>8}")
    print("-" * 60)

    for date_key in sorted(trends['data'].keys()):
        data = trends['data'][date_key]
        print(f"{date_key:<15} {data['total']:>8} {data['vulnerable']:>12} {data['critical']:>10} {data['high']:>8}")

    print()
    print("Summary:")
    print(f"  Total Nodes: {trends['summary']['total_nodes']:,}")
    print(f"  Vulnerable:  {trends['summary']['total_vulnerable']:,}")
    print(f"  Rate:        {trends['summary']['vulnerability_rate']:.1f}%")
    print("=" * 60)

    return 0


def cmd_export(args):
    """Export historical data."""
    if not is_database_configured():
        print("Error: DATABASE_URL not configured")
        return 1

    init_db()

    from src.safe_paths import UnsafePathError, output_root, safe_output_write

    # --output is CLI-supplied: only write under OUTPUT_DIR (default output/),
    # which is also where the default export file now lands.
    default_name = f"export_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
    try:
        output_file = str(safe_output_write(args.output or str(output_root() / default_name)))
    except UnsafePathError as exc:
        print(f"Error: {exc}")
        return 1
    days = args.days or 30

    with get_db_session() as session:
        if session is None:
            print("Error: Could not connect to database")
            return 1

        # Shared with GET /api/v1/export — see src/db/exporter.py.
        from src.db.exporter import build_export_dump
        export_data = build_export_dump(session, days)

    with open(output_file, "w") as f:
        json.dump(export_data, f, indent=2)

    summary = export_data["summary"]
    print(f"Exported {summary['total_nodes']} nodes and {summary['total_scans']} scans to {output_file}")
    return 0


def cmd_import(args):
    """Import JSON data."""
    if not args.file:
        print("Error: No file specified")
        return 1

    from src.safe_paths import UnsafePathError, safe_output_file

    # Validate before delegating: only dumps under OUTPUT_DIR, passed as an
    # absolute path after `--` so a value like `--all` can't become an option.
    try:
        dump_path = str(safe_output_file(args.file))
    except (UnsafePathError, FileNotFoundError) as exc:
        print(f"Error: {exc}")
        return 1

    # Delegate to the import script
    import subprocess  # nosec B404
    result = subprocess.run(  # nosec B603
        [sys.executable, "scripts/import_json_to_db.py", "--", dump_path],
        cwd=os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    )
    return result.returncode


def cmd_snapshot(args):
    """Daily aggregate snapshot (openspec add-aggregated-time-series, design D5).

    No args: compute/upsert today's row. --date + --from-db: recompute a past
    day from a SQLite backup (opened read-only). --backfill <dir>: insert the
    rows for every backup in the dir whose date is still missing (additive
    only — existing rows are never overwritten).
    """
    if not is_database_configured():
        print("Error: DATABASE_URL not configured")
        return 1
    init_db()
    from src.db.snapshot import compute_snapshot, compute_snapshot_values, upsert_snapshot

    with get_db_session() as session:
        if session is None:
            print("Error: Could not connect to database")
            return 1

        if args.backfill:
            from src.db.snapshot_backfill import backfill_snapshots
            from src.safe_paths import UnsafePathError
            try:
                report = backfill_snapshots(
                    session, args.backfill,
                    compute_fn=compute_snapshot_values, write_fn=upsert_snapshot)
            except (UnsafePathError, FileNotFoundError) as exc:
                print(f"Error: {exc}")
                return 1
            print("=" * 50)
            print("SNAPSHOT BACKFILL COMPLETE")
            print("=" * 50)
            print(f"  Inserted:            {report['inserted']}")
            print(f"  Skipped (existing):  {report['skipped']}")
            print(f"  Errors:              {report['errors']}")
            for path, err in report["error_detail"]:
                print(f"    {path}: {err}")
            return 0

        if args.date:
            return _snapshot_from_backup(session, args, compute_snapshot_values,
                                         upsert_snapshot)

        values = compute_snapshot(session)
        print(f"Snapshot upserted for {values['date']} "
              f"(nodes_total={values['nodes_total']}, reachable_48h={values['reachable_48h']})")
        return 0


def _snapshot_from_backup(session, args, compute_fn, write_fn) -> int:
    """`db-snapshot --date D --from-db <backup>`: recompute a past day from a
    backup and insert it only if that date has no row yet (additive)."""
    from src.db.models import DailySnapshot
    from src.db.snapshot_backfill import compute_from_backup
    from src.safe_paths import UnsafePathError

    try:
        day = datetime.strptime(args.date, "%Y-%m-%d").strftime("%Y-%m-%d")
    except ValueError:
        print(f"Error: --date must be YYYY-MM-DD, got {args.date!r}")
        return 1
    if not args.from_db:
        print("Error: --date requires --from-db <backup.sqlite>")
        return 1
    if session.get(DailySnapshot, day) is not None:
        print(f"Skipped: {day} already has a snapshot row (never overwritten)")
        return 0
    try:
        values = compute_from_backup(args.from_db, compute_fn, day)
    except (UnsafePathError, FileNotFoundError) as exc:
        print(f"Error: cannot read backup: {exc}")
        return 1
    except (OSError, ValueError) as exc:
        print(f"Error: cannot read backup: {exc}")
        return 1
    write_fn(session, values)
    print(f"Inserted snapshot for {values['date']} from backup {args.from_db}")
    return 0


def cmd_import_sightings(args):
    """Load merged peer sightings (``python -m src.peers.fetch peers``) into the DB."""
    if not is_database_configured():
        print("Error: DATABASE_URL not configured")
        return 1
    from src.safe_paths import UnsafePathError, safe_input_file
    try:
        # One ~250-byte line per (address, port, source): with several sources
        # this outgrows the 50 MB default for --ips lists.
        path = safe_input_file(args.file, max_bytes=1024 * 1024 * 1024)
    except (UnsafePathError, FileNotFoundError) as exc:
        print(f"Error: {exc}")
        return 1

    init_db()
    from src.db.sightings_import import import_sightings
    from src.peers.sightings import read_jsonl

    try:
        sightings = list(read_jsonl(path))
    except (OSError, ValueError, TypeError, KeyError) as exc:
        print(f"Error: cannot read sightings file: {exc}")
        return 1
    with get_db_session() as session:
        if session is None:
            print("Error: Could not connect to database")
            return 1
        result = import_sightings(session, sightings, dry_run=args.dry_run)
        if args.dry_run:
            session.rollback()

    def fmt(counts):
        return ", ".join(f"{k} {v}" for k, v in sorted(counts.items())) or "0"

    print("=" * 50)
    print("IMPORT SIGHTINGS " + (_DRY_RUN_NOTE if args.dry_run else "COMPLETE"))
    print("=" * 50)
    print(f"  Sources:             {', '.join(result['sources']) or '-'}")
    print(f"  Addresses:           {result['addresses']}")
    print(f"  New nodes:           {fmt(result['created'])}")
    print(f"  Updated nodes:       {fmt(result['updated'])}")
    print(f"  User-agent changed:  {result['user_agent_changed']}")
    if not args.dry_run:
        print(f"  Sightings new/upd.:  {result['sightings_new']} / {result['sightings_updated']}")
    print(f"  Risk (touched):      {fmt(result['risk'])}; vulnerable {result['vulnerable']}")
    if result["rejected"]:
        print(f"  Rejected rows:       {fmt(result['rejected'])}")
    return 0


def cmd_import_addr_gossip(args):
    """Import peer-observer addr-gossip exports (S3 or ADDR_GOSSIP_DIR) into the DB."""
    if not is_database_configured():
        print("Error: DATABASE_URL not configured")
        return 1

    init_db()
    from src.peers.addr_gossip import run_import

    try:
        with get_db_session() as session:
            if session is None:
                print("Error: Could not connect to database")
                return 1
            result = run_import(session)
            if args.dry_run:
                session.rollback()
    except Exception as exc:  # S3/IoErrors surface here; keep CLI friendly
        print(f"Error: addr-gossip import failed: {exc}")
        return 1

    print("=" * 50)
    print("IMPORT ADDR GOSSIP " + (_DRY_RUN_NOTE if args.dry_run else "COMPLETE"))
    print("=" * 50)
    print(f"  Sources:             {', '.join(result['sources']) or '-'}")
    print(f"  Files:               {result['files']}")
    print(f"  New observations:    {result['new']}")
    print(f"  Updated:             {result['updated']}")
    if result["rejected"]:
        print(f"  Rejected lines:      {result['rejected']}")
    print(f"  Pruned (>7d):        {result['pruned']}")
    return 0


def cmd_import_nostr(args):
    """Import a Nostr CDN-recon scanner dump into the database."""
    if not args.file:
        print("Error: No file specified")
        return 1
    if not is_database_configured():
        print("Error: DATABASE_URL not configured")
        return 1
    if not os.path.exists(args.file):
        print(f"Error: file not found: {args.file}")
        return 1

    init_db()

    from src.safe_paths import UnsafePathError, safe_output_file

    try:
        # The dump path is CLI-supplied: only read from under OUTPUT_DIR.
        with open(safe_output_file(args.file), encoding="utf-8") as f:
            dump = json.load(f)
    except UnsafePathError as exc:
        print(f"Error: {exc}")
        return 1
    except (OSError, json.JSONDecodeError) as exc:
        print(f"Error: failed to read JSON dump: {exc}")
        return 1
    if not isinstance(dump, dict):
        print("Error: invalid dump format (expected a top-level JSON object)")
        return 1

    results = dump.get("results", [])
    with get_db_session() as session:
        if session is None:
            print("Error: database session unavailable")
            return 1
        repo = NostrRepository(session)
        scan = repo.create_scan(
            source=os.path.basename(args.file),
            total=dump.get("total", len(results)),
            resolved=dump.get("resolved", 0),
            behind_any_cdn=dump.get("behind_any_cdn", 0),
        )
        imported = repo.bulk_upsert_relays(results, scan)

    print(f"Imported {imported} relays (scan source={os.path.basename(args.file)})")
    print(f"  total={dump.get('total')} resolved={dump.get('resolved')} behind_any_cdn={dump.get('behind_any_cdn')}")
    return 0


def cmd_node(args):
    """Get node lifecycle information."""
    if not args.ip:
        print("Error: No IP specified")
        return 1

    if not is_database_configured():
        print("Error: DATABASE_URL not configured")
        return 1

    init_db()

    analyzer = HistoricalAnalyzer()
    lifecycle = analyzer.get_node_lifecycle(args.ip)

    if "error" in lifecycle:
        print(f"Error: {lifecycle['error']}")
        return 1

    print("\n" + "=" * 60)
    print(f"NODE LIFECYCLE: {lifecycle['ip']}")
    print("=" * 60)
    print(f"First Seen: {lifecycle['first_seen']}")
    print(f"Last Seen:  {lifecycle['last_seen']}")
    print()
    print("Ports:")
    for port_info in lifecycle['ports']:
        print(f"  {port_info['port']}: {port_info['version']} ({port_info['risk_level']})")
    print()
    print(f"Versions Seen: {', '.join(lifecycle['versions_seen'])}")
    print(f"Risk Levels:   {', '.join(lifecycle['risk_levels'])}")
    print()
    if lifecycle['vulnerabilities']:
        print("Vulnerabilities:")
        for vuln in lifecycle['vulnerabilities']:
            status = "ACTIVE" if not vuln['resolved_at'] else f"Resolved: {vuln['resolved_at']}"
            print(f"  {vuln['cve_id']} ({vuln['severity']}): {status}")
    print("=" * 60)

    return 0


def cmd_enrich_geo(args):
    """Retroactively enrich all nodes in the database with MaxMind GeoIP data."""
    if not is_database_configured():
        print("Error: DATABASE_URL not configured")
        return 1

    from src.geoip import GeoIPService
    from src.db.geo_enrichment import enrich_nodes_geo
    from src.db.models import Node

    db_dir = os.getenv("GEOIP_DB_DIR", "./geoip_dbs")
    geoip = GeoIPService(db_dir=db_dir)

    # Trigger lazy init to check availability before iterating the whole DB
    geoip._init_readers()
    if not geoip._available:
        print(
            f"Error: MaxMind GeoLite2 databases not found in '{db_dir}'.\n"
            "Run scripts/download_geoip_dbs.sh to download them, then re-run this command."
        )
        return 1

    init_db()

    with get_db_session() as session:
        if session is None:
            print("Error: Could not connect to database")
            return 1

        total = session.query(Node).count()
        print(f"Enriching {total} nodes with MaxMind GeoIP data...")

        result = enrich_nodes_geo(
            session,
            geoip,
            progress=lambda done, total: print(f"  Processed {done}/{total}...", end="\r"),
        )

    geoip.close()
    print()
    print("=" * 50)
    print("GEO ENRICHMENT COMPLETE")
    print("=" * 50)
    print(f"  Total nodes:  {result['total']}")
    print(f"  Updated:      {result['updated']}")
    print(f"  Skipped:      {result['skipped']}  (already complete)")
    print(f"  No match:     {result['no_match']}  (not in MaxMind DB)")
    return 0


def cmd_link_cves(args):
    """Backfill or refresh CVE links for all nodes (or those of a single scan)."""
    if not is_database_configured():
        print("Error: DATABASE_URL not configured")
        return 1

    init_db()

    from src.db.models import CVEEntry, Node, ScanNode
    from sqlalchemy import select
    from src.nvd.matcher import CVEMatcher

    with get_db_session() as session:
        if session is None:
            print("Error: Could not connect to database")
            return 1

        entries = list(session.scalars(select(CVEEntry)).all())
        matcher = CVEMatcher(entries)
        print(f"Loaded {len(entries)} CVE entries from catalog ({matcher.cve_count} matchable).")

        # Resolve node selection
        if args.scan_id:
            stmt = select(Node).join(ScanNode, ScanNode.c.node_id == Node.id).where(
                ScanNode.c.scan_id == args.scan_id
            )
        else:
            stmt = select(Node)
        nodes = list(session.scalars(stmt).all())

        from src.node_identity import is_core_family
        from src.db.repositories.node_repository import update_derived_fields

        vuln_repo = VulnerabilityRepository(session)
        total_added = 0
        total_resolved = 0
        non_core = 0
        is_vuln_changed = 0
        for node in nodes:
            # Every node is synced, including non-Core ones: an empty expected
            # set resolves links left by the old version-only matcher.
            if not is_core_family(node.user_agent, node.banner):
                non_core += 1
            expected = matcher.matches_for_node(node.user_agent, node.banner)
            added, resolved = vuln_repo.sync_node_links(node, expected)
            total_added += added
            total_resolved += resolved
            desired = bool(expected)
            if node.is_vulnerable != desired:
                update_derived_fields(session, node.id, is_vulnerable=desired)
                is_vuln_changed += 1

        session.commit()

    print("=" * 50)
    print("CVE LINK BACKFILL COMPLETE")
    print("=" * 50)
    print(f"  Nodes processed:  {len(nodes)}")
    print(f"  Non-Core (no Core CVEs): {non_core}")
    print(f"  Links created:    {total_added}")
    print(f"  Links resolved:   {total_resolved}")
    print(f"  is_vulnerable updated: {is_vuln_changed}")
    return 0


RISK_LEVELS = ("CRITICAL", "HIGH", "MEDIUM", "LOW")


def _open_ports(open_ports_json):
    """Ports from a node's stored host enrichment (`[{port, ...}]`), for the
    multiple-services risk factor."""
    try:
        services = json.loads(open_ports_json) if open_ports_json else []
    except (TypeError, ValueError):
        return []
    if not isinstance(services, list):
        return []
    return [s["port"] for s in services if isinstance(s, dict) and isinstance(s.get("port"), int)]


def cmd_reclassify(args):
    """Recompute risk_level / has_exposed_rpc / is_dev_version, and the stored
    Core version (from the user-agent, #127), for persisted nodes."""
    if not is_database_configured():
        print("Error: DATABASE_URL not configured")
        return 1

    init_db()

    from collections import Counter
    from sqlalchemy import select
    from src.analyzer import compute_risk_level, is_dev_core_version, node_has_exposed_rpc
    from src.db.models import Node
    from src.db.repositories.node_repository import update_derived_fields
    from src.node_identity import client_family, protocol_version_from, stored_core_version

    batch = 1000
    before: Counter = Counter()
    after: Counter = Counter()
    rpc_before = rpc_after = changed = versions_fixed = clients_set = 0

    with get_db_session() as session:
        if session is None:
            print("Error: Could not connect to database")
            return 1
        last_id = 0
        while True:
            nodes = list(session.scalars(
                select(Node).where(Node.id > last_id).order_by(Node.id).limit(batch)
            ).all())
            if not nodes:
                break
            for node in nodes:
                evidence = {"port": node.port, "banner": node.banner,
                            "user_agent": node.user_agent, "version": node.version,
                            "enrichment": {"all_ports": _open_ports(node.open_ports_json)}}
                level, _ = compute_risk_level(evidence)
                rpc = node_has_exposed_rpc(evidence)
                dev = is_dev_core_version(evidence)
                before[node.risk_level] += 1
                after[level] += 1
                rpc_before += bool(node.has_exposed_rpc)
                rpc_after += rpc
                values = {}
                if (node.risk_level, bool(node.has_exposed_rpc), bool(node.is_dev_version)) != (level, rpc, dev):
                    values.update(risk_level=level, has_exposed_rpc=rpc, is_dev_version=dev)
                # nodes.version holds only the Core version from the user-agent;
                # a stored protocol version (70016) moves to protocol_version.
                version = stored_core_version(node.user_agent, node.banner)
                if node.version != version:
                    values["version"] = version
                    versions_fixed += 1
                    proto = protocol_version_from(node.version)
                    if proto is not None and node.protocol_version is None:
                        values["protocol_version"] = proto
                client = client_family(node.user_agent, node.banner)
                if node.client != client:
                    values["client"] = client
                    clients_set += 1
                if values:
                    changed += 1
                    if not args.dry_run:
                        update_derived_fields(session, node.id, **values)
            last_id = nodes[-1].id
        if args.dry_run:
            session.rollback()
        else:
            session.commit()

    print("=" * 50)
    print("RECLASSIFY " + (_DRY_RUN_NOTE if args.dry_run else "COMPLETE"))
    print("=" * 50)
    print(f"  {'level':<10}{'before':>8}{'after':>8}")
    for level in RISK_LEVELS:
        print(f"  {level:<10}{before[level]:>8}{after[level]:>8}")
    print(f"  {'RPC exp.':<10}{rpc_before:>8}{rpc_after:>8}")
    print(f"  Version fixed: {versions_fixed}")
    print(f"  Client set:    {clients_set}")
    print(f"  Nodes changed: {changed}")
    return 0


def cmd_mark_examples(args):
    """Backfill the is_example flag on existing nodes."""
    if not is_database_configured():
        print("Error: DATABASE_URL not configured")
        return 1

    init_db()

    with get_db_session() as session:
        if session is None:
            print("Error: Could not connect to database")
            return 1

        node_repo = NodeRepository(session)
        result = node_repo.backfill_example_flag()

    print("=" * 50)
    print("EXAMPLE IP BACKFILL COMPLETE")
    print("=" * 50)
    print(f"  Flagged (set True):   {result['flagged']}")
    print(f"  Cleared (set False):  {result['cleared']}")
    return 0


def cmd_seed_examples(args):
    """Upsert the canonical example nodes (idempotent).

    With --purge-extras, also delete any other rows whose `is_example=True`
    but whose (ip, port) is not part of the canonical seed set — useful when
    legacy scans left example-IP rows at non-canonical ports.
    """
    if not is_database_configured():
        print("Error: DATABASE_URL not configured")
        return 1

    init_db()

    from src.example_ips import EXAMPLE_NODES

    canonical_keys = [(n["ip"], n["port"]) for n in EXAMPLE_NODES]
    purged = 0

    with get_db_session() as session:
        if session is None:
            print("Error: Could not connect to database")
            return 1

        node_repo = NodeRepository(session)
        for node_data in EXAMPLE_NODES:
            node_repo.upsert({**node_data, "is_example": True})

        if getattr(args, "purge_extras", False):
            purged = node_repo.purge_example_extras(canonical_keys)

    print("=" * 50)
    print("EXAMPLE NODES SEEDED")
    print("=" * 50)
    for n in EXAMPLE_NODES:
        print(f"  {n['ip']}:{n['port']:<5}  {n['risk_level']:<8}  {n['country_name']}")
    if getattr(args, "purge_extras", False):
        print(f"  Purged extras: {purged}")
    return 0


def _print_enrich_plan(session, enrichers, limit, stale_days):
    """Offline plan for --dry-run: selection + quota reads only, no HTTP, no writes."""
    from src.db.repositories import ReputationRepository

    repo = ReputationRepository(session)
    active = [e for e in enrichers if e.available()]
    counts = repo.candidate_counts_by_risk(stale_days, [e.name for e in active])
    total = sum(counts.values())
    planned = min(total, limit) if limit is not None else total

    print("=" * 50)
    print("IP REPUTATION ENRICHMENT — DRY RUN (no network calls)")
    print("=" * 50)
    print(f"  Stale after:          {stale_days} days")
    print(f"  Candidate IPs:        {total}")
    for label, count in counts.items():
        print(f"    {label:<10} {count}")
    print(f"  Would process:        {planned}" + (f" (--limit {limit})" if limit is not None else ""))
    for enricher in enrichers:
        if enricher not in active:
            print(f"  {enricher.name:<20}  unavailable")
            continue
        due = sum(repo.candidate_counts_by_risk(stale_days, [enricher.name]).values())
        due = min(due, planned)
        quota = getattr(enricher, "quota", None)
        if quota is not None:
            remaining = quota.remaining()
            note = (f"stops after {remaining} IPs (quota)" if remaining < due
                    else f"{due} calls")
            print(f"  {enricher.name:<20}  {due} IPs due, {remaining} calls left today → {note}")
        else:
            print(f"  {enricher.name:<20}  {due} IPs due (local match, no quota)")


def cmd_enrich_ips(args):
    """Enrich node IPs with passive reputation data (AbuseIPDB, public blocklists)."""
    if not is_database_configured():
        print("Error: DATABASE_URL not configured")
        return 1

    init_db()

    from src.enrichers.service import build_enrichers, run_enrichment, stale_days_from_env

    stale_days = stale_days_from_env()
    limit = getattr(args, "limit", None)
    source = getattr(args, "source", None)

    with get_db_session() as session:
        if session is None:
            print("Error: Could not connect to database")
            return 1

        try:
            enrichers = build_enrichers(session, source)
        except ValueError as exc:
            print(f"Error: {exc}")
            return 1

        if getattr(args, "dry_run", False):
            _print_enrich_plan(session, enrichers, limit, stale_days)
            return 0

        stats = run_enrichment(session, limit=limit, stale_days=stale_days, enrichers=enrichers)

    print("=" * 50)
    print("IP REPUTATION ENRICHMENT COMPLETE")
    print("=" * 50)
    print(f"  Candidates:           {stats['candidates']}")
    print(f"  IPs processed:        {stats['ips_processed']}")
    for name, s in stats["sources"].items():
        state = "unavailable" if s["unavailable"] else f"ok={s['ok']} error={s['error']}"
        print(f"  {name:<20}  {state}")
    for name, remaining in stats.get("quota_remaining", {}).items():
        print(f"  {name} quota left today: {remaining}")
    return 0


def main():
    parser = argparse.ArgumentParser(
        description="Bitcoin Node Scanner Database CLI"
    )
    subparsers = parser.add_subparsers(dest="command", help="Available commands")

    # stats command (canonical); db-stats kept as a deprecated alias
    stats_parser = subparsers.add_parser("stats", help="Show database statistics")
    stats_parser.add_argument("--days", "-d", type=int, default=30, help="Number of days to analyze")
    db_stats_parser = subparsers.add_parser(
        "db-stats", help="Deprecated alias for `stats` (will be removed in the next release)"
    )
    db_stats_parser.add_argument("--days", "-d", type=int, default=30, help="Number of days to analyze")

    # db-trends command
    trends_parser = subparsers.add_parser("db-trends", help="Analyze vulnerability trends")
    trends_parser.add_argument("--days", "-d", type=int, default=30, help="Number of days to analyze")
    trends_parser.add_argument("--granularity", "-g", choices=["day", "week", "month"], default="day")

    # db-export command
    export_parser = subparsers.add_parser("db-export", help="Export historical data")
    export_parser.add_argument("--output", "-o", help="Output file path")
    export_parser.add_argument("--days", "-d", type=int, default=30, help="Number of days to export")

    # db-import command
    import_parser = subparsers.add_parser("db-import", help="Import JSON data")
    import_parser.add_argument("file", help="JSON file to import")

    # db-import-nostr command
    import_nostr_parser = subparsers.add_parser(
        "db-import-nostr",
        help="Import a Nostr CDN-recon scanner JSON dump into the database",
    )
    import_nostr_parser.add_argument("file", help="Nostr scanner JSON dump to import")

    # db-import-sightings command
    sightings_parser = subparsers.add_parser(
        "db-import-sightings",
        help="Import merged peer sightings (src.peers.fetch peers) — no Shodan needed",
    )
    sightings_parser.add_argument("file", help="sightings.jsonl under INPUT_DIR")
    sightings_parser.add_argument("--dry-run", action="store_true", default=False,
                                  help="Print new/updated counts per network without writing")

    # db-import-addr-gossip command
    addr_gossip_parser = subparsers.add_parser(
        "db-import-addr-gossip",
        help="Import peer-observer addr-gossip exports (S3 addr-gossip/ or ADDR_GOSSIP_DIR)",
    )
    addr_gossip_parser.add_argument("--dry-run", action="store_true", default=False,
                                    help="Print new/updated/pruned counts without writing")

    # db-node command
    node_parser = subparsers.add_parser("db-node", help="Get node lifecycle information")
    node_parser.add_argument("ip", help="IP address of the node")

    # enrich-geo command
    subparsers.add_parser(
        "enrich-geo",
        help="Retroactively enrich all nodes with MaxMind GeoIP data (requires GEOIP_DB_DIR)",
    )

    # db-link-cves command
    link_parser = subparsers.add_parser(
        "db-link-cves",
        help="Backfill node→CVE links from cve_entries (rebuilds node_vulnerabilities)",
    )
    link_parser.add_argument(
        "--scan-id",
        type=int,
        default=None,
        help="Limit backfill to nodes of a specific scan id",
    )

    # db-reclassify command
    reclassify_parser = subparsers.add_parser(
        "db-reclassify",
        help="Recompute risk_level / has_exposed_rpc / is_dev_version and the Core version (from the user-agent) for stored nodes",
    )
    reclassify_parser.add_argument(
        "--dry-run",
        action="store_true",
        default=False,
        help="Report before/after counts without writing",
    )

    # db-mark-examples command
    subparsers.add_parser(
        "db-mark-examples",
        help="Reconcile is_example flag on existing nodes against the canonical example IP list",
    )

    # db-seed-examples command
    seed_parser = subparsers.add_parser(
        "db-seed-examples",
        help="Upsert the canonical example nodes (idempotent) so the dashboard has demo rows",
    )
    seed_parser.add_argument(
        "--purge-extras",
        action="store_true",
        default=False,
        help="Also delete is_example=True rows whose (ip, port) is not in the canonical seed set",
    )

    # db-enrich-ips command
    enrich_parser = subparsers.add_parser(
        "db-enrich-ips",
        help="Enrich node IPs with passive reputation data (AbuseIPDB, public blocklists)",
    )
    enrich_parser.add_argument("--limit", type=int, default=None, help="Max IPs to process this run")
    enrich_parser.add_argument(
        "--source", default=None, help="Run only this source (e.g. abuseipdb, blocklists)"
    )
    enrich_parser.add_argument(
        "--dry-run", action="store_true", default=False,
        help="Print the plan (candidates, quota stop point) without any network call or write",
    )

    # db-snapshot command
    snapshot_parser = subparsers.add_parser(
        "db-snapshot",
        help="Compute/upsert today's daily aggregate snapshot (aggregated time series)",
    )
    snapshot_parser.add_argument("--date", default=None,
                                 help="Recompute this past day (YYYY-MM-DD); requires --from-db")
    snapshot_parser.add_argument("--from-db", default=None,
                                 help="SQLite backup to recompute --date from (read-only)")
    snapshot_parser.add_argument("--backfill", default=None,
                                 help="Dir of backups; inserts rows only for dates still missing")

    args = parser.parse_args()

    handlers = {
        "stats": cmd_stats,
        "db-trends": cmd_trends,
        "db-export": cmd_export,
        "db-import": cmd_import,
        "db-import-sightings": cmd_import_sightings,
        "db-import-addr-gossip": cmd_import_addr_gossip,
        "db-import-nostr": cmd_import_nostr,
        "db-node": cmd_node,
        "enrich-geo": cmd_enrich_geo,
        "db-link-cves": cmd_link_cves,
        "db-reclassify": cmd_reclassify,
        "db-mark-examples": cmd_mark_examples,
        "db-seed-examples": cmd_seed_examples,
        "db-enrich-ips": cmd_enrich_ips,
        "db-snapshot": cmd_snapshot,
    }

    if args.command == "db-stats":
        print(
            "warning: `db-stats` is deprecated, use `stats` — "
            "the alias will be removed in the next release",
            file=sys.stderr,
        )
        return cmd_stats(args)
    handler = handlers.get(args.command)
    if handler is None:
        parser.print_help()
        return 1
    return handler(args)


if __name__ == "__main__":
    sys.exit(main())
