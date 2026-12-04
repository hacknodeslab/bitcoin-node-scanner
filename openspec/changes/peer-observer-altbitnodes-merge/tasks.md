## 1. Schema

- [ ] 1.1 `src/db/models.py`: widen `Node.ip` to `String(100)`; add `network` (String(8), indexed), `last_reachable_at` (indexed), `shodan_checked_at`; new `NodeSighting` model (unique `(node_id, source)`, FK cascade) and `Node.sightings` relationship
- [ ] 1.2 `migrations/versions/011_add_peer_sightings.py`: the columns, the table, the `network` backfill from `ip`, and a downgrade that drops them (documented as not shrinking `ip`)
- [ ] 1.3 `src/db/connection.py` `_migrate_schema`: the same additions plus the backfill for SQLite DBs created without Alembic
- [ ] 1.4 `ip_numeric` computation returns `None` for non-IP networks

## 2. Sighting model and adapters

- [ ] 2.1 `src/peers/sightings.py`: `Sighting` dataclass, `normalise(address, port)` returning `(address, network)` or a reject reason, `PEER_FRESH_HOURS`, `is_fresh(seen_at, now)`, JSONL writer and reader
- [ ] 2.2 `src/peers/alt_bitnodes.py`: an adapter that yields sightings with `seen_at` = newest in-window snapshot, keeping overlay keys; the existing `--ips` union is unchanged
- [ ] 2.3 `src/peers/bitnodes_csv.py`: today's file with a fallback to yesterday on 404, cache plus 7-day prune, header check (`schema-mismatch`), `export_date` 00:00 UTC, `BITNODES_CSV_ENABLED`
- [ ] 2.4 `src/peers/peer_observer.py`: reads `reachable.meta.json` + `reachable.csv` per prefix in `PEER_OBSERVER_S3_PREFIXES` (`boto3`, added to requirements) or from `PEER_OBSERVER_CONNECTIVITY_FILE`; format check, stale check, source `peer-observer:<site>`, `disabled` when unconfigured
- [ ] 2.5 `src/peers/fetch.py peers [--dry-run]`: run the enabled sources in isolation, merge (newest per address+port+source), write `sightings.jsonl` and `shodan-candidates.txt` atomically, print a per-source and per-network summary, exit 1 only when every source failed

## 3. Shodan candidates

- [ ] 3.1 Candidate ordering and the `SHODAN_RECHECK_DAYS` exclusion read `shodan_checked_at` from the DB; example IPs are excluded
- [ ] 3.2 `src/scanner.py --ips`: the dump gains `lookups` (only addresses actually looked up)
- [ ] 3.3 `db-import` stamps `shodan_checked_at` for hits and misses, and keeps the P2P `user_agent` when `last_reachable_at` is newer than the match `timestamp`

## 4. Sightings import

- [ ] 4.1 `src/db/sightings_import.py`: batched upsert of nodes and `node_sightings` (monotonic `last_seen`), `last_reachable_at`, user-agent precedence, classification via `compute_risk_level` + `update_derived_fields`, a `Scan` row `sightings:<sources>`, and the `peer-sightings` tag
- [ ] 4.2 `src/db/cli.py db-import-sightings <file> [--dry-run]` with `safe_input_file`

## 5. IP-only consumers

- [ ] 5.1 `enrich-geo`, `src/enrichers/service.py` candidate selection and any Shodan path filter `network IN ('ipv4','ipv6')`
- [ ] 5.2 `db-link-cves` and `db-reclassify` work on overlay nodes (user-agent only, no banner)

## 6. Ingestion chain

- [ ] 6.1 `scripts/run_ingestion.py`: fetch-peers → backup → import-sightings → scan-ips (skipped on an empty candidate list) → db-import → the rest unchanged; dependencies per the spec
- [ ] 6.2 `src/db/freshness.py` / `scripts/freshness_report.py`: per-source last fetch and fresh sightings, nodes per network, `reachable_<PEER_FRESH_HOURS>h`

## 7. API and dashboard

- [ ] 7.1 `src/web/routers/nodes.py`: `network` and `reachable_within_hours` filters (422 on bad values), payload `network` and `last_reachable_at`, `sightings` in the detail view; per-IP gate applied to overlay addresses
- [ ] 7.2 `src/web/routers/stats.py`: `by_network`, `reachable_48h`
- [ ] 7.3 Frontend: query-bar keys, network pill, truncated long addresses with a tooltip, sightings in the drawer

## 8. Tests (HTTP mocked, no network)

- [ ] 8.1 Normalisation: IPv6 forms, CJDNS, onion v3 vs v2, I2P port 0, private and invalid addresses, with reasons counted
- [ ] 8.2 Freshness: the window edge per source, `PEER_FRESH_HOURS` override, bitnod.es date-only rule
- [ ] 8.3 bitnod.es: 404 fallback, cache hit means no request, prune, schema mismatch, disabled flag; fixture is a trimmed real header with synthetic rows
- [ ] 8.4 peer-observer: S3 stubbed (botocore Stubber), unknown format, stale meta, two sites, unconfigured means `disabled`
- [ ] 8.5 Fetch: one source down still exits 0, all down exits 1 with outputs unchanged, overlay never in the candidates, dedup across sources
- [ ] 8.6 Import: onion node created and classified, monotonic timestamps, fresh user-agent beats old Shodan, idempotent re-import, `last_seen` not moved by derived writes
- [ ] 8.7 Shodan: `lookups` in the dump, misses stamped, recheck exclusion
- [ ] 8.8 Enrichers and geo never select overlay nodes
- [ ] 8.9 API filters and payload fields; 422 cases; migration 011 on SQLite (upgrade, backfill, onion insert)
- [ ] 8.10 `python -m pytest tests/` green

## 9. Docs and rollout

- [ ] 9.1 `.env.example` and `CLAUDE.md`: `PEER_FRESH_HOURS`, `BITNODES_CSV_ENABLED`, `PEER_OBSERVER_S3_PREFIXES` / `PEER_OBSERVER_CONNECTIVITY_FILE` / AWS reader vars, `SHODAN_RECHECK_DAYS`, the new commands
- [ ] 9.2 `docs/METHODOLOGY.md`: sources, vantage, freshness rule, bitnod.es attribution and its unknown licence, overlay coverage and its limits; `docs/DATABASE.md`: the new columns and table
- [ ] 9.3 Local run against the live sources with `--dry-run`, then a real import on a copy of the DB; record counts per source and network in the PR
