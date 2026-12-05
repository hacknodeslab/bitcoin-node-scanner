## Why

The database holds only the **current state** of each node: every daily ingestion run overwrites version, network, risk and reachability. We can answer "how many onion nodes are there today?" but not "how many were there three months ago?" — the longitudinal record is lost with every run.

The funding narrative promises aggregated time series ("patch-adoption curve vs Bitcoin Core advisories, hosting concentration, network split clearnet/onion/I2P") as the project's research differentiator. The daily ingestion pipeline now runs unattended, so the natural place to capture these series is a new stage at the end of each run. Every day without it is a data point we cannot reconstruct except by mining daily DB backups.

A first usable snapshot exists as of 2026-12-04 (32,453 nodes, three peer sources), so series can start from a real, clean baseline.

## What Changes

- New `daily_snapshot` table: one row per UTC day with ~20 aggregate counters (nodes by network, reachable, risk levels, Core version buckets, ASN/country concentration, churn vs previous day, verified-RPC count, blocklisted count). **No per-IP data** — aggregates only, per `docs/data-policy.md`.
- New `daily-snapshot` stage at the end of `scripts/run_ingestion.py`, after enrich-ips/freshness: computes the aggregates from the DB and upserts the row for the day. Idempotent; re-running the same day overwrites the row with the latest state.
- New CLI command `db-snapshot` (compute today's row; `--date` for a past day; `--backfill <dir>` rebuilds rows from daily DB backups in `backups/`).
- New public endpoint `GET /api/v1/stats/series?metric=<name>&days=<n>` returning `{date, value}` points for one metric — aggregates are public under the data policy.
- Patch-adoption helper: the version buckets make it possible to compute, for any CVE/advisory in `cve_entries` (NVD + bitcoincore.org), the share of reachable nodes on patched versions per day.

## Capabilities

### New Capabilities
- `aggregated-time-series`: daily aggregate snapshot persistence (schema, computation, backfill) and the public series API, including the metric catalog and privacy constraints.

### Modified Capabilities
- `ingestion-scheduler`: the daily chain gains a final `daily-snapshot` stage (after `db-enrich-ips`, before or as part of the freshness report).
- `web-api`: new requirement for the `GET /api/v1/stats/series` endpoint (public, no per-IP exploitability data).

## Impact

- **DB**: new migration (`012_daily_snapshot`), mirrored in `_migrate_schema` for SQLite-first setups.
- **Code**: `src/db/snapshot.py` (compute + upsert), `src/db/cli.py` (`db-snapshot`), `scripts/run_ingestion.py` (one stage), `src/web/routers/stats.py` (series endpoint), repository method in `db/repositories/`.
- **API**: one new public GET endpoint; no auth changes.
- **Out of scope (phase 2, separate change)**: dashboard charts for the series; per-node version-change events with hashed IP + retention limits; Nostr CDN-share series; cross-referencing series with advisories into a derived "time-to-patch" metric.
