# ingestion-scheduler Specification

## Purpose

Defines the automated, timer-driven execution of the full data-ingestion chain on the production host: cadence configuration, Shodan credit-budget guards, per-stage failure isolation, run locking, and freshness verification at the end of each run, so the dataset never ages out silently.
## Requirements
### Requirement: Scheduled ingestion runs the full chain unattended
The production host SHALL run the complete ingestion chain on a daily timer without manual intervention: fetch-peers (every enabled sightings source, merged and filtered to the freshness window) → import-sightings → Shodan `--ips` scan of the fresh clearnet candidates (source tag `peer-sightings`) → db-import → db-reclassify → db-link-cves → enrich-geo → db-enrich-ips → daily-snapshot → nostr-refresh → freshness report. The chain SHALL be implemented as one orchestrator (`scripts/run_ingestion.py`) so the identical run can also be launched manually for backfills.

The db-reclassify stage SHALL recompute the persisted classification (`risk_level`, `has_exposed_rpc`, `is_dev_version`) with the current rules before CVE linking, so stored nodes stay coherent when the classification rules change. It SHALL be idempotent (a no-op when nothing changed).

import-sightings SHALL depend only on fetch-peers. The Shodan scan SHALL depend on fetch-peers and SHALL be skipped when the candidate list is empty. The SQLite backup SHALL be taken before import-sightings.

The nostr-refresh stage SHALL run after daily-snapshot and before the freshness report (the snapshot deliberately excludes Nostr data). It SHALL fetch the online relay list (nostr.watch API v2), run the Nostr CDN-recon scanner over it, and import the dump via `db-import-nostr`. It SHALL be non-fatal in the orchestrator's established sense: any failure in fetch, scan, or import downgrades the stage outcome to **skipped** with the reason logged, so the run exit code is unaffected and the failure remains visible in the run log and the run summary JSON — the same semantics as `import-addr-gossip` and `refresh-cves`. When the fetch fails but a previous `data/relays.txt` exists, the scan and import sub-steps SHALL still run against that previous list and the degradation SHALL be recorded. When the fetch fails and no previous list exists, the whole stage SHALL be skipped with a clear reason. When the scan fails, no import SHALL be attempted. No Nostr failure SHALL affect any Bitcoin stage, and no Bitcoin stage failure SHALL affect the Nostr stage.

#### Scenario: Daily timer fires
- **WHEN** the ingestion systemd timer fires
- **THEN** the orchestrator executes every stage in order and writes a run log plus a freshness JSON to `output/logs/`

#### Scenario: Manual backfill
- **WHEN** an operator runs the orchestrator manually (e.g. `--full`)
- **THEN** the same chain executes with the same logging and verification as a timer run

#### Scenario: Shodan down, sightings still land
- **WHEN** fetch-peers and import-sightings succeed and the Shodan scan fails
- **THEN** the sightings SHALL be persisted, db-reclassify and db-link-cves SHALL still run, and the run SHALL exit non-zero

#### Scenario: nostr.watch API down, yesterday's list scanned
- **WHEN** the relay-list fetch fails during a timer run and a previous `data/relays.txt` exists
- **THEN** the scanner and import run against the previous list, the stage records the degraded fetch in the run log and the run summary JSON, every Bitcoin stage completes normally, and the run exit code is unaffected by the Nostr degradation

#### Scenario: Fresh host, no list to fall back to
- **WHEN** the relay-list fetch fails and no previous `data/relays.txt` exists
- **THEN** the stage is skipped with a clear reason, no scan or import is attempted, and the run exit code is unaffected

#### Scenario: Nostr scan fails, import not attempted
- **WHEN** the relay-list fetch succeeded (or fell back) but the Nostr scanner fails
- **THEN** no import is attempted, the stage is recorded as skipped-failed with the reason logged, every other stage completes normally, and the run exit code is unaffected

### Requirement: Shodan credit budget is measured and guarded
Before any recurring cadence is enabled, the real credit cost of one full run SHALL be measured and recorded in the docs. The orchestrator SHALL support capping the scan volume (`INGESTION_MAX_IPS`), and the ingestion timer SHALL ship disabled until the measured budget is known and the cadence (daily vs lower) is chosen deliberately.

#### Scenario: Budget measured
- **WHEN** the first manual backfill completes
- **THEN** the consumed Shodan credits are recorded in the change docs, and the cadence decision cites that number

#### Scenario: Volume capped
- **WHEN** `INGESTION_MAX_IPS` is set below the snapshot size
- **THEN** the scan stage processes at most that many IPs from the snapshot union

### Requirement: Stage failures are isolated and visible
Each stage SHALL log its outcome; a failed stage SHALL NOT silently abort the whole run when later stages are safe to run, and the run SHALL end with a non-zero exit code if any required stage failed. A freshness report SHALL be produced at the end of every run so a stale or partial run is visible in the next report. Before every db-import, the SQLite database SHALL be copied to `backups/` so a bad run can be rolled back.

#### Scenario: Scan stage fails, enrichment still runs
- **WHEN** the Shodan scan stage fails but the DB already has data
- **THEN** the orchestrator logs the failure, still runs db-link-cves / enrich-geo / db-enrich-ips, and exits non-zero

#### Scenario: Rollback after a bad import
- **WHEN** a db-import writes corrupted or partial data
- **THEN** the operator can restore the pre-import copy from `backups/`

### Requirement: Runs never overlap
A timer-triggered run SHALL hold an exclusive lock (flock) so a slow run skips the next timer fire instead of stacking overlapping scans.

#### Scenario: Second fire while a run is active
- **WHEN** the timer fires while a previous run still holds the lock
- **THEN** the new run exits immediately without starting a second scan

### Requirement: Geo and NVD refresh on a weekly timer
GeoLite2 databases SHALL be downloaded and re-applied (`enrich-geo`) on a weekly timer, and the NVD catalog SHALL be refreshed weekly so it never ages out silently (in addition to its lazy refresh on API reads).

#### Scenario: Weekly geo refresh
- **WHEN** the geo systemd timer fires
- **THEN** the latest GeoLite2 DBs are downloaded and `enrich-geo` re-runs against the full node set

#### Scenario: Weekly NVD refresh
- **WHEN** the weekly refresh runs
- **THEN** `cve_entries` is refreshed from the NVD and node→CVE links are rebuilt via the existing auto-relink path

### Requirement: Freshness report covers sources and networks
The freshness report SHALL include, per source, the last successful fetch time and the number of fresh sightings. It SHALL also include node counts per network and the number of nodes with `last_reachable_at` within `PEER_FRESH_HOURS`.

#### Scenario: Source silent for days
- **WHEN** peer-observer has produced no sightings for 3 days
- **THEN** the report SHALL show its last successful fetch time and zero fresh sightings

### Requirement: Daily snapshot stage closes the chain

The daily chain SHALL end with a `daily-snapshot` stage, run after `db-enrich-ips` and before the freshness report, which computes and upserts the day's aggregate row (capability `aggregated-time-series`). The freshness JSON SHALL include a `snapshot` entry with the written date. The stage SHALL follow the orchestrator's failure-isolation rules: its failure does not mask earlier stages and is recorded in the run summary.

#### Scenario: Daily timer writes the snapshot
- **WHEN** the timer runs the full chain
- **THEN** after `db-enrich-ips` the day's row is written to `daily_snapshot` and the freshness JSON reports `snapshot.date`

#### Scenario: Isolated stage failure
- **WHEN** the `daily-snapshot` stage fails
- **THEN** the run is marked with that stage as `failed`, but the earlier stages and the freshness report still complete

