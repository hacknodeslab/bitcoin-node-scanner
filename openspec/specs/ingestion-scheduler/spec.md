# ingestion-scheduler Specification

## Purpose

Defines the automated, timer-driven execution of the full data-ingestion chain on the production host: cadence configuration, Shodan credit-budget guards, per-stage failure isolation, run locking, and freshness verification at the end of each run, so the dataset never ages out silently.
## Requirements
### Requirement: Scheduled ingestion runs the full chain unattended
The production host SHALL run the complete ingestion chain on a daily timer without manual intervention: fetch-peers (every enabled sightings source, merged and filtered to the freshness window) → import-sightings → Shodan `--ips` scan of the fresh clearnet candidates (source tag `peer-sightings`) → db-import → db-reclassify → db-link-cves → enrich-geo → db-enrich-ips → freshness report. The chain SHALL be implemented as one orchestrator (`scripts/run_ingestion.py`) so the identical run can also be launched manually for backfills.

The db-reclassify stage SHALL recompute the persisted classification (`risk_level`, `has_exposed_rpc`, `is_dev_version`) with the current rules before CVE linking, so stored nodes stay coherent when the classification rules change. It SHALL be idempotent (a no-op when nothing changed).

import-sightings SHALL depend only on fetch-peers. The Shodan scan SHALL depend on fetch-peers and SHALL be skipped when the candidate list is empty. The SQLite backup SHALL be taken before import-sightings.

#### Scenario: Daily timer fires
- **WHEN** the ingestion systemd timer fires
- **THEN** the orchestrator executes every stage in order and writes a run log plus a freshness JSON to `output/logs/`

#### Scenario: Manual backfill
- **WHEN** an operator runs the orchestrator manually (e.g. `--full`)
- **THEN** the same chain executes with the same logging and verification as a timer run

#### Scenario: Shodan down, sightings still land
- **WHEN** fetch-peers and import-sightings succeed and the Shodan scan fails
- **THEN** the sightings SHALL be persisted, db-reclassify and db-link-cves SHALL still run, and the run SHALL exit non-zero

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

La cadena diaria SHALL terminar con un stage `daily-snapshot` ejecutado después de `db-enrich-ips` y antes del freshness report, que computa y upserta la fila agregada del día (capacidad `aggregated-time-series`). El freshness JSON SHALL incluir una entrada `snapshot` con la fecha escrita. El stage SHALL seguir las reglas de aislamiento de fallos del orquestador: su fallo no enmascara stages anteriores y queda registrado en el resumen del run.

#### Scenario: Timer diario escribe el snapshot
- **WHEN** el timer ejecuta la cadena completa
- **THEN** tras `db-enrich-ips` se escribe la fila del día en `daily_snapshot` y el freshness JSON reporta `snapshot.date`

#### Scenario: Fallo aislado del stage
- **WHEN** el stage `daily-snapshot` falla
- **THEN** el run se marca con ese stage en `failed`, pero los stages anteriores y el freshness report se completan igualmente

