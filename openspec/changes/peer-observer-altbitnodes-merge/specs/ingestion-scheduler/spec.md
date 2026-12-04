## MODIFIED Requirements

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

## ADDED Requirements

### Requirement: Freshness report covers sources and networks
The freshness report SHALL include, per source, the last successful fetch time and the number of fresh sightings. It SHALL also include node counts per network and the number of nodes with `last_reachable_at` within `PEER_FRESH_HOURS`.

#### Scenario: Source silent for days
- **WHEN** peer-observer has produced no sightings for 3 days
- **THEN** the report SHALL show its last successful fetch time and zero fresh sightings
