## MODIFIED Requirements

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
