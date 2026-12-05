# node-freshness Specification

## Purpose
TBD - created by archiving change dashboard-fresh-by-default. Update Purpose after archive.
## Requirements
### Requirement: Single fresh-node rule
The system SHALL define a node as fresh at time `now` when `last_reachable_at >= now − PEER_FRESH_HOURS` or `last_seen >= now − STALE_THRESHOLD_DAYS`, and as stale otherwise. `PEER_FRESH_HOURS` (default 48) and `STALE_THRESHOLD_DAYS` (default 7) SHALL be read from one shared place. Every fresh count, every stale count and the node-list `fresh` filter SHALL use this rule, so that for any `now` the fresh and stale counts add up to the total.

#### Scenario: Reachable recently, scan old
- **WHEN** a node has `last_reachable_at` 10 hours ago and `last_seen` 30 days ago
- **THEN** it SHALL be fresh

#### Scenario: Shodan-only node scanned recently
- **WHEN** a node has no `last_reachable_at` and `last_seen` 2 days ago
- **THEN** it SHALL be fresh

#### Scenario: Neither recent
- **WHEN** a node has `last_reachable_at` 3 days ago and `last_seen` 10 days ago
- **THEN** it SHALL be stale

#### Scenario: Never sighted and not scanned recently
- **WHEN** a node has no `last_reachable_at` and `last_seen` 10 days ago
- **THEN** it SHALL be stale, not excluded from both counts

#### Scenario: Counts add up
- **WHEN** fresh and stale nodes are counted at the same instant
- **THEN** their sum SHALL equal the total node count

### Requirement: Non-scan writes do not refresh a node
Writes that are not a scan observation (reclassification, CVE linking, geo and IP enrichment, sightings import) SHALL NOT move `last_seen`, so that they cannot make a stale node look fresh.

#### Scenario: Reclassify keeps stale nodes stale
- **WHEN** `db-reclassify` rewrites the risk level of a node whose `last_seen` is 10 days old and that has no recent sighting
- **THEN** the node SHALL still be stale afterwards

