# addr-gossip-metrics Specification

## Purpose
Store the daily addr-gossip aggregates from peer-observer on the CT (`addr_gossip_observations`) and serve public, aggregate-only fleet metrics: distinct announced addresses per known fleet port, split by network, plus a services histogram (`GET /api/v1/addr-gossip/fleets`). There are no per-sender or per-address views.
## Requirements
### Requirement: Import addr-gossip exports into a dedicated table

The system SHALL import the S3 addr-gossip exports into an `addr_gossip_observations` table (columns: `address`, `port`, `services`, `first_seen`, `last_seen`, `times_seen`, `source`) via a new `db-import-addr-gossip` CLI command, idempotent across re-runs of the same file. Gossip observations SHALL NOT be written to the `nodes` table.

#### Scenario: Re-importing the same file is idempotent

- **WHEN** `db-import-addr-gossip` processes an export file that was already imported
- **THEN** existing observations are updated (`last_seen`, `times_seen`) instead of duplicated, and the output reports 0 new observations

#### Scenario: Gossip never becomes a node

- **WHEN** an observation has no matching `(ip, port)` row in `nodes`
- **THEN** no row is created in `nodes`, and any join between gossip and nodes is computed in queries rather than stored

### Requirement: Retention of raw gossip observations

The system SHALL delete raw gossip observations older than 7 days during each import run, keeping only aggregates beyond that window.

#### Scenario: Old observations are pruned

- **WHEN** the import runs and observations older than 7 days exist
- **THEN** those rows are deleted and the deletion count is reported

### Requirement: Fleet metrics over a sliding window

The system SHALL compute fleet metrics over observations seen in the last 7 days: `COUNT(DISTINCT address)` grouped by port for the configured `ADDR_GOSSIP_FLEET_PORTS` list (default `[58333, 39388, 9333, 28333]`), a service-flags histogram over all gossip, and a network split (ipv4/ipv6/onion/i2p) per fleet port.

#### Scenario: Fleet size counts distinct addresses in the window

- **WHEN** an address was gossiped 5 days ago and again yesterday
- **THEN** it counts once in the 7-day fleet metric of its port

#### Scenario: Ports outside the configured list are excluded from fleet metrics

- **WHEN** gossip is observed on a port not in `ADDR_GOSSIP_FLEET_PORTS`
- **THEN** it is stored but does not appear in any fleet metric

### Requirement: Daily aggregate persistence

The system SHALL store each day's fleet metrics in `daily_snapshot.payload` so that fleet history survives the 7-day raw retention.

#### Scenario: Snapshot includes fleet metrics

- **WHEN** the daily snapshot stage runs after an addr-gossip import
- **THEN** the snapshot payload contains the fleet counts per configured port for that date

### Requirement: RaspiBlitz ground-truth fingerprint

The system SHALL document the fingerprint of a stock RaspiBlitz (open ports, banners, HTTP titles, including its API on port 11111) obtained from our own device in our environment, in issue #103, before any RaspiBlitz label is added to the fleet port list.

#### Scenario: Fingerprint is validated before labeling

- **WHEN** a RaspiBlitz-associated port is added to `ADDR_GOSSIP_FLEET_PORTS`
- **THEN** its label has been confirmed against our own RaspiBlitz and documented in issue #103

