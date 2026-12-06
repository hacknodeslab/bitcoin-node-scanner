# aggregated-time-series Specification

## Purpose

Daily aggregate snapshots (`daily_snapshot`) and the public series API built on them: one row per UTC day with the counter catalog and aggregate payload maps, computed at the end of the ingestion run. Aggregates only — no addresses or per-node identifiers (docs/data-policy.md).

## Requirements

### Requirement: Daily aggregate snapshot persistence

The system SHALL store one aggregate row per UTC day in the `daily_snapshot` table, containing the catalog counters: node totals (`nodes_total`, `fresh_7d`, `reachable_48h`), network split (`net_ipv4`, `net_ipv6`, `net_onion`, `net_i2p`, `net_cjdns`), risk levels (`risk_critical/high/medium/low`), `vulnerable_count`, `rpc_verified_count`, `dev_version_count`, `blocklisted_count`, `churn_new`, and a `payload_json` with the raw maps (Core version distribution over reachable nodes, ASN top-10, country top-10, reachable delta vs the previous day).

The row SHALL reflect the database state at the end of the day's ingestion run and SHALL be idempotent: re-running the computation on the same day overwrites the row with the latest state.

The record SHALL contain aggregates only: no row, column or payload entry may contain IP addresses, onion/I2P addresses, or per-node identifiers.

#### Scenario: Write after the daily run
- **WHEN** the ingestion pipeline completes its stages for day D
- **THEN** exactly one row exists in `daily_snapshot` with `date = D` and the counters populated from the final database state

#### Scenario: Same-day re-run
- **WHEN** the computation runs twice on the same UTC day
- **THEN** the second run overwrites that day's row without duplicates or errors

#### Scenario: No per-node data
- **WHEN** any `daily_snapshot` row is inspected
- **THEN** it contains no addresses or individual node identifiers, only counts and aggregate maps

### Requirement: Snapshot computable for a past date (backfill)

The system SHALL be able to recompute the row for a past date from a database backup (`db-snapshot --date <date> --from-db <path>`) using the same computation function, and SHALL be able to rebuild every available date in a backups directory (`db-snapshot --backfill <dir>`) inserting only missing dates, without overwriting existing rows.

#### Scenario: Additive backfill
- **WHEN** `db-snapshot --backfill backups/` runs and a date already exists in `daily_snapshot`
- **THEN** that date is skipped and new dates are inserted with the backup opened read-only

#### Scenario: Unreadable backup
- **WHEN** a backup file cannot be opened or has an incompatible schema
- **THEN** the error is reported for that file and the backfill continues with the rest

### Requirement: Version distribution for adoption curves

The payload SHALL include the Bitcoin Core version distribution (`core_version(user_agent, banner)`, same evidence rules as the classification) computed over nodes reachable in the freshness window, with an explicit `unknown` bucket for those without a derivable version. This SHALL make it possible to derive, for any `cve_entries` row (NVD or bitcoincore), the share of the reachable network on patched versions per day.

#### Scenario: Distribution over reachable nodes only
- **WHEN** a day's payload is computed
- **THEN** the version distribution counts only nodes reachable in the window and sums consistently with `reachable_48h` across `net_*`

#### Scenario: Patch adoption derivable
- **WHEN** a series of days with a distribution exists and an advisory with `published_at`
- **THEN** the percentage of reachable nodes on unaffected versions can be computed for each day after the advisory

### Requirement: Public aggregated series API

The system SHALL expose `GET /api/v1/stats/series?metric=<name>&days=<n>` publicly (no API key, no risk token), where `metric` is validated against the typed metric catalog and `days` defaults to 90 with a maximum of 365. The response SHALL be `{metric, days, points: [{date, value}]}` ordered ascending by date. Unknown metrics SHALL return 400 with the list of available metrics. The endpoint SHALL return aggregates only, so it stays outside the per-IP gate.

#### Scenario: Series for a valid metric
- **WHEN** `metric=net_onion&days=30` is requested
- **THEN** up to 30 `{date, value}` points are returned, ordered by date, omitting days without a row

#### Scenario: Unknown metric
- **WHEN** `metric=foo` is requested
- **THEN** the response is 400 with the metric catalog listed

#### Scenario: Anonymous access
- **WHEN** a client without `X-API-Key` requests the endpoint
- **THEN** it receives the full series (aggregates are public per data-policy)

### Requirement: Per-network version distribution in the snapshot

The daily snapshot computation SHALL include the `version_dist_by_net` key in `payload_json`: a map `{network: {version: count}}` with the Core-family version distribution over nodes reachable in the freshness window, broken down by network (`ipv4`, `ipv6`, `onion`, `i2p`, `cjdns`), using the same evidence rules (`core_version(user_agent, banner)`) as `version_dist`. Nodes with NULL `network` SHALL be counted under the `unknown` key (`COALESCE(network, 'unknown')`), and both distributions SHALL be computed in the same loop of `compute_snapshot_values`, so the equality between the per-network sums and `version_dist` holds by construction. The key SHALL be added without a schema migration; rows older than its introduction simply do not contain it.

#### Scenario: Breakdown consistent with the total
- **WHEN** a day's snapshot is computed
- **THEN** for each version, the sum of `version_dist_by_net` across all networks (including `unknown`) equals that day's `version_dist`

#### Scenario: Reachable node without a network
- **WHEN** a reachable node has NULL `network`
- **THEN** it is counted in the `unknown` bucket of `version_dist_by_net` and the equality with `version_dist` still holds

#### Scenario: Old row without the key
- **WHEN** the payload of a row older than the introduction of `version_dist_by_net` is read
- **THEN** the key is absent and consumers treat the breakdown as "no data" for that day, without error

### Requirement: Concentration maps over reachable nodes, no unknown key, marked base

The payload maps `asn_top10` and `country_top10` SHALL be computed over nodes reachable in the freshness window (the same base as `version_dist`) **and only with known values**: `asn_top10` filters `asn_name IS NOT NULL` and `country_top10` excludes rows with neither `geo_country_code` nor `country_code`. No concentration map SHALL contain the `unknown` key — most reachable nodes are onion/I2P with no geo or ASN, and an `unknown` key would dominate the map without adding information.

The payload SHALL also include the `concentration_base: "reachable"` key to mark the base change: snapshots older than this change have the maps computed over all nodes, and consumers SHALL omit days without that key from concentration series (no artificial jump on the changeover day).

An ASN or country that leaves a day's top-10 SHALL leave a gap in its series — not a zero — and consumers SHALL treat a missing key as "out of the top-10", never as 0 nodes.

#### Scenario: Base consistent with version_dist
- **WHEN** a day's snapshot is computed
- **THEN** `asn_top10` and `country_top10` derive from the same reachable node set as `version_dist` (no stale nodes, no Shodan-only nodes) and the payload includes `concentration_base: "reachable"`

#### Scenario: No unknown key
- **WHEN** `asn_top10` or `country_top10` of any new snapshot is inspected
- **THEN** neither map contains the `unknown` key

#### Scenario: Entry leaves the top-10
- **WHEN** an ASN is in the top-10 on day D but not on day D+1
- **THEN** that ASN's series has a point on D and no point on D+1

#### Scenario: Days with the old base are omitted
- **WHEN** a concentration series covers days older than the introduction of `concentration_base`
- **THEN** those days do not appear in the series

### Requirement: Per-CVE exposure derivable from the series

For any CVE present in `cve_entries` it SHALL be possible to derive, for each day with a snapshot, the percentage of reachable Core nodes whose version falls in the CVE's affected ranges, walking `payload_json.version_dist` with the same matching semantics as the CVE linker (`src/nvd/matcher.py`). The denominator SHALL be the total of reachable Core nodes with a known version: the `unknown` bucket is excluded from numerator and denominator (that bucket mixes non-Core nodes, e.g. btcd, with Core nodes whose version cannot be derived). With the network parameter, the derivation SHALL use `version_dist_by_net` for that network and omit days without the key.

The derivation SHALL behave as follows on edge cases: denominator 0 → the point is returned with `affected_pct: null` (not omitted); CVE with empty or unparseable `affected_versions` → `affected_ranges: []`, `matchable: false` and `points: []`, without inventing a 0%.

#### Scenario: Parity with the linker
- **WHEN** the exposure of the latest snapshot is derived and compared with the count of active `node_vulnerabilities` for that CVE over reachable nodes, with a fixed `now` and the same window on both sides
- **THEN** both percentages match except for rounding

#### Scenario: Reference with hand-written data
- **WHEN** the exposure is derived over a fixed `version_dist` and ranges covering per-series backports, a lower bound (e.g. 62861: 28.0–28.2), an exact-version entry and an unparseable version
- **THEN** the resulting percentages are exactly the expected ones for each case

#### Scenario: Zero denominator
- **WHEN** a day (or a network, e.g. cjdns) has no reachable Core node with a known version
- **THEN** that day's point is returned with `affected_pct: null` and `reachable_core: 0`

#### Scenario: CVE without usable ranges
- **WHEN** the CVE has empty or unparseable `affected_versions`
- **THEN** the derivation reports `affected_ranges: []`, `matchable: false` and `points: []`

#### Scenario: Per-network series with partial history
- **WHEN** the exposure is derived for `network=onion` over a range that includes days older than `version_dist_by_net`
- **THEN** days without the key are omitted from the series and the rest are computed with that network's denominator
