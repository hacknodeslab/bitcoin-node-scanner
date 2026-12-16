## ADDED Requirements

### Requirement: Distribution fingerprint counts in the snapshot

The daily snapshot payload SHALL include:
- `distro_dist`: a map of rule id to node count, for verified rules only;
- `distro_base`: the denominator;
- `tarpit_count`;
- `distro_fields_coverage`.

The base SHALL be the nodes reachable in the same freshness window as `version_dist` that have Shodan service data (`open_ports_json` not null) and are not tarpits. `distro_fields_coverage` SHALL count the base nodes with at least one recorded title, server or certificate field. `distro_dist` SHALL contain no `unknown` key, and a rule with no matching node SHALL be omitted rather than reported as 0. The keys SHALL be omitted while no base node carries such a field, so history starts with real evidence after the deploy and a backfill from an older backup never gains them; consumers SHALL omit days without the keys.

#### Scenario: Verified rules only
- **WHEN** a snapshot is computed with the rules `raspiblitz` (verified) and `btcpay` (unverified) both matching some nodes
- **THEN** `distro_dist` contains `raspiblitz` and does not contain `btcpay`

#### Scenario: Tarpits outside the base
- **WHEN** some reachable nodes with Shodan data are tarpits
- **THEN** they are counted in `tarpit_count` and are not in `distro_base` or any `distro_dist` entry

#### Scenario: Coverage visible during the ramp
- **WHEN** a snapshot is computed shortly after deploy, while most stored services predate the new fields
- **THEN** `distro_fields_coverage` is lower than `distro_base`, so readers can see how much of the base could have been classified

#### Scenario: Old days omitted
- **WHEN** a `distro_dist` series covers days before this change
- **THEN** those days do not appear in the series
