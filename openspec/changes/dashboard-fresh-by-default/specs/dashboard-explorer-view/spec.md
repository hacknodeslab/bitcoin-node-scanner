## ADDED Requirements

### Requirement: Explorer shows fresh nodes by default
The explorer SHALL scope the stats strip and the node table to fresh nodes unless the query bar holds `fresh=all` (or `fresh=false`); `fresh=true` SHALL be accepted as the explicit default. The strip SHALL request `/api/v1/stats?scope=fresh|all` and the table SHALL add `fresh=true` to its request in fresh scope, so both always show the same scope. Any other `fresh=` value SHALL produce a query-bar warning and leave the default scope.

#### Scenario: Default view is fresh
- **WHEN** the explorer loads with an empty query
- **THEN** the stats request SHALL carry `scope=fresh` and the node-list request SHALL carry `fresh=true`

#### Scenario: Show all nodes
- **WHEN** the user applies `fresh=all`
- **THEN** the stats request SHALL carry `scope=all` and the node-list request SHALL NOT carry `fresh`

### Requirement: Stats strip tiles reflect the scope
The stats strip SHALL keep five tiles. In fresh scope the first tile SHALL be labelled `FRESH` and the STALE tile SHALL show the number of nodes hidden by the scope; in all scope the first tile SHALL be labelled `TOTAL`. Clicking the STALE tile SHALL toggle between the two scopes by setting or removing `fresh=all` in the query. The strip footer SHALL state the active scope and, in fresh scope, the rule with the windows taken from the stats response (`reachable ≤<h>h or scanned ≤<d>d`).

#### Scenario: Fresh tiles
- **WHEN** the stats response has `scope=fresh`, `total_nodes=26026` and `stale_count=6427`
- **THEN** the first tile SHALL read `FRESH` 26026 and the STALE tile SHALL read 6427

#### Scenario: Toggle from the STALE tile
- **WHEN** the user clicks the STALE tile in fresh scope
- **THEN** the query SHALL gain `fresh=all` and the first tile SHALL read `TOTAL`

#### Scenario: Footer states the rule
- **WHEN** the stats response has `scope=fresh` and `fresh_rule` of 48 hours and 7 days
- **THEN** the footer SHALL include `reachable ≤48h or scanned ≤7d`
