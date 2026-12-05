## MODIFIED Requirements

### Requirement: Statistics endpoint
The system SHALL expose `GET /api/v1/stats` returning aggregate scan statistics. It SHALL accept `scope=fresh|all` (default `all`); any other value SHALL return 422. With `scope=fresh`, `total_nodes`, `by_risk_level`, `by_country`, `by_network`, `vulnerable_nodes_count`, `exposed_count`, `tor_count` and `ok_count` SHALL count only fresh nodes (capability `node-freshness`). `stale_count` SHALL count stale nodes in both scopes. The response SHALL include `scope` and `fresh_rule` (`reachable_hours`, `scanned_days`). `period_stats` and `freshness` SHALL NOT depend on `scope`.

#### Scenario: Stats returns summary counts
- **WHEN** `GET /api/v1/stats` is called with a valid API key
- **THEN** the response SHALL return JSON with: `total_nodes`, `by_risk_level` (object), `by_country` (top 10), `vulnerable_versions_count`, `last_scan_at`

#### Scenario: Default scope is all
- **WHEN** `GET /api/v1/stats` is called without `scope`
- **THEN** `scope` SHALL be `all` and `total_nodes` SHALL count every node

#### Scenario: Fresh scope
- **WHEN** the database holds 3 fresh nodes and 2 stale nodes and `GET /api/v1/stats?scope=fresh` is called
- **THEN** `total_nodes` SHALL be 3, `stale_count` SHALL be 2 and `scope` SHALL be `fresh`

#### Scenario: Invalid scope
- **WHEN** `GET /api/v1/stats?scope=recent` is called
- **THEN** the response SHALL be 422
