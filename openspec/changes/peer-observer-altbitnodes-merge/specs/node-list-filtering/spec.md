## ADDED Requirements

### Requirement: Filter nodes by network
`GET /api/v1/nodes` SHALL accept `network=<comma-separated list>` of `ipv4`, `ipv6`, `onion`, `i2p`, `cjdns`. Unknown values SHALL be rejected with 422. The same key SHALL be accepted in the dashboard query bar. Each node payload SHALL include `network`.

#### Scenario: Overlay only
- **WHEN** a client requests `/api/v1/nodes?network=onion,i2p`
- **THEN** only nodes with network `onion` or `i2p` SHALL be returned

#### Scenario: Invalid network
- **WHEN** a client requests `/api/v1/nodes?network=tor`
- **THEN** the API SHALL respond 422

### Requirement: Filter nodes by recent reachability
`GET /api/v1/nodes` SHALL accept `reachable_within_hours=<1-720>`, returning only nodes whose `last_reachable_at` is within that many hours. Nodes with no sighting SHALL be excluded when the filter is set. The payload SHALL include `last_reachable_at` (public). The detail view SHALL include `sightings` as a list of `{source, first_seen, last_seen}` only for requests carrying a risk token; without one the field SHALL be absent. Defaults SHALL be unchanged when the filter is absent.

#### Scenario: Fresh nodes only
- **WHEN** a client requests `reachable_within_hours=48`
- **THEN** a node last reachable 60 hours ago and a node never sighted SHALL both be excluded

### Requirement: Overlay nodes listed under the same gate
Overlay nodes (`onion`, `i2p`, `cjdns`) SHALL appear in `GET /api/v1/nodes` like clearnet nodes. Their address and network SHALL be public. Their exploitability fields SHALL follow the existing per-IP gate exactly as for clearnet nodes.

#### Scenario: Anonymous client lists an onion node
- **WHEN** an unauthenticated client lists nodes and an onion node matches
- **THEN** the response SHALL include its address and network, and SHALL withhold the gated exploitability fields exactly as it does for a clearnet node

#### Scenario: Per-source sightings need a risk token
- **WHEN** an unauthenticated client requests the detail of a node that has sightings
- **THEN** the response SHALL include `last_reachable_at` and SHALL NOT include `sightings`
