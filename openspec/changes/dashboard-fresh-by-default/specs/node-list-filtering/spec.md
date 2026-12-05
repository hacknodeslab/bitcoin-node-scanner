## ADDED Requirements

### Requirement: Filter nodes by freshness
`GET /api/v1/nodes` SHALL accept `fresh=true`, returning only fresh nodes under the shared rule (capability `node-freshness`), with `X-Total-Count` counting the filtered set. Any other value of `fresh` SHALL return 422. When the parameter is absent the list SHALL be unchanged. It SHALL combine with every other filter by AND, and it SHALL NOT require a risk token.

#### Scenario: Stale node excluded
- **WHEN** a client requests `fresh=true`
- **THEN** a node with no sighting in 48 hours and no scan in 7 days SHALL be excluded, and a Shodan-only node scanned yesterday SHALL be included

#### Scenario: Combined with network
- **WHEN** a client requests `fresh=true&network=onion`
- **THEN** only fresh onion nodes SHALL be returned

#### Scenario: Invalid value
- **WHEN** a client requests `fresh=false`
- **THEN** the response SHALL be 422
