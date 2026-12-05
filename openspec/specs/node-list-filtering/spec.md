# node-list-filtering Specification

## Purpose

Defines server-side filtering of the node list endpoint: filtering by country (with a distinct-countries lookup), by the example-data flag, and by IP reputation (public-blocklist membership, AbuseIPDB score and reports).
## Requirements
### Requirement: Filter nodes by country
The API SHALL accept a `country` query parameter on `GET /api/v1/nodes` that filters results to nodes whose `country_name` matches the given value (case-insensitive).

#### Scenario: Filter returns matching nodes
- **WHEN** a request is made with `?country=Germany`
- **THEN** only nodes with `country_name` equal to "Germany" (case-insensitive) are returned

#### Scenario: Filter with no matches returns empty list
- **WHEN** a request is made with `?country=Narnia`
- **THEN** an empty list is returned with status 200

#### Scenario: Filter combines with risk_level
- **WHEN** a request includes both `?risk_level=CRITICAL&country=Germany`
- **THEN** only nodes matching both conditions are returned

### Requirement: List distinct countries endpoint
The API SHALL provide `GET /api/v1/nodes/countries` returning a sorted list of distinct non-null `country_name` values present in the database.

#### Scenario: Returns known countries
- **WHEN** nodes from Germany, US, and France exist in the DB
- **THEN** the endpoint returns `["France", "Germany", "United States"]` (alphabetically sorted)

#### Scenario: Returns empty list when no nodes
- **WHEN** the nodes table is empty
- **THEN** the endpoint returns `[]`

#### Scenario: Requires API key
- **WHEN** the request has no `X-API-Key` header
- **THEN** the endpoint returns 401

### Requirement: Filter nodes by example flag
The API SHALL accept an `is_example` query parameter on `GET /api/v1/nodes` that filters results by the `is_example` column. The parameter accepts `true` or `false`; omitting it leaves the default behavior (example nodes included).

#### Scenario: Filter excludes example nodes
- **WHEN** a request is made with `?is_example=false`
- **THEN** the response contains only nodes whose `is_example` is `false`

#### Scenario: Filter returns only example nodes
- **WHEN** a request is made with `?is_example=true`
- **THEN** the response contains only nodes whose `is_example` is `true`

#### Scenario: Filter combines with country
- **WHEN** a request is made with `?country=Germany&is_example=false`
- **THEN** the response contains only nodes whose `country_name` equals `Germany` (case-insensitive) and whose `is_example` is `false`

### Requirement: Filter nodes by blocklist membership
`GET /api/v1/nodes` SHALL accept a `blocklisted` query parameter (only `true` supported) returning nodes whose IP has a non-empty `blocklists` list in `ip_reputation`, and a `blocklist` parameter returning nodes whose IP is on that blocklist id, applied only when the request carries a token from `RISK_ACCESS_TOKENS`; without such a token either parameter SHALL be rejected with HTTP 401 — never silently ignored — because filtering by per-IP reputation leaks the same information the gated fields protect. `blocklist` SHALL be validated against the known blocklist ids (`firehol_level1`, `spamhaus_drop`, `feodo`, `tor_exit`). Both filters SHALL combine with the other filters and SHALL apply to the `X-Total-Count` header. Nodes whose IP was never enriched SHALL NOT match.

#### Scenario: Any blocklist
- **WHEN** `GET /api/v1/nodes?blocklisted=true` is called with a valid risk token and IP `A` (two ports) is on `spamhaus_drop`, IP `B` is on `tor_exit`, IP `C` is clean
- **THEN** the response SHALL contain the three nodes of `A` and `B` and `X-Total-Count` SHALL be `3`

#### Scenario: Specific blocklist
- **WHEN** `GET /api/v1/nodes?blocklist=tor_exit` is called with a valid risk token
- **THEN** only nodes whose IP's `blocklists` contains `tor_exit` SHALL be returned

#### Scenario: Filters without token
- **WHEN** `blocklisted` or `blocklist` is used without a risk token
- **THEN** the API SHALL return HTTP 401

#### Scenario: Unknown blocklist id
- **WHEN** `GET /api/v1/nodes?blocklist=greynoise` is called with a valid risk token
- **THEN** the API SHALL return HTTP 422

#### Scenario: Negated filter unsupported
- **WHEN** `GET /api/v1/nodes?blocklisted=false` is called with a valid risk token
- **THEN** the API SHALL return HTTP 400

### Requirement: Filter nodes by AbuseIPDB reputation
`GET /api/v1/nodes` SHALL accept an `abuse_min` integer parameter (0–100) returning nodes whose IP has `abuse_confidence_score >= abuse_min` in `ip_reputation`, and a `reported` parameter (only `true` supported) returning nodes whose IP has `abuse_total_reports > 0`, applied only when the request carries a token from `RISK_ACCESS_TOKENS`; without such a token either parameter SHALL be rejected with HTTP 401 — never silently ignored. IPs never checked by AbuseIPDB SHALL NOT match either filter. Both SHALL combine with other filters and apply to `X-Total-Count`.

#### Scenario: Minimum score
- **WHEN** `GET /api/v1/nodes?abuse_min=75` is called with a valid risk token and IP `A` scores 90, IP `B` scores 30
- **THEN** only the nodes of `A` SHALL be returned

#### Scenario: Filters without token
- **WHEN** `abuse_min` or `reported` is used without a risk token
- **THEN** the API SHALL return HTTP 401

#### Scenario: Out-of-range score
- **WHEN** `GET /api/v1/nodes?abuse_min=101` is called with a valid risk token
- **THEN** the API SHALL return HTTP 422

#### Scenario: Reported
- **WHEN** `GET /api/v1/nodes?reported=true` is called with a valid risk token
- **THEN** only nodes whose IP has at least one AbuseIPDB report SHALL be returned; `reported=false` SHALL return HTTP 400

### Requirement: Gated risk filters on the node list
`GET /api/v1/nodes` SHALL accept gated filters `risk_flag` (repeatable) and `risk_min` (minimum `risk_score`, 0-100), applied only when the request carries a token from `RISK_ACCESS_TOKENS`. Without the token the filters SHALL be rejected with 401, so accidental use does not silently leak the risk vocabulary into public query strings.

#### Scenario: Filter with token
- **WHEN** a gated request uses `risk_flag=blocklisted`
- **THEN** only nodes carrying that flag are returned

#### Scenario: Score floor with token
- **WHEN** a gated request uses `risk_min=60`
- **THEN** only nodes with `risk_score` >= 60 are returned

#### Scenario: Filter without token
- **WHEN** a request uses `risk_flag` or `risk_min` without a risk token
- **THEN** the API responds 401

### Requirement: Gated exposed-RPC filter on the node list
`GET /api/v1/nodes` SHALL accept an `exposed` boolean query parameter filtering by `has_exposed_rpc`, applied only when the request carries a token from `RISK_ACCESS_TOKENS`. Without such a token the parameter SHALL be rejected with HTTP 401 — never silently ignored — because filtering by per-IP exploitability leaks the same information the gated fields protect. With a token the filter SHALL combine with the other filters and apply to the `X-Total-Count` header.

#### Scenario: Filter with token
- **WHEN** a request with a valid risk token uses `?exposed=true`
- **THEN** only nodes with `has_exposed_rpc = true` are returned and `X-Total-Count` reflects them

#### Scenario: Filter without token
- **WHEN** a request uses `?exposed=true` without a risk token
- **THEN** the API responds 401

#### Scenario: Omitted parameter stays public
- **WHEN** a request without a risk token does not pass `exposed`
- **THEN** the list is returned normally (HTTP 200)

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

