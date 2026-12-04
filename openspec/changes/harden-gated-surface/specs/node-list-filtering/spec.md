## MODIFIED Requirements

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
