## ADDED Requirements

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
