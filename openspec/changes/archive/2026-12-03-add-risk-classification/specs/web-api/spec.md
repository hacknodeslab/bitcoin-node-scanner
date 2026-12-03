## ADDED Requirements

### Requirement: Gated risk fields in nodes responses
`GET /api/v1/nodes` and `GET /api/v1/nodes/{id}` SHALL include `risk_flags`, `risk_score`, `risk_details` and `risk_updated_at` per node only when the request's `X-API-Key` belongs to `RISK_ACCESS_TOKENS`. The list endpoint SHALL compute risk in bulk (no per-row queries), mirroring how `cve_count` is computed.

#### Scenario: Risk fields absent without token
- **WHEN** a request to `GET /api/v1/nodes` carries only `WEB_API_KEY`
- **THEN** no risk fields are present in any node object

#### Scenario: Risk fields present with token
- **WHEN** a request to `GET /api/v1/nodes` carries a token from `RISK_ACCESS_TOKENS`
- **THEN** every node object includes `risk_flags` (with confidence levels), `risk_score`, `risk_details` and `risk_updated_at`

#### Scenario: Bulk computation
- **WHEN** a gated list request returns N nodes
- **THEN** risk classification is computed without N additional per-node queries
