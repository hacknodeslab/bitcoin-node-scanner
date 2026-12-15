## ADDED Requirements

### Requirement: Data policy classifies every per-node field
`docs/data-policy.md` SHALL contain a table listing every field returned per node by the public API, marked public or gated, with the reason for each gated field. `SECURITY.md` SHALL state that `risk_level`, `is_vulnerable` and precise location (city, subdivision, coordinates) are gated, and that country and ASN per node are public.

#### Scenario: Reviewer checks the policy against the API
- **WHEN** a reader compares an anonymous `GET /api/v1/nodes` response with `docs/data-policy.md`
- **THEN** every field in the response appears in the policy table as public, and no field marked gated appears
