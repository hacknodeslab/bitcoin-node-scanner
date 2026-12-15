## ADDED Requirements

### Requirement: Per-IP risk summary and precise location are gated
`GET /api/v1/nodes` and `GET /api/v1/nodes/{id}` SHALL include `risk_level` and `is_vulnerable`, and SHALL include `city`, `subdivision`, `latitude` and `longitude`, only when the request presents a token from `RISK_ACCESS_TOKENS`. Without such a token these fields SHALL be omitted (unset), using the same `is_risk_token` gate and exclusion mechanism as the other gated fields. `GET /api/v1/nodes/{id}/geo` SHALL omit `city`, `subdivision`, `latitude` and `longitude` without a token. `country_code`, `country_name`, `geo_country_code`, `geo_country_name`, `asn`, `asn_name`, `version`, `user_agent`, `network`, `port`, `is_dev_version`, `last_reachable_at`, `tags` and `hostname` SHALL remain public. Every field of the node response models SHALL be classified as public or gated in a test, so that an unclassified new field fails CI.

#### Scenario: Anonymous list request
- **WHEN** `GET /api/v1/nodes` is called without a risk token
- **THEN** no node entry contains `risk_level`, `is_vulnerable`, `city`, `subdivision`, `latitude` or `longitude`, and every entry still contains `country_code`, `asn` and `version`

#### Scenario: Token list request
- **WHEN** `GET /api/v1/nodes` is called with a valid risk token
- **THEN** every node entry contains `risk_level`, `is_vulnerable` and the location fields exactly as before

#### Scenario: Anonymous geo request
- **WHEN** `GET /api/v1/nodes/{id}/geo` is called without a risk token
- **THEN** the response contains the country and ASN fields and omits `city`, `subdivision`, `latitude` and `longitude`

#### Scenario: Unclassified field
- **WHEN** a developer adds a field to `NodeOut` without classifying it
- **THEN** the field-classification test fails

### Requirement: Risk level filter and sort are gated
The `risk_level` query parameter and `sort_by=risk_level` on `GET /api/v1/nodes` SHALL be treated as gated parameters: without a token from `RISK_ACCESS_TOKENS` the request SHALL fail with 401 and the same message as the other gated filters.

#### Scenario: Anonymous risk filter
- **WHEN** `GET /api/v1/nodes?risk_level=HIGH` is called without a risk token
- **THEN** the response is 401 and contains no node data

#### Scenario: Anonymous risk sort
- **WHEN** `GET /api/v1/nodes?sort_by=risk_level` is called without a risk token
- **THEN** the response is 401

#### Scenario: Aggregates unaffected
- **WHEN** `GET /api/v1/stats` or the series endpoints are called with only the dashboard key
- **THEN** counts by risk level and exposure aggregates are returned as before
