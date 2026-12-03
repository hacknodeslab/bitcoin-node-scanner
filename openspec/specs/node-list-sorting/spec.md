# node-list-sorting Specification

## Purpose

Defines server-side sorting of the node list endpoint by a requested column and direction.

## Requirements

### Requirement: Sort nodes by column
The API SHALL accept `sort_by` and `sort_dir` query parameters on `GET /api/v1/nodes`. `sort_by` MUST be one of: `ip`, `port`, `version`, `risk_level`, `country_name`, `geo_country_name`, `last_seen`. `sort_dir` MUST be `asc` or `desc` (default: `desc`). Unknown values for `sort_by` SHALL fall back to `last_seen`.

#### Scenario: Sort by last_seen descending (default)
- **WHEN** no sort params are provided
- **THEN** results are ordered by `last_seen` descending

#### Scenario: Sort by country ascending
- **WHEN** request includes `?sort_by=country_name&sort_dir=asc`
- **THEN** results are ordered alphabetically by `country_name`

#### Scenario: Invalid sort_by falls back to last_seen
- **WHEN** request includes `?sort_by=nonexistent_column`
- **THEN** results are ordered by `last_seen` descending with status 200 (no error)

#### Scenario: Sort combines with filters
- **WHEN** request includes `?risk_level=HIGH&sort_by=ip&sort_dir=asc`
- **THEN** only HIGH risk nodes are returned, sorted by IP ascending

### Requirement: Sorting by CVE count requires a risk token
`GET /api/v1/nodes` SHALL accept `sort_by=cve_count` only when the request carries a token from `RISK_ACCESS_TOKENS`; without such a token the parameter SHALL be rejected with HTTP 401 — never silently fallen back to `last_seen` — because ordering nodes by exploitability leaks the same per-IP ranking the gated fields protect. All other sort keys remain public and keep the existing fallback behavior for unknown values.

#### Scenario: CVE-count sort with token
- **WHEN** a request with a valid risk token uses `?sort_by=cve_count&sort_dir=desc`
- **THEN** nodes are ordered by their active-CVE count, highest first

#### Scenario: CVE-count sort without token
- **WHEN** a request uses `?sort_by=cve_count` without a risk token
- **THEN** the API responds 401
