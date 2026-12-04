## ADDED Requirements

### Requirement: Shodan enrichment fields are gated behind risk tokens
The Shodan-sourced per-IP fields `open_ports`, `vulns`, `cpe`, `banner`, `os_info`, `isp`, and `org` SHALL be included in `GET /api/v1/nodes` and `GET /api/v1/nodes/{id}` responses only when the request presents a token from `RISK_ACCESS_TOKENS`; without such a token the fields SHALL be omitted entirely (unset), using the same gate and exclusion mechanism as the exploitability fields. `tags` and `hostname` SHALL remain public because they carry the Tor signal, which is already exposed as a public aggregate (`tor` filter, `tor_count`).

#### Scenario: Token request sees Shodan enrichment
- **WHEN** `GET /api/v1/nodes` is called with a valid risk token
- **THEN** every node entry includes `open_ports`, `vulns`, `cpe`, `banner`, `os_info`, `isp`, and `org` exactly as before

#### Scenario: Public request omits Shodan enrichment
- **WHEN** `GET /api/v1/nodes` is called without a risk token
- **THEN** no node entry contains `open_ports`, `vulns`, `cpe`, `banner`, `os_info`, `isp`, or `org`, while `tags` and `hostname` are still present

## MODIFIED Requirements

### Requirement: Node detail exposes IP reputation
`GET /api/v1/nodes/{node_id}` SHALL include a `reputation` field only when the request presents a token from `RISK_ACCESS_TOKENS`; without such a token the field SHALL be omitted entirely (unset). When present and an `ip_reputation` row exists for the node's IP, it SHALL be an object with `abuse_confidence_score`, `abuse_total_reports`, `abuse_last_reported_at`, `blocklists`, `reputation_enriched_at`, `stale` (true when `reputation_enriched_at` is older than `REPUTATION_STALE_DAYS`), and `sources` (map of source name → `ok` | `error` | `skipped`). Raw source payloads SHALL NOT be exposed. When no row exists, `reputation` SHALL be `null`.

#### Scenario: Reputation shown with token
- **WHEN** the request carries a valid risk token and the node's IP has a reputation row with `abuse_confidence_score=82` and `blocklists=["feodo"]`
- **THEN** the response SHALL contain `reputation.abuse_confidence_score = 82` and `reputation.blocklists = ["feodo"]`

#### Scenario: Reputation omitted without token
- **WHEN** the request has no risk token
- **THEN** the response SHALL NOT contain a `reputation` field

### Requirement: Export endpoint

The web API SHALL expose `GET /api/v1/export` returning the same JSON dump shape as CLI `db-export`, as a downloadable attachment. Because the dump contains per-IP exploitability data (`has_exposed_rpc`, `vulns_json`), the endpoint SHALL require a token from `RISK_ACCESS_TOKENS` and SHALL return HTTP 401 without one — `WEB_API_KEY` alone SHALL NOT suffice, since that key is embedded in the public dashboard bundle.

#### Scenario: Export round-trip

- **WHEN** a client with a valid risk token downloads `GET /api/v1/export` and posts the body to `POST /api/v1/import`
- **THEN** the dump imports without data loss of the exported fields

#### Scenario: Export without risk token

- **WHEN** `GET /api/v1/export` is called with only `WEB_API_KEY` or no key
- **THEN** the server SHALL return HTTP 401
