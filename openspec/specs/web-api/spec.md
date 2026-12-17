# web-api Specification

## Purpose

Defines the FastAPI backend at `/api/v1/*`: a key-authenticated (plus CSRF for mutations) JSON API that exposes the scanned-node list, aggregate stats, the CVE catalog, background scan jobs, and the Nostr relay CDN-recon endpoints consumed by the Next.js dashboard.
## Requirements
### Requirement: API server starts and serves requests
The system SHALL provide a FastAPI HTTP server runnable via `uvicorn src.web.main:app` that listens on a configurable host and port.

#### Scenario: Server starts with valid configuration
- **WHEN** `WEB_API_KEY` environment variable is set and the server is started
- **THEN** the server SHALL bind to the configured host/port and respond to HTTP requests

#### Scenario: Server refuses to start without API key
- **WHEN** `WEB_API_KEY` environment variable is not set
- **THEN** the server SHALL raise a configuration error and exit with a non-zero status code

### Requirement: API key authentication on all endpoints
The system SHALL require a valid `X-API-Key` header on all non-documentation endpoints.

#### Scenario: Request with valid API key is accepted
- **WHEN** a request includes `X-API-Key: <correct-key>` header
- **THEN** the server SHALL process the request and return the expected response

#### Scenario: Request with missing or invalid API key is rejected
- **WHEN** a request is made without `X-API-Key` or with an incorrect key
- **THEN** the server SHALL return HTTP 401 Unauthorized

### Requirement: Node list endpoint
The system SHALL expose `GET /api/v1/nodes` returning a paginated list of scanned nodes from the database.

#### Scenario: List nodes with default pagination
- **WHEN** `GET /api/v1/nodes` is called with a valid API key
- **THEN** the response SHALL return up to 100 nodes as JSON with fields: `ip`, `port`, `version`, `risk_level`, `country`, `last_seen`

#### Scenario: Filter nodes by risk level
- **WHEN** `GET /api/v1/nodes?risk_level=CRITICAL` is called
- **THEN** the response SHALL return only nodes with `risk_level == "CRITICAL"`

### Requirement: Statistics endpoint
The system SHALL expose `GET /api/v1/stats` returning aggregate scan statistics. It SHALL accept `scope=fresh|all` (default `all`); any other value SHALL return 422. With `scope=fresh`, `total_nodes`, `by_risk_level`, `by_country`, `by_network`, `vulnerable_nodes_count`, `exposed_count`, `tor_count` and `ok_count` SHALL count only fresh nodes (capability `node-freshness`). `stale_count` SHALL count stale nodes in both scopes. The response SHALL include `scope` and `fresh_rule` (`reachable_hours`, `scanned_days`). `period_stats` and `freshness` SHALL NOT depend on `scope`.

#### Scenario: Stats returns summary counts
- **WHEN** `GET /api/v1/stats` is called with a valid API key
- **THEN** the response SHALL return JSON with: `total_nodes`, `by_risk_level` (object), `by_country` (top 10), `vulnerable_nodes_count`, `last_scan_at`

#### Scenario: Default scope is all
- **WHEN** `GET /api/v1/stats` is called without `scope`
- **THEN** `scope` SHALL be `all` and `total_nodes` SHALL count every node

#### Scenario: Fresh scope
- **WHEN** the database holds 3 fresh nodes and 2 stale nodes and `GET /api/v1/stats?scope=fresh` is called
- **THEN** `total_nodes` SHALL be 3, `stale_count` SHALL be 2 and `scope` SHALL be `fresh`

#### Scenario: Invalid scope
- **WHEN** `GET /api/v1/stats?scope=recent` is called
- **THEN** the response SHALL be 422

### Requirement: Trigger scan endpoint
The system SHALL expose `POST /api/v1/scans` to initiate a new background scan.

#### Scenario: Scan triggered successfully
- **WHEN** `POST /api/v1/scans` is called and no other scan is running
- **THEN** the server SHALL create a scan job record and return HTTP 202 Accepted with `{"job_id": "<uuid>", "status": "pending"}`

#### Scenario: Concurrent scan is rejected
- **WHEN** `POST /api/v1/scans` is called while a scan is already running
- **THEN** the server SHALL return HTTP 409 Conflict with an explanatory message

### Requirement: Scan job status endpoint
The system SHALL expose `GET /api/v1/scans/{job_id}` to retrieve scan job status.

#### Scenario: Get status of existing job
- **WHEN** `GET /api/v1/scans/{job_id}` is called with a valid job ID
- **THEN** the response SHALL return JSON with: `job_id`, `status` (pending/running/completed/failed), `started_at`, `finished_at`, `result_summary`

#### Scenario: Get status of non-existent job
- **WHEN** `GET /api/v1/scans/{job_id}` is called with an unknown job ID
- **THEN** the server SHALL return HTTP 404 Not Found

### Requirement: sort_by and sort_dir params on node list
`GET /api/v1/nodes` SHALL accept optional `sort_by` (string) and `sort_dir` (`asc`|`desc`) query parameters. Allowed `sort_by` values: `ip`, `port`, `version`, `risk_level`, `country_name`, `geo_country_name`, `last_seen`. Default: `sort_by=last_seen`, `sort_dir=desc`.

#### Scenario: Default sort preserved when params absent
- **WHEN** `sort_by` and `sort_dir` are not provided
- **THEN** results are ordered by `last_seen DESC` (existing behavior unchanged)

#### Scenario: Custom sort applied when params present
- **WHEN** `?sort_by=risk_level&sort_dir=asc` is provided
- **THEN** results are ordered by `risk_level ASC`

### Requirement: country param on node list
`GET /api/v1/nodes` SHALL accept an optional `country` query parameter. When present, results SHALL be filtered to nodes where `country_name` matches (case-insensitive).

#### Scenario: country param filters results
- **WHEN** `?country=France` is provided
- **THEN** only nodes with `country_name = 'France'` (case-insensitive) are returned

### Requirement: GET /api/v1/nodes/countries endpoint
A new endpoint `GET /api/v1/nodes/countries` SHALL return a JSON array of distinct non-null `country_name` strings, sorted alphabetically, limited to 100 entries.

#### Scenario: Returns alphabetical country list
- **WHEN** request is made with valid API key
- **THEN** response is 200 with a JSON array of strings, alphabetically sorted

#### Scenario: Requires API key
- **WHEN** no `X-API-Key` header is provided
- **THEN** response is 401

### Requirement: X-Total-Count header on node list
`GET /api/v1/nodes` SHALL set an `X-Total-Count` response header whose value is the count of nodes matching the active filters (`risk_level`, `country`, `exposed`, `tor`), ignoring `limit` and `offset`. The header SHALL be present on every successful (HTTP 200) response from this endpoint, including responses with an empty body.

#### Scenario: Header reflects total ignoring limit and offset
- **WHEN** `GET /api/v1/nodes?limit=10&offset=0` is called and 137 nodes match (no other filters)
- **THEN** the response SHALL set `X-Total-Count: 137` and the JSON body SHALL contain at most 10 nodes

#### Scenario: Header reflects filtered total
- **WHEN** `GET /api/v1/nodes?risk_level=CRITICAL&limit=10` is called and 23 nodes have `risk_level=CRITICAL`
- **THEN** the response SHALL set `X-Total-Count: 23`

#### Scenario: Header is present when no nodes match
- **WHEN** `GET /api/v1/nodes?country=ZZ` is called and zero nodes match
- **THEN** the response SHALL set `X-Total-Count: 0` and the JSON body SHALL be `[]`

### Requirement: Node detail endpoint exposes active CVEs

The system SHALL expose `GET /api/v1/nodes/{id}` returning the full node record. The list of active CVEs linked to that node SHALL be included only when the request presents a token from `RISK_ACCESS_TOKENS`; without such a token the `cves` field SHALL be omitted entirely (unset) and `include_resolved` SHALL have no effect. Each CVE entry in the response SHALL include `cve_id`, `severity`, `cvss_score`, `detected_at`, and `detected_version`. By default only active links (`resolved_at IS NULL`) are returned; passing `?include_resolved=true` SHALL include resolved links with their `resolved_at` timestamp.

#### Scenario: Node detail returns linked CVEs
- **WHEN** `GET /api/v1/nodes/42` is called with a valid risk token for a node that has 3 active CVE links
- **THEN** the response SHALL include a `cves` array of length 3 sorted by `cvss_score DESC` (NULLs last), each with `cve_id`, `severity`, `cvss_score`, `detected_at`, `detected_version`

#### Scenario: Node detail without token omits CVEs
- **WHEN** `GET /api/v1/nodes/42` is called without a risk token
- **THEN** the response SHALL NOT contain a `cves` field

#### Scenario: Node detail with no CVEs
- **WHEN** `GET /api/v1/nodes/{id}` is called with a valid risk token for a node with no linked CVEs
- **THEN** the response SHALL include `cves: []`

#### Scenario: Include resolved CVEs on demand
- **WHEN** `GET /api/v1/nodes/{id}?include_resolved=true` is called with a valid risk token for a node with 1 active and 2 resolved links
- **THEN** the response SHALL include all 3 entries, with `resolved_at` populated for the resolved ones and `null` for the active one

### Requirement: Node list includes CVE summary

`GET /api/v1/nodes` SHALL include `cve_count` (integer count of active CVE links) and `top_cve` (the active CVE with the highest `cvss_score`, or `null` if none) for each node in the paginated response only when the request presents a token from `RISK_ACCESS_TOKENS`; without such a token both fields SHALL be omitted entirely (unset). The full per-node CVE list is NOT returned by the list endpoint to keep responses bounded.

#### Scenario: List response includes CVE summary fields
- **WHEN** `GET /api/v1/nodes` is called with a valid risk token and returns a node with 2 active CVE links
- **THEN** that node entry SHALL include `cve_count: 2` and `top_cve: {cve_id, severity, cvss_score}` for the highest-scored active link

#### Scenario: List response for clean node
- **WHEN** `GET /api/v1/nodes` is called with a valid risk token and returns a node with no active CVE links
- **THEN** that node entry SHALL include `cve_count: 0` and `top_cve: null`

#### Scenario: List response without token omits CVE summary
- **WHEN** `GET /api/v1/nodes` is called without a risk token
- **THEN** no node entry SHALL contain `cve_count` or `top_cve`

### Requirement: Per-IP exploitability fields are gated behind risk tokens
The per-node exploitability fields `has_exposed_rpc`, `cve_count`, and `top_cve` SHALL be included in `GET /api/v1/nodes` and `GET /api/v1/nodes/{id}` responses only when the request presents a token from `RISK_ACCESS_TOKENS`. Without such a token the fields SHALL be omitted entirely (unset), using the same `is_risk_token` gate and exclusion mechanism as the risk fields. Aggregate counts derived from these fields (e.g. `exposed_count` in `/stats`) MAY remain public.

#### Scenario: Token request sees exploitability fields
- **WHEN** `GET /api/v1/nodes` is called with a valid risk token
- **THEN** every node entry includes `has_exposed_rpc`, `cve_count`, and `top_cve` exactly as before

#### Scenario: Public request omits exploitability fields
- **WHEN** `GET /api/v1/nodes` is called without a risk token
- **THEN** no node entry contains `has_exposed_rpc`, `cve_count`, or `top_cve`

#### Scenario: Node detail gated the same way
- **WHEN** `GET /api/v1/nodes/{id}` is called without a risk token
- **THEN** the response omits `has_exposed_rpc`, `cve_count`, and `top_cve`

### Requirement: Vulnerabilities endpoint exposes affected nodes

The system SHALL expose `GET /api/v1/vulnerabilities/{cve_id}/nodes` returning the list of nodes currently linked to that CVE (i.e., active links in `node_vulnerabilities`). Response items SHALL include `ip`, `port`, `version`, `risk_level`, `country_name`, `last_seen`. Because the entire payload is per-IP CVE linkage, the endpoint SHALL require a token from `RISK_ACCESS_TOKENS` and SHALL return HTTP 401 without one. The catalog endpoint `GET /api/v1/vulnerabilities` and its aggregate `affected_node_count` SHALL remain public.

#### Scenario: List nodes affected by a CVE
- **WHEN** `GET /api/v1/vulnerabilities/CVE-2018-17144/nodes` is called with a valid risk token and 7 nodes have an active link to that CVE
- **THEN** the response SHALL return those 7 nodes with the listed fields

#### Scenario: Affected-nodes without token
- **WHEN** `GET /api/v1/vulnerabilities/CVE-2018-17144/nodes` is called without a risk token
- **THEN** the server SHALL return HTTP 401

#### Scenario: CVE not in catalog
- **WHEN** `GET /api/v1/vulnerabilities/CVE-9999-99999/nodes` is called with a valid risk token for a CVE not present in `cve_entries`
- **THEN** the server SHALL return HTTP 404 Not Found

### Requirement: Node payload exposes is_example
The system SHALL include a boolean field `is_example` in the per-node objects returned by `GET /api/v1/nodes` and `GET /api/v1/nodes/{id}` (or equivalent detail endpoint). The value SHALL reflect the persisted `Node.is_example` column.

#### Scenario: List response includes the field
- **WHEN** a client calls `GET /api/v1/nodes` with a valid API key and at least one node exists
- **THEN** every node object in the response SHALL include `is_example: true` or `is_example: false`

#### Scenario: Detail response includes the field
- **WHEN** a client requests the detail of a single node
- **THEN** the response object SHALL include `is_example`

### Requirement: Filter nodes by example flag
The system SHALL accept an optional `is_example` query parameter on `GET /api/v1/nodes` that filters results by the `is_example` column. Accepted values: `true`, `false`. Omitting the parameter SHALL leave the default behavior unchanged (example nodes are included).

#### Scenario: Exclude example nodes
- **WHEN** a client calls `GET /api/v1/nodes?is_example=false`
- **THEN** the response SHALL contain only nodes whose `is_example` field is `false`

#### Scenario: Only example nodes
- **WHEN** a client calls `GET /api/v1/nodes?is_example=true`
- **THEN** the response SHALL contain only nodes whose `is_example` field is `true`

#### Scenario: Default behavior unchanged
- **WHEN** a client calls `GET /api/v1/nodes` with no `is_example` parameter
- **THEN** the response SHALL include both example and non-example nodes (subject to other filters and pagination)

#### Scenario: Filter combines with risk_level
- **WHEN** a client calls `GET /api/v1/nodes?risk_level=CRITICAL&is_example=false`
- **THEN** the response SHALL contain only non-example nodes whose `risk_level` is `CRITICAL`

#### Scenario: Invalid value is rejected
- **WHEN** a client calls `GET /api/v1/nodes?is_example=maybe`
- **THEN** the server SHALL respond with HTTP 422 Unprocessable Entity

### Requirement: Vulnerabilities catalog exposes affected node count

The `GET /api/v1/vulnerabilities` catalog response SHALL include, for each CVE entry, an `affected_node_count` field giving the number of nodes currently linked to that CVE (active links in `node_vulnerabilities`). The count SHALL be computed without issuing one query per CVE.

#### Scenario: Catalog item includes affected node count

- **WHEN** `GET /api/v1/vulnerabilities` is called and CVE-2018-17144 has 7 active node links
- **THEN** that CVE's catalog item SHALL include `affected_node_count: 7`

#### Scenario: CVE with no affected nodes

- **WHEN** a CVE in the catalog has no active node links
- **THEN** its catalog item SHALL include `affected_node_count: 0`

### Requirement: Nostr relay list endpoint

The API SHALL expose `GET /api/v1/nostr/relays` returning a paginated list of relays from the latest scan, filterable by `verdict`, `provider`, and `behind_cdn`, behind the existing API-key authentication.

#### Scenario: Paginated relay list

- **WHEN** an authenticated client requests `GET /api/v1/nostr/relays`
- **THEN** the response is a paginated list of relay items, each including `host`, `verdict`, `providers`, and `ips`

#### Scenario: Filter by provider

- **WHEN** the request includes `?provider=cloudflare`
- **THEN** only relays whose providers include `cloudflare` are returned

#### Scenario: Filter to relays behind a CDN

- **WHEN** the request includes `?behind_cdn=true`
- **THEN** relays with verdict `direct`, `dns_error`, or `skipped` are excluded

#### Scenario: Unauthenticated request rejected

- **WHEN** the request omits a valid API key
- **THEN** the API responds with `401 Unauthorized`

### Requirement: Nostr stats endpoint

The API SHALL expose `GET /api/v1/nostr/stats` returning aggregates for the latest scan: counts per verdict, `total`, `resolved`, `behind_any_cdn`, and the percentage of resolved relays behind any CDN.

#### Scenario: Aggregate stats returned

- **WHEN** an authenticated client requests `GET /api/v1/nostr/stats`
- **THEN** the response includes per-verdict counts, `total`, `resolved`, `behind_any_cdn`, and the behind-CDN percentage

#### Scenario: No scans yet

- **WHEN** no Nostr scan has been imported
- **THEN** the endpoint returns zeroed/empty aggregates rather than an error

### Requirement: Node detail exposes IP reputation
`GET /api/v1/nodes/{node_id}` SHALL include a `reputation` field only when the request presents a token from `RISK_ACCESS_TOKENS`; without such a token the field SHALL be omitted entirely (unset). When present and an `ip_reputation` row exists for the node's IP, it SHALL be an object with `abuse_confidence_score`, `abuse_total_reports`, `abuse_last_reported_at`, `blocklists`, `reputation_enriched_at`, `stale` (true when `reputation_enriched_at` is older than `REPUTATION_STALE_DAYS`), and `sources` (map of source name → `ok` | `error` | `skipped`). Raw source payloads SHALL NOT be exposed. When no row exists, `reputation` SHALL be `null`.

#### Scenario: Reputation shown with token
- **WHEN** the request carries a valid risk token and the node's IP has a reputation row with `abuse_confidence_score=82` and `blocklists=["feodo"]`
- **THEN** the response SHALL contain `reputation.abuse_confidence_score = 82` and `reputation.blocklists = ["feodo"]`

#### Scenario: Reputation omitted without token
- **WHEN** the request has no risk token
- **THEN** the response SHALL NOT contain a `reputation` field

### Requirement: Trigger enrichment endpoint
`POST /api/v1/enrichment/run` SHALL require the API key and CSRF token, accept an optional JSON body `{limit?: int, source?: string}` with `limit` between 1 and 1000 (default 100), create a background job with `job_type = "enrichment"`, and return HTTP 202 with the job id and status. Job status SHALL be readable via `GET /api/v1/scans/{job_id}`, whose payload SHALL include `job_type`. On completion, `result_summary` SHALL contain the number of IPs processed, per-source success/error counts, and AbuseIPDB quota remaining.

#### Scenario: Missing CSRF token
- **WHEN** the endpoint is called with a valid API key but no CSRF token
- **THEN** it SHALL return HTTP 403 and no job SHALL be created

#### Scenario: Enrichment already running
- **WHEN** an enrichment job is `pending` or `running`
- **THEN** the endpoint SHALL return HTTP 409 and no new job SHALL be created

#### Scenario: Limit out of range
- **WHEN** the body contains `limit = 5000`
- **THEN** the endpoint SHALL return HTTP 422

#### Scenario: Unknown source
- **WHEN** the body contains `source = "greynoise"`
- **THEN** the endpoint SHALL return HTTP 422

### Requirement: Trends endpoint

The web API SHALL expose `GET /api/v1/trends` (API key required) with query params `days` (int, 1–3650, default 30) and `granularity` (`day` | `week` | `month`), returning the same vulnerability-trend bucketing and summary the CLI `db-trends` computes.

#### Scenario: Default window

- **WHEN** a client requests `GET /api/v1/trends` with a valid `X-API-Key`
- **THEN** the server returns 200 with `period`, `days`, `granularity`, `data` (bucket → counts) and `summary`

#### Scenario: Invalid granularity

- **WHEN** a client requests `GET /api/v1/trends?granularity=hour`
- **THEN** the server returns 422

### Requirement: Credits endpoint reads local tracking only

The web API SHALL expose `GET /api/v1/credits` (API key required) returning the Shodan credit usage recorded locally by `src/credit_tracker.py` (today, month, plan limit, remaining, end-of-month projection). The endpoint SHALL NOT call the Shodan API.

#### Scenario: Polling is free

- **WHEN** a client requests `GET /api/v1/credits` repeatedly
- **THEN** every response is computed from the local usage log and no Shodan API request is made

### Requirement: Export endpoint

The web API SHALL expose `GET /api/v1/export` returning the same JSON dump shape as CLI `db-export`, as a downloadable attachment. Because the dump contains per-IP exploitability data (`has_exposed_rpc`, `vulns_json`), the endpoint SHALL require a token from `RISK_ACCESS_TOKENS` and SHALL return HTTP 401 without one — `WEB_API_KEY` alone SHALL NOT suffice, since that key is embedded in the public dashboard bundle.

#### Scenario: Export round-trip

- **WHEN** a client with a valid risk token downloads `GET /api/v1/export` and posts the body to `POST /api/v1/import`
- **THEN** the dump imports without data loss of the exported fields

#### Scenario: Export without risk token

- **WHEN** `GET /api/v1/export` is called with only `WEB_API_KEY` or no key
- **THEN** the server SHALL return HTTP 401

### Requirement: Import endpoint

The web API SHALL expose `POST /api/v1/import` (API key + CSRF required) accepting a scanner/export JSON dump in the request body and importing it through the same code path as CLI `db-import`, returning per-row outcome counts.

#### Scenario: Missing CSRF token

- **WHEN** the endpoint is called with a valid API key but no CSRF token
- **THEN** it SHALL return HTTP 403 and no rows SHALL be written

#### Scenario: Malformed body

- **WHEN** the body is not a dump object, list, or single-node object
- **THEN** the server returns 400 and no rows SHALL be written

### Requirement: Geo enrichment endpoint

The web API SHALL expose `POST /api/v1/enrich-geo` (API key + CSRF required) that runs retroactive MaxMind geo enrichment as a background job reusing the `ScanJob` machinery, sharing the `enrichment` job-type single-flight with `POST /api/v1/enrichment/run`.

#### Scenario: Enrichment already running

- **WHEN** any job with `job_type = "enrichment"` is pending or running
- **THEN** the endpoint SHALL return HTTP 409 and no new job SHALL be created

#### Scenario: Geo job summary is identifiable

- **WHEN** a geo enrichment job completes
- **THEN** its `result_summary` SHALL include `kind: "geo"` and updated/skipped counts

### Requirement: Stats endpoint exposes the CLI field set

`GET /api/v1/stats` SHALL include a `period_stats` object mirroring the CLI `stats` fields (period-scoped counts, rates, top ASNs) alongside the existing all-time fields, which SHALL remain unchanged.

#### Scenario: Additive change

- **WHEN** a client requests `GET /api/v1/stats`
- **THEN** all previously existing fields are present and unchanged in meaning, and `period_stats` is present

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

### Requirement: Shodan enrichment fields are gated behind risk tokens
The Shodan-sourced per-IP fields `open_ports`, `vulns`, `cpe`, `banner`, `os_info`, `isp`, and `org` SHALL be included in `GET /api/v1/nodes` and `GET /api/v1/nodes/{id}` responses only when the request presents a token from `RISK_ACCESS_TOKENS`; without such a token the fields SHALL be omitted entirely (unset), using the same gate and exclusion mechanism as the exploitability fields. `tags` and `hostname` SHALL remain public because they carry the Tor signal, which is already exposed as a public aggregate (`tor` filter, `tor_count`).

#### Scenario: Token request sees Shodan enrichment
- **WHEN** `GET /api/v1/nodes` is called with a valid risk token
- **THEN** every node entry includes `open_ports`, `vulns`, `cpe`, `banner`, `os_info`, `isp`, and `org` exactly as before

#### Scenario: Public request omits Shodan enrichment
- **WHEN** `GET /api/v1/nodes` is called without a risk token
- **THEN** no node entry contains `open_ports`, `vulns`, `cpe`, `banner`, `os_info`, `isp`, or `org`, while `tags` and `hostname` are still present

### Requirement: Aggregated series endpoint

`GET /api/v1/stats/series` SHALL return aggregated time series from `daily_snapshot` (capability `aggregated-time-series`). Parameters: `metric` (required, validated against the catalog; 400 with the metric list when unknown) and `days` (optional, default 90, maximum 365). Response 200: `{metric, days, points: [{date, value}]}`. The endpoint SHALL be public (no `X-API-Key`, no risk token) because it contains aggregates only; it exposes no per-IP data, so it falls outside both the exploitability and the risk gates.

#### Scenario: Days without a row are omitted
- **WHEN** the requested range includes dates without a snapshot
- **THEN** those dates do not appear in `points` (no interpolation)

#### Scenario: Days cap
- **WHEN** `days=1000` is requested
- **THEN** the response is capped at 365 days (or 422 with strict validation), as documented in the response

### Requirement: Aggregate map series endpoint

`GET /api/v1/stats/series/maps?name=<map>&days=<n>&network=<net>` SHALL return time series of the `payload_json` aggregate maps: `version_dist`, `asn_top10` and `country_top10`. Response 200: `{name, days, attribution, points: [{date, values: {key: count}}]}` ordered ascending by date, omitting days without a row or without the requested key. For the concentration maps (`asn_top10`, `country_top10`), the endpoint SHALL also omit any day whose payload lacks the `concentration_base: "reachable"` key (those days were computed on the old base, over all nodes). `days` defaults to 90; values outside 1–365 SHALL return 422. An unknown `name` SHALL return 400 with the list of available maps. The `network` parameter (`ipv4`, `ipv6`, `onion`, `i2p`, `cjdns`, or the alias `clearnet` = ipv4 + ipv6) SHALL be valid only with `name=version_dist`, serving the `version_dist_by_net` breakdown with the same response shape; `network` with any other map SHALL return 400, and an invalid `network` SHALL return 422. The `attribution` field SHALL list the map's mandatory credits using the policy's formula: MaxMind GeoLite2 for `asn_top10`/`country_top10`; "bitnod.es (ayeowch/bitnodes crawler)" and the peer sources for `version_dist`. The endpoint SHALL be public (no `X-API-Key`, no risk token): these are aggregate distributions with no per-node data.

#### Scenario: Series for a valid map
- **WHEN** `name=version_dist&days=30` is requested
- **THEN** up to 30 `{date, values}` points are returned, ordered by date

#### Scenario: Unknown map
- **WHEN** `name=foo` is requested
- **THEN** the response is 400 with the list of available maps

#### Scenario: Days without the key are omitted
- **WHEN** the range includes days older than the introduction of `version_dist_by_net` and `name=version_dist&network=onion` is requested
- **THEN** those days do not appear in `points`

#### Scenario: Days with the old concentration base are omitted
- **WHEN** `name=asn_top10` is requested and the range includes days without `concentration_base: "reachable"` in the payload
- **THEN** those days do not appear in `points`

#### Scenario: Parameter validation
- **WHEN** `days=0`, `days=366`, an invalid `network`, or `network` with `name=asn_top10` is requested
- **THEN** the response is 422 (the first three) or 400 (the last one), without data

#### Scenario: Attribution in the response
- **WHEN** `name=country_top10` is requested
- **THEN** the response includes `attribution` with the MaxMind GeoLite2 credit

#### Scenario: Anonymous access
- **WHEN** a client without `X-API-Key` requests the endpoint
- **THEN** it receives the full series

### Requirement: Per-CVE exposure endpoint

`GET /api/v1/stats/series/cve-exposure?cve=<id>&days=<n>&network=<net>` SHALL return `{cve, published, source, advisory_url, affected_ranges, matchable, catalog_version, points: [{date, affected_pct, reachable_core}]}`, derived per day per the `aggregated-time-series` capability; when `matchable` is `false`, `points` SHALL be `[]`. `published`, `source` and `advisory_url` SHALL come from `cve_entries`, and `catalog_version` SHALL be `max(cve_entries.fetched_at)`, so the consumer knows which catalog the history was computed with. The CVE id SHALL be normalised to uppercase before lookup. By default only CVEs with `source` in (`bitcoincore`, `both`) SHALL be served; an NVD-only CVE SHALL return 404 unless `include_nvd_only=true` is passed, in which case the response includes a `warning` field about the reliability of NVD ranges. `network` is optional (`ipv4`, `ipv6`, `onion`, `i2p`, `cjdns`, or the alias `clearnet`); without it the series is global; an invalid `network` SHALL return 422. `days` defaults to 90; outside 1–365 SHALL return 422. The endpoint SHALL be public: aggregate percentages with no per-node data.

#### Scenario: Exposure series with advisory
- **WHEN** a CVE with `source=bitcoincore` or `both` is requested
- **THEN** the response includes `published`, `advisory_url` and `catalog_version`, and each point carries `affected_pct` and that day's `reachable_core` denominator

#### Scenario: Unknown CVE or lowercase id
- **WHEN** `cve=CVE-0000-00000`, or `cve=cve-2025-62861` is requested
- **THEN** the first responds 404 and the second is normalised and responds as `CVE-2025-62861`

#### Scenario: NVD-only CVE
- **WHEN** a CVE with `source=nvd` is requested without `include_nvd_only`, and then with `include_nvd_only=true`
- **THEN** the first request responds 404 and the second 200 with the `warning` field present

#### Scenario: CVE without usable ranges
- **WHEN** the CVE exists but its `affected_versions` are empty or unparseable
- **THEN** the response is 200 with `matchable: false`, `affected_ranges: []` and `points: []`

#### Scenario: Network filter and clearnet alias
- **WHEN** `network=onion`, or `network=clearnet` is requested
- **THEN** the first derives from `version_dist_by_net.onion` omitting days without the breakdown, and the second aggregates `ipv4` + `ipv6`

#### Scenario: Parameter validation
- **WHEN** `days=0`, `days=366` or an invalid `network` is requested
- **THEN** the response is 422

#### Scenario: Anonymous access
- **WHEN** a client without `X-API-Key` requests the endpoint
- **THEN** it receives the full series

### Requirement: Bulk snapshot export

`GET /api/v1/stats/snapshots?days=<n>` SHALL return `{snapshots: [{date, ...all_counters, payload}], attribution}` with `payload_json` parsed to an object, ordered ascending by date. `days` defaults to 90, maximum 365; out-of-range values SHALL return 422. The `attribution` field SHALL include the MaxMind GeoLite2 credit (the payload contains the geographic maps) and "bitnod.es (ayeowch/bitnodes crawler)" (the payload contains `version_dist`, derived in part from bitnod.es), same as the `/maps` endpoint. The endpoint SHALL be public (no `X-API-Key`, no risk token): its content is the same aggregates that `/stats/series` and `/stats/series/maps` already publish point-wise (`docs/data-policy.md`). The response SHALL carry the `Cache-Control: public, max-age=3600` header (data changes only once a day, after the ingestion run). The content SHALL remain aggregates only — no addresses or per-node identifiers.

#### Scenario: Anonymous access
- **WHEN** a client without `X-API-Key` requests the default range
- **THEN** it receives the full rows for the last 90 days with the parsed payload and the `attribution` field

#### Scenario: Range cap
- **WHEN** `days=366` is requested
- **THEN** the response is 422

#### Scenario: Cache header
- **WHEN** the endpoint is requested
- **THEN** the response includes exactly `Cache-Control: public, max-age=3600`

#### Scenario: Geographic attribution
- **WHEN** the endpoint is requested
- **THEN** `attribution` contains the MaxMind GeoLite2 credit

### Requirement: Aggregate fleet endpoint

The system SHALL expose `GET /api/v1/addr-gossip/fleets` returning the 7-day fleet aggregates: for each configured fleet port its `distinct_addresses`, label metadata, network split, plus a global service-flags histogram, the window (`"7d"`), and the last import timestamp. The endpoint SHALL be public and SHALL NOT return any individual address, not even behind a risk token.

#### Scenario: Response contains only aggregates

- **WHEN** an anonymous client requests `/api/v1/addr-gossip/fleets`
- **THEN** the response contains only counts, histograms and metadata, and no address appears anywhere in the payload

#### Scenario: Single vantage-point caveat is declared

- **WHEN** the endpoint responds
- **THEN** the payload includes a `warning` field stating that counts come from a single peer-observer vantage point and are estimates

### Requirement: Fleet-port labels are config-driven

The system SHALL map each configured fleet port to a tentative label (e.g. 58333 → Start9, 39388 → BTCPay, 9333 → Umbrel-Knots, 28333 → unknown) taken from configuration, so adding or correcting a label requires no code change.

#### Scenario: Unknown port has explicit unknown label

- **WHEN** a configured fleet port has no confirmed label
- **THEN** the response marks it `label: "unknown"` instead of guessing

