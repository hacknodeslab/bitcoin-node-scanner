## 1. Backend

- [x] 1.1 `NodeOut`: `is_vulnerable` → `Optional[bool]`; `_node_out_kwargs` sets `risk_level`, `is_vulnerable`, `city`, `subdivision`, `latitude`, `longitude` only when unlocked
- [x] 1.2 `gated_params`: add the `risk_level` filter and `sort_by=risk_level`
- [x] 1.3 `/nodes/{id}/geo`: take `X-API-Key`, omit precise location without a risk token (`response_model_exclude_unset=True`)
- [x] 1.4 Check other per-node surfaces: `/vulnerabilities/{cve_id}/nodes` and `/export` already require a risk token; `/nodes/countries` is a public aggregate list — no change

## 2. Backend tests

- [x] 2.1 Field-classification test: every field of `NodeOut`, `NodeDetailOut`, `NodeGeoOut` is in a public or gated set; anonymous responses contain no gated key; token responses contain them
- [x] 2.2 401 for `?risk_level=` and `?sort_by=risk_level` without a token; 200 with one
- [x] 2.3 Aggregates (`/stats`, series) unchanged with only `WEB_API_KEY`

## 3. Frontend

- [x] 3.1 `lib/api/types.ts`: gated fields optional
- [x] 3.2 `NodeTable`: hide the RISK column and the CVE pill when the fields are absent; no "—" on every row
- [x] 3.3 `NodeDetailDrawer`: country and ASN without a token; no locality or coordinates
- [x] 3.4 `VulnerabilitiesView`: no change needed — its per-node list comes from the gated affected-nodes endpoint
- [x] 3.5 Query bar: without a token, gated keys (`risk=`, `exposed=`, `blocklisted=`, `blocklist=`, `abuse_min=`, `reported=`) are dropped with a "requires a risk access token" warning instead of a 401 on the whole table (palette filter commands go through the query bar)
- [x] 3.6 Vitest for 3.2–3.5, with and without the gated fields

## 4. Docs

- [x] 4.1 `docs/data-policy.md`: per-field public/gated table (country and ASN public, precise location gated)
- [x] 4.2 `SECURITY.md` "What we publish": the same split
- [x] 4.3 API docs (`docs/API.md`, `docs/bitcoin-scanner.md`): gated fields and filters
- [x] 4.4 `CHANGELOG.md`: BREAKING entry for public API consumers

## 5. Production check

- [ ] 5.1 After deploy, an anonymous `GET /api/v1/nodes` has none of the gated keys and `?risk_level=HIGH` returns 401 (do not paste node data in issues or PRs)
- [ ] 5.2 `cf-cache-status` is not `HIT` for `/api/v1/nodes`
