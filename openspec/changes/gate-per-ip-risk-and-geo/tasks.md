## 1. Backend

- [ ] 1.1 `NodeOut`: `is_vulnerable` → `Optional[bool]`; `_node_out_kwargs` sets `risk_level`, `is_vulnerable`, `city`, `subdivision`, `latitude`, `longitude` only when unlocked
- [ ] 1.2 `gated_params`: add the `risk_level` filter and `sort_by=risk_level`
- [ ] 1.3 `/nodes/{id}/geo`: take `X-API-Key`, omit precise location without a risk token (`response_model_exclude_unset=True`)
- [ ] 1.4 Check other per-node surfaces (`/vulnerabilities/*` node lists, `/nodes/countries`, the export) for the same fields; keep them consistent

## 2. Backend tests

- [ ] 2.1 Field-classification test: every field of `NodeOut`, `NodeDetailOut`, `NodeGeoOut` is in a public or gated set; anonymous responses contain no gated key; token responses contain them
- [ ] 2.2 401 for `?risk_level=` and `?sort_by=risk_level` without a token; 200 with one
- [ ] 2.3 Aggregates (`/stats`, series) unchanged with only `WEB_API_KEY`

## 3. Frontend

- [ ] 3.1 `lib/api/types.ts`: gated fields optional
- [ ] 3.2 `NodeTable`: hide the RISK column and the CVE pill when the fields are absent; no "—" on every row
- [ ] 3.3 `NodeDetailDrawer`: country and ASN without a token; no locality or coordinates
- [ ] 3.4 `VulnerabilitiesView`: no risk level per node without a token
- [ ] 3.5 Query bar `risk=` and palette commands: show the "requires a risk access token" message
- [ ] 3.6 Vitest for 3.2–3.5, with and without the gated fields

## 4. Docs

- [ ] 4.1 `docs/data-policy.md`: per-field public/gated table (country and ASN public, precise location gated)
- [ ] 4.2 `SECURITY.md` "What we publish": the same split
- [ ] 4.3 API docs (`docs/API.md`, `docs/bitcoin-scanner.md`): gated fields and filters
- [ ] 4.4 `CHANGELOG.md`: BREAKING entry for public API consumers

## 5. Production check

- [ ] 5.1 After deploy, an anonymous `GET /api/v1/nodes` has none of the gated keys and `?risk_level=HIGH` returns 401 (do not paste node data in issues or PRs)
- [ ] 5.2 `cf-cache-status` is not `HIT` for `/api/v1/nodes`
