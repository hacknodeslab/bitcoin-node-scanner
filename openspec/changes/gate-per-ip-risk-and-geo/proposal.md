## Why

`docs/data-policy.md` and `SECURITY.md` promise that per-IP exploitability and
per-IP geolocation are gated behind a risk access token, but the public
`GET /api/v1/nodes` still returns, per IP, `risk_level`, `is_vulnerable` and
the full location (`city`, `subdivision`, `latitude`, `longitude`), and accepts
`risk_level` as a public filter and sort key. A single anonymous request such
as `?risk_level=HIGH` therefore yields a list of vulnerable hosts with their
location: exactly the target list the policy says we do not publish. This is
the first thing a grant reviewer (HRF, NLnet, OpenSats) or a security
researcher would check, so it has to be closed before any application goes
out.

## What Changes

- **BREAKING (public API):** without a risk token, node objects in
  `GET /api/v1/nodes` and `GET /api/v1/nodes/{id}` no longer contain
  `risk_level` or `is_vulnerable` (omitted, not null), joining the already
  gated exploitability, risk and Shodan fields.
- **BREAKING (public API):** the `risk_level` filter and `sort_by=risk_level`
  require a risk token (401 otherwise), like the other gated filters.
- **BREAKING (public API):** precise location per IP — `city`, `subdivision`,
  `latitude`, `longitude` — is gated in `/nodes`, `/nodes/{id}` and
  `/nodes/{id}/geo`. Country and ASN per IP stay public.
- Dashboard: without a token the RISK column, the CVE pill and the locality
  and coordinates in the drawer are not rendered (no false "LOW" or empty
  values); the `risk=` query-bar key and its palette commands say they need a
  token.
- Public aggregates are unchanged: counts by risk level, CVE exposure series,
  country/ASN concentration.
- `docs/data-policy.md`, `SECURITY.md`, the API docs and the CHANGELOG state
  the exact public/gated split per field.

## Capabilities

### New Capabilities
<!-- none -->

### Modified Capabilities
- `web-api`: the per-IP gating requirement now covers `risk_level`,
  `is_vulnerable`, the risk filter/sort and precise location fields.
- `documentation`: the data policy lists every per-node field as public or
  gated.

## Impact

- Backend: `src/web/routers/nodes.py` (`NodeOut`, `NodeGeoOut`,
  `_node_out_kwargs`, `gated_params`, the geo endpoint), tests in
  `tests/test_web_*`.
- Frontend: `lib/api/types.ts` (fields become optional),
  `components/explorer/NodeTable.tsx`, `NodeDetailDrawer.tsx`,
  `components/vulnerabilities/VulnerabilitiesView.tsx`, `lib/query-grammar.ts`
  and the command palette; their tests.
- Docs: `docs/data-policy.md`, `SECURITY.md`, `docs/API.md` /
  `docs/bitcoin-scanner.md`, `CHANGELOG.md`.
- External API clients that read `risk_level` or location without a token
  lose those fields.
