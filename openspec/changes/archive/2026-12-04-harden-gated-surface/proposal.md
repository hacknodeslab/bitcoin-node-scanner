## Why

The gate shipped in `gate-per-ip-exploitability` has three holes, all confirmed against the code during the docs-refresh review:

1. **Shodan per-IP fields are still public.** `_node_out_kwargs` always includes `vulns` (Shodan-flagged CVE IDs per IP), `open_ports`, `cpe`, `banner`, `os_info`, `isp`, `org`. An anonymous `GET /nodes` therefore still leaks a per-IP CVE list — the exact thing the gate exists to stop. This also contradicts `docs/data-policy.md`, which classifies per-IP Shodan data as gated.
2. **Reputation is public while the policy says gated.** The node detail always returns the `reputation` object, and `GET /nodes` accepts the `blocklisted`, `blocklist`, `abuse_min`, and `reported` filters anonymously. Per-IP abuse scores and blocklist membership are targeting-relevant and feed the (gated) risk flags.
3. **`/export` bypasses the gate.** `GET /api/v1/export` requires only `WEB_API_KEY`, which is embedded in the public dashboard bundle (`NEXT_PUBLIC_WEB_API_KEY`), so anyone can dump the full DB — including `has_exposed_rpc` and `vulns_json` — without a risk token.

## What Changes

- **BREAKING** (public API): the Shodan-sourced fields `open_ports`, `vulns`, `cpe`, `banner`, `os_info`, `isp`, `org` are omitted from `GET /api/v1/nodes` and `/nodes/{id}` unless the request carries a risk token — same `is_risk_token` + `exclude_unset` mechanism as the exploitability gate. `tags` and `hostname` stay public: they drive the public Tor signal (TOR pill, `tor` filter, `tor_count`), which is already an aggregate.
- **BREAKING** (public API): the `reputation` object on `GET /api/v1/nodes/{id}` is gated behind the risk token, and the `blocklisted`, `blocklist`, `abuse_min`, `reported` filters on `GET /api/v1/nodes` return 401 without one (same loud-failure convention as the other gated params).
- **BREAKING** (operator API): `GET /api/v1/export` requires a risk token; `WEB_API_KEY` alone no longer exports. `POST /api/v1/import` is unchanged (write-only, no data leak; operator endpoint).
- Frontend: the drawer hides the open-ports card and the reputation card in public mode (field-absence detection, same pattern as the CVES column); no other UI changes.
- Docs: `docs/data-policy.md` claims become true; `docs/bitcoin-scanner.md` API table updated for the newly gated fields/filters/export.

## Capabilities

### New Capabilities

(none)

### Modified Capabilities

- `web-api`: extend the gated-fields requirement to the Shodan enrichment fields; gate `reputation` on node detail; gate `GET /api/v1/export` behind a risk token.
- `node-list-filtering`: the blocklist-membership and AbuseIPDB reputation filters become gated parameters (401 without a risk token).

## Impact

- `src/web/routers/nodes.py`: `_node_out_kwargs` splits into public/gated kwargs; detail endpoint gates `reputation`; filter gate list extended.
- `src/web/routers/data.py`: `/export` requires `is_risk_token`.
- Frontend: `NodeDetailDrawer` ports/reputation cards conditional on field presence.
- Tests: regression coverage for public vs token on every new gate; export 401/200.
- Docs: `docs/bitcoin-scanner.md` table; `docs/API.md` gated list.
