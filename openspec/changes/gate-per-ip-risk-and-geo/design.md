## Context

Gating today happens in `src/web/routers/nodes.py`: `is_risk_token(x_api_key)`
decides `risk_unlocked`; `_node_out_kwargs` leaves the exploitability, risk
and Shodan fields unset unless unlocked, and responses use
`response_model_exclude_unset=True`, so gated fields are omitted, not null.
`gated_params` returns 401 for gated filters. `WEB_API_KEY` ships in the
public frontend bundle, so it is not a protection: only `RISK_ACCESS_TOKENS`
is.

Still public per IP: `risk_level` (filter and sort too), `is_vulnerable`,
`is_dev_version`, Shodan `country_code`/`country_name`/`city`, MaxMind
`geo_country_*`/`subdivision`/`asn`/`asn_name`, `latitude`/`longitude`, plus
the whole `/nodes/{id}/geo` endpoint.

## Goals / Non-Goals

**Goals:** no anonymous request can list nodes by exploitability or get a
node's precise location; the code matches `docs/data-policy.md`; the public
dashboard still works without a token.

**Non-Goals:** gating `version`, `user_agent`, `network`, `port`,
`last_reachable_at`, `tags`, `hostname` (crawler-equivalent data, published
per node by bitnodes-style crawlers); replacing `WEB_API_KEY`; changing
aggregates.

## Decisions

### D1. Gate `risk_level` and `is_vulnerable`; keep `is_dev_version` public
`risk_level` and `is_vulnerable` are the per-IP summary of exploitability, so
they join the gated group, and `risk_level` leaves the public filters and
sort keys. `is_vulnerable` becomes `Optional[bool]` so it can be omitted.
`is_dev_version` stays public: it is a pure function of the public
user-agent and says nothing about CVEs.

Residual risk, accepted: version strings are public and the CVE catalog with
affected ranges is public, so a determined party can recompute exposure. The
gate removes the ready-made list and the one-query filter, which is what the
policy promises; it does not claim more.

### D2. Location: country and ASN public, precise location gated
Public per IP: `country_code`, `country_name`, `geo_country_code`,
`geo_country_name`, `asn`, `asn_name` — coarse, needed for the explorer's
country filter, and what public crawlers publish. Gated: `city`,
`subdivision`, `latitude`, `longitude` — many nodes run at home, so these
locate a person more than a server. The same split applies to
`/nodes/{id}/geo`.

Alternative: gate all geo per IP (what the policy table literally says
today). Rejected: it breaks the country filter for no real gain; the policy
text is updated to the finer split instead.

### D3. One gate, one place
Extend the existing `include_exploitability` path in `_node_out_kwargs`
rather than adding a second mechanism, and add `risk_level` (filter) and
`sort_by=risk_level` to `gated_params`. A table-driven test lists every
`NodeOut` / `NodeDetailOut` / `NodeGeoOut` field as public or gated, so a new
field that is not classified fails CI.

### D4. Dashboard degrades explicitly
Without a token the RISK column is hidden (not shown as "—" on every row),
the CVE pill is not rendered, the drawer shows country and ASN but no
locality or coordinates, and the `risk=` query key / palette command return
the same "requires a risk access token" message the API gives. With a token
everything renders as today.

## Risks / Trade-offs

- External consumers relying on public `risk_level` break → CHANGELOG entry
  under BREAKING; the data was never meant to be public.
- Cached responses at the Cloudflare edge could keep old payloads → the API
  responses are not cached today; verify `cf-cache-status` after deploy.

## Migration Plan

Ship backend and frontend in one PR (the frontend must tolerate the missing
fields before the backend drops them; making the types optional first and
rendering conditionally covers both orders). After deploy, verify on
production with an anonymous request that none of the gated fields appear
and that `?risk_level=HIGH` returns 401. Rollback: revert the PR.
