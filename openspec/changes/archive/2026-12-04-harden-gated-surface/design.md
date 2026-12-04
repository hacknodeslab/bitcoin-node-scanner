## Context

`gate-per-ip-exploitability` (archived 2026-12-03) established the gate mechanism: `is_risk_token(x_api_key)` + Optional fields + `response_model_exclude_unset=True`, and 401 for gated query params. The docs-refresh review then confirmed three remaining leaks against `docs/data-policy.md`'s store/publish/gate matrix (CodeRabbit findings, verified in code):

- `nodes.py` `_node_out_kwargs` unconditionally returns Shodan-sourced fields (`open_ports`, `vulns`, `cpe`, `banner`, `os_info`, `isp`, `org`); `vulns` is a per-IP CVE-ID list — a hole in the gate's core promise.
- Node detail always builds `reputation`; the four reputation filters are anonymous; data-policy says per-IP reputation is gated.
- `data.py` `/export` is `WEB_API_KEY`-only; the key is public in the dashboard bundle, so the full DB (incl. `has_exposed_rpc`, `vulns_json`) is downloadable by anyone.

Constraints: keep the mechanism identical (no new auth); keep `tags`/`hostname` public because the Tor signal is already a public aggregate (`tor` filter, `tor_count`, TOR pill) and gating them would degrade the public dashboard for no secrecy gain; operator workflows (`db-export` parity) keep working for risk-token holders.

## Goals / Non-Goals

**Goals:**
- Anonymous responses carry no per-IP Shodan host fingerprint (ports, CVE IDs, CPEs, banner, OS/ISP/org).
- Anonymous callers cannot filter by per-IP reputation nor read the reputation object.
- Full-DB export requires a risk token.
- Policy docs and code agree.

**Non-Goals:**
- No changes to what's computed (risk flags, classification), only what's exposed.
- No gate on `/import` (write-only; no leak) or on `tags`/`hostname` (public Tor signal).
- No CLI changes (`db-export`/`db-import` CLI parity is unaffected — the gate is API-side).

## Decisions

1. **Same mechanism, wider field set.** Split `_node_out_kwargs` into a public base plus a `gated_shodan` dict (`open_ports`, `vulns`, `cpe`, `banner`, `os_info`, `isp`, `org`) applied only when `is_risk_token` passes. Alternative considered: gate `vulns` only — rejected, it leaves the host fingerprint (ports/CPE/banner) public and contradicts the data-policy matrix.

2. **`tags` and `hostname` stay public.** They are the Tor signal, already public via `tor` filter and `tor_count`. Documented as a deliberate exception in data-policy.

3. **Reputation gated everywhere per-IP.** Detail's `reputation` joins the gated kwargs; the four filters join the 401 gated-param list. Aggregate reputation counts in `/stats` stay public. This resolves the deferred decision from gate-per-ip-exploitability's design ("reputation gating deferred to docs-refresh"): reputation is targeting-relevant, so gate it.

4. **`/export` risk-token; `/import` unchanged.** Export is a read of everything and must match the strictest field gate; import writes data and leaks nothing, so it keeps `WEB_API_KEY` + CSRF. CLI `db-export` is unaffected (operator-side, no HTTP).

5. **Frontend by field presence.** The drawer renders the ports card and reputation card only when the fields exist — same pattern as the risk pill, no new config.

## Risks / Trade-offs

- [Breaking change for anonymous consumers expecting `open_ports`/`vulns`/etc.] → documented in PR + docs; the dashboard is updated in the same change.
- [Operator automation calling `/export` with only `WEB_API_KEY`] → operators hold a risk token already (`RISK_ACCESS_TOKENS` is configured on the CT); noted in the PR body.
- [Public dashboard loses ports/reputation cards] → accepted; that data was only ever shown to anonymous users by mistake relative to the policy.

## Migration Plan

1. Backend gates + tests, frontend conditional cards, docs updates — one PR.
2. Deploy (code-only, auto). `RISK_ACCESS_TOKENS` is already set on the CT, so operator access is unaffected.
3. Verify on the CT: anonymous `/nodes` lacks the Shodan fields and 401s the reputation filters; token returns everything; `/export` 401 without token.

## Open Questions

- None.
