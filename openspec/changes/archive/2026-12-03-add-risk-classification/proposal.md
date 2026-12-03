## Why

GitHub issue #10 asks for a "premium risk intelligence layer" (OFAC, dark markets, illicit activity). Analysis shows the issue conflates **chain signals** (wallets, mixers, dark markets — invisible to an IP-level node scanner) with **infrastructure signals** the scanner already produces (geo/jurisdiction, Tor signal, AbuseIPDB reputation, blocklists). The infra-signal subset is feasible now with data we already have or can add cheaply; the chain-signal subset needs a different discipline (and budgets like Chainalysis's) and stays out of scope.

The goal is **to demonstrate the analysis layer to support a grant application** for this development. If the grant does not materialize, L402 pay-per-access (see `l402-payment-flow`) is the documented fallback monetization path. Because risk flags over named node operators are legally delicate, the risk output is **gated behind a token for selected users**, never public.

## What Changes

- **Phase 0 (MVP) — composite scoring from existing signals**: per-node `risk_flags` (e.g. `high_risk_jurisdiction`, `tor`, `reputation_flagged`, `blocklisted`) and a `risk_score` 0-100 computed from MaxMind jurisdiction, the Tor signal, AbuseIPDB score and blocklist hits, each flag carrying a **confidence level**. Jurisdiction list is configurable (OFAC-embargoed / FATF grey-list style set, env-driven).
- **Phase 1 — abuse.ch feeds**: Feodo Tracker, URLhaus and ThreatFox as new blocklist sources in the enrichment pipeline, extending the existing `blocklists.py` pattern (same refresh/cache cadence).
- **Phase 2 — own data sources**: peer-observer (Tor monitoring; we run a node) and pesquisa.hacknodes.xyz (our own bitnodes crawler) as additional intelligence inputs where they offer signal beyond what we already collect.
- **Gated access**: risk fields and the risk UI are visible only to callers presenting a token from `RISK_ACCESS_TOKENS` (separate from `WEB_API_KEY`). L402 gating is a documented fallback if the grant path fails — not part of this change.
- **Explicitly out of scope, with a TODO**: on-chain association (OFAC SDN wallets, mixer/CoinJoin detection, dark-market attribution) — one analysis task examines whether tx↔node linkage is feasible in the future.
- **Compliance posture**: "for informational purposes only" disclaimers; no accusatory categories (no dark-market/mixer labels anywhere); every non-deterministic flag carries a confidence level.

## Capabilities

### New Capabilities
- `risk-classification`: composite risk flags + score from infrastructure signals, confidence levels per flag, configurable jurisdiction list, and gated exposure of the risk output.

### Modified Capabilities
- `web-api`: nodes responses gain gated risk fields (`risk_flags`, `risk_score`, `risk_details`, `risk_updated_at`); token-based authorization for the risk surface.
- `ip-enrichment`: abuse.ch feeds (Feodo Tracker, URLhaus, ThreatFox) added as blocklist sources with the same refresh/cache mechanics.
- `node-list-filtering`: gated filters by risk flag and minimum risk score.
- `dashboard-explorer-view`: risk badges and risk filter UI, rendered only in gated mode.

## Impact

- **Backend**: new `src/risk/` scoring module; nodes router risk fields under token gate; new env vars (`RISK_JURISDICTION_LIST`, `RISK_ACCESS_TOKENS`, feed toggles); enrichment pipeline gains abuse.ch feeds.
- **Frontend**: gated risk badges + filter in the explorer view.
- **Data**: phase 0 computes risk at read time from existing columns (no schema migration); persistence/caching is a design decision if profiling demands it.
- **External dependencies**: abuse.ch feeds (free, attribution-required), peer-observer node, own crawler — all read-only pulls.
- **Legal**: disclaimer copy; no accusatory flag categories; GDPR review for IP storage + classification before any public expansion.
