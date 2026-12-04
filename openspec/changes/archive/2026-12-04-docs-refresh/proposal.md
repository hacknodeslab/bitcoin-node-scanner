## Why

The docs lag a year of product change: `docs/METHODOLOGY.md` (the file a researcher reads first) predates the database, dashboard, enrichment, risk classification, advisories source, and the ingestion pipeline; `docs/API.md` documents the pre-REST Python API only; `docs/INSTALLATION.md` and `README.md` are stale; and there is no `SECURITY.md`. Meanwhile the project is heading into a funding application, and the review raised three documentation-level blockers: no responsible-disclosure policy, no data policy covering source licenses (Shodan ToS; the MaxMind GeoLite2 EULA, which incorporates CC BY-SA 4.0; redistribution of per-IP data is restricted), and methodology claims that are not backed by the current pipeline (e.g. the onion share of reachable nodes). With the data-quality fixes now deployed, the docs can finally describe defensible numbers.

## What Changes

- New `SECURITY.md`: responsible-disclosure policy — what we collect (passive/enrichment vs active P2P crawler measurement), what we never publish (per-IP exploitability without a risk token), how operators can opt out or report, coordination expectations.
- New `docs/data-policy.md`: per-source data policy — what each source contributes, its license/ToS constraint on redistribution (Shodan ToS, the MaxMind GeoLite2 EULA incorporating CC BY-SA 4.0, NVD, bitcoincore.org advisories, blocklists, our own crawler), what is published (aggregates) vs gated (per-IP exploitability) vs never published.
- Rewrite `docs/METHODOLOGY.md`: current data sources and coverage (Shodan, alt-bitnodes crawler snapshots, peer-observer, NVD + Bitcoin Core advisories, MaxMind, blocklists), the evidence-based classification rules (JSON-RPC signature, Core version from user-agent, advisories as primary source), known biases (Shodan coverage vs crawler union — measured, not asserted), and limitations. Every quantitative claim must cite a reproducible query/script.
- Verify the Tor/onion share of reachable nodes against the live bitnodes API before citing it anywhere; publish the figure with its source and date.
- Refresh `README.md` (architecture, pipeline, dashboard, gated surfaces) and `docs/INSTALLATION.md` (current setup, env vars incl. `RISK_ACCESS_TOKENS`, timers).
- `docs/API.md`: replace the stale Python-API reference with the current REST contract summary (linking to the gated-fields contract in `docs/bitcoin-scanner.md`), keeping any still-valid Python reference clearly marked.

## Capabilities

### New Capabilities

- `documentation`: required project documentation artifacts — disclosure policy, data policy, current methodology/install/API docs, and sourced-figures discipline.

### Modified Capabilities

(none)

## Impact

- Docs only: `README.md`, `SECURITY.md` (new), `docs/{METHODOLOGY,API,INSTALLATION}.md`, `docs/data-policy.md` (new).
- External: DeepWiki re-indexes from the repo, so it picks the refresh up automatically.
- No code, API, or schema changes; no new dependencies.
