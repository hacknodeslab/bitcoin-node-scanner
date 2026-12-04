## Context

The docs describe a 2024-2025 tool: Shodan search → analyzer → JSON reports. Since then the project gained the DB layer, FastAPI + dashboard, enrichment (geo/reputation), evidence-based classification (PR #36), the per-IP exploitability gate (PR #37), Bitcoin Core advisories as a source, and automated ingestion on the CT. The funding review flagged the absence of a disclosure policy and of license-aware data handling, and challenged quantitative claims that lack a reproducible source. The data is now defensible (reclassify + advisory-backed links applied in prod), which makes this the right moment to write the docs.

Constraints: docs-only — no code or spec-level behavior changes. Claims must survive a technical evaluator: every number cites a reproducible query or script, with its date. No claim about onion coverage without measuring it first.

## Goals / Non-Goals

**Goals:**
- `SECURITY.md`: disclosure policy that matches what the API actually does (per-IP exploitability gated, aggregates public).
- `docs/data-policy.md`: per-source license/ToS constraints and the publish/gate/never-publish decision for each data class.
- `docs/METHODOLOGY.md`: current sources, coverage, evidence-based rules, measured biases, limitations.
- `README.md` + `docs/INSTALLATION.md` + `docs/API.md` describe today's system.
- Onion share measured from the live bitnodes API and cited with date + method.

**Non-Goals:**
- No code changes, no spec changes, no dashboard copy changes.
- No translation; docs stay in English (project convention).
- No DeepWiki action — it re-indexes from the repo on its own.

## Decisions

1. **Disclosure policy as `SECURITY.md`** (GitHub renders it in the repo sidebar) rather than buried in docs/. Contents: scope (what we measure and how — passive enrichment vs the crawler's active P2P handshakes), what is public (aggregates), what is gated (per-IP exploitability, behind `RISK_ACCESS_TOKENS`, granted for research/operator use), what we never publish, operator opt-out and contact, no-dual-use stance. Alternative considered: a docs/ page — rejected, `SECURITY.md` is the conventional location evaluators look for.

2. **Data policy per source, one table + notes.** Rows: Shodan (ToS: derived metrics OK, per-IP redistribution restricted → we gate/aggregate), MaxMind GeoLite2 (CC BY-SA 4.0 → attribution, no DB redistribution), NVD (public domain), bitcoincore.org advisories (site content, MIT-ish; we store advisory text summaries), blocklists (abuse.ch CC0 / Spamhaus terms), our own crawler snapshots (ours — publishable aggregates; per-IP lists gated by policy, not license). Each row states: what we store, what we publish, constraint. This makes the "open datasets" promise precise: aggregates open, per-IP gated.

3. **Methodology: claims carry a citation.** Structure: sources & collection cadence (timers), coverage (how the union of sources compares — measured from the DB: nodes by source tag, Shodan-only vs crawler-only overlap), evidence-based classification (JSON-RPC signature rule, UA-derived version, advisories primary), risk levels, biases and limitations. Every number links to a reproducible artifact: `scripts/freshness_report.py`, a SQL one-liner, or an openspec archived measurement (e.g. the backfill numbers in `archive/2026-12-03-automate-ingestion-pipeline/design.md`).

4. **Onion figure measured, not remembered.** Task 0 of the change: query the bitnodes public API (snapshots endpoint) and record reachable-onion share with date; cite it as "bitnodes, <date>". If the API is unreachable, the claim is dropped — the docs must not carry unverified figures.

5. **API.md: pivot to REST contract summary.** The Python API reference moves to a clearly-marked "legacy CLI/library" section (still valid for `src/` internals); the top becomes the `/api/v1` contract: endpoints, auth, gated surfaces, linking to `docs/bitcoin-scanner.md` for the full table.

6. **README as the front door.** Pipeline diagram (fetch → scan → import → reclassify → link → enrich → freshness), dashboard screenshot link, gated surfaces explained in one paragraph, pointers to METHODOLOGY/data-policy/SECURITY.

## Risks / Trade-offs

- [Docs assert numbers that drift as data updates] → every figure is dated and cites its query; where a live number exists (`/stats` freshness), link the endpoint instead of hardcoding.
- [Policy docs overpromise enforcement] → policies describe what the code enforces today (gate) plus process commitments (contact, opt-out), nothing more.
- [bitnodes API unreachable or schema change] → drop the onion claim entirely rather than cite an unverified number.

## Migration Plan

Single docs PR; no deployment impact (docs render from repo). Rollback: revert the PR.

## Open Questions

- Contact channel for disclosure/opt-out: reuse the GitHub repo (issues/discussions) or a dedicated address? Default: GitHub, noted in SECURITY.md; a different channel can be swapped in before merge.

## Measured Results

- **Onion share (task 1.1, measured 2026-12-03)**: bitnodes API (`/api/v1/snapshots/latest/`, redirects to btcnodes.io), snapshot timestamp 2026-12-03T22:17:50Z, 21844 reachable nodes. Method: classify each `nodes` key by address suffix (`.onion`, `.i2p`, `fc*`/`fd*` for CJDNS). Result: **onion 10842 (49.6%), I2P 4900 (22.4%), CJDNS 8, clearnet 6094 (27.9%)**. Confirms "~50% of reachable nodes are onion-only" and shows clearnet is ~28% of the reachable network.
