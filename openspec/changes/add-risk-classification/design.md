## Context

The scanner already produces the infrastructure signals this change classifies: MaxMind jurisdiction (`geo_country_code`), the Tor signal (`tags`/`hostname` `.onion`), AbuseIPDB reputation + public blocklists (`ip_reputation`), and the analyzer's version-based `risk_level`. GitHub issue #10 wants a risk-intelligence layer on top; the feasible subset is infra-signal classification, demonstrated to support a **grant application**. The output is legally delicate, so it is token-gated for selected users. L402 monetization (`l402-payment-flow`) is the fallback if the grant does not happen and stays out of this change.

## Goals / Non-Goals

**Goals:** per-node `risk_flags` + `risk_score` from existing signals with confidence levels; configurable jurisdiction list; abuse.ch feeds as new blocklist sources; gated API + dashboard exposure; honest compliance posture.

**Non-Goals:** anything on-chain (OFAC SDN wallets, mixers, dark markets); accusatory categories; L402 wiring; enterprise tiers; alerting/webhooks; persistence of scores unless profiling forces it.

## Decisions

**1. Compute at read time, deterministic core.** Phase 0 computes flags/score at request time from columns and reputation rows we already store — no migration, no staleness. If profiling later shows pain, a cached column with the same computation is a drop-in replacement.

**2. Flags are deterministic or explicitly heuristic.** Two confidence tiers: `high` for deterministic flags (jurisdiction membership, blocklist presence, tor signal from tags/`.onion`), `medium` for heuristic ones (AbuseIPDB score thresholds). No flag may assert criminal association — the vocabulary is infra-descriptive (`high_risk_jurisdiction`, `tor`, `reputation_flagged`, `blocklisted`, `abuse_reported`), never accusatory ("dark market", "mixer", "illicit").

**3. Scoring is additive and capped, weights env-tunable.** Sketch: `blocklisted` 40 + `high_risk_jurisdiction` 25 + `abuse_reported` scaled from the AbuseIPDB confidence score (0–25) + `tor` 5, capped at 100. Weights are env vars so the grant demo can be tuned without code changes. `tor` gets a deliberately small weight — it is a privacy tool, not a risk indicator on its own.

**4. Jurisdiction list is configuration, not code.** `RISK_JURISDICTION_LIST` (comma-separated ISO codes, default = OFAC-embargoed set). The flag text says *jurisdiction*, never "sanctioned entity" — a node in an embargoed country is not itself sanctioned.

**5. Gating reuses `X-API-Key` with a separate token set.** `RISK_ACCESS_TOKENS` (comma-separated). The web API already authenticates via `X-API-Key`; risk fields are included in nodes responses only when the presented key belongs to `RISK_ACCESS_TOKENS`. `WEB_API_KEY` keeps gating the API generally. No new auth mechanism; tokens are static and revocable by env change. L402 remains the documented fallback monetization, not built here.

**6. abuse.ch feeds join the existing blocklist pipeline.** Feodo Tracker (botnet C2 IPs) and ThreatFox (C2 IOCs) normalize into `blocklists.py`-style refresh/cache entries. URLhaus is URL-shaped, not IP-shaped — included only if an IP-compatible export exists, otherwise dropped during implementation with a note. Feeds land in `ip_reputation.blocklists_json`, so existing flags/score pick them up for free.

**7. peer-observer and the own crawler are evaluated as inputs, not assumed.** Phase 2 inventories what signal they add beyond our own fields (e.g. Tor relay metadata from our peer-observer node, fresher snapshots from the crawler). Anything that does not add signal is dropped with a note.

**8. Dashboard gated mode.** The dashboard stays public without risk UI. Selected users enter the risk token (command palette / settings); the frontend then sends it as `X-API-Key` for risk fields and renders badges + the risk filter. Token lives in sessionStorage, never in the bundle.

## Risks / Trade-offs

- [False-positive accusation] → mitigated by vocabulary, confidence levels, small `tor` weight, and gating; plus "informational purposes only" disclaimer in UI and API metadata.
- [Jurisdiction flag misread as sanctions allegation] → flag text and docs explicitly frame it as geography, not entity designation.
- [Feed attribution/ToS] → abuse.ch requires attribution; added to the docs and the UI footer where feeds surface.
- [GDPR] → classification over stored IPs needs a privacy review before any widening of exposure; the token gate keeps it contained meanwhile.
- [Static token leak] → revocable via env; tokens are only for selected users, and L402 is the fallback if broader pay-per-access is wanted.

## Migration Plan

Phase 0 (scoring + gated API/UI) → Phase 1 (abuse.ch feeds) → Phase 2 (own sources evaluation). Each phase deploys independently; rollback is per-phase (env flags off). Rollback of the whole change: unset `RISK_ACCESS_TOKENS` — risk surface disappears.

## Open Questions

- Exact weight values after tuning against the real node set (grant demo should show a few dozen interesting nodes, not noise).
- Does the abuse.ch IP-shaped export cover URLhaus, or is it dropped?