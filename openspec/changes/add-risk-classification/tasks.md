## 1. Phase 0 — Scoring core (backend)

- [ ] 1.1 `src/risk/` module: flag computation from Node fields + `ip_reputation` (deterministic `high` confidence: `high_risk_jurisdiction`, `blocklisted`, `tor`; heuristic `medium`: `abuse_reported`), additive capped score with env-tunable weights, jurisdiction list from `RISK_ACCESS_TOKENS`-independent `RISK_JURISDICTION_LIST` (default OFAC set)
- [ ] 1.2 Gating: `RISK_ACCESS_TOKENS` env list parsed in `web/auth.py`; helper to tell whether the presented `X-API-Key` unlocks risk data
- [ ] 1.3 Nodes API: gated `risk_flags`/`risk_score`/`risk_details`/`risk_updated_at` in list (bulk, mirroring `cve_count`) and detail responses; gated `risk_flag` + `risk_min` filters (401 without token)
- [ ] 1.4 Backend tests: clean/jurisdiction/blocklist/abuse cases, score cap and weight env override, gating presence/absence, bulk query count, 401 on gated filters without token

## 2. Phase 0 — Gated dashboard (frontend)

- [ ] 2.1 Token entry (command palette or settings), validated against the API, stored in sessionStorage only
- [ ] 2.2 Explorer: risk badges (flag + confidence + score) and risk filter rendered only in gated mode; "informational purposes only" disclaimer; public view pixel-identical to today
- [ ] 2.3 Frontend tests: public/gated/invalid-token render cases, token not persisted when invalid

## 3. Phase 1 — abuse.ch feeds

- [ ] 3.1 Feodo Tracker + ThreatFox blocklist sources in `blocklists.py` (refresh/cache, attribution); URLhaus evaluated and either wired with an IP-shaped export or documented as dropped
- [ ] 3.2 Tests: refresh parsing, hit lands in `blocklists_json`, flags/score pick up the new sources

## 4. Phase 2 — Own data sources evaluation

- [ ] 4.1 Inventory what peer-observer (our node) and the crawler add beyond existing signals; wire what adds value, document what is dropped

## 5. Analysis task (no code)

- [ ] 5.1 Feasibility of tx↔node linkage (OFAC SDN wallets, mixers, dark markets): written assessment in docs — feasible / infeasible / conditional, with reasoning
