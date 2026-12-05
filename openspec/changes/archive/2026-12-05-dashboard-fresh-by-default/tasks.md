## 1. Fresh rule (backend)

- [x] 1.1 Move `stale_threshold_days()` out of `src/web/routers/stats.py` next to `fresh_hours()` in one shared module; stats and nodes read both from there
- [x] 1.2 `NodeRepository.fresh_condition(now)` and `stale_condition(now)` (explicit `IS NULL` handling for `last_reachable_at`); tests for the four node-freshness scenarios and fresh + stale = total
- [x] 1.3 Optional `fresh_at` on `count_all`, `count_by_risk_level`, `count_by_country`, `count_by_network`, `count_vulnerable`, `count_exposed`, `count_tor`, `count_ok`; `count_stale` redefined as the complement
- [x] 1.4 Test that `db-reclassify`, `db-link-cves`, `enrich-geo` and `db-enrich-ips` do not move `last_seen` (fresh count unchanged after each)

## 2. API

- [x] 2.1 `/stats?scope=fresh|all` (default `all`, 422 otherwise); response gains `scope` and `fresh_rule`; `period_stats` and `freshness` untouched
- [x] 2.2 `/nodes?fresh=true` (422 for other values), combined by AND, `X-Total-Count` scoped; document the 422 in the route responses
- [x] 2.3 API tests: default scope all, fresh scope counts, invalid scope, `fresh=true` with `network=onion`, `fresh=false` rejected

## 3. Dashboard

- [x] 3.1 `types.ts` (`scope`, `fresh_rule`) and `useStats({scope})` with the scope in the SWR key
- [x] 3.2 `query-grammar.ts`: `fresh=` key (`true` default, `all`/`false` → all, warning otherwise); `fresh=true` sent to `/nodes` in fresh scope
- [x] 3.3 `Explorer` derives the scope from the applied query and passes it to `StatsStrip` and `NodeTable`
- [x] 3.4 `StatsStrip`: FRESH/TOTAL label, STALE tile as a toggle (sets or removes `fresh=all`), footer with the scope and the rule from `fresh_rule`
- [x] 3.5 Frontend tests: default requests carry `scope=fresh`/`fresh=true`, `fresh=all` drops them, tile labels, STALE toggle, footer text, grammar warning

## 4. Keep Shodan-only nodes current

- [x] 4.1 `combined.known_rechecks` / `shodan_rechecks`: known clearnet Shodan nodes not looked up in `SHODAN_RECHECK_DAYS`, one per IP, after the peer candidates; count in the `fetch peers` summary
- [x] 4.2 Test: never-checked first, one entry per IP, recent checks, no-banner, overlay and peer-candidate IPs left out
- [x] 4.3 `enrich-geo` writes with `last_seen` pinned (test fails on the old code)

## 5. Docs and verification

- [x] 5.1 `docs/peer-sources.md` (fresh rule), `METHODOLOGY.md` (headline numbers are fresh-only), `docs/API.md` (`scope`, `fresh`), `CLAUDE.md` filter list
- [x] 5.2 Full Python and frontend suites green; run the app locally against a copy of the DB and check FRESH + STALE = TOTAL and the toggle
