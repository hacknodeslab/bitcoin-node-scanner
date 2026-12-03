## Context

The production CT (`pesquisa`, LXC on `frodo`) hosts the API + dashboard but **never ingests anything**: the DB is refreshed only when someone manually copies a local DB or runs individual commands. The ingestion chain exists already — `python -m src.peers.fetch alt-bitnodes` → `python -m src.scanner --ips` → `db-import` → `python -m src.db.cli enrich-geo` → `db-link-cves` → `db-enrich-ips` — but every link is manual. Only two systemd units exist (backend + frontend); no timers. Result: last scan 5+ months old, 0% fresh nodes, GeoLite2 8+ months stale, the alt-bitnodes crawler output never imported, and the MaxMind-dependent risk flags inert in prod.

Constraints: Shodan credits are a scarce budget (scanner-credit-safety spec); the CT runs SQLite; deploys are code-only via GitHub Actions (host config applied manually); the chain must not leak node IPs to third parties (blocklists match locally — unchanged).

## Goals / Non-Goals

**Goals:**
- Unattended daily run of the full chain on the CT, with per-stage failure isolation and a freshness verification at the end.
- Weekly GeoLite2 download + re-run of `enrich-geo`, and a guaranteed weekly NVD catalog refresh (it already self-refreshes lazily on API reads; the timer removes the dependency on traffic).
- A measured Shodan credit budget before the daily cadence is enabled, with a documented fallback.
- Everything also runnable manually (backfill / catch-up after outages).
- Host setup documented so it can be re-applied or reproduced on another host.

**Non-Goals:**
- Changing what the scanner fetches or how enrichment works (no requirement changes to ip-list-scan / ip-enrichment).
- peer-observer ingestion (separate future change).
- PostgreSQL migration, dashboard changes, API changes.
- CI-driven scheduling (timers run on the CT, not in GitHub Actions — the Shodan key and DB live there).

## Decisions

1. **One Python orchestrator, `scripts/run_ingestion.py`.** Each stage is a subprocess of the existing CLIs; failures are captured per stage (log, continue to the next stage when safe, non-zero exit if any required stage failed), and the run ends by writing a freshness report (`--json`) to `output/logs/ingestion-<ts>.json`. Python over bash because it is unit-testable, consistent with the other `scripts/*.py`, and gives structured logging. Stages (in order): `peers.fetch alt-bitnodes` → `scanner --ips` (source-tag `alt-bitnodes`) → `db-import` → `db-link-cves` → `enrich-geo` → `db-enrich-ips` → `freshness_report`. A `--full`/backfill flag runs the same chain with no shortcuts for the initial catch-up.
2. **systemd timers, not cron.** Two timer+service pairs under `scripts/systemd/`: `bitcoin-scanner-ingest.timer` (daily) and `bitcoin-scanner-geoip.timer` (weekly: `download_geoip_dbs.sh` + `enrich-geo`). NVD gets a weekly refresh in the ingest unit (the CLI path already refreshes lazily; the timer is a guarantee). Matches the existing systemd deployment style and keeps scheduling on the host where the secrets and DB live. Each service runs as `deploy`, `WorkingDirectory` = repo, with `flock` around the run so a slow scan never overlaps the next timer fire.
3. **Credit-budget guard before cadence is enabled.** Task 0: measure the real cost of one full run (lookup count × credits) with `--check-credits` before/after a manual backfill, and record the number in the docs. The orchestrator accepts `INGESTION_MAX_IPS` (truncate the snapshot list) and the timer ships **disabled**; it is enabled only after the measured budget is known. If the daily cost is too high, fall back to a lower cadence (e.g. weekly) or route the `--ips` scan through the OptimizedBitcoinScanner cache path (scanner-credit-safety conventions) — the decision and its evidence live in the change docs.
4. **DB safety on SQLite.** `db-import` runs inside the existing single-writer path; before each import the orchestrator copies `bitcoin_scanner.db` to `backups/` (existing directory convention) so a bad run can be rolled back. Web API reads continue during ingestion (short write transactions).
5. **Code ships via the normal PR/deploy flow; timers are enabled manually on the CT.** The deploy pipeline stays code-only — no new secrets or host changes in CI. Enabling timers = `systemctl enable --now`, documented in `docs/`.

## Risks / Trade-offs

- [Shodan credit drain from ~2.7k lookups/day] → Task 0 measures the real cost; timer ships disabled; cadence/cap fallback documented; `INGESTION_MAX_IPS` caps volume; credit_tracker numbers are part of the run log.
- [A stage fails mid-run and leaves partial data] → Per-stage isolation: a failed stage logs and the run continues only where safe (e.g. `db-enrich-ips` can run even if the scan produced nothing new); pre-import DB backup enables rollback; the final freshness JSON makes a stale run visible in the next report.
- [Long scan overlaps the next timer fire] → `flock` on a lock file; a busy run skips rather than stacks.
- [SQLite writer contention with the web API] → Imports/enrichment use short transactions already; ingestion runs at off-peak hours (timer `OnCalendar` set to early morning); worst case is a brief `database is locked` retry, which the API already tolerates.
- [Timer units drift from repo docs] → The units ship in `scripts/systemd/` like the existing services, with the same documented manual-apply step.

## Migration Plan

1. Merge the orchestrator + units + docs via the normal PR → auto-deploy (code only).
2. On the CT: run `scripts/run_ingestion.py --full` manually as the first backfill; watch the log and the freshness JSON.
3. Verify `scripts/freshness_report.py` shows fresh scan/nodes/geo, and `/api/v1/stats.freshness` matches.
4. Record the measured Shodan credit cost of the backfill; choose daily vs weekly cadence; enable `bitcoin-scanner-ingest.timer` and `bitcoin-scanner-geoip.timer`.
5. Rollback: `systemctl stop` the timers — the DB keeps whatever the last successful import wrote; restore `backups/` copy only if a bad import is suspected.

## Measured Results (backfill 2026-12-03, CT `pesquisa`)

- Full backfill run: 6426 unique IPs fetched (4226 IPv4 + 2200 IPv6, 6513 host:port), scan 3495 nodes `completed`, DB total 8307 → 10593, fresh <7d 10221/10593.
- Shodan credits (`--check-credits` after the run): **0 query credits, 0 scan credits used; 100/100 remaining**. Confirms host lookups via `--ips` are credit-free on this plan — the per-day volume is not credit-bound, only time-bound (~2.3 h for ~6.5k host:port at the throttled rate).
- **Cadence decision: daily** ingest timer enabled (04:17 UTC), weekly geoip timer enabled (Sunday 05:23 UTC). No `INGESTION_MAX_IPS` cap needed.
- Geo enrichment ran with March 2026 MMDBs (10587 updated, 6 no match); DB freshness is handled by the weekly geoip timer.
- AbuseIPDB stage reported `unavailable` (no key/quota) — blocklists still applied; tracked as a follow-up, not a blocker.

## Open Questions

- ~~Exact Shodan credit cost of a full `--ips` run~~ — resolved: 0 credits (see Measured Results).
- ~~Whether the weekly GeoLite2 download needs a `MAXMIND_LICENSE_KEY` in the CT `.env`~~ — resolved: the key is present; manual `download_geoip_dbs.sh` + `enrich-geo` on 2026-12-03 refreshed all three DBs (10588/10593 nodes updated, 5 no match).
