## Why

Production data is frozen: the last scan is 5+ months old, 0/8307 nodes are fresh, GeoLite2 DBs are 8+ months stale, and the alt-bitnodes crawler output has never been imported — because every step of the ingestion chain is manual. Nothing on the CT refreshes data on its own (no cron, no systemd timers). This makes the public dashboard a frozen snapshot, blocks the MaxMind-dependent risk flags, and is the single biggest credibility risk for research use and the funding application.

## What Changes

- Add a scheduled ingestion pipeline on the production CT that runs the existing chain unattended: fetch alt-bitnodes snapshot union → Shodan `--ips` scan → db-import → enrich-geo → db-link-cves → db-enrich-ips → freshness report.
- Add a separate weekly refresh for the GeoLite2 DBs (and NVD, which already self-refreshes lazily but gets a guaranteed weekly refresh so the catalog never silently ages out).
- Implement as systemd timers on the CT (consistent with the existing systemd-unit deployment), with a single orchestration script (`scripts/run_ingestion.sh`-style) so the whole chain can also be run manually for backfills.
- Shodan credit safety first: verify the real credit cost of the daily `--ips` host-lookup volume (~2.7k lookups/day from the crawler snapshot) before enabling the daily timer; fall back to a lower cadence or the OptimizedBitcoinScanner cache path if the cost is too high.
- Fail-safe behavior: each stage logs and continues/alerts on failure; a failed stage never leaves the DB half-updated (db-import and enrich stages already handle their own atomicity).
- The deploy pipeline keeps deploying code only; timers are host configuration managed like the existing services (documented setup, no secrets in the repo).

## Capabilities

### New Capabilities
- `ingestion-scheduler`: automated, timer-driven execution of the full data-ingestion chain on the production host, with cadence configuration, credit-budget guards, failure isolation, and freshness verification at the end of each run.

### Modified Capabilities
- (none — the pipeline composes existing capabilities: ip-list-scan, ip-enrichment, scanner-credit-safety, database-storage. No requirement changes to them.)

## Impact

- New orchestration script + systemd timer/service units under `scripts/systemd/` (host setup documented, applied manually on the CT like the existing services).
- `docs/` deployment documentation updated with the timer setup and the credit-budget decision.
- No API or dashboard changes; the existing `/stats` freshness block and `scripts/freshness_report.py` become the verification surface.
- Shodan credit consumption becomes recurring — needs a measured budget (see tasks: verification step before enabling the daily cadence).
