## 1. Orchestrator

- [ ] 1.1 Create `scripts/run_ingestion.py`: stage runner that executes the chain (peers.fetch alt-bitnodes → scanner --ips with source-tag alt-bitnodes → db-import → db-link-cves → enrich-geo → db-enrich-ips → freshness report) as subprocesses of the existing CLIs, with structured logging to `output/logs/ingestion-<ts>.log`
- [ ] 1.2 Per-stage failure isolation: a failed stage is logged, the run continues where safe, and the process exits non-zero if any required stage failed
- [ ] 1.3 Volume cap: `INGESTION_MAX_IPS` truncates the snapshot union before the scan stage; pre-import backup copies `bitcoin_scanner.db` to `backups/`; `--full` flag for backfills
- [ ] 1.4 Run lock via `flock` (or an equivalent lock file) so overlapping timer fires skip instead of stack
- [ ] 1.5 End-of-run freshness report written as JSON to `output/logs/` using the shared `src/db/freshness.py` collector
- [ ] 1.6 Regression tests: stage sequencing, failure isolation/exit codes, volume cap, lock behavior (mocked subprocesses), freshness JSON output

## 2. systemd timers

- [ ] 2.1 `bitcoin-scanner-ingest.service` + `.timer` (daily, off-peak OnCalendar) under `scripts/systemd/`, running the orchestrator as `deploy` with WorkingDirectory set to the repo
- [ ] 2.2 `bitcoin-scanner-geoip.service` + `.timer` (weekly): `scripts/download_geoip_dbs.sh` then `python -m src.db.cli enrich-geo`; includes the guaranteed weekly NVD catalog refresh via the existing CLI path
- [ ] 2.3 Both timers ship disabled; documentation in `docs/` for applying/enabling them on the CT (same pattern as the existing service units)

## 3. Credit budget and cadence (on the CT)

- [ ] 3.1 Run `scripts/run_ingestion.py --full` manually as the first backfill; record Shodan credits consumed (credit tracker before/after) in the change docs
- [ ] 3.2 Choose cadence from the measured budget (daily vs weekly vs capped volume via `INGESTION_MAX_IPS`); document the decision
- [ ] 3.3 Enable `bitcoin-scanner-ingest.timer` and `bitcoin-scanner-geoip.timer`; verify the next timer run produces a fresh scan, `db-link-cves` links, geo coverage, and enrichment

## 4. Verification

- [ ] 4.1 `scripts/freshness_report.py` shows a fresh scan, fresh nodes (>0% seen <7d), and young GeoIP DB mtimes after the backfill
- [ ] 4.2 `GET /api/v1/stats.freshness` reflects the same numbers in production (verified via the public API after deploy)
- [ ] 4.3 Full backend test suite passes (`python -m pytest tests/`); AGENTS.md updated with the new script and timer notes
