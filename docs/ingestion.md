# Scheduled ingestion (openspec automate-ingestion-pipeline)

The production CT ingests data on timers instead of manual runs. Chain per
daily run: fetch alt-bitnodes snapshot union → Shodan `--ips` scan →
db-import → db-reclassify → db-link-cves → enrich-geo → db-enrich-ips →
freshness report. Weekly: GeoLite2 download + re-enrich + guaranteed NVD
refresh. db-reclassify recomputes `risk_level` / `has_exposed_rpc` on stored
nodes with the current rules, so a rule change repairs old nodes without a
rescan (no-op when nothing changed); run `db-reclassify --dry-run` to see
before/after counts without writing.

## Orchestrator

`scripts/run_ingestion.py` runs the whole chain (also manually, for
backfills):

```bash
cd ~/bitcoin-node-scanner
venv/bin/python scripts/run_ingestion.py          # normal run (honours INGESTION_MAX_IPS)
venv/bin/python scripts/run_ingestion.py --full   # backfill, no volume cap
venv/bin/python scripts/run_ingestion.py --dry-run
```

Behavior: per-stage failure isolation (dependents skipped, independent
stages always run), non-zero exit if a required stage fails, `flock` on
`output/logs/.ingestion.lock` so overlapping fires skip, SQLite backup to
`backups/` before each import, and a freshness JSON written to
`output/logs/ingestion-<ts>-freshness.json` at the end of every run.

## systemd timers (ship disabled)

Units live in `scripts/systemd/`:

- `bitcoin-scanner-ingest.{service,timer}` — daily 04:17, runs the orchestrator.
- `bitcoin-scanner-geoip.{service,timer}` — weekly Sun 05:23, runs
  `scripts/download_geoip_dbs.sh` + `enrich-geo` + `scripts/refresh_nvd.py`.

Apply on the CT (same pattern as the existing services):

```bash
sudo cp scripts/systemd/bitcoin-scanner-ingest.* scripts/systemd/bitcoin-scanner-geoip.* /etc/systemd/system/
sudo systemctl daemon-reload
# Optional one-shot test of what the timer will run:
sudo systemctl start bitcoin-scanner-ingest.service
journalctl -u bitcoin-scanner-ingest.service
# Enable only after the credit budget is measured (see below):
sudo systemctl enable --now bitcoin-scanner-ingest.timer bitcoin-scanner-geoip.timer
```

Prerequisites in `~/bitcoin-node-scanner/.env` on the CT: `SHODAN_API_KEY`,
and `MAXMIND_LICENSE_KEY` for the geo timer. Optional `INGESTION_MAX_IPS`
caps the scan volume of timer runs.

## Credit budget first

Host lookups in `--ips` mode are credit-free per the scanner docs, but the
first backfill must still be measured: run `--full` once manually, compare
`python -m src.scanner --check-credits` before/after, and record the number
before enabling the daily timer. Choose the weekly cadence or a cap if the
measured cost does not fit the plan.

## Verification

`scripts/freshness_report.py` and the `freshness` block of
`GET /api/v1/stats` show the age of every source after each run.
