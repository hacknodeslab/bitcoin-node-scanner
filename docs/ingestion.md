# Scheduled ingestion (openspec automate-ingestion-pipeline)

The production CT ingests data on timers instead of manual runs. Chain per
daily run: fetch peer sources → import-sightings → db-import-addr-gossip →
Shodan `--ips` scan → db-import → db-reclassify → refresh-cves → db-link-cves
→ enrich-geo → db-enrich-ips → daily-snapshot → nostr-refresh → freshness
report. refresh-cves updates the CVE catalog (NVD +
bitcoincore.org advisories) when it is older than 12 h — one NVD request per
run, far below the API rate limit — and is non-fatal: on an NVD outage the
cached catalog stays and links are built on it. The public API only serves
the cached catalog; it never refreshes on a read. nostr-refresh fetches the
online relay list from the nostr.watch API v2, scans it and imports the dump
(see `docs/nostr-cdn-recon.md`); it is non-fatal in the same way: a failed
fetch falls back to yesterday's `data/relays.txt` (or skips the stage on a
fresh host with no list), and scan/import failures are downgraded to skipped,
so they never fail the run or touch the Bitcoin stages. Weekly: GeoLite2 download +
re-enrich + NVD refresh (default 24 h TTL). db-reclassify recomputes `risk_level` / `has_exposed_rpc` on stored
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
  `scripts/download_geoip_dbs.sh` + `enrich-geo` + `scripts/refresh_nvd.py`
  under `flock --wait` on the orchestrator's `output/logs/.ingestion.lock`.
  SQLite allows a single writer: on 2026-12-20 a long ingestion was still
  running at 05:23 and `db-enrich-ips` + `daily-snapshot` failed with
  `database is locked`. The geoip job now waits (up to 3h) instead, is ordered
  `After=` the ingestion when both catch up at boot, and the orchestrator in
  turn waits up to `--lock-wait-minutes` (default 30) for the geoip job; if
  the lock is still held it exits 75 so the unit shows as failed rather than a
  silent skip.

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

### Time budget (the unit is killed at `TimeoutStartSec=3h30min`: 3h of work + 30min of lock wait)

The Shodan scan is the only stage whose length depends on the backlog, so it
runs under its own deadline: `INGESTION_SCAN_MINUTES` (default 100, capped at
120 so the later stages keep room inside the 3 hours). The
scanner stops at the deadline, or on SIGTERM, still writes its dump, and
`db-import` loads the lookups done so far. Candidates are ordered never-checked
first, so the backlog drains over successive runs. A subprocess timeout 10
minutes later is the backstop. Either way the remaining stages, including the
daily snapshot, still run.

Each Shodan request has a timeout too: `SHODAN_TIMEOUT` seconds (default 20).
A timeout counts as a lookup error, and that IP stays a candidate for the next
run. Each stage writes straight into the run log while it runs, and the scanner logs a progress line (count,
errors, s/IP) every 250 lookups, so a slow run can be told apart from a stuck
one in `output/logs/ingestion-*.log`.

## Credit budget first

Host lookups in `--ips` mode are credit-free per the scanner docs, but the
first backfill must still be measured: run `--full` once manually, compare
`python -m src.scanner --check-credits` before/after, and record the number
before enabling the daily timer. Choose the weekly cadence or a cap if the
measured cost does not fit the plan.

## Verification

`scripts/freshness_report.py` and the `freshness` block of
`GET /api/v1/stats` show the age of every source after each run.
