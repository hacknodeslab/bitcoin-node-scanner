## 1. Relay list fetch module

- [x] 1.1 Add an atomic-write helper to `src/safe_paths.py` (temp file inside `INPUT_DIR` + rename), reusable by any list producer.
- [x] 1.2 Create `src/nostr/fetch_relays.py`: `POST https://api.nostr.watch/v2/relays/online` with stdlib `urllib` (empty JSON body, 60 s timeout, response read capped at 10 MB), validate the payload shape (top-level object, non-empty `relays` array of non-empty strings — no scheme requirement), deduplicate, and write `data/relays.txt` via the atomic helper from 1.1. On any failure raise before touching the existing list. CLI entry: `python -m src.nostr.fetch_relays` prints the relay count.
- [x] 1.3 Unit tests `tests/test_nostr_fetch_relays.py`: contract fixture under `tests/fixtures/` recording the real API v2 response shape, plus mocked HTTP cases for success, dedup, 502/timeout, 402/429, garbage payload (missing array, empty array, non-string entries), oversized response, non-`wss://` URLs accepted, and atomicity (existing file byte-identical after every failure mode; no partial file after simulated interruption).

## 2. Ingestion stage

- [x] 2.1 Add the `nostr-refresh` stage to `scripts/run_ingestion.py` between `daily-snapshot` and the freshness report: fetch → `src.nostr.scanner data/relays.txt --workers 100 --timeout 4` → `db-import-nostr <dump>`. Non-fatal in the orchestrator's established sense (failure marks the stage `skipped=True` with reason logged, exit code unaffected — same pattern as `import-addr-gossip`/`refresh-cves`). Fetch failure with a previous list present degrades to scan+import on it (logged as degraded); fetch failure with no previous list skips the whole stage with a clear reason; scan failure skips import.
- [x] 2.2 Extend `tests/test_run_ingestion.py`: stage ordering (after `daily-snapshot`, before freshness), degraded-fetch path (scan runs on old list, exit code unaffected), no-previous-list path (stage skipped, no scan attempted), scan-failure path (no import, stage skipped, Bitcoin stages green, exit code unaffected), and full success path with a fixture dump.

## 3. Docs

- [x] 3.1 Update `docs/nostr-cdn-recon.md`: document the API v2 fetch as the automated source of `data/relays.txt`, keep the xlsx/`extract_relays` flow as the documented manual fallback, and note the daily refresh via the ingestion timer.
- [x] 3.2 Update `docs/METHODOLOGY.md` with the single-external-source caveat (nostr.watch v2 as sole list source, "online" = their combined monitor answer), mirroring the addr-gossip single-vantage precedent.
- [x] 3.3 Update `docs/deploy-frodo.md` timer/runbook section: the 04:17 UTC ingest timer now includes the Nostr refresh; no host-side Nostr cron remains.

## 4. Migration on the CT (post-merge, post-deploy)

- [x] 4.1 Run the full orchestrator once by hand on the CT (no per-stage selection flag exists) or trigger the timer's service; confirm in the run log that all three stages — `nostr-fetch-relays`, `nostr-scan`, `nostr-import` — are `ok`, plus a new `NostrScan` row and fresh `started_at` in `/api/v1/nostr/stats`. — Done 2027-01-01 23:39 UTC: ran the three stage commands individually on the deployed commit (b5e0b5b) to avoid burning Shodan credits on a second full chain the same day; 2125 relays fetched, 1828 scanned (30.6% behind CDN), imported, fresh `started_at` confirmed.
- [x] 4.2 After the first timer-driven run (04:17 UTC), verify in that run's log and freshness JSON that all three `nostr-*` stages ran and are green — a green run summary alone is not proof, since a skipped stage also exits 0. — Verified 2027-01-02 in the journal of `bitcoin-scanner-ingest.service` (run 20270102T041700): `nostr-fetch-relays`, `nostr-scan` and `nostr-import` all `ok`, run finished `ok: True, failed: [], skipped: []`, `Result=success`.
- [x] 4.3 Remove the user crontab entry and `~/bin/nostr-daily.sh`, and drop the 2026-12-29 note from `~/deploy-frodo.host-edits.diff`. — Done 2027-01-02 after the green timer run.
- [x] 4.4 Record the migration in the project journal (logseq brain) and close the loop on the `/nostr` panel freshness. — Journal entry of 2027-01-02; `/nostr` shows the timer-run scan (1,828 relays, 30.6% behind CDN).
