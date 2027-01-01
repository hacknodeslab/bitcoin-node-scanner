## Why

The daily Nostr relay CDN-recon refresh currently lives **only on the CT host**: a hand-installed `~/bin/nostr-daily.sh` plus a user crontab entry on `deploy@pesquisa` (documented in `deploy-frodo.host-edits.diff`, 2026-12-29). If the container is reprovisioned the refresh silently dies and the `/nostr` dashboard panel goes stale — and nobody would notice, because nothing in the repo knows it ever existed. Meanwhile `run_ingestion.py` already orchestrates every other daily stage, so the Nostr refresh is an undocumented exception to the one automation path we maintain.

## What Changes

- **New `src/nostr/fetch_relays.py` module**: fetches the online relay list from the nostr.watch API **v2** (`POST /relays/online`; v1 is deprecated and returns 502), deduplicates and writes `data/relays.txt` atomically. No new dependencies (stdlib `urllib`), honors `INPUT_DIR` confinement like every other list consumer, caps the response size, and never clobbers the previous list on failure.
- **New `safe_paths` atomic-write helper**: temp-write + rename inside `INPUT_DIR`, shared infrastructure the fetch module uses (today only direct writes exist).
- **New non-fatal stage in `scripts/run_ingestion.py`**: `fetch nostr-relays` → `nostr scan` → `db-import-nostr`, following the established non-fatal pattern (failed stage marked **skipped**, logged, run still exits 0 — same semantics as `import-addr-gossip` and `refresh-cves`). When the fetch fails and a previous list exists, the scan and import run on yesterday's list and the degradation is recorded in the run log and freshness JSON. When no previous list exists (fresh host), the stage is skipped with a clear reason. The Bitcoin chain is untouched in every case.
- **Retire the host-side cron + script** on the CT once the first timer-driven run lands, and drop the corresponding note from `deploy-frodo.host-edits.diff`.
- **Docs**: `docs/nostr-cdn-recon.md` gains the API v2 source (the xlsx/`extract_relays` flow stays as the documented manual alternative); `docs/METHODOLOGY.md` gains the single-external-source caveat; `docs/deploy-frodo.md` timer list updated.

## Capabilities

### New Capabilities

- `nostr-relay-list-fetch`: fetching a fresh online relay list from the nostr.watch API v2, validating and deduplicating it, and persisting it to `data/relays.txt` atomically with bounded size and safe failure behavior (no partial overwrite of the previous list).

### Modified Capabilities

- `ingestion-scheduler`: the unattended chain gains the Nostr refresh stage (fetch → scan → import) as an isolated, non-fatal stage with the same logging/freshness guarantees as existing stages.

## Impact

- **Code**: new `src/nostr/fetch_relays.py`; atomic-write helper in `src/safe_paths.py`; `scripts/run_ingestion.py` gains one stage; tests under `tests/` (`test_nostr_fetch_relays.py` with a recorded API fixture, `test_run_ingestion.py` additions).
- **Ops**: no new systemd units — the existing `bitcoin-scanner-ingest.timer` (04:17 UTC) picks the stage up automatically. `data/` is gitignored, so the daily `relays.txt` rewrite never dirties the deploy-managed checkout. The host crontab entry and `~/bin/nostr-daily.sh` are removed after the first green timer run.
- **Dependencies**: none new (stdlib HTTP). External dependency on `api.nostr.watch` v2 availability (including its documented 402/429 responses); failure degrades to "yesterday's list", never to a broken run.
- **Data**: one `NostrScan` row per day with upserted `NostrRelay` rows (existing tables, no migration). Deliberately no retention/prune rule for now — the table is tiny (one summary row per day); revisit if it ever grows.
