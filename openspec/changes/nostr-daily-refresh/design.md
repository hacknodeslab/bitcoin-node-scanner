## Context

Since 2026-12-29 the `/nostr` dashboard panel is fed by a **host-only** automation: `~/bin/nostr-daily.sh` on `deploy@pesquisa` (CT 113) fetches the online relay list from the nostr.watch API v2, runs `src.nostr.scanner`, and imports the dump with `db-import-nostr`, driven by a user crontab entry at 04:05 UTC. It works, but it is invisible to the repo, unrecoverable on reprovision, and bypasses the one maintained automation path (`scripts/run_ingestion.py` under `bitcoin-scanner-ingest.timer`, daily 04:17 UTC).

Current pieces this design reuses untouched:

- `src/nostr/scanner.py` — DNS + CDN CIDR classification, writes `output/nostr_relays_<ts>.json`.
- `src/db/cli.py:cmd_import_nostr` — idempotent-ish import (upsert by host, one `NostrScan` row per run).
- `scripts/run_ingestion.py` — stage orchestrator. Its exact semantics matter here: a stage that fails is recorded failed and the run exits 1, **unless** the failure is explicitly downgraded to `skipped=True` (the pattern `import-addr-gossip` and `refresh-cves` use for non-fatal stages), in which case the exit code is unaffected and the failure is still visible in the log and freshness JSON.
- `src/safe_paths.py` — `INPUT_DIR`/`OUTPUT_DIR` confinement. It has `safe_input_write`/`safe_output_write` but **no atomic rename helper today**; this change adds one.
- `data/` is gitignored, so rewriting `data/relays.txt` daily never dirties the deploy-managed git checkout (`deploy.sh` pulls `main`).

## Goals / Non-Goals

**Goals:**

- The relay list refreshes daily from a live source with zero host-only state.
- API or DNS failure degrades to "yesterday's data", never to a failed ingestion run or a truncated `data/relays.txt`; the degradation is visible in the run log and freshness JSON.
- First green timer run lets us delete the crontab entry and `~/bin/nostr-daily.sh`.

**Non-Goals:**

- Changing the scanner, the import logic, or the dashboard (verdicts, tables, endpoints stay as-is).
- Per-relay probing or health checks (NIP-66 monitor behavior); we only consume nostr.watch's combined "online" answer.
- Refreshing more than once a day; relay churn doesn't justify it and each run is a full-list DNS sweep.
- List-age alerting beyond recording the degradation in the freshness JSON. Surfacing "input list is N days old" in `/api/v1/stats` or the panel is a possible follow-up, not part of this change.
- Retention for `NostrScan` rows (one small summary row per day; no prune rule, revisit if it ever matters).

## Decisions

- **nostr.watch API v2 over the xlsx export.** v1 (`GET /v1/online`) is deprecated and returns 502; the documented v2 endpoint is `POST https://api.nostr.watch/v2/relays/online` with optional `onlineWindowSeconds`. Alternative considered: keep using the manual xlsx (`extract_relays`) — rejected, it's the manual flow we're replacing, though it stays documented as fallback. Another alternative: NIP-66 monitor events — rejected, orders of magnitude more moving parts for the same headline metric.
- **stdlib `urllib`, no new dependency.** The fetch is one POST with an empty JSON body and a ~70 KB JSON array response; adding `requests`/`httpx` here contradicts the repo's dependency minimalism for a `curl`-equivalent call.
- **Bounded response read.** The CT has 4 GB RAM; a broken or hostile endpoint must not OOM it. The response is read with a hard cap (10 MB — the real payload is ~70 KB, so the cap is >100× headroom), mirroring the `max_bytes` philosophy `safe_input_file` already applies to files.
- **Lenient validation, strict atomicity.** Payload validation checks shape only: top-level object with a non-empty `relays` array of non-empty strings. It does **not** require `wss://` — `normalize()` in the classifier already handles mixed forms, and over-strict validation would turn a benign API change into a full outage. The write is atomic: temp file inside `INPUT_DIR`, then rename. A failed fetch raises before touching the previous list, and an interrupted write can never leave a mixture.
- **New atomic-write helper in `safe_paths`.** It doesn't exist today (only direct writes); the fetch module and future list producers share it.
- **Non-fatal means *skipped-on-failure*, matching the orchestrator's real semantics.** A failed fetch/scan/import marks the stage `skipped=True` with the reason logged, so the run exits 0 — exactly like `import-addr-gossip` and `refresh-cves`. An earlier draft of this change had a spec scenario claiming a scan failure exits non-zero; that contradicted both the proposal and the established pattern and was removed. Failures are visible (log + freshness JSON), not silent.
- **Missing previous list = clean skip.** On a fresh host there is no `data/relays.txt` to fall back to; the stage reports `skip_reason="no relay list and fetch failed"` rather than scanning nothing. This mirrors "no Shodan candidates due".
- **Ingestion stage over a second timer.** The existing ingest timer already runs daily with logging and failure isolation; a separate `bitcoin-scanner-nostr.timer` duplicates scheduling surface for a ~90 s job. Alternative considered and rejected. The stage is one group of three sub-steps (fetch → scan → import), mirroring how `fetch peers` wraps its sub-steps.
- **Placement: after `daily-snapshot`, before the freshness report.** The snapshot deliberately excludes Nostr data today; running the Nostr stage after it keeps the snapshot's meaning frozen and makes the freshness report the last step, as it is now. If the snapshot ever grows Nostr metrics, the stage moves before it — recorded here so future-us doesn't guess.
- **402/429 named, not handled specially.** nostr.watch documents rate limits and a 402 payment status. At daily cadence these collapse into the generic non-200 error path (degrade to yesterday's list); no backoff or retry logic is warranted.

## Risks / Trade-offs

- [nostr.watch API v2 changes or disappears] → the fetch module is one function behind a fixture-tested contract; swapping the source later is a one-module change, and the scanner/import path doesn't care where `relays.txt` came from (xlsx flow still documented).
- [API returns a garbage-but-200 payload] → shape validation plus atomic write: anything unexpected raises and keeps yesterday's list.
- [List rots silently while the API is down] → accepted trade-off: the degradation lands in the run log and freshness JSON each day, but the dashboard keeps showing fresh *scans* of an aging *list*. A follow-up could surface list age in `/api/v1/stats`; deliberately out of scope (see Non-Goals).
- [Daily full DNS sweep (~1.8k hosts) from the CT's resolver] → already what the manual script does (100 workers, 4 s timeout, ~90 s wall); no rate concerns at daily cadence.
- [Two automations overlap during migration (cron + timer)] → harmless: import is an upsert keyed by host plus one extra `NostrScan` row; cron is removed after the first green timer run.
- [Relay list source bias: "online" is nostr.watch's combined monitor answer] → accepted; documented as a single-external-source caveat in `docs/nostr-cdn-recon.md` and `docs/METHODOLOGY.md` (same precedent as the addr-gossip single-vantage caveat).

## Migration Plan

1. Merge the change (module + helper + stage + tests + docs). CI deploy puts it on the CT.
2. On the CT, run the full orchestrator once by hand (`scripts/run_ingestion.py`; it has no per-stage selection flag) or trigger the timer's service, and confirm in the run log that all three Nostr stages — `nostr-fetch-relays`, `nostr-scan`, `nostr-import` — are `ok`, plus a new `NostrScan` row and fresh `started_at` in `/api/v1/nostr/stats`.
3. Let one timer-driven run (04:17 UTC) complete; verify in that run's freshness JSON and log that all three `nostr-*` stages ran and are green (a green run summary alone is not proof — a skipped stage also exits 0).
4. Remove the crontab entry and `~/bin/nostr-daily.sh`; drop the 2026-12-29 note from `deploy-frodo.host-edits.diff`.
5. Rollback if needed: the stage is additive — reverting the merge restores the previous chain, and the host script can be re-created from the diff note until step 4.

## Open Questions

- ~~Keep `extract_relays.py`?~~ Resolved: yes, kept as documented manual fallback; no code change to it.
- Should `NOSTR_ONLINE_WINDOW_SECONDS` (default: API default) be configurable? Default to the API's own window; expose the env var only if the first weeks show we need a wider/narrower window.
- Should list age be surfaced in `/api/v1/stats` freshness? Deferred — possible follow-up change, not required for this one to be complete.
