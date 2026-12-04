## Context

After `peer-observer-altbitnodes-merge` and `automate-ingestion-pipeline`, the CT runs a full unattended ingestion chain every day (fetch-peers → import-sightings → Shodan `--ips` → db-import → db-reclassify → db-link-cves → enrich-geo → enrich-ips → freshness report). The DB is a **snapshot model**: each run overwrites per-node state, so the longitudinal record evaporates daily. The funding narrative already promises aggregated series; the first clean baseline exists since 2026-12-04 (32,453 nodes).

Constraints already on record: snapshot + aggregates only, **no per-IP history** (`docs/data-policy.md`, design notes of peer-sources). Historical-analysis exists for `node_vulnerabilities` trends; it does not cover network split, reachability, version distribution or concentration.

## Goals / Non-Goals

**Goals:**
- One aggregate row per UTC day capturing ~20 counters, written by the pipeline itself.
- Rebuildable: same compute function must be able to regenerate any past day from a DB backup.
- Public series API for any metric in the catalog.
- Patch-adoption view derivable from the stored version distribution + `cve_entries.published_at`.

**Non-Goals:**
- Dashboard charts (phase 2, separate change).
- Per-node version-change events (phase 2; hashed IP, retention limit, never public).
- Nostr CDN-share series (phase 2).
- A derived "time-to-patch" metric (phase 2; raw inputs are stored already).

## Decisions

### D1. Storage: typed columns + raw JSON payload
Table `daily_snapshot(date TEXT PK, nodes_total, fresh_7d, reachable_48h, net_ipv4, net_ipv6, net_onion, net_i2p, net_cjdns, risk_critical, risk_high, risk_medium, risk_low, vulnerable_count, rpc_verified_count, dev_version_count, blocklisted_count, churn_new, payload_json TEXT, created_at)`.

Typed columns keep the series endpoint simple SQL and make adding metrics a plain migration; `payload_json` stores the full raw maps (version distribution, ASN top-10, country top-10) whose shapes evolve without schema churn.
*Alternative:* date + single JSON blob. Rejected: every series query would parse JSON in Python and adding an indexable metric later would need a data migration anyway.

### D2. Snapshot semantics: end-of-run state, upsert per UTC day
The row for day D reflects the DB right after that day's run. Re-running the pipeline the same day upserts (latest state wins). Series are per-run resolution, not intra-day — that matches the daily cadence and keeps the table trivially small (~365 rows/year).

### D3. Churn: exact for arrivals, approximate for departures
`churn_new` = nodes with `first_seen` on day D (exact, from the `nodes` table). Departures are only derivable as "reachable yesterday − reachable today" deltas in the payload; an exact `churn_left` needs per-node reachable history, which is per-IP longitudinal data and out of scope.

### D4. Version distribution computed like the classifier
Buckets come from `core_version(user_agent, banner)` (same evidence rules as classification/CVE linking), restricted to **reachable** nodes, stored in `payload_json` as `{"29.1": 4021, "28.2": 3390, ...}`. Crossing with an advisory date answers "share of reachable network patched by day X".

### D5. Backfill from backups, read-only, additive only
`db-snapshot --backfill backups/` opens each `bitcoin_scanner-<ts>.db` read-only, computes with the same function and inserts only dates not already in `daily_snapshot` (never overwrites real rows). History reachable only as far back as backups exist (currently 2026-12-03). Backups are therefore kept; retention/rotation stays as configured on the CT.

### D6. Series API is public and whitelisted
`GET /api/v1/stats/series?metric=<name>&days=<n>` where `metric` is validated against the catalog (400 on unknown), `days` defaults to 90, capped at 365. Response: `{metric, days, points: [{date, value}], available_metrics: [...]}` on `metric=all`… kept simple: one metric per request. Aggregates contain no exploitability signal per IP, so no token gate — consistent with `harden-gated-surface` (gating applies to per-node records, not aggregates).

### D7. Stage placement: after `db-enrich-ips`, before the freshness report
So the snapshot captures the final state of the day (reputation included) and the freshness JSON can reference `snapshot: {date, upserted: true}`.

## Risks / Trade-offs

- **Snapshot drift**: the row reflects "end of run", not a canonical day boundary; a mid-day manual run shifts the meaning slightly. Accepted — documented as per-run resolution.
- **Backfill incompleteness**: history starts at the oldest surviving backup, not at project start. Accepted and stated in METHODOLOGY when series ship.
- **Wide-table evolution**: each new metric is a migration. Mitigated by `payload_json` for map-shaped data; core counters are stable.
- **Version bucketing noise**: `other`/unknown UA buckets can dominate on sighting-heavy networks (onion UA comes from bitnod.es). Mitigated by storing the full distribution and flagging the unknown bucket explicitly.
