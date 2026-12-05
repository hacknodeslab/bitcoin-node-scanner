## Context

After the first sightings import the database holds 32,453 nodes. About 26,000 of them answered a P2P handshake in the last 48 h (`last_reachable_at`), and nearly all were touched by a scan in the last 7 days, because the import is one day old. That second share will shrink day by day as nodes stop answering. Today the explorer has these numbers:

- `GET /api/v1/stats`: `total_nodes`, `by_risk_level`, `by_country`, `by_network` and `vulnerable_nodes_count` count every row. `stale_count` means "neither scanned nor sighted in `STALE_THRESHOLD_DAYS`". `ok_count` already requires recency. `reachable_count` is the 48 h count, but the dashboard does not show it.
- `StatsStrip` shows five tiles: TOTAL, EXPOSED, STALE >7D, TOR, OK.
- `NodeTable` lists every node unless the query bar holds `reachable=N`.

Two timestamps describe recency:
- **`last_reachable_at`** (a peer source handshake). Pinned to the sighting time; it never moves backwards.
- **`last_seen`** (a scan observation). It has `onupdate=_utcnow`. Every non-scan writer pins it, through `NodeRepository`'s pinned update helper or explicitly in the importers.

## Goals / Non-Goals

**Goals:**
- One definition of a fresh node, in one place, used by every count and by the list filter.
- The dashboard's default view (strip and table) shows only fresh nodes. Seeing everything is one click or one query key away.
- FRESH + STALE = ALL, so the tiles add up.

**Non-Goals:**
- Changing the API defaults (`/stats` and `/nodes` keep returning everything unless asked).
- `period_stats`, `freshness`, the vulnerabilities page, the Nostr panel and CLI `stats`.
- Deleting or archiving stale rows. They stay in the database for history.
- Per-network freshness windows (for example a longer one for onion). Possible later.

## Decisions

### D1. Fresh = reachable within `PEER_FRESH_HOURS` OR scanned within `STALE_THRESHOLD_DAYS`

```
fresh(node, now) := node.last_reachable_at >= now − PEER_FRESH_HOURS
                 OR node.last_seen        >= now − STALE_THRESHOLD_DAYS
```

The two existing settings are reused (48 h and 7 d), so no new knob is added.

*Alternative, reachable only:* rejected. It hides every Shodan-only node, and exposed-RPC hosts on 8332 are Shodan-only: no P2P crawler handshakes with an RPC port. The dashboard would then hide the most security-relevant rows.

*Alternative, `banner_seen_at` for the Shodan branch* (Shodan's own capture time instead of our lookup time): rejected for now. Shodan returns its latest banner on a host lookup and drops hosts it no longer sees. Our lookup time (`last_seen`) is what the current STALE tile already uses. See Open Questions.

### D2. `stale` becomes the exact complement of `fresh`

Today STALE uses 7 days on both timestamps. It becomes `NOT fresh`, so a node sighted 3 days ago and not scanned in 10 days now counts as stale. Every other node keeps its status. This is what makes FRESH + STALE equal TOTAL.

### D3. A single SQL predicate in the repository

`NodeRepository.fresh_condition(now)` returns the SQLAlchemy `or_(…)`, built from `fresh_hours()` and `stale_threshold_days()`. Both move to a shared module, so stats and nodes stop reading the env vars separately.

- Count methods (`count_all`, `count_by_risk_level`, `count_by_country`, `count_by_network`, `count_vulnerable`, `count_exposed`, `count_tor`, `count_ok`) take an optional `fresh_at: datetime | None`. When it is set, they add the predicate.
- `count_stale` is defined as `NOT fresh_condition`.
- `/nodes?fresh=true` appends the same predicate.

NULL handling: `last_seen` is non-null by default. A NULL `last_reachable_at` makes its comparison NULL, so `OR` falls back to `last_seen`. `NOT fresh` needs `coalesce` or explicit `IS NULL` branches, so that a node with NULL `last_reachable_at` and an old `last_seen` counts as stale, not unknown.

### D4. The API stays backward-compatible; the dashboard opts in

- `/stats?scope=fresh|all`. The default is `all`. Any other value returns 422. The response carries `scope` and `fresh_rule: {reachable_hours, scanned_days}`, so the UI can label the rule without hard-coding it.
- `/nodes?fresh=true`. The default is absent, meaning all nodes. `fresh=false` is rejected rather than meaning "stale only", so nobody gets a silent surprise. A stale-only view is not needed yet.

*Alternative, flip the API defaults to fresh:* rejected. Scripts, the CLI parity tests and anyone pulling `/stats` would get different totals with no signal.

### D5. Dashboard: scope lives in the query bar

- The explorer treats an absent `fresh` key as `fresh=true`.
- `fresh=all` (or `fresh=false`) switches the strip and the table to every node.
- The strip calls `useStats({scope})` and the table adds `fresh=true` to its params, so they never disagree.
- Tiles in fresh scope: **FRESH**, EXPOSED, **STALE (hidden)**, TOR, OK. The first four count fresh nodes only. STALE shows how many are hidden; clicking it applies `fresh=all`.
- In `all` scope the first tile reads TOTAL and STALE keeps its count. The tile is still clickable and goes back to fresh.
- The strip footer reads `fresh: reachable ≤48h or scanned ≤7d · last scan … · build …`, and in all scope `all nodes · …`.
- The query bar's match count is `X-Total-Count`, so it is already scoped.
- Five tiles keep the existing "5-tile stats strip" requirement unchanged.

The recent-20 sliver in the drawer is not scoped, so it keeps showing the latest activity.

### D6. Known Shodan nodes are re-checked daily

The daily chain only looks up IPs the peer sources hand it. Nodes found by the Shodan search scans, such as exposed RPC on 8332, are never looked up again, so under D1 they would all go stale after 7 days. `combined.known_rechecks` adds them to `shodan-candidates.txt`: clearnet nodes with a banner, `shodan_checked_at` NULL or older than `min(SHODAN_RECHECK_DAYS, STALE_THRESHOLD_DAYS − 1)` days, never-checked first, with every known port of the IP (`read_ip_list` merges them into one host lookup; listing them all keeps non-default ports in the scanner's accepted set). The one-day margin matters: the lookup time trails the scan's `last_seen` by minutes, so with both at 7 days a daily run would find the node due one run after it went stale. They go after the peer candidates, so the `INGESTION_MAX_IPS` cap cuts them first. A hit refreshes `last_seen` through `db-import`. A miss stamps `shodan_checked_at` only, so a node Shodan dropped goes stale.

The first run on a June-era copy queues about 6,100 re-checks (≈1.7 h at 1 req/s), and then about 1/7 of them each day.

*Alternative, scheduled Shodan search scans:* rejected. They cost query credits, while host lookups cost none.

### D7. Gating is unchanged

`fresh` and `scope` read only `last_seen` and `last_reachable_at`, which are already public. The counts in fresh scope follow the same public/gated split as today: EXPOSED stays as gated as it is now. No new per-node data is exposed.

## Risks / Trade-offs

- **The public headline number drops** (≈32k → ≈26–30k, falling over time). → The tile label says FRESH, the footer states the rule, and `METHODOLOGY.md` explains it.
- **`last_seen` can drift if a future writer forgets to pin it.** Such a node would look fresh after an unrelated update. → Add a test that a reclassify/enrich pass leaves fresh counts unchanged. The pinned update helper already exists.
- **A Shodan lookup can return an old banner** and still count as fresh for 7 days. → Accepted (D1). Revisit with `banner_seen_at` if it matters.
- **Longer daily scan while the backlog clears.** → `INGESTION_MAX_IPS` caps it, and the peers go first.
- **Count cost.** Each count gains an OR on two indexed columns. At about 32k rows this is negligible on SQLite and Postgres. → No new index.
- **Clock skew** between the importer timestamps (naive UTC) and the request time. → Both use the same naive UTC helper.

## Migration Plan

No schema change. Deploy as usual; the dashboard switches on deploy. Rollback is a revert: the API additions are additive.

## Open Questions

- Should the Shodan branch use `banner_seen_at` once enough rows carry it? (Today only nodes looked up since 2026-12-04 have it.)
- Should onion and I2P get a longer window, since bitnod.es samples them less often? Measure the day-to-day overlap first.
