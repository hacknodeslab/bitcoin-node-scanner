## Why

Since the first sightings import (2026-12-04) the database holds every node any source has ever seen: 32,453 nodes, of which only about 26,000 answered a handshake in the last 48 hours. The dashboard still counts and lists all of them, so the headline numbers mix nodes that answer today with nodes that have not been seen for months, as on the stale June dashboard. `peer-observer-altbitnodes-merge` added the `reachable_within_hours` filter and the `reachable_count` stat, and left this default for a follow-up spec.

## What Changes

- One freshness rule for "this node is current", shared by the API, the repository and the dashboard: a peer source saw it answer within `PEER_FRESH_HOURS` (48 h), **or** a scan observed it within `STALE_THRESHOLD_DAYS` (7 d). The second branch keeps Shodan-only nodes, such as exposed RPC on 8332, which no P2P crawler sees.
- `GET /api/v1/stats` accepts `scope=fresh|all`. With `fresh`, `total_nodes`, `by_risk_level`, `by_country`, `by_network`, `vulnerable_nodes_count` and the EXPOSED / TOR / OK counts only include fresh nodes. `stale_count` always reports the nodes left out. The response states the scope it used. The API default stays `all`, so existing clients and CLI parity are unchanged.
- `GET /api/v1/nodes` accepts `fresh=true` (same rule). The default is unchanged.
- The dashboard asks for fresh data by default: the stats strip and the node table use `scope=fresh` / `fresh=true`. The first tile reads FRESH instead of TOTAL. The STALE tile shows how many nodes are hidden, and clicking it switches to all nodes. In the query bar, `fresh=all` shows everything and `fresh=true` is the implicit default. The current scope is visible in the strip footer.
- Shodan-known nodes are re-checked: the daily `--ips` candidates file adds clearnet nodes with a Shodan banner whose last lookup is older than `SHODAN_RECHECK_DAYS`, after the peer candidates. Without it, Shodan-only nodes (exposed RPC), which no P2P crawler sees, would go stale in 7 days and EXPOSED would read 0 in the default view. Host lookups use no credits.
- `enrich-geo` no longer moves `last_seen` (it wrote through the ORM, whose `onupdate` refreshed the node).
- `period_stats`, `freshness` and the vulnerabilities page are out of scope: they keep their own windows.

## Capabilities

### New Capabilities
- `node-freshness`: the single "fresh node" rule (reachable within `PEER_FRESH_HOURS` or scanned within `STALE_THRESHOLD_DAYS`) and its configuration.

### Modified Capabilities
- `web-api`: the statistics endpoint gains `scope=fresh|all` and reports the scope it applied.
- `node-list-filtering`: new `fresh=true` filter on `GET /api/v1/nodes`.
- `peer-sightings`: Shodan candidate selection also re-checks known Shodan nodes.
- `dashboard-explorer-view`: the stats strip and node table default to fresh nodes; the FRESH / STALE tile meaning and the `fresh=` query-bar key.

## Impact

- Backend: `src/peers/combined.py` (re-checks), `src/db/geo_enrichment.py` (pinned `last_seen`), `src/db/repositories/node_repository.py` (a shared `fresh_condition()` that every count takes), `src/web/routers/stats.py`, `src/web/routers/nodes.py`.
- Frontend: `StatsStrip.tsx`, `Explorer.tsx` / `NodeTable.tsx` (default filter), `lib/query-grammar.ts`, `lib/hooks/use-stats.ts`, `lib/api/types.ts`, and their tests.
- Docs: `docs/peer-sources.md` (who counts as fresh), `METHODOLOGY.md` (headline numbers are fresh-only), the API docs.
- No schema change and no migration: `last_seen` and `last_reachable_at` are already indexed.
- Public numbers change: the dashboard headline drops from about 32k to about 26–30k. Anyone quoting the old total should know it now counts fresh nodes.
