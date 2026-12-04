## Why

The catalog only learns about nodes through Shodan: the alt-bitnodes union feeds `--ips` host lookups, and peer-observer exports are loaded by hand. About 74% of the addresses we know are not in Shodan at all, overlay networks (Tor, I2P, CJDNS) are dropped outright, and nothing records *when a node was last seen answering*. So `last_seen` means "last time our pipeline touched the row", and the public counts mix nodes that are alive with nodes that vanished weeks ago. Three P2P crawlers already observe the network with a real handshake: our alt-bitnodes, our peer-observer instance, and bitnod.es, which publishes a daily CSV with about 84k addresses (31% onion, 10% I2P), each with its user-agent. Merging them, and keeping only what was seen recently, gives a fresh and much wider view without new Shodan credits.

## What Changes

- New **peer sightings** layer. Each source adapter yields sightings: address, port, network, time seen reachable, source, and the P2P handshake fields when present (user-agent, protocol version, services, height). Only sightings within the freshness window (`PEER_FRESH_HOURS`, default **48 h**) are used. Older ones are dropped at the adapter.
- New source **bitnod.es**: downloads the day's `bitcoin_nodes_YYYY-MM-DD.csv` once a day and keeps rows whose `export_date` is inside the window. The CSV accumulates rows months old, and today only about 30% are fresh.
- New source **peer-observer**: reads the `reachable.csv` export that our instance's `connectivity-check` drops into S3, one prefix per site (see `peer-observer-connectivity-export`). Only successful, non-cached handshakes count, and `last_success` is the sighting time.
- **alt-bitnodes** becomes a sightings source too. Each address takes the time of the newest snapshot that contains it, and the default window drops from 8 days to the freshness window.
- **Merge and import**: sightings are deduplicated by normalised `(address, port)`, and the import keeps the newest time per source. Every fresh address with a P2P user-agent is upserted as a node, **including onion, I2P and CJDNS**, which never go to Shodan. Fresh clearnet addresses are then also looked up in Shodan (`--ips`, as today), which adds the banner, ports and geo. Classification and CVE linking use the P2P user-agent, so overlay and Shodan-less nodes count for versions and CVEs.
- **Schema** (migration 011): `nodes.ip` is widened to hold onion and I2P names, a `nodes.network` column is added (ipv4/ipv6/onion/i2p/cjdns), `nodes.last_reachable_at` is added (newest sighting from any source), and a `node_sightings` table stores per-source first and last sighting.
- IP-only consumers skip overlay networks: Shodan lookups, MaxMind geo, AbuseIPDB, blocklists and `ip_numeric`.
- **Ingestion chain**: `fetch-alt-bitnodes` becomes `fetch-peers` (all sources; one failing source does not stop the others), followed by a new `import-sightings` stage before the Shodan scan.
- API: `/nodes` accepts `network` and `reachable_within_hours` filters and returns `network`, `last_reachable_at` and per-source sightings. Defaults do not change.
- **BREAKING (data semantics)**: the number of nodes grows by tens of thousands of Shodan-less and overlay rows. Dashboards and stats that count "all nodes" change meaning. Stats gain a per-network breakdown and a fresh-only count.

## Capabilities

### New Capabilities
- `peer-sightings`: the source-agnostic sighting model, freshness window, merge and dedup rules, the bitnod.es and peer-observer adapters, and importing P2P-only nodes (including overlay networks) without Shodan.

### Modified Capabilities
- `peer-sources`: alt-bitnodes emits timestamped sightings, the default window follows `PEER_FRESH_HOURS`, and overlay addresses are kept for the sightings path (the `--ips` list stays clearnet-only).
- `ingestion-scheduler`: the chain becomes fetch-peers → import-sightings → scan-ips (fresh clearnet only) → db-import → … and the freshness report adds per-source and per-network counts.
- `database-storage`: nodes can hold overlay addresses, plus `network`, `last_reachable_at` and the `node_sightings` table.
- `ip-enrichment`: candidate selection excludes non-IP networks.
- `node-list-filtering`: adds the `network` and `reachable_within_hours` filters.
- `ip-list-scan`: the dump lists every address looked up, hits and misses, so misses are not looked up again every day.

## Impact

- Code: `src/peers/` (new `sightings.py`, `bitnodes_csv.py`, `peer_observer.py`, refactor of `alt_bitnodes.py`, `fetch.py`), `src/db/models.py`, `src/db/connection.py` (`_migrate_schema`), `migrations/versions/011_*`, a new `src/db/sightings_import.py` plus a `db-import-sightings` CLI command, `scripts/run_ingestion.py`, `src/enrichers/service.py`, `src/geoip.py` callers, `src/web/routers/nodes.py` and `stats.py`, the frontend node table and drawer (address display, network pill).
- External: one daily GET to bitnod.es. The operator and licence are not stated (the site credits the ayeowch/bitnodes crawler). We keep the raw CSV private and never redistribute it, and our published datasets credit the source. peer-observer data needs `connectivity-check` deployed on our instance and its output reachable from the CT. That is a separate spec and must land first. Until then the adapter is built and tested but runs `disabled`.
- Privacy: onion and I2P nodes are public in `/nodes` from the first release, like clearnet ones. Their exploitability fields fall under the same per-IP gate (`gate-per-ip-exploitability`).
- Follow-up specs: (a) deploy peer-observer connectivity-check and expose its output, which comes before this change's peer-observer source is enabled; (b) make the dashboard count only fresh nodes by default.
- Ops: the first import adds about 25–35k rows. Backup before the first run. The `nodes.ip` widening changes the column type on PostgreSQL.
