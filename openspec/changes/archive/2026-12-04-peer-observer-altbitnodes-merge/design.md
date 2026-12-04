## Context

Today's daily chain (`scripts/run_ingestion.py`) is fetch-alt-bitnodes → `--ips` Shodan scan → db-import → db-reclassify → db-link-cves → enrich-geo → db-enrich-ips → freshness. The fetcher (`src/peers/alt_bitnodes.py`) builds an 8-day union of alt-bitnodes snapshots, drops onion/I2P/CJDNS, and writes a plain `host:port` list. A node reaches the DB only if Shodan has it, which is about 26% of known addresses (measured with peer-observer in July). Nothing records whether an address answered recently: `nodes.last_seen` has `onupdate=_utcnow` and moves whenever any stage writes the row.

Three crawlers observe the network with a real P2P handshake:

| Source | Access | Time field | Networks | Handshake fields |
|---|---|---|---|---|
| alt-bitnodes (ours) | `GET /api/v1/snapshots/`, about every 40 min | snapshot timestamp | clearnet today | `[protocol, user_agent, connected_since, services]` per key |
| peer-observer (our instance; export added by `peer-observer-connectivity-export`) | `reachable.csv` in S3, one prefix per site | `last_success` of a non-cached successful handshake | IPv4/IPv6 only (upstream does not try overlay) | `version_useragent`, `version_version`, `version_services`, `version_start_height` |
| bitnod.es | `https://bitnod.es/csv/bitcoin_nodes_YYYY-MM-DD.csv` daily, no index (`/csv/` is 403) | `export_date` (date only) | IPv4, IPv6, `.onion`, `.i2p` | `user_agent`, `protocol_version`, `services` (decimal), `block_height` |

The 2026-12-04 bitnod.es file has 83,924 rows, but only 25,514 have an `export_date` of 12-03 or 12-04. The rest go back to October. bitnod.es names no operator or licence, and credits the ayeowch/bitnodes crawler.

Constraints: the decision recorded on 2026-12-03 keeps aggregated time series and no per-IP history. The per-IP exploitability gate (`gate-per-ip-exploitability`) applies to any address we publish. Shodan host lookups cost no credits but are paced at about 1 req/s.

## Goals / Non-Goals

**Goals:**
- One sighting model shared by every source, plus a single freshness rule (`PEER_FRESH_HOURS`, default 48).
- Every fresh address with a P2P user-agent becomes or updates a node, without needing Shodan. Overlay networks are included.
- Per-source provenance and a `last_reachable_at` that really means "answered a handshake".
- Shodan time goes to fresh clearnet addresses not looked up recently.

**Non-Goals:**
- Our own Tor/I2P/CJDNS crawler (separate change, funding-dependent).
- Deploying peer-observer's `connectivity-check` and exposing its output to the CT. That is a separate spec that must land first. Until it does, the peer-observer adapter ships `disabled`, and its tests run on a fixture built from the upstream CSV header.
- Lightning or ecash mints.
- Per-IP sighting history. Only first and last per source are kept.
- Changing default dashboard counts to fresh-only. That is a separate follow-up spec; this change only adds the filter and the `reachable_48h` count it will need.

## Decisions

### D1. A `Sighting` record and one adapter per source
`src/peers/sightings.py` defines `Sighting(address, port, network, seen_at, source, user_agent=None, protocol_version=None, services=None, height=None)` and `normalise(address)`, which returns the canonical form plus the network:
- IPv4 and IPv6 go through `ipaddress`; IPv6 is stored compressed and unbracketed.
- CJDNS is `fc00::/8`.
- onion is lower-case, v3 only (56 base32 chars + `.onion`). v2 is rejected.
- I2P is lower-case `*.b32.i2p`.
- Non-global clearnet addresses are rejected.

Each adapter (`alt_bitnodes.py`, `bitnodes_csv.py`, `peer_observer.py`) yields sightings and applies the window itself, so stale rows never leave the adapter.
*Alternative:* merge raw per-source files at the end. Rejected, because freshness and parsing would then be repeated in the importer for each source.

### D2. Freshness: a sighting counts if `seen_at ≥ now − PEER_FRESH_HOURS`
- alt-bitnodes: `seen_at` is the newest in-window snapshot that contains the key. The fetcher already caches per snapshot, so the snapshot timestamp is available. The snapshot window default becomes `PEER_FRESH_HOURS`. `ALT_BITNODES_WINDOW_DAYS` still overrides the `--ips` union for manual use.
- bitnod.es: `export_date` has no time, so `seen_at` is that date at 00:00 UTC. This is the conservative choice: with 48 h it keeps today and yesterday, and the day before only early in the day.
- peer-observer: `seen_at` is `last_success` from the export, which already holds only successful, non-cached handshakes.
*Alternative:* per-source windows. Rejected for now, since one number is easier to explain in the methodology. The env var can be split later.

### D3. bitnod.es retrieval
Once per run, GET today's file, and fall back to yesterday's on 404 (the publish time is unknown). Requests send the project User-Agent, use a timeout, and retry 3 times on 5xx or connection errors. The raw file is cached under `<INPUT_DIR>/peers/bitnodes/<date>.csv` (gitignored, pruned after 7 days) and never redistributed. If a file for today is already cached, nothing is fetched. `services` is decimal in the CSV and is stored as a string, as `nodes.services` already is. The `country` and `isp` columns are ignored: nodes already keep Shodan geo and MaxMind geo apart, and a third geo source would blur that.

### D4. peer-observer retrieval
The adapter reads the reduced export defined by `peer-observer-connectivity-export`: `reachable.csv` plus `reachable.meta.json` (format 1). The raw connectivity-check CSV is never read here.
- Remote: `PEER_OBSERVER_S3_PREFIXES` is a comma-separated list of `s3://bucket/<site>/` prefixes, one per peer-observer site. Each is read with `boto3` using the standard AWS env vars (a reader key limited to that bucket).
- Local: `PEER_OBSERVER_CONNECTIVITY_FILE` is a `reachable.csv` under `INPUT_DIR`, for tests and manual runs.

The meta is read first. A `format` other than 1 fails that site with `schema-mismatch`. A `generated_at` older than the freshness window is reported as `stale` and yields no sightings. Each row's `seen_at` is `last_success`. Each site becomes the source name `peer-observer:<site>`, so per-site provenance survives the merge. When nothing is configured, the source is reported as `disabled`, not failed.
*Alternative:* HTTPS with a bearer token through web01, or an SSH pull from frodo. Rejected in the export change (D4 there), because S3 needs no inbound access and scales to more sites.

### D5. Schema (migration 011, mirrored in `_migrate_schema`)
- `nodes.ip` becomes `String(100)`. Onion v3 is 62 chars and I2P b32 is 60. The column keeps its name, because a rename would ripple through every query, the API payload and the frontend, and it still holds "the address".
- `nodes.network String(8)`: `ipv4|ipv6|onion|i2p|cjdns`. Backfilled from `ip`. Indexed.
- `nodes.last_reachable_at DateTime NULL`: the newest sighting from any source. Indexed. Unlike `last_seen`, it is written only by the sightings import.
- `nodes.shodan_checked_at DateTime NULL` (see D7).
- `node_sightings`: `id`, `node_id` (FK `nodes.id` ON DELETE CASCADE), `source String(20)`, `first_seen`, `last_seen`, `user_agent String(255)`, `protocol_version`, `services String(50)`, `height Integer`. Unique on `(node_id, source)`. This is one row per node and source, updated in place, which keeps per-IP history at "first/last per source" and nothing more.

### D6. Import: `db-import-sightings`, and which user-agent wins
A new command `python -m src.db.cli db-import-sightings <merged.jsonl>` and an `import-sightings` stage. The fetch step writes the merged sightings as JSONL under `INPUT_DIR`, with one line per `(address, port, source)` and only the newest sighting per key.

The import:
- re-validates the file (addresses normalised and network recomputed, rows outside the window dropped, repeats collapsed to the newest per address, port and source);
- upserts the node by `(address, port)`, creating it with `network`, `first_seen`/`last_seen` from its sightings, the Core `version` from its user-agent and the `peer-sightings` tag when it is new;
- upserts `node_sightings`, raising `last_seen` only (never lowering it) and setting `first_seen` only on insert;
- sets `nodes.last_reachable_at = max(existing, newest sighting)`;
- sets `nodes.user_agent` from the newest sighting that carries one, when that sighting is newer than the node's Shodan data;
- recomputes the classification with `compute_risk_level` and writes it through `update_derived_fields`, so `last_seen` keeps its meaning;
- records a `Scan` row (`queries_executed = "json-import:sightings:<sources>"`, import-scan-provenance).

The Shodan `db-import` that runs later keeps the P2P user-agent if `last_reachable_at` is newer than the Shodan match `timestamp`. A fresh handshake beats a cached banner.
*Alternative:* always prefer Shodan's `product`. Rejected: Shodan banners can be weeks old, and the P2P user-agent is the only identity signal we accept (`node-classification-evidence`).

### D7. Shodan scope and `shodan_checked_at`
`fetch-peers` also writes the `--ips` list: fresh clearnet addresses only, ordered by never checked first, then oldest `shodan_checked_at`, and capped by `INGESTION_MAX_IPS`. Addresses checked within `SHODAN_RECHECK_DAYS` (default 7) are left out.

The scanner's `--ips` dump gains a `lookups` list with every address it looked up, hits and misses. `db-import` stamps `shodan_checked_at` on both. Without this, the roughly 74% of addresses Shodan does not have would be looked up again every day, at about 1 s each.

### D8. IP-only consumers skip overlay networks
Shodan lookups, `enrich-geo`, `db-enrich-ips` candidate selection and the `ip_numeric` computation all filter `network IN ('ipv4','ipv6')`. CJDNS is IPv6-shaped but not globally routable, so it is excluded too. Each consumer checks this itself, rather than relying on the input list being clean.

### D9. API and dashboard
- `/nodes` gains `network=<csv>` and `reachable_within_hours=<1-720>` filters (query-bar keys too), and the payload gains `network`, `last_reachable_at` and `sightings: [{source, first_seen, last_seen}]`. The detail view only shows the source user-agent.
- `/stats` adds `by_network` and `reachable_48h`. Defaults are unchanged.
- The frontend truncates long addresses with the full value in a tooltip, and shows a network pill.
- Overlay nodes are public in `/nodes` from the first release, before the funding pitch, under the same rules as clearnet: the address and the network are visible, and per-node exploitability (risk, CVEs, exposed RPC) stays behind the existing per-IP gate.

## Risks / Trade-offs

- [bitnod.es has no licence or operator stated] → Use it for internal merge only. Keep raw files private. Credit "bitnod.es (ayeowch/bitnodes crawler)" in METHODOLOGY. Set `BITNODES_CSV_ENABLED=false` to switch the source off. Ask the operator if contact is found.
- [bitnod.es becomes the dominant source and its biases (vantage, crawl method) leak into our numbers] → Per-source counts in the freshness report and per-source sightings on each node, so an analysis can exclude it.
- [Row explosion: about 25–35k new nodes on the first run] → Backup before import (already in the chain). Bulk upsert in batches of 1000. The first run is manual with `--dry-run` counts.
- [Stats readers compare old and new totals] → Changelog entry, `by_network` breakdown, and the `reachable_48h` count shown next to the total.
- [Overlay addresses are long-lived identifiers. Publishing them along with an old version is as sensitive as an IP] → Same gate. `/nodes` never exposes them more freely than clearnet IPs.
- [A date-only `export_date` lets a node seen at 23:59 count as 00:00] → Conservative bias: some fresh nodes are dropped, and no stale node gets in.
- [connectivity-check CSV format changes upstream] → Header-name parsing, a required-columns check, and a clear `schema-mismatch` failure for that source only.
- [Two refreshes of the same node in one run (sightings, then Shodan)] → Each writes disjoint fields. Classification is recomputed in both and in db-reclassify, which is idempotent.

## Migration Plan

1. Deploy code with migration 011 (deploy.sh runs alembic). The columns are nullable. The `network` backfill is a single UPDATE derived from `ip`.
2. On the CT: `python -m src.peers.fetch peers --dry-run` prints per-source fresh counts. Then a real `python -m src.peers.fetch peers` writes `sightings.jsonl` (it imports nothing), and `db-import-sightings --dry-run` prints new and updated nodes per network.
3. Backup, then the real import, then `db-reclassify` and `db-link-cves`. Check `/stats` `by_network`.
4. Switch the chain (`run_ingestion.py`) to fetch-peers → import-sightings. Enable the timer as already planned.

Rollback: restore the pre-import backup and revert. Migration 011 downgrade drops the new table and columns and cannot shrink `ip` while overlay rows exist, so a restore is the rollback.

## Open Questions

- Resolved 2026-12-04: `network`, `last_reachable_at` and `reachable_within_hours` are public (reachability is not exploitability); the per-node `sightings` list is gated with the other per-node records. `docs/data-policy.md` says so.

- bitnod.es publication time, to schedule the timer after it rather than relying on the yesterday fallback.
