# Peer sources and freshness

How Pesquisa learns which Bitcoin nodes exist and answer, beyond what Shodan
indexes (openspec `peer-observer-altbitnodes-merge` and
`peer-observer-connectivity-export`).

## Sources

| Source | What it is | Vantage | Networks | Sighting time | Handshake fields |
|---|---|---|---|---|---|
| `alt-bitnodes` | Our crawler (`ALT_BITNODES_URL`), one snapshot of reachable nodes every ~40 min | Our crawler host | clearnet today | timestamp of the newest snapshot holding the address | user-agent, protocol version, services |
| `bitnodes` | bitnod.es daily CSV `bitcoin_nodes_YYYY-MM-DD.csv` | Their crawler (credits ayeowch/bitnodes) | IPv4, IPv6, onion, I2P | `export_date` at 00:00 UTC (date only) | user-agent, protocol version, services, height |
| `peer-observer:<site>` | `reachable.csv` exported by our peer-observer node's connectivity-check, read from `s3://hacknodes-peer-observer-exports/<site>/` | Our peer-observer node (AWS) | IPv4, IPv6 | last successful, non-cached handshake | user-agent, protocol version, services, start height |

Every source is a **P2P handshake**: something connected to the node and got a
`version` message back. That is the same kind of contact any crawler makes.
Pesquisa itself never connects to the nodes; Shodan, MaxMind, AbuseIPDB and the
blocklists are queried about IPs, not the nodes.

peer-observer's connectivity-check is the one active probe we run: it tries a
handshake with each address gossiped to our node, from its AWS elastic IP,
with a 2 s connect / 5 s read timeout and at most one success per address per
hour. It does not try onion or I2P (upstream limitation).

## Freshness rule

A sighting counts only if it is within `PEER_FRESH_HOURS` (default **48 h**).
Older rows are dropped at the source adapter, so the bitnod.es file — which
accumulates rows months old — only contributes what it saw in the last two
days. bitnod.es dates have no time, so a row dated D counts as D 00:00 UTC:
some fresh nodes drop out, no stale node gets in.

`nodes.last_reachable_at` is the newest sighting from any source;
`/api/v1/nodes?reachable_within_hours=N` and `/api/v1/stats` (`reachable_count`)
use it. The dashboard's default view is wider: a node is **fresh** when it
was reachable within `PEER_FRESH_HOURS` *or* scanned within
`STALE_THRESHOLD_DAYS` (`src/node_freshness.py`; `/stats?scope=fresh`,
`/nodes?fresh=true`). `last_seen` is the last Shodan/scan observation; a node first created from sightings starts with its newest sighting time, and later sightings never move it.

## What a node gets without Shodan

Every fresh address with a P2P user-agent becomes a node — onion, I2P and
CJDNS included — with its network, user-agent and the classification and CVE
links derived from that user-agent. It has no banner, ports, geo or IP
reputation: those come from Shodan, MaxMind and the reputation sources, which
are only ever asked about IPv4/IPv6. Fresh clearnet addresses not looked up in
Shodan within `SHODAN_RECHECK_DAYS` (7) go to the daily `--ips` scan; misses
are remembered (`shodan_checked_at`) so they are not looked up again every day.
The same file then re-checks clearnet nodes Shodan already knows (exposed
RPC and other nodes no P2P crawler sees) once their last lookup is older than
`min(SHODAN_RECHECK_DAYS, STALE_THRESHOLD_DAYS − 1)` days, so a daily run
refreshes them before they go stale while Shodan still has them. A run that
fails or is capped by `INGESTION_MAX_IPS` can still let some go stale until
the next successful one.

When a peer source saw a node answer after Shodan captured its banner, the
P2P user-agent wins: a fresh handshake beats a cached banner.

## Who sees what

`network`, `last_reachable_at` and the `reachable_within_hours` filter are
public: a node answering a handshake carries no exploitability signal, and the
address is already public. The per-source `sightings` list of a node (which
source saw it and when) is a per-node record and needs a risk token, like the
rest of the gated fields (`docs/data-policy.md`).

## Provenance and history

`node_sightings` keeps one row per (node, source) with the first and last
sighting — no per-event history. Analyses can exclude a source (e.g. compare
counts with and without `bitnodes`) by filtering on it.

## bitnod.es terms

The site names no operator and no licence. We fetch one file per day with an
identifying User-Agent, keep the raw CSV private for 7 days
(`data/peers/bitnodes/`), never redistribute it, and credit "bitnod.es
(ayeowch/bitnodes crawler)" wherever results derived from it are published.
Turn the source off with `BITNODES_CSV_ENABLED=false`.

## Commands

```bash
python -m src.peers.fetch peers --dry-run      # per-source and per-network counts; writes no outputs (source caches still refresh)
python -m src.peers.fetch peers                # data/peers/sightings.jsonl + shodan-candidates.txt
python -m src.db.cli db-import-sightings data/peers/sightings.jsonl [--dry-run]
python -m src.scanner --ips data/peers/shodan-candidates.txt --source-tag peer-sightings
```

`scripts/run_ingestion.py` runs the same chain daily.
