# peer-sightings Specification

## Purpose
TBD - created by archiving change peer-observer-altbitnodes-merge. Update Purpose after archive.
## Requirements
### Requirement: Normalised sighting model
Every peer source SHALL produce sightings with `address`, `port`, `network`, `seen_at` (UTC), `source`, and optionally `user_agent`, `protocol_version`, `services` and `height`. Addresses SHALL be normalised before use:
- IPv4 and IPv6 in canonical form, IPv6 compressed and unbracketed;
- `fc00::/8` classified as `cjdns`;
- onion v3 lower-cased (56 base32 characters + `.onion`);
- I2P lower-cased `*.b32.i2p`.

Onion v2, non-global clearnet addresses, ports outside 1–65535 (port 0 allowed only for I2P) and unparseable addresses SHALL be rejected and counted by reason.

#### Scenario: Bracketed and unbracketed IPv6 agree
- **WHEN** one source reports `[2001:db8::1]:8333` and another reports `2001:0db8:0:0::1` with port 8333
- **THEN** both SHALL normalise to address `2001:db8::1`, port 8333, network `ipv6`

#### Scenario: Overlay addresses kept
- **WHEN** a source reports a v3 `.onion` address and a `.b32.i2p` address
- **THEN** both SHALL become sightings with network `onion` and `i2p` respectively

#### Scenario: Private address rejected
- **WHEN** a source reports `10.0.0.5:8333`
- **THEN** no sighting SHALL be produced and the run summary SHALL count it as `non_global`

### Requirement: Freshness window
Only sightings with `seen_at ≥ now − PEER_FRESH_HOURS` (default 48) SHALL be produced by an adapter. Older rows SHALL be counted as `stale` and discarded.

#### Scenario: Stale bitnod.es row dropped
- **WHEN** the bitnod.es CSV holds a row with `export_date` 30 days ago
- **THEN** it SHALL NOT produce a sighting and the summary SHALL count it as stale

#### Scenario: Window configurable
- **WHEN** `PEER_FRESH_HOURS=24`
- **THEN** every adapter SHALL apply a 24-hour window

### Requirement: bitnod.es daily CSV source
The system SHALL download `https://bitnod.es/csv/bitcoin_nodes_<today UTC>.csv`, falling back to the previous day's file on HTTP 404. It SHALL send the project User-Agent, use a timeout, and retry on 5xx and connection errors. It SHALL cache the raw file under `<INPUT_DIR>/peers/bitnodes/` and SHALL NOT download a date already cached. Cached files older than 7 days SHALL be pruned.

Each row's `seen_at` SHALL be its `export_date` at 00:00 UTC. `user_agent`, `protocol_version`, `services` and `block_height` SHALL map to the sighting fields. `country` and `isp` SHALL be ignored. The source SHALL be skipped when `BITNODES_CSV_ENABLED` is false.

#### Scenario: Today's file not yet published
- **WHEN** today's file returns 404 and yesterday's returns 200
- **THEN** yesterday's file SHALL be used, and the summary SHALL name the date used

#### Scenario: Header changes
- **WHEN** the CSV lacks `ip_address`, `port` or `export_date`
- **THEN** the source SHALL fail with `schema-mismatch` and the other sources SHALL still run

### Requirement: peer-observer connectivity export source
The system SHALL read, for each prefix in `PEER_OBSERVER_S3_PREFIXES`, `reachable.meta.json` and then `reachable.csv` (format defined by `peer-observer-connectivity-export`), using the standard AWS credential env vars. As a local alternative it SHALL read a `reachable.csv` from `PEER_OBSERVER_CONNECTIVITY_FILE` (confined to `INPUT_DIR`).

Each row SHALL produce a sighting with `seen_at` = `last_success` and the user-agent, protocol version, services and start height from the row. Its source SHALL be `peer-observer:<site>`. When neither variable is set, the source SHALL be reported as `disabled`, not failed.

#### Scenario: Unknown export format
- **WHEN** a site's meta has `format` 2
- **THEN** that site SHALL fail with `schema-mismatch` and the other sites and sources SHALL still run

#### Scenario: Stale export
- **WHEN** a site's meta `generated_at` is older than `PEER_FRESH_HOURS`
- **THEN** the site SHALL be reported as `stale` and SHALL yield no sightings

#### Scenario: Source not configured
- **WHEN** neither `PEER_OBSERVER_S3_PREFIXES` nor `PEER_OBSERVER_CONNECTIVITY_FILE` is set
- **THEN** the fetch SHALL report peer-observer as `disabled` and exit 0 if another source succeeded

### Requirement: Multi-source fetch and merge
`python -m src.peers.fetch peers [--dry-run]` SHALL run every enabled source and merge the sightings, keeping the newest sighting per `(address, port, source)`. It SHALL write:
- the merged sightings as JSONL under `<INPUT_DIR>/peers/sightings.jsonl`;
- an `--ips` list `<INPUT_DIR>/peers/shodan-candidates.txt` with fresh clearnet addresses only.

A failing source SHALL be reported and SHALL NOT stop the others. The command SHALL exit 1 only when every enabled source failed, and in that case it SHALL leave the previous outputs untouched. `--dry-run` SHALL print counts per source and network without writing.

#### Scenario: One source down
- **WHEN** bitnod.es times out on every attempt and alt-bitnodes succeeds
- **THEN** the outputs SHALL be written from alt-bitnodes (and peer-observer if enabled), the summary SHALL mark bitnod.es as failed, and the exit status SHALL be 0

#### Scenario: Same node in two sources
- **WHEN** alt-bitnodes and bitnod.es both report `1.2.3.4:8333` within the window
- **THEN** the JSONL SHALL hold one line per source for that address, and the Shodan candidate list SHALL hold it once

#### Scenario: Overlay not sent to Shodan
- **WHEN** the merge holds onion, I2P and CJDNS sightings
- **THEN** none of them SHALL appear in `shodan-candidates.txt`

### Requirement: Shodan candidate selection
The Shodan candidate list SHALL be ordered so that addresses with no `shodan_checked_at` come first, then those with the oldest `shodan_checked_at`. Addresses checked within `SHODAN_RECHECK_DAYS` (default 7) SHALL be left out. Example IPs SHALL be left out. After the fresh peer candidates, the list SHALL add clearnet nodes already known from Shodan (they carry a banner) whose `shodan_checked_at` is NULL or older than `min(SHODAN_RECHECK_DAYS, STALE_THRESHOLD_DAYS − 1)` days (minimum 1), never-checked IPs first, listing every known port of each IP, excluding IPs already in the peer candidates and overlay networks. The one-day margin ensures a daily run looks a node up before its scan freshness expires.

#### Scenario: Recently checked address skipped
- **WHEN** a fresh clearnet address has `shodan_checked_at` two days ago
- **THEN** it SHALL NOT appear in `shodan-candidates.txt`

#### Scenario: Shodan-only node re-checked
- **WHEN** a node with a Shodan banner on port 8332 was last looked up 10 days ago and no peer source sighted it
- **THEN** it SHALL appear in `shodan-candidates.txt` after every peer candidate

#### Scenario: Re-checked before it goes stale
- **WHEN** a Shodan-only node was scanned and looked up 6 days and 1 hour ago, with both windows at their defaults
- **THEN** it SHALL be in today's candidates

#### Scenario: Every known port kept
- **WHEN** a due IP has banners on ports 18444 and 18445
- **THEN** the candidates SHALL list both, so the scanner keeps both services

#### Scenario: Node without Shodan data not re-checked
- **WHEN** a clearnet node has no banner (it came only from sightings) and no fresh sighting
- **THEN** it SHALL NOT appear in `shodan-candidates.txt`

### Requirement: Sightings import without Shodan
`python -m src.db.cli db-import-sightings <file> [--dry-run]` SHALL read the JSONL (path confined to `INPUT_DIR`) and, per address:
- create the node if it is missing, with `network`, `first_seen` and the `peer-sightings` tag;
- upsert one `node_sightings` row per source, raising `last_seen` and never lowering it;
- set `nodes.last_reachable_at` to the newest sighting;
- set `nodes.user_agent` from the newest sighting carrying one when it is newer than the node's Shodan data;
- recompute `risk_level`, `is_vulnerable`, `has_exposed_rpc` and `is_dev_version` with the shared classification rule, without moving `nodes.last_seen`.

It SHALL record a `Scan` row whose `queries_executed` is `json-import:sightings:<sources>` (the import provenance prefix). `--dry-run` SHALL print new and updated node counts per network and write nothing.

#### Scenario: Onion node created from bitnod.es
- **WHEN** the JSONL holds a fresh onion address with user-agent `/Satoshi:0.21.0/` that is not in the DB
- **THEN** a node SHALL be created with network `onion`, `user_agent` `/Satoshi:0.21.0/`, `is_vulnerable` true per the catalog, and no Shodan, geo or reputation data

#### Scenario: Older sighting does not move timestamps back
- **WHEN** a node's alt-bitnodes sighting has `last_seen` T and the import holds an alt-bitnodes sighting at T − 1 h
- **THEN** `last_seen` and `nodes.last_reachable_at` SHALL stay T

#### Scenario: Fresh handshake beats old banner
- **WHEN** a node's Shodan data is from 20 days ago with `/Satoshi:25.0.0/`, and a 3-hour-old sighting reports `/Satoshi:28.1.0/`
- **THEN** `nodes.user_agent` SHALL become `/Satoshi:28.1.0/` and the classification SHALL be recomputed from it

#### Scenario: Re-import is idempotent
- **WHEN** the same JSONL is imported twice
- **THEN** the second run SHALL create no nodes and change no timestamps

