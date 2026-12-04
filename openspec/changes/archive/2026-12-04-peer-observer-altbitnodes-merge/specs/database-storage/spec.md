## ADDED Requirements

### Requirement: Overlay network addresses on nodes
`nodes.ip` SHALL hold any normalised peer address up to 100 characters (IPv4, IPv6, onion v3, I2P b32). `nodes.network` SHALL record `ipv4`, `ipv6`, `onion`, `i2p` or `cjdns`, and SHALL be backfilled for existing rows by migration 011 and by `_migrate_schema`. `ip_numeric` SHALL stay null for non-IP networks. Deduplication SHALL remain on `(ip, port)`.

#### Scenario: Onion node stored
- **WHEN** a node with a 62-character onion address is saved on SQLite or PostgreSQL
- **THEN** it SHALL be stored unchanged with network `onion` and a null `ip_numeric`

#### Scenario: Existing rows backfilled
- **WHEN** migration 011 runs on a DB with IPv4 and IPv6 nodes
- **THEN** each row SHALL get `network` `ipv4` or `ipv6`

### Requirement: Per-source sightings and reachability
The system SHALL store a `node_sightings` row per `(node_id, source)` with `first_seen`, `last_seen`, `user_agent`, `protocol_version`, `services` and `height`, deleted with its node. `nodes.last_reachable_at` SHALL be the newest `last_seen` across a node's sightings, and SHALL be written only by the sightings import. No per-event sighting history SHALL be stored.

#### Scenario: Second sighting from the same source
- **WHEN** a node already has an alt-bitnodes sighting and a newer one is imported
- **THEN** the same row SHALL be updated and no second row SHALL be created

#### Scenario: Node deleted
- **WHEN** a node is deleted
- **THEN** its sightings SHALL be deleted with it

### Requirement: Shodan lookup timestamp
`nodes.shodan_checked_at` SHALL record the last Shodan host lookup for the address, whether it was a hit or a miss. It SHALL be set by `db-import` from the dump's `lookups` list.

#### Scenario: Miss recorded
- **WHEN** a dump lists `5.6.7.8` under `lookups` and has no match for it
- **THEN** a node with that address SHALL get `shodan_checked_at` set and no other field changed
