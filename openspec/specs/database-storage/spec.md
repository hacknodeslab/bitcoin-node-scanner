# database-storage Specification

## Purpose

Defines the SQLAlchemy persistence layer: connection management across SQLite/PostgreSQL, and the models and bulk operations for nodes, scan sessions, the NVD CVE catalog, node↔CVE vulnerability links, and Nostr relay CDN-recon data.
## Requirements
### Requirement: Database connection management

The system SHALL support connections to PostgreSQL and SQLite via a standard connection URL. The connection SHALL use connection pooling to optimise performance.

#### Scenario: Successful PostgreSQL connection
- **WHEN** DATABASE_URL is configured as `postgresql://user:pass@host:port/dbname`
- **THEN** the system establishes a connection with an active connection pool

#### Scenario: Successful SQLite connection
- **WHEN** DATABASE_URL is configured as `sqlite:///path/to/database.db`
- **THEN** the system creates or opens the SQLite database file

#### Scenario: Database not configured
- **WHEN** DATABASE_URL is not set
- **THEN** the system runs in file-only mode without attempting a database connection

#### Scenario: Failed connection
- **WHEN** DATABASE_URL is configured but the connection fails
- **THEN** the system logs the error and continues in file-only mode with a warning

### Requirement: Node persistence

The system SHALL persist scanned Bitcoin node information with deduplication by IP and port.

#### Scenario: Save a new node
- **WHEN** a node is scanned whose IP does not exist in the database
- **THEN** a record is created with IP, port, country, ASN, version, banner, first_seen=now, last_seen=now

#### Scenario: Update an existing node
- **WHEN** a node is scanned whose IP already exists in the database
- **THEN** last_seen, version and other mutable fields are updated; first_seen stays untouched

#### Scenario: Persist geographic metadata
- **WHEN** a node is saved
- **THEN** country_code, country_name, city, latitude, longitude, asn and asn_name are stored

### Requirement: Scan session tracking

The system SHALL create a scan session record grouping all nodes found in one run.

#### Scenario: Create a scan session
- **WHEN** a new scan starts
- **THEN** a scan record is created with timestamp, executed queries and configuration metadata

#### Scenario: Associate nodes to the session
- **WHEN** nodes are found during a scan
- **THEN** each node is linked to the session via the scan_nodes relation table

#### Scenario: Record session statistics
- **WHEN** a scan finishes
- **THEN** the session is updated with total_nodes, critical_nodes, credits_used, duration_seconds

### Requirement: Vulnerability tracking

The system SHALL record vulnerabilities detected on each node by linking them to catalog entries (`cve_entries`, from NVD and Bitcoin Core advisories). The link materialises in the `node_vulnerabilities` table via the `cve_id` column (FK to `cve_entries.cve_id`). The link SHALL be created only for Bitcoin Core-family nodes (user-agent `/Satoshi:X.Y[.Z]…`), using the Core version extracted from the user-agent, when that version is covered by some entry's `affected_versions` range. Nodes without a Core user-agent (non-Bitcoin services, empty user-agent) SHALL NOT receive links, even if their `version` field falls in a range. If the version stops being covered between scans, or the node stops being Core-family, the corresponding link SHALL be marked as resolved (`resolved_at = now`).

#### Scenario: Record a vulnerability detected during node upsert
- **WHEN** a node with user-agent `/Satoshi:0.21.0/` is persisted and a CVE exists in `cve_entries` whose range covers `0.21.0`
- **THEN** a row is created (or kept active) in `node_vulnerabilities` with `node_id`, `cve_id`, `detected_at = now`, `detected_version = "0.21.0"`, `resolved_at = NULL`

#### Scenario: Non-Bitcoin service receives no Core CVEs
- **WHEN** a node with user-agent `SimpleHTTPServer` and `version = "0.6"` is persisted
- **THEN** no rows are created in `node_vulnerabilities` and `is_vulnerable` is `False`

#### Scenario: Resolve a vulnerability when the node upgrades
- **WHEN** a node previously linked to a CVE is rescanned with a Core version no longer in the affected range, or with a user-agent that is no longer Core-family
- **THEN** the corresponding `node_vulnerabilities` row gets `resolved_at = now` and is not duplicated

#### Scenario: Query a node's active vulnerabilities
- **WHEN** a node's active vulnerabilities are requested
- **THEN** the CVEs whose `node_vulnerabilities` rows have `resolved_at IS NULL` are returned, ordered by `cve_entries.cvss_score DESC` (NULLs last)

#### Scenario: Unparseable version produces no links
- **WHEN** a node with user-agent `/Satoshi:dev-build/` (no extractable version) is persisted
- **THEN** no rows are created in `node_vulnerabilities` and no error is raised

### Requirement: NVD CVE catalog with structured affected versions

The `cve_entries` catalog SHALL store, for each entry, the affected version list as structured JSON. Each item optionally carries `cpe` (original CPE 2.3 string, NVD entries only), `version` (exact version), `start_inc`, `start_exc`, `end_inc`, `end_exc` (range bounds). Each row SHALL record a `source` (`nvd`, `bitcoincore` or `both`) and, when applicable, `advisory_url`. From NVD only entries whose CPE product is Bitcoin Core (`bitcoin:bitcoin`, `bitcoin:bitcoin_core`, `bitcoincore:bitcoin_core`) SHALL be kept. Pure catch-all entries (CPE with `version=*` or `-` and no range bounds) SHALL be discarded to avoid massive false positives.

#### Scenario: Refresh stores a structured range
- **WHEN** `NVDService._refresh()` receives a CVE with `cpeMatch.versionStartIncluding = "0.20.0"` and `versionEndExcluding = "0.21.2"`
- **THEN** the entry in `cve_entries.affected_versions` includes an object with `start_inc = "0.20.0"` and `end_exc = "0.21.2"`

#### Scenario: Refresh discards non-Bitcoin-Core CPEs
- **WHEN** a CVE returns `cpe:2.3:a:copay:copay_bitcoin_wallet:*` as its only entry
- **THEN** the CVE is omitted from the catalog (no row is inserted in `cve_entries`)

#### Scenario: Refresh discards pure catch-all entries
- **WHEN** a CVE returns `cpe:2.3:a:bitcoin:bitcoin_core:*:*:*:*:*:*:*:*` with no `versionStart*` or `versionEnd*`
- **THEN** that entry is discarded and, if the CVE has no other valid entries, it is omitted from the catalog

#### Scenario: Existing rows after the migration
- **WHEN** the migration adding `source` and `advisory_url` is applied
- **THEN** existing rows keep `source = "nvd"` and `advisory_url = NULL`

### Requirement: Backfill command for CVE linking

The system SHALL expose the CLI subcommand `python -m src.db.cli db-link-cves`, which walks all persisted nodes and applies the CVE matcher — with the same Core-family rule as the upsert — to create/resolve links in `node_vulnerabilities` and recompute `is_vulnerable`.

#### Scenario: Backfill populates existing nodes
- **WHEN** the DB holds Core nodes without links and a populated `cve_entries`, and `db-link-cves` runs
- **THEN** rows are created in `node_vulnerabilities` for every (node, CVE) pair whose Core version is covered, and the command reports the counts of created and resolved links

#### Scenario: Backfill resolves links on non-Core nodes
- **WHEN** the DB holds an `OpenSSH` node with active links to Bitcoin Core CVEs and `db-link-cves` runs
- **THEN** those links get `resolved_at = now` and the node is left with `is_vulnerable = False`

#### Scenario: Backfill scoped to one scan
- **WHEN** `db-link-cves --scan-id 5` is invoked
- **THEN** only the nodes associated with scan 5 are processed (via `scan_nodes`)

### Requirement: Bulk operations

The system SHALL support bulk operations for efficient insertion of large data volumes.

#### Scenario: Bulk node insert
- **WHEN** more than 100 nodes are processed in a scan
- **THEN** bulk insert is used in batches of 100 records to optimise performance

#### Scenario: Atomic transactions
- **WHEN** an error occurs during a bulk insert
- **THEN** the whole transaction is rolled back and the error is logged


### Requirement: Example node flag column
The `nodes` table SHALL include an `is_example` column of type `BOOLEAN`, `NOT NULL`, with default `FALSE`, and SHALL be indexed to support efficient `WHERE is_example = ?` filtering.

#### Scenario: Fresh database has the column
- **WHEN** a fresh database is created via SQLAlchemy `Base.metadata.create_all`
- **THEN** the `nodes` table SHALL contain an `is_example` boolean column with `NOT NULL DEFAULT 0` (SQLite) or `NOT NULL DEFAULT FALSE` (PostgreSQL)

#### Scenario: Existing database is upgraded in-place
- **WHEN** the application starts against an existing database whose `nodes` table lacks the `is_example` column
- **THEN** the system SHALL issue an `ALTER TABLE nodes ADD COLUMN is_example BOOLEAN NOT NULL DEFAULT 0` (or PostgreSQL equivalent) and continue startup without manual intervention

#### Scenario: Concurrent startup migrations are serialized
- **WHEN** two processes invoke `init_db()` concurrently against the same PostgreSQL instance
- **THEN** the system SHALL acquire `pg_advisory_xact_lock` before issuing any DDL, hold it for the duration of `Base.metadata.create_all` plus the additive migration, and release it on transaction commit/rollback so only one process runs DDL at a time

#### Scenario: DDL failures fail fast
- **WHEN** `Base.metadata.create_all` or the additive migration raises any exception during `init_db()`
- **THEN** the exception SHALL propagate to the caller (the function MUST NOT log-and-return-False) so the surrounding process can exit instead of continuing against a half-migrated schema

#### Scenario: Index exists for filter queries
- **WHEN** the `nodes` table has been created or upgraded
- **THEN** an index SHALL exist on `is_example` so that `SELECT ... WHERE is_example = false` does not require a full table scan

### Requirement: Nostr relay persistence

The system SHALL persist Nostr relays in a dedicated `nostr_relays` table keyed by host, storing `verdict`, `providers`, resolved `ips`, and `first_seen`/`last_seen` timestamps, with indexes on `host`, `verdict`, and `last_seen`. This table SHALL be independent of the `Node` table.

#### Scenario: Relay row stored

- **WHEN** a scan dump is imported
- **THEN** each result is stored as a `nostr_relays` row with its host, verdict, providers, ips, and timestamps

#### Scenario: Host uniqueness

- **WHEN** a host already exists in `nostr_relays`
- **THEN** importing a new result for that host updates the existing row (verdict/providers/ips/last_seen) rather than inserting a duplicate

### Requirement: Nostr scan session tracking

The system SHALL record each Nostr scan as a row in a dedicated `nostr_scans` table capturing the source list reference, `total`, `resolved`, `behind_any_cdn`, a timestamp, and a status, independent of the `Scan` table.

#### Scenario: Scan session created on import

- **WHEN** a scan dump is imported
- **THEN** a `nostr_scans` row is created with the scan's totals and timestamp

#### Scenario: Latest scan resolvable

- **WHEN** the stats/list endpoints query Nostr data
- **THEN** they can identify the most recent `nostr_scans` session to scope results to the latest scan

### Requirement: IP reputation persistence
The system SHALL store IP reputation in an `ip_reputation` table with a unique `ip`, typed columns `abuse_confidence_score`, `abuse_total_reports`, `abuse_last_reported_at`, `blocklists` (JSON list), one `<source>_checked_at` timestamp per source (`abuseipdb_checked_at`, `blocklists_checked_at`), `reputation_enriched_at` (indexed), `first_enriched_at`, `updated_at`, and a `sources_json` column holding per-source status, timestamp, error and raw payload. The table SHALL have no foreign key to `nodes` and SHALL NOT add or change any column on `nodes`.

#### Scenario: Migration is additive
- **WHEN** migration `009` is applied to a database with existing nodes
- **THEN** the `nodes` table columns and rows SHALL be unchanged and `ip_reputation` SHALL exist empty

#### Scenario: Unique IP enforced
- **WHEN** a second insert for an IP that already has a row is attempted
- **THEN** the repository SHALL update the existing row instead

### Requirement: Enrichment quota persistence
The system SHALL store per-source daily call counts in an `enrichment_quota` table with columns `source`, `day_utc`, `calls`, and `exhausted` (set when the provider reports the day's budget gone, e.g. HTTP 429), unique on `(source, day_utc)`.

#### Scenario: Counter increments per call
- **WHEN** three AbuseIPDB calls are made on the same UTC day
- **THEN** the `(abuseipdb, <day>)` row SHALL have `calls = 3`

### Requirement: Job type on background jobs
The `scan_jobs` table SHALL have a non-null `job_type` column with default `'scan'`; migration `009` SHALL set existing rows to `'scan'`.

#### Scenario: Existing jobs default to scan
- **WHEN** migration `009` runs on a database with existing scan jobs
- **THEN** every existing job SHALL have `job_type = 'scan'`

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

