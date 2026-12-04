# database-storage Specification

## Purpose

Defines the SQLAlchemy persistence layer: connection management across SQLite/PostgreSQL, and the models and bulk operations for nodes, scan sessions, the NVD CVE catalog, node↔CVE vulnerability links, and Nostr relay CDN-recon data.
## Requirements
### Requirement: Database connection management

El sistema SHALL soportar conexión a PostgreSQL y SQLite mediante URL de conexión estándar. La conexión SHALL usar connection pooling para optimizar rendimiento.

#### Scenario: Conexión exitosa a PostgreSQL
- **WHEN** DATABASE_URL está configurado con `postgresql://user:pass@host:port/dbname`
- **THEN** el sistema establece conexión con pool de conexiones activo

#### Scenario: Conexión exitosa a SQLite
- **WHEN** DATABASE_URL está configurado con `sqlite:///path/to/database.db`
- **THEN** el sistema crea o abre el archivo de base de datos SQLite

#### Scenario: Base de datos no configurada
- **WHEN** DATABASE_URL no está definido
- **THEN** el sistema funciona en modo archivo-only sin intentar conexión a base de datos

#### Scenario: Conexión fallida
- **WHEN** DATABASE_URL está configurado pero la conexión falla
- **THEN** el sistema registra error en log y continúa en modo archivo-only con advertencia

### Requirement: Node persistence

El sistema SHALL persistir información de nodos Bitcoin escaneados con deduplicación por IP y puerto.

#### Scenario: Guardar nodo nuevo
- **WHEN** se escanea un nodo con IP que no existe en la base de datos
- **THEN** se crea registro con IP, puerto, país, ASN, versión, banner, first_seen=now, last_seen=now

#### Scenario: Actualizar nodo existente
- **WHEN** se escanea un nodo con IP que ya existe en la base de datos
- **THEN** se actualiza last_seen, versión, y otros campos cambiantes; first_seen permanece intacto

#### Scenario: Persistir metadatos geográficos
- **WHEN** se guarda un nodo
- **THEN** se almacena country_code, country_name, city, latitude, longitude, asn, asn_name

### Requirement: Scan session tracking

El sistema SHALL crear un registro de sesión de escaneo que agrupa todos los nodos encontrados en una ejecución.

#### Scenario: Crear sesión de escaneo
- **WHEN** se inicia un nuevo escaneo
- **THEN** se crea registro de scan con timestamp, queries ejecutadas, y metadatos de configuración

#### Scenario: Asociar nodos a sesión
- **WHEN** se encuentran nodos durante un escaneo
- **THEN** cada nodo se vincula a la sesión mediante tabla de relación scan_nodes

#### Scenario: Registrar estadísticas de sesión
- **WHEN** finaliza un escaneo
- **THEN** se actualiza la sesión con total_nodes, critical_nodes, credits_used, duration_seconds

### Requirement: Vulnerability tracking

El sistema SHALL registrar vulnerabilidades detectadas en cada nodo enlazándolas a entradas del catálogo (`cve_entries`, fuentes NVD y avisos de Bitcoin Core). El enlace se materializa en la tabla `node_vulnerabilities` mediante la columna `cve_id` (FK a `cve_entries.cve_id`). El enlace SHALL crearse solo para nodos de la familia Bitcoin Core (user-agent `/Satoshi:X.Y[.Z]…`), usando la versión Core extraída del user-agent, cuando esa versión esté cubierta por el rango `affected_versions` de alguna entrada. Los nodos sin user-agent Core (servicios no Bitcoin, user-agent vacío) SHALL NOT recibir enlaces, aunque su campo `version` caiga en un rango. Si la versión deja de estar cubierta entre escaneos, o el nodo deja de ser familia Core, el enlace correspondiente SHALL marcarse como resuelto (`resolved_at = now`).

#### Scenario: Registrar vulnerabilidad detectada durante upsert de nodo
- **WHEN** se persiste un nodo con user-agent `/Satoshi:0.21.0/` y existe un CVE en `cve_entries` cuyo rango cubre `0.21.0`
- **THEN** se crea (o se mantiene activa) una fila en `node_vulnerabilities` con `node_id`, `cve_id`, `detected_at = now`, `detected_version = "0.21.0"`, `resolved_at = NULL`

#### Scenario: Servicio no Bitcoin no recibe CVEs de Core
- **WHEN** se persiste un nodo con user-agent `SimpleHTTPServer` y `version = "0.6"`
- **THEN** no se crean filas en `node_vulnerabilities` y `is_vulnerable` es `False`

#### Scenario: Resolver vulnerabilidad cuando el nodo se actualiza
- **WHEN** un nodo previamente enlazado a una CVE se reescanea con una versión Core que ya no entra en el rango de afectación, o con un user-agent que ya no es familia Core
- **THEN** la fila correspondiente en `node_vulnerabilities` recibe `resolved_at = now` y no se duplica

#### Scenario: Consultar vulnerabilidades activas de un nodo
- **WHEN** se solicitan las vulnerabilidades activas de un nodo
- **THEN** se devuelven las CVEs cuyas filas en `node_vulnerabilities` tienen `resolved_at IS NULL`, ordenadas por `cve_entries.cvss_score DESC` (NULLs al final)

#### Scenario: Versión no parseable no genera enlaces
- **WHEN** se persiste un nodo con user-agent `/Satoshi:dev-build/` (sin versión extraíble)
- **THEN** no se crean filas en `node_vulnerabilities` y no se levanta error

### Requirement: NVD CVE catalog with structured affected versions

El catálogo `cve_entries` SHALL almacenar, para cada entrada, la lista de versiones afectadas como JSON estructurado. Cada elemento tendrá opcionalmente `cpe` (string CPE 2.3 original, solo entradas NVD), `version` (versión exacta), `start_inc`, `start_exc`, `end_inc`, `end_exc` (límites del rango). Cada fila SHALL registrar `source` (`nvd`, `bitcoincore` o `both`) y, si procede, `advisory_url`. De NVD solo SHALL conservarse entradas cuyo CPE product sea Bitcoin Core (`bitcoin:bitcoin`, `bitcoin:bitcoin_core`, `bitcoincore:bitcoin_core`). Las entradas pure catch-all (CPE con `version=*` o `-` y sin bounds de rango) SHALL descartarse para evitar falsos positivos masivos.

#### Scenario: Refresh almacena rango estructurado
- **WHEN** `NVDService._refresh()` recibe un CVE con `cpeMatch.versionStartIncluding = "0.20.0"` y `versionEndExcluding = "0.21.2"`
- **THEN** la entrada en `cve_entries.affected_versions` incluye un objeto con `start_inc = "0.20.0"` y `end_exc = "0.21.2"`

#### Scenario: Refresh descarta CPEs ajenos a Bitcoin Core
- **WHEN** un CVE devuelve `cpe:2.3:a:copay:copay_bitcoin_wallet:*` como única entrada
- **THEN** la CVE se omite del catálogo (no se inserta fila en `cve_entries`)

#### Scenario: Refresh descarta entradas pure catch-all
- **WHEN** un CVE devuelve `cpe:2.3:a:bitcoin:bitcoin_core:*:*:*:*:*:*:*:*` sin `versionStart*` ni `versionEnd*`
- **THEN** esa entrada se descarta y, si la CVE no tiene otras entradas válidas, se omite del catálogo

#### Scenario: Filas existentes tras la migración
- **WHEN** se aplica la migración que añade `source` y `advisory_url`
- **THEN** las filas existentes quedan con `source = "nvd"` y `advisory_url = NULL`

### Requirement: Backfill command for CVE linking

El sistema SHALL exponer el subcomando CLI `python -m src.db.cli db-link-cves` que recorre todos los nodos persistidos y aplica el matcher CVE, con la misma regla de familia Core que el upsert, para crear/resolver enlaces en `node_vulnerabilities` y recalcular `is_vulnerable`.

#### Scenario: Backfill puebla nodos existentes
- **WHEN** la BD contiene nodos Core sin enlaces y `cve_entries` poblado, y se ejecuta `db-link-cves`
- **THEN** se crean filas en `node_vulnerabilities` para todos los pares (nodo, CVE) cuya versión Core esté cubierta, y el comando reporta el conteo de enlaces creados y resueltos

#### Scenario: Backfill resuelve enlaces de nodos no Core
- **WHEN** la BD contiene un nodo `OpenSSH` con enlaces activos a CVEs de Bitcoin Core y se ejecuta `db-link-cves`
- **THEN** esos enlaces reciben `resolved_at = now` y el nodo queda con `is_vulnerable = False`

#### Scenario: Backfill limitado a un scan
- **WHEN** se invoca `db-link-cves --scan-id 5`
- **THEN** solo se procesan los nodos asociados al scan 5 (vía `scan_nodes`)

### Requirement: Bulk operations

El sistema SHALL soportar operaciones bulk para inserción eficiente de grandes volúmenes de datos.

#### Scenario: Inserción bulk de nodos
- **WHEN** se procesan más de 100 nodos en un escaneo
- **THEN** se usa bulk insert en batches de 100 registros para optimizar rendimiento

#### Scenario: Transacciones atómicas
- **WHEN** ocurre error durante inserción bulk
- **THEN** se hace rollback de toda la transacción y se registra error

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

