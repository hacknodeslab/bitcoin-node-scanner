# node-classification-evidence Specification

## Purpose
TBD - created by archiving change fix-data-quality-cve-critical. Update Purpose after archive.
## Requirements
### Requirement: Bitcoin Core family detection from the user-agent
The system SHALL decide whether a node is Bitcoin Core family, and which Core version it runs, only from its P2P user-agent (`user_agent`, Shodan `product`). When the stored user-agent is empty, the `User-Agent:` line of Shodan's Bitcoin banner SHALL be used instead. A user-agent starting with `/Satoshi:<X.Y[.Z[.W]]>` optionally followed by a parenthesised comment and further components (e.g. `/Knots:…/`) SHALL be Core family with version `<X.Y[.Z]>`. Any other or empty user-agent SHALL NOT be Core family, whatever the node's `version` field says.

#### Scenario: Plain Core user-agent
- **WHEN** the user-agent is `/Satoshi:30.2.0/`
- **THEN** the node is Core family with Core version `30.2.0`

#### Scenario: Knots and vendor suffixes
- **WHEN** the user-agent is `/Satoshi:29.3.0/Knots:20260210/` or `/Satoshi:28.1.0(FutureBit-Apollo-Node)/`
- **THEN** the node is Core family with Core version `29.3.0` or `28.1.0` respectively

#### Scenario: Non-Bitcoin service with a version number
- **WHEN** the user-agent is `SimpleHTTPServer` and `version` is `0.6`
- **THEN** the node is not Core family and has no Core version

#### Scenario: Empty user-agent
- **WHEN** the stored user-agent is empty or null and the banner has no `User-Agent:` line with a Core user-agent
- **THEN** the node is not Core family

### Requirement: RPC exposure requires JSON-RPC evidence
The system SHALL set `has_exposed_rpc = True` only when the banner contains the Bitcoin Core JSON-RPC challenge header (`WWW-Authenticate: Basic realm="jsonrpc"`, case-insensitive, realm exactly `jsonrpc`), on any port. Port 8332 alone SHALL NOT be evidence. On port 8332 without that signature the service SHALL be classified as `p2p` (Core-family user-agent), `other_service` (an identified non-Bitcoin product or protocol banner) or `unverified` (no product and an empty banner).

#### Scenario: JSON-RPC signature on 8332
- **WHEN** a node on port 8332 has a banner `HTTP/1.1 401 Unauthorized … WWW-Authenticate: Basic realm="jsonrpc"`
- **THEN** `has_exposed_rpc` is `True` and the RPC evidence is `verified`

#### Scenario: OpenSSH on 8332
- **WHEN** a node on port 8332 has user-agent `OpenSSH` and banner `SSH-2.0-OpenSSH_7.4`
- **THEN** `has_exposed_rpc` is `False` and the RPC evidence is `other_service`

#### Scenario: Empty banner on 8332
- **WHEN** a node on port 8332 has no user-agent and an empty banner
- **THEN** `has_exposed_rpc` is `False` and the RPC evidence is `unverified`

#### Scenario: P2P on 8332
- **WHEN** a node on port 8332 announces `/Satoshi:27.0.0/`
- **THEN** `has_exposed_rpc` is `False` and the RPC evidence is `p2p`

### Requirement: Single risk-level function
Every path that writes `risk_level` (scanner, scanner DB integration, JSON import, `scripts/import_json_to_db.py`, `scripts/full_db_scan.py`, `db-reclassify`) SHALL use one function. It SHALL return `CRITICAL` only for `verified` RPC evidence; otherwise it SHALL count factors — `rpc_port_unverified` (evidence `unverified`), `vulnerable_version` and `dev_version` (Core-family nodes only), `multiple_services` — and map ≥2 → `HIGH`, 1 → `MEDIUM`, 0 → `LOW`.

#### Scenario: Verified RPC is CRITICAL
- **WHEN** the RPC evidence is `verified`
- **THEN** the level is `CRITICAL`

#### Scenario: Unverified 8332 is MEDIUM
- **WHEN** the RPC evidence is `unverified` and there are no other factors
- **THEN** the level is `MEDIUM`

#### Scenario: Non-Bitcoin service on 8332 is not escalated
- **WHEN** the node is `SimpleHTTPServer 0.6` or `OpenSSH 7.4` on port 8332
- **THEN** the level is `LOW` and no version factor applies

#### Scenario: All write paths agree
- **WHEN** the same node dict is classified by the scanner, the importer and `db-reclassify`
- **THEN** all three produce the same `risk_level` and `has_exposed_rpc`

### Requirement: Reclassify command
The system SHALL expose `python -m src.db.cli db-reclassify [--dry-run]` that recomputes `risk_level`, `has_exposed_rpc` and `is_dev_version` for every persisted node with the single risk-level function and prints per-level counts before and after. With `--dry-run` it SHALL NOT write.

#### Scenario: Dry run reports without writing
- **WHEN** `db-reclassify --dry-run` runs on a DB with an OpenSSH node on 8332 stored as `CRITICAL`
- **THEN** the output shows `CRITICAL` decreasing by one and the stored row is unchanged

#### Scenario: Apply rewrites stale classifications
- **WHEN** `db-reclassify` runs on the same DB
- **THEN** the node is stored with `risk_level = "LOW"` and `has_exposed_rpc = False`

