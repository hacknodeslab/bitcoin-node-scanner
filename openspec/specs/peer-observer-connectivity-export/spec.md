# peer-observer-connectivity-export Specification

## Purpose
TBD - created by archiving change peer-observer-connectivity-export. Update Purpose after archive.
## Requirements
### Requirement: connectivity-check runs on node01
node01 SHALL run peer-observer's `connectivity-check` (infra-library `addrLookup`). Its working directory SHALL be pinned to `/var/lib/peer-observer/connectivity-check`. A daily timer SHALL restart the unit so that a new raw file starts every day. The unit SHALL carry a `CPUQuota`.

#### Scenario: Tool running after deploy
- **WHEN** node01 is deployed with this change
- **THEN** the connectivity-check unit SHALL be active and a raw `addr-connectivity-*.csv` SHALL grow in its working directory

### Requirement: Reduced reachable export
Every 30 minutes an exporter SHALL read the raw files modified within the last 72 hours and write `reachable.csv` and `reachable.meta.json` atomically. The exporter SHALL:
- keep only rows with `result_success=true` and `result_cached=false`;
- unwrap `IPv4(…)`/`IPv6(…)` into plain addresses;
- aggregate per `(address, port)`, taking `first_success` and `last_success` from `result_timestamp` and the `version_*` fields from the newest row;
- write the header `address,port,network,first_success,last_success,user_agent,protocol_version,services,start_height`, with `network` set to `ipv4` or `ipv6`, timestamps in UNIX seconds UTC and `services` in decimal;
- never write the `source_address`, `source_id`, nonce or sender fields.

`reachable.meta.json` SHALL hold `format` (1), `site`, `generated_at`, `rows` and `window_hours`.

#### Scenario: Cached and failed rows excluded
- **WHEN** a raw file holds, for one address, a failed row, a successful row at T and a cached row at T+10 min
- **THEN** `reachable.csv` SHALL hold one row for it with `last_success` T and the user-agent of the T row

#### Scenario: Same address seen twice
- **WHEN** an address has successful non-cached rows at T1 and T2 > T1
- **THEN** its row SHALL have `first_success` T1, `last_success` T2 and the `version_*` fields of the T2 row

#### Scenario: Gossip source never exported
- **WHEN** any `reachable.csv` is generated
- **THEN** it SHALL contain no column holding the address or id of the peer that sent the addr message

#### Scenario: Upstream column missing
- **WHEN** a raw file lacks `result_success` or `addr_address`
- **THEN** the exporter SHALL fail with a clear error, leave the previous export in place and upload nothing

### Requirement: Raw-file retention
Raw files whose mtime is more than 3 days old SHALL be deleted. When the directory still exceeds 5 GiB, the oldest raw files SHALL be deleted until it no longer does.

#### Scenario: Old raw file removed
- **WHEN** the exporter runs and a raw file was last modified 4 days ago
- **THEN** that file SHALL be deleted

### Requirement: Private S3 publication per site
The exporter SHALL upload `reachable.csv` and then `reachable.meta.json` to `s3://hacknodes-peer-observer-exports/<site>/`, overwriting the previous objects. Requirements on the bucket:
- private, with Block Public Access on;
- encrypted with SSE-S3;
- unversioned.

Requirements on access:
- node01 SHALL write using only its instance profile, which SHALL be limited to `s3:PutObject` under its own prefix. No AWS key SHALL be stored on the host.
- Readers SHALL hold only `s3:GetObject` and `s3:ListBucket` on this bucket.

#### Scenario: Anonymous access refused
- **WHEN** an unauthenticated client requests `https://hacknodes-peer-observer-exports.s3.amazonaws.com/node01/reachable.csv`
- **THEN** S3 SHALL deny the request

#### Scenario: Writer confined to its prefix
- **WHEN** node01's role attempts to write `other-site/reachable.csv`
- **THEN** S3 SHALL deny the request

#### Scenario: Meta follows the data
- **WHEN** a reader fetches `reachable.meta.json` and then `reachable.csv` after an upload completes
- **THEN** the CSV SHALL have the row count stated in the meta

