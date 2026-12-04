## MODIFIED Requirements

### Requirement: Fetch alt-bitnodes peers into an --ips list
The system SHALL provide `python -m src.peers.fetch alt-bitnodes [--days N] [--output PATH]` that builds the union of clearnet nodes present in the alt-bitnodes snapshots of the last N days (default `ALT_BITNODES_WINDOW_DAYS`, 8) from `ALT_BITNODES_URL` (default `https://pesquisa.hacknodes.xyz`) and writes it to `<INPUT_DIR>/peers/alt-bitnodes.txt` (or `--output`), one `host:port` per line. This manual command is kept for ad-hoc scans. The scheduled chain uses `fetch peers` (capability `peer-sightings`), where alt-bitnodes acts as a sightings adapter with window `PEER_FRESH_HOURS`. Each address's `seen_at` is the timestamp of the newest in-window snapshot that contains it.

#### Scenario: Union across snapshots
- **WHEN** snapshot A contains `1.1.1.1:8333` and snapshot B (both in the window) contains `1.1.1.1:8333` and `2.2.2.2:8333`
- **THEN** the output SHALL contain exactly `1.1.1.1:8333` and `2.2.2.2:8333`

#### Scenario: Snapshots outside the window are ignored
- **WHEN** a snapshot's timestamp is older than now minus N days
- **THEN** it SHALL NOT be downloaded and its nodes SHALL NOT appear in the output

#### Scenario: Output is readable by --ips
- **WHEN** the output file is passed to `python -m src.scanner --ips`
- **THEN** every IPv4 and IPv6 entry SHALL be read with its intended IP and port

#### Scenario: Sighting time is the newest snapshot
- **WHEN** `1.1.1.1:8333` appears in snapshots at T−30 h and T−2 h, both within `PEER_FRESH_HOURS`
- **THEN** the alt-bitnodes adapter SHALL yield one sighting for it with `seen_at` T−2 h

### Requirement: Format-aware parsing of alt-bitnodes node keys
Node keys SHALL be split on their last `:` into host and port. For the `--ips` list, the host SHALL be a valid, globally routable IP address (normalised), the port SHALL be an integer 1–65535, and IPv6 addresses SHALL be written bracketed (`[ip]:port`). `.onion`, `.i2p`, CJDNS (`fc00::/8`), non-global addresses and otherwise invalid keys SHALL be left out of the `--ips` list and counted by kind. The sightings adapter SHALL keep `.onion`, `.i2p` and CJDNS keys as overlay sightings, normalised per `peer-sightings`.

#### Scenario: Unbracketed IPv6 key
- **WHEN** a snapshot contains the key `2a07:9a07:3::2:105:8333`
- **THEN** the output SHALL contain `[2a07:9a07:3::2:105]:8333`

#### Scenario: Non-default port preserved
- **WHEN** a snapshot contains `5.6.7.8:9333`
- **THEN** the output SHALL contain `5.6.7.8:9333`

#### Scenario: Onion address skipped
- **WHEN** a snapshot contains `abc…xyz.onion:8333`
- **THEN** it SHALL NOT appear in the `--ips` output and the summary SHALL count it as skipped (onion)

#### Scenario: I2P address skipped
- **WHEN** a snapshot contains `abc…xyz.b32.i2p:0`
- **THEN** it SHALL NOT appear in the `--ips` output and the summary SHALL count it as skipped (i2p)

#### Scenario: CJDNS and non-global addresses skipped
- **WHEN** a snapshot contains `fc32:17ea:e415:c3bf:9808:149d:b5a2:c9aa:8333` or `10.0.0.5:8333`
- **THEN** neither SHALL appear in the `--ips` output and the summary SHALL count them as skipped

#### Scenario: Overlay kept as sighting
- **WHEN** the sightings adapter reads a snapshot with a v3 `.onion:8333` key
- **THEN** it SHALL yield an `onion` sighting for that address
