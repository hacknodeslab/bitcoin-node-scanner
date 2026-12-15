## MODIFIED Requirements

### Requirement: Fetch alt-bitnodes peers into an --ips list
The system SHALL provide `python -m src.peers.fetch alt-bitnodes [--days N] [--output PATH]` that builds the union of clearnet nodes present in the alt-bitnodes snapshots of the last N days (default `ALT_BITNODES_WINDOW_DAYS`, 8) from `ALT_BITNODES_URL` (default `https://crawler.hacknodes.xyz`) and writes it to `<INPUT_DIR>/peers/alt-bitnodes.txt` (or `--output`), one `host:port` per line. This manual command is kept for ad-hoc scans. The scheduled chain uses `fetch peers` (capability `peer-sightings`), where alt-bitnodes acts as a sightings adapter with window `PEER_FRESH_HOURS`. Each address's `seen_at` is the timestamp of the newest in-window snapshot that contains it.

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

#### Scenario: Default crawler URL
- **WHEN** `ALT_BITNODES_URL` is unset
- **THEN** snapshots SHALL be fetched from `https://crawler.hacknodes.xyz`
