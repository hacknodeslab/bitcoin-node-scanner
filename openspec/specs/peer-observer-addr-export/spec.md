# peer-observer-addr-export Specification

## Purpose
On the peer-observer node, aggregate the ADDR/ADDRV2 messages it receives by UTC day (address, port, services, first and last seen, times seen, distinct relaying peers), without recording who sent each message. Upload each closed day to the S3 export prefix for the observatory's daily import.
## Requirements
### Requirement: Capture ADDR/ADDRV2 events on peer-observer node01

The system SHALL subscribe to the peer-observer NATS feed on node01 and record every ADDR and ADDRV2 P2P message, keeping for each distinct `(address, port, services)` tuple its `first_seen`, `last_seen`, number of sightings (`count`) and number of distinct relaying peers. Non-ADDR event types SHALL be discarded at the consumer.

#### Scenario: Consumer only keeps address events

- **WHEN** the consumer receives a NATS event that is not an ADDR/ADDRV2 message (e.g. INV, TX, connection events)
- **THEN** the event is dropped without being stored or counted

#### Scenario: Repeated gossip of the same address aggregates

- **WHEN** the same `(address, port, services)` tuple is observed in multiple ADDR messages
- **THEN** `count` increments, `last_seen` updates, and `first_seen` remains the timestamp of the first observation of the day

### Requirement: Daily aggregated export to S3

The system SHALL upload, once per day, a gzip-compressed JSONL file named `addr-gossip/YYYY-MM-DD.jsonl.gz` to the same S3 bucket used by the connectivity export, using the instance IAM role for writing. Each line SHALL contain `address`, `port`, `services`, `first_seen`, `last_seen`, `count` and `relayed_by`. No raw per-event data SHALL be exported.

#### Scenario: Export contains only aggregates

- **WHEN** the daily export file is produced
- **THEN** each line is an aggregated `(address, port, services)` tuple with timestamps and counts, and no line duplicates another for the same tuple

#### Scenario: Export failure does not break other exports

- **WHEN** the addr-gossip upload fails (network error, IAM error)
- **THEN** the connectivity export and other node01 jobs continue unaffected, and the failure is logged for retry on the next run

### Requirement: Onion and I2P gossip stays local

The system SHALL store onion and I2P gossiped addresses in the export for local processing but SHALL NOT send them to any third-party service, mirroring the sightings data policy.

#### Scenario: No third-party calls with gossip addresses

- **WHEN** the export or import pipeline processes an onion or I2P gossiped address
- **THEN** no Shodan, MaxMind, AbuseIPDB or blocklist lookup is performed for it

