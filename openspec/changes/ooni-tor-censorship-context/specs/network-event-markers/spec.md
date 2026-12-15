## ADDED Requirements

### Requirement: Network events are a curated, validated list
Network-wide overlay and network events SHALL be maintained in `config/network_events.json` as entries with `id`, `start`, an optional `end`, `networks` (a subset of `onion`, `i2p`, `cjdns`, `ipv4`, `ipv6`), `title` and an https `source_url` pointing to a public write-up. Loading SHALL fail with a clear error on an unknown network, on `end` earlier than `start`, on a non-https URL or on a duplicate id.

#### Scenario: Valid file
- **WHEN** the file contains the Tor DDoS event of 2026-10-29 with network `onion` and a bnoc link
- **THEN** it loads and the event is available to the API

#### Scenario: Invalid entry
- **WHEN** an entry has `end` earlier than `start`
- **THEN** loading fails, and the error names the entry id

### Requirement: Network events endpoint
`GET /api/v1/network-events` SHALL be public and SHALL return the curated events, optionally filtered with `since` (ISO date), ordered by `start`.

#### Scenario: Filtered by date
- **WHEN** a client requests `since=2026-10-01`
- **THEN** only events whose `end`, or whose `start` when there is no end, is on or after that date are returned

### Requirement: Events are marked on the network-split chart
The `/trends` network-split chart SHALL draw each event that falls in the window as a marker, or as a shaded band when it has an `end`. An event outside the window SHALL show as an edge indicator. A list under the chart SHALL show each event's dates, networks, title and a link to its source.

#### Scenario: Event in the window
- **WHEN** the window includes 2026-10-29
- **THEN** a marker for the Tor DDoS event appears at that date and its entry is listed with its link

#### Scenario: Events endpoint fails
- **WHEN** `/api/v1/network-events` fails
- **THEN** the chart renders without markers and the card shows a small notice
