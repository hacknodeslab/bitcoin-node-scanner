## ADDED Requirements

### Requirement: Aggregate fleet endpoint

The system SHALL expose `GET /api/v1/addr-gossip/fleets` returning the 7-day fleet aggregates: for each configured fleet port its `distinct_addresses`, label metadata, network split, plus a global service-flags histogram, the window (`"7d"`), and the last import timestamp. The endpoint SHALL be public and SHALL NOT return any individual address, not even behind a risk token.

#### Scenario: Response contains only aggregates

- **WHEN** an anonymous client requests `/api/v1/addr-gossip/fleets`
- **THEN** the response contains only counts, histograms and metadata, and no address appears anywhere in the payload

#### Scenario: Single vantage-point caveat is declared

- **WHEN** the endpoint responds
- **THEN** the payload includes a `warning` field stating that counts come from a single peer-observer vantage point and are estimates

### Requirement: Fleet-port labels are config-driven

The system SHALL map each configured fleet port to a tentative label (e.g. 58333 → Start9, 39388 → BTCPay, 9333 → Umbrel-Knots, 28333 → unknown) taken from configuration, so adding or correcting a label requires no code change.

#### Scenario: Unknown port has explicit unknown label

- **WHEN** a configured fleet port has no confirmed label
- **THEN** the response marks it `label: "unknown"` instead of guessing
