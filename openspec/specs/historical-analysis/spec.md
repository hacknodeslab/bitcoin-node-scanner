# historical-analysis Specification

## Purpose

Provides longitudinal analytics over persisted scans: vulnerability trends, version-distribution history, geographic distribution, node lifecycle tracking, and aggregate statistical queries across time.

## Requirements

### Requirement: Vulnerability trend analysis

The system SHALL allow analyzing vulnerability trends over time.

#### Scenario: Vulnerability trend per period
- **WHEN** a vulnerability analysis is requested for a date range
- **THEN** a count of vulnerable nodes grouped by day/week/month is returned

#### Scenario: Period comparison
- **WHEN** two time periods are compared
- **THEN** the percentage difference in vulnerable nodes, newly detected CVEs, and remediated nodes is shown

#### Scenario: Top active vulnerabilities
- **WHEN** the most common vulnerabilities are requested
- **THEN** a list ordered by affected-node count is returned with CVE_id, count, and severity

### Requirement: Version distribution history

The system SHALL track the Bitcoin Core version distribution over time.

#### Scenario: Version distribution on a specific date
- **WHEN** the version distribution is requested for a date
- **THEN** the percentage of nodes per major version (0.21.x, 0.22.x, etc.) on that date is returned

#### Scenario: Version adoption evolution
- **WHEN** the evolution of a specific version is requested
- **THEN** an adoption chart (percentage of nodes) from first detection to now is shown

#### Scenario: Average upgrade time
- **WHEN** upgrade behavior is analyzed
- **THEN** the average time nodes take to upgrade to new versions is computed

### Requirement: Geographic distribution tracking

The system SHALL keep a history of the nodes' geographic distribution.

#### Scenario: Historical map by country
- **WHEN** the country distribution is requested for a date range
- **THEN** the node count per country is returned with the change vs the previous period

#### Scenario: ASN concentration
- **WHEN** infrastructure concentration is analyzed
- **THEN** the ASNs with the most nodes and their evolution over time are identified

#### Scenario: New nodes per region
- **WHEN** new nodes per region are requested
- **THEN** nodes first detected in the period are listed, grouped by country

### Requirement: Node lifecycle tracking

The system SHALL track individual nodes' lifecycle.

#### Scenario: Specific node history
- **WHEN** the history of an IP is queried
- **THEN** a timeline is shown with first_seen, version changes, detected vulnerabilities, last_seen

#### Scenario: Disappeared nodes
- **WHEN** nodes not seen in X days are requested
- **THEN** nodes with last_seen older than the configured threshold are listed

#### Scenario: Churn rate
- **WHEN** network stability is analyzed
- **THEN** the percentage of new vs disappeared nodes per period is computed

### Requirement: Statistical queries

The system SHALL provide aggregate statistical queries for dashboards and reports.

#### Scenario: Executive summary
- **WHEN** a period summary is requested
- **THEN** the following is returned: total_nodes, vulnerable_nodes, critical_nodes, new_nodes, updated_nodes, countries, top_asns

#### Scenario: Security metrics
- **WHEN** security metrics are computed
- **THEN** the following is included: vulnerability_rate, exposed_rpc_rate, dev_version_rate, average_node_age

#### Scenario: Export historical data
- **WHEN** a historical data export is requested
- **THEN** a CSV/JSON is generated with data filtered by date range and criteria
