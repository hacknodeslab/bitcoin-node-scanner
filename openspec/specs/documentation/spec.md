# documentation Specification

## Purpose
TBD - created by archiving change docs-refresh. Update Purpose after archive.
## Requirements
### Requirement: Responsible-disclosure policy exists
The repository SHALL carry a `SECURITY.md` at its root documenting the responsible-disclosure policy: what the project measures and how (passive enrichment vs the crawler's active P2P handshakes), which data is public (aggregates), which is gated (per-IP exploitability behind `RISK_ACCESS_TOKENS`), which data is never published, how node operators can opt out or report issues, and the contact channel.

#### Scenario: Evaluator finds the policy
- **WHEN** a reviewer opens the repository on GitHub
- **THEN** `SECURITY.md` is present at the root and describes the disclosure policy, the gated surfaces, and an operator contact channel

### Requirement: Data policy documents per-source licenses
The repository SHALL carry `docs/data-policy.md` listing every data source (Shodan, MaxMind GeoLite2, NVD, bitcoincore.org advisories, blocklists, the project's own crawler) with: what is stored, what is published as aggregates, what is gated per-IP, what is never published, and the license or ToS constraint that motivates each decision.

#### Scenario: Every source has a stated constraint
- **WHEN** `docs/data-policy.md` is read
- **THEN** each listed source names its license/ToS constraint and its publish/gate/never-publish classification

### Requirement: Methodology describes the current pipeline with sourced figures
`docs/METHODOLOGY.md` SHALL describe the current data sources and collection cadence, the evidence-based classification rules (JSON-RPC signature for CRITICAL/exposed RPC, Core version from user-agent, Bitcoin Core advisories as primary vulnerability source), measured coverage and biases, and limitations. Every quantitative claim SHALL cite a reproducible query, script, or archived measurement and carry a date.

#### Scenario: Figure is reproducible
- **WHEN** a quantitative claim appears in METHODOLOGY.md
- **THEN** it names its source (a script, a SQL query, or an archived change measurement) and the date the figure was produced

### Requirement: Onion share is measured before it is cited
Any statement about the share of Tor/onion nodes in the reachable network SHALL be computed from the live bitnodes API at doc-writing time and cited with method and date; if the API is unreachable or its schema has changed, the claim SHALL be omitted entirely rather than carried unverified.

#### Scenario: API unreachable
- **WHEN** the bitnodes API cannot be queried during the docs refresh
- **THEN** no onion-share figure appears in the docs

### Requirement: Install and API docs match the running system
`README.md`, `docs/INSTALLATION.md`, and `docs/API.md` SHALL describe the current system: the ingestion pipeline stages, the dashboard, the gated exploitability surface (fields and parameters behind `RISK_ACCESS_TOKENS` returning 401), the environment variables, and the systemd timers. The REST contract SHALL link to the detailed table in `docs/bitcoin-scanner.md`.

#### Scenario: New operator follows INSTALLATION.md
- **WHEN** a reader follows `docs/INSTALLATION.md`
- **THEN** the documented setup, environment variables, and timers match what the production host actually runs

