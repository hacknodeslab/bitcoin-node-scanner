# risk-classification Specification

## Purpose

Defines the infrastructure-signal risk classification: per-node risk flags with confidence levels and an additive risk score computed deterministically at read time, env-tunable, gated behind risk tokens from `RISK_ACCESS_TOKENS`, with a non-accusatory compliance posture (informational purposes only).

## Requirements
### Requirement: Nodes are classified with infra-signal risk flags and a score
Each node SHALL be classifiable with a set of `risk_flags` and a `risk_score` in [0, 100], computed deterministically at read time from stored infrastructure signals: MaxMind jurisdiction, the Tor signal, AbuseIPDB reputation, and blocklist membership. Flags SHALL be infra-descriptive (`high_risk_jurisdiction`, `tor`, `reputation_flagged`, `blocklisted`, `abuse_reported`) and SHALL NOT assert criminal association. Each flag SHALL carry a confidence level: `high` for deterministic flags and `medium` for heuristic ones.

#### Scenario: Clean node
- **WHEN** a node is in a non-listed jurisdiction, has no Tor signal, no abuse reports and no blocklist hits
- **THEN** its `risk_score` is 0 and its `risk_flags` is empty

#### Scenario: Jurisdiction flag
- **WHEN** a node's `geo_country_code` belongs to the configured jurisdiction list
- **THEN** it carries the `high_risk_jurisdiction` flag with confidence `high`, and the flag's detail names the jurisdiction — never an entity designation

#### Scenario: Blocklist flag
- **WHEN** a node's IP appears on any configured blocklist (including abuse.ch feeds)
- **THEN** it carries the `blocklisted` flag with confidence `high`

#### Scenario: Abuse-reported flag is heuristic
- **WHEN** a node's AbuseIPDB confidence score is above the configured threshold
- **THEN** it carries the `abuse_reported` flag with confidence `medium`

### Requirement: Score is additive, capped and env-tunable
The `risk_score` SHALL be an additive combination of per-flag weights capped at 100, with each weight overridable via environment variables so the demo can be tuned without code changes. The `tor` flag SHALL carry a deliberately small weight because Tor is a privacy tool, not a risk indicator on its own.

#### Scenario: Score reflects combined flags
- **WHEN** a node has both `blocklisted` and `high_risk_jurisdiction` flags
- **THEN** its score equals the sum of both weights, capped at 100

#### Scenario: Weights are tunable
- **WHEN** the operator changes a weight via environment and the scoring runs again
- **THEN** scores change without a code change

### Requirement: Jurisdiction list is configuration
The high-risk jurisdiction set SHALL come from `RISK_JURISDICTION_LIST` (comma-separated ISO country codes), defaulting to the OFAC-embargoed set, and SHALL NOT require a code change to adjust.

#### Scenario: Operator edits the list
- **WHEN** `RISK_JURISDICTION_LIST` is set to `IR,KP`
- **THEN** only nodes with those geo country codes get the `high_risk_jurisdiction` flag

### Requirement: Risk output is gated and never public
Risk fields and the risk filter SHALL be exposed only to requests presenting a token from `RISK_ACCESS_TOKENS`. Requests without such a token SHALL receive nodes responses without any risk fields. The gating SHALL be removable per-phase and SHALL NOT rely on a new auth mechanism beyond the existing `X-API-Key` header.

#### Scenario: Request without risk token
- **WHEN** a caller with only the regular `WEB_API_KEY` requests `GET /api/v1/nodes`
- **THEN** the response contains no `risk_flags`, `risk_score` or other risk fields

#### Scenario: Request with risk token
- **WHEN** a caller presents a token from `RISK_ACCESS_TOKENS`
- **THEN** the response includes `risk_flags`, `risk_score`, `risk_details` and `risk_updated_at` per node

#### Scenario: Revocation
- **WHEN** a token is removed from `RISK_ACCESS_TOKENS`
- **THEN** subsequent requests with it return responses without risk fields

### Requirement: Compliance posture
Every surface that shows risk classification SHALL carry an "informational purposes only" disclaimer, and the API metadata SHALL document data sources (MaxMind, AbuseIPDB, blocklists, abuse.ch feeds with attribution) and the non-accusatory methodology.

#### Scenario: Disclaimer present
- **WHEN** a gated user views risk data in the dashboard
- **THEN** an "informational purposes only" disclaimer is visible

### Requirement: On-chain analysis is out of scope with a feasibility TODO
This change SHALL NOT implement any on-chain association (OFAC SDN wallet matching, mixer/CoinJoin detection, dark-market attribution). A single analysis task SHALL assess whether transaction↔node linkage is feasible in the future and record the outcome in the project documentation.

#### Scenario: Future linkage analysis
- **WHEN** the analysis task runs
- **THEN** the result is documented as feasible, infeasible or conditional, with the reasoning
