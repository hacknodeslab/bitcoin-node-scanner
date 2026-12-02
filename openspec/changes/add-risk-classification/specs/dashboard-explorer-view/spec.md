## ADDED Requirements

### Requirement: Gated risk display in the explorer
The explorer SHALL render risk badges and a risk filter only when a valid risk token has been entered (command palette or settings); the token SHALL live in sessionStorage and never in the bundle. Risk UI SHALL show flag names with their confidence level, the score, and an "informational purposes only" disclaimer. Without a token the table SHALL look exactly as it does today.

#### Scenario: Public dashboard
- **WHEN** a visitor opens the dashboard without a risk token
- **THEN** no risk badges, filters or disclaimers are rendered

#### Scenario: Gated dashboard
- **WHEN** a selected user enters a valid risk token
- **THEN** the table shows per-node risk badges with confidence and score, a risk filter becomes available, and the disclaimer is visible

#### Scenario: Invalid token
- **WHEN** a user enters a token not in `RISK_ACCESS_TOKENS`
- **THEN** the risk UI is not rendered and the token is not persisted
