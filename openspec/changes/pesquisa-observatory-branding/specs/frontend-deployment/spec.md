## ADDED Requirements

### Requirement: Canonical public hostname with a permanent redirect from the former one
Production SHALL be served at the canonical hostname `observatory.hacknodes.xyz`, and `FRONTEND_ORIGIN` on the host SHALL list it first. `https://audit.hacknodes.xyz` SHALL answer every request with a 301 redirect to the same path and query on the canonical hostname. The CI deploy hostname `ssh-audit.hacknodes.xyz` SHALL remain unchanged.

#### Scenario: Old link keeps working
- **WHEN** a browser requests `https://audit.hacknodes.xyz/trends?days=90`
- **THEN** it receives a 301 to `https://observatory.hacknodes.xyz/trends?days=90`, which serves the dashboard with status 200

#### Scenario: Backend root redirect uses the canonical origin
- **WHEN** a client requests `GET /` directly against the backend port in production
- **THEN** the backend redirects to `https://observatory.hacknodes.xyz`

#### Scenario: Deploy path unaffected
- **WHEN** CI deploys after the cutover
- **THEN** it reaches the host through `ssh-audit.hacknodes.xyz` with the existing secrets
