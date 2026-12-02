# frontend-deployment Specification

## Purpose

Defines how the Next.js dashboard and FastAPI backend reach production — the `pesquisa` LXC on frodo: `scripts/deploy.sh` builds and restarts everything on the host itself, triggered automatically by CI on green `main` through Cloudflare Access or run manually. nginx serves both services from a single origin.

## Requirements

### Requirement: Green main deploys automatically through Cloudflare Access
A workflow `.github/workflows/deploy.yml` using the GitHub environment `PRO` SHALL deploy production when the "CI Pipeline" workflow completes successfully for a push to `main`, and on manual `workflow_dispatch`. It SHALL reach the host over SSH through Cloudflare Access (`cloudflared access ssh` with a service token) at a dedicated hostname, run `scripts/deploy.sh` on the host, and fail when `deploy.sh` fails. At most one deploy SHALL run at a time and a running deploy SHALL NOT be cancelled.

#### Scenario: Merge with green CI
- **WHEN** a commit is pushed to `main` and "CI Pipeline" concludes `success`
- **THEN** the deploy workflow SHALL run `scripts/deploy.sh` on the host for that commit and report the deployed commit in the job summary

#### Scenario: Red CI
- **WHEN** "CI Pipeline" concludes `failure` for a push to `main`
- **THEN** no deploy SHALL run

#### Scenario: Pull request
- **WHEN** "CI Pipeline" runs for a pull request
- **THEN** no deploy SHALL run

#### Scenario: Secrets not configured
- **WHEN** any of the `PRO` environment secrets is missing
- **THEN** the job SHALL stop before contacting the host with a message naming the missing secret

### Requirement: Docs-only changes skip the automatic deploy
`scripts/deploy.sh` SHALL record the deployed commit in a git-ignored marker file only after all smoke tests pass. Before deploying, the workflow SHALL ask the host for that recorded commit and SHALL skip the automatic deploy when every file changed between it and the target matches `docs/**`, `openspec/**` or `*.md`. A manual dispatch SHALL always deploy. The workflow SHALL deploy when the recorded commit cannot be determined or is not an ancestor of the target.

#### Scenario: Documentation merge
- **WHEN** the only changes since the recorded commit are under `docs/` and `openspec/`
- **THEN** the workflow SHALL skip the deploy and say so in the job summary

#### Scenario: Documentation merge after a failed deploy
- **WHEN** a deploy of commit A failed after pulling (so the host is checked out at A but the recorded commit is still the previous one) and a docs-only commit B is then merged
- **THEN** the workflow SHALL deploy B, because the changes since the recorded commit include A's non-docs changes

#### Scenario: Recorded commit unknown
- **WHEN** the marker file is missing or its commit is not an ancestor of the target
- **THEN** the workflow SHALL deploy

### Requirement: CI credential restricted to deploying
The SSH key used by CI SHALL be installed on the host with a forced command (`scripts/ci-deploy-command.sh`) and with port, agent and X11 forwarding and PTY disabled. The forced command SHALL accept only `deploy` (optionally followed by a 40-hex commit id) and `status`, and SHALL reject anything else with a non-zero exit, never opening a shell.

#### Scenario: Arbitrary command refused
- **WHEN** a client using the CI key requests `bash -c id`
- **THEN** the command SHALL exit non-zero without running it

#### Scenario: Status
- **WHEN** a client using the CI key requests `status`
- **THEN** it SHALL print the commit recorded by the last successful deploy, or exit non-zero if there is none

### Requirement: Deploy never discards host changes
When it is going to pull, `scripts/deploy.sh` SHALL refuse to deploy if the repository on the host has uncommitted changes to tracked files, listing them and exiting non-zero before fetching. It SHALL NOT reset or stash them. With `--no-pull` it SHALL deploy the working tree as-is, uncommitted changes included.

#### Scenario: Hand-edited file on the host
- **WHEN** `docs/deploy-frodo.md` was modified on the host and a deploy starts (manual or CI)
- **THEN** the deploy SHALL stop with a message naming the file and leave it untouched

#### Scenario: Hot fix with --no-pull
- **WHEN** an operator edits a tracked file on the host and runs `bash scripts/deploy.sh --no-pull`
- **THEN** the deploy SHALL proceed with the edited working tree

### Requirement: Frontend service is lifecycle-managed by systemd

The Next.js server SHALL run as a non-root systemd unit on the production host, started automatically at boot, restarted on crash, and integrated with `journalctl` for logs. The service MUST run as the `deploy` user, MUST listen on `127.0.0.1:3000` (loopback only — public access goes via nginx), and MUST set `NODE_ENV=production`.

#### Scenario: Service auto-starts on host reboot

- **WHEN** the production host reboots
- **THEN** `bitcoin-scanner-frontend.service` starts automatically
- **AND** the dashboard is reachable via the nginx origin without manual intervention

#### Scenario: Service auto-restarts after crash

- **WHEN** the Next.js process exits non-zero
- **THEN** systemd restarts it within 10 seconds
- **AND** the restart is recorded in `journalctl -u bitcoin-scanner-frontend`

### Requirement: nginx serves UI and API from a single origin

An nginx reverse proxy SHALL serve the production origin so that paths under `/api/` are proxied to the FastAPI backend on `127.0.0.1:8000` and all other paths are proxied to the Next.js server on `127.0.0.1:3000`. Browsers MUST see a single origin for both the dashboard and its API calls so that no CORS preflight is required in production.

#### Scenario: Dashboard request

- **WHEN** a browser requests `GET /` from the public origin
- **THEN** nginx proxies the request to `127.0.0.1:3000`
- **AND** the Next.js dashboard HTML is returned with status 200

#### Scenario: API request

- **WHEN** a browser requests `GET /api/v1/stats` from the public origin
- **THEN** nginx proxies the request to `127.0.0.1:8000`
- **AND** no CORS preflight (`OPTIONS`) is issued because the origin matches

#### Scenario: Backend root redirect

- **WHEN** an upstream client requests `GET /` directly against the backend port
- **THEN** the backend continues to 302-redirect to `FRONTEND_ORIGIN` as before
- **AND** in production `FRONTEND_ORIGIN` is set to the public origin so the redirect resolves to the same host

### Requirement: Deployment is documented and bootstrap is reproducible

The repository SHALL document the one-time host bootstrap (Node, nginx, systemd unit, sudoers rule) and the runtime deploy flow in `docs/`, and SHALL include a bootstrap shell script in `scripts/` that is safe to re-run on a fresh host. Required GitHub secrets MUST be listed.

#### Scenario: New operator bootstraps a fresh host

- **WHEN** an operator follows `docs/deploy-frodo.md` on a new Debian host
- **THEN** running `scripts/bootstrap-host.sh` installs Node, pnpm, nginx, the systemd units, and the nginx site config
- **AND** `bash scripts/deploy.sh` succeeds without further manual steps

#### Scenario: Required secrets are listed

- **WHEN** an operator reads `docs/deploy-frodo.md` (§4a)
- **THEN** the doc lists every GitHub secret the deploy workflow consumes (the six `PRO` environment secrets: `DEPLOY_HOST`, `DEPLOY_USER`, `DEPLOY_SSH_KEY`, `DEPLOY_HOST_KEY`, `CF_ACCESS_CLIENT_ID`, `CF_ACCESS_CLIENT_SECRET`)
- **AND** lists every host-side environment variable the frontend and backend services depend on
