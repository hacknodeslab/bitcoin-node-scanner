## Why

The project goes by three names: "bns / scanner" (page title and brand mark),
"HackNodes Recon Platform" (README, architecture docs) and "HackNodes
Pesquisa" (how we refer to it), and the hostnames do not match: the
observatory is served at `audit.hacknodes.xyz`, while `pesquisa.hacknodes.xyz`
is the alt-bitnodes crawler dashboard. We are about to apply for grants (HRF
Bitcoin Development Fund, NLnet, OpenSats). A reviewer who follows the links
lands on differently named sites, and "scanner", "recon" and "audit" read as
offensive tooling, which feeds the dual-use concern these funders already
have about a project that catalogues vulnerable nodes.

## What Changes

- One public name: **HackNodes Pesquisa**, an open observatory of Bitcoin node
  infrastructure, with two components: the **observatory** (this repo) and
  the **crawler** (alt-bitnodes, separate repo).
- Brand mark, page title and meta description of the dashboard use that name
  and a neutral descriptor (no "scanner", "recon", "audit").
- README header and the architecture docs describe the project as an
  observatory; offensive wording is removed from user-facing text.
- Hostnames follow the name:
  - `pesquisa.hacknodes.xyz` → the **observatory** (today the crawler).
  - `crawler.hacknodes.xyz` → the **crawler** (new).
  - `audit.hacknodes.xyz` → permanent (301) redirect to `pesquisa.`, so links
    already shared and badges keep working.
  - `ssh-audit.hacknodes.xyz` (CI deploy through Cloudflare Access) is **not**
    renamed.
- **BREAKING (internal):** the default `ALT_BITNODES_URL` becomes
  `https://crawler.hacknodes.xyz`; the daily ingestion must be switched to it
  before `pesquisa.` is repointed, or it loses the crawler feed.
- **BREAKING (external):** anyone who reads the crawler's API at `pesquisa.`
  must move to `crawler.`; anyone who hard-coded the observatory API origin
  gets a 301, which covers `GET`, not cross-origin `POST`.
- The dashboard links to the crawler at `crawler.`, and the crawler links back
  to `pesquisa.` (the back link is a task in the crawler repo).

Non-goals: renaming the GitHub repository (OpenSSF, Scorecard and SonarCloud
badges are keyed to it), renaming the `bns:theme` localStorage key, Python
package or CLI names.

## Capabilities

### New Capabilities
- `project-identity`: the public name, descriptor and wording rules for
  user-facing text, and the cross-links between the two components.

### Modified Capabilities
- `frontend-deployment`: production is served at `pesquisa.hacknodes.xyz`;
  `audit.hacknodes.xyz` redirects to it permanently.
- `peer-sources`: the default crawler URL becomes `https://crawler.hacknodes.xyz`.

## Impact

- Frontend: `frontend/app/layout.tsx` (metadata), `frontend/components/brand/Brand.tsx`
  and its test, footer link to the crawler, `DESIGN.md` `name:`.
- Backend: `src/peers/alt_bitnodes.py` `DEFAULT_URL`, its test, `.env.example`.
- Docs: `README.md`, `docs/ARCHITECTURE*.md`, `docs/deploy-frodo.md`,
  `docs/bitcoin-scanner.md`, `docs/risk-data-sources.md`, `CLAUDE.md`.
- Ops (manual): the crawler's publishing (AWS) gets `crawler.`; the CT's
  `ALT_BITNODES_URL`; the tunnel gets `pesquisa.`; a Cloudflare redirect rule
  for `audit.`; `FRONTEND_ORIGIN` on the host.
- Outside this repo: the crawler's back link and its own docs; grant drafts
  and any public posts use the new URLs.
