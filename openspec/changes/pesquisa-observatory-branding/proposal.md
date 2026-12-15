## Why

The project goes by three names: "bns / scanner" (page title and brand mark),
"HackNodes Recon Platform" (README, architecture docs) and "HackNodes
Pesquisa" (how we refer to it, and the name of the crawler dashboard at
`pesquisa.hacknodes.xyz`), and it is served at `audit.hacknodes.xyz`. We are
about to apply for grants (HRF Bitcoin Development Fund, NLnet, OpenSats). A
reviewer who follows the links lands on differently named sites, and "scanner",
"recon" and "audit" read as offensive tooling, which feeds the dual-use concern
these funders already have about a project that catalogues vulnerable nodes.

## What Changes

- One public name: **HackNodes Pesquisa**, an open observatory of Bitcoin node
  infrastructure, with two components: the **crawler** (alt-bitnodes,
  `pesquisa.hacknodes.xyz`, separate repo) and the **observatory** (this repo).
- Brand mark, page title and meta description of the dashboard use that name
  and a neutral descriptor (no "scanner", "recon", "audit").
- README header and the architecture docs describe the project as an
  observatory; offensive wording is removed from user-facing text.
- The dashboard links to the crawler dashboard, and the crawler dashboard
  links back (the back link is a task in the crawler repo).
- A new canonical public hostname for the observatory (`observatory.hacknodes.xyz`). `audit.hacknodes.xyz`
  keeps working as a permanent (301) redirect, so links already shared and
  badges do not break. **BREAKING** only for anyone who hard-coded the API
  origin; the redirect covers `GET`, not cross-origin `POST`.
- `ssh-audit.hacknodes.xyz` (CI deploy through Cloudflare Access) is **not**
  renamed.

Non-goals: renaming the GitHub repository (OpenSSF, Scorecard and SonarCloud
badges are keyed to it), renaming the `bns:theme` localStorage key, Python
package or CLI names.

## Capabilities

### New Capabilities
- `project-identity`: the public name, descriptor and wording rules for
  user-facing text, and the cross-links between the two components.

### Modified Capabilities
- `frontend-deployment`: the production origin becomes the new canonical
  hostname; the former hostname redirects to it permanently.

## Impact

- Frontend: `frontend/app/layout.tsx` (metadata), `frontend/components/brand/Brand.tsx`
  and its test, footer/top nav for the crawler link, `DESIGN.md` `name:`.
- Docs: `README.md`, `docs/ARCHITECTURE*.md`, `docs/deploy-frodo.md`,
  `CLAUDE.md` (prod hostname), `docs/design/dashboard-v0.html` left as a
  historical reference.
- Ops (manual, on Cloudflare and the CT): tunnel public hostname for the new
  name, redirect rule for `audit`, `FRONTEND_ORIGIN` on the host.
- Outside this repo: back link in the crawler dashboard; grant drafts and any
  public posts use the new URL.
