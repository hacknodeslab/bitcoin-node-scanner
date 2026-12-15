## Context

Production is the `pesquisa` CT on frodo, published through the Cloudflare
Tunnel `frodo-pesquisa` as `audit.hacknodes.xyz` (HTTP) and
`ssh-audit.hacknodes.xyz` (SSH for the CI deploy, behind Cloudflare Access
with a service token). nginx serves UI and API from one origin;
`FRONTEND_ORIGIN` on the host is the public origin, and the backend's `GET /`
redirects there. The crawler dashboard at `pesquisa.hacknodes.xyz` is a
different product on a different machine and repo.

## Goals / Non-Goals

**Goals:** one name across UI, docs and links; neutral wording; a hostname
that matches the name; zero broken links.

**Non-Goals:** repo rename, internal identifiers (`bns:theme`, `src/`, CLI
module names, `bitcoin-scanner*.service` units), changing the deploy path.

## Decisions

### D1. Name and descriptor
Brand mark: `hacknodes / pesquisa`, keeping the current two-part mark
layout and the single orange touchpoint on the first part. Subtitle:
"bitcoin node infrastructure observatory". Page title:
"HackNodes Pesquisa — Observatory". Meta description: "Open observatory of
the Bitcoin node network: software versions, known vulnerabilities, hosting
concentration and Tor/I2P reach."

Alternative considered: keep `bns / scanner` as an internal mark. Rejected:
the dashboard is the public face that reviewers see.

### D2. Wording rule
User-facing text (UI strings, README, docs outside `openspec/` archives)
SHALL NOT describe the project as a scanner, recon platform or audit tool.
Technical names that are identifiers (`src.scanner`, `bitcoin-node-scanner`
repo, `--ips` scan mode) stay. A test greps the rendered layout and README
header for the banned words.

### D3. Hostname
**`observatory.hacknodes.xyz`** (decided 2026-12-15), matching the
descriptor. Alternatives considered: `data.hacknodes.xyz` (too generic), and
`pesquisa.hacknodes.xyz` itself with the crawler moved under it (rejected:
different machine, different product, larger migration).

Cutover order, so nothing breaks at any moment:
1. Add the new public hostname to the tunnel (service `http://localhost:80`).
2. Add it to `FRONTEND_ORIGIN` alongside `audit` and redeploy; check both
   serve UI and API.
3. Switch `FRONTEND_ORIGIN` to the new origin first in the list.
4. Cloudflare redirect rule: `audit.hacknodes.xyz/*` → 301 to the new host,
   path and query preserved.
5. Update README badges/links and docs.

`ssh-audit.hacknodes.xyz` is untouched: renaming it would mean rotating the
`DEPLOY_HOST` and `DEPLOY_HOST_KEY` secrets and the Access application for no
user-visible gain.

### D4. Cross-links
Footer of the dashboard: "Crawler: pesquisa.hacknodes.xyz". The crawler
dashboard gets the reverse link (separate repo, tracked as an external task).

## Risks / Trade-offs

- A 301 on `POST` to the old origin would become a `GET` in some clients →
  only API clients that hard-code the origin are affected; document it in the
  CHANGELOG. The dashboard itself uses a relative API base.
- Search engines and the OpenSSF badge page keep the old URL until updated →
  the redirect covers them.
- Two names in DNS for a while → acceptable; the redirect is permanent.

## Migration Plan

Code and docs ship first (they do not depend on the hostname except for
links, which use the new host only after step 2 of D3). Rollback: remove the
redirect rule and put `audit` back first in `FRONTEND_ORIGIN`.

## Open Questions

- Whether the GitHub repo description and topics should change too (no
  rename, only the description).
