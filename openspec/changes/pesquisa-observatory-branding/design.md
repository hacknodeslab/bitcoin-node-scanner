## Context

Production is the `pesquisa` CT on frodo, published through the Cloudflare
Tunnel `frodo-pesquisa` as `audit.hacknodes.xyz` (HTTP) and
`ssh-audit.hacknodes.xyz` (SSH for the CI deploy, behind Cloudflare Access
with a service token). nginx serves UI and API from one origin;
`FRONTEND_ORIGIN` on the host is the public origin, and the backend's `GET /`
redirects there.

`pesquisa.hacknodes.xyz` today serves the alt-bitnodes crawler, a different
product on a different machine (AWS) and repo. Our daily ingestion reads its
snapshots from that hostname (`ALT_BITNODES_URL`, default in
`src/peers/alt_bitnodes.py`). The zone `hacknodes.xyz` is on Cloudflare.

## Goals / Non-Goals

**Goals:** one name across UI, docs and links; neutral wording; hostnames that
match the components; no gap in the daily ingestion; no broken links.

**Non-Goals:** repo rename, internal identifiers (`bns:theme`, `src/`, CLI
module names, `bitcoin-scanner*.service` units), changing the deploy path,
moving the crawler off AWS.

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
repo, `--ips` scan mode, `ssh-audit`) stay. A test greps the rendered layout
and README header for the banned words.

### D3. Hostnames (decided 2026-12-15)
- `pesquisa.hacknodes.xyz` → observatory: the project's name is its public
  face.
- `crawler.hacknodes.xyz` → crawler.
- `audit.hacknodes.xyz` → 301 to `pesquisa.`.
- `ssh-audit.hacknodes.xyz` unchanged: renaming it would mean rotating the
  `DEPLOY_HOST` and `DEPLOY_HOST_KEY` secrets and the Access application for
  no user-visible gain.

Alternative considered: `observatory.hacknodes.xyz` for the observatory,
leaving the crawler on `pesquisa.`. Rejected: the project name would then
point at the component reviewers are least likely to need.

### D4. Cutover order
Each step leaves everything working; nothing is removed before its
replacement is verified.

1. **Crawler on both names.** Add `crawler.hacknodes.xyz` to wherever the
   crawler is published (CloudFront alternate domain + certificate covering
   it, or the equivalent), with a DNS record; check that the snapshot index
   and a snapshot download answer on `crawler.`.
2. **Ingestion on `crawler.`.** Set `ALT_BITNODES_URL=https://crawler.hacknodes.xyz`
   on the CT; merge the code change of the default. Wait for one daily run
   and check the alt-bitnodes source reported OK and the snapshot cache kept
   working (cache keys do not depend on the hostname — verify).
3. **Observatory on `pesquisa.` too.** Remove `pesquisa.` from the crawler's
   publishing, add it as a public hostname of tunnel `frodo-pesquisa`
   (service `http://localhost:80`), and add `https://pesquisa.hacknodes.xyz`
   to `FRONTEND_ORIGIN` alongside `audit`; redeploy. Short outage of
   `pesquisa.` while DNS and certificates switch is acceptable: the ingestion
   no longer uses it.
4. **Make `pesquisa.` canonical.** Put it first in `FRONTEND_ORIGIN`; check
   the backend `GET /` redirect.
5. **Redirect `audit.`.** Cloudflare redirect rule `audit.hacknodes.xyz/*` →
   301 to `https://pesquisa.hacknodes.xyz/$1`, path and query kept.
6. **Docs and links** point to the new hostnames.

### D5. Cross-links
Dashboard footer: "Crawler: crawler.hacknodes.xyz". The crawler dashboard
gets the reverse link to `pesquisa.` (separate repo, external task).

## Risks / Trade-offs

- Repointing `pesquisa.` before the ingestion has moved would silently drop
  the crawler source → step 2 must be verified before step 3; `fetch peers`
  already reports a failed source, check the journal.
- External users of the crawler API at `pesquisa.` break at step 3 → mention
  it in the crawler's README and CHANGELOG at step 1, so there is a window
  with both names.
- A 301 on `POST` to `audit.` may become a `GET` → only API clients that
  hard-code the origin; the dashboard uses a relative API base.
- Old `audit.` URLs in search engines and badge pages → the redirect covers
  them.

## Migration Plan

Code and docs that do not depend on the hostname (brand, wording, tests) can
ship at any time. The `DEFAULT_URL` change ships together with step 2. Links
to `pesquisa.` as the observatory ship after step 3. Rollback per step:
restore `ALT_BITNODES_URL`; move `pesquisa.` back to the crawler; remove the
redirect rule and put `audit.` first in `FRONTEND_ORIGIN`.

## Open Questions

- Whether the GitHub repo description and topics should change too (no
  rename, only the description).
