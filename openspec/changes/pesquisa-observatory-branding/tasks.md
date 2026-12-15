## 1. Decide

- [x] 1.1 Confirm the canonical hostname: `observatory.hacknodes.xyz` (design D3)

## 2. Dashboard

- [ ] 2.1 `frontend/app/layout.tsx`: title "HackNodes Pesquisa — Observatory" and the new meta description
- [ ] 2.2 `frontend/components/brand/Brand.tsx`: `hacknodes / pesquisa` mark and subtitle; keep `primary` only on the first part; update `explorer-layout.test.tsx`
- [ ] 2.3 `DESIGN.md` `name:` and regenerate tokens if the generator reads it (`pnpm tokens:gen`)
- [ ] 2.4 Footer link to `https://pesquisa.hacknodes.xyz` (crawler), plus test
- [ ] 2.5 Banned-wording test (spec `project-identity`)

## 3. Docs

- [ ] 3.1 `README.md`: heading "HackNodes Pesquisa", one-paragraph observatory description, the two components, links
- [ ] 3.2 `docs/ARCHITECTURE.md` and `docs/ARCHITECTURE-DIAGRAMS.md`: replace "Recon Platform"
- [ ] 3.3 Sweep user-facing docs for "scanner/recon/audit" wording that is not an identifier
- [ ] 3.4 `CHANGELOG.md`: new name and the hostname redirect (note for API clients that POST to the old origin)

## 4. Hostname cutover (manual ops, after 1.1)

- [ ] 4.1 Tunnel `frodo-pesquisa`: add the new public hostname → `http://localhost:80`
- [ ] 4.2 Host: add the new origin to `FRONTEND_ORIGIN`, redeploy, check UI and `/api/v1/csrf-token` on both hosts
- [ ] 4.3 Put the new origin first in `FRONTEND_ORIGIN`; check the backend `GET /` redirect
- [ ] 4.4 Cloudflare redirect rule: `audit.hacknodes.xyz/*` → 301 to the new host, path and query kept; check with curl
- [ ] 4.5 Leave `ssh-audit.hacknodes.xyz` as is; confirm the next CI deploy is green
- [ ] 4.6 `docs/deploy-frodo.md` and `CLAUDE.md`: new canonical hostname, the redirect, and why `ssh-audit` keeps its name
- [ ] 4.7 README badges and links point to the new host

## 5. Outside this repo

- [ ] 5.1 Crawler dashboard (`pesquisa.hacknodes.xyz`): link back to the observatory
- [ ] 5.2 GitHub repo description and website field: new name and URL (no repo rename)
- [ ] 5.3 OpenSSF Best Practices project entry: homepage URL
- [ ] 5.4 Grant drafts use the new name and URL
