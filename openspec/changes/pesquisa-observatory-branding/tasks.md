## 1. Decide

- [x] 1.1 Hostnames: `pesquisa.` → observatory, `crawler.` → crawler, `audit.` → 301 to `pesquisa.`, `ssh-audit.` unchanged (design D3)

## 2. Dashboard

- [ ] 2.1 `frontend/app/layout.tsx`: title "HackNodes Pesquisa — Observatory" and the new meta description
- [ ] 2.2 `frontend/components/brand/Brand.tsx`: `hacknodes / pesquisa` mark and subtitle; keep `primary` only on the first part; update `explorer-layout.test.tsx`
- [ ] 2.3 `DESIGN.md` `name:` and regenerate tokens if the generator reads it (`pnpm tokens:gen`)
- [ ] 2.4 Footer link to `https://crawler.hacknodes.xyz`, plus test
- [ ] 2.5 Banned-wording test (spec `project-identity`)

## 3. Docs (wording; hostnames in group 6)

- [ ] 3.1 `README.md`: heading "HackNodes Pesquisa", one-paragraph observatory description, the two components
- [ ] 3.2 `docs/ARCHITECTURE.md` and `docs/ARCHITECTURE-DIAGRAMS.md`: replace "Recon Platform"
- [ ] 3.3 Sweep user-facing docs for "scanner/recon/audit" wording that is not an identifier
- [ ] 3.4 `CHANGELOG.md`: new name, new hostnames, the `audit.` redirect, the crawler move

## 4. Crawler on `crawler.` (design D4 steps 1–2)

- [ ] 4.1 Ops: publish the crawler also as `crawler.hacknodes.xyz` (alternate domain + certificate + DNS); check the snapshot index and one snapshot download on `crawler.`
- [ ] 4.2 Crawler repo: README/CHANGELOG announce the move from `pesquisa.` to `crawler.` and the date
- [ ] 4.3 This repo: `DEFAULT_URL` in `src/peers/alt_bitnodes.py`, its test, `.env.example`, `docs/bitcoin-scanner.md`, `docs/risk-data-sources.md`, `CLAUDE.md`
- [ ] 4.4 CT: `ALT_BITNODES_URL=https://crawler.hacknodes.xyz`; after the next daily run, check the alt-bitnodes source reported OK and the snapshot cache was reused

## 5. Observatory on `pesquisa.` (design D4 steps 3–5, only after 4.4)

- [ ] 5.1 Ops: remove `pesquisa.` from the crawler's publishing; add it as a public hostname of tunnel `frodo-pesquisa` → `http://localhost:80`
- [ ] 5.2 Host: add `https://pesquisa.hacknodes.xyz` to `FRONTEND_ORIGIN`, redeploy, check UI and `/api/v1/csrf-token` on `pesquisa.` and `audit.`
- [ ] 5.3 Put `pesquisa.` first in `FRONTEND_ORIGIN`; check the backend `GET /` redirect
- [ ] 5.4 Cloudflare redirect rule `audit.hacknodes.xyz/*` → 301 `https://pesquisa.hacknodes.xyz/$1`; check with curl (path and query kept)
- [ ] 5.5 Confirm the next CI deploy through `ssh-audit.` is green

## 6. Links and docs after the cutover

- [ ] 6.1 `docs/deploy-frodo.md` and `CLAUDE.md`: `pesquisa.` canonical, `audit.` redirect, `crawler.` for the crawler, why `ssh-audit` keeps its name
- [ ] 6.2 README badges and links point to `pesquisa.`
- [ ] 6.3 Crawler dashboard: link back to `https://pesquisa.hacknodes.xyz`
- [ ] 6.4 GitHub repo description and website field (no repo rename)
- [ ] 6.5 OpenSSF Best Practices project entry: homepage URL
- [ ] 6.6 Grant drafts use the new name and URLs
