## ADDED Requirements

### Requirement: One public name across the dashboard and docs
The dashboard and the user-facing docs SHALL present the project as "HackNodes Pesquisa", an observatory of Bitcoin node infrastructure. The brand mark SHALL read `hacknodes / pesquisa` with the subtitle "bitcoin node infrastructure observatory". The page title SHALL be "HackNodes Pesquisa — Observatory", and the meta description SHALL describe the observatory without offensive wording. The README's first heading SHALL be "HackNodes Pesquisa".

#### Scenario: Page title
- **WHEN** a browser loads `/`
- **THEN** the document title is "HackNodes Pesquisa — Observatory"

#### Scenario: Brand mark
- **WHEN** the top nav renders
- **THEN** the brand mark shows `hacknodes / pesquisa`, with the orange `primary` colour only on its first part

### Requirement: User-facing text avoids offensive framing
UI strings, the README and the docs outside `openspec/` SHALL NOT describe the project as a "scanner", "recon platform" or "audit" tool. Identifiers that are code or infrastructure names (the repository name, `src.scanner`, the `--ips` scan mode, systemd unit names, `ssh-audit.hacknodes.xyz`) are exempt.

#### Scenario: Banned wording check
- **WHEN** the frontend test suite runs
- **THEN** a test fails if the rendered layout metadata, the brand mark or the README's first 20 lines contain "scanner", "recon" or "audit" outside an exempt identifier

### Requirement: The two components link to each other
The dashboard footer SHALL link to the crawler dashboard at `https://pesquisa.hacknodes.xyz`, labelled as the crawler component of HackNodes Pesquisa.

#### Scenario: Crawler link
- **WHEN** any dashboard page renders
- **THEN** the footer contains a link to `https://pesquisa.hacknodes.xyz` with an accessible name that mentions the crawler
