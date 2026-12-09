# Contributing to HackNodes Pesquisa

Thanks for your interest. This project measures the security posture of public
Bitcoin node infrastructure, so contributions are held to two standards: the
code must be correct and tested, and the data it handles must be treated
responsibly (see [`docs/data-policy.md`](docs/data-policy.md) and
[`SECURITY.md`](SECURITY.md)).

## Getting the software

Clone the repository and follow [`docs/INSTALLATION.md`](docs/INSTALLATION.md).
The README summarises the architecture and the common commands. Tagged releases
and their notes are on the
[releases page](https://github.com/hacknodeslab/bitcoin-node-scanner/releases);
changes are listed in [`CHANGELOG.md`](CHANGELOG.md).

## Reporting bugs and requesting features

- **Bugs and feature requests:** open a
  [GitHub issue](https://github.com/hacknodeslab/bitcoin-node-scanner/issues).
  Include what you did, what you expected, what happened, and the commit or
  the dashboard's footer build id.
- **Security vulnerabilities in this project:** do **not** open a public issue.
  Use [private vulnerability reporting](https://github.com/hacknodeslab/bitcoin-node-scanner/security/advisories/new)
  as described in [`SECURITY.md`](SECURITY.md).
- **Never paste node IP addresses, tokens or `.env` values** into issues, pull
  requests or commit messages. When an example is needed, use a documentation
  address (`192.0.2.0/24`, `198.51.100.0/24`, `2001:db8::/32`) or describe the
  node without its address.

Issues and pull requests can be written in English or Spanish.

## Contribution process

1. **Discuss substantial changes first.** Open an issue, or for larger features
   an [OpenSpec](openspec/) change proposal (`openspec/changes/<name>/` with
   proposal, design, specs and tasks), so the approach is agreed before code is
   written.
2. **Work on a branch** (or a fork) and open a **pull request against `main`**.
   `main` is protected: every change lands through a pull request, and the
   required checks must pass before merging.
3. **Required checks** (run by CI on every pull request):
   - `Code Quality & Security`: backend tests with coverage, Bandit, ShellCheck,
     and the SonarCloud quality gate;
   - `Database Integration Tests`: the database tests against PostgreSQL;
   - `Frontend (Next.js)`: design-token check, ESLint, TypeScript type check
     and production build;
   - `SonarCloud Code Analysis`: the quality gate on new code (coverage,
     security hotspots, duplication).

   CodeQL and an automated reviewer also comment on pull requests. Their
   findings are expected to be addressed or answered.
4. **Review and merge.** A maintainer reviews the pull request and merges it
   with a squash merge. Merges to `main` deploy automatically once CI is green.

## Requirements for acceptable contributions

### Tests (policy)

- **New functionality must come with automated tests** that exercise it, in
  the same pull request.
- **Bug fixes must come with a regression test** that fails without the fix.
- New or changed code should keep coverage at or above the SonarCloud
  quality gate for new code.
- Parsers of untrusted input (P2P user agents, Shodan banners, advisory pages,
  peer lists, the dashboard query grammar) should gain property-based tests
  (fast-check in the frontend) where practical.

Run the suites locally before pushing:

```bash
python -m pytest tests/            # backend
cd frontend && pnpm lint && pnpm typecheck && pnpm test
```

### Coding standards

- **Python:** PEP 8 style. Keep `flake8`, `pylint` and Bandit clean on new
  code, and fix the SonarCloud issues a pull request introduces.
- **TypeScript:** `strict` mode, ESLint clean, no `any` without a reason in a
  comment. Colours and type come from the design tokens in `DESIGN.md`; run
  `pnpm tokens:gen` after changing them.
- **CLI file paths** go through `src/safe_paths.py`.
- **Risk levels** use the `CRITICAL` / `HIGH` / `MEDIUM` / `LOW` strings.
- **Dependencies** are hash-pinned: change `requirements.in` /
  `requirements-dev.in` and regenerate the lockfiles with `uv pip compile`
  (the command is in each lockfile's header). Never hand-edit a lockfile.
- **Commit messages:** a short imperative summary
  (`fix: …`, `feat: …`, `test: …`, `docs: …`, `build: …` are welcome), with a
  body explaining *why* when it isn't obvious.

### Data handling

- The public surface serves aggregates only; per-IP exploitability data stays
  behind risk access tokens. Don't add public endpoints or exports that list
  individual vulnerable nodes.
- Never commit secrets, real API keys, database dumps or raw third-party
  datasets whose licence doesn't allow redistribution.

## Licence

By contributing, you agree that your contributions are licensed under the
project's [MIT licence](LICENSE).
