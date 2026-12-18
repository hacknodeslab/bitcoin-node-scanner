# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html). Before 1.0.0 the
API and data model may still change between minor versions.

## [Unreleased]

### Added

- CVE exposure per implementation (#134).
  - **Knots fixes:** `config/knots_fixes.json` records Core advisories that
    Knots fixed on a base Core still lists as affected. The only entry so
    far is CVE-2025-46598, fixed in Knots 29.2.knots20251110 and in Core only
    in 30.0. Fixed Knots builds no longer get that CVE linked, and they leave
    the exposure series from the first snapshot with the new
    `knots_build_dist_by_net` key.
  - **Split:** `/stats/series/cve-exposure` takes `client=core|knots`, and
    the trends exposure card can split its lines by implementation instead
    of by network.
  - **After deploy:** the daily ingestion's `db-link-cves` stage drops the
    links of fixed Knots nodes on its next run. Node↔CVE links are derived
    state, rebuilt from the catalog and node identities, so reverting the
    rule and relinking restores them. To apply the correction sooner, run
    `db-link-cves` by hand, with the operator's approval.
  - **Per point:** exposure points for a CVE with a Knots fix carry
    `knots_corrected`, since coverage need not be contiguous.
- Trends CVE cards (#80, #83).
  - **Markers:** the exposure chart marks the date a release first shipped
    the fix (`cve_entries.fix_released`, migration
    `015_add_cve_fix_released`, parsed from each advisory's timeline or
    prose and overridable in `config/advisory_overrides.json`) next to the
    disclosure date. A timeline strip lists both when they predate the
    window.
  - **Drill-down:** "view affected nodes →" opens the explorer with
    `cve=<id>`, a new gated `/nodes` filter and query key (explorer deep
    link `?q=`). The compare card's ↗ opens an advisory in the exposure card.
  - **Colours:** compare lines are coloured by severity, with a distinct
    fallback for a repeated severity.
- Node distribution fingerprints (openspec `node-distro-fingerprint`).
  - Shodan host lookups now keep each service's HTTP title and server and
    its TLS certificate subject and issuer. They were already received, so
    this costs no extra credits; they are token-gated with `open_ports`.
  - Config-driven rules (`config/node_distro_fingerprints.json`) recognise
    `raspiblitz`, `umbrel`, `start9`, `mynode` and `lnd-api-exposed` (LND
    certificate), verified against ground truth or each project's source.
    BTCPay, Nodl and the port-only `lnd-port-pair` proxy are unverified.
  - Tarpit hosts (more than `FINGERPRINT_TARPIT_PORTS`, default 100, open
    ports) are excluded.
  - The daily snapshot gains `distro_dist`, `distro_base`, `tarpit_count`
    and `distro_fields_coverage`, served as the public `distro_dist` map
    series. The bulk export now credits Shodan. The co-exposure report
    excludes tarpits (threshold also read from `.env`) and counts every rule.
- Node implementation (`client`: core / knots / btcd / bcoin / other) derived
  from the P2P user agent: public in the node payload, `client=` filter in the
  API and the query bar, a KNOTS/BTCD/BCOIN pill in the explorer, and an
  "implementations (reachable)" chart in `/trends` (`client_dist`,
  `version_dist_by_client` in the daily snapshot). Knots was counted as Core.
  Migration `014_add_node_client`; existing rows are filled by
  `db-reclassify` (#132).

### Changed

- Node detail drawer: host metadata, P2P sightings and reputation are now
  separate tabs, each with its own empty state. The host tab no longer shows
  a count of its metadata rows.
- **BREAKING (public API):** per-node `risk_level` and `is_vulnerable`, and
  precise location (`city`, `subdivision`, `latitude`, `longitude`), are now
  served only with a risk access token, in `/api/v1/nodes`,
  `/api/v1/nodes/{id}` and `/api/v1/nodes/{id}/geo`. The `risk_level` filter
  and `sort_by=risk_level` return 401 without one. Country and ASN per node
  stay public; aggregate counts by risk level are unchanged. This brings the
  API in line with `docs/data-policy.md`.
- Dashboard: without a token the RISK column is hidden, and gated query-bar
  keys (`risk=`, `exposed=`, `blocklist…`) are ignored with a warning instead
  of failing the table.

### Fixed

- `nodes.version` held Shodan's `version` field, which for Bitcoin nodes is the
  P2P protocol version (`70016`), or a `Satoshi:x.y.z` fragment. It now stores
  only the Core version from the user agent (stored, or from the banner's
  `User-Agent:` line); Shodan's value goes to `protocol_version`. Existing rows
  are corrected by `db-reclassify` (`Version fixed: N`). Aggregates and CVE
  matching already used the user agent and are unchanged (#127).

## [0.1.0] - 2026-12-08

First tagged release. It covers everything built from January to December
2026; later entries will list changes per release.

### Added

- **Scanner** — Shodan-based discovery of Bitcoin nodes, with a credit-saving
  optimized mode, a per-scan query-credit ceiling, and an `--ips` mode that
  looks up known peer lists through credit-free host lookups.
- **Peer sources** — fresh-sighting ingestion from our alt-bitnodes crawler,
  bitnod.es and peer-observer, including onion, I2P and CJDNS nodes, which
  are stored but never sent to third-party enrichment services.
- **Node identity and risk** — Bitcoin Core family and version taken only
  from the P2P user agent (Knots included), JSON-RPC exposure confirmed by
  its banner signature rather than by port alone, and a single risk rule
  shared by the scanner, the importers and `db-reclassify`.
- **Vulnerability catalog** — NVD merged with Bitcoin Core's own security
  advisories, which are the primary source for affected versions (backports
  included), and node→CVE links rebuilt automatically on refresh.
- **IP reputation** — AbuseIPDB and public blocklists (FireHOL level1,
  Spamhaus DROP, Feodo, Tor exits), with per-source quotas and staleness.
- **Infrastructure enrichment** — Shodan host services, vulnerabilities,
  CPE, ISP, organisation and OS persisted for every scanned node, plus
  `scripts/coexposure_report.py` for aggregate co-exposure statistics.
- **Database** — SQLAlchemy 2.0 on SQLite or PostgreSQL, Alembic migrations,
  importers for scanner dumps, peer sightings and Nostr relay data.
- **Web API** — FastAPI under `/api/v1`: filterable node list and detail,
  statistics, scans, vulnerabilities, Nostr relays, daily time series and a
  public bulk export. Per-IP exploitability data is gated behind risk
  access tokens; aggregates are public.
- **Dashboard** — Next.js explorer with command palette, node drawer, light
  and dark themes, vulnerabilities view, Nostr CDN-dependency panel, and a
  `/trends` view with CVE exposure per network, advisory comparison, patch
  velocity and CSV export.
- **Nostr recon** — measurement of how many Nostr relays sit behind a CDN.
- **Operations** — CI with tests, coverage, SonarCloud, Bandit, ShellCheck
  and CodeQL; automatic deploy to the production host when CI is green on
  `main`; OpenSSF Scorecard, SHA-pinned GitHub Actions and Dependabot.

### Security

- Responsible-disclosure policy covering data collection, publication tiers,
  operator opt-out, and private vulnerability reporting (`SECURITY.md`).
- CLI file paths confined to `INPUT_DIR` / `OUTPUT_DIR`; ReDoS-safe version
  parsing; read-only analysis scripts; wheel-only installs in `setup.sh`.

[Unreleased]: https://github.com/hacknodeslab/bitcoin-node-scanner/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/hacknodeslab/bitcoin-node-scanner/releases/tag/v0.1.0
