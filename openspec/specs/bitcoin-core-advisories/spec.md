# bitcoin-core-advisories Specification

## Purpose
TBD - created by archiving change fix-data-quality-cve-critical. Update Purpose after archive.
## Requirements
### Requirement: Bitcoin Core advisories ingestion
The system SHALL ingest Bitcoin Core security advisories from bitcoincore.org (the index page `/en/security-advisories/`, section "Past Security Advisories", plus each advisory page) into `cve_entries`. For each advisory it SHALL extract the CVE id from the title (if any), the severity (`Low|Medium|High|Critical` → `LOW|MEDIUM|HIGH|CRITICAL`, absent → `UNKNOWN`), the published date (from the URL path), the page URL and the affected versions. Advisory pages SHALL be cached on disk and fetched once; the index SHALL be re-read only when the catalog TTL expires. Manual corrections in `config/advisory_overrides.json` (keyed by advisory path) SHALL be applied after parsing. Outbound requests SHALL use an explicit project User-Agent and a timeout.

#### Scenario: Explicit affected ranges
- **WHEN** an advisory says "Affected versions are 29.0 to 29.5, 30.0 to 30.4 and 31.0 to 31.2"
- **THEN** the entry's `affected_versions` holds three inclusive ranges `29.0–29.5`, `30.0–30.4`, `31.0–31.2`

#### Scenario: Fixed-in only
- **WHEN** an advisory says only "A fix was released … in Bitcoin Core v30.0"
- **THEN** the entry's `affected_versions` holds one range with `end_exc = "30.0"`

#### Scenario: Unparseable versions link nothing
- **WHEN** an advisory's text yields no fixed-in or affected versions
- **THEN** the entry is stored with no ranges, a warning is logged, and no node is linked to it

#### Scenario: Release candidates are not fixed-in versions
- **WHEN** an advisory says a fix "was released … in Bitcoin Core versions 0.16.3 and 0.17.0rc4"
- **THEN** only `0.16.3` is used to derive the affected ranges

#### Scenario: Override corrects an advisory
- **WHEN** `config/advisory_overrides.json` sets `severity: CRITICAL` for `/en/2018/09/20/notice/`
- **THEN** the stored `CVE-2018-17144` row has `severity = "CRITICAL"`

#### Scenario: Advisory without CVE
- **WHEN** an advisory published on 2026-11-20 has no CVE id
- **THEN** it is stored with a stable synthetic id `BCADV-20261120-<hash5>` derived from its page path, unchanged when other pages are added or fail to fetch and `source = "bitcoincore"`

### Requirement: Merge advisories with NVD
For a CVE present in both sources the catalog row SHALL take `affected_versions`, `severity` and `advisory_url` from the advisory and keep `cvss_score` and `description` from NVD, with `source = "both"`. NVD-only rows SHALL have `source = "nvd"`. A failure of the advisory source SHALL be logged and SHALL NOT fail the NVD refresh.

#### Scenario: CVE in both sources
- **WHEN** NVD has `CVE-2025-46598` with CVSS 5.3 and the advisory marks it `Low`, fixed in v30.0
- **THEN** the row has `severity = "LOW"`, `cvss_score = 5.3`, `end_exc = "30.0"`, `source = "both"` and the advisory URL

#### Scenario: bitcoincore.org unreachable
- **WHEN** the index fetch fails during an NVD refresh
- **THEN** NVD entries are refreshed normally and previously stored advisory data is kept

