## 1. Keep the identifying service fields

- [x] 1.1 In `_host_enrichment` (`src/scanner.py`), add `http_title`, `http_server`, `tls_subject_cn`, `tls_subject_o` and `tls_issuer_o` to each `all_services` entry. Strip control characters, truncate to 200 characters and omit empty values.
- [x] 1.2 Tests: a Shodan host fixture with http and ssl sections keeps the fields; a fixture without them adds no keys; the number of Shodan calls is unchanged for an `--ips` run.

## 2. Fingerprint rules and the tarpit guard

- [x] 2.1 Create `config/node_distro_fingerprints.json` with `raspiblitz` (verified, source: #103 ground truth) and `lnd-api-exposed` (verified). Add `umbrel`, `mynode`, `start9`, `btcpay` and `nodl` as `verified: false`, each with the source to check.
- [x] 2.2 `src/node_distro.py`: rule loader with validation (source required; distribution rules need a non-port condition), `fingerprint(services)`, and `is_tarpit(services, threshold)` with `FINGERPRINT_TARPIT_PORTS` (default 100).
- [x] 2.3 Tests: the RaspiBlitz fixture from #103 (no IPs, no addresses) matches `raspiblitz` and `lnd-api-exposed`; port-only 80/443/8080/10009 matches no distribution; a 150-port host matches nothing; invalid rules fail to load.
- [x] 2.4 Check each unverified rule against the distribution's own docs or source (default page title, ports, certificate). Set `verified: true` only with a citation in `source`. Done 2026-12-16: umbrel (title "Umbrel"), start9 (title "StartOS"), mynode (certificate O=MyNode) verified from source; btcpay stays unverified (the anonymous root redirects to a generic "Sign in"), and so does nodl (no public source).

## 3. Co-exposure report

- [x] 3.1 `scripts/coexposure_report.py`: exclude tarpits from port-set signatures using `is_tarpit`, and print the excluded count.
- [x] 3.2 Add an optional per-rule count section (all rules, verified flag shown), aggregate only, no IPs.

## 4. Snapshot

- [x] 4.1 `src/db/snapshot.py`: compute `distro_dist` (verified rules only, no zero entries), `distro_base`, `tarpit_count` and `distro_fields_coverage` over reachable nodes with Shodan service data.
- [x] 4.2 Tests for the four snapshot scenarios in the spec, plus a check that old snapshots without the keys still load in the series endpoints.

## 5. Docs

- [x] 5.1 `docs/data-policy.md`: per-IP titles, certificates and fingerprints are gated; distribution counts are public aggregates.
- [x] 5.2 METHODOLOGY: the rule set and verification policy, the tarpit threshold and its rationale (prod gap between 30 and 100 ports), the lower-bound caveat (clearnet with Shodan data only; overlay-only nodes such as a default RaspiBlitz are invisible) and the coverage ramp over `SHODAN_RECHECK_DAYS`.
- [x] 5.3 CHANGELOG entry.

## 6. Verification in prod

- [ ] 6.1 After deploy, run the co-exposure report on the CT and record the tarpit count and the per-rule counts in issue #103 (aggregates only).
- [ ] 6.2 After about 14 days, compare `distro_fields_coverage` with `distro_base` and decide whether the unverified rules are ready to verify.
