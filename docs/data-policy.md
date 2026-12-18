# Data Policy

What we store from each source, what we publish, and the license or terms
that motivate the decision. The guiding rule: **aggregates are public,
per-IP exploitability is gated, raw third-party per-IP data is not
redistributed.**

| Source | What we store | Public | Gated (risk token) | Constraint |
|--------|---------------|--------|--------------------|------------|
| **Own crawler** (alt-bitnodes, peer-observer connectivity export) | Node addresses, user-agent, protocol version from P2P handshakes | Counts, version distribution, network split (clearnet/Tor/I2P); per-node fields as in the table below | Per-source sightings of a node | Our own data; per-IP gating is a policy choice (see SECURITY.md), not a license requirement |
| **peer-observer addr gossip** | Aggregated ADDR/ADDRV2 tuples from our own node01: address, port, services, timestamps, counts (`addr_gossip_observations`, day-keyed) | Aggregate fleet metrics: counts per port, services flags, network split | — | Our own data (same vantage point as the crawler); raw observations are kept 7 days and pruned daily; there is no address-level endpoint, gated or otherwise |
| **bitnod.es** daily CSV | Addresses (incl. onion/I2P), user-agent, protocol version, services, height | Counts, version and network splits, credited as "bitnod.es (ayeowch/bitnodes crawler)" | Per-node records | No licence or operator stated: internal use only, the raw CSV is kept private (7 days) and never redistributed; switch off with `BITNODES_CSV_ENABLED=false` |
| **Shodan** | Host records per node IP: banner, open ports, geo hints, vulns list | Aggregate counts (exposure, versions) | Per-IP banner/ports/vulns fields | Shodan ToS restrict redistribution of per-host data; derived metrics are fine |
| **NVD** | CVE entries: id, severity, CVSS, description, affected versions | Full catalog | — | US government work, public domain |
| **bitcoincore.org advisories** | Advisory-derived CVE entries (`source = bitcoincore` / `both`), advisory URLs | Full catalog | — | Public security disclosures; we store summaries and link back, not full text |
| **MaxMind GeoLite2** | Per-IP country/subdivision/ASN/coordinates on node records | Aggregate country/ASN distributions; per-node country and ASN | Per-node subdivision, city and coordinates | GeoLite2 EULA (incorporates CC BY-SA 4.0) — attribution required; the `.mmdb` databases themselves are never redistributed |
| **Blocklists** (Spamhaus DROP, FireHOL level1, abuse.ch Feodo/ThreatFox, Tor exit list) | Per-IP membership flags in `ip_reputation` | Aggregate counts | Per-IP membership | abuse.ch feeds are CC0; Spamhaus/FireHOL permit use but not bulk republishing — we store flags, not the lists |
| **AbuseIPDB** | Per-IP confidence score, report count, last-reported date | Aggregate counts | Per-IP reputation fields | API terms allow caching for display; per-IP data stays gated |

**Per-node fields in the public API.** Every field a node object can carry
in `GET /api/v1/nodes`, `/nodes/{id}` and `/nodes/{id}/geo`, and who sees
it. A test (`TestNodePublicFieldsAlwaysPresent`) fails if a field is added
to the response models without being classified here.

| Field | Public | Gated | Why |
|-------|:------:|:-----:|-----|
| `id`, `ip`, `port`, `network` | ✓ | | Crawler-equivalent: published per node by bitnodes-style crawlers |
| `version`, `user_agent`, `client`, `protocol_version`, `services`, `is_dev_version` | ✓ | | From the P2P handshake; `client` (core/knots/btcd/bcoin/other) and `is_dev_version` are pure functions of the user agent |
| `country_code`, `country_name`, `geo_country_code`, `geo_country_name`, `asn`, `asn_name` | ✓ | | Coarse location and network; needed for the country filter |
| `first_seen`, `last_seen`, `last_reachable_at`, `is_example`, `hostname`, `tags` | ✓ | | Reachability and the Tor signal (see below) |
| `risk_level`, `is_vulnerable` | | ✓ | Per-node exploitability summary: together with a filter it is a target list |
| `city`, `subdivision`, `latitude`, `longitude` | | ✓ | Precise location: many nodes run at home, so it locates a person |
| `has_exposed_rpc`, `cve_count`, `top_cve`, `cves` | | ✓ | Per-node exploitability |
| `risk_flags`, `risk_score`, `risk_details`, `risk_updated_at` | | ✓ | Infrastructure risk classification |
| `banner`, `os_info`, `isp`, `org`, `open_ports`, `vulns`, `cpe` | | ✓ | Shodan per-host data (ToS) and exploitability. `open_ports` entries also carry each service's HTTP title and server and its TLS certificate subject and issuer (node-distro-fingerprint): these name a node's distribution and locate an exposed Lightning control plane |
| `reputation`, `sightings` | | ✓ | Per-IP reputation and per-source coverage are per-node records |

Accepted residual risk: versions are public and the CVE catalog with
affected ranges is public, so exposure can be recomputed by anyone who
wants to. The gate removes the ready-made list and the one-query filter.

**Reachability is public.** Whether a node answered a P2P handshake recently
(`network`, `last_reachable_at`, the `reachable_within_hours` filter) is
public: it carries no exploitability signal and bitnodes-style crawlers
publish it per node. Which of our sources saw each node and when (the
per-node `sightings` list) is a per-node record and stays gated.

## What "gated" means

Per-IP exploitability data (CVE links, RPC exposure, reputation) is served
only to requests carrying a token from `RISK_ACCESS_TOKENS` — see
`SECURITY.md` and the API table in `docs/bitcoin-scanner.md`. The gate is
enforced in the API, not just by convention.

## Redistribution

- **Datasets we publish openly:** aggregate time series and counts (version
  adoption, concentration by ASN/country, network split, exposure counts) —
  point-wise via `/api/v1/stats/series*` and in bulk via
  `/api/v1/stats/snapshots`.
- **Not redistributed:** per-IP raw records that are themselves licensed
  third-party data (Shodan host data, GeoLite2 DBs) or that constitute a
  target list (per-IP exploitability).
- **Attribution:** MaxMind GeoLite2 (GeoLite2 EULA, incorporating CC BY-SA
  4.0) is credited wherever geo-derived aggregates are published.

## Retention

Node records keep the latest observed state plus per-scan aggregates. We do
not build public longitudinal per-IP histories; see `docs/METHODOLOGY.md`
for the retention rationale.

`addr_gossip_observations` keeps a rolling 7-day window: each daily export
is upserted in place (day-keyed) and rows older than 7 days are pruned on
every import.
