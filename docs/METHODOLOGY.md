# Methodology

How Pesquisa measures the security posture of the public Bitcoin node
infrastructure: sources, collection cadence, classification rules, coverage,
biases, and limits. Every figure below names its source and the date it was
produced; queries are reproducible against the production host.

Related: [SECURITY.md](../SECURITY.md) (disclosure policy),
[data-policy.md](data-policy.md) (per-source licenses and what is
public/gated/never published), [ingestion.md](ingestion.md) (pipeline
operations).

---

## 1. Research objectives

- Measure how quickly the node network adopts Bitcoin Core security releases.
- Measure exposure of sensitive interfaces (RPC) with evidence, not heuristics.
- Measure infrastructure concentration (ASN, country, hosting) and the split
  across clearnet / Tor / I2P.
- Publish aggregates openly so researchers, developers, and operators can use
  them without handling a target list.

## 2. Data sources and collection cadence

All collection runs unattended on the production host via systemd timers
(`docs/ingestion.md`):

| Cadence | Chain |
|---------|-------|
| Daily 04:17 UTC | peer sightings fetch (alt-bitnodes, bitnod.es, peer-observer; last 48 h only) → import-sightings → db-import-addr-gossip → Shodan `--ips` host lookups of fresh clearnet addresses not checked in 7 days → db-import → db-reclassify → db-link-cves → enrich-geo → db-enrich-ips → daily-snapshot → nostr-refresh (fetch online relay list from nostr.watch API v2 → scan → db-import-nostr) → freshness report |
| Weekly (Sun 05:23 UTC) | GeoLite2 download + re-enrich + guaranteed NVD/advisories refresh |

Sources:

Peer sources — each one reports addresses that answered a P2P `version`
handshake, with the user-agent they sent. Only sightings from the last
`PEER_FRESH_HOURS` (48) are used; details in `docs/peer-sources.md`:

- **alt-bitnodes crawler** (ours): periodic P2P crawls producing a snapshot
  of reachable clearnet peers (standard version/verack handshakes only).
- **bitnod.es** daily CSV (third party, credits the ayeowch/bitnodes
  crawler): IPv4, IPv6, onion and I2P addresses with user-agent. Rows are
  dated, not timed, so a row counts from 00:00 UTC of its date. No licence
  is stated: the raw file stays private and is never redistributed.
- **peer-observer** (ours, node01 in AWS): its connectivity-check tries a
  handshake with every address gossiped to the node (IPv4/IPv6 only) and
  exports the successful ones to a private S3 bucket. This is the one
  active probe we run — the same kind of contact a crawler makes.
- **peer-observer addr gossip** (ours, node01): a passive record of the
  ADDR/ADDRV2 messages gossiped *to* node01 (no extra network traffic),
  exported daily to the same S3 bucket and imported into
  `addr_gossip_observations` (day-keyed, 7-day retention). It measures which
  ports fleets advertise themselves on — e.g. 58333 (Start9), 39388
  (BTCPay), 9333 (Umbrel Knots) — as aggregate counts only.

Every fresh address with a P2P user-agent becomes a node, overlay networks
included, without Shodan; classification and CVE links come from that
user-agent. Per-IP enrichment then applies to clearnet addresses only:

- **Shodan**: per-IP host lookups (`--ips`) of fresh clearnet addresses —
  banners, open ports, geo hints, Shodan-flagged vulns. Host lookups
  do not consume query credits on our plan (measured 2026-12-03: 0 query and
  0 scan credits for a 6,426-IP backfill — `openspec/changes/archive/
  2026-12-03-automate-ingestion-pipeline/design.md`).
- **NVD** CVE catalog, merged with **bitcoincore.org security advisories**
  (primary source for Core; advisories without CVEs get stable `BCADV-*`
  ids).
- **MaxMind GeoLite2** (country, subdivision, ASN) and **IP reputation**
  (Spamhaus DROP, FireHOL level1, abuse.ch Feodo/ThreatFox, Tor exit list,
  AbuseIPDB).

## 3. Coverage and bias

Measured 2026-12-03 from the bitnodes API snapshot (`/api/v1/snapshots/
latest/`): **21,844 reachable nodes — 49.6% onion, 22.4% I2P, 27.9%
clearnet** (method: classify each address by suffix; CJDNS counted
separately, 8 nodes).

Since 2026-12-04 onion and I2P nodes enter through the bitnod.es source
(a first run on 2026-12-04 saw 25,856 fresh addresses: 7,490 IPv4, 1,982
IPv6, 12,140 onion, 4,244 I2P). Consequences:

- Overlay coverage depends on **one third-party vantage** (bitnod.es) until
  our own Tor/I2P crawling exists; clearnet is cross-checked by alt-bitnodes
  and peer-observer. Compare figures with and without a source by filtering
  `node_sightings.source`.
- Overlay nodes carry only P2P data (user-agent, services): no banner,
  ports, geo or IP reputation.
- Shodan coverage inside clearnet is partial: the first automated run
  (2026-12-03) fetched 6,426 unique crawler IPs and stored 10,593 nodes;
  the crawler union and Shodan disagree both ways (crawler sees peers Shodan
  does not index; Shodan indexes hosts the crawl misses). Source overlap is
  measurable per node via `node_sightings` (one row per node and peer
  source; nodes with no row are Shodan-only):

  ```sql
  SELECT source, COUNT(*) FROM node_sightings GROUP BY source
  UNION ALL
  SELECT 'shodan-only', COUNT(*) FROM nodes
    WHERE id NOT IN (SELECT node_id FROM node_sightings);
  ```

- Addresses churn: `last_reachable_at` (newest handshake from any peer
  source) separates nodes answering now from nodes only seen in the past;
  `GET /api/v1/nodes?reachable_within_hours=48` and the `reachable_count` in
  `/stats` use it. `last_seen` is the last Shodan/scan observation (a node
  first created from sightings starts with its newest sighting time). Treat
  figures as dated snapshots.
- **Headline numbers count fresh nodes only.** The dashboard's FRESH tile and
  table show nodes reachable within 48 h *or* scanned within 7 days; the
  second branch keeps Shodan-only nodes such as exposed RPC, which no P2P
  crawler sees. STALE is the rest, still in the database and one click away
  (`fresh=all`). Fresh + stale = total. Writes that are not scan observations
  (reclassification, CVE links, geo, reputation) never move `last_seen`, so
  they cannot make a node look fresh.
- **Addr-gossip fleet metrics** (`GET /api/v1/addr-gossip/fleets`) come from
  a **single vantage point** (node01): they describe what one well-connected
  clearnet peer was told, not a census, and overlay addresses depend on what
  peers choose to gossip. Fleet labels are assigned by port convention, not
  by fingerprinting, so "unknown" fleets are labelled `unknown` rather than
  guessed; port 9333 is not a leak — Umbrel's Knots app intentionally listens
  there to coexist with a Core app on 8333. Counts are distinct gossiped
  addresses, not reachable nodes.
- **Nostr CDN-recon relay list** (§2, `docs/nostr-cdn-recon.md`): the input
  list comes from a **single external source** — the nostr.watch API v2 —
  and "online" is their combined answer across their own monitor set, not a
  guarantee the relay answers us right now. The classification itself is
  done live (DNS + CDN CIDR match), so dead entries surface as `dns_error`;
  a prolonged nostr.watch outage degrades us to scanning an aging list,
  recorded as a degraded stage in the run log and freshness JSON.

## 4. Evidence-based classification

Risk levels (`CRITICAL/HIGH/MEDIUM/LOW`) come from one rule,
`analyzer.compute_risk_level()`, used by the scanner, the importer, and the
`db-reclassify` pipeline stage:

- **CRITICAL requires JSON-RPC evidence**: the node is CRITICAL (and marked
  RPC-exposed) only when port 8332 answers with Bitcoin Core's auth
  challenge — the `WWW-Authenticate: Basic realm="jsonrpc"` signature. An
  open 8332 with an empty answer counts one risk factor
  (`rpc_port_unverified` → MEDIUM); another service on 8332 (SSH, VNC,
  unrelated HTTP) counts nothing.
- **The Core version is parsed from the user-agent**, never from Shodan's
  `version` field — a `SimpleHTTPServer 0.6` is not Bitcoin Core 0.6.
- **CVE links require Core identity**: node→CVE links are built only for
  Core-family nodes, matched against the merged NVD + advisories catalog.
  Advisories are primary for Core (affected versions and severity win; NVD
  contributes CVSS and description).
- Vulnerability flags judge the **stored** node version against the current
  advisory window, so a dataset scanned months ago will overstate
  vulnerability relative to today; check the freshness block before citing.

Why this matters (measured): until 2026-12-03 every service on port 8332 was
counted as CRITICAL. Applying the evidence rule to the stored data
(`db-reclassify`, production, 2026-12-03): **CRITICAL 654 → 0**, MEDIUM
51 → 4,225 (the unverified-8332 set), 4,506 nodes reclassified; the CVE
relink excluded **1,189 non-Core nodes** and resolved 3,606 wrong links.

## 5. Ethical considerations

- Measurement is limited to standard P2P handshakes plus passive third-party
  sources; no exploitation, no RPC interaction (see SECURITY.md). The
  handshakes come from our crawler and from peer-observer's connectivity-check
  (from an AWS address, at most one successful contact per address per hour);
  Pesquisa itself never connects to the nodes.
- Public surfaces carry aggregates only; per-IP exploitability is gated
  (enforced in the API) and granted for research/operator use.
- Retention: nodes keep their latest observed state plus per-scan
  aggregates. We deliberately do not build public longitudinal per-IP
  histories; daily scanner JSON dumps are kept private with limited
  retention for reproducibility.
- Licenses per source and the publish/gate/never-publish matrix live in
  `docs/data-policy.md`.

## 6. Limitations

- Overlay vantage (§3): onion/I2P figures rest on a single third-party
  crawler; peer-observer's connectivity-check does not try overlay networks.
- Addr-gossip vantage (§3): fleet metrics are a single-peer view of the
  gossip stream; a second vantage would be needed to bound the bias.
- Nostr relay-list source (§3): the CDN-recon input list rests on one
  external API (nostr.watch v2); its monitor coverage and "online" window
  define which relays we measure, and an outage leaves us scanning an
  increasingly stale list with no second source to bound the drift.
- A bitnod.es row is dated, not timed: a node seen at 23:59 counts from
  00:00 that day, so the 48 h window drops some live nodes rather than
  admitting stale ones.
- Snapshot lag: figures describe the last successful run; the freshness
  block in `GET /api/v1/stats` reports the age of each source.
- Banner evidence depends on what Shodan last saw for a host; an unverified
  8332 today may be verified (or closed) tomorrow.
- `db-reclassify` applies today's rules to stored data, so historical
  comparisons across a rule change need the archived change docs for
  context.
- Aggregated time series (`daily_snapshot`, served by
  `GET /api/v1/stats/series`) have **per-run resolution**: the row for a day
  reflects the state at the end of that day's ingestion run, not a canonical
  day boundary. History starts 2026-12-05 (first pipeline-computed row).
  Older backups either predate the sightings schema
  (`last_reachable_at`/`network`) or capture a pre-import state, so the
  backfill skips them and earlier days are unrecoverable. Aggregates only
  — no per-node history is kept (see `docs/data-policy.md`).
- Series bases (phase 2, 2026-12): `version_dist` and the concentration maps
  (`asn_top10`/`country_top10`) are computed over **nodes reachable in the
  freshness window**, the concentration maps only over nodes with a known
  ASN/country (the `unknown` key is never emitted — most reachable nodes are
  onion/I2P without geo). Days before the base change carry no
  `concentration_base` marker and are omitted from concentration series, so
  the charts show no artificial jump. The per-network breakdown
  (`version_dist_by_net`) starts at the phase-2 deploy; earlier days have
  global figures only. A key that leaves a top-10 leaves a gap in its series,
  not a zero.
- Implementation (#132): `client_dist` counts reachable nodes by
  implementation (`core`, `knots`, `btcd`, `bcoin`, `other`, and `unknown`
  without a user agent), from the same rows and evidence as `version_dist`.
  Knots is Core-family, so `version_dist` keeps it on its base version
  (`/Satoshi:29.3.0/Knots:…/` → `29.3.0`); `version_dist_by_client` splits
  each version by implementation. Both keys start at the #132 deploy; earlier
  days are omitted from the series, not shown as zero. CVE exposure is still
  computed on the base version for Core and Knots alike, with one exception.
- Knots-specific fixes (#134): Knots usually ships a Core fix with the Core
  release it is based on, so its base version decides exposure. When the
  Knots release notes say a fix shipped on a base that Core still lists as
  affected, `config/knots_fixes.json` records the first fixed Knots build.
  - **Current entry:** only CVE-2025-46598. Core fixed it in 30.0; Knots
    fixed it in 29.2.knots20251110.
  - **Ordering:** a Knots node counts as fixed when its (base version, Knots
    build) is at or after that release. The build alone does not order
    releases: 29.3 to 29.5.1 all carry `20260508`.
  - **Where it applies:** the node↔CVE links (and thus the explorer and the
    affected-nodes drill-down) and the exposure series.
  - **Series history:** the series need `knots_build_dist_by_net` (Knots
    builds per network) in the snapshot, so the correction applies from the
    first snapshot that has it. Earlier days stay on base versions. The
    chart marks that day and its footnote names the fix.
  - **Scale:** on 2026-12-16 this moves most of the ~3,000 reachable Knots
    nodes out of CVE-2025-46598's affected set.
  - **Split:** the exposure endpoint also takes `client=core|knots` (all
    networks only), from `version_dist_by_client`; that split starts on
    2026-12-15, the #132 deploy.
- Node distributions and exposed LND (node-distro-fingerprint,
  2026-12-16): `distro_dist` counts reachable nodes that have Shodan
  service data by the **verified** rules in
  `config/node_distro_fingerprints.json`. A rule is verified when its
  evidence is shown to come from that distribution, by our own ground truth
  or by the project's source code, cited in the rule.
  - **Verified at launch:**
    - `raspiblitz`: ground truth, issue #103;
    - `umbrel`: page title "Umbrel";
    - `start9`: page title "StartOS";
    - `mynode`: HTTPS certificate O=MyNode;
    - `lnd-api-exposed`.
  - **Unverified:**
    - BTCPay: its anonymous root redirects to a generic "Sign in" page;
    - Nodl: no public source.

    Only the co-exposure report shows unverified rules.
  - **Precision over recall:** verification is about precision. When a
    verified rule fires, it is that distribution. Recall is low: a
    distribution is only counted when its UI or certificate is exposed and
    Shodan recorded it.
  - **Evidence:** Shodan's HTTP title and `Server` header and the TLS
    certificate subject and issuer of each service. A port alone never names
    a distribution, or an exposed LND. `lnd-api-exposed` needs LND's
    self-signed certificate (`O=lnd autogenerated cert`) on any port. The
    unverified `lnd-port-pair` counts 10009 and 8080 open together as a
    proxy; 8080 is too common to call that LND, so it appears only in the
    co-exposure report.
  - **Tarpits:** hosts with more than `FINGERPRINT_TARPIT_PORTS` (default
    100) open ports answer on everything, so they are excluded and counted
    in `tarpit_count`. On 2026-12-16, 217 of the 263 nodes with 10009 open
    were such hosts. No host with 10009 had between 31 and 100 ports, so the
    threshold sits in a gap, not on a count.
  - **Lower bound:** the counts cover **clearnet nodes with Shodan data
    only**. Nodes reachable only over Tor, I2P or CJDNS are invisible to
    them, and that includes the default configuration of privacy-first
    distributions. Our own RaspiBlitz (issue #103) is one: it announces only
    a `.onion` and an I2P address. Every distribution figure is therefore a
    lower bound on that distribution's share.
  - **Coverage:** the fields are kept from the deploy on, so older rows have
    ports but no titles. `distro_fields_coverage` (base nodes with at least
    one such field) against `distro_base` shows the ramp, which completes as
    hosts are looked up again (`SHODAN_RECHECK_DAYS`).
  - **History:** these keys start on the first day any base node carries
    such a field. A backup from before the deploy has none, so a backfill
    never gains a distribution history.
  - **Privacy:** per-IP titles, certificates and matches are token-gated
    like `open_ports`; only the counts are public.
- Time-to-patch (`GET /api/v1/stats/series/cve-exposure`): the per-day
  affected share is derived from the day's version distribution × the
  catalog's current affected ranges, over reachable Core nodes **with a known
  version** (the `unknown` bucket mixes non-Core software with unversioned
  Core nodes and is excluded from numerator and denominator). The chart
  carries two markers (#80):
  - **Fix released:** the earliest date in the advisory's timeline or prose
    on which a Bitcoin Core release shipped the fix (`fix_released`).
  - **Disclosure:** the advisory's date. Core discloses issues when the last
    affected version reaches end-of-life, often months after the fix shipped,
    so adoption measured from disclosure understates real patch adoption.
    Both usually predate the series window and are then listed in a timeline
    strip under the chart.

  Series are recomputed against the current catalog. A range correction
  therefore changes the whole curve at once and never shows as a one-day
  jump, which is why there are no catalog-correction markers. A cited figure
  should note the response's `catalog_version`.

## 7. Reproducing the figures

| Figure | How to reproduce |
|--------|------------------|
| Freshness of every source | `scripts/freshness_report.py` or `GET /api/v1/stats` → `freshness` |
| Nodes per source tag | SQL in §3 |
| Reclassify effect | `python -m src.db.cli db-reclassify --dry-run` (before/after table) |
| CVE catalog by source | `SELECT source, COUNT(*) FROM cve_entries GROUP BY source;` |
| Reachable-network split | bitnodes `/api/v1/snapshots/latest/`, classify by address suffix (§3) |
| Shodan credit cost of a run | `python -m src.scanner --check-credits` before/after |
| Daily aggregates over time | `GET /api/v1/stats/series?metric=<name>&days=90` (public); rebuild past rows with `python -m src.db.cli db-snapshot --backfill backups/` |
| Version/ASN/country map series | `GET /api/v1/stats/series/maps?name=version_dist` (public) |
| CVE exposure / time-to-patch | `GET /api/v1/stats/series/cve-exposure?cve=<id>` (public); cross-check with `scripts/validate_cve_exposure.sh` |
| Full daily snapshots in bulk | `GET /api/v1/stats/snapshots?days=90` (public) |
| Fleet metrics from addr gossip | `GET /api/v1/addr-gossip/fleets` (public, aggregates only) |
