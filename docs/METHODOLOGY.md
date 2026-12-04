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
| Daily 04:17 UTC | alt-bitnodes snapshot fetch → Shodan `--ips` host lookups → db-import → db-reclassify → db-link-cves → enrich-geo → db-enrich-ips → freshness report |
| Weekly (Sun 05:23 UTC) | GeoLite2 download + re-enrich + guaranteed NVD/advisories refresh |

Sources:

- **alt-bitnodes crawler** (ours): periodic P2P crawls producing a snapshot
  of reachable clearnet peers (standard version/verack handshakes only).
- **Shodan**: per-IP host lookups (`--ips`) against the crawler's snapshot
  union — banners, open ports, geo hints, Shodan-flagged vulns. Host lookups
  do not consume query credits on our plan (measured 2026-12-03: 0 query and
  0 scan credits for a 6,426-IP backfill — `openspec/changes/archive/
  2026-12-03-automate-ingestion-pipeline/design.md`).
- **peer-observer** imports (manual, periodic): addr-observed node lists from
  a peer-observer instance.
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

Our ingestion currently covers the **clearnet** portion via Shodan plus the
alt-bitnodes clearnet snapshot union; onion and I2P nodes enter only through
peer-observer imports. Consequences:

- The dataset is **clearnet-biased**: as of the measurement above, clearnet
  is ~28% of the reachable network, so our figures describe the reachable
  *clearnet* infrastructure, not the whole network.
- Shodan coverage inside clearnet is partial: the first automated run
  (2026-12-03) fetched 6,426 unique crawler IPs and stored 10,593 nodes;
  the crawler union and Shodan disagree both ways (crawler sees peers Shodan
  does not index; Shodan indexes hosts the crawl misses). Source overlap is
  measurable per node via the `tags` column:

  ```sql
  -- counts dual-tagged nodes under each source they belong to
  SELECT tag, COUNT(*) FROM (
    SELECT 'peer-observer' AS tag FROM nodes WHERE tags_json LIKE '%peer-observer%'
    UNION ALL SELECT 'alt-bitnodes' FROM nodes WHERE tags_json LIKE '%alt-bitnodes%'
    UNION ALL SELECT 'shodan-only' FROM nodes
      WHERE tags_json NOT LIKE '%peer-observer%'
        AND tags_json NOT LIKE '%alt-bitnodes%'
  ) GROUP BY tag;
  ```

- Addresses churn: `last_seen` and the `/stats` freshness block expose how
  stale the current view is; treat figures as dated snapshots.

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
  sources; no exploitation, no RPC interaction (see SECURITY.md).
- Public surfaces carry aggregates only; per-IP exploitability is gated
  (enforced in the API) and granted for research/operator use.
- Retention: nodes keep their latest observed state plus per-scan
  aggregates. We deliberately do not build public longitudinal per-IP
  histories; daily scanner JSON dumps are kept private with limited
  retention for reproducibility.
- Licenses per source and the publish/gate/never-publish matrix live in
  `docs/data-policy.md`.

## 6. Limitations

- Clearnet bias (§3): onion/I2P infrastructure is underrepresented.
- Snapshot lag: figures describe the last successful run; the freshness
  block in `GET /api/v1/stats` reports the age of each source.
- Banner evidence depends on what Shodan last saw for a host; an unverified
  8332 today may be verified (or closed) tomorrow.
- `db-reclassify` applies today's rules to stored data, so historical
  comparisons across a rule change need the archived change docs for
  context.

## 7. Reproducing the figures

| Figure | How to reproduce |
|--------|------------------|
| Freshness of every source | `scripts/freshness_report.py` or `GET /api/v1/stats` → `freshness` |
| Nodes per source tag | SQL in §3 |
| Reclassify effect | `python -m src.db.cli db-reclassify --dry-run` (before/after table) |
| CVE catalog by source | `SELECT source, COUNT(*) FROM cve_entries GROUP BY source;` |
| Reachable-network split | bitnodes `/api/v1/snapshots/latest/`, classify by address suffix (§3) |
| Shodan credit cost of a run | `python -m src.scanner --check-credits` before/after |
