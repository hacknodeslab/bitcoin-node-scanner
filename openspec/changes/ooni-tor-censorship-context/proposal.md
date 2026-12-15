## Why

Pesquisa counts where Bitcoin nodes run, but not where running one is harder. Two different things make it harder:

1. **Network-wide disruptions to the overlay networks.** Examples: the Tor DDoS of 2026-10-29, after which Bitcoin onion nodes dropped by a third (bnoc t/230, ProbeLab); the I2P attack of 2026-02-03, after which I2P connectivity went to roughly zero (bnoc t/79); the Tor exit-relay hijack of 2026-10-02 to 05 (bnoc t/197); the doubling of Tor addresses in May 2026 (bnoc t/131). Our own per-network series already capture these events, but the dashboard does not explain them.
2. **Country-level interference with Tor.** OONI publishes per-country Tor reachability tests from volunteer probes. In countries that interfere with Tor, an operator cannot fall back to an onion-only node.

No public work combines censorship measurements with Bitcoin node data. We searched Delving Bitcoin, bnoc, Optech and bitcoin-dev, and the academic literature reviewed in the research report. Done carefully, it adds a resilience dimension that is new. Done naively, it misleads. OONI's `tor` test has a large non-censorship baseline: 10 of its 14 obfs4 bridges fail everywhere, and the anomaly rates are DE 2.9 % and US 8.7 % against IR 26 % and RU 97 %. A raw rate would invite wrong readings. This proposal therefore puts honest framing (baseline, intervals, coverage) in the requirements, not in later polish.

Research behind this change: `research/reports/OONI y censura de Tor.md`, kept outside the repo. It covers OONI test semantics and API, alternative sources, Bitcoin-censorship prior work, licence, and methodology.

## What Changes

- **Network event markers (our own data).** A curated, versioned list of network-wide events (`config/network_events.json`: date range, network, title, source link) is drawn as markers on the `/trends` network-split chart and listed under it. It is served by a public endpoint. No third-party data is involved.
- **OONI Tor aggregates.** A weekly fetch from `https://api.ooni.org/api/v1/aggregation` for `tor` and `torsf`. Each request gets per-country × per-week counters, and a second request gets the per-ASN breakdown that feeds the coverage checks. That makes 4 requests per week. Raw counters, including the ASN breakdown, are stored as weekly history.
- **Metric `tor_anomaly_rate`.** It is defined as `anomaly / (measurements − failures)` over the last 4 complete weeks, and is described everywhere as *potential interference, not confirmed blocking*. Each rate comes with:
  - a Wilson 95 % interval;
  - a baseline (the median rate of countries with sufficient coverage) and `delta_vs_baseline`;
  - coverage `insufficient` when there are fewer than 30 measurements or fewer than 2 ASNs, together with `n_asns` and `top_asn_share`.

  `tor` and `torsf` are served as separate series and are never summed.
- **Context signals, never combined into a score.**
  - Tor Metrics relay users per country (CC0): whether the latest day falls outside Tor's own expected range. Shown as context only, because a spike can be an attack on Tor and not censorship (ProbeLab, 2026-10-29).
  - IODA national outage: a boolean plus a link only, because IODA data is "All Rights Reserved".
  - The card shows how many of the signals agree. It never shows a combined index.
- **Public endpoint** `GET /api/v1/censorship/tor`. It is unauthenticated and unmetered. OONI-derived values sit in an `ooni` sub-object, separate from our `nodes` sub-object (fresh clearnet count, MaxMind country). Attribution, licence and an "adapted from" note travel with the response.
- **Dashboard card** "Tor reachability anomalies by country" on `/trends`, sorted by our node count, with an alternative sort by delta from the baseline. It shows rate ± interval, `n`, ASNs, context flags, an interpretation note, and attribution and licence.
- **Docs.** `docs/data-policy.md` gains rows for OONI, Tor Metrics and IODA. `docs/METHODOLOGY.md` gets a section on how to read the metric.

## Capabilities

### New Capabilities
- `network-event-markers`: a curated list of network-wide overlay events, an endpoint, and markers on the network-split chart.
- `tor-censorship-context`: OONI Tor aggregates per country with honest framing; the Tor Metrics and IODA context flags; licence handling; the dashboard card.

### Modified Capabilities
- `ingestion-scheduler`: the weekly timer also refreshes the OONI, Tor Metrics and IODA context, and a failure there never fails the geo/NVD refresh.

## Impact

- **Code:**
  - Backend: `src/censorship/` (an OONI client and parsers; Tor Metrics and IODA clients), new models and an Alembic migration, CLI command `db-fetch-censorship`, router `src/web/routers/censorship.py`, `config/network_events.json` with a loader.
  - Frontend: a card and event markers in `frontend/components/trends/`. The markers need multi-marker support in `StackedAreaChart`, which builds on PR #116.
- **Ops:** one extra non-fatal `ExecStart=-…` in `bitcoin-scanner-geoip.service`. No keys and no quotas. Outbound HTTPS to api.ooni.org, metrics.torproject.org and api.ioda.inetintel.cc.gatech.edu, about 6 requests per week in total.
- **Licence:**
  - OONI data is CC BY-NC-SA 4.0: OONI-derived values are attributed, marked as adapted, never sold, never behind L402 or any metered access, and kept out of the bulk snapshot export.
  - OONI values are never merged with MaxMind-derived values into one metric. The two ShareAlike regimes conflict. Showing them side by side is fine.
  - Tor Metrics data is CC0.
  - IODA is shown as a flag and a link only.
- **Privacy:** none. The system sends only country codes and date ranges. No node address leaves it.

## Follow-ups (not in this change)

- Ingest OONI `web_connectivity` results for Bitcoin domains it already measures. These include bitcoin.org, with confirmed blocking in RU, and the large exchanges, blocked in IR, ID, IN and MY.
- Propose bitcoincore.org, mempool.space, blockstream.info, bitcointalk.org and the DNS seed hostnames to Citizen Lab test-lists. None of them has OONI measurements today.
- Check DNS seed hostnames for DNS manipulation. This needs hostnames only, never node IPs.
- A per-target breakdown of the `tor` test (directory authorities only) from S3 or `aggregation/observations`, to remove the dead-bridge baseline.
- A Bitcoin P2P reachability nettest in OONI Probe. This is upstream, grant-scale work and needs an ethics review, because it probes private individuals' nodes.
- Publish the first results as a bnoc thread.
