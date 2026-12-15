## Context

Research report: `research/reports/OONI y censura de Tor.md`, kept outside the repo. Its notes are in `research/research_notes/OONI y censura de Tor/`. Facts verified on 2026-12-14 and 15:

- **OONI `tor` test.** It probes 34 fixed targets: 10 directory authorities × 2 (an HTTP consensus fetch and a TLS handshake), plus 14 obfs4 bridges. The fastpath marks a measurement as an anomaly when more than 50 % of the targets that ran failed. `confirmed_count` is always 0, because only fingerprint matching sets it. In samples from 5 countries, 10 of the 14 bridges failed in every measurement, so about 29 % of targets fail without any censorship.
- **Anomaly rates for Dec 1–8.** DE 2.9 %, US 8.7 %, IR 26 %, AE 31 % (all from a single ASN and probe version), CN 90 %, RU 97 %.
- **`torsf` (Snowflake).** A real bootstrap. Its failures are often Snowflake infrastructure problems: STUN in RU in 2022, the rendezvous domain in IR in 2023.
- **`vanilla_tor`.** Off by default in probe-cli, with too little volume to use.
- **API.**
  - api.ooni.org and api.ooni.io serve the same OpenAPI. `/api/v1/aggregation` is current and reads fastpath data. The four counters add up to `measurement_count`.
  - The parameters include `test_name`, `probe_cc`, `probe_asn`, `since`, `until`, `axis_x`, `axis_y` and `time_grain`.
  - The rate limit is charged by server time per client and answers 429 when exceeded. A few calls per week sit far inside it.
  - `/api/v1/aggregation/analysis` is web-oriented and does not fit Tor.
- **Licence.** OONI data is CC BY-NC-SA 4.0 (github.com/ooni/license, `data/`). OONI invites people to contact it if the terms don't fit.
- **Tor Metrics.** CC0. CSV endpoints such as `userstats-relay-country.csv?start&end&country=all&events=on` return `date,country,users,lower,upper,frac`. Data lags about 3 days. The detector's range only covers about the 50 largest countries and can be wide right after a spike.
- **IODA.** The JSON API needs no key (`/v2/outages/events?entityType=country&entityCode=XX`), but every response says "All Rights Reserved".
- **Bitcoin context.**
  - On 2026-10-29 Bitcoin onion nodes dropped by a third during a Tor DDoS, while Tor Metrics showed a spike in clients (bnoc t/230). Other overlay events are in bnoc t/79, t/131 and t/197.
  - No public source documents blocking of TCP 8333 or of the DNS seeds.
  - Between 46 % and 80 % or more of nodes are on Tor, so a clearnet count by country covers only part of the network.

## Goals / Non-Goals

**Goals:**
- Explain the overlay-network disruptions that our own per-network series already show, through curated event markers.
- Show per-country Tor interference as context next to our node counts, with honest uncertainty: a baseline, intervals, coverage and ASN concentration.
- Comply with each source's licence by construction.

**Non-Goals:**
- A combined censorship score or index, or any correlation statistic between censorship and node counts. That would be an ecological fallacy.
- Calling a country "blocking Tor".
- Bitcoin-domain web blocking, DNS seed checks, a per-target Tor breakdown, or an OONI P2P nettest. These are follow-ups listed in the proposal.
- Per-measurement storage and alerting.

## Decisions

### Network event markers
1. **Curated file, not automatic detection.** `config/network_events.json` is a list of `{id, start, end?, networks: ["onion"|"i2p"|"cjdns"|"ipv4"|"ipv6"], title, source_url}`. It is validated at load time: unknown network, `end < start`, a non-https URL or a duplicate id are errors. Automatic change-point detection on our own series is out of scope; it gives false alarms, and the curated list carries the explanation. Each entry links to a public write-up such as a bnoc thread or a Tor blog post.
2. **Endpoint** `GET /api/v1/network-events?since=`. Public, served from the file, no database.
3. **UI.** `StackedAreaChart` gains a `markers` prop (a list). An event with a range is drawn as a shaded band. Events outside the window use the edge indicator from #116. A list under the network-split card shows date, networks, title and link. This builds on PR #116, which touches the same component.

### OONI Tor aggregates
4. **Host and calls.** Use `https://api.ooni.org/api/v1/aggregation`. For each test in `tor` and `torsf`:
   - (a) `axis_x=measurement_start_day&axis_y=probe_cc&time_grain=week` over the last 5 weeks gives country × week counters, with a 1-week overlap so late measurements are picked up.
   - (b) `axis_x=probe_cc&axis_y=probe_asn` over the last 4 complete weeks gives the ASN breakdown.

   That makes 4 requests per week. Weeks are ISO weeks starting on Monday, UTC. The current partial week is never shown.
5. **Storage.**
   - `ooni_tor_weekly`: `country_code`, `test_name`, `week_start`, the 5 counters and `fetched_at`. The unique key is (`country_code`, `test_name`, `week_start`). An overlapping week is upserted.
   - `ooni_tor_asn_window`: `country_code`, `test_name`, `window_end`, `probe_asn`, `measurement_count`. The unique key is (`country_code`, `test_name`, `window_end`, `probe_asn`).

   Both tables get an Alembic migration. They hold a few thousand rows per week, which is negligible.
6. **Hygiene.**
   - Normalise `probe_cc` to upper-case ISO-2, and drop `ZZ` or empty values, counting the dropped measurements in the run log.
   - Reject a row whose counters do not add up to `measurement_count`.
   - Reject negative values.
   - Reject a response whose shape is unexpected: nothing is written for that test, and the command exits non-zero.
7. **Metric, computed at read time from the last 4 complete weeks.**
   - `n = Σ measurement_count − Σ failure_count` and `k = Σ anomaly_count`.
   - `tor_anomaly_rate = k/n`, with a Wilson 95 % interval `[lo, hi]`.
   - `n_asns` and `top_asn_share` come from (b).
   - Coverage is `insufficient` when `Σ measurement_count < OONI_MIN_MEASUREMENTS` (30), when `n_asns < OONI_MIN_ASNS` (2), or when `n = 0`. In that case `rate`, `interval` and `delta` are null, and the counters are still returned.
   - `top_asn_share > 0.8` sets a `dominated_by_one_asn` flag. This case is shown, not suppressed (the AE case).
8. **Baseline.** Per test and window, the baseline is the median `tor_anomaly_rate` across countries with sufficient coverage, and `delta_vs_baseline = rate − baseline`. The median is robust because most countries do not interfere. It reflects the global dead-bridge failure without hand-picking reference countries. The baseline value is returned so consumers can apply their own.
9. **`tor` and `torsf` stay separate,** each with its own metric, baseline and coverage, and are never summed.

### Context signals
10. **Tor Metrics** (`userstats-relay-country.csv`, the last 10 days minus 3 for the lag). Per country, the latest day is checked against the `[lower, upper]` range, giving `outside_expected_range: true|false|null`. The value is null outside the detector's ~50 countries or when the range spans 0 (a wide band right after a spike). Shown as context, with a note that a spike can be an attack on Tor and not censorship. Stored as `tor_metrics_daily` (`date`, `country_code`, `users`, `lower`, `upper`).
11. **IODA.** For each country with sufficient OONI coverage and `delta_vs_baseline > 0.10`, one events request over the window. That is usually fewer than 20 requests. The system stores and serves only `ioda_outage_in_window: bool` plus a link to IODA's country page, never IODA's figures, because the data is "All Rights Reserved". Countries below the threshold get `null` (not checked).
12. **Agreement, not a score.** The card shows the signals as separate chips (OONI delta above the threshold, Tor Metrics outside its range, IODA outage) and a count of how many agree, from 0 to 3. There is no weighted index. The platforms correlate poorly (multi-platform study in the report), so a combined score would hide disagreement.

### API, licence, UI
13. **Endpoint** `GET /api/v1/censorship/tor`: public, unauthenticated and unmetered, behind no L402 or other paid gate. Shape:
    ```
    { window: {start, end, weeks: 4}, fetched_at,
      baseline: {tor: 0.0xx, torsf: 0.0xx},
      countries: [{ country_code,
        nodes: {clearnet_fresh},                      // ours (MaxMind country)
        ooni: { tor: {rate, interval, delta_vs_baseline, measurements, anomalies, failures,
                      n_asns, top_asn_share, dominated_by_one_asn, coverage} | null,
                torsf: {...} | null },
        context: { tor_metrics_outside_range, ioda_outage, ioda_url } }],
      sources: [ {name: "OONI", url, license: "CC BY-NC-SA 4.0", note: "adapted: aggregated over 4 weeks, rates and intervals computed by HackNodes Pesquisa"},
                 {name: "Tor Metrics", license: "CC0"}, {name: "IODA", note: "flag and link only"} ] }
    ```
    OONI values never enter any computation together with `nodes`. They are placed side by side only.
14. **Exports.** OONI-derived fields are excluded from `/api/v1/stats/snapshots`, and a test enforces it. `docs/data-policy.md` states that they can never sit behind L402.
15. **Card.**
    - Title: "Tor reachability anomalies by country (potential interference)".
    - Columns: country, our nodes, `tor` rate ± interval with the delta, `n` and ASNs, a `torsf` cell, and context chips.
    - Default sort by our nodes, with a toggle to sort by delta.
    - Rows with insufficient coverage are greyed out with "—". A "1 ASN" badge marks `dominated_by_one_asn`.
    - A fixed interpretation note: "An anomaly means most Tor endpoints were unreachable from that probe. It is not confirmed blocking. Even uncensored countries show a baseline of around X %."
    - The footer carries the sources, the licences and the window.
16. **Scheduling.** `db-fetch-censorship` runs as the last, non-fatal `ExecStart=-` of the weekly geo/NVD unit. Each source is isolated: an OONI failure does not stop the Tor Metrics fetch, and the reverse. The command exits non-zero if any source failed.

## Risks / Trade-offs

- **The rate still mixes probe-side failures with interference.** The baseline, delta, intervals and ASN flags mitigate this but do not remove it. The per-target follow-up (directory authorities only) would clean it further.
- **Volunteer bias.** Hostile countries may have the thinnest coverage. `insufficient` shows the gap rather than hiding it.
- **Different country meanings.** OONI's country comes from probe-side GeoIP (7.41 % mismatches in one OONI sample), while ours comes from MaxMind on node IPs, often the datacenter's location. The card says so in the note, and nothing is computed across the two.
- **The curated event list needs upkeep.** It is a small, reviewed JSON file, and stale or missing events degrade gracefully.
- **API drift.** The parsers fail loudly. S3 (`ooni-data-eu-fra`) is the documented fallback.
- **Licence uncertainty in the EU** (database right on aggregates). The design complies as if the licence applies. OONI can be contacted to confirm.
