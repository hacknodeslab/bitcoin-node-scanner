## 1. Verify the onion figure

- [x] 1.1 Query the live bitnodes API (snapshots endpoint) and compute the reachable-onion share of nodes; record the figure, its method, and the date. If the API is unreachable or the schema changed, record that and drop the claim from the docs.

## 2. New policy docs

- [x] 2.1 Create `SECURITY.md`: responsible-disclosure policy (scope of measurement, public aggregates vs gated per-IP exploitability, never-published data, operator opt-out, contact, no-dual-use stance)
- [x] 2.2 Create `docs/data-policy.md`: per-source table (Shodan, MaxMind GeoLite2, NVD, bitcoincore.org advisories, blocklists, own crawler) with what we store / publish / gate / never publish and the license or ToS constraint behind each decision

## 3. Rewrite METHODOLOGY.md

- [x] 3.1 Sources & collection cadence section: Shodan, alt-bitnodes crawler snapshots, peer-observer, NVD + advisories, MaxMind, blocklists; the daily/weekly timers
- [x] 3.2 Coverage & bias section: measured source overlap (nodes by source tag, Shodan-only vs crawler-only) from a reproducible DB query, with date
- [x] 3.3 Evidence-based classification section: JSON-RPC signature rule, UA-derived Core version, advisories as primary source; reclassify pipeline stage
- [x] 3.4 Limitations & ethical considerations updated to match SECURITY.md; every quantitative claim cites its reproducible query/script and date

## 4. Refresh README, INSTALLATION, API

- [x] 4.1 `README.md`: current architecture (pipeline diagram, dashboard, gated surfaces), pointers to METHODOLOGY/data-policy/SECURITY
- [x] 4.2 `docs/INSTALLATION.md`: current setup, env vars (incl. `RISK_ACCESS_TOKENS`), systemd timers
- [x] 4.3 `docs/API.md`: REST contract summary at top (linking the gated-fields contract in `docs/bitcoin-scanner.md`); legacy Python reference clearly marked

## 5. Verification

- [x] 5.1 Read-through pass: no stale claims (grep for port-8332 CRITICAL wording, Shodan-search-only pipeline), every figure dated + sourced, links resolve
