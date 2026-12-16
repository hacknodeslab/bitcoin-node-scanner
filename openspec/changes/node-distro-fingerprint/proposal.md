## Why

We cannot tell which node distribution (RaspiBlitz, Umbrel, myNode, Start9, BTCPay, Nodl) runs behind a Bitcoin node, or whether it exposes its Lightning control plane (the LND gRPC and REST APIs, or a web UI) to the internet. The identifying evidence is already paid for: every Shodan host lookup returns the HTTP title, the HTTP server header and the TLS certificate of each service. `_host_enrichment` (`src/scanner.py`) drops all of it and keeps only port, module, product and version.

On prod data (2026-12-16), 263 nodes have port 10009 (LND gRPC) open, but 217 of them have more than 100 open ports. Those are hosts that answer on every port (tarpits or honeypots), so a port-only fingerprint mostly measures noise. That leaves about 46 genuine LND exposures, mostly on VPS. Our own RaspiBlitz (Tor + I2P only, issue #103) gives ground truth for one distribution, and it shows the other side: a default privacy-first distribution never appears in a clearnet census at all.

## What Changes

- Keep, for each Shodan service of a looked-up host, the HTTP title, the HTTP `Server` header and the TLS certificate subject (CN, O) and issuer (O), truncated, in the existing per-node `open_ports_json`. This costs no extra credits. The data is gated per IP like the rest of `open_ports`.
- Add a pure fingerprinting module that matches a node's services against rules kept in a config file (`config/node_distro_fingerprints.json`). The rules cover RaspiBlitz, Umbrel, myNode, Start9, BTCPay, Nodl and a generic "LND API exposed" rule. Each rule cites its source and carries a `verified` flag; only verified rules feed public figures.
- Flag tarpit hosts (more than a configurable number of open ports, default 100) and exclude them from fingerprint counts and from the co-exposure report.
- Add public, aggregate-only snapshot keys: per-rule counts over fresh clearnet nodes with Shodan service data (non-tarpit), plus the tarpit count and the coverage denominator. History starts at deploy.
- Document in METHODOLOGY that the counts are a lower bound. Privacy-first distributions on Tor or I2P are invisible to them, and coverage grows as hosts are re-looked-up (`SHODAN_RECHECK_DAYS`).

## Capabilities

### New Capabilities
- `node-distro-fingerprint`: keeping per-service identifying fields from Shodan host lookups, matching nodes against config-driven distribution and exposed-LND rules, and detecting tarpit hosts.

### Modified Capabilities
- `aggregated-time-series`: the daily snapshot gains distribution and exposed-LND counts, the tarpit count and the coverage denominator, as public aggregates.

## Impact

- **Code:** `src/scanner.py` (`_host_enrichment`), a new `src/node_distro.py`, a new `config/node_distro_fingerprints.json`, `src/db/snapshot.py`, `scripts/coexposure_report.py`.
- **Data:** `open_ports_json` entries gain optional keys. Old rows stay valid and are filled as hosts are re-looked-up. No migration.
- **API:** the snapshot and series endpoints gain new keys. The per-node payload is unchanged: per-IP fingerprints are not exposed.
- **Docs:** `docs/data-policy.md` (per-IP titles and certificates are gated; aggregates are public), METHODOLOGY, CHANGELOG.
- **Ethics:** the subject is infrastructure, not operators. There is no new per-IP disclosure, and no traffic is sent to nodes; the data comes from Shodan's existing records only.
