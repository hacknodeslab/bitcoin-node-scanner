# Security & Responsible Disclosure Policy

This project measures the security posture of the public Bitcoin node
infrastructure. Because the dataset describes real machines run by real
operators, this document states what we collect, what we publish, and how to
report a problem or opt out.

## Scope of measurement

- **Active, minimal P2P measurement.** Our own crawler (alt-bitnodes) connects
  to reachable Bitcoin nodes and performs the standard protocol handshake
  (version/verack), like any peer. It does not request blocks, transactions,
  or any data beyond what a normal peer exchange carries.
- **Passive enrichment.** Node records are enriched from public sources:
  Shodan host data, the NVD and Bitcoin Core security advisories, MaxMind
  GeoLite2 geolocation, and public IP blocklists / AbuseIPDB reports. These
  sources query third parties, not the node operator, and are covered by
  their own terms (see `docs/data-policy.md`).
- We do not probe beyond the standard handshake, do not attempt to exploit
  any vulnerability, and do not interact with RPC interfaces.

## What we publish

- **Public (any dashboard client):** aggregate statistics — counts by risk
  level, country, version distribution, freshness of each data source, and
  aggregate vulnerability figures (e.g. affected-node counts per CVE). These
  are served either anonymously (CVE catalog counts) or under the dashboard
  API key, which ships in the public frontend bundle. Per node, only what a
  public crawler would show: address, port, network, software version and
  user agent, country and ASN.
- **Gated (risk access token):** per-IP exploitability data — the risk level
  and vulnerable flag of a specific node, its CVE list and count, whether it
  exposes its RPC port, and the node lists linked to a specific CVE — plus a
  node's precise location (city, subdivision, coordinates), since many nodes
  run at home. This tier exists for researchers
  and node operators with a legitimate need; tokens are granted on request
  and can be revoked.
- **Never published:** raw scan banners beyond what Shodan already displays,
  and any operator-identifying correlation we happen to derive.

## Reporting a vulnerability in this project

If you find a security issue in this scanner, its API, or the dashboard
(for example a way to bypass the gated tier, read another node's gated data,
or reach a secret), please report it **privately**:

- **Preferred:** GitHub private vulnerability reporting —
  <https://github.com/hacknodeslab/bitcoin-node-scanner/security/advisories/new>
- **Fallback:** open a public issue that says only that you have a security
  report and asks us to take it private. Do **not** include exploit details,
  node addresses, or tokens in a public issue.

Please include the affected component (scanner, API endpoint, dashboard page,
deploy scripts), the commit or deployed version (the dashboard footer shows
the running commit), steps to reproduce, and the impact you observed.

### What to expect

| Step | Target |
|---|---|
| Acknowledge the report | within 72 hours |
| Triage and severity assessment | within 7 days |
| Fix released for confirmed issues | within 90 days, sooner for critical ones |
| Public disclosure | coordinated with the reporter once a fix is deployed; credit given unless you prefer otherwise |

We will keep you informed of progress, and we will not take legal action
against good-faith research that follows this policy, stays within the
scope above, and avoids privacy violations, data destruction, and service
disruption.

### Supported versions

There are no long-term release branches. Security fixes land on `main` and
are deployed to production from there; the latest tagged release and the
current `main` are the supported versions.

### Out of scope

Vulnerabilities in **Bitcoin Core** itself must be reported to the Bitcoin
Core project (<https://bitcoincore.org/en/contact/>), not here. Findings that
only restate what the public dataset already shows by design (a node's
version, country or ASN in the aggregate views) are not vulnerabilities.

## Node operators

- **Your node appears in the dataset:** the listing reflects what the public
  Bitcoin network and Shodan already expose. The remediation for a flagged
  node is to upgrade Bitcoin Core and to stop exposing RPC (8332) publicly.
- **Opt out:** open an issue with the node address and proof of control (e.g.
  a signed message with the node's address key, or a note in the node's
  user-agent). We will exclude it from future publications. Note that
  opt-out here does not remove the node from the public P2P network or from
  Shodan — those are the actual sources of exposure.

## Dual-use stance

The dataset exists to improve the network's security posture. The gated tier
and the aggregation-only public surface are deliberate: they keep the tool
useful for research and remediation without serving as a ready-made target
list. We ask consumers of the gated tier to honor the same stance.
