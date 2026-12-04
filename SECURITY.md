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
  API key, which ships in the public frontend bundle.
- **Gated (risk access token):** per-IP exploitability data — the CVE list and
  count for a specific node, whether a specific node exposes its RPC port, and
  the node lists linked to a specific CVE. This tier exists for researchers
  and node operators with a legitimate need; tokens are granted on request
  and can be revoked.
- **Never published:** raw scan banners beyond what Shodan already displays,
  and any operator-identifying correlation we happen to derive.

## Reporting a vulnerability in this project

If you find a security issue in this scanner, API, or dashboard (for example
a way to bypass the gated tier), please open a private report via GitHub's
"Report a vulnerability" feature on the repository, or open an issue without
exploit details and ask to take it private. We aim to acknowledge reports
within 72 hours.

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
