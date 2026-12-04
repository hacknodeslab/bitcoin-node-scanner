# Own data sources for risk classification — inventory (add-risk-classification, task 4.1)

What our own sources add beyond the signals already in the DB (Shodan banner,
MaxMind geo, AbuseIPDB, public blocklists), and what was wired.

## Crawler — pesquisa.hacknodes.xyz (alt-bitnodes, our own bitnodes crawler)

- **Status: already wired.** `python -m src.peers.fetch alt-bitnodes` pulls
  union-of-snapshots lists for `--ips` scans (`ALT_BITNODES_URL`,
  `ALT_BITNODES_WINDOW_DAYS`, `ALT_BITNODES_DELAY`).
- **Signal added:** snapshot freshness (~40 min cadence) and union-of-recent
  reachability — nodes that churn in/out still enter the scan set. Nothing
  extra beyond the existing wiring; no new code required for this change.

## peer-observer (0xB10C's P2P monitoring; we run a node)

- **Status (2026-12-04): wired as a node source, not as a risk signal.**
  connectivity-check on our node01 exports `reachable.csv` to S3 and the
  daily ingestion reads it as peer sightings (`docs/peer-sources.md`). The
  notes below are about using it as a *risk* signal, which is still not done.
- **What it can offer:** network-level addr gossip (addrman content:
  tried/new addresses with timestamps, IPv4/IPv6/onion split), connection
  events, tx-first-seen origin data. For this change its interesting signals
  would be:
  - **Tor coverage from gossip** — onion addresses that never appear in
    Shodan banners would strengthen the `tor` flag.
  - **Recency from gossip** — last-seen from the network's perspective, not
    from banners.
- **Why not wired now:** the instance's data is not exposed in a pullable
  shape for us (ebpf/rpc extractors feed its own dashboards); defining and
  securing an export is an infra project of its own, and the gain over
  current signals is incremental, not essential, for the grant demo.
- **Revisit if:** we need tx↔node linkage (see
  `docs/tx-node-linkage-feasibility.md`) — peer-observer is the realistic
  path for that.

## Verdict

| Source | Adds signal? | Action |
| ------ | ------------ | ------ |
| Crawler | yes (freshness) | already wired, no change |
| peer-observer | yes (tor coverage, recency) but marginal for the demo | node source via S3 export; not a risk signal |
