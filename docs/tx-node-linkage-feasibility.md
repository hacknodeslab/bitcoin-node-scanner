# Feasibility of linking transactions to nodes (add-risk-classification, task 5.1)

Assessment of the on-chain categories excluded from the risk-classification
change: OFAC SDN wallets, mixers/CoinJoin, and dark-market attribution. Can
we ever link transactions to nodes, and should we?

## Verdict: conditional — feasible in principle, out of scope for this phase

## What the categories would require

**OFAC SDN wallets.** The SDN list includes crypto addresses, but an address
is not infrastructure. To tie a sanctioned address to a node IP you must
observe which node *originates* (first broadcasts) a transaction touching
that address — i.e. tx-first-seen-origin inference across the P2P network.
That requires a fleet of well-connected listening nodes (sybil coverage),
and even then attribution is unreliable: relays, wallets behind shared
nodes, and deliberately routed transactions all blur origin.

**Mixers / CoinJoin.** Detection is a transaction-graph discipline
(chain-analysis: clustering, peeling chains, heuristic wallets). None of
those signals exist in an IP-level scanner; the scanner sees banners and
ports, never the mempool or the ledger.

**Dark-market attribution.** Dark markets operate as `.onion` services
precisely to hide IPs. There is no public IP dataset to match against;
flagging Tor exits or onion relays says "runs Tor", nothing more.

## The realistic path (if ever)

0xB10C has demonstrated tx→IP linkage using **peer-observer**
(tx-first-seen origin inference; OpenSats-backed work on "linking bitcoin
transactions to IPs"). So the conditional path exists: our own peer-observer
node (`docs/risk-data-sources.md`) could eventually feed tx-origin signals.
Caveats: it is research-grade inference, not attribution-grade evidence —
confidence would always be `low`; it is privacy-sensitive and needs a legal
review of its own; and it is a separate project in size, not a sprint item.

## Recommendation

Out of scope for the grant demo. If the grant targets compliance-grade
features later, fund it as a separate workstream built on peer-observer,
with explicit low-confidence labeling and legal review — never as a flag in
the infra-descriptive risk vocabulary.
