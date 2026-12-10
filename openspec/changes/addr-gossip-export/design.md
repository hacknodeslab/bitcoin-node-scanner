## Context

Our peer sightings pipeline (`peer-observer-connectivity-export`) only contains addresses where a handshake succeeded. bnoc thread 229 showed node-in-a-box fleets visible in addr gossip but unreachable, and our cross-check confirms reachability-based sources miss them almost entirely (3 nodes on :58333, 7 on :39388). peer-observer on node01 already emits `AddrV2` events — `(timestamp, address, port, services)` — over its NATS feed; tools like `logger`, `archiver` and `connectivity-check` are consumers of that same feed. So the raw signal exists on node01; what is missing is persisting, aggregating and exporting it.

The connectivity export runs on node01 and uploads to a private S3 bucket (one prefix per site), written with the instance's IAM role and read from the CT with a read-only IAM user (`PEER_OBSERVER_S3_PREFIXES`). This change mirrors that pattern for addr gossip.

## Goals / Non-Goals

**Goals:**

- Persist ADDR/ADDRV2 observations from the peer-observer NATS feed on node01 and export daily aggregates to S3 (`addr-gossip/` prefix in the same bucket).
- Import the export on the CT into a dedicated table, separate from `nodes`.
- Publish **aggregate** fleet metrics: size by distinctive port (58333, 39388, 9333, 28333, extensible list), service-flags distribution, network split, over time.
- Validate the RaspiBlitz fingerprint with ground truth from our own device (API on 11111, WebUI served from `/var/www/public`) and document it in issue #103.

**Non-Goals:**

- No changes to alt-bitnodes or to the connectivity export itself.
- No per-IP labels anywhere public; no third-party enrichment of gossip addresses (onion/I2P gossip gets the same treatment as sightings: stored, never sent out).
- Not an alerting system on gossip (no "new fleet appeared" notifications for now).
- Not measuring reachability of gossiped addresses (b10c's data covers that; we can revisit).

## Decisions

- **D1 — Consume NATS directly with a small filter, not `archiver` + replay.** A tiny long-lived consumer on node01 subscribes to the NATS feed, keeps only ADDR/ADDRV2 events, and maintains a rolling aggregate keyed by `(address, port, services)` with `first_seen`, `last_seen`, `count`, and count of distinct relaying peers. Rationale: `archiver` records all event types to binary archives that then need replay tooling to parse — heavier and more moving parts for a signal we only need once a day.
- **D2 — Export is aggregated JSONL, uploaded daily.** One file per day (`addr-gossip/YYYY-MM-DD.jsonl.gz`), same IAM role for writing, same read-only user on the CT. Aggregation at export time keeps files small (tens of thousands of rows, not millions of raw events) and makes the CT import trivial.
- **D3 — Dedicated table, never merged into `nodes`.** `addr_gossip_observations(address, port, services, first_seen, last_seen, times_seen, source)` with an index on `(port)`. Gossip addresses are mostly unreachable; mixing them into `nodes` would corrupt reachable metrics and freshness. Links to `nodes` are computed in queries, never stored.
- **D4 — Retention follows the data policy.** Raw gossip observations are kept 7 days (same as the bitnod.es raw CSV rule); fleet aggregates are computed daily into the existing snapshot flow so history survives the retention window. Onion/I2P gossip is stored locally only.
- **D5 — Metrics are computed from a sliding window.** Fleet size = `COUNT(DISTINCT address)` over observations seen in the last 7 days, grouped by port (and service-flags histogram over the same window). No extra snapshot table at first; if we want long-range history we add fleet counts to `daily_snapshot.payload`.
- **D6 — Public surface is aggregates only.** `GET /api/v1/addr-gossip/fleets` returns the window aggregates (ports, flags histogram, network split, window, last import timestamp). No address-level endpoint, not even gated — the gated layer is for exploitability data, and gossip addresses are someone else's infrastructure data.
- **D7 — Distinctive-port list is config, not code.** `[58333, 39388, 9333, 28333]` ships as the default `ADDR_GOSSIP_FLEET_PORTS`; each maps to a tentative label (Start9, BTCPay, Umbrel-Knots, unknown/ZMQ?) kept as metadata, so a reply in the bnoc thread or a new finding is a config change.
- **D8 — RaspiBlitz ground truth is a one-off task, not a pipeline.** Scan our own RaspiBlitz from the LAN (ports, banners, HTTP titles) and document the fingerprint in #103; optionally add its distinctive ports to D7. This is the only distribution nobody has externally mapped in the thread.

## Risks / Trade-offs

- **Single vantage point.** node01 sees gossip from its ~100+ peers; fleet sizes are estimates with the same under/over-reporting caveats b10c states. Mitigation: document the caveat in the endpoint (`warning` field, like `cve-exposure`), and consider a second peer-observer later (the proposal already anticipates "varios peer-observer" for funding).
- **Signal degradation is expected — and is itself data.** As Start9/BTCPay fleets upgrade to `discover=0` packages, their gossip counts decay. That measures patch adoption of the fix, mirroring our CVE-exposure time series; worth one line in the fleet endpoint metadata.
- **Volume.** ADDR messages are frequent and each carries up to 1000 addresses; the aggregate-first design (D1/D2) bounds memory and file size, but a busy day still means ~100k+ distinct addresses. Retention (D4) caps storage.
- **Privacy.** Gossip reveals third-party IPs including residential ones; keeping raw data 7 days and publishing aggregates only keeps us inside the declared policy.
- **9333 is not a leak.** Umbrel's Knots app deliberately listens on 9333 to coexist with Core on 8333 — labels in D7 must not call it a leak, just a fingerprint.
