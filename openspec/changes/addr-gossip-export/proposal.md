## Why

Reachability-based sightings (bitnod.es, alt-bitnodes, peer-observer connectivity exports) only see nodes that accept a handshake. The bnoc thread "An observation on ports (58333 and 39388)" showed that node-in-a-box fleets — Start9 (`:58333`), BTCPay Server (`:39388`), Umbrel's Knots app (`:9333`) — are visible in **addr gossip** but largely unreachable: our own dataset confirms it (3 nodes on 58333, 7 on 39388 out of ~38k). So our census **underestimates these fleets and has no service-flags data** (3081/3080 splits we could not verify in the thread). Our peer-observer node01 already runs b10c's tool, which emits `AddrV2` events with address, port **and service flags** — the same signal b10c uses to size fleets. Both port leaks were fixed upstream within 48 h of the thread (Start9 #418–422, BTCPay #1278, all `discover=0`): as fleets upgrade, the gossip signal degrades, so the window to measure is now. Issue #103 (infer node distribution/machine type) needs this to turn "fingerprint from exposed services" into fleet-size metrics.

## What Changes

- **New export on peer-observer node01**: an `archiver` instance (or a small consumer on the existing NATS feed) records ADDR/ADDRV2 P2P messages; a periodic job aggregates observations (per address: port, services flags, timestamps, seen-by count) and uploads a JSONL export to the same private S3 bucket under a new prefix (e.g. `addr-gossip/`), following the `peer-observer-connectivity-export` pattern (IAM role writes, read-only user reads). No new capture infrastructure.
- **New import on the CT**: `db-import-addr-gossip` (or a `peers.fetch` source) reads the export and stores gossip observations in a new table — **separate from `nodes`**, because these addresses are mostly unreachable gossip and must not pollute reachable metrics.
- **New aggregate metrics**: fleet size by distinctive port (58333, 39388, 9333, 28333, extensible), service-flags distribution, network split, daily snapshots so fleets can be tracked over time. Aggregates only, never per-IP, consistent with `docs/data-policy.md`.
- **Ground truth for the fingerprint**: our own RaspiBlitz (available in our environment) validates what a stock RaspiBlitz exposes (WebUI on `/var/www/public`, API on `0.0.0.0:11111`) — a fingerprint nobody in the thread has mapped yet.

## Capabilities

### New Capabilities

- `peer-observer-addr-export`: capture ADDR/ADDRV2 events on peer-observer node01, aggregate them, and export them to S3 with the same IAM/prefix pattern as the connectivity export.
- `addr-gossip-metrics`: import the addr-gossip export on the CT, store gossip observations separately from `nodes`, and compute aggregate fleet-size and service-flags metrics over time.

### Modified Capabilities

- `web-api`: new aggregate read-only endpoints for fleet metrics (by port, services, network; aggregates only).

## Impact

- **peer-observer node01**: one additional archiver/consumer process and a periodic upload job (cron or systemd timer); IAM policy unchanged if the new prefix stays in the same bucket.
- **CT/backend**: new table `addr_gossip_observations` (Alembic migration), new CLI command in `src/db/cli.py`, optional daily stage in `scripts/run_ingestion.py` after `fetch peers`, new aggregate API endpoints.
- **Dependencies**: none new on the CT (boto3 already required for the connectivity export); node01 side reuses the existing peer-observer toolchain.
- **Data policy**: gossip addresses are stored short-term and only aggregates are published; per-IP gossip data never appears in public endpoints.
