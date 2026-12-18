## 1. peer-observer node01 (export side)

- [x] 1.1 Write the NATS consumer that filters ADDR/ADDRV2 events and keeps the rolling per-tuple aggregate (`first_seen`, `last_seen`, `count`, distinct relaying peers); install it on node01 as a systemd service alongside the existing peer-observer tooling.
- [x] 1.2 Write the daily export job: aggregate → `addr-gossip/YYYY-MM-DD.jsonl.gz` → upload to the existing bucket with the instance IAM role; log failures for next-day retry; schedule it (cron/timer).
- [x] 1.4 Fix the consumer against the real `logger --messages` line format (`message: inbound from id=… addr=… (conn_type=…): AddrV2([...])`; the arrow format never existed), keep `.onion` / `.b32.i2p` without doubling the suffix, roll the UTC day over while running (not only at start-up), upload yesterday's finished file to `<site prefix>addr-gossip/<day>.jsonl.gz`. NixOS module for node01: `hosts/node01/addr-gossip.nix` in the `b10c/deployed` flake (the generic `.service` here assumes `/opt` and `/usr/bin/python3`, which NixOS does not have).
- [x] 1.3 Verify on node01: the service sees ADDR messages (check a few minutes of live output) and one manual export run uploads the file with the expected shape.

## 2. CT import and storage

- [x] 2.1 Alembic migration: `addr_gossip_observations` table (`address`, `port`, `services`, `first_seen`, `last_seen`, `times_seen`, `source`; index on `(port)`).
- [x] 2.2 `db-import-addr-gossip` CLI command in `src/db/cli.py`: download latest export via the read-only IAM user, idempotent upsert, prune rows older than 7 days, print import summary (new/updated/pruned).
- [x] 2.3 Wire the command into `scripts/run_ingestion.py` after `fetch peers`, non-fatal on failure (stage marked skipped).
- [x] 2.4 Config: `ADDR_GOSSIP_FLEET_PORTS` env var (default `58333=Start9,39388=BTCPay,9333=Umbrel-Knots,28333=unknown`), following the env-based convention of the peers module (`PEER_FRESH_HOURS`, `PEER_OBSERVER_S3_PREFIXES`).

## 3. Fleet metrics and API

- [x] 3.1 Repository functions: 7-day distinct-address counts per fleet port, service-flags histogram, network split per port.
- [x] 3.2 `GET /api/v1/addr-gossip/fleets`: public aggregate response with `warning` (single vantage point) and config-driven labels; no address-level data anywhere.
- [x] 3.3 Add fleet counts to `daily_snapshot.payload` in the snapshot stage so history survives raw retention.

## 4. RaspiBlitz ground truth (issue #103)

- [x] 4.1 From the LAN, scan our own RaspiBlitz (port list, banners, HTTP titles on 80/443/11111) and document the fingerprint in a comment on issue #103.
- [x] 4.2 If the fingerprint shows a distinctive externally-visible port, add it to `ADDR_GOSSIP_FLEET_PORTS` with its label. — Nothing to add: a stock RaspiBlitz is Tor + I2P only, so it has no clearnet fleet port (fingerprint in #103).

## 5. Tests and verification

- [x] 5.1 Unit tests: consumer aggregation logic (fixtures replaying sample ADDR events), import idempotency and pruning, fleet metric window counting.
- [x] 5.2 API tests: `/addr-gossip/fleets` returns aggregates only (no address string in payload), unknown label handling, warning field present.
- [x] 5.3 End-to-end on CT: run one import against the real S3 prefix after 1.3, confirm table populated and endpoint responds; record numbers in issue #103.
- [x] 5.4 Update `docs/data-policy.md` (raw gossip retention 7 days, aggregates public) and `docs/METHODOLOGY.md` (single-vantage caveat, fleet labels).
