## Why

`peer-observer-altbitnodes-merge` wants our peer-observer instance as a third source of fresh, handshake-verified nodes. Today it cannot be one:
- node01 does not run `connectivity-check`. It is the infra-library option `addrLookup`, off by default.
- When it does run, the tool writes an ever-growing raw CSV in its working directory and starts a new file on each restart.
- That CSV includes the IP of the peer that gossiped each address. This describes our own node's peers and is not ours to publish.
- The Pesquisa CT (frodo, behind a Cloudflare Tunnel, no inbound ports) has no path to node01 (AWS).

This change runs the tool, reduces its output to a small, safe file, and drops that file in a private S3 bucket that the CT reads. The bucket layout takes one prefix per peer-observer site, so the multi-site deployment planned for the funding round needs no new transport.

## What Changes

- **node01**: enable `connectivity-check` through the infra-library `addrLookup` option in the deployed flake (`b10c/deployed/infra.nix`).
- **node01 exporter**: a systemd timer runs every 30 min. It streams the raw CSVs touched in the last 72 h and builds `reachable.csv`, with one row per `(address, port)` that had a successful, non-cached handshake. Each row has: the address in plain form (unwrapped from `IPv4(…)`/`IPv6(…)`), port, network, first and last success, user-agent, protocol version, services and start height. The `source_*`, nonce and sender fields are dropped. The exporter also writes `reachable.meta.json`.
- **Upload**: both files go to `s3://<bucket>/node01/` with the node01 **instance profile**, which may only `PutObject` under its own prefix. The CSV goes first and the meta last. No credentials are stored on the host.
- **Bucket**: private (Block Public Access on), SSE-S3, no versioning (overwrite only, so no per-IP history accumulates), in the HackNodes AWS account. Created by a script kept in the deployed repo.
- **Reader**: an IAM user `pesquisa-exports-reader` with `GetObject`/`ListBucket` on the bucket only. Its key goes in the CT `.env`.
- **Raw CSV hygiene**: a daily restart of the tool starts a new file. Raw files older than 3 days are deleted, with a 5 GiB cap.
- **Repo hygiene first**: put `b10c/deployed/` under git (private) before changing it. This is the first change since the October rebuild.
- **This repo**: document the export format, and update the merge change's peer-observer adapter to read `reachable.csv` from S3 (one or more site prefixes) instead of the raw CSV over HTTP.

## Capabilities

### New Capabilities
- `peer-observer-connectivity-export`: covers running connectivity-check on node01, the reduced `reachable.csv` export and its format, raw-file retention, the S3 layout, and the write and read permissions.

### Modified Capabilities
- (none in `openspec/specs/`. The dependent merge change is still pending, and its `peer-sightings` delta is updated in place.)

## Impact

- **Infra (outside this repo)**:
  - `b10c/deployed/infra.nix`;
  - a new `hosts/node01/connectivity-export.nix` (exporter script, timers, `awscli2`);
  - `aws/exports-bucket.sh` (bucket, policies, instance profile attachment, reader user);
  - deployed with the documented `nixos-rebuild` procedure inside tmux.
- **node01 behaviour**: it now opens outbound TCP connections to every address gossiped to it, with a 2 s connect timeout, a 5 s read timeout and a 1 h success cache. This is active probing of the same kind a crawler does, and it originates from an AWS elastic IP. METHODOLOGY must say so, and the "passive" wording must be qualified for this source.
- **Coverage**: IPv4 and IPv6 only. The tool does not try onion, I2P or CJDNS (an upstream TODO), so overlay coverage still comes from bitnod.es.
- **Cost**: handshake CPU and egress on node01 (t3.large), plus a few cents a month for S3. Measure after a week.
- **This repo**: docs plus the spec update now. `boto3` becomes a dependency when the merge change is implemented.
