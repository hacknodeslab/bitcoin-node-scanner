## Context

peer-observer runs on two NixOS hosts in the HackNodes AWS account, defined by the flake in `b10c/deployed/`. That flake was rebuilt bit-for-bit on 2026-10-18 and is not under git yet.
- **node01**: bitcoind (pruned, clearnet only), the extractors, NATS and the invtiming archiver. WireGuard address 10.21.0.1, elastic IP.
- **web01**: Grafana and the websocket proxy, served at `observer.hacknodes.xyz` with `LIMITED_ACCESS`.

infra-library already wires `connectivity-check` behind `peer-observer.node.peer-observer.addrLookup`. The option's own description warns that the tool "reaches out to nodes on the network and might leak IP addresses".

How the tool behaves (peer-observer 84ba89a, `tools/connectivity-check/src/main.rs`):
- It subscribes to all NATS events and takes the addr/addrv2 entries.
- For IPv4 and IPv6 only, it tries a TCP connection (2 s connect, 5 s read) and a `version` handshake.
- It caches successes for 1 h. A cache hit is written as `result_success=true, result_cached=true` with empty `version_*` fields.
- It appends to `addr-connectivity-<start_ts>.csv` in its working directory. It starts a new file on each start and never rotates.
- Addresses are written as `IPv4(1.2.3.4)` and `IPv6(…)`.

The Pesquisa CT is on frodo (lab LAN, Cloudflare Tunnel, no inbound ports). It has no network path to the AWS hosts, but it can reach AWS APIs outbound.

## Goals / Non-Goals

**Goals:**
- A small, stable, safe file of recently handshake-verified nodes that the CT can read.
- No inbound access needed on either side, and no long-lived credentials on node01.
- A layout where adding a second peer-observer site is a new prefix plus a policy line.
- Bounded disk use on node01, and nothing published about who gossiped what to our node.

**Non-Goals:**
- Onion, I2P and CJDNS checks. Upstream does not do them.
- NATS or websocket consumers on the CT.
- Changing infra-library itself. Only the deployed flake changes.
- Deploying additional sites. The layout allows it; doing it is a funding item.

## Decisions

### D1. Reduce on node01
A Python exporter (nixpkgs `python3`, stdlib only) runs every 30 min from a systemd timer:
- It streams every raw CSV whose mtime is within `EXPORT_WINDOW_HOURS` (72).
- It keeps rows with `result_success=true` and `result_cached=false`, and unwraps the address.
- It aggregates per `(address, port)`: `first_success` and `last_success` are the min and max of `result_timestamp`, and the `version_*` fields come from the newest row.
- It writes `reachable.csv` and `reachable.meta.json` atomically into `/var/lib/peer-observer/exports/`. The meta holds `format`, `site`, `generated_at`, `rows`, `window_hours`, the raw files read, and the peer-observer version.

*Alternative:* ship the raw files. Rejected: they are large and append-only, and they carry gossip-source IPs.

### D2. Export format (the contract with the merge change)
`reachable.csv` is UTF-8 with this header:
```
address,port,network,first_success,last_success,user_agent,protocol_version,services,start_height
```
- `address`: plain IPv4, or compressed IPv6 without brackets.
- `network`: `ipv4` or `ipv6`.
- Timestamps: UNIX seconds, UTC.
- `services`: decimal.
- Rows are sorted by `last_success`, newest first.

`reachable.meta.json` carries `"format": 1`. Any column change bumps the version, and the consumer refuses a version it does not know.

### D3. Cached rows are not sightings
A cached row only says that a handshake succeeded at some point in the last hour. It carries no user-agent and no exact time. The real handshake that created the cache entry is already in the aggregate, so dropping cached rows loses no node.

### D4. Transport: S3, written with the instance profile
**Bucket:** `hacknodes-peer-observer-exports` in the region of node01.
- Block Public Access is on, encryption is SSE-S3, and objects are owned by the bucket owner.
- Versioning is off. Each upload overwrites the previous one, which keeps the decision of no per-IP history.
- Layout: `<site>/reachable.csv` and `<site>/reachable.meta.json`, starting with `node01/`.

**Writer:** an IAM role attached to node01 as an instance profile. Its only permission is `s3:PutObject` on `arn:aws:s3:::hacknodes-peer-observer-exports/node01/*`. The exporter uploads with `awscli2` from nixpkgs, CSV first and meta last, so a reader that sees a new meta also gets the matching CSV. No key lives on the host; IMDSv2 serves the credentials.

**Reader:** the IAM user `pesquisa-exports-reader` has `s3:GetObject` on `…/*` and `s3:ListBucket` on the bucket. Its access key goes in the CT `.env` (`AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_REGION`). Rotation follows the usual IAM procedure.

**Provisioning:** `b10c/deployed/aws/exports-bucket.sh` is an idempotent aws-cli script, in the same style as `create-aws-infra.sh`. It creates the bucket, the policies, the role and instance profile with its attachment to node01, and the reader user. Infrastructure-as-code tooling (Terraform) is not introduced for a single bucket.

*Alternatives considered:*
- **web01 serving the file over HTTPS with a bearer token.** It needs nginx changes and a new agenix secret, and the private age key for the existing secrets is lost.
- **SSH pull from a frodo host.** It needs inbound SSH on every peer-observer site and a private key on the CT for each one. It does not scale to multiple sites.
- **The CT joining WireGuard.** That is a new peer and new keys on a production LXC to fetch one file.

### D5. Raw-file retention
- A daily timer restarts the connectivity-check unit at 04:00 Europe/Madrid, which starts a new file.
- The exporter deletes raw files whose mtime is more than 3 days old. If the directory is still over 5 GiB, it deletes the oldest files first.
- The unit's working directory is pinned to `/var/lib/peer-observer/connectivity-check` (StateDirectory).

### D6. Put the deployed flake under git first
`b10c/deployed/` becomes a private git repo before this change, with the secrets staying agenix-encrypted. This change adds no agenix secret.

## Risks / Trade-offs

- [node01 actively probes every gossiped address from an AWS elastic IP, which can draw abuse reports to AWS] → The upstream timeouts and the 1 h cache already bound it. Add a `CPUQuota` and watch the `connectivitycheck_addr_tried` rate in Grafana for the first week. Document it in METHODOLOGY as active P2P handshakes, the same kind a crawler does, and keep a short abuse-response note in the deployed README.
- [Gossip floods (addr spam) inflate the handshake volume] → Same bound as above. If the rate is still excessive, the fix is a rate limit inside connectivity-check itself (an upstream contribution), not in the exporter.
- [The reader key on the CT leaks] → It can only read this bucket, which holds publicly reachable addresses and their user-agents. Rotate the key.
- [Upstream changes the CSV columns] → The exporter matches columns by header name and fails loudly when a required one is missing. Nothing is uploaded, so the old `generated_at` in S3 shows the source is stale.
- [The exporter reads the file the tool is appending to] → It reads in streaming mode and ignores a truncated last line.
- [S3 upload fails (network, IAM)] → The unit fails and the systemd journal shows it. The next run retries. The consumer sees staleness through `generated_at`.

## Migration Plan

1. `git init` `b10c/deployed/` (private remote), commit the current state, and check that `check-node01.sh` still matches.
2. Run `aws/exports-bucket.sh` to create the bucket, role, instance profile and reader user. Attach the profile to node01; this needs no reboot.
3. Add the node01 module, enable `addrLookup`, and deploy node01. After 30 min, check the unit, the raw file growth, and `aws s3 ls s3://hacknodes-peer-observer-exports/node01/`.
4. From the CT, with the reader key: `aws s3 cp s3://…/node01/reachable.meta.json -`.
5. Once the merge change is deployed, set `PEER_OBSERVER_S3_PREFIXES=s3://hacknodes-peer-observer-exports/node01/` in the CT `.env`.

Rollback: set `addrLookup = false`, remove the module and redeploy, detach the profile, and delete the bucket and the reader user.

## Open Questions

- What handshake volume and CPU does node01 see in a week? That decides whether a `CPUQuota` is needed and whether t3.large is enough.
- Should the export be shared later with researchers (a read-only key per researcher), or stay internal to Pesquisa?
