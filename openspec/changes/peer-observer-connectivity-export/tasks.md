## 1. Deployed flake under git

- [ ] 1.1 `git init` `b10c/deployed/` with a private remote; `.gitignore` for build outputs; commit the current state (done locally: 9f87a53, f37c596; private remote pending)
- [x] 1.2 Check that `check-node01.sh` still matches the hosts before changing anything (running system was `80izgy…`, as the Mac copy expects; the Ubuntu copy was stale)

## 2. AWS resources

- [x] 2.1 `aws/exports-bucket.sh` (idempotent): create the bucket `hacknodes-peer-observer-exports` (Block Public Access, SSE-S3, no versioning, BucketOwnerEnforced)
- [x] 2.2 Same script: an IAM role and instance profile for node01 with `s3:PutObject` on `node01/*` only, attached to node01; IMDSv2 required
- [x] 2.3 Same script: an IAM user `pesquisa-exports-reader` with `GetObject` and `ListBucket` on the bucket; create its access key by hand and store it only in the CT `.env`
- [x] 2.4 Check the three denial scenarios from the spec: anonymous GET, a write outside the prefix, a reader write (anonymous GET/LIST/PUT → 403; IAM policy simulator: writer role only PutObject under node01/, reader only GetObject/ListBucket)

## 3. node01 module

- [x] 3.1 `infra.nix`: enable `addrLookup` on node01; pin the unit's `WorkingDirectory`/`StateDirectory`; add a `CPUQuota`
- [x] 3.2 `hosts/node01/connectivity-export.py`: header-name parsing, filtering, unwrapping, aggregation, atomic writes, meta, retention (3 days / 5 GiB), and a loud failure when a column is missing
- [x] 3.3 `hosts/node01/connectivity-export.nix`: the exporter service and a 30-min timer (uploads with `awscli2`, CSV first then meta), plus the daily restart timer at 04:00
- [x] 3.4 Unit-test the exporter locally against a fixture built from the upstream README sample, with addresses replaced by documentation ranges
- [x] 3.5 Deploy node01 (tmux + `NIX_SSHOPTS`); after 30 min confirm the objects in S3 and that the meta row count matches the CSV (deployed 2026-12-04; first export 6 rows from 56 raw, read back by the Pesquisa adapter)

## 4. Pesquisa repo

- [ ] 4.1 `docs/METHODOLOGY.md`: peer-observer as an active handshake source (from an AWS IP; IPv4 and IPv6 only); `docs/risk-data-sources.md`: change its status from "dropped" to "wired via S3 export" (risk-data-sources and `docs/peer-sources.md` done; METHODOLOGY waits for the open `docs-refresh` PR)
- [x] 4.2 Update `peer-observer-altbitnodes-merge`: the adapter reads `reachable.csv` and `reachable.meta.json` from `PEER_OBSERVER_S3_PREFIXES` (`boto3`, standard AWS env vars) or `PEER_OBSERVER_CONNECTIVITY_FILE`, and refuses an unknown `format`

## 5. First week

- [ ] 5.1 Watch the `connectivitycheck_addr_tried` rate, CPU and egress on node01; adjust `CPUQuota`; record the numbers
- [ ] 5.2 Note in the deployed README how to answer an AWS abuse report about the probes
