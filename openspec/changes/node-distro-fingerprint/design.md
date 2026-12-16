## Context

Shodan host lookups (`--ips` mode and the query path's host enrichment) return one object per service. Besides port, module, product and version, that object carries `http.title`, `http.server` and `ssl.cert.subject` / `ssl.cert.issuer`. `_host_enrichment` in `src/scanner.py` keeps only the first four, and the result is stored per node as `open_ports_json`, a list of `{port, transport, service, product, version}`. That field is Shodan per-host data: by `docs/data-policy.md` it is token-gated per IP, and only aggregates are public.

The fingerprinting work started in issue #103. `scripts/coexposure_report.py` counts extra-port sets on Bitcoin-node IPs (#110), and addr-gossip measures fleets by port (#115). The RaspiBlitz ground truth in #103 showed two things:

- A default RaspiBlitz is Tor + I2P only, so it has no clearnet port to count.
- When exposed, a RaspiBlitz is recognisable by its page title ("RaspiBlitz No WebUI" on 80/443), by LND REST on 8080 (a grpc-gateway JSON 404 `{"code":5,...}`), by LND gRPC on 10009 (HTTP/2) and, if I2P is on, by the i2pd console on 7070 (Basic realm "WebAdmin").

Prod data on 2026-12-16: 263 nodes have 10009 open, and 217 of them have more than 100 open ports.

## Goals / Non-Goals

**Goals:**
- Keep the identifying per-service fields we already receive, at no extra credit cost.
- Classify nodes with transparent, reviewable, config-driven rules. Each rule has a cited source and a verified/unverified state.
- Remove tarpit hosts from fingerprint counts and from the co-exposure report.
- Publish daily aggregates: per-rule counts, the tarpit count and coverage.

**Non-Goals:**
- No new Shodan queries (for example `http.title:"RaspiBlitz"` searches, which cost query credits) and no traffic to nodes.
- No per-IP distribution label in any public payload. No API filter or Explorer pill in this change; a later change can add them behind the token.
- No fingerprinting of overlay-only nodes. They are out of reach by construction, and that limit is documented.
- No raw TLS certificates or full HTTP bodies; only the four short fields.

## Decisions

**D1. Store the fields inside `open_ports_json`, not as new columns.** The fields are per service, and `open_ports_json` is already the per-service list with the right gating. The new optional keys are `http_title`, `http_server`, `tls_subject_cn`, `tls_subject_o` and `tls_issuer_o`. Each is truncated to 200 characters, with control characters stripped. Keys are omitted when Shodan has no value. *Alternative:* a `node_services` table. It would be cleaner relationally, but it means a migration and a second write path for data that is only ever read whole per node. Rejected for now.

**D2. Rules live in `config/node_distro_fingerprints.json` and are evaluated by a pure function.** `src/node_distro.py` exposes `fingerprint(services) -> list[rule_id]` and `is_tarpit(services, threshold) -> bool`. A rule has:
- an `id`, a `label` and a `source` (a URL or "ground truth #103");
- `kind`: `distro` or `exposure`;
- `verified: bool`;
- `match`: a list of alternative groups; the rule matches when every condition of at least one group holds. This keeps "10009 and 8080 open, **or** an LND certificate" in one rule.

A condition names a `port` (optional) and at least one of `title` / `server` / `tls_o` / `product` (case-insensitive regex), or `ports_all` (a set of open ports). A node can match several rules: "lnd-api-exposed" and "raspiblitz" are not exclusive. *Alternative:* rules hard-coded in Python. Rejected, because rules change more often than code and must stay reviewable by non-developers. This follows the same pattern as `config/advisory_overrides.json`.

**D3. A port alone never establishes a distribution.** Distribution rules need a title, server or certificate condition. Port-only groups are allowed only in `exposure` rules such as the generic `lnd-api-exposed`, and only together with the non-tarpit guard. Without that guard, the 217 everything-open hosts would dominate.

**D4. Tarpit threshold is 100 distinct open ports, configurable.** The setting is `FINGERPRINT_TARPIT_PORTS`. Prod shows a clear gap: 10009 hosts have either ≤30 ports or >100. The threshold sits in that gap, not tuned to a single count. The co-exposure report uses the same function and reports the excluded count.

**D5. Snapshot base: reachable nodes with Shodan service data, non-tarpit.** This is the same reachable window as `version_dist`, restricted to `open_ports_json IS NOT NULL`. New payload keys:
- `distro_dist`: `{rule_id: count}` for verified rules only;
- `distro_base`: the denominator;
- `tarpit_count`;
- `distro_fields_coverage`: how many base nodes have at least one new-style field. Until rechecks catch up, old rows have ports but no titles, and this key lets readers see that ramp.

There is no `unknown` key, following the concentration-map rule. Unverified rules are computed only in the CLI and co-exposure report, never in the public snapshot.

**D6. Initial rule set.**
- **Verified:** `raspiblitz`, from the #103 ground truth (title "RaspiBlitz" on 80/443); `lnd-api-exposed`, from LND's certificate O "lnd autogenerated cert". We do not store response bodies, so the grpc-gateway 404 cannot be used. Ports 10009 and 8080 open together are kept only as the unverified `lnd-port-pair` proxy.
- **Unverified until a source is checked:** `umbrel`, `mynode`, `start9`, `btcpay`, `nodl`. Each is checked against the project's own docs or source, and a rule becomes `verified: true` only with a citation.

## Risks / Trade-offs

- [Shodan rarely captures titles on non-standard ports] → Counts are a lower bound, documented as such in METHODOLOGY. `distro_fields_coverage` makes the gap visible.
- [Titles are easy to change, and an operator can hide one] → That is fine for an observatory of defaults. We count default-configured exposure, which is the risk-relevant population.
- [Per-IP fingerprints are sensitive (they point to a Lightning control plane)] → They are never in a public payload. `open_ports_json` stays gated, and aggregates have no per-IP breakdown.
- [Rules drift as distributions change titles across versions] → Each rule records its source and a `verified` state. Tests pin each rule against a fixture.
- [The tarpit threshold could exclude a real but busy host] → It is configurable, the excluded count is published, and the prod distribution shows no hosts between 31 and 100 ports with 10009.

## Migration Plan

There is no schema migration. After deploy, new lookups write the extra keys, and `distro_*` history starts on the first snapshot after deploy. Coverage ramps over about `SHODAN_RECHECK_DAYS` (14 days). Rollback: the old code ignores the extra keys in `open_ports_json`, and old snapshots simply lack the new keys.

## Open Questions

- Should a later change expose a gated `distro=` filter in the API and Explorer? It is deferred.
- Should RTL (3000/3001) or ThunderHub (3010) get their own rules? They are apps, not distributions; keep them for a later "exposed Lightning UI" rule once titles show up in data.
- Overlay-only nodes (Tor, I2P) are out of reach here: Shodan does not scan them, and the P2P user-agent does not name the distribution. The only plausible passive signal is Lightning: public `node_announcement` messages carry alias, colour and addresses, `.onion` ones included. If distributions leave default aliases or colours, aggregate counts could come from LN gossip (hnl-grants I-09, gossip_observer). That is unverified and belongs in a separate change.
