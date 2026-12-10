# addr-gossip exporter (peer-observer node01)

Captures ADDR/ADDRV2 P2P messages seen by our peer-observer node and exports
daily aggregates to S3, following the same pattern as the connectivity
export (openspec `addr-gossip-export`, issue #103).

`addr_gossip_tool.py` (stdlib only, Python 3.10+) has three subcommands:

- `consume` — reads the stdout of peer-observer's Rust `logger` tool
  (`--messages`) on stdin and folds inbound ADDR/ADDRV2 lines into a JSON
  state file. Outbound lines and non-ADDR events are dropped.
- `export` — writes `addr-gossip/YYYY-MM-DD.jsonl.gz` under `--out-dir`.
- `upload` — export + upload to the S3 prefix (same bucket/prefix pattern as
  the connectivity export; `addr-gossip/` is appended).

## Wiring on node01

Consumer (systemd, see `addr-gossip-consumer.service`):

```
logger --nats-address 127.0.0.1:1234 --messages | \
    python3 addr_gossip_tool.py consume --state /var/lib/addr-gossip/state.json
```

Daily upload at 00:05 UTC (cron or systemd timer):

```
python3 addr_gossip_tool.py upload --state /var/lib/addr-gossip/state.json \
    --s3-prefix s3://hacknodes-peer-observer-exports/node01/addr-gossip/
```

The state file is checkpointed every 10k parsed records, so a restart loses
at most that many events. Day rollover finalizes the previous day to disk.

## Export format (consumed by `src/peers/addr_gossip.py` on the CT)

One JSON object per line, aggregated per `(address, port, services)`:

```json
{"address": "1.2.3.4", "port": 58333, "services": "3081",
 "first_seen": "2026-12-10T00:00:01Z", "last_seen": "2026-12-10T23:59:59Z",
 "count": 12, "relayed_by": 4}
```

- `address`: IPv4/IPv6 literal, or `.onion`/`.i2p` forms like our sightings.
- `count`: ADDR messages seen for the tuple that day.
- `relayed_by`: distinct peers that relayed it.

Aggregate-only by design: no raw per-event data is exported.
