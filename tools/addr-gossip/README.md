# addr-gossip exporter (peer-observer node01)

Captures ADDR/ADDRV2 P2P messages seen by our peer-observer node and exports
daily aggregates to S3, following the same pattern as the connectivity
export (openspec `addr-gossip-export`, issue #103).

`addr_gossip_tool.py` (stdlib only, Python 3.10+) has three subcommands:

- `consume` — reads the stdout of peer-observer's Rust `logger` tool
  (`--messages`) on stdin and folds inbound ADDR/ADDRV2 lines
  (`… message: inbound from id=… addr=… (conn_type=…): AddrV2([...])`) into a
  JSON state file. Outbound lines and non-ADDR events are dropped.
- `export` — writes `addr-gossip/YYYY-MM-DD.jsonl.gz` under `--out-dir`.
- `upload` — upload a completed day's export (default: yesterday UTC) to the S3 prefix; if the consumer left that day open because the feed was quiet, it is exported from the state first. It never uploads the day still being collected (same bucket/prefix pattern as
  the connectivity export; `addr-gossip/` is appended).

## Wiring on node01

Consumer (systemd, see `addr-gossip-consumer.service`):

```
logger --nats-address 127.0.0.1:4222 --messages | \
    python3 addr_gossip_tool.py consume --state /var/lib/addr-gossip/state.json
```

Daily upload at 00:05 UTC (cron or systemd timer). It uploads yesterday's
file, which the consumer writes when the UTC day rolls over; the prefix is the
site prefix (`addr-gossip/` is appended):

```
python3 addr_gossip_tool.py upload --state /var/lib/addr-gossip/state.json \
    --s3-prefix s3://hacknodes-peer-observer-exports/node01/
```

The state file is checkpointed every 10k parsed records or every 60 s,
whichever comes first, so a restart loses at most a minute of events. The consumer checks the UTC day before folding each ADDR line and, on change,
writes `addr-gossip/<day>.jsonl.gz` for the finished day before resetting.

## Export format (consumed by `src/peers/addr_gossip.py` on the CT)

One JSON object per line, aggregated per `(address, port, services)`:

```json
{"address": "1.2.3.4", "port": 58333, "services": "3081",
 "first_seen": "2026-12-10T00:00:01Z", "last_seen": "2026-12-10T23:59:59Z",
 "count": 12, "relayed_by": 4}
```

- `address`: IPv4/IPv6 literal, or `<base32>.onion` / `<base32>.b32.i2p` like our sightings.
- `count`: ADDR messages seen for the tuple that day.
- `relayed_by`: distinct peers that relayed it.

Aggregate-only by design: no raw per-event data is exported.
