#!/usr/bin/env python3
"""peer-observer addr-gossip exporter (openspec addr-gossip-export).

Runs on peer-observer node01 next to the peer-observer Rust tools. It parses
the stdout of the `logger` tool (--messages), keeps only ADDR/ADDRV2 events,
and maintains a rolling per-tuple aggregate keyed by
(address, port, services) with first_seen, last_seen, count and the set of
relaying peer ids — one JSON state file per UTC day.

Subcommands:

    consume   read logger stdout on stdin, fold AddrV2 lines into the state
              file (idempotent rollover at UTC midnight)
    export    write addr-gossip/YYYY-MM-DD.jsonl.gz for yesterday (or --day)
    upload    export + put the file to the configured S3 prefix

Typical wiring on node01 (see README.md):

    peer-observer logger --nats-address 127.0.0.1:4222 --messages | \
        addr_gossip_tool.py consume --state /var/lib/addr-gossip/state.json

    addr_gossip_tool.py upload --state /var/lib/addr-gossip/state.json \
        --s3-prefix s3://hacknodes-peer-observer-exports/node01/

The consumer is intentionally a stdout parser, not a NATS/protobuf client:
peer-observer's `logger` tool already decodes events, and the only line shape
we need is `AddrV2([Address(...)])` / `Addr([...])`.
"""
from __future__ import annotations

import argparse
import gzip
import json
import os
import re
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

ISO_Z = "%Y-%m-%dT%H:%M:%SZ"

# What peer-observer's `logger --messages` really prints (simple_logger prefix +
# `message: ` + MessageEvent's Display, shared/src/protobuf/ebpf_extractor/message.rs):
# 2026-12-15T10:00:00.000Z INFO  [logger] message: inbound from id=10237648 addr=1.2.3.4:8333 (conn_type=inbound): AddrV2([Address(timestamp=1750941674, address=IPv4(5.6.7.8), port=8333, services=3077), ...])
LINE_RE = re.compile(
    r"^(?P<ts>\S+)\s+INFO\s+\[[^\]]+\]\s+message:\s+"
    r"(?P<dir>inbound from|outbound to)\s+id=(?P<peer>\d+)\s+addr=\S+\s+"
    r"\(conn_type=[^)]*\):\s*"
    r"(?P<kind>Addr|AddrV2)\(\[(?P<body>.*)\]\)\s*$"
)
ADDR_RE = re.compile(
    r"Address\(timestamp=(?P<ts>\d+),\s*address=(?P<kind>[A-Za-z0-9]+)\((?P<value>[^)]+)\),\s*"
    r"port=(?P<port>\d+),\s*services=(?P<flags>\d+)\)"
)
# peer-observer prints the direction before the peer id; inbound lines carry
# the gossip we want, outbound ADDR messages are our own getaddr reply.
INBOUND = "inbound from"

MAX_RELAY_IDS = 4096  # bound the state file; node01 sees ~hundreds of peers


def _iso(ts: datetime) -> str:
    return ts.strftime(ISO_Z)


def _parse_ts(value: str) -> Optional[datetime]:
    """ISO-8601 string or UNIX seconds (as string) → naive UTC."""
    if value.isdigit():
        try:
            return datetime.fromtimestamp(int(value), tz=timezone.utc).replace(tzinfo=None)
        except (OverflowError, OSError, ValueError):
            return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return parsed.astimezone(timezone.utc).replace(tzinfo=None)
    except (ValueError, TypeError):
        return None


def map_address(kind: str, value: str) -> Optional[str]:
    """peer-observer Address kind → our address form; None when unmappable."""
    kind = kind.lower()
    if kind in ("ipv4", "ipv6"):
        return value
    # peer-observer already renders overlay addresses with their suffix
    # (`<base32>.onion`, `<base32>.b32.i2p`); add it only when missing.
    if kind in ("torv3", "torv2", "tor"):
        return value if value.endswith(".onion") else f"{value}.onion"
    if kind == "i2p":
        return value if value.endswith(".b32.i2p") else f"{value}.b32.i2p"
    if kind == "cjdns":
        return value
    return None


def parse_logger_line(line: str) -> Optional[Tuple[str, List[Dict[str, Any]]]]:
    """One logger stdout line → (peer_id, [records]) for inbound ADDR/ADDRV2,
    else None. Each record: address, port, services, ts (naive UTC)."""
    match = LINE_RE.match(line.strip())
    if not match or match.group("dir") != INBOUND:
        return None
    records = []
    for addr in ADDR_RE.finditer(match.group("body")):
        mapped = map_address(addr.group("kind"), addr.group("value"))
        if mapped is None:
            continue
        ts = _parse_ts(addr.group("ts"))
        if ts is None:
            continue
        records.append({
            "address": mapped,
            "port": int(addr.group("port")),
            "services": addr.group("flags"),
            "ts": ts,
        })
    if not records:
        return None
    return match.group("peer") or "?", records


class Aggregator:
    """Rolling per-day aggregate over (address, port, services) tuples."""

    def __init__(self, state: Optional[Dict[str, Any]] = None):
        state = state or {}
        self.day: Optional[str] = state.get("day")
        self.tuples: Dict[str, Dict[str, Any]] = state.get("tuples", {})

    @staticmethod
    def _key(record: Dict[str, Any]) -> str:
        return f"{record['address']}|{record['port']}|{record['services']}"

    def add(self, peer: str, records: Iterable[Dict[str, Any]]) -> None:
        for record in records:
            key = self._key(record)
            entry = self.tuples.get(key)
            iso = _iso(record["ts"])
            if entry is None:
                self.tuples[key] = {
                    "address": record["address"],
                    "port": record["port"],
                    "services": record["services"],
                    "first_seen": iso,
                    "last_seen": iso,
                    "count": 1,
                    "relayed_by": [peer],
                }
            else:
                entry["first_seen"] = min(entry["first_seen"], iso)
                entry["last_seen"] = max(entry["last_seen"], iso)
                entry["count"] += 1
                if peer not in entry["relayed_by"]:
                    if len(entry["relayed_by"]) < MAX_RELAY_IDS:
                        entry["relayed_by"].append(peer)

    def rollover(self, day: str) -> Optional[str]:
        """Switch to `day`; returns the finished day when it changed."""
        finished = None
        if self.day and self.day != day:
            finished = self.day
            self.tuples = {}
        self.day = day
        return finished

    def to_records(self) -> List[Dict[str, Any]]:
        """Aggregated export records (relayed_by becomes a count)."""
        records = []
        for entry in self.tuples.values():
            records.append({
                "address": entry["address"],
                "port": entry["port"],
                "services": entry["services"],
                "first_seen": entry["first_seen"],
                "last_seen": entry["last_seen"],
                "count": entry["count"],
                "relayed_by": len(entry["relayed_by"]),
            })
        records.sort(key=lambda r: (r["address"], r["port"], r["services"]))
        return records


def load_state(path: Path) -> Aggregator:
    if path.is_file():
        try:
            return Aggregator(json.loads(path.read_text(encoding="utf-8")))
        except (ValueError, OSError):
            pass
    return Aggregator()


def save_state(agg: Aggregator, path: Path) -> None:
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps({"day": agg.day, "tuples": agg.tuples}),
                   encoding="utf-8")
    tmp.replace(path)


def write_export(agg: Aggregator, day: str, out_dir: Path) -> Path:
    """addr-gossip/YYYY-MM-DD.jsonl.gz under out_dir; returns the file path."""
    target_dir = out_dir / "addr-gossip"
    target_dir.mkdir(parents=True, exist_ok=True)
    path = target_dir / f"{day}.jsonl.gz"
    with gzip.open(path, "wt", encoding="utf-8") as fh:
        for record in agg.to_records():
            fh.write(json.dumps(record) + "\n")
    return path


def _utc_day() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d")


def _roll_day(agg: "Aggregator", day: str, state_path: Path, out_dir: Path) -> None:
    """Close the aggregate's day when the UTC day changed: write its export
    file first, then start an empty aggregate for `day`."""
    if agg.day and agg.day != day:
        write_export(agg, agg.day, out_dir)
    agg.rollover(day)
    save_state(agg, state_path)


CHECKPOINT_SECONDS = 60


def cmd_consume(args) -> int:
    """Fold logger stdout (stdin) into the state file. Runs for days as a
    service: the UTC day is checked before folding every ADDR line, so a
    record always lands in the day it was seen, and a finished day is written
    to addr-gossip/<day>.jsonl.gz before the aggregate is reset. (A quiet feed
    never blocks the export: `upload` closes a day the consumer left open.)"""
    state_path = Path(args.state)
    out_dir = Path(args.out_dir)
    agg = load_state(state_path)
    _roll_day(agg, _utc_day(), state_path, out_dir)
    lines = records = 0
    checkpoint = 0
    last_save = time.monotonic()
    for line in sys.stdin:
        lines += 1
        parsed = parse_logger_line(line)
        if parsed is None:
            continue
        today = _utc_day()
        if today != agg.day:
            _roll_day(agg, today, state_path, out_dir)
        peer, recs = parsed
        agg.add(peer, recs)
        records += len(recs)
        checkpoint += 1
        # Save by volume or by time, so the state on disk is never more than
        # CHECKPOINT_SECONDS behind (upload may export a day from it).
        if checkpoint % 10000 == 0 or time.monotonic() - last_save >= CHECKPOINT_SECONDS:
            save_state(agg, state_path)
            last_save = time.monotonic()
    save_state(agg, state_path)
    print(f"addr-gossip consume: {lines} lines, {records} addr records, "
          f"{len(agg.tuples)} tuples (day {agg.day})", file=sys.stderr)
    return 0


def cmd_export(args) -> int:
    state_path = Path(args.state)
    agg = load_state(state_path)
    day = args.day or agg.day
    if not day:
        print("addr-gossip export: state has no day yet", file=sys.stderr)
        return 1
    path = write_export(agg, day, Path(args.out_dir))
    print(f"addr-gossip export: {path} ({len(agg.tuples)} tuples)")
    return 0


def s3_key(prefix: str, day: str) -> Tuple[str, str]:
    """(bucket, key) for a site prefix such as s3://bucket/node01/ — the CT
    reads `<site prefix>addr-gossip/<day>.jsonl.gz`."""
    prefix = prefix.rstrip("/") + "/"
    bucket, _, path_part = prefix.replace("s3://", "", 1).partition("/")
    # Tolerate a prefix that already ends in the addr-gossip/ segment, but
    # only a whole segment (s3://b/site-addr-gossip/ is a site name).
    if path_part == "addr-gossip/" or path_part.endswith("/addr-gossip/"):
        path_part = path_part[: -len("addr-gossip/")]
    return bucket, f"{path_part}addr-gossip/{day}.jsonl.gz"


def cmd_upload(args) -> int:
    """Upload a finished day (default: yesterday UTC). The consumer writes the
    file when it sees the first ADDR line of the next day; if the feed was
    quiet since midnight the state still holds that day, complete, and it is
    exported from there. Never uploads the day still being collected."""
    day = args.day or (datetime.now(timezone.utc) - timedelta(days=1)).strftime("%Y-%m-%d")
    file_path = Path(args.out_dir) / "addr-gossip" / f"{day}.jsonl.gz"
    if not file_path.is_file() and day < _utc_day():
        agg = load_state(Path(args.state))
        if agg.day == day:
            write_export(agg, day, Path(args.out_dir))
    if not file_path.is_file():
        print(f"addr-gossip upload: no export for {day} at {file_path}", file=sys.stderr)
        return 1
    bucket, key = s3_key(args.s3_prefix, day)
    try:
        import boto3
        boto3.client("s3").upload_file(str(file_path), bucket, key)
    except ImportError:
        import subprocess
        subprocess.run(["aws", "s3", "cp", str(file_path), f"s3://{bucket}/{key}"],
                       check=True)
    print(f"addr-gossip upload: s3://{bucket}/{key}")
    return 0


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("consume", "export", "upload"):
        p = sub.add_parser(name)
        p.add_argument("--state", default="/var/lib/addr-gossip/state.json")
        p.add_argument("--out-dir", default="/var/lib/addr-gossip")
        p.add_argument("--day", default=None,
                       help="export this YYYY-MM-DD instead of the state's day")
        if name == "upload":
            p.add_argument("--s3-prefix", required=True,
                           help="s3://bucket/<site>/ (addr-gossip/ is appended)")
    args = parser.parse_args(argv)
    handler = {"consume": cmd_consume, "export": cmd_export, "upload": cmd_upload}
    return handler[args.command](args)


if __name__ == "__main__":
    sys.exit(main())
