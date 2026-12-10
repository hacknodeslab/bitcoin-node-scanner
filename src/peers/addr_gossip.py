"""peer-observer addr-gossip export → aggregated fleet observations.

Reads the daily aggregated exports produced on peer-observer node01
(``addr-gossip/YYYY-MM-DD.jsonl.gz``), one per site, from the same S3 bucket
as the connectivity export (``PEER_OBSERVER_S3_PREFIXES``). Each line is an
aggregated tuple::

    {"address": "…", "port": 58333, "services": "3081",
     "first_seen": "…", "last_seen": "…", "count": 3, "relayed_by": 2}

Each file is a full snapshot of its day; rows upsert by
(address, port, services, source, day), so re-importing a file is idempotent
by construction. Rows older than ``ADDR_GOSSIP_RETENTION_DAYS`` (default 7)
are pruned during each import. Gossiped addresses are mostly unreachable, so
they never become nodes and get no third-party lookups.

Locations:
- S3: derived from ``PEER_OBSERVER_S3_PREFIXES`` (same read-only key as the
  connectivity export), appending ``addr-gossip/`` to each site prefix.
- Local: ``ADDR_GOSSIP_DIR``, a directory inside INPUT_DIR with
  ``YYYY-MM-DD.jsonl[.gz]`` files, for tests and manual runs.

Fleet config: ``ADDR_GOSSIP_FLEET_PORTS`` (default
``58333=Start9,39388=BTCPay,9333=Umbrel-Knots,28333=unknown``). Ports outside
the list are stored but excluded from fleet metrics; a port without a label
is reported as "unknown".
"""
from __future__ import annotations

import gzip
import json
import logging
import os
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Tuple
from urllib.parse import urlparse

from ..db.models import AddrGossipObservation
from ..safe_paths import UnsafePathError, input_root

logger = logging.getLogger(__name__)

DEFAULT_FLEET_PORTS = "58333=Start9,39388=BTCPay,9333=Umbrel-Knots,28333=unknown"
DEFAULT_RETENTION_DAYS = 7
DEFAULT_WINDOW_DAYS = 7
SOURCE_PREFIX = "peer-observer"
FILE_RE = re.compile(r"(\d{4}-\d{2}-\d{2})\.jsonl(\.gz)?$")
ISO_Z = "%Y-%m-%dT%H:%M:%SZ"


def fleet_ports() -> Dict[int, str]:
    """{port: label} from ``ADDR_GOSSIP_FLEET_PORTS``; label-less ports → "unknown"."""
    ports: Dict[int, str] = {}
    for entry in (os.getenv("ADDR_GOSSIP_FLEET_PORTS") or DEFAULT_FLEET_PORTS).split(","):
        entry = entry.strip()
        if not entry:
            continue
        port_text, _, label = entry.partition("=")
        try:
            port = int(port_text.strip())
        except ValueError:
            logger.warning("invalid ADDR_GOSSIP_FLEET_PORTS entry: %r", entry)
            continue
        if not (0 < port < 65536):
            logger.warning("ADDR_GOSSIP_FLEET_PORTS port out of range: %r", entry)
            continue
        ports[port] = label.strip() or "unknown"
    return ports


def _days(env: str, default: int) -> int:
    try:
        value = int(os.getenv(env, default))
        return value if value > 0 else default
    except (TypeError, ValueError):
        return default


def retention_days() -> int:
    return _days("ADDR_GOSSIP_RETENTION_DAYS", DEFAULT_RETENTION_DAYS)


def window_days() -> int:
    return _days("ADDR_GOSSIP_WINDOW_DAYS", DEFAULT_WINDOW_DAYS)


def utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _parse_ts(value: Any) -> Optional[datetime]:
    """ISO-8601 string or UNIX seconds → naive UTC; None when unparseable."""
    if isinstance(value, (int, float)):
        try:
            return datetime.fromtimestamp(value, tz=timezone.utc).replace(tzinfo=None)
        except (OverflowError, OSError, ValueError):
            return None
    if isinstance(value, str):
        try:
            return datetime.strptime(value, ISO_Z)
        except ValueError:
            pass
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
            return parsed.astimezone(timezone.utc).replace(tzinfo=None)
        except (ValueError, TypeError):
            return None
    return None


def parse_record(line: str) -> Optional[Dict[str, Any]]:
    """One JSONL line → a validated record dict, or None when rejected."""
    try:
        raw = json.loads(line)
    except ValueError:
        return None
    if not isinstance(raw, dict):
        return None
    address = raw.get("address")
    if not isinstance(address, str) or not address or len(address) > 100:
        return None
    try:
        port = int(raw.get("port"))
    except (TypeError, ValueError):
        return None
    if not (0 < port < 65536):
        return None
    first_seen = _parse_ts(raw.get("first_seen"))
    last_seen = _parse_ts(raw.get("last_seen"))
    if first_seen is None or last_seen is None or first_seen > last_seen:
        return None
    try:
        count = max(0, int(raw.get("count", 0)))
        relayed_by = max(0, int(raw.get("relayed_by", 0)))
    except (TypeError, ValueError):
        return None
    services = raw.get("services")
    return {
        "address": address,
        "port": port,
        "services": "" if services is None else str(services)[:50],
        "first_seen": first_seen,
        "last_seen": last_seen,
        "count": count,
        "relayed_by": relayed_by,
    }


def _read_lines(text: str) -> Iterator[Tuple[Dict[str, Any], None]]:
    """Yield validated records; rejected lines are counted by the caller via parse_record."""
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        record = parse_record(line)
        if record is not None:
            yield record, None
        else:
            yield None, None  # type: ignore[misc]


def _day_from_name(name: str) -> Optional[str]:
    match = FILE_RE.search(name)
    return match.group(1) if match else None


def _s3_client():
    import boto3  # lazy: only needed when S3 sites are configured
    return boto3.client("s3")


def _s3_exports(prefix: str, s3: Any, window: int) -> Iterator[Tuple[str, str]]:
    """(day, text) for the newest `window` export files under one S3 site prefix."""
    parsed = urlparse(prefix)
    bucket, base = parsed.netloc, parsed.path.lstrip("/")
    if base and not base.endswith("/"):
        base += "/"
    key_prefix = f"{base}addr-gossip/"
    keys: List[str] = []
    paginator = s3.get_paginator("list_objects_v2")
    for page in paginator.paginate(Bucket=bucket, Prefix=key_prefix):
        for obj in page.get("Contents", []):
            if _day_from_name(obj["Key"]):
                keys.append(obj["Key"])
    for key in sorted(keys)[-window:]:
        day = _day_from_name(key)
        body = s3.get_object(Bucket=bucket, Key=key)["Body"].read()
        text = (gzip.decompress(body) if key.endswith(".gz") else body).decode(
            "utf-8", errors="replace")
        yield day, text


def _local_exports(window: int) -> Iterator[Tuple[str, str]]:
    """(day, text) for the newest `window` export files under ADDR_GOSSIP_DIR."""
    raw = (os.getenv("ADDR_GOSSIP_DIR") or "").strip()
    if not raw:
        return
    root = input_root().resolve()
    directory = Path(raw).resolve()
    if directory != root and not str(directory).startswith(str(root) + os.sep):
        raise UnsafePathError(f"ADDR_GOSSIP_DIR must be inside INPUT_DIR ({root}): {directory}")
    if not directory.is_dir():
        raise UnsafePathError(f"ADDR_GOSSIP_DIR is not a directory: {directory}")
    candidates = sorted(
        p for p in directory.iterdir() if p.is_file() and _day_from_name(p.name))
    for path in candidates[-window:]:
        data = path.read_bytes()
        text = (gzip.decompress(data) if path.name.endswith(".gz") else data).decode(
            "utf-8", errors="replace")
        yield _day_from_name(path.name), text


def configured_sources(window: Optional[int] = None) -> Iterator[Tuple[str, str, str]]:
    """(source, day, text) from every configured location (S3 sites + local dir)."""
    from .peer_observer import configured_sites
    window = window if window is not None else window_days()
    s3 = None
    for site, location in configured_sites():
        if not location.startswith("s3://"):
            continue
        if s3 is None:
            s3 = _s3_client()
        for day, text in _s3_exports(location, s3, window):
            yield f"{SOURCE_PREFIX}:{site}", day, text
    for day, text in _local_exports(window):
        yield "local", day, text


def import_records(session, source: str, day: str,
                   records: List[Dict[str, Any]]) -> Tuple[int, int]:
    """Upsert one file's records; returns (new, updated). Idempotent per file."""
    new = updated = 0
    for record in records:
        existing = session.query(AddrGossipObservation).filter_by(
            address=record["address"], port=record["port"],
            services=record["services"], source=source, day=day,
        ).one_or_none()
        if existing is None:
            session.add(AddrGossipObservation(
                address=record["address"], port=record["port"],
                services=record["services"], day=day,
                first_seen=record["first_seen"], last_seen=record["last_seen"],
                times_seen=record["count"], source=source,
            ))
            new += 1
        else:
            existing.first_seen = min(existing.first_seen, record["first_seen"])
            existing.last_seen = max(existing.last_seen, record["last_seen"])
            existing.times_seen = record["count"]
            updated += 1
    return new, updated


def prune_observations(session, cutoff: datetime) -> int:
    """Delete rows whose last_seen is older than the retention cutoff."""
    return (session.query(AddrGossipObservation)
            .filter(AddrGossipObservation.last_seen < cutoff)
            .delete(synchronize_session=False))


def run_import(session, window: Optional[int] = None) -> Dict[str, Any]:
    """Import the newest exports from every configured source; returns a summary.

    Each daily file is validated line by line; rejected lines are counted, not
    fatal. Pruning runs once at the end (spec: raw retention during import).
    """
    window = window if window is not None else window_days()
    summary: Dict[str, Any] = {
        "sources": [], "new": 0, "updated": 0, "rejected": 0, "pruned": 0,
        "files": 0,
    }
    for source, day, text in configured_sources(window):
        records: List[Dict[str, Any]] = []
        rejected = 0
        for record, _ in _read_lines(text):
            if record is None:
                rejected += 1
            else:
                records.append(record)
        new, updated = import_records(session, source, day, records)
        summary["new"] += new
        summary["updated"] += updated
        summary["rejected"] += rejected
        summary["files"] += 1
        if source not in summary["sources"]:
            summary["sources"].append(source)
    summary["pruned"] = prune_observations(
        session, utcnow() - timedelta(days=retention_days()))
    return summary
