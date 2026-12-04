"""peer-observer connectivity export → fresh peer sightings.

Reads the reduced export defined by openspec peer-observer-connectivity-export
(``reachable.csv`` + ``reachable.meta.json``, format 1), never the raw
connectivity-check CSV. Each row is a successful, non-cached handshake made
by our peer-observer node; ``seen_at`` is ``last_success``.

Locations:
- ``PEER_OBSERVER_S3_PREFIXES``: comma-separated ``s3://bucket/<site>/``, one
  per peer-observer site, read with boto3 and the standard AWS env vars (a
  read-only key limited to the exports bucket). Each site is its own source,
  ``peer-observer:<site>``.
- ``PEER_OBSERVER_CONNECTIVITY_FILE``: a local ``reachable.csv`` under
  INPUT_DIR (its meta beside it, if present), for tests and manual runs.
"""
from __future__ import annotations

import csv
import io
import json
import logging
import os
from datetime import datetime, timezone
from typing import Any, List, Optional, Tuple
from urllib.parse import urlparse

from ..safe_paths import safe_input_file
from .sightings import Sighting, SightingCollector, SourceReport, fresh_cutoff, utcnow

logger = logging.getLogger(__name__)

SOURCE_PREFIX = "peer-observer"
# node_sightings.source is 40 chars: "peer-observer:" + site.
MAX_SITE = 40 - len(SOURCE_PREFIX) - 1
FORMAT_VERSION = 1
REQUIRED = ("address", "port", "last_success")


class SchemaMismatch(RuntimeError):
    pass


LOCAL_SITE = "local"


def _site_from_prefix(prefix: str) -> Tuple[str, str]:
    """``s3://bucket/<site>/`` → ``(site, normalised prefix)``; ValueError if bad."""
    parsed = urlparse(prefix)
    if parsed.scheme != "s3" or not parsed.netloc:
        raise ValueError(f"PEER_OBSERVER_S3_PREFIXES entry is not s3://bucket/site/: {prefix}")
    site = parsed.path.strip("/").split("/")[-1] or parsed.netloc
    if len(site) > MAX_SITE:
        raise ValueError(f"peer-observer site name longer than {MAX_SITE} chars: {site[:60]}")
    if site == LOCAL_SITE:
        raise ValueError(f"peer-observer site name '{LOCAL_SITE}' is reserved for "
                         "PEER_OBSERVER_CONNECTIVITY_FILE")
    return site, prefix if prefix.endswith("/") else prefix + "/"


def configured_sites() -> List[Tuple[str, str]]:
    """``[(site, location)]`` from the env; location is ``s3://...`` or a path.

    Site names become source names (``peer-observer:<site>``), so they must be
    unique: two prefixes ending in the same segment would silently overwrite
    each other's sightings."""
    sites: List[Tuple[str, str]] = []
    for prefix in (os.getenv("PEER_OBSERVER_S3_PREFIXES") or "").split(","):
        if not prefix.strip():
            continue
        site, location = _site_from_prefix(prefix.strip())
        if site in {name for name, _ in sites}:
            raise ValueError(f"duplicate peer-observer site name '{site}' in PEER_OBSERVER_S3_PREFIXES")
        sites.append((site, location))
    local = (os.getenv("PEER_OBSERVER_CONNECTIVITY_FILE") or "").strip()
    if local:
        sites.append((LOCAL_SITE, local))
    return sites


def _s3_client():
    import boto3  # lazy: only needed when S3 sites are configured
    return boto3.client("s3")


def _read_s3(location: str, s3: Any) -> Tuple[Optional[str], str]:
    parsed = urlparse(location)
    bucket, prefix = parsed.netloc, parsed.path.lstrip("/")

    def get(name):
        obj = s3.get_object(Bucket=bucket, Key=f"{prefix}{name}")
        return obj["Body"].read().decode("utf-8", errors="replace")

    return get("reachable.meta.json"), get("reachable.csv")


def _read_local(location: str) -> Tuple[Optional[str], str]:
    path = safe_input_file(location)
    meta_path = path.with_name("reachable.meta.json")
    meta = meta_path.read_text(encoding="utf-8") if meta_path.is_file() else None
    return meta, path.read_text(encoding="utf-8", errors="replace")


def _int(value) -> Optional[int]:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _utc_from_epoch(value) -> Optional[datetime]:
    """UNIX seconds → naive UTC; None when missing or out of the platform range."""
    ts = _int(value)
    if ts is None:
        return None
    try:
        return datetime.fromtimestamp(ts, tz=timezone.utc).replace(tzinfo=None)
    except (OverflowError, OSError, ValueError):
        return None


def _export_is_stale(meta_text: Optional[str], cutoff: datetime,
                     report: SourceReport) -> bool:
    """Check the meta: unknown format raises, an export older than the window
    marks the site stale. A missing meta (local file) is accepted."""
    if meta_text is None:
        return False
    meta = json.loads(meta_text)
    if meta.get("format") != FORMAT_VERSION:
        raise SchemaMismatch(f"export format {meta.get('format')!r}, expected {FORMAT_VERSION}")
    generated = _int(meta.get("generated_at"))
    if generated is None:
        return False
    gen_dt = datetime.fromtimestamp(generated, tz=timezone.utc).replace(tzinfo=None)
    if gen_dt >= cutoff:
        return False
    report.status = "stale"
    report.detail = f"export generated {gen_dt:%Y-%m-%d %H:%M} UTC"
    return True


def parse_site(meta_text: Optional[str], csv_text: str, now: datetime,
               hours: Optional[int], report: SourceReport) -> List[Sighting]:
    cutoff = fresh_cutoff(now, hours)
    if _export_is_stale(meta_text, cutoff, report):
        return []
    reader = csv.DictReader(io.StringIO(csv_text))
    missing = [c for c in REQUIRED if c not in (reader.fieldnames or [])]
    if missing:
        raise SchemaMismatch(f"reachable.csv lacks {', '.join(missing)}")
    collector = SightingCollector(report.source, cutoff, report)
    for row in reader:
        seen_at = _utc_from_epoch(row.get("last_success"))
        if seen_at is None:
            report.rejected["bad_time"] += 1
            continue
        collector.add(
            row.get("address") or "", row.get("port"), seen_at,
            user_agent=(row.get("user_agent") or "").strip() or None,
            protocol_version=_int(row.get("protocol_version")),
            services=(row.get("services") or "").strip() or None,
            height=_int(row.get("start_height")),
        )
    return collector.sightings()


def collect_sightings(now: Optional[datetime] = None, hours: Optional[int] = None,
                      s3: Any = None) -> List[Tuple[SourceReport, List[Sighting]]]:
    """One ``(report, sightings)`` per configured site; ``[]`` when none is."""
    now = now or utcnow()
    results = []
    sites = configured_sites()
    for site, location in sites:
        report = SourceReport(f"{SOURCE_PREFIX}:{site}")
        try:
            if location.startswith("s3://"):
                # Created inside the per-site guard: a boto3 problem fails the
                # S3 sites only, never the local file.
                s3 = s3 or _s3_client()
                meta, text = _read_s3(location, s3)
            else:
                meta, text = _read_local(location)
            sightings = parse_site(meta, text, now, hours, report)
        except SchemaMismatch as exc:
            report.status, report.detail, sightings = "schema-mismatch", str(exc), []
        except Exception as exc:  # network, auth, missing object: this site only
            logger.warning("peer-observer site %s failed: %s", site, exc)
            report.status, report.detail, sightings = "failed", str(exc), []
        results.append((report, sightings))
    return results
