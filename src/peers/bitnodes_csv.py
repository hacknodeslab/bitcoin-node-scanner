"""bitnod.es daily CSV → fresh peer sightings.

bitnod.es publishes ``/csv/bitcoin_nodes_YYYY-MM-DD.csv`` (no index; ``/csv/``
is 403). Columns: export_date, ip_address, port, country, isp, services,
protocol_version, user_agent, block_height. ``export_date`` is a date with no
time, so a row's ``seen_at`` is that date at 00:00 UTC — the conservative
choice: some fresh rows drop out, no stale row gets in. The file accumulates
rows months old; the freshness window does the filtering.

``country`` and ``isp`` are ignored: nodes keep Shodan geo and MaxMind geo
apart, and a third geo source would blur that. The raw file is cached under
``<INPUT_DIR>/peers/bitnodes/`` for 7 days and never redistributed (the site
states no licence; it credits the ayeowch/bitnodes crawler).
"""
from __future__ import annotations

import csv
import io
import logging
import os
import time
from datetime import date, datetime, timedelta
from pathlib import Path
from typing import Any, Callable, List, Optional

import requests

from ..safe_paths import input_root, safe_input_write
from .sightings import Sighting, SightingCollector, SourceReport, fresh_cutoff, utcnow

logger = logging.getLogger(__name__)

SOURCE_NAME = "bitnodes"
DEFAULT_URL = "https://bitnod.es/csv/bitcoin_nodes_{date}.csv"
USER_AGENT = "bitcoin-node-scanner (HackNodes passive recon)"
REQUIRED = ("export_date", "ip_address", "port")
CACHE_DAYS = 7


class FetchError(RuntimeError):
    """The CSV could not be retrieved."""


class SchemaMismatch(RuntimeError):
    """The CSV lacks a required column."""


def enabled() -> bool:
    return os.getenv("BITNODES_CSV_ENABLED", "true").strip().lower() not in ("0", "false", "no", "off")


def cache_dir() -> Path:
    return input_root() / "peers" / "bitnodes"


def _get(url: str, http: Any, sleep: Callable[[float], None], attempts: int = 3,
         timeout: float = 60) -> Optional[str]:
    """Body on 200, ``None`` on 404, ``FetchError`` otherwise."""
    last = "unknown error"
    for attempt in range(attempts):
        try:
            resp = http.get(url, timeout=timeout, headers={"User-Agent": USER_AGENT})
        except requests.RequestException as exc:
            last = f"network error: {exc}"
        else:
            if resp.status_code == 200:
                return resp.text
            if resp.status_code == 404:
                return None
            last = f"HTTP {resp.status_code}"
            if resp.status_code < 500:
                break
        if attempt < attempts - 1:
            sleep(2 ** attempt)
    raise FetchError(f"GET {url} failed: {last}")


def fetch_csv(today: date, http: Any = requests, sleep: Callable[[float], None] = time.sleep,
              url_template: Optional[str] = None) -> tuple:
    """``(date_used, text)`` — today's file, or yesterday's when today's is 404.
    A date already cached is never downloaded again."""
    template = url_template or os.getenv("BITNODES_CSV_URL", DEFAULT_URL)
    cdir = cache_dir()
    safe_input_write(str(cdir / "probe.csv"))
    cdir.mkdir(parents=True, exist_ok=True)
    for day in (today, today - timedelta(days=1)):
        cached = cdir / f"{day.isoformat()}.csv"
        if cached.is_file() and cached.stat().st_size > 0:
            return day, cached.read_text(encoding="utf-8", errors="replace")
        text = _get(template.format(date=day.isoformat()), http, sleep)
        if text is None:
            continue
        tmp = cached.with_name(f".{cached.name}.tmp")
        tmp.write_text(text, encoding="utf-8")
        os.replace(tmp, cached)
        return day, text
    raise FetchError(f"no bitnod.es CSV for {today} or the day before")


def prune_cache(today: date) -> int:
    removed = 0
    for f in cache_dir().glob("*.csv"):
        try:
            day = date.fromisoformat(f.stem)
        except ValueError:
            continue
        if (today - day).days > CACHE_DAYS:
            f.unlink(missing_ok=True)
            removed += 1
    return removed


def _int(value) -> Optional[int]:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def parse(text: str, collector: SightingCollector) -> None:
    reader = csv.DictReader(io.StringIO(text))
    missing = [c for c in REQUIRED if c not in (reader.fieldnames or [])]
    if missing:
        raise SchemaMismatch(f"bitnod.es CSV lacks {', '.join(missing)}")
    for row in reader:
        try:
            day = date.fromisoformat((row.get("export_date") or "").strip())
        except ValueError:
            collector.report.rejected["bad_date"] += 1
            continue
        seen_at = datetime(day.year, day.month, day.day)
        services = (row.get("services") or "").strip() or None
        collector.add(
            row.get("ip_address") or "", row.get("port"), seen_at,
            user_agent=(row.get("user_agent") or "").strip() or None,
            protocol_version=_int(row.get("protocol_version")),
            services=services,
            height=_int(row.get("block_height")),
        )


def collect_sightings(report: SourceReport, now: Optional[datetime] = None,
                      hours: Optional[int] = None, http: Any = requests,
                      sleep: Callable[[float], None] = time.sleep) -> List[Sighting]:
    now = now or utcnow()
    day, text = fetch_csv(now.date(), http=http, sleep=sleep)
    collector = SightingCollector(SOURCE_NAME, fresh_cutoff(now, hours), report)
    parse(text, collector)
    prune_cache(now.date())
    report.detail = f"file {day.isoformat()}"
    return collector.sightings()
