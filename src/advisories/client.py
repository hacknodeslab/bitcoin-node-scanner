"""HTTP access to bitcoincore.org security advisories, with an on-disk page cache.

The index page is fetched on every refresh (it is the list of advisories; the
RSS feed only carries the latest few). Advisory pages are immutable once
published, so each one is downloaded once and then served from
``ADVISORIES_CACHE_DIR``. Only public pages are requested; nothing about
scanned nodes is sent anywhere.
"""
import logging
import os
import re
import tempfile
import time
from typing import List, Optional, Tuple

import requests

logger = logging.getLogger(__name__)

BASE_URL = "https://bitcoincore.org"
INDEX_PATH = "/en/security-advisories/"
USER_AGENT = "bitcoin-node-scanner (HackNodes passive recon)"
TIMEOUT = 30
RETRIES = 3

_SAFE_NAME_RE = re.compile(r"[^A-Za-z0-9_.-]")


# UTF-8 bytes that were read as ISO-8859-1: "â\x80\x99" for ’, "Â\xa0" for a
# no-break space. Pages cached before the decoding fix look like this.
_MOJIBAKE_MARKERS = ("\u00e2\u0080", "\u00c2\u00a0", "\u00c3")


def repair_mojibake(text: str) -> str:
    """Undo a UTF-8-read-as-Latin-1 decode; return text unchanged otherwise."""
    if not any(m in text for m in _MOJIBAKE_MARKERS):
        return text
    try:
        return text.encode("latin-1").decode("utf-8")
    except (UnicodeEncodeError, UnicodeDecodeError):
        return text  # not (purely) mojibake: leave it alone


class AdvisoryFetchError(Exception):
    """bitcoincore.org could not be reached or answered with an error."""


def cache_dir_from_env() -> str:
    return os.getenv("ADVISORIES_CACHE_DIR", ".advisories_cache")


class AdvisoryClient:
    def __init__(
        self,
        base_url: str = BASE_URL,
        cache_dir: Optional[str] = None,
        session: Optional[requests.Session] = None,
        delay: float = 0.5,
    ):
        self._base = base_url.rstrip("/")
        self._cache_dir = cache_dir or cache_dir_from_env()
        self._http = session or requests.Session()
        self._delay = delay

    def _get(self, path: str) -> str:
        url = f"{self._base}{path}"
        last: Optional[Exception] = None
        for attempt in range(RETRIES):
            try:
                resp = self._http.get(url, headers={"User-Agent": USER_AGENT}, timeout=TIMEOUT)
            except requests.RequestException as exc:
                last = exc
            else:
                if resp.status_code == 200:
                    # bitcoincore.org serves UTF-8 without a charset in
                    # Content-Type, so requests would guess ISO-8859-1.
                    return resp.content.decode("utf-8", errors="replace")
                last = AdvisoryFetchError(f"HTTP {resp.status_code} for {path}")
                if resp.status_code < 500:
                    break
            if attempt + 1 < RETRIES:
                time.sleep(2 ** attempt)
        raise AdvisoryFetchError(f"could not fetch {path}: {last}")

    def fetch_index(self) -> str:
        return self._get(INDEX_PATH)

    def _cache_path(self, path: str) -> str:
        name = _SAFE_NAME_RE.sub("_", path.strip("/")) + ".html"
        return os.path.join(self._cache_dir, name)

    def fetch_page(self, path: str) -> str:
        """Advisory page HTML, from the cache when present."""
        cached = self._cache_path(path)
        try:
            with open(cached, encoding="utf-8") as fh:
                text = fh.read()
            if text.strip():
                return repair_mojibake(text)
        except OSError:
            pass
        text = self._get(path)
        os.makedirs(self._cache_dir, exist_ok=True)
        # A unique temp file per write: concurrent refreshes sharing the cache
        # never clobber each other's partial writes; os.replace is atomic.
        fd, tmp = tempfile.mkstemp(dir=self._cache_dir, suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(text)
            os.replace(tmp, cached)
        except BaseException:
            if os.path.exists(tmp):
                os.unlink(tmp)
            raise
        if self._delay:
            time.sleep(self._delay)
        return text

    def fetch_pages(self, paths: List[str]) -> List[Tuple[str, str]]:
        """(path, html) for each page that could be obtained; failures are logged."""
        out = []
        for path in paths:
            try:
                out.append((path, self.fetch_page(path)))
            except (AdvisoryFetchError, OSError) as exc:
                logger.warning("advisories: skipping %s: %s", path, exc)
        return out
