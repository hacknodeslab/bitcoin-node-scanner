"""Fetch the online Nostr relay list from the nostr.watch API v2.

    python -m src.nostr.fetch_relays

POSTs an empty JSON body to ``https://api.nostr.watch/v2/relays/online`` (the
v1 endpoint is deprecated and returns 502), validates the payload shape,
deduplicates, and atomically rewrites ``data/relays.txt`` via the
``safe_input_write_atomic`` helper. Any failure — network, non-200 (including
the documented 402/429), oversized or malformed payload — raises before the
previous list is touched, so the ingestion stage can fall back to yesterday's
list.
"""
from __future__ import annotations

import json
import sys
import urllib.error
import urllib.parse
import urllib.request
from typing import List

from ..safe_paths import input_root, safe_input_write_atomic

API_URL = "https://api.nostr.watch/v2/relays/online"
TIMEOUT_SECONDS = 60
# The real payload is ~70 KB; the cap only stops a broken or hostile endpoint
# from exhausting the host's memory.
MAX_RESPONSE_BYTES = 10 * 1024 * 1024


def default_list_path() -> str:
    return str(input_root() / "relays.txt")


class FetchError(RuntimeError):
    """The relay list could not be fetched or failed validation."""


def _read_capped(resp, max_bytes: int) -> bytes:
    body = resp.read(max_bytes + 1)
    if len(body) > max_bytes:
        raise FetchError(f"response exceeds {max_bytes} bytes")
    return body


def _validate(payload: object) -> List[str]:
    if not isinstance(payload, dict):
        raise FetchError("payload is not a JSON object")
    relays = payload.get("relays")
    if not isinstance(relays, list) or not relays:
        raise FetchError("payload has no non-empty 'relays' array")
    if not all(isinstance(r, str) and r.strip() for r in relays):
        raise FetchError("'relays' contains non-string or empty entries")
    return [r.strip() for r in relays]


def fetch_online_relays(
    url: str = API_URL,
    timeout: float = TIMEOUT_SECONDS,
    max_bytes: int = MAX_RESPONSE_BYTES,
) -> List[str]:
    """Fetch, validate and deduplicate the online relay list."""
    if urllib.parse.urlparse(url).scheme != "https":
        raise FetchError(f"refusing non-https URL: {url}")
    req = urllib.request.Request(
        url, data=b"{}", headers={"Content-Type": "application/json"}, method="POST"
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # nosec B310 - scheme restricted to https above
            if resp.status != 200:
                raise FetchError(f"HTTP {resp.status} from {url}")
            body = _read_capped(resp, max_bytes)
    except urllib.error.HTTPError as exc:
        raise FetchError(f"HTTP {exc.code} from {url}") from exc
    except OSError as exc:
        raise FetchError(f"failed to reach {url}: {exc}") from exc
    try:
        payload = json.loads(body)
    except json.JSONDecodeError as exc:
        raise FetchError(f"response is not valid JSON: {exc}") from exc
    return sorted(set(_validate(payload)))


def write_relay_list(relays: List[str], path: str | None = None) -> str:
    """Atomically rewrite the relay list, one URL per line. Returns the path."""
    target = path or default_list_path()
    with safe_input_write_atomic(target) as tmp:
        tmp.write_text("\n".join(relays) + "\n", encoding="utf-8")
    return target


def main() -> int:
    relays = fetch_online_relays()
    out = write_relay_list(relays)
    print(f"{len(relays)} relays fetched -> {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
