"""Knots-specific fixes for Bitcoin Core advisories (issue #134).

Knots is a Core fork judged on its base version (``/Satoshi:29.2.0/Knots:…``
→ 29.2.0). For some advisories Knots shipped the fix in a release whose base
version Core still lists as affected; ``config/knots_fixes.json`` records those
with a citation. A Knots node is fixed when ``(base version, build)`` is at or
after the listed ``fixed_from``. Pure and stdlib-only.
"""
import json
import logging
import re
from functools import lru_cache
from pathlib import Path
from typing import Dict, Optional, Tuple

logger = logging.getLogger(__name__)

FIXES_PATH = Path(__file__).resolve().parent.parent / "config" / "knots_fixes.json"
_FIXED_FROM_RE = re.compile(r"^(\d{1,4}(?:\.\d{1,4}){1,3})/(\d{8})$")

Key = Tuple[Tuple[int, ...], str]


def _version_tuple(version: str) -> Tuple[int, ...]:
    """Four components, zero-padded: 29.2, 29.2.0 and 29.2.0.0 compare equal,
    so equivalent bases go on to compare their builds."""
    parts = [int(p) for p in version.split(".")]
    if len(parts) > 4:
        raise ValueError(version)
    return tuple(parts + [0] * (4 - len(parts)))


def build_key(base: str, build: str) -> Optional[Key]:
    """Comparable (base version, build); None if malformed."""
    try:
        return _version_tuple(base), str(build)[:8]
    except ValueError:
        return None


@lru_cache(maxsize=4)
def load_fixes(path: Optional[str] = None) -> Dict[str, Key]:
    """{CVE id (upper): fixed_from key}. A malformed file or entry is logged
    and skipped: it must never stop CVE matching."""
    try:
        data = json.loads(Path(path or FIXES_PATH).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        logger.warning("knots fixes not loaded: %s", exc)
        return {}
    fixes = data.get("fixes") if isinstance(data, dict) else None
    if not isinstance(fixes, dict):
        logger.warning("knots fixes not loaded: no 'fixes' object")
        return {}
    out: Dict[str, Key] = {}
    for cve_id, entry in fixes.items():
        m = _FIXED_FROM_RE.match(str(entry.get("fixed_from", ""))) if isinstance(entry, dict) else None
        key = build_key(m.group(1), m.group(2)) if m else None
        if key is None or not str(entry.get("source", "")).strip():
            logger.warning("knots fixes: skipping malformed entry %s", cve_id)
            continue
        out[str(cve_id).upper()] = key
    return out


def knots_fixed(cve_id: str, base: str, build: str, fixes: Optional[Dict[str, Key]] = None) -> bool:
    """True when this Knots build already carries the fix for ``cve_id``."""
    fixes = load_fixes() if fixes is None else fixes
    fixed_from = fixes.get(cve_id.upper())
    key = build_key(base, build)
    return fixed_from is not None and key is not None and key >= fixed_from
