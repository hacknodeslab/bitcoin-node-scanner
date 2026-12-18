"""Merge Bitcoin Core security advisories into the ``cve_entries`` catalog.

Advisories are the primary source for Bitcoin Core: when a CVE exists in both
NVD and an advisory, the advisory's affected versions and severity win and
NVD keeps contributing CVSS and the description (``source = 'both'``).
Advisories without a CVE get a stable synthetic id ``BCADV-YYYYMMDD-<hash>``.
"""
import hashlib
import json
import logging
import os
from datetime import date, datetime, timezone
from typing import Dict, Iterable, List, Optional

from sqlalchemy.orm import Session

from ..db.models import CVEEntry as CVEEntryModel
from ..db.repositories.vulnerability_repository import upsert_cve_entry
from .client import BASE_URL, AdvisoryClient, AdvisoryFetchError
from .parser import Advisory, advisory_paths, parse_advisory

logger = logging.getLogger(__name__)

_OVERRIDES_PATH = os.path.join(
    os.path.dirname(__file__), "..", "..", "config", "advisory_overrides.json"
)


def load_overrides(path: str = _OVERRIDES_PATH) -> Dict[str, dict]:
    """Manual corrections keyed by advisory path (``/en/YYYY/MM/DD/slug/``)."""
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError) as exc:
        logger.warning("advisories: overrides not loaded (%s)", exc)
        return {}
    overrides = data.get("overrides", {}) if isinstance(data, dict) else {}
    return overrides if isinstance(overrides, dict) else {}


def apply_overrides(advisories: Iterable[Advisory], overrides: Dict[str, dict]) -> List[Advisory]:
    out = []
    for adv in advisories:
        fix = overrides.get(adv.url) or {}
        if "affected_versions" in fix:
            adv.affected_versions = list(fix["affected_versions"])
        if "severity" in fix:
            adv.severity = str(fix["severity"]).upper()
        if "cve_id" in fix:
            adv.cve_id = fix["cve_id"]
        if "fix_released" in fix:
            try:
                adv.fix_released = date.fromisoformat(str(fix["fix_released"])) if fix["fix_released"] else None
            except ValueError:
                logger.warning("advisories: bad fix_released override for %s", adv.url)
        out.append(adv)
    return out


def synthetic_id(adv: Advisory) -> str:
    """Stable id for an advisory without CVE: its date plus a hash of its
    page path (``BCADV-YYYYMMDD-xxxxx``, 20 chars). Derived from the page
    itself, so a skipped or newly listed page never renumbers another."""
    # A stable fingerprint of a public URL, not a security control.
    digest = hashlib.sha1(adv.url.encode("utf-8"), usedforsecurity=False).hexdigest()[:5]
    return f"BCADV-{adv.published.strftime('%Y%m%d')}-{digest}"


def assign_ids(advisories: Iterable[Advisory]) -> Dict[str, Advisory]:
    """catalog id -> advisory. Newest page wins for a CVE disclosed twice."""
    by_id: Dict[str, Advisory] = {}
    for adv in sorted(advisories, key=lambda a: (a.published, a.url)):
        by_id[adv.cve_id or synthetic_id(adv)] = adv  # later (newer) overwrites earlier
    return by_id


def collect_advisories(client: AdvisoryClient) -> List[Advisory]:
    index = client.fetch_index()
    listed = advisory_paths(index)
    published = dict(listed)
    pages = client.fetch_pages([p for p, _ in listed])
    return [parse_advisory(html, path, published[path]) for path, html in pages]


def merge_into_catalog(session: Session, advisories: Dict[str, Advisory]) -> int:
    """Upsert advisory facts into cve_entries. Returns rows whose ranges changed."""
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    changed = 0
    for cve_id, adv in advisories.items():
        affected = json.dumps(adv.affected_versions)
        url = f"{BASE_URL}{adv.url}"
        row = session.get(CVEEntryModel, cve_id)
        if row is None:
            # Atomic insert: a concurrent refresh may create the same id.
            upsert_cve_entry(session, {
                "cve_id": cve_id,
                "published": datetime(adv.published.year, adv.published.month, adv.published.day),
                "severity": adv.severity,
                "description": adv.description,
                "affected_versions": affected,
                "fetched_at": now,
                "source": "bitcoincore",
                "advisory_url": url,
                "fix_released": adv.fix_released,
            })
            changed += 1
            continue
        if row.affected_versions != affected:
            changed += 1
        row.affected_versions = affected
        if adv.severity != "UNKNOWN":
            row.severity = adv.severity
        row.advisory_url = url
        row.fix_released = adv.fix_released
        # The advisory's disclosure date wins on update too, not just on
        # insert: it drives the exposure series' "disclosure" marker.
        row.published = datetime(adv.published.year, adv.published.month, adv.published.day)
        advisory_only = row.source == "bitcoincore"
        row.source = "bitcoincore" if advisory_only else "both"
        # The advisory is the only description source for advisory-only rows,
        # so it is rewritten each time (repairs text stored before the UTF-8
        # decoding fix). Rows NVD also covers keep NVD's description.
        if advisory_only or not row.description:
            row.description = adv.description
        row.fetched_at = now
    session.commit()
    return changed


def refresh_advisories(session: Session, client: Optional[AdvisoryClient] = None) -> int:
    """Fetch, parse and merge advisories. Returns rows whose ranges changed.

    Raises AdvisoryFetchError when the index cannot be fetched; callers that
    must not fail (the NVD refresh) catch it.
    """
    client = client or AdvisoryClient()
    advisories = apply_overrides(collect_advisories(client), load_overrides())
    by_id = assign_ids(advisories)
    changed = merge_into_catalog(session, by_id)
    logger.info("Bitcoin Core advisories merged: %d entries, %d new/changed", len(by_id), changed)
    return changed


__all__ = ["refresh_advisories", "AdvisoryFetchError"]
