"""NVD vulnerability service — cache logic and database interaction."""
import json
import logging
import os
from datetime import datetime, timedelta, timezone
from typing import List, Optional

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..db.models import CVEEntry as CVEEntryModel
from ..advisories.client import AdvisoryFetchError
from ..advisories.service import refresh_advisories
from .client import NVDClient
from .models import CVEEntry, NVDAPIError

logger = logging.getLogger(__name__)

_DEFAULT_TTL_HOURS = 24


class NVDService:
    """Manages fetching and caching of Bitcoin CVE data from NVD."""

    def __init__(self, session: Session):
        self._session = session
        ttl_hours = int(os.getenv("NVD_CACHE_TTL_HOURS", str(_DEFAULT_TTL_HOURS)))
        self._ttl = timedelta(hours=ttl_hours)

    def get_vulnerabilities(self) -> List[CVEEntryModel]:
        """
        Return Bitcoin CVE entries from the database cache.

        If the cache is empty or stale (older than TTL), a fresh fetch from
        the NVD API is performed first.

        Returns a list of CVEEntryModel objects sorted by cvss_score DESC
        (NULLs last).

        Raises NVDAPIError if the upstream is unreachable and the cache is empty.
        """
        if self._is_cache_stale():
            logger.info("NVD cache is empty or stale — fetching fresh data")
            self._refresh()

        return self._fetch_sorted()

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _is_cache_stale(self) -> bool:
        """Return True if the cache is empty or the most recent fetch is past TTL."""
        result = self._session.execute(
            select(CVEEntryModel.fetched_at)
            .order_by(CVEEntryModel.fetched_at.desc())
            .limit(1)
        ).scalar_one_or_none()

        if result is None:
            return True  # cache is empty

        # Make both datetimes naive UTC for comparison
        last_fetched: datetime = result
        if last_fetched.tzinfo is not None:
            last_fetched = last_fetched.astimezone(timezone.utc).replace(tzinfo=None)

        return datetime.now(timezone.utc).replace(tzinfo=None) - last_fetched > self._ttl

    def _upsert_entry(self, values: dict) -> None:
        """Insert-or-update one catalog row, atomically on the target dialect.

        Two overlapping refreshes can both miss a new `cve_id` on SELECT;
        `ON CONFLICT DO UPDATE` makes the second one update instead of
        raising an IntegrityError. `session.merge()` (the previous fix) is
        dialect-agnostic but not atomic against that race — see
        docs/state-machines.md §4.
        """
        dialect = self._session.get_bind().dialect.name
        if dialect == "postgresql":
            from sqlalchemy.dialects.postgresql import insert as pg_insert

            stmt = pg_insert(CVEEntryModel).values(**values)
            set_ = {k: getattr(stmt.excluded, k) for k in values if k != "cve_id"}
            self._session.execute(
                stmt.on_conflict_do_update(index_elements=["cve_id"], set_=set_)
            )
            return
        if dialect == "sqlite":
            from sqlalchemy.dialects.sqlite import insert as sqlite_insert

            stmt = sqlite_insert(CVEEntryModel).values(**values)
            set_ = {k: getattr(stmt.excluded, k) for k in values if k != "cve_id"}
            self._session.execute(
                stmt.on_conflict_do_update(index_elements=["cve_id"], set_=set_)
            )
            return
        # Unknown dialect: merge fallback (select-then-write, not atomic).
        self._session.merge(CVEEntryModel(**values))

    def _refresh(self) -> None:
        """Fetch fresh CVE data from NVD and upsert into the database."""
        client = NVDClient()
        entries: List[CVEEntry] = client.fetch_bitcoin_cves()

        # Snapshot existing affected_versions hashes so we can detect changes,
        # and each row's source: rows already merged with a Bitcoin Core
        # advisory keep the advisory's affected versions and severity.
        previous = {}
        advisory_backed = set()
        for cve_id, affected, source in self._session.execute(
            select(CVEEntryModel.cve_id, CVEEntryModel.affected_versions, CVEEntryModel.source)
        ).all():
            previous[cve_id] = affected
            if source in ("bitcoincore", "both"):
                advisory_backed.add(cve_id)

        now = datetime.now(timezone.utc).replace(tzinfo=None)
        stored = 0
        changed_cves = 0
        for entry in entries:
            if not entry.affected_versions:
                # Defensive: client should already have skipped non-Bitcoin-Core CVEs
                continue
            new_affected_json = json.dumps(entry.affected_versions)
            values = {
                "cve_id": entry.cve_id,
                "published": entry.published,
                "last_modified": entry.last_modified,
                "severity": entry.severity,
                "cvss_score": entry.cvss_score,
                "description": entry.description,
                "affected_versions": new_affected_json,
                "fetched_at": now,
                "source": "nvd",
            }
            if entry.cve_id in advisory_backed:
                # NVD contributes CVSS/description only; ranges and severity
                # stay those of the Bitcoin Core advisory.
                del values["affected_versions"], values["severity"]
                values["source"] = "both"
            else:
                prev_affected = previous.get(entry.cve_id)
                if prev_affected is None or prev_affected != new_affected_json:
                    changed_cves += 1

            self._upsert_entry(values)
            stored += 1

        self._session.commit()
        logger.info("NVD cache refreshed: %d entries stored, %d new/changed", stored, changed_cves)

        # Bitcoin Core's own advisories are the primary source for Core: merge
        # them on top. Their failure must never fail the NVD refresh.
        try:
            changed_cves += refresh_advisories(self._session)
        except (AdvisoryFetchError, OSError, ValueError) as exc:
            self._session.rollback()
            logger.warning("Bitcoin Core advisories not refreshed: %s", exc)

        if changed_cves and os.getenv("NVD_AUTO_RELINK", "true").lower() in {"1", "true", "yes"}:
            self._relink_all_nodes()

    def _relink_all_nodes(self) -> None:
        """Rebuild node_vulnerabilities for every node using the refreshed catalog."""
        from ..db.models import Node
        from ..db.repositories import VulnerabilityRepository
        from .matcher import CVEMatcher

        entries = list(self._session.scalars(select(CVEEntryModel)).all())
        matcher = CVEMatcher(entries)
        vuln_repo = VulnerabilityRepository(self._session)

        added = resolved = is_vuln_changed = 0
        nodes = list(self._session.scalars(select(Node)).all())
        for node in nodes:
            expected = matcher.matches_for_node(node.user_agent, node.banner)
            a, r = vuln_repo.sync_node_links(node, expected)
            added += a
            resolved += r
            desired = bool(expected)
            if node.is_vulnerable != desired:
                node.is_vulnerable = desired
                is_vuln_changed += 1
        self._session.commit()
        logger.info(
            "Auto-relink complete: %d nodes processed, %d links added, %d resolved, %d is_vulnerable updated",
            len(nodes), added, resolved, is_vuln_changed,
        )

    def _fetch_sorted(self) -> List[CVEEntryModel]:
        """Return all cached CVE entries sorted by cvss_score DESC, NULLs last."""
        stmt = (
            select(CVEEntryModel)
            .order_by(
                CVEEntryModel.cvss_score.is_(None),   # NULLs last
                CVEEntryModel.cvss_score.desc(),
            )
        )
        return list(self._session.execute(stmt).scalars().all())
