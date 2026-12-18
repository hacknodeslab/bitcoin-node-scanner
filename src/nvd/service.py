"""NVD vulnerability service — cache logic and database interaction."""
import json
import logging
import os
import threading
import time
import weakref
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Dict, List, Optional

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..db.models import CVEEntry as CVEEntryModel
from ..advisories.service import refresh_advisories
from ..db.repositories.vulnerability_repository import upsert_cve_entry
from .client import NVDClient
from .models import CVEEntry, NVDAPIError

logger = logging.getLogger(__name__)

_DEFAULT_TTL_HOURS = 24
_DEFAULT_FAILURE_COOLDOWN_SECONDS = 60.0


@dataclass
class _RefreshState:
    """Per-database single-flight lock and refresh cooldown state."""

    lock: threading.Lock = field(default_factory=threading.Lock)
    last_failure_at: Optional[float] = None
    last_failure_status: Optional[int] = None
    last_failure_message: Optional[str] = None
    last_empty_refresh_at: Optional[float] = None

    def in_failure_cooldown(self, cooldown_seconds: float, now: Optional[float] = None) -> bool:
        if cooldown_seconds <= 0 or self.last_failure_at is None:
            return False
        current = time.monotonic() if now is None else now
        return (current - self.last_failure_at) < cooldown_seconds

    def in_empty_refresh_cooldown(self, cooldown_seconds: float, now: Optional[float] = None) -> bool:
        if cooldown_seconds <= 0 or self.last_empty_refresh_at is None:
            return False
        current = time.monotonic() if now is None else now
        return (current - self.last_empty_refresh_at) < cooldown_seconds

    def record_failure(self, exc: NVDAPIError) -> None:
        self.last_failure_at = time.monotonic()
        self.last_failure_status = exc.status_code
        self.last_failure_message = str(exc)

    def clear_failure(self) -> None:
        self.last_failure_at = None
        self.last_failure_status = None
        self.last_failure_message = None


_STATES_GUARD = threading.Lock()
_URL_REFRESH_STATES: Dict[str, _RefreshState] = {}
_MEMORY_REFRESH_STATES: "weakref.WeakKeyDictionary[object, _RefreshState]" = weakref.WeakKeyDictionary()


def _get_refresh_state(session: Session) -> _RefreshState:
    """Return the shared single-flight refresh state for ``session``'s database."""
    bind = session.get_bind()
    engine = getattr(bind, "engine", bind)
    url = str(getattr(engine, "url", "")) if engine is not None else ""
    with _STATES_GUARD:
        if engine is not None and url in ("sqlite://", "sqlite:///:memory:"):
            state = _MEMORY_REFRESH_STATES.get(engine)
            if state is None:
                state = _RefreshState()
                _MEMORY_REFRESH_STATES[engine] = state
            return state
        key = url or "default"
        state = _URL_REFRESH_STATES.get(key)
        if state is None:
            state = _RefreshState()
            _URL_REFRESH_STATES[key] = state
        return state


def _reset_refresh_states() -> None:
    """Clear all in-process refresh lock/cooldown states (intended for tests)."""
    with _STATES_GUARD:
        _URL_REFRESH_STATES.clear()
        _MEMORY_REFRESH_STATES.clear()


class NVDService:
    """Manages fetching and caching of Bitcoin CVE data from NVD."""

    def __init__(self, session: Session, ttl_hours: Optional[float] = None):
        """``ttl_hours`` overrides ``NVD_CACHE_TTL_HOURS`` (the daily ingestion
        passes a shorter age so a run a few minutes "early" still refreshes)."""
        self._session = session
        if ttl_hours is None:
            ttl_hours = int(os.getenv("NVD_CACHE_TTL_HOURS", str(_DEFAULT_TTL_HOURS)))
        self._ttl = timedelta(hours=ttl_hours)
        cooldown_raw = os.getenv(
            "NVD_REFRESH_FAILURE_COOLDOWN_SECONDS",
            str(_DEFAULT_FAILURE_COOLDOWN_SECONDS),
        )
        self._failure_cooldown = max(0.0, float(cooldown_raw))

    def get_vulnerabilities(self, *, allow_refresh: bool = True) -> List[CVEEntryModel]:
        """
        Return Bitcoin CVE entries from the database cache.

        When the cache is fresh, rows are returned immediately without locking.
        When the cache has stale rows:
        - If ``allow_refresh`` is False (e.g. HTTP reads), stale cached rows are
          returned immediately without blocking on upstream network I/O.
        - If ``allow_refresh`` is True, a single-flight non-blocking lock guards
          the refresh; concurrent callers receive the existing stale rows while
          one caller refreshes in-place.
        When the cache is empty (cold start), callers serialize on the
        single-flight lock with double-checked staleness and a failure cooldown
        so upstream outages (429/503) do not trigger repeated refresh storms.

        Returns a list of CVEEntryModel objects sorted by cvss_score DESC
        (NULLs last).

        Raises NVDAPIError if the upstream is unreachable and the cache is empty.
        """
        last_fetched = self._latest_fetched_at()
        if last_fetched is not None and not self._is_timestamp_stale(last_fetched):
            return self._fetch_sorted()

        state = _get_refresh_state(self._session)

        # Stale cache with existing rows: prefer serving stale data over blocking.
        if last_fetched is not None:
            if not allow_refresh:
                return self._fetch_sorted()

            if not state.lock.acquire(blocking=False):
                logger.debug("NVD refresh already in progress — serving stale cache")
                return self._fetch_sorted()

            try:
                if self._is_cache_stale():
                    if state.in_failure_cooldown(self._failure_cooldown):
                        logger.debug("NVD refresh in failure cooldown — serving stale cache")
                    else:
                        logger.info("NVD cache is stale — fetching fresh data")
                        try:
                            self._refresh()
                        except NVDAPIError as exc:
                            state.record_failure(exc)
                            logger.warning(
                                "NVD refresh failed (%s) — serving stale cache", exc
                            )
                        else:
                            state.clear_failure()
                            state.last_empty_refresh_at = None
            finally:
                state.lock.release()

            return self._fetch_sorted()

        # Empty cache (cold start): serialize behind the single-flight lock so
        # concurrent requests wait for at most one upstream fetch.
        with state.lock:
            latest = self._latest_fetched_at()
            if latest is not None and (not allow_refresh or not self._is_timestamp_stale(latest)):
                return self._fetch_sorted()

            if latest is None and state.in_empty_refresh_cooldown(self._failure_cooldown):
                return self._fetch_sorted()

            if state.in_failure_cooldown(self._failure_cooldown):
                if latest is not None:
                    return self._fetch_sorted()
                raise NVDAPIError(
                    state.last_failure_message or "NVD API temporarily unavailable",
                    status_code=state.last_failure_status or 503,
                )

            logger.info("NVD cache is empty — fetching fresh data")
            try:
                self._refresh()
            except NVDAPIError as exc:
                state.record_failure(exc)
                if latest is not None:
                    logger.warning("NVD refresh failed (%s) — serving stale cache", exc)
                    return self._fetch_sorted()
                raise
            else:
                state.clear_failure()
                if self._latest_fetched_at() is None:
                    state.last_empty_refresh_at = time.monotonic()
                else:
                    state.last_empty_refresh_at = None

        return self._fetch_sorted()

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _latest_fetched_at(self) -> Optional[datetime]:
        """Return the most recent ``fetched_at`` timestamp, or None if empty."""
        return self._session.execute(
            select(CVEEntryModel.fetched_at)
            .order_by(CVEEntryModel.fetched_at.desc())
            .limit(1)
        ).scalar_one_or_none()

    def _is_timestamp_stale(self, last_fetched: Optional[datetime]) -> bool:
        """Return True if ``last_fetched`` is missing or older than TTL."""
        if last_fetched is None:
            return True

        # Make both datetimes naive UTC for comparison
        if last_fetched.tzinfo is not None:
            last_fetched = last_fetched.astimezone(timezone.utc).replace(tzinfo=None)

        return datetime.now(timezone.utc).replace(tzinfo=None) - last_fetched > self._ttl

    def _is_cache_stale(self) -> bool:
        """Return True if the cache is empty or the most recent fetch is past TTL."""
        return self._is_timestamp_stale(self._latest_fetched_at())

    def _upsert_entry(self, values: dict) -> None:
        """Insert-or-update one catalog row, atomically (see ``upsert_cve_entry``)."""
        upsert_cve_entry(self._session, values)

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
                # NVD contributes CVSS, description and its severity; ranges
                # stay the advisory's. The advisory merge that runs right
                # after re-applies the advisory's severity when it states one,
                # so NVD keeps updating rows whose advisory has none.
                # `published` also stays the advisory's: it is the disclosure
                # date the exposure marker uses, and NVD's date differs.
                del values["affected_versions"]
                del values["published"]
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
        # them on top. Their failure (network, parse, a bad override, a DB
        # error) must never fail the NVD refresh, which is already committed.
        try:
            changed_cves += refresh_advisories(self._session)
        except Exception as exc:  # noqa: BLE001 - isolation boundary by design
            self._session.rollback()
            logger.warning("Bitcoin Core advisories not refreshed: %s", exc)

        if changed_cves and os.getenv("NVD_AUTO_RELINK", "true").lower() in {"1", "true", "yes"}:
            self._relink_all_nodes()

    def _relink_all_nodes(self) -> None:
        """Rebuild node_vulnerabilities for every node using the refreshed catalog."""
        from ..db.models import Node
        from ..db.repositories import VulnerabilityRepository
        from ..db.repositories.node_repository import update_derived_fields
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
                update_derived_fields(self._session, node.id, is_vulnerable=desired)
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
