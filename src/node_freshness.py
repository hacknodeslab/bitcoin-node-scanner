"""The one "is this node current?" rule (openspec dashboard-fresh-by-default).

A node is fresh at ``now`` when a peer source saw it answer a P2P handshake
within ``PEER_FRESH_HOURS`` (``last_reachable_at``) or a scan observed it
within ``STALE_THRESHOLD_DAYS`` (``last_seen``); stale otherwise. The scan
branch keeps Shodan-only nodes (exposed RPC, which no P2P crawler sees).

The SQL form lives in ``NodeRepository.fresh_condition``; this module only
holds the windows so the stats and nodes routers read them from one place.
"""
from __future__ import annotations

import os
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Tuple

from .peers.sightings import fresh_hours

DEFAULT_STALE_DAYS = 7


def stale_threshold_days() -> int:
    """``STALE_THRESHOLD_DAYS`` (default 7); invalid → default, minimum 1."""
    try:
        return max(1, int(os.getenv("STALE_THRESHOLD_DAYS", DEFAULT_STALE_DAYS)))
    except ValueError:
        return DEFAULT_STALE_DAYS


@dataclass(frozen=True)
class FreshRule:
    reachable_hours: int
    scanned_days: int

    def cutoffs(self, now: datetime) -> Tuple[datetime, datetime]:
        """(reachable cutoff, scanned cutoff) for naive-UTC ``now``."""
        return (now - timedelta(hours=self.reachable_hours),
                now - timedelta(days=self.scanned_days))


def fresh_rule() -> FreshRule:
    return FreshRule(reachable_hours=fresh_hours(), scanned_days=stale_threshold_days())
