"""Repository for AddrGossipObservation fleet metrics (openspec addr-gossip-export).

Aggregates only: distinct-address counts over a sliding window, never
per-address data. Networks are derived from the address itself (same rule as
the migration 011 backfill): .onion → onion, .i2p → i2p, ':' → ipv6, else ipv4.
"""
from datetime import datetime, timedelta, timezone
from typing import Dict, List, Optional

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..models import AddrGossipObservation

CJDNS_PREFIX = "fc"


def network_of(address: str) -> str:
    """ipv4|ipv6|onion|i2p|cjdns from the gossiped address (nodes convention)."""
    lowered = address.lower()
    if lowered.endswith(".onion"):
        return "onion"
    if lowered.endswith(".i2p"):
        return "i2p"
    if lowered.startswith(CJDNS_PREFIX) and ":" in lowered:
        return "cjdns"
    return "ipv6" if ":" in address else "ipv4"


def window_cutoff(days: int, now: Optional[datetime] = None) -> datetime:
    """Naive-UTC cutoff for the sliding metrics window (anchor for backfills)."""
    anchor = now or datetime.now(timezone.utc).replace(tzinfo=None)
    return anchor - timedelta(days=days)


def fleet_counts(session: Session, cutoff: datetime,
                 ports: Dict[int, str]) -> List[Dict]:
    """7-day distinct-address counts per configured fleet port, with network split."""
    fleets: List[Dict] = []
    for port, label in sorted(ports.items()):
        addresses = {
            row[0]
            for row in session.execute(
                select(AddrGossipObservation.address)
                .where(AddrGossipObservation.port == port,
                       AddrGossipObservation.last_seen >= cutoff)
            )
        }
        by_network: Dict[str, int] = {}
        for address in addresses:
            network = network_of(address)
            by_network[network] = by_network.get(network, 0) + 1
        fleets.append({
            "port": port,
            "label": label,
            "distinct_addresses": len(addresses),
            "by_network": dict(sorted(by_network.items())),
        })
    return fleets


def services_histogram(session: Session, cutoff: datetime) -> Dict[str, int]:
    """Distinct addresses per services flag over the window ('none' when empty)."""
    rows = session.execute(
        select(AddrGossipObservation.services,
               func.count(func.distinct(AddrGossipObservation.address)))
        .where(AddrGossipObservation.last_seen >= cutoff)
        .group_by(AddrGossipObservation.services)
    ).all()
    histogram: Dict[str, int] = {}
    for services, count in rows:
        key = services or "none"
        histogram[key] = histogram.get(key, 0) + count
    return dict(sorted(histogram.items(), key=lambda kv: kv[1], reverse=True))


def last_import(session: Session) -> Optional[datetime]:
    """Newest last_seen across all observations (proxy for last successful import)."""
    return session.execute(
        select(func.max(AddrGossipObservation.last_seen))
    ).scalar()


def fleets_summary(session: Session, days: int,
                   ports: Dict[int, str],
                   now: Optional[datetime] = None) -> Dict:
    """Full aggregate payload for the fleets endpoint and the daily snapshot."""
    cutoff = window_cutoff(days, now)
    return {
        "window_days": days,
        "fleets": fleet_counts(session, cutoff, ports),
        "services_histogram": services_histogram(session, cutoff),
        "last_import": last_import(session),
    }
