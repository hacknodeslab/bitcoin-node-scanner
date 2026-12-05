"""
Retroactive MaxMind GeoIP enrichment over persisted nodes.

Shared by the CLI (`enrich-geo`) and the web background job
(`POST /api/v1/enrich-geo`) so the gap-filling precedence rules live in
exactly one place: Shodan-provided values win for fields Shodan supplies;
MaxMind-only fields (subdivision, coordinates, geo_country_*) are always set.
"""
from typing import TYPE_CHECKING, Callable, Dict, Optional

from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from .models import Node
from .repositories.node_repository import update_derived_fields

if TYPE_CHECKING:
    from ..geoip import GeoIPService

DEFAULT_BATCH_SIZE = 500


def enrich_nodes_geo(
    session: Session,
    geoip: "GeoIPService",
    batch_size: int = DEFAULT_BATCH_SIZE,
    progress: Optional[Callable[[int, int], None]] = None,
) -> Dict[str, int]:
    """
    Enrich every node in the database with MaxMind geo data.

    Args:
        session: Open database session; the caller commits.
        geoip: GeoIPService instance, already initialized and available.
        batch_size: Nodes per batch (flushed per batch).
        progress: Optional callback(processed, total) invoked after each batch.

    Returns:
        Counts: {"total", "updated", "skipped", "no_match"}.
    """
    total = session.query(Node).filter(
        or_(Node.network.in_(("ipv4", "ipv6")), Node.network.is_(None))
    ).count()
    updated = skipped = no_match = processed = 0

    # Keyset pagination on Node.id: an OFFSET cursor has no stable order
    # (no ORDER BY) and silently skips rows when a concurrent writer inserts
    # mid-run — see docs/state-machines.md §7.
    last_id = 0
    while True:
        batch = list(
            session.scalars(
                select(Node)
                .where(Node.id > last_id)
                # MaxMind only knows IPs: skip onion/i2p/cjdns (NULL = legacy IP row).
                .where(or_(Node.network.in_(("ipv4", "ipv6")), Node.network.is_(None)))
                .order_by(Node.id)
                .limit(batch_size)
            ).all()
        )
        if not batch:
            break
        last_id = batch[-1].id

        for node in batch:
            geo = geoip.lookup(node.ip)
            if geo is None:
                no_match += 1
                continue

            values = {}
            # Fill geo gaps (Shodan-provided values take precedence)
            for field in ("country_code", "country_name", "city", "asn", "asn_name"):
                if not getattr(node, field) and getattr(geo, field):
                    values[field] = getattr(geo, field)
            # Always use MaxMind for these (Shodan doesn't provide them)
            if geo.subdivision is not None:
                values["subdivision"] = geo.subdivision
            if geo.latitude is not None:
                values["latitude"] = geo.latitude
                values["longitude"] = geo.longitude
            # Always store MaxMind country separately (independent of Shodan)
            if geo.country_code is not None:
                values["geo_country_code"] = geo.country_code
                values["geo_country_name"] = geo.country_name

            if values:
                # Core UPDATE with last_seen pinned: geo is not a scan
                # observation, so it must not make a stale node look fresh.
                update_derived_fields(session, node.id, **values)
                session.expire(node, list(values))  # reload on next read
                updated += 1
            else:
                skipped += 1

        session.flush()
        processed += len(batch)
        if progress:
            progress(min(processed, total), total)

    return {"total": total, "updated": updated, "skipped": skipped, "no_match": no_match}
