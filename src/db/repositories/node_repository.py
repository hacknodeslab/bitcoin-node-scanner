"""
Repository for Node database operations.
"""
import logging
from datetime import datetime, timezone
from typing import Dict, List, Optional, Any

from sqlalchemy import and_, case, func, not_, or_, select, update
from sqlalchemy.orm import Session
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert

from ...example_ips import is_example_ip
from ...node_freshness import FreshRule, fresh_rule
from ..models import Node
from ..connection import is_postgresql, get_database_url

logger = logging.getLogger(__name__)


def update_derived_fields(session: Session, node_id: int, **values: Any) -> None:
    """Write fields derived from stored evidence (risk, flags) without
    touching ``last_seen``.

    ``Node.last_seen`` has ``onupdate=_utcnow``; an ORM attribute change would
    record a new observation although nothing was scanned. Supplying
    ``last_seen`` = itself in the UPDATE suppresses that default.
    """
    session.execute(
        update(Node)
        .where(Node.id == node_id)
        .values(**values, last_seen=Node.last_seen)
        .execution_options(synchronize_session=False)
    )


class NodeRepository:
    """Repository for Node CRUD operations."""

    def __init__(self, session: Session):
        self.session = session

    def upsert(self, node_data: Dict[str, Any]) -> Node:
        """
        Insert or update a node based on IP and port.

        If node exists, updates last_seen and changed fields.
        If node is new, creates with first_seen and last_seen set to now.

        `is_example` is always derived from the IP via `is_example_ip()` and
        IGNORED if present in `node_data` — callers cannot mark a non-canonical
        IP as example, nor unflag a canonical one.
        """
        ip = node_data.get("ip")
        port = node_data.get("port", 8333)
        derived_is_example = is_example_ip(ip)

        existing = self.find_by_ip_port(ip, port)

        if existing:
            # Update existing node
            for key, value in node_data.items():
                if key in ("id", "first_seen", "is_example"):
                    continue
                if key == "protocol_version" and existing.protocol_version is not None:
                    # Fill-only: a stored value comes from a P2P handshake (or
                    # an earlier lookup); a Shodan scan never replaces it (#127).
                    continue
                if hasattr(existing, key):
                    setattr(existing, key, value)
            existing.is_example = derived_is_example
            existing.last_seen = datetime.now(timezone.utc).replace(tzinfo=None)
            return existing
        else:
            # Create new node — start with required identity, then set any
            # other matching column from node_data so enrichment fields
            # (hostname, tags_json, geo_*, etc.) survive the initial insert.
            now = datetime.now(timezone.utc).replace(tzinfo=None)
            node = Node(ip=ip, port=port, first_seen=now, last_seen=now)
            for key, value in node_data.items():
                if key in ("id", "ip", "port", "first_seen", "last_seen", "is_example"):
                    continue
                if hasattr(node, key):
                    setattr(node, key, value)
            node.is_example = derived_is_example
            self.session.add(node)
            return node

    def bulk_upsert(self, nodes_data: List[Dict[str, Any]], batch_size: int = 100) -> int:
        """
        Bulk insert or update nodes efficiently.

        Uses database-specific upsert functionality when available.
        Returns the number of nodes processed.
        """
        processed = 0
        database_url = get_database_url()

        for i in range(0, len(nodes_data), batch_size):
            batch = nodes_data[i:i + batch_size]

            if database_url and is_postgresql(database_url):
                # Use PostgreSQL's ON CONFLICT for efficient upsert
                processed += self._bulk_upsert_postgresql(batch)
            else:
                # Fallback to individual upserts for SQLite
                for node_data in batch:
                    self.upsert(node_data)
                    processed += 1

            self.session.flush()

        return processed

    def _bulk_upsert_postgresql(self, batch: List[Dict[str, Any]]) -> int:
        """PostgreSQL-specific bulk upsert using ON CONFLICT."""
        if not batch:
            return 0

        now = datetime.now(timezone.utc).replace(tzinfo=None)

        # Prepare values for insert
        values = []
        for node_data in batch:
            values.append({
                "ip": node_data.get("ip"),
                "port": node_data.get("port", 8333),
                "country_code": node_data.get("country_code"),
                "country_name": node_data.get("country_name"),
                "city": node_data.get("city"),
                "latitude": node_data.get("latitude"),
                "longitude": node_data.get("longitude"),
                "asn": node_data.get("asn"),
                "asn_name": node_data.get("asn_name"),
                "version": node_data.get("version"),
                "user_agent": node_data.get("user_agent"),
                "banner": node_data.get("banner"),
                "client": node_data.get("client"),
                "protocol_version": node_data.get("protocol_version"),
                "services": node_data.get("services"),
                "risk_level": node_data.get("risk_level"),
                "is_vulnerable": node_data.get("is_vulnerable", False),
                "has_exposed_rpc": node_data.get("has_exposed_rpc", False),
                "is_dev_version": node_data.get("is_dev_version", False),
                # Derived from IP, never trusted from caller — keeps
                # the canonical example list as the single source of truth.
                "is_example": is_example_ip(node_data.get("ip")),
                "first_seen": now,
                "last_seen": now,
            })

        stmt = pg_insert(Node).values(values)
        # A row with neither user-agent nor banner carries no identity
        # evidence: keep the stored identity as a whole, as upsert() does
        # when the scanner leaves those keys out (CodeRabbit #133).
        no_identity = and_(stmt.excluded.user_agent.is_(None), stmt.excluded.banner.is_(None))

        def identity(column: str):
            return case((no_identity, getattr(Node, column)),
                        else_=getattr(stmt.excluded, column))

        stmt = stmt.on_conflict_do_update(
            index_elements=["ip", "port"],
            set_={
                "country_code": stmt.excluded.country_code,
                "country_name": stmt.excluded.country_name,
                "city": stmt.excluded.city,
                "latitude": stmt.excluded.latitude,
                "longitude": stmt.excluded.longitude,
                "asn": stmt.excluded.asn,
                "asn_name": stmt.excluded.asn_name,
                "version": identity("version"),
                "user_agent": identity("user_agent"),
                "banner": identity("banner"),
                "client": identity("client"),
                # Fill-only, as in upsert(): keep a stored protocol version.
                "protocol_version": func.coalesce(Node.protocol_version,
                                                  stmt.excluded.protocol_version),
                "services": stmt.excluded.services,
                "risk_level": stmt.excluded.risk_level,
                "is_vulnerable": stmt.excluded.is_vulnerable,
                "has_exposed_rpc": stmt.excluded.has_exposed_rpc,
                "is_dev_version": stmt.excluded.is_dev_version,
                "is_example": stmt.excluded.is_example,
                "last_seen": now,
            }
        )

        self.session.execute(stmt)
        return len(batch)

    def find_by_ip(self, ip: str) -> List[Node]:
        """Find all nodes with the given IP address."""
        stmt = select(Node).where(Node.ip == ip)
        return list(self.session.scalars(stmt).all())

    def find_by_ip_port(self, ip: str, port: int) -> Optional[Node]:
        """Find a specific node by IP and port."""
        stmt = select(Node).where(and_(Node.ip == ip, Node.port == port))
        return self.session.scalar(stmt)

    def find_vulnerable(self, since: Optional[datetime] = None) -> List[Node]:
        """Find all vulnerable nodes, optionally filtered by last_seen date."""
        conditions = [Node.is_vulnerable == True]
        if since:
            conditions.append(Node.last_seen >= since)
        stmt = select(Node).where(and_(*conditions)).order_by(Node.last_seen.desc())
        return list(self.session.scalars(stmt).all())

    def find_by_country(self, country_code: str) -> List[Node]:
        """Find all nodes in a specific country."""
        stmt = select(Node).where(Node.country_code == country_code).order_by(Node.last_seen.desc())
        return list(self.session.scalars(stmt).all())

    def find_by_risk_level(self, risk_level: str) -> List[Node]:
        """Find all nodes with a specific risk level."""
        stmt = select(Node).where(Node.risk_level == risk_level).order_by(Node.last_seen.desc())
        return list(self.session.scalars(stmt).all())

    def find_critical_and_high(self) -> List[Node]:
        """Find all nodes with CRITICAL or HIGH risk level."""
        stmt = select(Node).where(
            or_(Node.risk_level == "CRITICAL", Node.risk_level == "HIGH")
        ).order_by(Node.risk_level, Node.last_seen.desc())
        return list(self.session.scalars(stmt).all())

    def find_not_seen_since(self, since: datetime) -> List[Node]:
        """Find nodes not seen since a specific date."""
        stmt = select(Node).where(Node.last_seen < since).order_by(Node.last_seen)
        return list(self.session.scalars(stmt).all())

    @staticmethod
    def fresh_condition(now: datetime, rule: Optional[FreshRule] = None):
        """SQL predicate for the shared fresh rule (``src/node_freshness.py``).

        Each branch checks ``IS NOT NULL`` itself, so the predicate is never
        NULL and ``NOT fresh_condition`` is exactly the stale set."""
        reach_cut, scan_cut = (rule or fresh_rule()).cutoffs(now)
        return or_(
            and_(Node.last_reachable_at.is_not(None), Node.last_reachable_at >= reach_cut),
            and_(Node.last_seen.is_not(None), Node.last_seen >= scan_cut),
        )

    @classmethod
    def stale_condition(cls, now: datetime, rule: Optional[FreshRule] = None):
        return not_(cls.fresh_condition(now, rule))

    def _nodes(self, fresh_at: Optional[datetime] = None, *columns):
        """Base query, limited to fresh nodes when ``fresh_at`` is given."""
        q = self.session.query(*columns) if columns else self.session.query(Node)
        if fresh_at is not None:
            q = q.filter(self.fresh_condition(fresh_at))
        return q

    def count_all(self, fresh_at: Optional[datetime] = None) -> int:
        """Count nodes (only fresh ones at ``fresh_at`` when given)."""
        return self._nodes(fresh_at).count()

    def count_vulnerable(self, fresh_at: Optional[datetime] = None) -> int:
        """Count vulnerable nodes."""
        return self._nodes(fresh_at).filter(Node.is_vulnerable == True).count()

    def count_by_country(self, fresh_at: Optional[datetime] = None) -> Dict[str, int]:
        """Get node count by country."""
        result = self._nodes(fresh_at, Node.country_code, func.count(Node.id)) \
            .group_by(Node.country_code).all()
        return {country or "Unknown": count for country, count in result}

    def count_by_risk_level(self, fresh_at: Optional[datetime] = None) -> Dict[str, int]:
        """Get node count by risk level."""
        result = self._nodes(fresh_at, Node.risk_level, func.count(Node.id)) \
            .group_by(Node.risk_level).all()
        return {level or "Unknown": count for level, count in result}

    def count_exposed(self, fresh_at: Optional[datetime] = None) -> int:
        """Count nodes with exposed RPC."""
        return self._nodes(fresh_at).filter(Node.has_exposed_rpc == True).count()

    def count_stale(self, now: datetime) -> int:
        """Nodes that are not fresh at ``now`` — the exact complement of the
        fresh rule, so fresh + stale = total."""
        return self.session.query(Node).filter(self.stale_condition(now)).count()

    def count_by_network(self, fresh_at: Optional[datetime] = None) -> Dict[str, int]:
        """Nodes per network (ipv4/ipv6/onion/i2p/cjdns; `unknown` for NULL)."""
        rows = self._nodes(fresh_at, Node.network, func.count(Node.id)) \
            .group_by(Node.network).all()
        return {(net or "unknown"): count for net, count in rows}

    def count_reachable(self, since: datetime) -> int:
        """Nodes a peer source saw answer a P2P handshake at or after `since`."""
        return self.session.query(Node).filter(Node.last_reachable_at >= since).count()

    def count_tor(self, fresh_at: Optional[datetime] = None) -> int:
        """Count nodes with a tor signal — an onion address, `tor` in the tag set
        or a `.onion` hostname."""
        return (
            self._nodes(fresh_at)
            .filter(or_(Node.network == "onion", Node.tags_json.like("%tor%"),
                        Node.hostname.like("%.onion")))
            .count()
        )

    def count_ok(self, now: datetime) -> int:
        """
        Count nodes considered "clean": LOW risk, no exposed RPC, fresh at ``now``.
        Stricter than the complement of EXPOSED/STALE/TOR — those categories can
        overlap with each other, so a strip-friendly OK count uses positive criteria.
        """
        return (
            self._nodes(now)
            .filter(Node.risk_level == "LOW", Node.has_exposed_rpc == False)
            .count()
        )

    def get_by_id(self, node_id: int) -> Optional[Node]:
        """Get node by ID."""
        return self.session.get(Node, node_id)

    def delete(self, node: Node) -> None:
        """Delete a node."""
        self.session.delete(node)

    def purge_example_extras(self, keep: List[tuple]) -> int:
        """Delete every node flagged `is_example=True` whose (ip, port) is NOT
        in `keep`. Used by `db-seed-examples --purge-extras` to drop legacy
        example-IP rows at non-canonical ports. Returns the row count deleted.
        """
        from sqlalchemy import delete, tuple_

        if not keep:
            stmt = delete(Node).where(Node.is_example == True)  # noqa: E712
        else:
            stmt = delete(Node).where(
                Node.is_example == True,  # noqa: E712
                tuple_(Node.ip, Node.port).notin_(keep),
            )
        return int(self.session.execute(stmt).rowcount or 0)

    def backfill_example_flag(self) -> Dict[str, int]:
        """Reconcile `is_example` against `src.example_ips.EXAMPLE_IPS`.

        - Sets `is_example=True` for any node whose IP is in the canonical list
          but currently flagged False.
        - Clears `is_example` on nodes whose IP is no longer in the list (stale).

        Returns a dict with `flagged` and `cleared` counts.
        """
        from sqlalchemy import update

        from ...example_ips import EXAMPLE_IPS

        ips = list(EXAMPLE_IPS)
        flagged = self.session.execute(
            update(Node)
            .where(Node.ip.in_(ips), Node.is_example == False)  # noqa: E712
            .values(is_example=True)
        ).rowcount or 0

        cleared = self.session.execute(
            update(Node)
            .where(Node.is_example == True, Node.ip.notin_(ips))  # noqa: E712
            .values(is_example=False)
        ).rowcount or 0

        return {"flagged": int(flagged), "cleared": int(cleared)}
