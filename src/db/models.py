"""
SQLAlchemy models for Bitcoin Node Scanner database.
"""
from datetime import date, datetime, timezone
from typing import List, Optional
import uuid


def _utcnow() -> datetime:
    """Naive UTC timestamp — a non-deprecated stand-in for ``datetime.utcnow``.

    Stored columns are naive (the rest of the schema uses naive UTC), so we strip
    the tzinfo to keep all timestamps comparable.
    """
    return datetime.now(timezone.utc).replace(tzinfo=None)

import sqlalchemy as sa
from sqlalchemy import (
    Boolean, Column, Integer, String, Float, Date, DateTime, Text, ForeignKey, Index, Table
)
from sqlalchemy.sql import expression
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


# Shared by every table that hangs off nodes.
NODES_ID = 'nodes.id'
CASCADE_ALL_ORPHAN = "all, delete-orphan"


class Base(DeclarativeBase):
    """Base class for all models."""
    pass


# Association table for many-to-many relationship between Scan and Node
ScanNode = Table(
    'scan_nodes',
    Base.metadata,
    Column('scan_id', Integer, ForeignKey('scans.id', ondelete='CASCADE'), primary_key=True),
    Column('node_id', Integer, ForeignKey(NODES_ID, ondelete='CASCADE'), primary_key=True),
)


class Node(Base):
    """Model representing a Bitcoin node."""
    __tablename__ = 'nodes'

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    # IPv4, IPv6, onion v3 (62 chars) or I2P b32 (60 chars): any normalised peer address.
    ip: Mapped[str] = mapped_column(String(100), nullable=False)
    # ipv4 | ipv6 | onion | i2p | cjdns (src/peers/sightings.py). IP-only consumers
    # (Shodan, geo, reputation) only ever take ipv4/ipv6.
    network: Mapped[Optional[str]] = mapped_column(String(8), nullable=True)
    ip_numeric: Mapped[Optional[int]] = mapped_column(sa.BigInteger(), nullable=True)  # for numeric IP sort
    port: Mapped[int] = mapped_column(Integer, nullable=False, default=8333)

    # Geographic information (Shodan-sourced; Shodan takes precedence)
    country_code: Mapped[Optional[str]] = mapped_column(String(2))
    country_name: Mapped[Optional[str]] = mapped_column(String(100))
    city: Mapped[Optional[str]] = mapped_column(String(100))
    subdivision: Mapped[Optional[str]] = mapped_column(String(100))  # region/state from MaxMind
    latitude: Mapped[Optional[float]] = mapped_column(Float)
    longitude: Mapped[Optional[float]] = mapped_column(Float)
    # MaxMind-specific country (always from GeoLite2, never overwritten by Shodan)
    geo_country_code: Mapped[Optional[str]] = mapped_column(String(2))
    geo_country_name: Mapped[Optional[str]] = mapped_column(String(100))

    # Network information
    asn: Mapped[Optional[str]] = mapped_column(String(20))
    asn_name: Mapped[Optional[str]] = mapped_column(String(255))

    # Bitcoin node information
    version: Mapped[Optional[str]] = mapped_column(String(100))
    user_agent: Mapped[Optional[str]] = mapped_column(String(255))
    # Implementation from the user-agent (node_identity.client_family, #132):
    # core | knots | btcd | bcoin | other; None without a user-agent.
    client: Mapped[Optional[str]] = mapped_column(String(16), index=True)
    banner: Mapped[Optional[str]] = mapped_column(Text)
    protocol_version: Mapped[Optional[int]] = mapped_column(Integer)
    services: Mapped[Optional[str]] = mapped_column(String(50))

    # Shodan enrichment — host-level data
    hostname: Mapped[Optional[str]] = mapped_column(String(255))       # first hostname
    os_info: Mapped[Optional[str]] = mapped_column(String(255))        # OS detected by Shodan
    isp: Mapped[Optional[str]] = mapped_column(String(255))            # ISP name
    org: Mapped[Optional[str]] = mapped_column(String(255))            # Organisation
    open_ports_json: Mapped[Optional[str]] = mapped_column(Text)       # JSON: [{port, transport, product, version}]
    vulns_json: Mapped[Optional[str]] = mapped_column(Text)            # JSON: [CVE-IDs]
    tags_json: Mapped[Optional[str]] = mapped_column(Text)             # JSON: [tags]
    cpe_json: Mapped[Optional[str]] = mapped_column(Text)              # JSON: [CPE strings]

    # Risk assessment
    risk_level: Mapped[Optional[str]] = mapped_column(String(20))  # CRITICAL, HIGH, MEDIUM, LOW
    is_vulnerable: Mapped[bool] = mapped_column(default=False)
    has_exposed_rpc: Mapped[bool] = mapped_column(default=False)
    is_dev_version: Mapped[bool] = mapped_column(default=False)

    # Marks rows whose IP is in src.example_ips.EXAMPLE_IPS — set at write time
    # by db.scanner_integration; backfilled by `db-mark-examples`.
    is_example: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        default=False,
        server_default=expression.false(),
    )

    # Timestamps
    first_seen: Mapped[datetime] = mapped_column(DateTime, default=_utcnow)
    last_seen: Mapped[datetime] = mapped_column(DateTime, default=_utcnow, onupdate=_utcnow)
    # Newest P2P handshake any peer source saw (node_sightings). Unlike last_seen,
    # written only by the sightings import: it means "answered recently".
    last_reachable_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    # Last Shodan host lookup for this address, hit or miss (drives --ips candidates).
    shodan_checked_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    # When Shodan captured the stored banner (its `timestamp`), not when we
    # looked it up: compared with peer sightings to pick the fresher user-agent.
    banner_seen_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)

    # Relationships
    scans: Mapped[List["Scan"]] = relationship(
        "Scan",
        secondary=ScanNode,
        back_populates="nodes"
    )
    sightings: Mapped[List["NodeSighting"]] = relationship(
        "NodeSighting",
        back_populates="node",
        cascade=CASCADE_ALL_ORPHAN,
        passive_deletes=True,
    )
    vulnerabilities: Mapped[List["NodeVulnerability"]] = relationship(
        "NodeVulnerability",
        back_populates="node",
        cascade=CASCADE_ALL_ORPHAN
    )

    __table_args__ = (
        Index('idx_nodes_ip', 'ip'),
        Index('idx_nodes_ip_port', 'ip', 'port', unique=True),
        Index('idx_nodes_last_seen', 'last_seen'),
        Index('idx_nodes_country_code', 'country_code'),
        Index('idx_nodes_risk_level', 'risk_level'),
        Index('idx_nodes_is_vulnerable', 'is_vulnerable'),
        Index('idx_nodes_is_example', 'is_example'),
        Index('idx_nodes_network', 'network'),
        Index('idx_nodes_last_reachable_at', 'last_reachable_at'),
    )

    def __repr__(self) -> str:
        return f"<Node(ip={self.ip}, port={self.port}, version={self.version})>"


class NodeSighting(Base):
    """One row per (node, peer source): when that source first and last saw the
    node answer a P2P handshake, and what it said. Updated in place — no
    per-event history is kept (aggregated series only; see METHODOLOGY)."""
    __tablename__ = 'node_sightings'

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    node_id: Mapped[int] = mapped_column(
        Integer, ForeignKey(NODES_ID, ondelete='CASCADE'), nullable=False
    )
    source: Mapped[str] = mapped_column(String(40), nullable=False)
    first_seen: Mapped[datetime] = mapped_column(DateTime, nullable=False)
    last_seen: Mapped[datetime] = mapped_column(DateTime, nullable=False)
    user_agent: Mapped[Optional[str]] = mapped_column(String(255))
    protocol_version: Mapped[Optional[int]] = mapped_column(Integer)
    services: Mapped[Optional[str]] = mapped_column(String(50))
    height: Mapped[Optional[int]] = mapped_column(Integer)

    node: Mapped["Node"] = relationship("Node", back_populates="sightings")

    __table_args__ = (
        Index('uq_node_sightings_node_source', 'node_id', 'source', unique=True),
        Index('idx_node_sightings_source', 'source'),
    )


class AddrGossipObservation(Base):
    """Aggregated ADDR/ADDRV2 observation from peer-observer (openspec
    addr-gossip-export). One row per (address, port, services, source, day):
    each daily export is a full snapshot of its day, so re-importing a file
    upserts in place and is idempotent by construction. These addresses are
    mostly unreachable gossip, so they are never joined into nodes; raw rows
    are pruned after 7 days (docs/data-policy.md)."""
    __tablename__ = 'addr_gossip_observations'

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    address: Mapped[str] = mapped_column(String(100), nullable=False)
    port: Mapped[int] = mapped_column(Integer, nullable=False)
    # '' (not NULL) when absent, so the unique tuple holds on SQLite
    services: Mapped[str] = mapped_column(String(50), nullable=False, default='')
    day: Mapped[str] = mapped_column(String(10), nullable=False)  # YYYY-MM-DD UTC
    first_seen: Mapped[datetime] = mapped_column(DateTime, nullable=False)
    last_seen: Mapped[datetime] = mapped_column(DateTime, nullable=False)
    times_seen: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    source: Mapped[str] = mapped_column(String(40), nullable=False)

    __table_args__ = (
        Index('uq_addr_gossip_tuple', 'address', 'port', 'services', 'source', 'day',
              unique=True),
        Index('idx_addr_gossip_port', 'port'),
        Index('idx_addr_gossip_last_seen', 'last_seen'),
    )


class Scan(Base):
    """Model representing a scanning session."""
    __tablename__ = 'scans'

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    timestamp: Mapped[datetime] = mapped_column(DateTime, default=_utcnow)

    # Scan configuration
    queries_executed: Mapped[Optional[str]] = mapped_column(Text)  # JSON list of queries

    # Results
    total_nodes: Mapped[int] = mapped_column(Integer, default=0)
    critical_nodes: Mapped[int] = mapped_column(Integer, default=0)
    high_risk_nodes: Mapped[int] = mapped_column(Integer, default=0)
    vulnerable_nodes: Mapped[int] = mapped_column(Integer, default=0)

    # Resource usage
    credits_used: Mapped[int] = mapped_column(Integer, default=0)
    duration_seconds: Mapped[Optional[float]] = mapped_column(Float)

    # Status
    status: Mapped[str] = mapped_column(String(20), default='running')  # running, completed, failed
    error_message: Mapped[Optional[str]] = mapped_column(Text)

    # Relationships
    nodes: Mapped[List["Node"]] = relationship(
        "Node",
        secondary=ScanNode,
        back_populates="scans"
    )

    __table_args__ = (
        Index('idx_scans_timestamp', 'timestamp'),
        Index('idx_scans_status', 'status'),
    )

    def __repr__(self) -> str:
        return f"<Scan(id={self.id}, timestamp={self.timestamp}, total_nodes={self.total_nodes})>"


class CVEEntry(Base):
    """Model representing a cached CVE entry fetched from the NVD API."""
    __tablename__ = 'cve_entries'

    cve_id: Mapped[str] = mapped_column(String(20), primary_key=True)
    published: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    last_modified: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    severity: Mapped[str] = mapped_column(String(20), nullable=False, default='UNKNOWN')
    cvss_score: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    description: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    affected_versions: Mapped[Optional[str]] = mapped_column(Text, nullable=True)  # JSON list of {cpe, version, start_inc, start_exc, end_inc, end_exc}
    fetched_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=_utcnow)
    # Where the row comes from: 'nvd', 'bitcoincore' (bitcoincore.org security
    # advisory) or 'both'. Advisory data wins for affected versions/severity.
    source: Mapped[str] = mapped_column(String(12), nullable=False, default='nvd', server_default='nvd')
    advisory_url: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    # First Bitcoin Core release that shipped the fix, from the advisory's
    # timeline (#80); None for NVD-only rows or when the advisory omits it.
    fix_released: Mapped[Optional[date]] = mapped_column(Date, nullable=True)

    affected_nodes: Mapped[List["NodeVulnerability"]] = relationship(
        "NodeVulnerability",
        back_populates="cve_entry",
        cascade=CASCADE_ALL_ORPHAN,
    )

    __table_args__ = (
        Index('idx_cve_entries_severity', 'severity'),
        Index('idx_cve_entries_fetched_at', 'fetched_at'),
    )

    def __repr__(self) -> str:
        return f"<CVEEntry(cve_id={self.cve_id}, severity={self.severity}, cvss_score={self.cvss_score})>"


class NodeVulnerability(Base):
    """Association model between Node and CVEEntry with detection metadata."""
    __tablename__ = 'node_vulnerabilities'

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    node_id: Mapped[int] = mapped_column(Integer, ForeignKey(NODES_ID, ondelete='CASCADE'), nullable=False)
    cve_id: Mapped[str] = mapped_column(String(20), ForeignKey('cve_entries.cve_id', ondelete='CASCADE'), nullable=False)

    detected_at: Mapped[datetime] = mapped_column(DateTime, default=_utcnow)
    resolved_at: Mapped[Optional[datetime]] = mapped_column(DateTime)
    detected_version: Mapped[Optional[str]] = mapped_column(String(100))

    node: Mapped["Node"] = relationship("Node", back_populates="vulnerabilities")
    cve_entry: Mapped["CVEEntry"] = relationship("CVEEntry", back_populates="affected_nodes")

    __table_args__ = (
        Index('idx_node_vuln_node_id', 'node_id'),
        Index('idx_node_vuln_cve_id', 'cve_id'),
        Index('idx_node_vuln_detected_at', 'detected_at'),
        Index('idx_node_vuln_resolved', 'resolved_at'),
        # At most one ACTIVE link per (node, CVE); resolved history rows may
        # repeat the pair freely. DB-enforced so concurrent relinks (scanner
        # NVD refresh vs /api/v1/vulnerabilities refresh) can't double-insert
        # — see docs/state-machines.md §3.
        Index(
            'uq_node_vuln_active', 'node_id', 'cve_id',
            unique=True,
            sqlite_where=sa.text('resolved_at IS NULL'),
            postgresql_where=sa.text('resolved_at IS NULL'),
        ),
    )

    def __repr__(self) -> str:
        return f"<NodeVulnerability(node_id={self.node_id}, cve_id={self.cve_id})>"


class DailySnapshot(Base):
    """One aggregate row per UTC day (openspec add-aggregated-time-series).

    Snapshot semantics: reflects the DB state at the end of that day's
    ingestion run. Aggregates only — no addresses or per-node identifiers
    (docs/data-policy.md). Recomputing the same day upserts the row.
    """
    __tablename__ = 'daily_snapshot'

    date: Mapped[str] = mapped_column(String(10), primary_key=True)  # YYYY-MM-DD UTC
    nodes_total: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    fresh_7d: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    reachable_48h: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    net_ipv4: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    net_ipv6: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    net_onion: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    net_i2p: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    net_cjdns: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    risk_critical: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    risk_high: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    risk_medium: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    risk_low: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    vulnerable_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    rpc_verified_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    dev_version_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    blocklisted_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    churn_new: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    # JSON: {version_dist, asn_top10, country_top10, reachable_delta}
    payload_json: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=_utcnow)

    def __repr__(self) -> str:
        return f"<DailySnapshot(date={self.date}, nodes_total={self.nodes_total})>"


class NostrScan(Base):
    """A single Nostr relay CDN-recon scan session.

    Independent of `Scan` (Bitcoin nodes): a relay is keyed by host, not
    (ip, port), and carries CDN-verdict semantics with no analog on `Node`.
    Populated by the `db-import-nostr` CLI from a scanner JSON dump.
    """
    __tablename__ = 'nostr_scans'

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    started_at: Mapped[datetime] = mapped_column(DateTime, default=_utcnow)

    # Reference to the source relay list (filename/path of the imported dump).
    source: Mapped[Optional[str]] = mapped_column(String(255))

    # Aggregates (mirror the scanner dump's top-level fields).
    total: Mapped[int] = mapped_column(Integer, default=0)
    resolved: Mapped[int] = mapped_column(Integer, default=0)
    behind_any_cdn: Mapped[int] = mapped_column(Integer, default=0)

    status: Mapped[str] = mapped_column(String(20), default='completed')  # completed, failed

    relays: Mapped[List["NostrRelay"]] = relationship(
        "NostrRelay",
        back_populates="scan",
    )

    __table_args__ = (
        Index('idx_nostr_scans_started_at', 'started_at'),
    )

    def __repr__(self) -> str:
        return f"<NostrScan(id={self.id}, total={self.total}, behind_any_cdn={self.behind_any_cdn})>"


class NostrRelay(Base):
    """A Nostr relay classified by CDN presence in the latest scan it appeared in.

    One row per host (unique). Re-importing a later scan updates the row in
    place (verdict/providers/ips/last_seen) rather than inserting a duplicate.
    """
    __tablename__ = 'nostr_relays'

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    host: Mapped[str] = mapped_column(String(255), nullable=False)

    # Verdict: a provider name, a '+'-joined combo, 'direct', 'dns_error', or 'skipped'.
    verdict: Mapped[str] = mapped_column(String(50), nullable=False, default='direct')
    providers_json: Mapped[Optional[str]] = mapped_column(Text)  # JSON: [provider names]
    ips_json: Mapped[Optional[str]] = mapped_column(Text)        # JSON: [resolved IPs]
    error: Mapped[Optional[str]] = mapped_column(Text)

    # The most recent scan that classified this host.
    scan_id: Mapped[Optional[int]] = mapped_column(
        Integer, ForeignKey('nostr_scans.id', ondelete='SET NULL'), nullable=True
    )

    first_seen: Mapped[datetime] = mapped_column(DateTime, default=_utcnow)
    last_seen: Mapped[datetime] = mapped_column(DateTime, default=_utcnow, onupdate=_utcnow)

    scan: Mapped[Optional["NostrScan"]] = relationship("NostrScan", back_populates="relays")

    __table_args__ = (
        Index('idx_nostr_relays_host', 'host', unique=True),
        # scan_id is the predicate for every scan-scoped read (list_relays,
        # counts_by_verdict), so index it to avoid a full scan as history grows.
        Index('idx_nostr_relays_scan_id', 'scan_id'),
        Index('idx_nostr_relays_verdict', 'verdict'),
        Index('idx_nostr_relays_last_seen', 'last_seen'),
    )

    def __repr__(self) -> str:
        return f"<NostrRelay(host={self.host}, verdict={self.verdict})>"


class ScanJob(Base):
    """Model representing a background scan job triggered via the web API."""
    __tablename__ = 'scan_jobs'

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    # 'scan' (Shodan scan) or 'enrichment' (IP reputation run); single-flight is per type.
    job_type: Mapped[str] = mapped_column(String(20), nullable=False, default='scan', server_default='scan')
    status: Mapped[str] = mapped_column(String(20), nullable=False, default='pending')  # pending, running, completed, failed
    started_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    finished_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    result_summary: Mapped[Optional[str]] = mapped_column(Text, nullable=True)  # JSON string
    created_at: Mapped[datetime] = mapped_column(DateTime, default=_utcnow)

    __table_args__ = (
        Index('idx_scan_jobs_status', 'status'),
        # At most one active job per type, enforced by the DB so two concurrent
        # POSTs can't both pass the get_active_job() check (the loser gets 409).
        Index(
            'uq_scan_jobs_active_per_type', 'job_type', unique=True,
            sqlite_where=sa.text("status IN ('pending', 'running')"),
            postgresql_where=sa.text("status IN ('pending', 'running')"),
        ),
    )

    def __repr__(self) -> str:
        return f"<ScanJob(id={self.id}, status={self.status})>"


class IpReputation(Base):
    """Passive reputation data for one IP (AbuseIPDB score, blocklist hits).

    One row per IP, shared by every `(ip, port)` node row with that address.
    Deliberately no FK to `nodes`: reputation outlives node-row churn and the
    join (`nodes.ip`) is on a non-unique column.
    """
    __tablename__ = 'ip_reputation'

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    ip: Mapped[str] = mapped_column(String(45), nullable=False)

    # AbuseIPDB
    abuse_confidence_score: Mapped[Optional[int]] = mapped_column(Integer)
    abuse_total_reports: Mapped[Optional[int]] = mapped_column(Integer)
    abuse_last_reported_at: Mapped[Optional[datetime]] = mapped_column(DateTime)

    # Public blocklists: JSON list of matched list ids; '[]' = checked & clean,
    # NULL = never checked.
    blocklists_json: Mapped[Optional[str]] = mapped_column(Text)

    # JSON: {source: {status: ok|error|skipped, fetched_at, error?, data?}}
    sources_json: Mapped[Optional[str]] = mapped_column(Text)

    # Per-source "last successful check" — drives candidate selection, so an IP
    # one source covered stays pending for the others. Column name convention:
    # `<source name>_checked_at` (see ReputationRepository.CHECKED_AT).
    abuseipdb_checked_at: Mapped[Optional[datetime]] = mapped_column(DateTime)
    blocklists_checked_at: Mapped[Optional[datetime]] = mapped_column(DateTime)

    # Last success of any source (display only; not used for selection).
    reputation_enriched_at: Mapped[Optional[datetime]] = mapped_column(DateTime)
    first_enriched_at: Mapped[datetime] = mapped_column(DateTime, default=_utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=_utcnow, onupdate=_utcnow)

    __table_args__ = (
        Index('idx_ip_reputation_ip', 'ip', unique=True),
        Index('idx_ip_reputation_enriched_at', 'reputation_enriched_at'),
    )

    def __repr__(self) -> str:
        return f"<IpReputation(ip={self.ip}, score={self.abuse_confidence_score})>"


class EnrichmentQuota(Base):
    """Per-source, per-UTC-day call counter so enrichment quotas survive restarts."""
    __tablename__ = 'enrichment_quota'

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    source: Mapped[str] = mapped_column(String(50), nullable=False)
    day_utc: Mapped[str] = mapped_column(String(10), nullable=False)  # YYYY-MM-DD
    calls: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    exhausted: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=expression.false()
    )

    __table_args__ = (
        Index('idx_enrichment_quota_source_day', 'source', 'day_utc', unique=True),
    )

    def __repr__(self) -> str:
        return f"<EnrichmentQuota(source={self.source}, day={self.day_utc}, calls={self.calls})>"
