"""
GET /api/v1/nodes            — paginated node list with filtering and sorting.
GET /api/v1/nodes/countries  — distinct country_name values for filter dropdown.
GET /api/v1/nodes/{id}/geo   — full geo detail for a single node.
"""
import re
import json
from datetime import timedelta
from typing import Annotated, Any, Dict, List, Literal, Optional

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Response, status
from pydantic import BaseModel, ConfigDict
from sqlalchemy import asc, desc, func, or_, select
from sqlalchemy.orm import Session

from ...db.connection import get_session_factory
from ...db.models import CVEEntry, IpReputation, Node, NodeSighting, NodeVulnerability, _utcnow
from ...db.repositories import NodeRepository, ReputationRepository, VulnerabilityRepository
from ...enrichers.blocklists import BLOCKLISTS
from ...enrichers.service import stale_days_from_env
from ...risk.classifier import (
    abuse_threshold_from_env,
    assess,
    jurisdictions_from_env,
    weights_from_env,
)
from ...peers.sightings import NETWORKS
from ...node_identity import CLIENTS
from ..auth import is_risk_token, require_api_key

_CVE_ID_RE = re.compile(r"^(CVE-\d{4}-\d{4,7}|BCADV-\d{8}-[0-9a-fA-F]{5})$", re.IGNORECASE)

router = APIRouter()

# Closed set of gated risk filters (keeps conditions free of user wildcards).
RISK_FLAGS = ("high_risk_jurisdiction", "blocklisted", "abuse_reported", "tor")

# Whitelist of allowed sort columns mapped to Node attributes
_SORT_COLUMNS = {
    "ip": Node.ip_numeric,  # sort numerically, not lexicographically
    "port": Node.port,
    "version": Node.version,
    "risk_level": Node.risk_level,
    "country_name": Node.country_name,
    "geo_country_name": Node.geo_country_name,
    "last_seen": Node.last_seen,
}


class CVESummary(BaseModel):
    cve_id: str
    severity: str
    cvss_score: Optional[float] = None


class CVELink(BaseModel):
    cve_id: str
    severity: str
    cvss_score: Optional[float] = None
    description: Optional[str] = None
    detected_at: Optional[str] = None
    detected_version: Optional[str] = None
    resolved_at: Optional[str] = None


class RiskFlagOut(BaseModel):
    name: str
    confidence: str
    detail: str


class NodeOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    ip: str
    port: int
    # ipv4 | ipv6 | onion | i2p | cjdns
    network: Optional[str] = None
    version: Optional[str] = None
    user_agent: Optional[str] = None
    # Implementation from the user-agent: core | knots | btcd | bcoin | other (#132).
    client: Optional[str] = None
    protocol_version: Optional[int] = None
    services: Optional[str] = None
    # Per-IP risk summary (gated — unset unless X-API-Key ∈ RISK_ACCESS_TOKENS)
    risk_level: Optional[str] = None
    is_vulnerable: Optional[bool] = None
    # Public: a pure function of the public user agent, says nothing about CVEs.
    is_dev_version: bool
    is_example: bool = False
    country_code: Optional[str] = None
    country_name: Optional[str] = None
    asn: Optional[str] = None
    asn_name: Optional[str] = None
    geo_country_code: Optional[str] = None
    geo_country_name: Optional[str] = None
    # Precise location (gated — unset unless X-API-Key ∈ RISK_ACCESS_TOKENS):
    # many nodes run at home, so these locate a person more than a server.
    city: Optional[str] = None
    subdivision: Optional[str] = None
    latitude: Optional[float] = None
    longitude: Optional[float] = None
    first_seen: Optional[str] = None
    last_seen: Optional[str] = None
    # Newest P2P handshake seen by any peer source (alt-bitnodes, bitnod.es,
    # peer-observer). Null when only Shodan has seen the node.
    last_reachable_at: Optional[str] = None
    hostname: Optional[str] = None
    tags: Optional[List[str]] = None
    # Shodan enrichment (gated — unset unless X-API-Key ∈ RISK_ACCESS_TOKENS)
    banner: Optional[str] = None
    os_info: Optional[str] = None
    isp: Optional[str] = None
    org: Optional[str] = None
    open_ports: Optional[List[Any]] = None
    vulns: Optional[List[str]] = None
    cpe: Optional[List[str]] = None
    # Exploitability (gated — unset unless X-API-Key ∈ RISK_ACCESS_TOKENS)
    has_exposed_rpc: Optional[bool] = None
    cve_count: Optional[int] = None
    top_cve: Optional[CVESummary] = None
    # Risk classification (gated — unset unless X-API-Key ∈ RISK_ACCESS_TOKENS)
    risk_flags: Optional[List[RiskFlagOut]] = None
    risk_score: Optional[int] = None
    risk_details: Optional[Dict[str, Any]] = None
    risk_updated_at: Optional[str] = None


class ReputationOut(BaseModel):
    abuse_confidence_score: Optional[int] = None
    abuse_total_reports: Optional[int] = None
    abuse_last_reported_at: Optional[str] = None
    blocklists: Optional[List[str]] = None
    reputation_enriched_at: Optional[str] = None
    stale: bool = False
    sources: Dict[str, str] = {}


class SightingOut(BaseModel):
    source: str
    first_seen: str
    last_seen: str


class NodeDetailOut(NodeOut):
    # Gated with the other exploitability fields (unset without a risk token).
    cves: Optional[List[CVELink]] = None
    # Passive IP reputation; null when the IP was never enriched.
    reputation: Optional[ReputationOut] = None
    # Per-source P2P sightings (first/last only; no per-event history).
    # Gated: unset unless X-API-Key ∈ RISK_ACCESS_TOKENS.
    sightings: Optional[List[SightingOut]] = None


class NodeGeoOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    ip: str
    country_code: Optional[str] = None
    country_name: Optional[str] = None
    geo_country_code: Optional[str] = None
    geo_country_name: Optional[str] = None
    asn: Optional[str] = None
    asn_name: Optional[str] = None
    # Precise location: gated like in NodeOut.
    city: Optional[str] = None
    subdivision: Optional[str] = None
    latitude: Optional[float] = None
    longitude: Optional[float] = None


def get_db() -> Session:
    factory = get_session_factory()
    if factory is None:
        raise RuntimeError("Database not configured. Set DATABASE_URL environment variable.")
    db = factory()
    try:
        yield db
    finally:
        db.close()


def _parse_json_col(value: Optional[str]) -> Optional[List]:
    if not value:
        return None
    try:
        return json.loads(value)
    except (ValueError, TypeError):
        return None


# Precise per-IP location, gated in every node payload (docs/data-policy.md).
_PRECISE_GEO = ("city", "subdivision", "latitude", "longitude")


def _precise_geo_kwargs(n: Node) -> dict:
    return {f: getattr(n, f, None) for f in _PRECISE_GEO}


def _node_out_kwargs(n: Node, unlocked: bool = False) -> dict:
    """Public kwargs always; the per-IP risk summary, precise location and
    Shodan enrichment only with a risk token (`unlocked`).

    Country and ASN stay public (coarse, what public crawlers publish).
    `tags`/`hostname` stay public: they carry the Tor signal, already exposed
    as an aggregate (`tor` filter, `tor_count`)."""
    kwargs = dict(
        id=n.id,
        ip=n.ip,
        port=n.port,
        network=getattr(n, "network", None),
        version=n.version,
        user_agent=n.user_agent,
        client=getattr(n, "client", None),
        protocol_version=n.protocol_version,
        services=n.services,
        is_dev_version=n.is_dev_version,
        is_example=getattr(n, "is_example", False),
        country_code=n.country_code,
        country_name=n.country_name,
        asn=n.asn,
        asn_name=n.asn_name,
        geo_country_code=getattr(n, "geo_country_code", None),
        geo_country_name=getattr(n, "geo_country_name", None),
        first_seen=n.first_seen.isoformat() if n.first_seen else None,
        last_seen=n.last_seen.isoformat() if n.last_seen else None,
        last_reachable_at=(n.last_reachable_at.isoformat()
                           if getattr(n, "last_reachable_at", None) else None),
        hostname=getattr(n, "hostname", None),
        tags=_parse_json_col(getattr(n, "tags_json", None)),
    )
    if unlocked:
        kwargs.update(
            risk_level=n.risk_level,
            is_vulnerable=n.is_vulnerable,
            **_precise_geo_kwargs(n),
            banner=getattr(n, "banner", None),
            os_info=getattr(n, "os_info", None),
            isp=getattr(n, "isp", None),
            org=getattr(n, "org", None),
            open_ports=_parse_json_col(getattr(n, "open_ports_json", None)),
            vulns=_parse_json_col(getattr(n, "vulns_json", None)),
            cpe=_parse_json_col(getattr(n, "cpe_json", None)),
        )
    return kwargs


def _reputation_out(row: Optional[IpReputation]) -> Optional[ReputationOut]:
    if row is None:
        return None
    enriched = row.reputation_enriched_at
    cutoff = _utcnow() - timedelta(days=stale_days_from_env())
    sources = ReputationRepository.sources_of(row)
    return ReputationOut(
        abuse_confidence_score=row.abuse_confidence_score,
        abuse_total_reports=row.abuse_total_reports,
        abuse_last_reported_at=row.abuse_last_reported_at.isoformat() if row.abuse_last_reported_at else None,
        blocklists=ReputationRepository.blocklists_of(row),
        reputation_enriched_at=enriched.isoformat() if enriched else None,
        stale=enriched is None or enriched < cutoff,
        # Status only — raw source payloads stay server-side.
        sources={name: str(entry.get("status", "error")) for name, entry in sources.items()},
    )


def _make_node_out(
    n: Node,
    cve_count: Optional[int] = None,
    top_cve: Optional[CVESummary] = None,
    risk: Optional[Dict[str, Any]] = None,
    unlocked: bool = False,
) -> NodeOut:
    kwargs = _node_out_kwargs(n, unlocked=unlocked)
    if unlocked:
        kwargs.update(
            has_exposed_rpc=n.has_exposed_rpc,
            cve_count=cve_count,
            top_cve=top_cve,
        )
    return NodeOut(**kwargs, **(risk or {}))


def _cve_summary_for_nodes(db: Session, node_ids: List[int]) -> dict[int, tuple[int, Optional[CVESummary]]]:
    """Return {node_id: (count, top_cve)} for the given node ids in 2 queries."""
    if not node_ids:
        return {}

    count_rows = db.execute(
        select(NodeVulnerability.node_id, func.count())
        .where(
            NodeVulnerability.node_id.in_(node_ids),
            NodeVulnerability.resolved_at.is_(None),
        )
        .group_by(NodeVulnerability.node_id)
    ).all()
    counts = {nid: c for nid, c in count_rows}

    rows = db.execute(
        select(
            NodeVulnerability.node_id,
            CVEEntry.cve_id,
            CVEEntry.severity,
            CVEEntry.cvss_score,
        )
        .join(CVEEntry, CVEEntry.cve_id == NodeVulnerability.cve_id)
        .where(
            NodeVulnerability.node_id.in_(node_ids),
            NodeVulnerability.resolved_at.is_(None),
        )
    ).all()
    top_per_node: dict[int, CVESummary] = {}
    for nid, cve_id, severity, cvss in rows:
        existing = top_per_node.get(nid)
        new_score = cvss if cvss is not None else -1
        old_score = existing.cvss_score if (existing and existing.cvss_score is not None) else -1
        if existing is None or new_score > old_score:
            top_per_node[nid] = CVESummary(cve_id=cve_id, severity=severity, cvss_score=cvss)

    return {nid: (counts.get(nid, 0), top_per_node.get(nid)) for nid in node_ids}


def _risk_kwargs_for_nodes(db: Session, nodes: List[Node]) -> Dict[int, Dict[str, Any]]:
    """Bulk risk classification: reputation queries chunked under DB variable
    limits (SQLite's SQLITE_MAX_VARIABLE_NUMBER can be as low as 999 on old
    builds), one chunk query per 500 IPs."""
    if not nodes:
        return {}
    ips = sorted({n.ip for n in nodes})
    rep_rows: Dict[str, IpReputation] = {}
    for i in range(0, len(ips), 500):
        chunk = ips[i:i + 500]
        for r in db.scalars(select(IpReputation).where(IpReputation.ip.in_(chunk))).all():
            rep_rows[r.ip] = r
    jurisdictions = jurisdictions_from_env()
    threshold = abuse_threshold_from_env()
    weights = weights_from_env()
    out: Dict[int, Dict[str, Any]] = {}
    for n in nodes:
        rep = rep_rows.get(n.ip)
        a = assess(
            geo_country_code=n.geo_country_code,
            tags_json=n.tags_json,
            hostname=n.hostname,
            network=n.network,
            abuse_confidence_score=rep.abuse_confidence_score if rep else None,
            blocklists=ReputationRepository.blocklists_of(rep) if rep else None,
            jurisdictions=jurisdictions,
            abuse_threshold=threshold,
            weights=weights,
        )
        out[n.id] = dict(
            risk_flags=[
                RiskFlagOut(name=f.name, confidence=f.confidence, detail=f.detail)
                for f in a.flags
            ],
            risk_score=a.score,
            risk_details=a.details,
            risk_updated_at=a.updated_at,
        )
    return out


@router.get("/nodes/countries", response_model=List[str])
#def list_countries(db: Session = Depends(get_db)):
def list_countries(db: Annotated[Session, Depends(get_db)]):
    """Return distinct non-null country_name values, alphabetically sorted (max 100)."""
    stmt = (
        select(Node.country_name)
        .where(Node.country_name.isnot(None))
        .distinct()
        .order_by(Node.country_name)
        .limit(100)
    )
    return list(db.scalars(stmt).all())


@router.get(
    "/nodes",
    response_model=List[NodeOut],
    response_model_exclude_unset=True,
    responses={422: {"description": "Unknown `blocklist` id or `network` value, `fresh` other than `true`, or a parameter out of range"}},
)
def list_nodes(
    response: Response,
    db: Annotated[Session, Depends(get_db)],
    x_api_key: Annotated[Optional[str], Header()] = None,
    risk_level: Annotated[Optional[str], Query(description="Gated: filter by risk level: CRITICAL, HIGH, MEDIUM, LOW")] = None,
    country: Annotated[Optional[str], Query(description="Filter by server location country name (case-insensitive)")] = None,
    exposed: Annotated[Optional[bool], Query(description="Filter by has_exposed_rpc.")] = None,
    tor: Annotated[Optional[bool], Query(description="Filter by tor signal (tags include 'tor' or hostname ends in '.onion'). Only `true` is supported in v0.")] = None,
    is_example: Annotated[Optional[bool], Query(description="Filter by is_example flag. Omit to include both example and real nodes.")] = None,
    port: Annotated[Optional[int], Query(description="Filter by exact port number")] = None,
    ip: Annotated[Optional[str], Query(description="Filter by exact IP address")] = None,
    network: Annotated[Optional[str], Query(description="Comma-separated networks: ipv4, ipv6, onion, i2p, cjdns")] = None,
    client: Annotated[Optional[str], Query(description="Comma-separated implementations: core, knots, btcd, bcoin, other")] = None,
    reachable_within_hours: Annotated[Optional[int], Query(ge=1, le=720, description="Only nodes a peer source saw answer a P2P handshake within this many hours")] = None,
    fresh: Annotated[Optional[Literal["true"]], Query(description="Only fresh nodes: reachable within PEER_FRESH_HOURS or scanned within STALE_THRESHOLD_DAYS. Only `true` is supported.")] = None,
    blocklisted: Annotated[Optional[bool], Query(description="Only nodes whose IP is on at least one public blocklist. Only `true` is supported.")] = None,
    blocklist: Annotated[Optional[str], Query(description="Only nodes whose IP is on this blocklist id (e.g. spamhaus_drop)")] = None,
    abuse_min: Annotated[Optional[int], Query(ge=0, le=100, description="Only nodes whose IP has an AbuseIPDB confidence score >= this value")] = None,
    reported: Annotated[Optional[bool], Query(description="Only nodes whose IP has at least one AbuseIPDB report. Only `true` is supported.")] = None,
    risk_flag: Annotated[Optional[List[str]], Query(description="Gated: only nodes carrying this risk flag (repeatable, AND semantics)")] = None,
    risk_min: Annotated[Optional[int], Query(ge=0, le=100, description="Gated: only nodes with risk_score >= this value")] = None,
    cve: Annotated[Optional[str], Query(description="Gated: only nodes with an active link to this CVE or advisory id (e.g. CVE-2025-62861, BCADV-20241008-f9553)")] = None,
    sort_by: Annotated[Optional[str], Query(description="Column to sort by")] = None,
    sort_dir: Annotated[Optional[str], Query(description="Sort direction: asc_or_desc")] = "desc",
    limit: Annotated[int, Query(ge=1, le=1000)] = 100,
    offset: Annotated[int, Query(ge=0)] = 0,
):
    # Resolve sort column (fall back to last_seen for unknown values)
    if (sort_by or "") == "cve_count":
        # Active links per node, via correlated subquery (SQLite/PostgreSQL).
        sort_col = (
            select(func.count())
            .select_from(NodeVulnerability)
            .where(
                NodeVulnerability.node_id == Node.id,
                NodeVulnerability.resolved_at.is_(None),
            )
            .correlate(Node)
            .scalar_subquery()
        )
    else:
        sort_col = _SORT_COLUMNS.get(sort_by or "", Node.last_seen)
    order_fn = asc if (sort_dir or "desc").lower() == "asc" else desc

    if tor is False:
        # NULL-aware negation is fiddly across dialects; defer until a
        # dedicated `is_tor` column exists. The query bar in §8.2 doesn't
        # emit this combination, so dropping it here is safe for v0.
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="tor=false is not supported in v0; omit the filter or use tor=true.",
        )

    risk_unlocked = is_risk_token(x_api_key)
    gated_params = (
        risk_level
        or (sort_by or "") == "risk_level"
        or risk_flag
        or risk_min is not None
        or exposed is not None
        or blocklisted is not None
        or blocklist is not None
        or abuse_min is not None
        or reported is not None
        or (sort_by or "") == "cve_count"
        or cve is not None
    )
    if gated_params and not risk_unlocked:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Gated filters and sort keys require a risk access token.",
        )

    if blocklisted is False:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="blocklisted=false is not supported; omit the filter or use blocklisted=true.",
        )
    if reported is False:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="reported=false is not supported; omit the filter or use reported=true.",
        )
    if blocklist is not None and blocklist not in BLOCKLISTS:
        # Closed set: also keeps the LIKE pattern below free of user wildcards.
        raise HTTPException(
            # Numeric: HTTP_422_UNPROCESSABLE_CONTENT needs Starlette >= 0.48,
            # newer than the declared fastapi floor allows.
            status_code=422,
            detail=f"Unknown blocklist '{blocklist}'. Expected one of: {', '.join(BLOCKLISTS)}.",
        )

    if cve is not None and not _CVE_ID_RE.match(cve.strip()):
        raise HTTPException(
            status_code=422,
            detail="cve must look like CVE-YYYY-NNNN or BCADV-YYYYMMDD-xxxxx.",
        )

    networks: List[str] = []
    if network:
        networks = [n.strip().lower() for n in network.split(",") if n.strip()]
        unknown = [n for n in networks if n not in NETWORKS]
        if unknown or not networks:
            raise HTTPException(
                status_code=422,
                detail=f"Unknown network '{','.join(unknown) or network}'. "
                       f"Expected any of: {', '.join(NETWORKS)}.",
            )

    conds = []
    if risk_level:
        conds.append(Node.risk_level == risk_level.upper())
    if country:
        conds.append(func.lower(Node.country_name) == country.lower())
    if exposed is not None:
        conds.append(Node.has_exposed_rpc == exposed)
    if tor is True:
        # Same predicate as NodeRepository.count_tor — keep them in sync.
        conds.append(or_(Node.network == "onion", Node.tags_json.like("%tor%"),
                         Node.hostname.like("%.onion")))
    if is_example is not None:
        conds.append(Node.is_example == is_example)
    if port is not None:
        conds.append(Node.port == port)
    if ip:
        conds.append(Node.ip == ip)
    clients: List[str] = []
    if client:
        clients = [c.strip().lower() for c in client.split(",") if c.strip()]
        unknown_clients = [c for c in clients if c not in CLIENTS]
        if unknown_clients or not clients:
            raise HTTPException(
                status_code=422,
                detail=f"Unknown client '{','.join(unknown_clients) or client}'. "
                       f"Expected any of: {', '.join(CLIENTS)}.",
            )
        conds.append(Node.client.in_(clients))
    if networks:
        conds.append(Node.network.in_(networks))
    if cve is not None:
        # Active links only; ids compared case-insensitively (BCADV hashes are
        # lowercase, CVE ids uppercase, users type either).
        conds.append(
            select(NodeVulnerability.node_id)
            .where(
                NodeVulnerability.node_id == Node.id,
                NodeVulnerability.resolved_at.is_(None),
                func.upper(NodeVulnerability.cve_id) == cve.strip().upper(),
            )
            .correlate(Node)
            .exists()
        )
    if reachable_within_hours is not None:
        conds.append(Node.last_reachable_at >= _utcnow() - timedelta(hours=reachable_within_hours))
    if fresh:
        conds.append(NodeRepository.fresh_condition(_utcnow()))
    if blocklisted or blocklist:
        # Reputation lives per IP in ip_reputation; blocklists_json is a JSON
        # list ('[]' when clean), so a hit is a non-empty list / a quoted id.
        rep_cond = (
            IpReputation.blocklists_json.like(f'%"{blocklist}"%')
            if blocklist
            else IpReputation.blocklists_json.notin_(["[]", ""])
        )
        conds.append(Node.ip.in_(select(IpReputation.ip).where(rep_cond)))
    if abuse_min is not None:
        conds.append(Node.ip.in_(
            select(IpReputation.ip).where(IpReputation.abuse_confidence_score >= abuse_min)
        ))
    if reported:
        conds.append(Node.ip.in_(
            select(IpReputation.ip).where(IpReputation.abuse_total_reports > 0)
        ))
    for flag in (risk_flag or []):
        if flag not in RISK_FLAGS:
            raise HTTPException(
                status_code=422,
                detail=f"Unknown risk_flag '{flag}'. Expected one of: {', '.join(RISK_FLAGS)}.",
            )
        if flag == "high_risk_jurisdiction":
            # assess() uppercases geo_country_code; the filter must too.
            conds.append(func.upper(Node.geo_country_code).in_(jurisdictions_from_env()))
        elif flag == "blocklisted":
            conds.append(Node.ip.in_(
                select(IpReputation.ip).where(
                    IpReputation.blocklists_json.notin_(["[]", "", "null"])
                )
            ))
        elif flag == "abuse_reported":
            conds.append(Node.ip.in_(
                select(IpReputation.ip).where(
                    IpReputation.abuse_confidence_score >= abuse_threshold_from_env()
                )
            ))
        elif flag == "tor":
            # Exact quoted tag element: '%tor%' would also match 'monitor'.
            # func.lower keeps it portable (PostgreSQL LIKE is case-sensitive;
            # assess() lowercases tags before comparing).
            conds.append(or_(
                Node.network == "onion",
                func.lower(Node.tags_json).like('%"tor"%'),
                Node.hostname.like("%.onion"),
            ))

    if risk_min is not None:
        # Gated demo path: score filtering happens after classification, so
        # the full filtered set is assessed and sliced in memory.
        all_nodes = list(db.scalars(
            select(Node).where(*conds).order_by(order_fn(sort_col))
        ).all())
        risk_map = _risk_kwargs_for_nodes(db, all_nodes)
        kept = [n for n in all_nodes if risk_map[n.id]["risk_score"] >= risk_min]
        total = len(kept)
        nodes = kept[offset:offset + limit]
    else:
        total = db.scalar(select(func.count()).select_from(Node).where(*conds)) or 0
        stmt = (
            select(Node)
            .where(*conds)
            .order_by(order_fn(sort_col))
            .offset(offset)
            .limit(limit)
        )
        nodes = list(db.scalars(stmt).all())
        risk_map = _risk_kwargs_for_nodes(db, nodes) if risk_unlocked else {}

    response.headers["X-Total-Count"] = str(total)
    # The payload depends on X-API-Key when risk tokens are configured.
    response.headers["Vary"] = "X-API-Key"

    summary = (
        _cve_summary_for_nodes(db, [n.id for n in nodes]) if risk_unlocked else {}
    )

    out: List[NodeOut] = []
    for n in nodes:
        count, top = summary.get(n.id, (0, None))
        out.append(
            _make_node_out(
                n,
                cve_count=count,
                top_cve=top,
                risk=risk_map.get(n.id),
                unlocked=risk_unlocked,
            )
        )
    return out


@router.get("/nodes/{node_id}", response_model=NodeDetailOut, response_model_exclude_unset=True)
def get_node_detail(
    node_id: int,
    response: Response,
    db: Annotated[Session, Depends(get_db)],
    x_api_key: Annotated[Optional[str], Header()] = None,
    include_resolved: Annotated[bool, Query(description="Include resolved CVE links")] = False,
):
    repo = NodeRepository(db)
    node = repo.get_by_id(node_id)
    if node is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Node not found.")

    response.headers["Vary"] = "X-API-Key"

    unlocked = is_risk_token(x_api_key)

    cve_links: List[CVELink] = []
    top: Optional[CVESummary] = None
    active_count = 0
    if unlocked:
        vuln_repo = VulnerabilityRepository(db)
        links = vuln_repo.get_links_for_node(node, include_resolved=include_resolved)

        cve_ids = [link.cve_id for link in links]
        catalog = {
            cve.cve_id: cve
            for cve in db.scalars(select(CVEEntry).where(CVEEntry.cve_id.in_(cve_ids))).all()
        } if cve_ids else {}

        for link in links:
            entry = catalog.get(link.cve_id)
            cve_links.append(CVELink(
                cve_id=link.cve_id,
                severity=entry.severity if entry else "UNKNOWN",
                cvss_score=entry.cvss_score if entry else None,
                description=entry.description if entry else None,
                detected_at=link.detected_at.isoformat() if link.detected_at else None,
                detected_version=link.detected_version,
                resolved_at=link.resolved_at.isoformat() if link.resolved_at else None,
            ))

        cve_links.sort(
            key=lambda c: (c.resolved_at is not None, -(c.cvss_score or -1)),
        )

        active_links = [c for c in cve_links if c.resolved_at is None]
        active_count = len(active_links)
        if active_links:
            first = active_links[0]
            top = CVESummary(cve_id=first.cve_id, severity=first.severity, cvss_score=first.cvss_score)

    rep_row = ReputationRepository(db).get_by_ip(node.ip) if unlocked else None

    risk: Optional[Dict[str, Any]] = None
    if unlocked:
        a = assess(
            geo_country_code=node.geo_country_code,
            tags_json=node.tags_json,
            hostname=node.hostname,
            network=node.network,
            abuse_confidence_score=rep_row.abuse_confidence_score if rep_row else None,
            blocklists=ReputationRepository.blocklists_of(rep_row) if rep_row else None,
        )
        risk = dict(
            risk_flags=[
                RiskFlagOut(name=f.name, confidence=f.confidence, detail=f.detail)
                for f in a.flags
            ],
            risk_score=a.score,
            risk_details=a.details,
            risk_updated_at=a.updated_at,
        )

    kwargs = _node_out_kwargs(node, unlocked=unlocked)
    if unlocked:
        kwargs.update(
            has_exposed_rpc=node.has_exposed_rpc,
            cve_count=active_count,
            top_cve=top,
            cves=cve_links,
            # Per-IP reputation is targeting-relevant: gated like the
            # exploitability fields (unset without a risk token).
            reputation=_reputation_out(rep_row),
        )
    if unlocked:
        # Per-source coverage of one node is a per-node record (data-policy):
        # gated. Its reachability summary (last_reachable_at) stays public.
        kwargs["sightings"] = [
            SightingOut(source=s.source, first_seen=s.first_seen.isoformat(),
                        last_seen=s.last_seen.isoformat())
            for s in db.scalars(
                select(NodeSighting).where(NodeSighting.node_id == node.id)
                .order_by(NodeSighting.last_seen.desc())
            ).all()
        ]
    return NodeDetailOut(**kwargs, **(risk or {}))


@router.get(
    "/nodes/{node_id}/geo",
    response_model=NodeGeoOut,
    response_model_exclude_unset=True,
)
def get_node_geo(
    node_id: int,
    response: Response,
    db: Session = Depends(get_db),
    x_api_key: Optional[str] = Header(None),
):
    repo = NodeRepository(db)
    node = repo.get_by_id(node_id)
    if node is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Node not found.")
    response.headers["Vary"] = "X-API-Key"
    kwargs = dict(
        id=node.id,
        ip=node.ip,
        country_code=node.country_code,
        country_name=node.country_name,
        geo_country_code=getattr(node, "geo_country_code", None),
        geo_country_name=getattr(node, "geo_country_name", None),
        asn=node.asn,
        asn_name=node.asn_name,
    )
    if is_risk_token(x_api_key):
        kwargs.update(_precise_geo_kwargs(node))
    return NodeGeoOut(**kwargs)
