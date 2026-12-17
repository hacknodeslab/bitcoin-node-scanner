"""
GET /api/v1/vulnerabilities — cached Bitcoin CVE entries from NVD.
GET /api/v1/vulnerabilities/{cve_id}/nodes — nodes currently affected by a CVE.
"""
import json
from typing import Any, List, Optional

from fastapi import APIRouter, Depends, Header, HTTPException, status
from pydantic import BaseModel
from sqlalchemy.orm import Session

from ...db.repositories import VulnerabilityRepository
from ...nvd.models import NVDAPIError
from ...nvd.service import NVDService
from ..auth import is_risk_token
from .nodes import get_db

router = APIRouter()


class CVEEntryOut(BaseModel):
    cve_id: str
    published: Optional[str] = None
    last_modified: Optional[str] = None
    severity: str
    cvss_score: Optional[float] = None
    description: Optional[str] = None
    affected_versions: Optional[List[Any]] = None
    fetched_at: str
    affected_node_count: int
    # nvd | bitcoincore | both — lets clients match the cve-exposure
    # endpoint's advisories-only default policy.
    source: str
    # bitcoincore.org advisory page when the entry came from an advisory;
    # the NVD detail page may not exist for those (link there would be dead).
    advisory_url: Optional[str] = None


class VulnerabilitiesOut(BaseModel):
    total: int
    items: List[CVEEntryOut]


class AffectedNodeOut(BaseModel):
    id: int
    ip: str
    port: int
    version: Optional[str] = None
    risk_level: Optional[str] = None
    country_name: Optional[str] = None
    last_seen: Optional[str] = None


class AffectedNodesOut(BaseModel):
    cve_id: str
    total: int
    nodes: List[AffectedNodeOut]


@router.get(
    "/vulnerabilities",
    response_model=VulnerabilitiesOut,
)
def get_vulnerabilities(db: Session = Depends(get_db)):
    service = NVDService(db)
    try:
        entries = service.get_vulnerabilities(allow_refresh=False)
    except NVDAPIError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="NVD API unavailable and no cached data",
        ) from exc

    # One grouped query for every CVE's active node count — no N+1.
    affected_counts = VulnerabilityRepository(db).count_affected_nodes_by_cve()

    items: List[CVEEntryOut] = []
    for e in entries:
        affected: Optional[List[Any]] = None
        if e.affected_versions:
            try:
                affected = json.loads(e.affected_versions)
            except (ValueError, TypeError):
                affected = None

        items.append(
            CVEEntryOut(
                cve_id=e.cve_id,
                published=e.published.isoformat() if e.published else None,
                last_modified=e.last_modified.isoformat() if e.last_modified else None,
                severity=e.severity,
                cvss_score=e.cvss_score,
                description=e.description,
                affected_versions=affected,
                fetched_at=e.fetched_at.isoformat(),
                affected_node_count=affected_counts.get(e.cve_id, 0),
                source=e.source,
                advisory_url=e.advisory_url,
            )
        )

    return VulnerabilitiesOut(total=len(items), items=items)


@router.get(
    "/vulnerabilities/{cve_id}/nodes",
    response_model=AffectedNodesOut,
)
def get_affected_nodes(
    cve_id: str,
    db: Session = Depends(get_db),
    x_api_key: Optional[str] = Header(None),
):
    # Per-IP CVE linkage is gated like the other exploitability data.
    if not is_risk_token(x_api_key):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Gated endpoint: a risk access token is required.",
        )
    repo = VulnerabilityRepository(db)
    cve = repo.find_by_cve_id(cve_id)
    if cve is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"CVE {cve_id} not found in catalog",
        )
    nodes = repo.get_nodes_by_cve(cve)
    items = [
        AffectedNodeOut(
            id=n.id,
            ip=n.ip,
            port=n.port,
            version=n.version,
            risk_level=n.risk_level,
            country_name=n.country_name,
            last_seen=n.last_seen.isoformat() if n.last_seen else None,
        )
        for n in nodes
    ]
    return AffectedNodesOut(cve_id=cve.cve_id, total=len(items), nodes=items)
