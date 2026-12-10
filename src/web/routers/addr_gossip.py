"""
GET /api/v1/addr-gossip/fleets — aggregate fleet metrics from peer-observer
ADDR gossip (openspec addr-gossip-export).

Aggregates only: distinct-address counts per distinctive port, network split
and service-flags histogram over a sliding 7-day window. No individual
address is ever returned, not even behind a risk token — gossip addresses are
someone else's infrastructure data.
"""
from typing import Dict, List, Optional

from fastapi import APIRouter, Depends
from pydantic import BaseModel
from sqlalchemy.orm import Session

from ...db.repositories.addr_gossip_repository import fleets_summary
from ...peers.addr_gossip import fleet_ports, window_days
from .nodes import get_db

router = APIRouter()

VANTAGE_WARNING = (
    "Counts come from a single peer-observer vantage point and are estimates; "
    "fleet counts decay as distributions adopt discover=0 fixes."
)


class FleetPort(BaseModel):
    port: int
    label: str
    distinct_addresses: int
    by_network: Dict[str, int]


class FleetsResponse(BaseModel):
    window: str = "7d"
    window_days: int
    fleets: List[FleetPort]
    services_histogram: Dict[str, int]
    last_import: Optional[str] = None
    warning: str = VANTAGE_WARNING


@router.get("/addr-gossip/fleets", response_model=FleetsResponse)
def get_addr_gossip_fleets(db: Session = Depends(get_db)) -> FleetsResponse:
    """7-day fleet aggregates from addr gossip (aggregates only, public)."""
    summary = fleets_summary(db, window_days(), fleet_ports())
    last_import = summary["last_import"]
    return FleetsResponse(
        window_days=summary["window_days"],
        fleets=summary["fleets"],
        services_histogram=summary["services_histogram"],
        last_import=last_import.isoformat() if last_import else None,
    )
