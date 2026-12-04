"""Composite risk classification for nodes, from infrastructure signals only.

Flags are infra-descriptive, never accusatory: a node in an embargoed
jurisdiction is not itself a sanctioned entity, Tor is a privacy tool, and an
AbuseIPDB report is a heuristic. Each flag carries a confidence level: `high`
for deterministic signals, `medium` for heuristic ones.

Everything is env-tunable so the demo can be adjusted without code changes:

- RISK_JURISDICTION_LIST: comma-separated ISO country codes flagged as
  `high_risk_jurisdiction` (default: the OFAC-embargoed set CU, IR, KP, SY).
- RISK_ABUSE_THRESHOLD: AbuseIPDB confidence score that triggers
  `abuse_reported` (default 50).
- RISK_WEIGHT_BLOCKLISTED (40), RISK_WEIGHT_JURISDICTION (25),
  RISK_WEIGHT_ABUSE_MAX (25), RISK_WEIGHT_TOR (5): per-flag score weights;
  `abuse_reported` is scaled 0..RISK_WEIGHT_ABUSE_MAX by the AbuseIPDB score.

The score is additive, clamped to [0, 100]. Invalid integer env values fall
back to their defaults (with a warning) instead of 500-ing every request.
"""

import json
import logging
import os
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

logger = logging.getLogger(__name__)

# OFAC-embargoed jurisdictions (comprehensive embargoes). Tune via env — this
# is geography, never an entity designation.
DEFAULT_JURISDICTIONS = "CU,IR,KP,SY"

DEFAULT_WEIGHTS: Dict[str, int] = {
    "blocklisted": 40,
    "high_risk_jurisdiction": 25,
    "abuse_reported": 25,  # scaled 0..weight by the AbuseIPDB score
    "tor": 5,
}

WEIGHT_ENV_VARS = {
    "blocklisted": "RISK_WEIGHT_BLOCKLISTED",
    "high_risk_jurisdiction": "RISK_WEIGHT_JURISDICTION",
    "abuse_reported": "RISK_WEIGHT_ABUSE_MAX",
    "tor": "RISK_WEIGHT_TOR",
}

CONFIDENCE_HIGH = "high"
CONFIDENCE_MEDIUM = "medium"


@dataclass
class RiskFlag:
    name: str
    confidence: str
    detail: str


@dataclass
class RiskAssessment:
    flags: List[RiskFlag] = field(default_factory=list)
    score: int = 0
    details: Dict[str, Any] = field(default_factory=dict)
    updated_at: str = ""


def _env_int(name: str, default: int) -> int:
    """Int env var with fallback: a malformed value warns and uses default."""
    raw = os.getenv(name)
    if raw is None:
        return default
    try:
        return int(raw)
    except ValueError:
        logger.warning("invalid %s=%r; using default %d", name, raw, default)
        return default


def jurisdictions_from_env() -> List[str]:
    raw = os.getenv("RISK_JURISDICTION_LIST", DEFAULT_JURISDICTIONS)
    return [c.strip().upper() for c in raw.split(",") if c.strip()]


def abuse_threshold_from_env() -> int:
    return _env_int("RISK_ABUSE_THRESHOLD", 50)


def weights_from_env() -> Dict[str, int]:
    weights = {}
    for flag, default in DEFAULT_WEIGHTS.items():
        weights[flag] = _env_int(WEIGHT_ENV_VARS[flag], default)
    return weights


def _is_tor(tags: Optional[List[str]], hostname: Optional[str],
            network: Optional[str] = None) -> bool:
    # An onion address is Tor by definition (peer sightings).
    if network == "onion":
        return True
    # Lowercase the hostname: the API filter matches case-insensitively
    # (SQLite LIKE), so the classifier must agree on e.g. "X.ONION".
    if hostname and hostname.lower().endswith(".onion"):
        return True
    return any(t.lower() == "tor" for t in (tags or []))


def _parse_tags(tags_json: Optional[str]) -> Optional[List[str]]:
    if not tags_json:
        return None
    try:
        value = json.loads(tags_json)
    except (ValueError, TypeError):
        return None
    return value if isinstance(value, list) else None


def assess(
    *,
    geo_country_code: Optional[str],
    tags_json: Optional[str],
    hostname: Optional[str],
    network: Optional[str] = None,
    abuse_confidence_score: Optional[int] = None,
    blocklists: Optional[List[str]] = None,
    jurisdictions: Optional[List[str]] = None,
    abuse_threshold: Optional[int] = None,
    weights: Optional[Dict[str, int]] = None,
) -> RiskAssessment:
    """Classify one node from its infrastructure signals.

    Inputs are plain values (no ORM dependency) so the same computation works
    for a single node or a bulk list.
    """
    jurisdictions = jurisdictions if jurisdictions is not None else jurisdictions_from_env()
    abuse_threshold = abuse_threshold if abuse_threshold is not None else abuse_threshold_from_env()
    weights = weights if weights is not None else weights_from_env()

    flags: List[RiskFlag] = []
    details: Dict[str, Any] = {}
    score = 0

    if geo_country_code and geo_country_code.upper() in jurisdictions:
        flags.append(RiskFlag(
            name="high_risk_jurisdiction",
            confidence=CONFIDENCE_HIGH,
            detail=f"IP geolocates to {geo_country_code.upper()}, on the configured "
                   "high-risk jurisdiction list (geography, not an entity designation)",
        ))
        details["jurisdiction"] = geo_country_code.upper()
        score += weights["high_risk_jurisdiction"]

    if blocklists:
        flags.append(RiskFlag(
            name="blocklisted",
            confidence=CONFIDENCE_HIGH,
            detail=f"IP appears on blocklists: {', '.join(blocklists)}",
        ))
        details["blocklists"] = blocklists
        score += weights["blocklisted"]

    if abuse_confidence_score is not None and abuse_confidence_score >= abuse_threshold:
        flags.append(RiskFlag(
            name="abuse_reported",
            confidence=CONFIDENCE_MEDIUM,
            detail=f"AbuseIPDB confidence score {abuse_confidence_score} "
                   f"(threshold {abuse_threshold}); heuristic, reports may be noisy",
        ))
        details["abuse_confidence_score"] = abuse_confidence_score
        score += round(weights["abuse_reported"] * abuse_confidence_score / 100)

    tags = _parse_tags(tags_json)
    if _is_tor(tags, hostname, network):
        flags.append(RiskFlag(
            name="tor",
            confidence=CONFIDENCE_HIGH,
            detail="Tor signal (tags include 'tor' or .onion hostname); "
                   "a privacy tool, not a risk indicator on its own",
        ))
        score += weights["tor"]

    score = max(0, min(score, 100))
    return RiskAssessment(
        flags=flags,
        score=score,
        details=details,
        updated_at=datetime.now(timezone.utc).isoformat(),
    )
