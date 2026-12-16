"""Node distribution and exposure fingerprints (openspec node-distro-fingerprint).

Pure, stdlib-only, so that ``scripts/coexposure_report.py`` can load it by
path without importing the ``src`` package.

- ``service_identity_fields``: the short identifying fields kept from one
  Shodan service (HTTP title and server, TLS certificate subject and issuer).
- ``load_rules`` / ``fingerprint``: rules from
  ``config/node_distro_fingerprints.json``. A rule matches when every
  condition of at least one of its ``match`` groups holds.
- ``is_tarpit``: hosts answering on more ports than
  ``FINGERPRINT_TARPIT_PORTS`` (default 100) are noise, not nodes, and match
  no rule.

Per-IP results are Shodan per-host data: token-gated like ``open_ports``,
never in a public payload (docs/data-policy.md). Only aggregates are public.
"""
import json
import os
import re
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

RULES_PATH = Path(__file__).resolve().parent.parent / "config" / "node_distro_fingerprints.json"
DEFAULT_TARPIT_PORTS = 100
FIELD_MAX = 200
KINDS = ("distro", "exposure")
# Condition keys that test a recorded text field (regex, case-insensitive),
# mapped to the service-entry keys they read.
TEXT_KEYS = {
    "title": ("http_title",),
    "server": ("http_server",),
    "tls_o": ("tls_subject_o", "tls_issuer_o"),
    "tls_cn": ("tls_subject_cn",),
    "product": ("product",),
}
_CONTROL = re.compile(r"[\x00-\x1f\x7f]+")


class RuleError(ValueError):
    """A fingerprint rule in the config is malformed."""


def _clean(value: Any) -> Optional[str]:
    if not isinstance(value, str):
        return None
    value = _CONTROL.sub(" ", value).strip()
    return value[:FIELD_MAX] or None


def service_identity_fields(service: Dict[str, Any]) -> Dict[str, str]:
    """Identifying fields of one Shodan service, omitting absent ones."""
    http = service.get("http") or {}
    cert = (service.get("ssl") or {}).get("cert") or {}
    subject = cert.get("subject") or {}
    issuer = cert.get("issuer") or {}
    candidates = {
        "http_title": http.get("title") if isinstance(http, dict) else None,
        "http_server": http.get("server") if isinstance(http, dict) else None,
        "tls_subject_cn": subject.get("CN") if isinstance(subject, dict) else None,
        "tls_subject_o": subject.get("O") if isinstance(subject, dict) else None,
        "tls_issuer_o": issuer.get("O") if isinstance(issuer, dict) else None,
    }
    out = {}
    for key, raw in candidates.items():
        value = _clean(raw)
        if value:
            out[key] = value
    return out


def tarpit_threshold(raw: Optional[str] = None) -> int:
    """FINGERPRINT_TARPIT_PORTS from `raw` (e.g. read from .env by the
    standalone report) or the environment; default for missing/invalid."""
    if raw is None:
        raw = os.environ.get("FINGERPRINT_TARPIT_PORTS", "")
    try:
        value = int(str(raw).strip())
    except ValueError:
        return DEFAULT_TARPIT_PORTS
    return value if value > 0 else DEFAULT_TARPIT_PORTS


def _valid_port(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _services(services: Optional[Iterable[Any]]) -> List[Dict[str, Any]]:
    """Service entries with an integer port; malformed entries (a list or a
    string as port, non-objects) are dropped so they can never break a
    snapshot."""
    if not isinstance(services, (list, tuple)):
        return []
    return [s for s in services if isinstance(s, dict) and _valid_port(s.get("port"))]


def open_ports(services: Optional[Iterable[Any]]) -> set:
    return {s["port"] for s in _services(services)}


def is_tarpit(services: Optional[Iterable[Any]], threshold: Optional[int] = None) -> bool:
    """More distinct open ports than the threshold: a host that answers on
    everything (tarpit or honeypot), not a node with a real service set."""
    return len(open_ports(services)) > (threshold or tarpit_threshold())


def _compile_condition(rule_id: str, cond: Any) -> Dict[str, Any]:
    if not isinstance(cond, dict) or not cond:
        raise RuleError(f"{rule_id}: a condition must be a non-empty object")
    unknown = set(cond) - set(TEXT_KEYS) - {"port", "ports_all"}
    if unknown:
        raise RuleError(f"{rule_id}: unknown condition keys {sorted(unknown)}")
    compiled: Dict[str, Any] = {}
    if "port" in cond:
        ports = cond["port"] if isinstance(cond["port"], list) else [cond["port"]]
        if not ports or not all(isinstance(p, int) for p in ports):
            raise RuleError(f"{rule_id}: port must be an int or a list of ints")
        compiled["port"] = set(ports)
    if "ports_all" in cond:
        ports = cond["ports_all"]
        if not isinstance(ports, list) or not ports or not all(isinstance(p, int) for p in ports):
            raise RuleError(f"{rule_id}: ports_all must be a non-empty list of ints")
        compiled["ports_all"] = set(ports)
    texts = {}
    for key in TEXT_KEYS:
        if key in cond:
            try:
                texts[key] = re.compile(str(cond[key]), re.IGNORECASE)
            except re.error as exc:
                raise RuleError(f"{rule_id}: bad {key} regex: {exc}") from exc
    if "port" in compiled and not texts:
        raise RuleError(f"{rule_id}: 'port' needs a text condition (use ports_all for open ports)")
    compiled["text"] = texts
    return compiled


def _compile_rule(raw: Any) -> Dict[str, Any]:
    if not isinstance(raw, dict) or not raw.get("id"):
        raise RuleError("every rule needs an id")
    rid = str(raw["id"])
    if not str(raw.get("source") or "").strip():
        raise RuleError(f"{rid}: missing source")
    kind = raw.get("kind")
    if kind not in KINDS:
        raise RuleError(f"{rid}: kind must be one of {KINDS}")
    groups = raw.get("match")
    if not isinstance(groups, list) or not groups:
        raise RuleError(f"{rid}: match must be a non-empty list of groups")
    compiled_groups = []
    for group in groups:
        if not isinstance(group, list) or not group:
            raise RuleError(f"{rid}: each match group must be a non-empty list of conditions")
        conds = [_compile_condition(rid, c) for c in group]
        if kind == "distro" and not any(c["text"] for c in conds):
            raise RuleError(f"{rid}: a distro group needs a title, server, certificate or product condition")
        compiled_groups.append(conds)
    verified = raw.get("verified", False)
    if not isinstance(verified, bool):
        raise RuleError(f"{rid}: verified must be true or false")
    return {
        "id": rid,
        "label": str(raw.get("label") or rid),
        "kind": kind,
        "source": str(raw["source"]),
        "verified": verified,
        "groups": compiled_groups,
    }


def load_rules(path: Optional[Path] = None) -> List[Dict[str, Any]]:
    """Load and validate the rules; raises RuleError naming the bad rule."""
    data = json.loads(Path(path or RULES_PATH).read_text(encoding="utf-8"))
    rules = [_compile_rule(r) for r in data.get("rules", [])]
    ids = [r["id"] for r in rules]
    if len(ids) != len(set(ids)):
        raise RuleError("duplicate rule ids")
    return rules


def _condition_holds(cond: Dict[str, Any], services: List[Dict[str, Any]], ports: set) -> bool:
    if "ports_all" in cond and not cond["ports_all"] <= ports:
        return False
    texts = cond["text"]
    if not texts:
        return True
    for svc in services:
        if "port" in cond and svc.get("port") not in cond["port"]:
            continue
        # A text condition needs a recorded, non-empty field: an absent title
        # must not satisfy a pattern such as "^$".
        if all(any(isinstance(svc.get(field), str) and svc[field] and rx.search(svc[field])
                   for field in TEXT_KEYS[key])
               for key, rx in texts.items()):
            return True
    return False


def fingerprint(services: Optional[Iterable[Any]], rules: List[Dict[str, Any]],
                threshold: Optional[int] = None) -> List[str]:
    """Ids of every rule the services satisfy; none for a tarpit."""
    svcs = _services(services)
    if not svcs or is_tarpit(svcs, threshold):
        return []
    ports = open_ports(svcs)
    return [
        rule["id"] for rule in rules
        if any(all(_condition_holds(c, svcs, ports) for c in group) for group in rule["groups"])
    ]


def has_identity_fields(services: Optional[Iterable[Any]]) -> bool:
    """At least one service carries a title, server or certificate field."""
    keys = ("http_title", "http_server", "tls_subject_cn", "tls_subject_o", "tls_issuer_o")
    return any(svc.get(k) for svc in _services(services) for k in keys)
