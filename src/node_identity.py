"""What a scanned service actually is — from the evidence Shodan recorded.

Two questions every classification path needs answered the same way:

* Is this a Bitcoin Core-family node, and which Core version? Decided only
  from the P2P user-agent the node announces (``/Satoshi:X.Y.Z/``, with Knots
  or vendor suffixes). Shodan's ``version`` field is service-agnostic — it is
  ``0.6`` for SimpleHTTPServer and the *protocol* version (``70016``) for
  Bitcoin nodes found by host lookup — so it never decides Core membership.
* Is the Bitcoin Core JSON-RPC interface exposed? Decided only from the
  JSON-RPC HTTP signature (``WWW-Authenticate: Basic realm="jsonrpc"``).
  Something answering on port 8332 is not evidence by itself.

Pure functions, no I/O: the scanner, the importers and the DB backfills all
call these so their answers cannot drift apart.
"""
import re
from typing import Optional

RPC_PORT = 8332

# /Satoshi:30.2.0/  /Satoshi:29.3.0/Knots:20260210/  /Satoshi:29.1.knots20250903/  /Satoshi:28.1.0(FutureBit-Apollo-Node)/  /Satoshi:0.19.0.1/
_CORE_UA_RE = re.compile(r"^/Satoshi:(\d{1,4}\.\d{1,4}(?:\.\d{1,4}){0,2})(?:\.[kK]nots\d+)?(?:\([^)/]*\))?/")
# Shodan's Bitcoin module banner: "Bitcoin:\n  User-Agent: /Satoshi:25.1.0/\n ...",
# or a banner that is the bare subversion string ("/Satoshi:25.0.0/...").
_BANNER_UA_RE = re.compile(r"User-Agent:\s*(/\S+/)|^\s*(/Satoshi:\S+/)")
# Bitcoin Core's 401 challenge: the header itself, Basic scheme, realm exactly "jsonrpc".
_JSONRPC_RE = re.compile(
    r'^\s*WWW-Authenticate:\s*Basic\s+realm\s*=\s*"jsonrpc"\s*(?:,|$)',
    re.IGNORECASE | re.MULTILINE,
)

EVIDENCE_VERIFIED = "verified"
EVIDENCE_UNVERIFIED = "unverified"
EVIDENCE_OTHER_SERVICE = "other_service"
EVIDENCE_P2P = "p2p"


def effective_user_agent(user_agent: Optional[str], banner: Optional[str] = None) -> str:
    """The node's P2P user-agent: the stored one, else the one in the banner."""
    ua = (user_agent or "").strip()
    if ua:
        return ua
    m = _BANNER_UA_RE.search(banner or "")
    return (m.group(1) or m.group(2)) if m else ""


def core_version(user_agent: Optional[str], banner: Optional[str] = None) -> Optional[str]:
    """Bitcoin Core version announced in the user-agent, or None if not Core family."""
    m = _CORE_UA_RE.match(effective_user_agent(user_agent, banner))
    return m.group(1) if m else None


def stored_core_version(user_agent: Optional[str], banner: Optional[str] = None) -> Optional[str]:
    """The Core version to store in ``nodes.version``: from the user-agent, or
    from the banner's ``User-Agent:`` line when the stored value is not a P2P
    user-agent (Shodan's ``product`` is sometimes a label such as
    ``Bitcoin Core``). A real user-agent (``/.../``) always wins, so a non-Core
    one (``/bcoin:2.2.0/``) is never replaced by a stale Core banner."""
    ua = (user_agent or "").strip()
    if ua.startswith("/"):
        return core_version(ua, None)
    return core_version(None, banner)


# Implementations we name; anything else with a user-agent is "other".
CLIENTS = ("core", "knots", "btcd", "bcoin", "other")
_KNOTS_RE = re.compile(r"/Knots:|\.knots\d", re.IGNORECASE)


def _identity_user_agent(user_agent: Optional[str], banner: Optional[str]) -> str:
    """Same evidence order as stored_core_version: a real P2P user-agent
    (``/.../``) wins; else the banner's ``User-Agent:`` line."""
    ua = (user_agent or "").strip()
    if ua.startswith("/"):
        return ua
    return effective_user_agent(None, banner)


def client_family(user_agent: Optional[str], banner: Optional[str] = None) -> Optional[str]:
    """Node implementation from the P2P user-agent (#132): ``core``,
    ``knots`` (Core-family with a Knots marker), ``btcd``, ``bcoin``,
    ``other``, or None when there is no user-agent at all."""
    ua = _identity_user_agent(user_agent, banner)
    if not ua:
        return None
    if _CORE_UA_RE.match(ua):
        return "knots" if _KNOTS_RE.search(ua) else "core"
    lower = ua.lower()
    if "/btcd:" in lower:
        return "btcd"
    if lower.startswith("/bcoin:"):
        return "bcoin"
    return "other"


_PROTOCOL_VERSION_RE = re.compile(r"^\s*(\d{5,6})\s*$")


def protocol_version_from(value) -> Optional[int]:
    """Shodan's ``version`` for a Bitcoin node is the P2P protocol version
    (``70016``): return it as an int, None for anything else (``0.6``, ``""``)."""
    if isinstance(value, int) and not isinstance(value, bool):
        return value if 10000 <= value <= 999999 else None
    m = _PROTOCOL_VERSION_RE.match(str(value or ""))
    return int(m.group(1)) if m else None


def is_core_family(user_agent: Optional[str], banner: Optional[str] = None) -> bool:
    return core_version(user_agent, banner) is not None


def has_jsonrpc_signature(banner: Optional[str]) -> bool:
    return bool(banner) and bool(_JSONRPC_RE.search(banner))


def rpc_evidence(
    port: Optional[int],
    banner: Optional[str],
    user_agent: Optional[str],
) -> Optional[str]:
    """Classify RPC exposure evidence.

    Returns ``"verified"`` when the JSON-RPC signature is in the banner (any
    port). On the RPC port without it: ``"p2p"`` (a Core node listening P2P
    there), ``"other_service"`` (an identified product or any other recorded
    answer) or ``"unverified"`` (empty banner and no product). ``None`` off
    the RPC port.
    """
    if has_jsonrpc_signature(banner):
        return EVIDENCE_VERIFIED
    if port != RPC_PORT:
        return None
    if core_version(user_agent, banner):
        return EVIDENCE_P2P
    # Bitcoin Core's RPC server is HTTP and answers an unauthenticated request
    # with the jsonrpc realm. Any other recorded answer (SSH, VNC, TLS, another
    # HTTP server, raw bytes) or an identified product is some other service.
    if (user_agent or "").strip() or (banner or "").strip():
        return EVIDENCE_OTHER_SERVICE
    return EVIDENCE_UNVERIFIED


def has_exposed_rpc(port: Optional[int], banner: Optional[str], user_agent: Optional[str]) -> bool:
    return rpc_evidence(port, banner, user_agent) == EVIDENCE_VERIFIED
