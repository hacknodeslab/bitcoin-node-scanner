"""Peer sightings: one record per (address, port, source) seen answering a P2P
handshake, shared by every peer source (openspec peer-observer-altbitnodes-merge).

A sighting is only produced while fresh: ``seen_at >= now - PEER_FRESH_HOURS``
(default 48). Adapters apply the window themselves so stale rows never leave
them. Addresses are normalised here so the same node reported by two sources
(bracketed vs unbracketed IPv6, upper-case onion, ...) merges into one key.

Networks: ``ipv4``, ``ipv6``, ``onion`` (v3 only), ``i2p`` (``*.b32.i2p``),
``cjdns`` (``fc00::/8``). Only ipv4/ipv6 are ever sent to IP-based services.
"""
from __future__ import annotations

import ipaddress
import json
import os
import re
import tempfile
from collections import Counter
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Dict, Iterable, Iterator, List, Optional, Tuple

DEFAULT_FRESH_HOURS = 48
# Column widths (nodes / node_sightings). Peer data is third-party text: a
# user-agent may legitimately be 256 chars (Core's MAX_SUBVERSION_LENGTH).
MAX_USER_AGENT = 255
MAX_SERVICES = 50
MAX_SOURCE = 40
NETWORKS = ("ipv4", "ipv6", "onion", "i2p", "cjdns")
IP_NETWORKS = ("ipv4", "ipv6")
OVERLAY_NETWORKS = ("onion", "i2p", "cjdns")

_CJDNS = ipaddress.ip_network("fc00::/8")
_ONION_V3 = re.compile(r"^[a-z2-7]{56}\.onion$")
_I2P_B32 = re.compile(r"^[a-z2-7]{52,56}\.b32\.i2p$")


def fresh_hours() -> int:
    """``PEER_FRESH_HOURS`` (default 48); invalid or non-positive → default."""
    try:
        value = int(os.getenv("PEER_FRESH_HOURS", DEFAULT_FRESH_HOURS))
    except ValueError:
        return DEFAULT_FRESH_HOURS
    return value if value > 0 else DEFAULT_FRESH_HOURS


def utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def fresh_cutoff(now: Optional[datetime] = None, hours: Optional[int] = None) -> datetime:
    return (now or utcnow()) - timedelta(hours=hours or fresh_hours())


@dataclass(frozen=True)
class Sighting:
    address: str
    port: int
    network: str
    seen_at: datetime  # naive UTC
    source: str
    user_agent: Optional[str] = None
    protocol_version: Optional[int] = None
    services: Optional[str] = None
    height: Optional[int] = None

    @property
    def key(self) -> Tuple[str, int, str]:
        return self.address, self.port, self.source

    def to_json(self) -> str:
        d = asdict(self)
        d["seen_at"] = self.seen_at.strftime("%Y-%m-%dT%H:%M:%S")
        return json.dumps(d, sort_keys=True)

    @classmethod
    def from_json(cls, line: str) -> "Sighting":
        d = json.loads(line)
        d["seen_at"] = datetime.strptime(d["seen_at"], "%Y-%m-%dT%H:%M:%S")
        return cls(**d)


def is_ip_network(address: str) -> bool:
    """True for a globally routable IPv4/IPv6 address — the only kind ever sent
    to an IP-based service (Shodan, MaxMind, AbuseIPDB, blocklists). CJDNS
    (fc00::/8) is IPv6-shaped but not routable, so it is excluded too."""
    return network_of(address) in IP_NETWORKS


def network_of(address: str) -> Optional[str]:
    """Network of an already-normalised address, else None."""
    lowered = address.lower()
    if _ONION_V3.match(lowered):
        return "onion"
    if _I2P_B32.match(lowered):
        return "i2p"
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return None
    if ip.version == 4:
        return "ipv4"
    return "cjdns" if ip in _CJDNS else "ipv6"


def _normalise_overlay(text: str) -> Tuple[Optional[Tuple[str, str]], Optional[str]]:
    """``.onion`` / ``.i2p`` name → ``(address, network)`` or a reject reason."""
    if text.endswith(".onion"):
        if _ONION_V3.match(text):
            return (text, "onion"), None
        return None, "onion_v2" if re.match(r"^[a-z2-7]{16}\.onion$", text) else "invalid"
    if _I2P_B32.match(text):
        return (text, "i2p"), None
    return None, "invalid"


def _normalise_ip(text: str) -> Tuple[Optional[Tuple[str, str]], Optional[str]]:
    """IP literal → ``(canonical address, network)`` or a reject reason."""
    try:
        ip = ipaddress.ip_address(text)
    except ValueError:
        return None, "invalid"
    if ip.version == 6 and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    if ip.version == 6 and ip in _CJDNS:
        return (str(ip), "cjdns"), None
    if not ip.is_global:
        return None, "non_global"
    return (str(ip), "ipv4" if ip.version == 4 else "ipv6"), None


def _port_ok(port: int, network: str) -> bool:
    # Bitcoin Core announces I2P peers with port 0.
    low = 0 if network == "i2p" else 1
    return low <= port <= 65535


def normalise(host: str, port) -> Tuple[Optional[Tuple[str, int, str]], Optional[str]]:
    """``(address, port, network), None`` or ``None, reason``.

    Reasons: ``onion_v2``, ``non_global``, ``bad_port``, ``invalid``.
    I2P may use port 0 (Bitcoin Core announces I2P with port 0); every other
    network needs 1–65535."""
    if not isinstance(host, str):
        return None, "invalid"
    try:
        port_n = int(port)
    except (TypeError, ValueError):
        return None, "bad_port"
    text = host.strip().strip("[]").lower()
    overlay = text.endswith((".onion", ".i2p"))
    parsed, reason = _normalise_overlay(text) if overlay else _normalise_ip(text)
    if parsed is None:
        return None, reason
    address, network = parsed
    if not _port_ok(port_n, network):
        return None, "bad_port"
    return (address, port_n, network), None


def split_host_port(key: str) -> Tuple[str, str]:
    """``host:port`` → (host, port). Works for ``[v6]:port`` and unbracketed
    ``v6:port`` (the trailing group is always the port)."""
    host, _, port = key.strip().rpartition(":")
    return host, port


@dataclass
class SourceReport:
    """What one adapter did in a run (printed in the fetch summary)."""
    source: str
    status: str = "ok"  # ok | failed | disabled | stale | schema-mismatch
    detail: str = ""
    fresh: int = 0
    stale: int = 0
    rejected: Counter = field(default_factory=Counter)
    by_network: Counter = field(default_factory=Counter)

    def to_dict(self) -> dict:
        return {
            "source": self.source, "status": self.status, "detail": self.detail,
            "fresh": self.fresh, "stale": self.stale,
            "rejected": dict(self.rejected), "by_network": dict(self.by_network),
        }


def clip_fields(fields: dict) -> dict:
    """Truncate free-text sighting fields to their column widths."""
    if isinstance(fields.get("user_agent"), str):
        fields["user_agent"] = fields["user_agent"][:MAX_USER_AGENT]
    if isinstance(fields.get("services"), str):
        fields["services"] = fields["services"][:MAX_SERVICES]
    return fields


class SightingCollector:
    """Applies normalisation + the freshness window for one source and keeps
    the newest sighting per (address, port)."""

    def __init__(self, source: str, cutoff: datetime, report: Optional[SourceReport] = None):
        if len(source) > MAX_SOURCE:
            raise ValueError(f"source name longer than {MAX_SOURCE} chars: {source[:60]}")
        self.source = source
        self.cutoff = cutoff
        self.report = report or SourceReport(source)
        self._best: Dict[Tuple[str, int], Sighting] = {}

    def add(self, host, port, seen_at: datetime, **fields) -> None:
        if seen_at < self.cutoff:
            self.report.stale += 1
            return
        norm, reason = normalise(host, port)
        if norm is None:
            self.report.rejected[reason] += 1
            return
        address, port_n, network = norm
        clean = clip_fields({k: v for k, v in fields.items() if v not in ("", None)})
        sighting = Sighting(address, port_n, network, seen_at, self.source, **clean)
        current = self._best.get((address, port_n))
        if current is None or sighting.seen_at > current.seen_at:
            self._best[(address, port_n)] = sighting

    def sightings(self) -> List[Sighting]:
        out = list(self._best.values())
        self.report.fresh = len(out)
        self.report.by_network = Counter(s.network for s in out)
        return out


def merge(groups: Iterable[Iterable[Sighting]]) -> List[Sighting]:
    """Newest sighting per (address, port, source), across every group."""
    best: Dict[Tuple[str, int, str], Sighting] = {}
    for group in groups:
        for s in group:
            cur = best.get(s.key)
            if cur is None or s.seen_at > cur.seen_at:
                best[s.key] = s
    return sorted(best.values(), key=lambda s: (s.network, s.address, s.port, s.source))


def atomic_write_text(path: Path, write) -> None:
    """Write through a unique temp file in the same directory, then rename:
    concurrent writers never share (or truncate) each other's temp file."""
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            write(fh)
        os.replace(tmp, path)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise


def write_jsonl(path: Path, sightings: Iterable[Sighting]) -> int:
    count = [0]

    def write(fh):
        for s in sightings:
            fh.write(s.to_json() + "\n")
            count[0] += 1

    atomic_write_text(path, write)
    return count[0]


def read_jsonl(path: Path) -> Iterator[Sighting]:
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line:
                yield Sighting.from_json(line)
