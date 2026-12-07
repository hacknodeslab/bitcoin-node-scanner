"""Read-only, aggregate-only infrastructure co-exposure report.

What else do clearnet Bitcoin nodes expose on the same IP? Reads
nodes.open_ports_json / vulns_json / os_info (Shodan host enrichment,
persisted since #72) and prints counts only, never IPs.

Usage (stdlib only, opens the SQLite DB read-only):
    python3 scripts/coexposure_report.py bitcoin_scanner.db
    ssh <ct> 'cd ~/bitcoin-node-scanner && python3 - bitcoin_scanner.db' < scripts/coexposure_report.py

Caveats: Shodan vulns and OpenSSH versions are matched on upstream version
strings, so distro backports (Debian/Ubuntu) show up as false positives; and
behind NAT the extra services may belong to the router, not the node host.
"""
import json
import re
import sqlite3
import sys
from collections import Counter
from pathlib import Path
from typing import Iterable, List, Optional

# Bounded quantifiers: the input is a Shodan banner string, so keep the
# match linear (unbounded \d+\.\d+ under search() can backtrack badly).
OPENSSH_VER = re.compile(r"(?<!\d)(\d{1,2}\.\d{1,2})p\d")

EXTRA_CAP = 10  # "10" in the per-node histogram means 10 or more

QUERY = (
    "select port, user_agent, open_ports_json, vulns_json, os_info, "
    "shodan_checked_at, last_reachable_at "
    "from nodes where is_example=0 and (network in ('ipv4','ipv6') or network is null)"
)


def open_readonly(db_arg: str) -> sqlite3.Connection:
    """Open an existing SQLite file read-only; never creates one."""
    db_path = Path(db_arg).resolve(strict=True)
    if not db_path.is_file():
        raise FileNotFoundError(f"not a file: {db_path}")
    # as_uri() percent-encodes '?' and '#', so the path cannot smuggle URI
    # parameters (e.g. "x.db?mode=rwc") past the read-only mode set here.
    return sqlite3.connect(f"{db_path.as_uri()}?mode=ro", uri=True)


def load_rows(con: sqlite3.Connection) -> List[tuple]:
    return con.execute(QUERY).fetchall()


def _json_list(raw: Optional[str]) -> Optional[list]:
    try:
        value = json.loads(raw) if raw else None
    except ValueError:
        return None
    return value if isinstance(value, list) else None


def openssh_bucket(product_version: str) -> str:
    m = OPENSSH_VER.search(product_version)
    return m.group(1) if m else "other"


def summarise(rows: Iterable[tuple]) -> dict:
    """Aggregate counts over node rows (see QUERY for the column order)."""
    rows = list(rows)
    with_ports = [r for r in rows if r[2]]
    s = {
        "total": len(rows),
        "with_ports": len(with_ports),
        "core": sum(1 for r in with_ports if (r[1] or "").startswith("/Satoshi:")),
        "reachable": sum(1 for r in with_ports if r[6]),
        "checked_range": None,
        "any_extra": 0,
        "extra_count": Counter(),
        "svc_nodes": Counter(),
        "port_nodes": Counter(),
        "ssh_ver": Counter(),
        "http_prod": Counter(),
        "vuln_nodes": 0,
        "vulns": Counter(),
        "os": Counter(),
        "openssh": Counter(),
    }
    checked = sorted(r[5][:10] for r in with_ports if r[5])
    if checked:
        s["checked_range"] = (checked[0], checked[-1])

    for port, _ua, ports_json, vulns_json, os_info, *_ in with_ports:
        s["os"][os_info or "(none)"] += 1
        vulns = _json_list(vulns_json)
        if vulns:
            s["vuln_nodes"] += 1
            s["vulns"].update(set(vulns))

        services = _json_list(ports_json)
        if services is None:
            continue
        others = [
            svc for svc in services
            if isinstance(svc, dict)
            and svc.get("port") != port
            and (svc.get("service") or "") != "bitcoin"
        ]
        s["extra_count"][min(len(others), EXTRA_CAP)] += 1
        if others:
            s["any_extra"] += 1
        mods, extra_ports = set(), set()
        for svc in others:
            mod = (svc.get("service") or "?").lower()
            mods.add(mod)
            extra_ports.add(svc.get("port"))
            prod = (svc.get("product") or "").strip()
            ver = (svc.get("version") or "").strip()
            if mod == "ssh" or svc.get("port") == 22:
                key = f"{prod} {ver}".strip() or "(no banner)"
                s["ssh_ver"][key] += 1
                s["openssh"][openssh_bucket(key)] += 1
            if mod.startswith("http"):
                s["http_prod"][prod or "(unknown)"] += 1
        s["svc_nodes"].update(mods)
        s["port_nodes"].update(extra_ports)
    return s


def render(s: dict) -> str:
    n = s["with_ports"] or 1

    def pct(k: int) -> str:
        return f"{k:6d}  {100 * k / n:5.1f}%"

    out = [
        f"clearnet nodes: {s['total']}",
        f"  with open_ports_json: {s['with_ports']}  (Core UA: {s['core']})",
    ]
    if s["checked_range"]:
        out.append(f"  shodan_checked_at range: {s['checked_range'][0]} .. {s['checked_range'][1]}")
    out += [
        f"  of those with last_reachable_at set: {s['reachable']}",
        "",
        f"nodes exposing >=1 service besides Bitcoin P2P: {pct(s['any_extra'])}",
        f"\nextra services per node ({EXTRA_CAP} = {EXTRA_CAP}+):",
    ]
    out += [f"  {k:2d}: {pct(s['extra_count'][k])}" for k in sorted(s["extra_count"])]
    out.append("\ntop service modules (nodes):")
    out += [f"  {m:20s} {pct(c)}" for m, c in s["svc_nodes"].most_common(25)]
    out.append("\ntop extra ports (nodes):")
    out += [f"  {str(p):8s} {pct(c)}" for p, c in s["port_nodes"].most_common(25)]
    out.append("\nSSH product/version (services):")
    out += [f"  {v[:50]:50s} {c}" for v, c in s["ssh_ver"].most_common(25)]
    out.append("\nHTTP products (services):")
    out += [f"  {v[:50]:50s} {c}" for v, c in s["http_prod"].most_common(25)]
    out.append(f"\nnodes with Shodan host vulns: {pct(s['vuln_nodes'])}")
    out += [f"  {v:20s} {c}" for v, c in s["vulns"].most_common(20)]
    out.append("\nos_info:")
    out += [f"  {v[:40]:40s} {c}" for v, c in s["os"].most_common(10)]
    out.append("\nOpenSSH upstream versions (services; distro backports NOT accounted for):")
    out += [f"  {v:10s} {c}" for v, c in s["openssh"].most_common(20)]
    return "\n".join(out)


def main(argv: List[str]) -> int:
    db_arg = argv[1] if len(argv) > 1 else "bitcoin_scanner.db"
    try:
        con = open_readonly(db_arg)
    except (FileNotFoundError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    try:
        print(render(summarise(load_rows(con))))
    finally:
        con.close()
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
