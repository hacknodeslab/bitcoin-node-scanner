"""Read-only, aggregate-only infrastructure co-exposure report.

What else do clearnet Bitcoin nodes expose on the same IP? Reads
nodes.open_ports_json / vulns_json / os_info (Shodan host enrichment,
persisted since #72) and prints counts only, never IPs.

Usage (stdlib only; run from the repo root):
    python3 scripts/coexposure_report.py
    ssh <ct> 'cd ~/bitcoin-node-scanner && python3 -' < scripts/coexposure_report.py

The database is the app's own: DATABASE_URL from the environment, else from
./.env, else the documented default sqlite:///./bitcoin_scanner.db. It takes
no file path on the command line (CLI path confinement, src/safe_paths.py),
only supports SQLite, and opens it read-only.

Hosts that answer on more than FINGERPRINT_TARPIT_PORTS (default 100) ports
are tarpits or honeypots, not nodes: they are left out of every count below
and reported as excluded. The node-distribution rules
(config/node_distro_fingerprints.json) are counted too, verified or not; the
public snapshot only carries the verified ones. Both come from
src/node_distro.py, loaded by path (stdlib only, no `src` package import).

Caveats: Shodan vulns and OpenSSH versions are matched on upstream version
strings, so distro backports (Debian/Ubuntu) show up as false positives; and
behind NAT the extra services may belong to the router, not the node host.
"""
import importlib.util
import json
import os
import re
import sqlite3
import sys
from collections import Counter
from pathlib import Path
from typing import Iterable, List, Optional

# Bounded quantifiers: the input is a Shodan banner string, so keep the
# match linear (unbounded \d+\.\d+ under search() can backtrack badly).
# The portable suffix is optional (Shodan may store "7.4" or "8.9p1 ..."),
# but longer dotted numbers such as "1.8.9" or "8.9.1" are not versions.
OPENSSH_VER = re.compile(r"(?<![\d.])(\d{1,2}\.\d{1,2})(?:p\d|(?![\d.]))")

def _load_node_distro():
    """src/node_distro.py by path: next to this script when run as a file,
    else from the current directory (the repo root, for `python3 -`)."""
    here = globals().get("__file__")
    roots = ([Path(here).resolve().parent.parent] if here and here != "<stdin>" else []) + [Path.cwd()]
    for root in roots:
        path = root / "src" / "node_distro.py"
        if path.is_file():
            spec = importlib.util.spec_from_file_location("node_distro", path)
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            return module
    raise FileNotFoundError("src/node_distro.py not found; run from the repo root")


node_distro = _load_node_distro()

DEFAULT_DATABASE_URL = "sqlite:///./bitcoin_scanner.db"
SQLITE_PREFIX = "sqlite:///"

EXTRA_CAP = 10  # "10" in the per-node histogram means 10 or more

QUERY = (
    "select port, user_agent, open_ports_json, vulns_json, os_info, "
    "shodan_checked_at, last_reachable_at "
    "from nodes where is_example=0 and (network in ('ipv4','ipv6') or network is null)"
)


def _dotenv_value(name: str, env_file: Path) -> Optional[str]:
    """Minimal .env lookup (stdlib only; no expansion, last assignment wins)."""
    if not env_file.is_file():
        return None
    value = None
    for line in env_file.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line.startswith("export "):
            line = line[len("export "):].lstrip()
        key, sep, raw = line.partition("=")
        if sep and key.strip() == name:
            value = raw.strip().strip("'\"")
    return value


def database_url(cwd: Optional[Path] = None) -> str:
    cwd = cwd or Path.cwd()
    return (os.environ.get("DATABASE_URL")
            or _dotenv_value("DATABASE_URL", cwd / ".env")
            or DEFAULT_DATABASE_URL)


def sqlite_path(url: str, cwd: Optional[Path] = None) -> Path:
    """Path of a sqlite:/// URL (relative paths are relative to cwd)."""
    if not url.startswith(SQLITE_PREFIX):
        scheme = url.split(":", 1)[0]
        raise ValueError(f"only SQLite is supported (DATABASE_URL scheme is {scheme!r})")
    path = Path(url[len(SQLITE_PREFIX):].split("?", 1)[0])
    return path if path.is_absolute() else (cwd or Path.cwd()) / path


def open_readonly(db_arg) -> sqlite3.Connection:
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
    """Upstream OpenSSH version ("8.9"), "non-OpenSSH", or "other"."""
    if "openssh" not in product_version.lower():
        return "non-OpenSSH"
    m = OPENSSH_VER.search(product_version)
    return m.group(1) if m else "other"


def summarise(rows: Iterable[tuple], rules: Optional[list] = None) -> dict:
    """Aggregate counts over node rows (see QUERY for the column order).

    Tarpits (more open ports than FINGERPRINT_TARPIT_PORTS) are excluded from
    every count and reported in `tarpits`."""
    rows = list(rows)
    if rules is None:
        rules = node_distro.load_rules()
    threshold = node_distro.tarpit_threshold(
        os.environ.get("FINGERPRINT_TARPIT_PORTS")
        or _dotenv_value("FINGERPRINT_TARPIT_PORTS", Path.cwd() / ".env"))
    with_ports, tarpits = [], 0
    for r in rows:
        if not r[2]:
            continue
        if node_distro.is_tarpit(_json_list(r[2]) or [], threshold):
            tarpits += 1
        else:
            with_ports.append(r)
    s = {
        "total": len(rows),
        "with_ports": len(with_ports),
        "tarpits": tarpits,
        "tarpit_threshold": threshold,
        "rules": {r["id"]: (r["label"], r["verified"]) for r in rules},
        "rule_nodes": Counter(),
        "identity_fields": 0,
        "core": sum(1 for r in with_ports if (r[1] or "").startswith("/Satoshi:")),
        "reachable": sum(1 for r in with_ports if r[6]),
        "checked_range": None,
        "any_extra": 0,
        "extra_count": Counter(),
        "sig_nodes": Counter(),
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
        s["rule_nodes"].update(node_distro.fingerprint(services, rules, threshold))
        if node_distro.has_identity_fields(services):
            s["identity_fields"] += 1
        others = [
            svc for svc in services
            if isinstance(svc, dict)
            and svc.get("port") != port
            and (svc.get("service") or "") != "bitcoin"
        ]
        s["extra_count"][min(len(others), EXTRA_CAP)] += 1
        if others:
            s["any_extra"] += 1
            sig = tuple(sorted({svc.get("port") for svc in others
                                if svc.get("port") is not None}))
            if sig:
                s["sig_nodes"][sig] += 1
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
        f"  tarpits excluded (>{s['tarpit_threshold']} open ports): {s['tarpits']}",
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
    out.append("\ntop extra port sets (nodes; exact combination):")
    out += [f"  {'+'.join(map(str, sig)):24s} {pct(c)}"
            for sig, c in s["sig_nodes"].most_common(25)]
    out.append("\nSSH product/version (services):")
    out += [f"  {v[:50]:50s} {c}" for v, c in s["ssh_ver"].most_common(25)]
    out.append("\nHTTP products (services):")
    out += [f"  {v[:50]:50s} {c}" for v, c in s["http_prod"].most_common(25)]
    out.append(f"\nnode fingerprints (rules; * = unverified, not in the public snapshot);"
               f" nodes with title/server/cert fields: {s['identity_fields']}")
    out += [f"  {s['rules'][rid][0] + ('' if s['rules'][rid][1] else ' *'):24s} {pct(c)}"
            for rid, c in s["rule_nodes"].most_common()]
    out.append(f"\nnodes with Shodan host vulns: {pct(s['vuln_nodes'])}")
    out += [f"  {v:20s} {c}" for v, c in s["vulns"].most_common(20)]
    out.append("\nos_info:")
    out += [f"  {v[:40]:40s} {c}" for v, c in s["os"].most_common(10)]
    out.append("\nOpenSSH upstream versions (services; distro backports NOT accounted for):")
    out += [f"  {v:10s} {c}" for v, c in s["openssh"].most_common(20)]
    return "\n".join(out)


def main(argv: List[str]) -> int:
    if len(argv) > 1:
        print("usage: coexposure_report.py  (no arguments; the DB comes from DATABASE_URL)",
              file=sys.stderr)
        return 2
    try:
        con = open_readonly(sqlite_path(database_url()))
    except (ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    try:
        print(render(summarise(load_rows(con))))
    finally:
        con.close()
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
