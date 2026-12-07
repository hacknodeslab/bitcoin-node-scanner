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

# Bounded quantifiers: the input is a Shodan banner string, so keep the
# match linear (unbounded \d+\.\d+ under search() can backtrack badly).
OPENSSH_VER = re.compile(r"(?<!\d)(\d{1,2}\.\d{1,2})p\d")

db_arg = sys.argv[1] if len(sys.argv) > 1 else "bitcoin_scanner.db"
db_path = Path(db_arg).resolve(strict=True)  # must exist: never create a DB
if not db_path.is_file():
    sys.exit(f"not a file: {db_path}")
# as_uri() percent-encodes '?' and '#', so the path cannot smuggle URI
# parameters (e.g. "x.db?mode=rwc") past the read-only mode set here.
con = sqlite3.connect(f"{db_path.as_uri()}?mode=ro", uri=True)

rows = con.execute(
    "select port, user_agent, open_ports_json, vulns_json, os_info, shodan_checked_at, last_reachable_at "
    "from nodes where is_example=0 and (network in ('ipv4','ipv6') or network is null)"
).fetchall()

total = len(rows)
with_ports = [r for r in rows if r[2]]
core = [r for r in with_ports if (r[1] or "").startswith("/Satoshi:")]
print(f"clearnet nodes: {total}")
print(f"  with open_ports_json: {len(with_ports)}  (Core UA: {len(core)})")
seen = sorted(r[5][:10] for r in with_ports if r[5])
if seen:
    print(f"  shodan_checked_at range: {seen[0]} .. {seen[-1]}")
fresh = [r for r in with_ports if r[6]]
print(f"  of those with last_reachable_at set: {len(fresh)}")
print()

n = len(with_ports) or 1


def pct(k):
    return f"{k:6d}  {100 * k / n:5.1f}%"


extra_count = Counter()
svc_nodes = Counter()        # nodes exposing a service module (excluding the bitcoin port itself)
port_nodes = Counter()
ssh_ver = Counter()
http_prod = Counter()
any_extra = 0
for port, ua, pj, vj, osi, *_ in with_ports:
    try:
        services = json.loads(pj)
    except Exception:
        continue
    others = [s for s in services if s.get("port") != port and (s.get("service") or "") != "bitcoin"]
    extra_count[min(len(others), 10)] += 1
    if others:
        any_extra += 1
    mods, ports = set(), set()
    for s in others:
        mod = (s.get("service") or "?").lower()
        mods.add(mod)
        ports.add(s.get("port"))
        prod = (s.get("product") or "").strip()
        ver = (s.get("version") or "").strip()
        if mod == "ssh" or s.get("port") == 22:
            ssh_ver[f"{prod} {ver}".strip() or "(no banner)"] += 1
        if mod.startswith("http"):
            http_prod[prod or "(unknown)"] += 1
    for m in mods:
        svc_nodes[m] += 1
    for p in ports:
        port_nodes[p] += 1

print(f"nodes exposing >=1 service besides Bitcoin P2P: {pct(any_extra)}")
print("\nextra services per node (10 = 10+):")
for k in sorted(extra_count):
    print(f"  {k:2d}: {pct(extra_count[k])}")
print("\ntop service modules (nodes):")
for m, c in svc_nodes.most_common(25):
    print(f"  {m:20s} {pct(c)}")
print("\ntop extra ports (nodes):")
for p, c in port_nodes.most_common(25):
    print(f"  {str(p):8s} {pct(c)}")
print("\nSSH product/version (services):")
for v, c in ssh_ver.most_common(25):
    print(f"  {v[:50]:50s} {c}")
print("\nHTTP products (services):")
for v, c in http_prod.most_common(25):
    print(f"  {v[:50]:50s} {c}")

# Shodan host-level vulns (version-based on Shodan's side: backport false positives likely)
vuln_nodes = 0
vulns = Counter()
for r in with_ports:
    if r[3]:
        try:
            v = json.loads(r[3])
        except Exception:
            continue
        if v:
            vuln_nodes += 1
            vulns.update(set(v))
print(f"\nnodes with Shodan host vulns: {pct(vuln_nodes)}")
for v, c in vulns.most_common(20):
    print(f"  {v:20s} {c}")

osc = Counter((r[4] or "(none)") for r in with_ports)
print("\nos_info:")
for v, c in osc.most_common(10):
    print(f"  {v[:40]:40s} {c}")

# OpenSSH upstream version buckets (distro backports NOT accounted for)
buckets = Counter()
for v, c in ssh_ver.items():
    m = OPENSSH_VER.search(v)
    buckets[m.group(1) if m else "other"] += c
print("\nOpenSSH upstream versions (services):")
for v, c in sorted(buckets.items(), key=lambda x: -x[1])[:20]:
    print(f"  {v:10s} {c}")
