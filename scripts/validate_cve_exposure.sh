#!/usr/bin/env bash
# Validate our CVE exposure percentages against the reference table from
# ismaelsadeeq's peers census (bnoc.xyz topic 213). Prints, for each CVE in
# the reference table, our active-link share over reachable Core nodes with a
# derivable core_version vs his published percentage, plus the catalog source
# (nvd / bitcoincore / both / MISSING) and the affected_versions range we use.
#
# Sections:
#   1. Version histogram of reachable Core nodes (context for every figure).
#   2. Exposure per CVE: total and split by network (clearnet ipv4/ipv6 vs
#      onion/i2p), our catalog range, and his published percentage.
#
# Usage: scripts/validate_cve_exposure.sh [db_path]   (default: bitcoin_scanner.db)
set -euo pipefail

DB_PATH="${1:-bitcoin_scanner.db}"
PYTHON="${PYTHON:-venv/bin/python}"

"$PYTHON" - "$DB_PATH" <<'PYEOF'
import json
import sqlite3
import sys
from datetime import datetime, timedelta, timezone

from src.node_identity import core_version

db = sqlite3.connect(sys.argv[1])
db.execute("BEGIN")  # one read snapshot for the whole report
cut = (datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(hours=48)).strftime(
    "%Y-%m-%d %H:%M:%S"
)
rows = db.execute(
    "SELECT id, network, user_agent, banner FROM nodes WHERE last_reachable_at >= ?",
    (cut,),
).fetchall()

NETWORKS = ("ipv4", "ipv6", "onion", "i2p")


def version_tuple(v):
    parts = (v.split(".") + ["0", "0"])[:3]
    return tuple(int(p) for p in parts)


def bucket(vt):
    major, minor = vt[0], vt[1]
    if major == 0:
        return "<22 (0.x)"
    if major <= 28 and (major, minor) < (28, 3):
        if major == 28:
            return "28.0-28.2"
        return "22-27.x"
    if major == 28:
        return "28.3+"
    if major == 29 and minor <= 1:
        return "29.0-29.1"
    if major == 29:
        return "29.2+"
    if major == 30:
        return "30.x"
    if major == 31:
        return "31.x"
    return "32.0+"


BUCKET_ORDER = ["<22 (0.x)", "22-27.x", "28.0-28.2", "28.3+", "29.0-29.1",
                "29.2+", "30.x", "31.x", "32.0+"]

# node_id -> (network, version tuple), only nodes with derivable core_version
nodes = {}
histogram = {}
for nid, network, ua, banner in rows:
    v = core_version(ua, banner)
    if not v:
        continue
    net = network or "unknown"
    nodes[nid] = (net, version_tuple(v))
    b = bucket(version_tuple(v))
    histogram[b] = histogram.get(b, 0) + 1

den_total = len(nodes)
den_by_net = {net: sum(1 for n in nodes.values() if n[0] == net) for net in NETWORKS}
den_clearnet = den_by_net["ipv4"] + den_by_net["ipv6"]

print("reachable 48h:", len(rows), "with core_version:", den_total)
print("denominators: clearnet {} (ipv4 {} + ipv6 {}), onion {}, i2p {}".format(
    den_clearnet, den_by_net["ipv4"], den_by_net["ipv6"],
    den_by_net["onion"], den_by_net["i2p"]))
print()
print("VERSION HISTOGRAM (reachable Core nodes)")
print("{:<12} {:>8} {:>7}".format("bucket", "nodes", "share"))
for b in BUCKET_ORDER:
    n = histogram.get(b, 0)
    pct = 100.0 * n / den_total if den_total else 0.0
    print("{:<12} {:>8} {:>6.1f}%".format(b, n, pct))
print()

# Reference table: exposed % of reachable nodes, backport-aware, from
# https://bnoc.xyz/t/peers-census-and-analysis-mapping-infrastructure-and-vulnerabilities-exposure/213
his = {
    "CVE-2018-17144": 0.3,
    "CVE-2024-52912": 1.8,
    "CVE-2024-35202": 5.1,
    "CVE-2024-52911": 37.4,
    "CVE-2024-52919": 2.5,
    "CVE-2025-46598": 53.4,
    "CVE-2025-54604": 39.7,
    "CVE-2025-54605": 39.7,
    "CVE-2025-62861": 40.3,
    "CVE-2025-62860": 40.3,
    "CVE-2025-62859": 40.6,
    "CVE-2026-117349": 81.9,
    "CVE-2026-117350": 6.4,
    "CVE-2026-117346": 81.9,
}

# active links per (cve, node_id) restricted to denominator nodes
links = {}
for node_id, cve_id in db.execute(
    "SELECT node_id, cve_id FROM node_vulnerabilities "
    "WHERE resolved_at IS NULL AND node_id IN "
    "(SELECT id FROM nodes WHERE last_reachable_at >= ?)",
    (cut,),
):
    if node_id in nodes:
        links.setdefault(cve_id, set()).add(node_id)

cat = {row[0]: (row[1], row[2]) for row in db.execute(
    "SELECT cve_id, source, affected_versions FROM cve_entries"
).fetchall()}
db.rollback()


def short_ranges(raw):
    try:
        items = json.loads(raw) if raw else []
    except ValueError:
        return "unparseable"
    parts = []
    for it in items:
        if isinstance(it, str):
            parts.append(it.split(":")[5] if it.count(":") >= 5 else it)
            continue
        lo = it.get("start_inc") or (">" + it["start_exc"] if it.get("start_exc") else "")
        hi = it.get("end_inc") or ("<" + it["end_exc"] if it.get("end_exc") else "")
        if lo and hi:
            parts.append(f"{lo}-{hi}")
        elif hi:
            parts.append(hi)
        elif lo:
            parts.append(lo + "+")
    return ", ".join(parts) if parts else "(none)"


def pct(num, den):
    return "{:>6.1f}%".format(100.0 * num / den) if den else "    N/A"


print("EXPOSURE PER CVE (ours = active links / reachable Core nodes)")
header = "{:<16} {:>7} {:>7} {:>7} {:>7} {:>7}  {:<11} {}".format(
    "CVE", "total", "clear", "onion", "i2p", "his%", "source", "our range")
print(header)
for c, h in his.items():
    ids = links.get(c, set())
    n_total = len(ids)
    n_clear = sum(1 for nid in ids if nodes[nid][0] in ("ipv4", "ipv6"))
    n_onion = sum(1 for nid in ids if nodes[nid][0] == "onion")
    n_i2p = sum(1 for nid in ids if nodes[nid][0] == "i2p")
    source, raw = cat.get(c, ("MISSING", None))
    print("{:<16} {} {} {} {} {:>6.1f}%  {:<11} {}".format(
        c,
        pct(n_total, den_total),
        pct(n_clear, den_clearnet),
        pct(n_onion, den_by_net["onion"]),
        pct(n_i2p, den_by_net["i2p"]),
        h, source, short_ranges(raw)))
PYEOF
