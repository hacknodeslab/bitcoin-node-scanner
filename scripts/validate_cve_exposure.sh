#!/usr/bin/env bash
# Validate our CVE exposure percentages against the reference table from
# ismaelsadeeq's peers census (bnoc.xyz topic 213). Prints, for each CVE in
# the reference table, our active-link share over reachable Core nodes with a
# derivable core_version vs his published percentage, plus the catalog source
# (nvd / bitcoincore / both / MISSING).
#
# Usage: scripts/validate_cve_exposure.sh [db_path]   (default: bitcoin_scanner.db)
set -euo pipefail

DB_PATH="${1:-bitcoin_scanner.db}"
PYTHON="${PYTHON:-venv/bin/python}"

"$PYTHON" - "$DB_PATH" <<'PYEOF'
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
    "SELECT id, user_agent, banner FROM nodes WHERE last_reachable_at >= ?", (cut,)
).fetchall()
core_ids = {r[0] for r in rows if core_version(r[1], r[2])}
den = len(core_ids)
print("reachable 48h:", len(rows), "with core_version:", den)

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
links = {}
for node_id, cve_id in db.execute(
    "SELECT node_id, cve_id FROM node_vulnerabilities "
    "WHERE resolved_at IS NULL AND node_id IN "
    "(SELECT id FROM nodes WHERE last_reachable_at >= ?)",
    (cut,),
):
    if node_id in core_ids:
        links[cve_id] = links.get(cve_id, 0) + 1
cat = dict(db.execute("SELECT cve_id, source FROM cve_entries").fetchall())
db.rollback()
print("{:<28} {:>7} {:>7}  source".format("CVE", "ours%", "his%"))
for c, h in his.items():
    n = links.get(c, 0)
    if den == 0:
        print("{:<28} {:>7} {:>6.1f}%  {}".format(c, "N/A", h, cat.get(c, "MISSING")))
        continue
    pct = 100.0 * n / den
    print("{:<28} {:>6.1f}% {:>6.1f}%  {}".format(c, pct, h, cat.get(c, "MISSING")))
PYEOF
