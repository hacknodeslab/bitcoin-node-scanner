# API Reference

## REST API (`/api/v1`)

The primary interface is the FastAPI REST API.

**Auth model (three tiers).** Anonymous read endpoints: `GET /api/v1/nodes`,
`/api/v1/nodes/{id}`, `/api/v1/nodes/countries`, `/api/v1/nodes/{id}/geo`,
`GET /api/v1/vulnerabilities`, `/api/v1/stats/series*`,
`/api/v1/stats/snapshots`, plus `/api/v1/csrf-token` and
`/api/v1/l402/example`. Authenticated endpoints use `X-API-Key` across three
distinct key tiers:

1. **Public dashboard tier (`WEB_API_KEY`)** — read-only dashboard endpoints
   (`/stats`, `/trends`, `/credits`, `GET /scans/{job_id}`, `/nostr/*`). In the
   dashboard deployment `WEB_API_KEY` is embedded in the public frontend bundle,
   so it is an operator-convenience boundary, not a security boundary.
2. **Researcher read tier (`RISK_ACCESS_TOKENS`)** — per-IP exploitability data
   (`GET /api/v1/vulnerabilities/{cve_id}/nodes`, `GET /api/v1/export`, and the
   gated fields/filters on `/nodes` described below).
3. **Operator write tier (`ADMIN_API_KEY`)** — mutating administrative endpoints
   (`POST /api/v1/import`, `POST /api/v1/scans`, `POST /api/v1/enrichment/run`,
   `POST /api/v1/enrich-geo`), which also require `X-CSRF-Token`. `ADMIN_API_KEY`
   is strictly server-side (never exposed via `NEXT_PUBLIC_*` or frontend
   bundles) and fails closed with HTTP 503 when unset or empty. Requests
   presenting `WEB_API_KEY` or a `RISK_ACCESS_TOKENS` value are rejected with
   HTTP 401.

Swagger UI (`/docs`) is available when `ENABLE_API_DOCS=1`.

Endpoint table with filters and auth notes: [docs/bitcoin-scanner.md](bitcoin-scanner.md#api).

**Gated exploitability surface:** the per-IP risk summary (`risk_level`,
`is_vulnerable`), precise location (`city`, `subdivision`, `latitude`,
`longitude`, also on `/nodes/{id}/geo`), per-IP exploitability fields
(`has_exposed_rpc`, `cve_count`, `top_cve`, the `cves` list on node detail),
the Shodan-sourced enrichment fields (`open_ports`, `vulns`, `cpe`, `banner`,
`os_info`, `isp`, `org`), the `reputation` object on node detail, the
affected-nodes endpoint (`GET /api/v1/vulnerabilities/{cve_id}/nodes`) and
the full-DB dump (`GET /api/v1/export`) require a risk token (`X-API-Key`
listed in `RISK_ACCESS_TOKENS`). Without one, the fields are omitted from
responses and the gated query params (`risk_level`, `exposed`, `risk_flag`,
`risk_min`, `blocklisted`, `blocklist`, `abuse_min`, `reported`, `cve`,
`sort_by=risk_level`, `sort_by=cve_count`) return 401. `cve=<id>` (a CVE or
`BCADV-…` id, any case; 422 if malformed) lists the nodes with an active link
to it; the trends CVE card links there as `/?q=cve=<id>`. Country and ASN per
node stay public. `tags` and `hostname` stay public — they carry the Tor signal,
already exposed as an aggregate. Aggregates stay outside the risk-token
gate: `affected_node_count` in the catalog is anonymous, and `/api/v1/stats`
is available to any dashboard (`WEB_API_KEY`) request.

Key endpoints:

| Endpoint | Notes |
|----------|-------|
| `GET /api/v1/nodes` | Paginated node list; gated fields/params as above. `fresh=true` keeps only fresh nodes (see below) |
| `GET /api/v1/nodes/{id}` | Node detail; `cves`, Shodan enrichment and `reputation` gated |
| `GET /api/v1/stats` | Aggregates + `freshness` block (per-source data age). `scope=fresh\|all` (default `all`): with `fresh` the node counts cover fresh nodes only; `stale_count` is the nodes left out; the response echoes `scope` and `fresh_rule` |
| `GET /api/v1/stats/series` | **Public** daily aggregated time series: `?metric=<name>&days=<n>` (default 90, max 365). Points `{date, value}` ascending, days without a snapshot omitted. Unknown metric → 400 with the catalog. Aggregates only — no key needed |
| `GET /api/v1/stats/series/maps` | **Public** payload-map series: `?name=version_dist\|asn_top10\|country_top10&days=<n>` (default 90, max 365 → 422 outside). Points `{date, values: {key: count}}`. `network=ipv4\|ipv6\|onion\|i2p\|cjdns\|clearnet` is valid only with `version_dist` (per-network breakdown; days without it are omitted), otherwise 400. Concentration maps omit days computed before the `concentration_base: "reachable"` marker. Response includes `attribution` (MaxMind GeoLite2 for ASN/country; bitnod.es + peer sources for versions) |
| `GET /api/v1/stats/series/cve-exposure` | **Public** per-CVE exposure: `?cve=<id>&days=<n>&network=<net>` or `&client=core\|knots` (not both; 400) → `{published, source, advisory_url, fix_released, affected_ranges, matchable, catalog_version, client, knots_fix, points: [{date, affected_pct, reachable_core}]}`. `knots_fix` (`{fixed_from, applied_from}`) is set when Knots shipped the fix on a base Core lists as affected (`config/knots_fixes.json`, #134); fixed Knots builds leave the numerator from `applied_from`, and each point says whether it was corrected (`knots_corrected`). Derived per day from the snapshot version distribution × the catalog's affected ranges (same matcher as the CVE linker). Default catalog scope is advisories (`bitcoincore`/`both`); NVD-only entries need `include_nvd_only=true` and carry a `warning`. `catalog_version` pins the catalog the history was computed with. 404 for unknown/not-servable CVEs |
| `GET /api/v1/stats/snapshots` | **Public** bulk export: full daily rows with parsed `payload` + `attribution`. `?days=<n>` (default 90, max 365). `Cache-Control: public, max-age=3600`. Same aggregates as the series endpoints, in one response |
| `GET /api/v1/vulnerabilities` | CVE catalog (NVD + bitcoincore.org advisories) |
| `GET /api/v1/trends` | Aggregate vulnerability trends |
| `POST /api/v1/scans` | Trigger background scan job (**`ADMIN_API_KEY`** + CSRF) |
| `GET /api/v1/scans/{job_id}` | Background job status (`WEB_API_KEY`) |
| `POST /api/v1/enrichment/run`, `POST /api/v1/enrich-geo` | Trigger IP-reputation or MaxMind geo enrichment (**`ADMIN_API_KEY`** + CSRF) |
| `GET /api/v1/export` | DB dump out — **risk token required** (`RISK_ACCESS_TOKENS`) |
| `POST /api/v1/import` | DB dump in (**`ADMIN_API_KEY`** + CSRF) |

**Fresh nodes.** A node is fresh when a peer source saw it answer a P2P
handshake within `PEER_FRESH_HOURS` (48) or a scan observed it within
`STALE_THRESHOLD_DAYS` (7); stale otherwise (`src/node_freshness.py`). The
dashboard asks for `scope=fresh` / `fresh=true` by default; the API defaults
are unchanged.

---

# Python API (legacy reference)

> The sections below document the internal Python classes of the scanner
> engine (`src/`). They predate the REST API and remain as a developer
> reference for the scanning pipeline; for consuming data, use the REST API
> above. Class names and behavior may have drifted — the code is the source
> of truth.

## Table of Contents

- [Overview](#overview)
- [Core Classes](#core-classes)
- [Configuration](#configuration)
- [Main Methods](#main-methods)
- [Data Structures](#data-structures)
- [Examples](#examples)

---

## Overview

The Bitcoin Node Scanner provides a Python API for programmatic access to node scanning capabilities. This document describes the classes, methods, and data structures available.

## Core Classes

### BitcoinNodeScanner

Main scanner class that orchestrates the entire scanning process.

```python
from scanner import BitcoinNodeScanner

scanner = BitcoinNodeScanner(api_key="your_shodan_key")
scanner.run_full_scan(max_per_query=1000, enrich=True)
```

#### Constructor

```python
BitcoinNodeScanner(api_key: str = None)
```

**Parameters:**
- `api_key` (str, optional): Shodan API key. Defaults to `SHODAN_API_KEY` environment variable.

**Raises:**
- `ValueError`: If no API key is provided or configured.

---

## Configuration

### Config Class

Static configuration class containing all scanner settings.

```python
from scanner import Config

# Access configuration values
queries = Config.QUERIES
vulnerable_versions = Config.VULNERABLE_VERSIONS
bitcoin_ports = Config.BITCOIN_PORTS
```

#### Configuration Attributes

**SHODAN_API_KEY** (str)
- Shodan API key from environment variable

**QUERIES** (List[str])
- List of Shodan search queries to execute
- Default queries include: `'product:Bitcoin'`, `'port:8333'`, etc.

**BITCOIN_PORTS** (Dict[int, str])
- Mapping of Bitcoin-related ports to descriptions
- Example: `{8333: 'P2P Mainnet', 8332: 'RPC Mainnet (CRITICAL)'}`

**HIGH_RISK_PORTS** (Dict[int, str])
- Mapping of high-risk service ports
- Example: `{22: 'SSH', 3306: 'MySQL'}`

**VULNERABLE_VERSIONS** (Dict[str, str])
- Known vulnerable Bitcoin versions
- Example: `{'0.18.0': 'Multiple CVEs'}`

**Output Directories:**
- `OUTPUT_DIR`: Base output directory (`'output'`)
- `RAW_DATA_DIR`: Raw data storage (`'output/raw_data'`)
- `REPORTS_DIR`: Reports storage (`'output/reports'`)
- `LOGS_DIR`: Log files storage (`'output/logs'`)

---

## Main Methods

### Account Management

#### get_account_info()

Retrieves Shodan account information and available credits.

```python
info = scanner.get_account_info()
print(f"Query credits: {info.get('query_credits')}")
```

**Returns:**
- `Dict`: Shodan account information
- `None`: If error occurs

---

### Scanning Methods

#### search_bitcoin_nodes()

Search for Bitcoin nodes using a specific query.

```python
results = scanner.search_bitcoin_nodes(
    query="port:8333",
    max_results=1000
)
```

**Parameters:**
- `query` (str): Shodan search query
- `max_results` (int): Maximum number of results to retrieve

**Returns:**
- `List[Dict]`: List of node data dictionaries

---

#### scan_all_queries()

Execute all configured queries.

```python
scanner.scan_all_queries(max_per_query=1000)
```

**Parameters:**
- `max_per_query` (int): Maximum results per individual query

**Side Effects:**
- Populates `scanner.results` with all findings
- Updates `scanner.unique_ips` with discovered IP addresses

---

### Enrichment Methods

#### enrich_with_host_scan()

Retrieve complete host information for a specific IP.

```python
host_data = scanner.enrich_with_host_scan(ip="192.168.1.1")
```

**Parameters:**
- `ip` (str): IP address to scan

**Returns:**
- `Dict`: Complete host information including:
  - `all_ports`: List of exposed ports
  - `all_services`: List of service details
  - `tags`: Shodan tags
  - `vulns`: Known vulnerabilities
  - `os`: Operating system
  - `last_update`: Last update timestamp

---

#### enrich_critical_nodes()

Enrich critical nodes with full host scans.

```python
scanner.enrich_critical_nodes(max_enrichments=100)
```

**Parameters:**
- `max_enrichments` (int): Maximum number of nodes to enrich

**Side Effects:**
- Updates `scanner.results` with enrichment data for critical nodes

---

### Analysis Methods

#### is_vulnerable_version()

Check if a version string matches known vulnerable versions.

```python
is_vuln = scanner.is_vulnerable_version("Satoshi:0.18.0")
# Returns: True
```

**Parameters:**
- `version` (str): Version string to check

**Returns:**
- `bool`: True if vulnerable, False otherwise

---

#### analyze_risk_level()

Determine risk level for a node result.

```python
risk = scanner.analyze_risk_level(node_result)
# Returns: 'CRITICAL', 'HIGH', 'MEDIUM', or 'LOW'
```

**Parameters:**
- `result` (Dict): Node data dictionary

**Returns:**
- `str`: Risk level ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW')

**Risk Criteria:**
- **CRITICAL**: RPC port (8332) exposed
- **HIGH**: 2+ risk factors (vulnerable version, dev version, multiple services)
- **MEDIUM**: 1 risk factor
- **LOW**: No risk factors

---

#### extract_version_from_banner()

Extract version information from banner or product fields.

```python
version = scanner.extract_version_from_banner(node_result)
# Returns: "Satoshi:29.2.0" or "Unknown"
```

**Parameters:**
- `result` (Dict): Node data dictionary

**Returns:**
- `str`: Extracted version string or 'Unknown'

---

### Statistics Methods

#### generate_statistics()

Generate comprehensive statistics from scan results.

```python
stats = scanner.generate_statistics()
```

**Returns:**
- `Dict`: Statistics dictionary containing:
  - `total_results`: Total nodes found
  - `unique_ips`: Count of unique IP addresses
  - `port_distribution`: Counter of ports
  - `country_distribution`: Top 20 countries
  - `version_distribution`: Top 50 versions
  - `asn_distribution`: Top 20 ASNs
  - `risk_distribution`: Distribution by risk level
  - `vulnerable_nodes`: Count of vulnerable nodes
  - `rpc_exposed`: Count of exposed RPC interfaces

---

### Output Methods

#### save_raw_data()

Save raw scan results to JSON and CSV.

```python
scanner.save_raw_data()
```

**Outputs:**
- `output/raw_data/nodes_{timestamp}.json`
- `output/raw_data/nodes_{timestamp}.csv`

---

#### save_statistics()

Save statistics to JSON file.

```python
scanner.save_statistics(stats)
```

**Parameters:**
- `stats` (Dict): Statistics dictionary

**Outputs:**
- `output/reports/statistics_{timestamp}.json`

---

#### generate_report()

Generate and save human-readable text report.

```python
scanner.generate_report(stats)
```

**Parameters:**
- `stats` (Dict): Statistics dictionary

**Outputs:**
- `output/reports/report_{timestamp}.txt`
- Console output

---

#### generate_critical_nodes_list()

Generate list of critical/high-risk nodes.

```python
critical_nodes = scanner.generate_critical_nodes_list()
```

**Returns:**
- `List[Dict]`: List of critical node dictionaries

**Outputs:**
- `output/reports/critical_nodes_{timestamp}.json`
- `output/reports/critical_nodes_{timestamp}.csv`

---

### Orchestration Methods

#### run_full_scan()

Execute complete scan workflow.

```python
scanner.run_full_scan(
    max_per_query=1000,
    enrich=True
)
```

**Parameters:**
- `max_per_query` (int): Maximum results per query
- `enrich` (bool): Whether to enrich critical nodes

**Workflow:**
1. Check account info
2. Execute all queries
3. Enrich critical nodes (if enabled)
4. Generate statistics
5. Save all outputs

---

## Data Structures

### Node Result Dictionary

Structure of individual node data:

```python
{
    'timestamp': str,           # Scan timestamp
    'query': str,               # Query that found this node
    'ip': str,                  # IP address
    'port': int,                # Port number
    'transport': str,           # Transport protocol ('tcp'/'udp')
    'product': str,             # Product name
    'version': str,             # Version string
    'banner': str,              # Full banner text
    'organization': str,        # Organization/ISP
    'isp': str,                 # ISP name
    'asn': str,                 # Autonomous System Number
    'country': str,             # Country name
    'country_code': str,        # ISO country code
    'city': str,                # City name
    'hostnames': List[str],     # Associated hostnames
    'domains': List[str],       # Associated domains
    'timestamp_shodan': str,    # Shodan scan timestamp
    'ssl': Dict,                # SSL/TLS information
    'vulns': List[str],         # Known vulnerabilities
    'cpe': List[str],           # CPE identifiers
    'enrichment': Dict          # Optional: Full host data
}
```

### SSL Information Dictionary

```python
{
    'enabled': bool,
    'version': str,
    'cipher': str,
    'cert_issued': str,
    'cert_expires': str,
    'cert_subject': Dict
}
```

### Enrichment Dictionary

```python
{
    'all_ports': List[int],
    'all_services': List[Dict],
    'tags': List[str],
    'vulns': List[str],
    'os': str,
    'last_update': str
}
```

### Critical Node Dictionary

```python
{
    'ip': str,
    'port': int,
    'version': str,
    'risk_level': str,          # 'CRITICAL' or 'HIGH'
    'country': str,
    'organization': str,
    'asn': str,
    'reason': str               # Comma-separated risk factors
}
```

---

## Examples

### Basic Scan

```python
from scanner import BitcoinNodeScanner

# Initialize scanner
scanner = BitcoinNodeScanner(api_key="your_api_key")

# Run scan
scanner.run_full_scan(max_per_query=500, enrich=False)
```

### Custom Query Scan

```python
scanner = BitcoinNodeScanner()

# Search specific query
results = scanner.search_bitcoin_nodes(
    query='port:8332',  # RPC port only
    max_results=100
)

# Analyze results
for node in results:
    risk = scanner.analyze_risk_level(node)
    if risk == 'CRITICAL':
        print(f"CRITICAL: {node['ip']}:{node['port']}")
```

### Targeted Enrichment

```python
scanner = BitcoinNodeScanner()
scanner.scan_all_queries(max_per_query=1000)

# Find vulnerable nodes
vulnerable_ips = [
    r['ip'] for r in scanner.results 
    if scanner.is_vulnerable_version(r.get('version', ''))
]

# Enrich only vulnerable nodes
for ip in vulnerable_ips[:50]:
    enrichment = scanner.enrich_with_host_scan(ip)
    print(f"{ip}: {enrichment.get('all_ports', [])}")
```

### Statistics Analysis

```python
scanner = BitcoinNodeScanner()
scanner.scan_all_queries()

# Generate stats
stats = scanner.generate_statistics()

# Analyze distribution
print(f"Total nodes: {stats['total_results']}")
print(f"Vulnerable: {stats['vulnerable_nodes']}")
print(f"RPC exposed: {stats['rpc_exposed']}")

# Top countries
for country, count in list(stats['country_distribution'].items())[:5]:
    print(f"{country}: {count}")
```

### Custom Risk Analysis

```python
scanner = BitcoinNodeScanner()
scanner.scan_all_queries()

# Custom risk filtering
high_value_targets = []

for result in scanner.results:
    # Custom criteria
    if (result['port'] == 8332 or 
        scanner.is_vulnerable_version(result.get('version', '')) and
        result['country_code'] == 'US'):
        
        high_value_targets.append({
            'ip': result['ip'],
            'version': scanner.extract_version_from_banner(result),
            'org': result['organization']
        })

print(f"High-value targets: {len(high_value_targets)}")
```

### Export Custom Format

```python
import json

scanner = BitcoinNodeScanner()
scanner.run_full_scan()

# Custom export
export_data = {
    'scan_date': scanner.timestamp,
    'critical_nodes': [
        {
            'ip': r['ip'],
            'port': r['port'],
            'version': scanner.extract_version_from_banner(r),
            'risk': scanner.analyze_risk_level(r)
        }
        for r in scanner.results
        if scanner.analyze_risk_level(r) == 'CRITICAL'
    ]
}

with open('custom_export.json', 'w') as f:
    json.dump(export_data, f, indent=2)
```

---

## Error Handling

### Common Exceptions

```python
from scanner import BitcoinNodeScanner
import shodan

try:
    scanner = BitcoinNodeScanner(api_key="invalid_key")
    scanner.run_full_scan()
    
except ValueError as e:
    print(f"Configuration error: {e}")
    
except shodan.APIError as e:
    print(f"Shodan API error: {e}")
    
except Exception as e:
    print(f"Unexpected error: {e}")
```

### Rate Limiting

The scanner includes built-in rate limiting:
- 1 second between individual requests
- 2 seconds between different queries
- Automatic pagination with delay

To handle rate limit errors:

```python
scanner = BitcoinNodeScanner()

try:
    scanner.scan_all_queries(max_per_query=5000)
except shodan.APIError as e:
    if 'rate limit' in str(e).lower():
        print("Rate limit reached. Reduce max_per_query or upgrade API plan")
```

---

## Logging

### Access Logs

```python
scanner = BitcoinNodeScanner()
scanner.run_full_scan()

# Log file location
print(f"Log file: {scanner.log_file}")
# Output: output/logs/scan_20260103_153045.log
```

### Log Levels

The scanner logs at INFO level by default:
- `INFO`: Normal operations
- `WARNING`: Non-critical issues
- `ERROR`: Critical failures

### Custom Logging

```python
scanner = BitcoinNodeScanner()

# Manual logging
scanner.log("Custom message", level='INFO')
scanner.log("Warning message", level='WARNING')
scanner.log("Error occurred", level='ERROR')
```

---

## Best Practices

### Memory Management

For large scans, process results incrementally:

```python
scanner = BitcoinNodeScanner()

# Scan in batches
for query in Config.QUERIES:
    results = scanner.search_bitcoin_nodes(query, max_results=500)
    
    # Process batch
    for result in results:
        risk = scanner.analyze_risk_level(result)
        if risk in ['CRITICAL', 'HIGH']:
            # Handle critical node
            pass
    
    # Clear batch
    results = []
```

### API Credit Conservation

```python
scanner = BitcoinNodeScanner()

# Check credits first
info = scanner.get_account_info()
credits = info.get('query_credits', 0)

if credits < 100:
    print("Low credits, running minimal scan")
    scanner.run_full_scan(max_per_query=100, enrich=False)
else:
    scanner.run_full_scan(max_per_query=1000, enrich=True)
```

### Parallel Processing

For advanced users:

```python
from concurrent.futures import ThreadPoolExecutor

scanner = BitcoinNodeScanner()
scanner.scan_all_queries()

# Parallel enrichment
critical_ips = [r['ip'] for r in scanner.results if r['port'] == 8332]

with ThreadPoolExecutor(max_workers=5) as executor:
    enrichments = executor.map(scanner.enrich_with_host_scan, critical_ips[:50])
```

---

## Version History

- **v1.0.0** (2026-01-03): Initial release

---

## Support

For API questions or issues:
- GitHub Issues: https://github.com/hacknodes-lab/bitcoin-node-scanner/issues
- Email: security@hacknodes.com
- Documentation: https://github.com/hacknodes-lab/bitcoin-node-scanner/docs

