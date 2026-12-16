#!/usr/bin/env python3
"""
Bitcoin Node Security Scanner - HackNodes Lab
Comprehensive analysis of Bitcoin nodes exposed on clearnet using Shodan
"""

import shodan
import json
import csv
import math
import time
from datetime import datetime, timedelta, timezone
from collections import Counter
import argparse
import os
import re
import signal
from typing import List, Dict, Set, Optional
import yaml
from dotenv import load_dotenv, find_dotenv

from src.safe_paths import UnsafePathError
from src.analyzer import (
    compute_risk_level,
    is_dev_core_version,
    is_vulnerable_core_node,
    is_vulnerable_core_version,
    is_vulnerable_version_string,
    node_has_exposed_rpc,
)
from src.node_identity import EVIDENCE_UNVERIFIED, EVIDENCE_VERIFIED, core_version, rpc_evidence
from src.node_distro import service_identity_fields

# Load environment variables from .env file
load_dotenv(find_dotenv(), override=True)

# ============================================================================
# CONFIGURATION
# ============================================================================

def _load_config_yaml() -> Dict:
    """Load configuration from config/config.yaml"""
    config_paths = [
        os.path.join(os.path.dirname(__file__), '..', 'config', 'config.yaml'),
        os.path.join('config', 'config.yaml'),
    ]
    for path in config_paths:
        if os.path.exists(path):
            with open(path, 'r') as f:
                return yaml.safe_load(f) or {}
    return {}

_CONFIG_YAML = _load_config_yaml()

# --ips provenance: tag added to imported nodes (`--source-tag`). Neutral by
# default — only the operator knows whether a list came from peer-observer.
DEFAULT_IP_LIST_TAG = "ip-list"

# Per-request timeout (seconds) for Shodan API calls. The shodan client sets
# none, so one stalled connection could block an --ips run until systemd killed
# it (issue #105). A timeout surfaces as shodan.APIError("Unable to connect").
SHODAN_TIMEOUT_ENV = "SHODAN_TIMEOUT"
DEFAULT_SHODAN_TIMEOUT = 20.0
# Progress line every N lookups in --ips mode, so a slow run and a hung one
# can be told apart from the log.
IP_LIST_PROGRESS_EVERY = 250


def shodan_timeout_from_env() -> float:
    raw = os.getenv(SHODAN_TIMEOUT_ENV, "").strip()
    try:
        value = float(raw) if raw else DEFAULT_SHODAN_TIMEOUT
    except ValueError:
        value = DEFAULT_SHODAN_TIMEOUT
    return value if value > 0 else DEFAULT_SHODAN_TIMEOUT


def apply_request_timeout(api, timeout: float) -> None:
    """Give every HTTP request the shodan client makes a default timeout.

    shodan.Shodan has no timeout option; it calls ``self._session.get/post``,
    which route through ``Session.request``, so wrapping that bound method on
    this one session instance is enough (no global monkeypatching).
    """
    session = getattr(api, "_session", None)
    if session is None:
        return
    original = session.request

    def request(method, url, **kwargs):
        kwargs.setdefault("timeout", timeout)
        return original(method, url, **kwargs)

    session.request = request
_SOURCE_TAG_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,39}$")


class Config:
    """Centralized configuration"""
    SHODAN_API_KEY = os.getenv('SHODAN_API_KEY', 'YOUR_API_KEY_HERE')

    # Search queries from environment
    _QUERIES_STRING = os.getenv('QUERIES', 'Satoshi,product:Bitcoin port:8333,port:8332,Bitcoin Core,Bitcoin Knots,bitcoin,btcd,bcoin')
    QUERIES = [query.strip() for query in _QUERIES_STRING.split(',') if query.strip()]

    # Per-scan query-credit ceiling. Each Shodan search page costs one query
    # credit; a single run aborts before it can fetch more pages than this,
    # so one query can never drain the whole monthly allowance.
    _MAX_QUERY_CREDITS_ENV = os.getenv('MAX_QUERY_CREDITS_PER_SCAN')
    MAX_QUERY_CREDITS_PER_SCAN = int(_MAX_QUERY_CREDITS_ENV) if _MAX_QUERY_CREDITS_ENV else 50

    # Ports of interest
    BITCOIN_PORTS = {
        8333: 'P2P Mainnet',
        8332: 'RPC Mainnet (CRITICAL)',
        18333: 'P2P Testnet',
        18332: 'RPC Testnet',
        38333: 'P2P Signet',
        38332: 'RPC Signet',
        9735: 'Lightning Network',
        50001: 'Electrum TCP',
        50002: 'Electrum SSL',
    }

    # Additional high-risk ports
    HIGH_RISK_PORTS = {
        22: 'SSH',
        80: 'HTTP',
        443: 'HTTPS',
        3306: 'MySQL',
        5432: 'PostgreSQL',
        6379: 'Redis',
        27017: 'MongoDB',
        9200: 'Elasticsearch',
        2375: 'Docker API',
        6443: 'Kubernetes API',
    }

    # Known vulnerable versions (loaded from config/config.yaml)
    VULNERABLE_VERSIONS = _CONFIG_YAML.get('vulnerable_versions', {})

    # Output directories
    OUTPUT_DIR = 'output'
    RAW_DATA_DIR = f'{OUTPUT_DIR}/raw_data'
    REPORTS_DIR = f'{OUTPUT_DIR}/reports'
    LOGS_DIR = f'{OUTPUT_DIR}/logs'

# ============================================================================
# MAIN CLASS
# ============================================================================

class BitcoinNodeScanner:
    """Main Bitcoin node scanner"""

    def __init__(self, api_key: str = None):
        """Initialize scanner"""
        self.api_key = api_key or Config.SHODAN_API_KEY
        if not self.api_key or self.api_key == 'YOUR_API_KEY_HERE':
            raise ValueError("Please set SHODAN_API_KEY environment variable")

        self.api = shodan.Shodan(self.api_key)
        apply_request_timeout(self.api, shodan_timeout_from_env())
        # Set by SIGTERM during an --ips run: stop looking up and save what we have.
        self._stop_requested = False
        self.results = []
        self.unique_ips = set()
        # --ips mode only: every address actually looked up (hit or miss), so
        # db-import can stamp nodes.shodan_checked_at and misses are not looked
        # up again every day. None for query scans (dump stays a bare list).
        self.ip_lookups: Optional[List[Dict]] = None
        self.timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')

        # Run-level Shodan query-credit accounting. `pages_fetched` counts
        # every `api.search()` call (each costs one credit); once it hits
        # the ceiling, `budget_exhausted` tells the query loops to stop.
        self.pages_fetched = 0
        self.budget_exhausted = False

        # GeoIP enrichment (fail-open: works without .mmdb files)
        from src.geoip import GeoIPService  # noqa: PLC0415
        self._geoip = GeoIPService()

        # Create directories
        for directory in [Config.OUTPUT_DIR, Config.RAW_DATA_DIR,
                         Config.REPORTS_DIR, Config.LOGS_DIR]:
            os.makedirs(directory, exist_ok=True)

        # Logging
        self.log_file = f"{Config.LOGS_DIR}/scan_{self.timestamp}.log"
        self.log(f"Initializing Bitcoin Node Scanner - {self.timestamp}")

    def log(self, message: str, level: str = 'INFO'):
        """Simple logger"""
        timestamp = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        log_message = f"[{timestamp}] [{level}] {message}"
        # flush: under systemd stdout is a pipe (block-buffered); a killed run
        # must not lose its last lines (issue #105).
        print(log_message, flush=True)
        with open(self.log_file, 'a') as f:
            f.write(log_message + '\n')

    def _log_credit_ceiling(self):
        """Log the active per-scan query-credit ceiling and its source."""
        source = 'env' if Config._MAX_QUERY_CREDITS_ENV else 'default'
        self.log(
            f"Query-credit ceiling: {Config.MAX_QUERY_CREDITS_PER_SCAN} "
            f"pages per scan ({source})"
        )

    def get_account_info(self):
        """Check Shodan credits"""
        try:
            info = self.api.info()
            self.log(f"Shodan query credits: {info.get('query_credits', 'N/A')}")
            self.log(f"Scan credits: {info.get('scan_credits', 'N/A')}")
            return info
        except Exception as e:
            self.log(f"Error getting account info: {e}", 'ERROR')
            return None

    def search_bitcoin_nodes(self, query: str, max_results: int = 1000) -> List[Dict]:
        """Search nodes with a specific query"""
        self.log(f"Searching: '{query}'")
        results = []

        try:
            page = 1
            collected = 0
            total = None
            max_pages = None

            while True:
                # Per-scan credit budget guard: never issue a search that
                # would push the run past its query-credit ceiling.
                if self.pages_fetched >= Config.MAX_QUERY_CREDITS_PER_SCAN:
                    self.budget_exhausted = True
                    self.log(
                        f"Query-credit budget reached "
                        f"({self.pages_fetched}/{Config.MAX_QUERY_CREDITS_PER_SCAN}) — "
                        f"aborting before exhausting the monthly limit.",
                        'WARNING'
                    )
                    break

                try:
                    search_results = self.api.search(query, page=page)
                except shodan.APIError as e:
                    if 'upgrade your api plan' in str(e).lower():
                        self.log(f"Limit reached at page {page}. Collected: {collected}", 'WARNING')
                        break
                    raise
                self.pages_fetched += 1

                # First page: read total and derive the hard page cap.
                # Shodan's `total` is an estimate, so this is an upper
                # bound — an empty page below it still stops the loop.
                if total is None:
                    total = search_results['total']
                    self.log(f"Total found for '{query}': {total}")
                    target = min(max_results, total)
                    max_pages = max(1, math.ceil(target / 100))

                matches = search_results.get('matches', [])
                if not matches:
                    # Retrievable result set exhausted (Shodan's `total`
                    # overestimated) — stop instead of looping on credits.
                    break

                for result in matches:
                    if collected >= max_results:
                        break
                    node_data = self.parse_node_data(result, query)
                    results.append(node_data)
                    self.unique_ips.add(result['ip_str'])
                    collected += 1

                if collected >= max_results or page >= max_pages:
                    break

                page += 1
                time.sleep(1)  # Rate limiting

            self.log(f"Collected {collected} results for '{query}'")

        except shodan.APIError as e:
            self.log(f"Error in search '{query}': {e}", 'ERROR')

        return results

    def parse_node_data(self, result: Dict, query: str) -> Dict:
        """Parse node data, enriching geo fields with MaxMind where Shodan leaves gaps."""
        ip = result.get('ip_str')
        shodan_country = result.get('location', {}).get('country_name', '')
        shodan_country_code = result.get('location', {}).get('country_code', '')
        shodan_city = result.get('location', {}).get('city', '')
        shodan_asn = result.get('asn', '')

        # MaxMind enrichment — fill gaps left by Shodan
        geo = self._geoip.lookup(ip) if ip else None

        country = shodan_country or (geo.country_name if geo else '')
        country_code = shodan_country_code or (geo.country_code if geo else '')
        city = shodan_city or (geo.city if geo else '')
        asn = shodan_asn or (geo.asn if geo else '')
        # Shodan does not provide subdivision, lat, lon — always use MaxMind
        subdivision = geo.subdivision if geo else None
        latitude = geo.latitude if geo else None
        longitude = geo.longitude if geo else None
        # MaxMind country stored separately (never overwritten by Shodan)
        geo_country_code = geo.country_code if geo else None
        geo_country_name = geo.country_name if geo else None

        return {
            'timestamp': self.timestamp,
            'query': query,
            'ip': ip,
            'port': result.get('port'),
            'transport': result.get('transport', 'tcp'),
            'product': result.get('product', ''),
            'version': result.get('version', ''),
            'banner': result.get('data', ''),
            'organization': result.get('org', ''),
            'isp': result.get('isp', ''),
            'asn': asn,
            'country': country,
            'country_code': country_code,
            'city': city,
            'subdivision': subdivision,
            'latitude': latitude,
            'longitude': longitude,
            'geo_country_code': geo_country_code,
            'geo_country_name': geo_country_name,
            'hostnames': result.get('hostnames', []),
            'domains': result.get('domains', []),
            'os': result.get('os', ''),
            'tags': result.get('tags', []),
            'timestamp_shodan': result.get('timestamp', ''),
            'ssl': self.extract_ssl_info(result),
            'vulns': result.get('vulns', []),
            'cpe': result.get('cpe', []),
        }

    def extract_ssl_info(self, result: Dict) -> Dict:
        """Extract SSL information if available"""
        ssl_info = {}
        if 'ssl' in result:
            ssl_data = result['ssl']
            ssl_info = {
                'enabled': True,
                'version': ssl_data.get('version', ''),
                'cipher': ssl_data.get('cipher', {}).get('name', ''),
                'cert_issued': ssl_data.get('cert', {}).get('issued', ''),
                'cert_expires': ssl_data.get('cert', {}).get('expires', ''),
                'cert_subject': ssl_data.get('cert', {}).get('subject', {}),
            }
        return ssl_info

    def scan_all_queries(self, max_per_query: int = 1000):
        """Execute all configured queries"""
        self.log("="*80)
        self.log("STARTING FULL SCAN")
        self.log("="*80)
        self._log_credit_ceiling()

        for query in Config.QUERIES:
            if self.budget_exhausted:
                self.log("Skipping remaining queries — query-credit budget reached.", 'WARNING')
                break
            results = self.search_bitcoin_nodes(query, max_per_query)
            self.results.extend(results)
            time.sleep(2)  # Cooldown between queries

        self.log(f"\nTotal results: {len(self.results)}")
        self.log(f"Unique IPs: {len(self.unique_ips)}")

    @staticmethod
    def _host_enrichment(host: Dict) -> Dict:
        """Shape a Shodan host object into the enrichment payload.

        Shared by enrich_with_host_scan (query path) and scan_from_ip_list:
        the latter already paid for the host object, so keeping every
        service and the host-level vulns costs no extra credits.
        """
        return {
            'all_ports': [service['port'] for service in host.get('data', [])],
            'all_services': [
                {
                    'port': service.get('port'),
                    'transport': service.get('transport', 'tcp'),
                    'service': service.get('_shodan', {}).get('module', ''),
                    'product': service.get('product', ''),
                    'version': service.get('version', ''),
                    **service_identity_fields(service),
                }
                for service in host.get('data', [])
            ],
            'tags': host.get('tags', []),
            'vulns': host.get('vulns', []),
            'os': host.get('os', ''),
            'last_update': host.get('last_update', ''),
        }

    def enrich_with_host_scan(self, ip: str) -> Dict:
        """Get complete host information"""
        try:
            return self._host_enrichment(self.api.host(ip))
        except Exception as e:
            self.log(f"Error enriching {ip}: {e}", 'WARNING')
            return {}

    def enrich_critical_nodes(self, max_enrichments: int = 100):
        """Enrich critical nodes with full host scan"""
        self.log("\nEnriching critical nodes...")

        # Filter critical nodes (RPC exposed or very old versions)
        critical_ips = set()

        for result in self.results:
            if result['port'] == 8332:  # RPC
                critical_ips.add(result['ip'])
            elif is_vulnerable_core_node(result, Config.VULNERABLE_VERSIONS.keys()):
                critical_ips.add(result['ip'])

        self.log(f"Critical nodes identified: {len(critical_ips)}")

        enriched = 0
        for ip in list(critical_ips)[:max_enrichments]:
            enrichment = self.enrich_with_host_scan(ip)

            # Update results
            for result in self.results:
                if result['ip'] == ip:
                    result['enrichment'] = enrichment

            enriched += 1
            if enriched % 10 == 0:
                self.log(f"Enriched: {enriched}/{min(max_enrichments, len(critical_ips))}")

            time.sleep(1)  # Rate limiting

        self.log(f"Enrichment completed: {enriched} hosts")

    def is_vulnerable_version(self, version: str) -> bool:
        """Check if version is known vulnerable (whole-version comparison)."""
        return is_vulnerable_version_string(version, Config.VULNERABLE_VERSIONS.keys())

    def analyze_risk_level(self, result: Dict) -> str:
        """Determine node risk level (single rule: ``analyzer.compute_risk_level``)."""
        return compute_risk_level(
            result, Config.VULNERABLE_VERSIONS.keys(), Config.HIGH_RISK_PORTS.keys()
        )[0]

    def generate_statistics(self) -> Dict:
        """Generate scan statistics"""
        stats = {
            'total_results': len(self.results),
            'unique_ips': len(self.unique_ips),
            'timestamp': self.timestamp,
        }

        port_dist = Counter(r['port'] for r in self.results)
        stats['port_distribution'] = dict(port_dist)

        country_dist = Counter(r['country_code'] for r in self.results if r['country_code'])
        stats['country_distribution'] = dict(country_dist.most_common(20))

        version_dist = Counter()
        for r in self.results:
            version = self.extract_version_from_banner(r)
            if version:
                version_dist[version] += 1
        stats['version_distribution'] = dict(version_dist.most_common(50))

        asn_dist = Counter(r['asn'] for r in self.results if r['asn'])
        stats['asn_distribution'] = dict(asn_dist.most_common(20))

        risk_dist = Counter()
        for r in self.results:
            risk = self.analyze_risk_level(r)
            risk_dist[risk] += 1
        stats['risk_distribution'] = dict(risk_dist)

        vulnerable_versions = list(Config.VULNERABLE_VERSIONS.keys())
        vulnerable_count = sum(
            1 for r in self.results
            if is_vulnerable_core_version(
                core_version(r.get('product'), r.get('banner')), vulnerable_versions
            )
        )
        stats['vulnerable_nodes'] = vulnerable_count

        rpc_exposed = sum(1 for r in self.results if node_has_exposed_rpc(r))
        stats['rpc_exposed'] = rpc_exposed

        return stats

    def extract_version_from_banner(self, result: Dict) -> str:
        """Extract version from banner or product"""
        banner = result.get('banner', '')
        product = result.get('product', '')
        version = result.get('version', '')

        if '/Satoshi:' in banner:
            try:
                version_part = banner.split('/Satoshi:')[1].split('/')[0]
                return f"Satoshi:{version_part}"
            except (IndexError, ValueError):
                pass

        if product and version:
            return f"{product}:{version}"

        return version or 'Unknown'

    def save_raw_data(self):
        """Save raw data"""
        filename = f"{Config.RAW_DATA_DIR}/nodes_{self.timestamp}.json"

        # --ips runs write an envelope so the lookups (misses included) travel
        # with the matches; db-import accepts both shapes.
        payload = (self.results if self.ip_lookups is None
                   else {"nodes": self.results, "lookups": self.ip_lookups})
        with open(filename, 'w') as f:
            json.dump(payload, f, indent=2)

        self.log(f"Raw data saved: {filename}")

        csv_filename = f"{Config.RAW_DATA_DIR}/nodes_{self.timestamp}.csv"

        if self.results:
            keys = self.results[0].keys()
            with open(csv_filename, 'w', newline='') as f:
                writer = csv.DictWriter(f, fieldnames=keys)
                writer.writeheader()
                for row in self.results:
                    row_clean = {}
                    for k, v in row.items():
                        if isinstance(v, (list, dict)):
                            row_clean[k] = json.dumps(v)
                        else:
                            row_clean[k] = v
                    writer.writerow(row_clean)

            self.log(f"CSV saved: {csv_filename}")

    def save_statistics(self, stats: Dict):
        """Save statistics"""
        filename = f"{Config.REPORTS_DIR}/statistics_{self.timestamp}.json"

        with open(filename, 'w') as f:
            json.dump(stats, f, indent=2)

        self.log(f"Statistics saved: {filename}")

    def generate_report(self, stats: Dict):
        """Generate text report"""
        report = []
        report.append("="*80)
        report.append("BITCOIN NODE SECURITY SCAN REPORT")
        report.append(f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        report.append(f"Scan ID: {self.timestamp}")
        report.append("="*80)
        report.append("")

        report.append("EXECUTIVE SUMMARY")
        report.append("-"*80)
        report.append(f"Total nodes found: {stats['total_results']}")
        report.append(f"Unique IPs: {stats['unique_ips']}")
        report.append(f"Vulnerable nodes: {stats.get('vulnerable_nodes', 0)}")
        report.append(f"RPC exposed: {stats.get('rpc_exposed', 0)} (CRITICAL)")
        report.append("")

        report.append("RISK DISTRIBUTION")
        report.append("-"*80)
        for risk_level, count in sorted(stats.get('risk_distribution', {}).items()):
            percentage = (count / stats['total_results'] * 100) if stats['total_results'] > 0 else 0
            report.append(f"{risk_level:12} {count:6} ({percentage:5.2f}%)")
        report.append("")

        report.append("PORT DISTRIBUTION")
        report.append("-"*80)
        for port, count in sorted(stats['port_distribution'].items(), key=lambda x: x[1], reverse=True):
            port_name = Config.BITCOIN_PORTS.get(port, 'Unknown')
            percentage = (count / stats['total_results'] * 100) if stats['total_results'] > 0 else 0
            report.append(f"{port:6} ({port_name:20}) {count:6} ({percentage:5.2f}%)")
        report.append("")

        report.append("TOP 20 VERSIONS")
        report.append("-"*80)
        for version, count in list(stats['version_distribution'].items())[:20]:
            percentage = (count / stats['total_results'] * 100) if stats['total_results'] > 0 else 0
            # Only Core user-agent versions ("Satoshi:X") can be vulnerable Core;
            # "SimpleHTTPServer:0.6" is another product, not an old Core.
            is_core = str(version).startswith("Satoshi:")
            vulnerable = "⚠ VULNERABLE" if is_core and self.is_vulnerable_version(version) else ""
            report.append(f"{version:40} {count:6} ({percentage:5.2f}%) {vulnerable}")
        report.append("")

        report.append("TOP 20 COUNTRIES")
        report.append("-"*80)
        for country, count in list(stats['country_distribution'].items())[:20]:
            percentage = (count / stats['total_results'] * 100) if stats['total_results'] > 0 else 0
            report.append(f"{country:6} {count:6} ({percentage:5.2f}%)")
        report.append("")

        report.append("TOP 20 ASNs")
        report.append("-"*80)
        for asn, count in list(stats['asn_distribution'].items())[:20]:
            percentage = (count / stats['total_results'] * 100) if stats['total_results'] > 0 else 0
            report.append(f"{asn:15} {count:6} ({percentage:5.2f}%)")
        report.append("")

        report.append("="*80)
        report.append("END OF REPORT")
        report.append("="*80)

        report_text = '\n'.join(report)
        filename = f"{Config.REPORTS_DIR}/report_{self.timestamp}.txt"

        with open(filename, 'w') as f:
            f.write(report_text)

        self.log(f"Report saved: {filename}")
        print("\n" + report_text)

    def generate_critical_nodes_list(self):
        """Generate critical nodes list for tracking"""
        critical_nodes = []

        for result in self.results:
            risk = self.analyze_risk_level(result)
            if risk in ['CRITICAL', 'HIGH']:
                critical_nodes.append({
                    'ip': result['ip'],
                    'port': result['port'],
                    'version': self.extract_version_from_banner(result),
                    'risk_level': risk,
                    'country': result['country_code'],
                    'organization': result['organization'],
                    'asn': result['asn'],
                    'reason': self.get_risk_reason(result, risk),
                })

        critical_nodes.sort(key=lambda x: (x['risk_level'] == 'CRITICAL', x['risk_level'] == 'HIGH'), reverse=True)

        filename = f"{Config.REPORTS_DIR}/critical_nodes_{self.timestamp}.json"
        with open(filename, 'w') as f:
            json.dump(critical_nodes, f, indent=2)

        self.log(f"Critical nodes list saved: {filename}")
        self.log(f"Total critical nodes: {len(critical_nodes)}")

        csv_filename = f"{Config.REPORTS_DIR}/critical_nodes_{self.timestamp}.csv"
        if critical_nodes:
            with open(csv_filename, 'w', newline='') as f:
                writer = csv.DictWriter(f, fieldnames=critical_nodes[0].keys())
                writer.writeheader()
                writer.writerows(critical_nodes)

        return critical_nodes

    def get_risk_reason(self, result: Dict, risk_level: str) -> str:
        """Get risk level reason"""
        reasons = []

        evidence = rpc_evidence(result.get('port'), result.get('banner'), result.get('product'))
        if evidence == EVIDENCE_VERIFIED:
            reasons.append("RPC_EXPOSED")
        elif evidence == EVIDENCE_UNVERIFIED:
            reasons.append("RPC_PORT_UNVERIFIED")

        cv = core_version(result.get('product'), result.get('banner'))
        if is_vulnerable_core_version(cv, Config.VULNERABLE_VERSIONS.keys()):
            reasons.append("VULNERABLE_VERSION")

        if is_dev_core_version(result):
            reasons.append("DEV_VERSION")

        enrichment = result.get('enrichment', {})
        if enrichment:
            ports = enrichment.get('all_ports', [])
            high_risk_exposed = [p for p in ports if p in Config.HIGH_RISK_PORTS]
            if len(high_risk_exposed) > 2:
                reasons.append(f"MULTIPLE_SERVICES({len(high_risk_exposed)})")

        return ', '.join(reasons) if reasons else 'UNKNOWN'

    def run_full_scan(self, max_per_query: int = 1000, enrich: bool = True):
        """Run full scan"""
        self.get_account_info()
        self.scan_all_queries(max_per_query)

        if enrich and self.results:
            self.enrich_critical_nodes()

        stats = self.generate_statistics()

        self.save_raw_data()
        self.save_statistics(stats)
        self.generate_report(stats)
        self.generate_critical_nodes_list()

        self.log("\n" + "="*80)
        self.log("SCAN COMPLETED")
        self.log("="*80)

    # ------------------------------------------------------------------
    # IP-list mode (--ips): look up a caller-provided list of node IPs via
    # Shodan host lookups instead of search queries. Host lookups consume no
    # query/scan credits; the run is bounded by the API rate limit (paced via
    # `rate`) and an optional `max_ips` cap.
    # ------------------------------------------------------------------

    def scan_from_ip_list(
        self,
        path: str,
        max_ips: Optional[int] = None,
        rate: float = 1.0,
        source_tag: str = DEFAULT_IP_LIST_TAG,
        deadline_sec: Optional[float] = None,
    ) -> Dict:
        """Look up each IP from `path` in Shodan and collect Bitcoin services.

        Reuses `parse_node_data` so records are identical to query-based scans.
        IPs not in Shodan are skipped (no on-demand scanning). Each record
        carries `source_tag` (where the list came from, e.g. `peer-observer`),
        which `db-import` adds to the node's tags. Returns a summary dict of
        counts. Populates `self.results` / `self.unique_ips`.
        """
        if not _SOURCE_TAG_RE.match(source_tag):
            raise ValueError("source_tag must match [a-z0-9][a-z0-9_-]{0,39}")
        from src.ip_list import read_ip_list  # noqa: PLC0415

        if rate < 0:
            raise ValueError("rate must be >= 0")
        if max_ips is not None and max_ips < 0:
            raise ValueError("max_ips must be >= 0")
        if deadline_sec is not None and deadline_sec <= 0:
            raise ValueError("deadline_sec must be > 0")

        entries, counts = read_ip_list(path)
        self.log(
            f"IP-list: {counts['raw']} lines, {counts['unique']} unique IPs, "
            f"{counts['invalid']} invalid skipped"
        )

        accept_default = set(Config.BITCOIN_PORTS)
        found = not_found = no_service = errors = lookups = 0
        self.ip_lookups = []

        def checked(ip_addr):
            self.ip_lookups.append({
                "ip": ip_addr,
                "at": datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%S'),
            })
        start = time.time()
        stopped: Optional[str] = None
        left = 0

        for idx, (ip, expected_ports) in enumerate(entries):
            if max_ips is not None and lookups >= max_ips:
                stopped, left = "max_ips", len(entries) - idx
                self.log(
                    f"Reached --max-ips cap ({max_ips}); "
                    f"{left} IPs left unprocessed.",
                    'WARNING'
                )
                break
            # Stop early but cleanly, so the caller still writes the dump and
            # the lookups already done get imported (issue #105).
            if self._stop_requested:
                stopped, left = "signal", len(entries) - idx
                self.log(f"Stop requested (SIGTERM); {left} IPs left unprocessed.", 'WARNING')
                break
            if deadline_sec is not None and time.time() - start >= deadline_sec:
                stopped, left = "deadline", len(entries) - idx
                self.log(
                    f"Reached the {deadline_sec / 60:.0f}-minute deadline; "
                    f"{left} IPs left unprocessed.",
                    'WARNING'
                )
                break
            if lookups and lookups % IP_LIST_PROGRESS_EVERY == 0:
                self._log_ip_list_progress(lookups, len(entries), errors, start)

            try:
                host = self.api.host(ip)
            except shodan.APIError as e:
                lookups += 1
                msg = str(e).lower()
                if 'no information' in msg or 'not found' in msg or 'invalid ip' in msg:
                    not_found += 1
                    checked(ip)
                else:
                    errors += 1
                    self.log(f"Lookup error for {ip}: {e}", 'WARNING')
                if rate:
                    time.sleep(rate)
                continue

            lookups += 1
            checked(ip)
            accept = accept_default | set(expected_ports)
            matched = 0
            # The host object is already paid for: keep every service and the
            # host-level vulns as enrichment (db-import persists them, and the
            # risk classifier reads all_ports from it).
            enrichment = self._host_enrichment(host)
            for banner in host.get('data', []):
                if banner.get('port') not in accept:
                    continue
                # Per-service banner; fall back to host-root fields it omits.
                merged = dict(banner)
                for k in ('asn', 'org', 'isp', 'hostnames', 'domains', 'os'):
                    if not merged.get(k) and host.get(k):
                        merged[k] = host[k]
                if not merged.get('location'):
                    merged['location'] = {
                        'country_name': host.get('country_name', ''),
                        'country_code': host.get('country_code', ''),
                        'city': host.get('city', ''),
                    }
                node = self.parse_node_data(merged, f"ip-list:{os.path.basename(path)}")
                node['source_tag'] = source_tag
                node['enrichment'] = enrichment
                self.results.append(node)
                self.unique_ips.add(ip)
                matched += 1

            if matched:
                found += 1
            else:
                no_service += 1  # in Shodan, but no Bitcoin-relevant port
            if rate:
                time.sleep(rate)

        return {
            'total_read': counts['raw'],
            'unique': counts['unique'],
            'invalid': counts['invalid'],
            'found': found,
            'not_found': not_found,
            'no_service': no_service,
            'errors': errors,
            'lookups': lookups,
            'elapsed_sec': round(time.time() - start, 1),
            'stopped': stopped,
            'left': left,
        }

    def _log_ip_list_progress(self, lookups: int, total: int, errors: int, start: float) -> None:
        elapsed = time.time() - start
        self.log(
            f"IP-list progress: {lookups}/{total} looked up, {errors} errors, "
            f"{elapsed / 60:.1f} min, {elapsed / lookups:.2f} s/IP"
        )

    def _install_stop_handler(self):
        """SIGTERM → finish the current lookup, then save. Main thread only."""
        def handler(signum, frame):  # noqa: ARG001
            self._stop_requested = True
        try:
            return signal.signal(signal.SIGTERM, handler)
        except ValueError:  # not in the main thread (e.g. a web background job)
            return None

    @staticmethod
    def _restore_stop_handler(previous) -> None:
        if previous is not None:
            signal.signal(signal.SIGTERM, previous)

    def run_ip_list_scan(
        self,
        path: str,
        max_ips: Optional[int] = None,
        rate: float = 1.0,
        source_tag: str = DEFAULT_IP_LIST_TAG,
        deadline_sec: Optional[float] = None,
    ) -> Dict:
        """Full IP-list run: look up IPs, write the JSON dump, print a summary."""
        self.log("=" * 80)
        self.log("STARTING IP-LIST SCAN")
        self.log("=" * 80)
        self.get_account_info()

        # The handler stays installed until the dump is on disk: a SIGTERM
        # while it is being written must not lose the lookups already done.
        previous = self._install_stop_handler()
        try:
            summary = self.scan_from_ip_list(
                path, max_ips=max_ips, rate=rate, source_tag=source_tag,
                deadline_sec=deadline_sec,
            )
            # The JSON dump is written even for an empty run (the run
            # completed; an empty list is its result).
            self.save_raw_data()
        finally:
            self._restore_stop_handler(previous)

        # Stats/report only when there is data.
        if self.results:
            stats = self.generate_statistics()
            self.save_statistics(stats)
            self.generate_report(stats)
        else:
            self.log("No Bitcoin nodes found from the IP list — wrote an empty dump.", 'WARNING')

        self.log("\n" + "=" * 80)
        self.log("IP-LIST SCAN SUMMARY")
        self.log(f"  IPs read (non-blank): {summary['total_read']}")
        self.log(f"  unique IPs:           {summary['unique']} ({summary['invalid']} invalid skipped)")
        self.log(f"  found in Shodan:      {summary['found']}")
        self.log(f"  not in Shodan:        {summary['not_found']}")
        self.log(f"  no Bitcoin service:   {summary['no_service']}")
        self.log(f"  lookup errors:        {summary['errors']}")
        self.log(f"  lookups performed:    {summary['lookups']}")
        self.log(f"  elapsed:              {summary['elapsed_sec']}s")
        self.log("=" * 80)
        if self.results:
            self.log(
                f"Import with: python -m src.db.cli db-import "
                f"{Config.RAW_DATA_DIR}/nodes_{self.timestamp}.json"
            )
        return summary

# ============================================================================
# OPTIMIZED SCANNER
# ============================================================================


class OptimizedConfig(Config):
    """Optimized configuration to reduce credit usage"""
    
    # Use optimized queries from environment if available, otherwise fall back to Config.QUERIES
    _QUERIES_OPTIMIZED_STRING = os.getenv('QUERIES_OPTIMIZED', 
        'product:Bitcoin port:8333,port:8332,Bitcoin Knots,btcd,bcoin')
    QUERIES_OPTIMIZED = [query.strip() for query in _QUERIES_OPTIMIZED_STRING.split(',') if query.strip()]
    
    # Cache settings
    CACHE_DIR = 'cache'
    CACHE_FILE = f'{CACHE_DIR}/nodes_cache.json'
    CACHE_MAX_AGE_DAYS = 7
    
    # Smart pagination limits (env-overridable)
    MAX_RESULTS_CRITICAL = int(os.getenv('MAX_RESULTS_CRITICAL', '1000'))    # For port 8332 (RPC)
    MAX_RESULTS_NORMAL = int(os.getenv('MAX_RESULTS_NORMAL', '500'))         # For other queries
    
    # Enrichment limits
    MAX_ENRICHMENTS = 100          # Stay within scan credit limit
    ENRICH_ONLY_CRITICAL = True    # Only enrich CRITICAL/HIGH nodes


class CachedNodeManager:
    """Manages cached node data to avoid re-scanning"""
    
    def __init__(self, cache_file: str = None):
        self.cache_file = cache_file or OptimizedConfig.CACHE_FILE
        self.cache = self._load_cache()
        self._ensure_cache_dir()
    
    def _ensure_cache_dir(self):
        """Create cache directory if it doesn't exist"""
        os.makedirs(os.path.dirname(self.cache_file), exist_ok=True)
    
    def _load_cache(self) -> Dict:
        """Load cache from file"""
        if os.path.exists(self.cache_file):
            try:
                with open(self.cache_file, 'r') as f:
                    return json.load(f)
            except (json.JSONDecodeError, IOError):
                return {}
        return {}
    
    def save_cache(self):
        """Save cache to file"""
        with open(self.cache_file, 'w') as f:
            json.dump(self.cache, f, indent=2)
    
    def is_cached(self, ip: str, max_age_days: int = None) -> bool:
        """
        Check if IP is in cache and recent enough
        
        Args:
            ip: IP address
            max_age_days: Maximum age in days (default from config)
            
        Returns:
            True if cached and fresh, False otherwise
        """
        max_age = max_age_days or OptimizedConfig.CACHE_MAX_AGE_DAYS
        
        if ip not in self.cache:
            return False
        
        cached_date = datetime.fromisoformat(self.cache[ip]['timestamp'])
        age = datetime.now() - cached_date
        
        return age < timedelta(days=max_age)
    
    def get_cached(self, ip: str) -> Optional[Dict]:
        """Get cached node data"""
        if self.is_cached(ip):
            return self.cache[ip]['data']
        return None
    
    def update_cache(self, nodes: List[Dict]):
        """Update cache with new node data"""
        timestamp = datetime.now().isoformat()
        
        for node in nodes:
            ip = node.get('ip')
            if ip:
                self.cache[ip] = {
                    'timestamp': timestamp,
                    'data': node
                }
        
        self.save_cache()
    
    def filter_uncached(self, nodes: List[Dict]) -> List[Dict]:
        """Filter out cached nodes"""
        return [n for n in nodes if not self.is_cached(n.get('ip', ''))]
    
    def get_stats(self) -> Dict:
        """Get cache statistics"""
        total = len(self.cache)
        fresh = sum(1 for ip in self.cache if self.is_cached(ip))
        stale = total - fresh
        
        return {
            'total_cached': total,
            'fresh': fresh,
            'stale': stale,
        }


class OptimizedBitcoinScanner(BitcoinNodeScanner):
    """Optimized scanner with credit-saving features"""
    
    def __init__(self, api_key: str = None, use_cache: bool = True):
        super().__init__(api_key)
        self.use_cache = use_cache
        self.cache_manager = CachedNodeManager() if use_cache else None
        self.credit_usage = {
            'query_credits_used': 0,
            'scan_credits_used': 0,
            'nodes_from_cache': 0,
            'nodes_scanned': 0,
        }
    
    def smart_search(self, query: str, is_critical: bool = False) -> List[Dict]:
        """
        Smart search with adaptive result limits
        
        Args:
            query: Search query
            is_critical: Whether this is a critical query (RPC, etc.)
            
        Returns:
            List of node results
        """
        # Determine max results based on criticality
        if is_critical:
            max_results = OptimizedConfig.MAX_RESULTS_CRITICAL
            self.log(f"Critical query - fetching up to {max_results} results")
        else:
            max_results = OptimizedConfig.MAX_RESULTS_NORMAL
            self.log(f"Normal query - fetching up to {max_results} results")
        
        # Search
        results = self.search_bitcoin_nodes(query, max_results)
        # Real credit consumption is the number of Shodan search pages
        # fetched across the run, not the count of queries issued.
        self.credit_usage['query_credits_used'] = self.pages_fetched
        self.credit_usage['nodes_scanned'] += len(results)

        return results
    
    def scan_optimized_queries(self) -> List[Dict]:
        """
        Scan using optimized query set
        
        Returns:
            Combined results from all queries
        """
        self.log("Starting optimized scan...")
        self.log(f"Using {len(OptimizedConfig.QUERIES_OPTIMIZED)} queries (vs 9 original)")
        self._log_credit_ceiling()

        all_results = []

        for query in OptimizedConfig.QUERIES_OPTIMIZED:
            if self.budget_exhausted:
                self.log("Skipping remaining queries — query-credit budget reached.", 'WARNING')
                break
            # Check if critical query
            is_critical = 'port:8332' in query or 'RPC' in query

            results = self.smart_search(query, is_critical)
            all_results.extend(results)
        
        # Remove duplicates by IP
        unique_results = self._deduplicate_by_ip(all_results)
        
        self.log(f"Total results: {len(all_results)}, Unique IPs: {len(unique_results)}")
        
        return unique_results
    
    def _deduplicate_by_ip(self, results: List[Dict]) -> List[Dict]:
        """Remove duplicate IPs, keeping first occurrence"""
        seen_ips = set()
        unique = []
        
        for result in results:
            ip = result.get('ip')
            if ip and ip not in seen_ips:
                seen_ips.add(ip)
                unique.append(result)
        
        return unique
    
    def get_account_info(self):
        """Get account info and show credit usage report with real API values"""
        # Get parent implementation
        info = super().get_account_info()
        if not info:
            return info
        
        # Show credit usage report with real API values
        # from credit_tracker import CreditTracker
        from src.credit_tracker import CreditTracker
        tracker = CreditTracker()
        
        # Get current credits from API
        query_credits = info.get('query_credits', 0)
        scan_credits = info.get('scan_credits', 0)
        
        # Generate projection with real API values
        projection = tracker.project_monthly_usage(
            current_query_credits=query_credits,
            current_scan_credits=scan_credits
        )
        
        # Print enhanced report with real API values
        tracker.print_report(projection)
        
        return info
    
    def scan_with_cache(self) -> List[Dict]:
        """
        Scan using cache to avoid re-scanning known nodes
        
        Returns:
            List of all nodes (cached + newly scanned)
        """
        if not self.use_cache:
            self.log("Cache disabled, performing full scan")
            return self.scan_optimized_queries()
        
        self.log("Checking cache...")
        cache_stats = self.cache_manager.get_stats()
        self.log(f"Cache status: {cache_stats['fresh']} fresh, {cache_stats['stale']} stale")
        
        # Perform scan
        new_results = self.scan_optimized_queries()
        
        # Filter out cached nodes
        uncached = self.cache_manager.filter_uncached(new_results)
        cached_count = len(new_results) - len(uncached)
        
        self.log(f"Found {cached_count} nodes in cache (skipping)")
        self.log(f"New nodes to process: {len(uncached)}")
        
        self.credit_usage['nodes_from_cache'] = cached_count
        
        # Update cache with new results
        self.cache_manager.update_cache(uncached)
        
        # Return all results (will use cached data for analysis)
        all_results = []
        for result in new_results:
            cached_data = self.cache_manager.get_cached(result['ip'])
            if cached_data:
                all_results.append(cached_data)
            else:
                all_results.append(result)
        
        return all_results
    
    def enrich_critical_only(self, results: List[Dict], max_enrichments: int = None):
        """
        Enrich only CRITICAL and HIGH risk nodes
        
        Args:
            results: List of node results
            max_enrichments: Maximum nodes to enrich (default from config)
        """
        max_enrich = max_enrichments or OptimizedConfig.MAX_ENRICHMENTS
        
        # Filter for critical nodes
        critical_nodes = []
        for result in results:
            risk = self.analyze_risk_level(result)
            if risk in ['CRITICAL', 'HIGH']:
                critical_nodes.append(result)
        
        self.log(f"Found {len(critical_nodes)} critical/high-risk nodes")
        
        # Limit to max enrichments
        to_enrich = critical_nodes[:max_enrich]
        
        if len(critical_nodes) > max_enrich:
            self.log(f"Limiting enrichment to {max_enrich} nodes (saving credits)")
        
        # Enrich
        enriched_count = 0
        for result in to_enrich:
            ip = result['ip']
            
            try:
                enrichment = self.enrich_with_host_scan(ip)
                result['enrichment'] = enrichment
                enriched_count += 1
                self.credit_usage['scan_credits_used'] += 1
            except Exception as e:
                self.log(f"Error enriching {ip}: {e}", 'WARNING')
        
        self.log(f"Enriched {enriched_count} critical nodes")
    
    def run_optimized_scan(self, use_cache: bool = True, 
                          enrich: bool = True,
                          max_enrichments: int = None):
        """
        Run optimized scan with all credit-saving features
        
        Args:
            use_cache: Use cached results
            enrich: Perform enrichment
            max_enrichments: Max nodes to enrich
        """
        self.log("="*80)
        self.log("OPTIMIZED SCAN - CREDIT EFFICIENT MODE")
        self.log("="*80)
        
        # Check account
        info = self.get_account_info()
        if info:
            query_credits = info.get('query_credits', 'N/A')
            scan_credits = info.get('scan_credits', 'N/A')
            self.log(f"Available credits - Query: {query_credits}, Scan: {scan_credits}")
        
        # Scan
        if use_cache:
            self.results = self.scan_with_cache()
        else:
            self.results = self.scan_optimized_queries()
        
        # Enrich (selective)
        if enrich and self.results:
            self.enrich_critical_only(self.results, max_enrichments)
        
        # Generate statistics
        stats = self.generate_statistics()
        
        # Save everything
        self.save_raw_data()
        self.save_statistics(stats)
        self.generate_report(stats)
        self.generate_critical_nodes_list()
        
        # Report credit usage
        self.log("\n" + "="*80)
        self.log("CREDIT USAGE SUMMARY")
        self.log("="*80)
        self.log(f"Query credits used: {self.credit_usage['query_credits_used']}")
        self.log(f"Scan credits used: {self.credit_usage['scan_credits_used']}")
        self.log(f"Nodes scanned: {self.credit_usage['nodes_scanned']}")
        self.log(f"Nodes from cache: {self.credit_usage['nodes_from_cache']}")
        
        if use_cache and self.credit_usage['nodes_from_cache'] > 0:
            savings_pct = (self.credit_usage['nodes_from_cache'] / 
                          (self.credit_usage['nodes_scanned'] + 
                           self.credit_usage['nodes_from_cache']) * 100)
            self.log(f"Cache savings: {savings_pct:.1f}%")
        
        self.log("="*80)
        self.log("OPTIMIZED SCAN COMPLETED")
        self.log("="*80)
        
        return stats


def main():
    """Main function for optimized scanner"""
    parser = argparse.ArgumentParser(
        description='Optimized Bitcoin Node Scanner - Credit Efficient',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Credit-Saving Features:
  - Optimized queries (5 instead of 9)
  - Smart pagination (adaptive limits)
  - Node caching (avoid re-scanning)
  - Selective enrichment (only critical nodes)
  
Usage examples:

  # Quick scan with all optimizations
  python -m src.scanner --quick

  # Full scan without cache
  python -m src.scanner --no-cache

  # Scan with limited enrichment
  python -m src.scanner --max-enrich 50

  # Credit-free host lookups from an IP list
  python -m src.scanner --ips data/peers/peers.txt
        """
    )
    
    parser.add_argument('--api-key', help='Shodan API key')
    parser.add_argument('--no-cache', action='store_true', 
                       help='Disable caching')
    parser.add_argument('--no-enrich', action='store_true',
                       help='Skip enrichment')
    parser.add_argument('--max-enrich', type=int, default=100,
                       help='Maximum nodes to enrich (default: 100)')
    parser.add_argument('--quick', action='store_true',
                       help='Quick scan (cache + limited enrichment)')
    parser.add_argument('--check-credits', action='store_true',
                       help='Check credits and exit')
    parser.add_argument('--ips', metavar='FILE',
                       help='Scan a provided list of node IPs via Shodan host lookups '
                            '(host:port, [ipv6]:port, CSV, or IP-per-line) instead of search '
                            'queries. Host lookups consume no query/scan credits.')
    parser.add_argument('--max-ips', type=int, default=None,
                       help='Cap the number of IPs looked up in an --ips run')
    parser.add_argument('--source-tag', default=DEFAULT_IP_LIST_TAG, metavar='TAG',
                       help='Tag added to every node from an --ips run on db-import, naming '
                            f'where the list came from (e.g. peer-observer). Default: {DEFAULT_IP_LIST_TAG}')
    parser.add_argument('--deadline-minutes', type=float, default=None, metavar='MIN',
                       help='--ips mode: stop looking up after MIN minutes and still write '
                            'the dump, so the lookups done so far are imported')
    parser.add_argument('--rate', type=float, default=1.0,
                       help='Seconds between host lookups in --ips mode '
                            '(default 1.0 ≈ Shodan rate limit)')

    args = parser.parse_args()
    
    try:
        scanner = OptimizedBitcoinScanner(
            api_key=args.api_key,
            use_cache=not args.no_cache
        )
        
        if args.check_credits:
            scanner.get_account_info()
            return 0

        # IP-list mode: look up a provided list of IPs (credit-free host lookups)
        if args.ips:
            scanner.run_ip_list_scan(
                args.ips, max_ips=args.max_ips, rate=args.rate, source_tag=args.source_tag,
                deadline_sec=args.deadline_minutes * 60 if args.deadline_minutes else None,
            )
            return 0

        # Quick mode
        if args.quick:
            scanner.run_optimized_scan(
                use_cache=True,
                enrich=not args.no_enrich,  # --quick --no-enrich must not enrich
                max_enrichments=50  # Limit to 50 for quick scans
            )
        else:
            scanner.run_optimized_scan(
                use_cache=not args.no_cache,
                enrich=not args.no_enrich,
                max_enrichments=args.max_enrich
            )
        
        return 0

    except (UnsafePathError, FileNotFoundError) as e:
        # Bad --ips path: a clear one-line message, no traceback.
        print(f"ERROR: {e}")
        return 1
    except Exception as e:
        print(f"ERROR: {e}")
        import traceback
        traceback.print_exc()
        return 1


if __name__ == '__main__':
    exit(main())
