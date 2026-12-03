#!/usr/bin/env python3
"""
Bitcoin Node Security Analyzer
Vulnerability detection and risk assessment logic
"""

import re
from typing import Any, Dict, Iterable, List, Mapping, Optional, Tuple
from collections import Counter

from src.node_identity import (
    EVIDENCE_UNVERIFIED,
    EVIDENCE_VERIFIED,
    core_version,
    has_exposed_rpc,
    rpc_evidence,
)

RISK_CRITICAL = 'CRITICAL'
RISK_HIGH = 'HIGH'
RISK_MEDIUM = 'MEDIUM'
RISK_LOW = 'LOW'

FACTOR_RPC_UNVERIFIED = 'rpc_port_unverified'
FACTOR_VULNERABLE_VERSION = 'vulnerable_version'
FACTOR_DEV_VERSION = 'dev_version'
FACTOR_MULTIPLE_SERVICES = 'multiple_services'


def _version_tuple(version: str) -> Optional[Tuple[int, int, int, int]]:
    parts = version.split('.')
    if not 2 <= len(parts) <= 4 or not all(p.isdigit() for p in parts):
        return None
    nums = [int(p) for p in parts] + [0] * (4 - len(parts))
    return nums[0], nums[1], nums[2], nums[3]


def is_vulnerable_core_version(version: Optional[str], vulnerable_versions: Iterable[str]) -> bool:
    """Core version listed in config ``vulnerable_versions`` or older than 0.21.

    Compares whole versions (``0.21.0`` vs ``0.21``), never substrings, so a
    key such as ``0.10.0`` cannot match ``10.10.0``.
    """
    parsed = _version_tuple(version or '')
    if parsed is None:
        return False
    if parsed[0] == 0 and parsed[1] < 21:
        return True
    return any(_version_tuple(str(v)) == parsed for v in vulnerable_versions)


_VERSION_TOKEN_RE = re.compile(r"(?<!\d)(\d{1,4}\.\d{1,4}(?:\.\d{1,4}){0,2})")


def is_vulnerable_version_string(version: Optional[str], vulnerable_versions: Iterable[str]) -> bool:
    """Legacy entry point taking a free-form version string ("Satoshi:0.16.3/",
    "0.15.1", "Bitcoin Core:0.14.2"). The first dotted version in it is
    compared whole against the list (never as a substring, so "30.10.0" does
    not match the key "0.10.0"), or flagged if older than 0.21."""
    m = _VERSION_TOKEN_RE.search(version or '')
    return bool(m) and is_vulnerable_core_version(m.group(1), vulnerable_versions)


def is_vulnerable_core_node(node: Mapping[str, Any], vulnerable_versions: Iterable[str]) -> bool:
    """Node-facing vulnerable label: Bitcoin Core-family nodes only, judged
    on the Core version from their user-agent (a SimpleHTTPServer 0.6 is
    never "vulnerable Core")."""
    return is_vulnerable_core_version(
        core_version(_node_user_agent(node), node.get('banner') or ''), vulnerable_versions
    )


def _node_user_agent(node: Mapping[str, Any]) -> str:
    """Stored user-agent: DB rows call it ``user_agent``, scanner dicts ``product``."""
    return node.get('user_agent') or node.get('product') or ''


def compute_risk_level(
    node: Mapping[str, Any],
    vulnerable_versions: Optional[Iterable[str]] = None,
    high_risk_ports: Optional[Iterable[int]] = None,
) -> Tuple[str, List[str]]:
    """The one risk-level rule every write path uses.

    CRITICAL only with JSON-RPC evidence (see ``src.node_identity``). Otherwise
    factors are counted: an unidentified service on the RPC port, and — for
    Bitcoin Core-family nodes only — a vulnerable or development version;
    plus several high-risk services from enrichment. >=2 → HIGH, 1 → MEDIUM.
    Returns ``(level, factors)``.
    """
    if vulnerable_versions is None or high_risk_ports is None:
        cfg = _default_config()
        vulnerable_versions = cfg[0] if vulnerable_versions is None else vulnerable_versions
        high_risk_ports = cfg[1] if high_risk_ports is None else high_risk_ports
    vulnerable_versions = list(vulnerable_versions)
    high_risk_ports = set(high_risk_ports)

    banner = node.get('banner') or ''
    ua = _node_user_agent(node)
    evidence = rpc_evidence(node.get('port'), banner, ua)
    if evidence == EVIDENCE_VERIFIED:
        return RISK_CRITICAL, ['rpc_exposed']

    factors: List[str] = []
    if evidence == EVIDENCE_UNVERIFIED:
        factors.append(FACTOR_RPC_UNVERIFIED)

    cv = core_version(ua, banner)
    if cv is not None:
        if is_vulnerable_core_version(cv, vulnerable_versions):
            factors.append(FACTOR_VULNERABLE_VERSION)
        if '.99.' in f'{cv}.':
            factors.append(FACTOR_DEV_VERSION)

    enrichment = node.get('enrichment') or {}
    ports = enrichment.get('all_ports', []) if isinstance(enrichment, Mapping) else []
    if len([p for p in ports if p in high_risk_ports]) > 2:
        factors.append(FACTOR_MULTIPLE_SERVICES)

    if len(factors) >= 2:
        return RISK_HIGH, factors
    if len(factors) == 1:
        return RISK_MEDIUM, factors
    return RISK_LOW, factors


def is_dev_core_version(node: Mapping[str, Any]) -> bool:
    """Development build (``X.99.Y``) of a Bitcoin Core-family node."""
    cv = core_version(_node_user_agent(node), node.get('banner') or '')
    return cv is not None and '.99.' in f'{cv}.'


def node_has_exposed_rpc(node: Mapping[str, Any]) -> bool:
    return has_exposed_rpc(node.get('port'), node.get('banner') or '', _node_user_agent(node))


def _default_config() -> Tuple[List[str], List[int]]:
    """Vulnerable versions + high-risk ports from config/config.yaml (via scanner.Config)."""
    try:
        from src.scanner import Config
        return list(Config.VULNERABLE_VERSIONS.keys()), list(Config.HIGH_RISK_PORTS.keys())
    except ImportError:  # pragma: no cover - scanner deps missing
        return [], []


class SecurityAnalyzer:
    """Analyzes Bitcoin nodes for security vulnerabilities and risks"""
    
    def __init__(self, config):
        """Initialize analyzer with configuration"""
        self.config = config
    
    def is_vulnerable_version(self, version: str) -> bool:
        """
        Check if version is known vulnerable
        
        Args:
            version: Version string from banner
            
        Returns:
            True if vulnerable, False otherwise
        """
        return is_vulnerable_version_string(version, self.config.VULNERABLE_VERSIONS.keys())
    
    def is_dev_version(self, version: str) -> bool:
        """
        Check if version is development/pre-release
        
        Args:
            version: Version string
            
        Returns:
            True if dev version, False otherwise
        """
        return '.99.' in version or 'rc' in version.lower() or 'beta' in version.lower()
    
    def analyze_risk_level(self, result: Dict) -> str:
        """
        Determine node risk level (delegates to ``compute_risk_level``).

        Args:
            result: Node data dictionary

        Returns:
            Risk level: 'CRITICAL', 'HIGH', 'MEDIUM', or 'LOW'
        """
        return compute_risk_level(
            result,
            self.config.VULNERABLE_VERSIONS.keys(),
            self.config.HIGH_RISK_PORTS.keys(),
        )[0]

    def get_risk_reason(self, result: Dict, risk_level: str) -> str:
        """
        Get human-readable reason for risk level
        
        Args:
            result: Node data dictionary
            risk_level: Assigned risk level
            
        Returns:
            Comma-separated string of risk factors
        """
        reasons = []

        evidence = rpc_evidence(
            result.get('port'), result.get('banner') or '', _node_user_agent(result)
        )
        if evidence == EVIDENCE_VERIFIED:
            reasons.append("RPC_EXPOSED")
        elif evidence == EVIDENCE_UNVERIFIED:
            reasons.append("RPC_PORT_UNVERIFIED")

        cv = core_version(_node_user_agent(result), result.get('banner') or '')
        if cv is not None and is_vulnerable_core_version(cv, self.config.VULNERABLE_VERSIONS.keys()):
            # Try to find specific CVE
            for vuln_ver, cve in self.config.VULNERABLE_VERSIONS.items():
                if _version_tuple(str(vuln_ver)) == _version_tuple(cv):
                    reasons.append(f"VULNERABLE_VERSION({cve})")
                    break
            else:
                reasons.append("VULNERABLE_VERSION")
        
        if is_dev_core_version(result):
            reasons.append("DEV_VERSION")
        
        enrichment = result.get('enrichment', {})
        if enrichment:
            ports = enrichment.get('all_ports', [])
            high_risk_exposed = [p for p in ports if p in self.config.HIGH_RISK_PORTS]
            if len(high_risk_exposed) > 2:
                service_names = [self.config.HIGH_RISK_PORTS[p] for p in high_risk_exposed[:3]]
                reasons.append(f"MULTIPLE_SERVICES({', '.join(service_names)})")
        
        return ', '.join(reasons) if reasons else 'LOW_RISK'
    
    def extract_version_from_banner(self, result: Dict) -> str:
        """
        Extract version information from banner or product fields
        
        Args:
            result: Node data dictionary
            
        Returns:
            Version string or 'Unknown'
        """
        banner = result.get('banner', '')
        product = result.get('product', '')
        version = result.get('version', '')
        
        # Try banner first
        if '/Satoshi:' in banner:
            try:
                version_part = banner.split('/Satoshi:')[1].split('/')[0]
                return f"Satoshi:{version_part}"
            except (IndexError, ValueError):
                pass
        
        # Try product + version
        if product and version:
            return f"{product}:{version}"
        
        # Fallback to version only
        return version or 'Unknown'
    
    def generate_statistics(self, results: List[Dict]) -> Dict:
        """
        Generate comprehensive statistics from scan results
        
        Args:
            results: List of node data dictionaries
            
        Returns:
            Statistics dictionary
        """
        stats = {
            'total_results': len(results),
            'unique_ips': len(set(r['ip'] for r in results)),
        }
        
        # Port distribution
        port_dist = Counter(r['port'] for r in results)
        stats['port_distribution'] = dict(port_dist)
        
        # Country distribution
        country_dist = Counter(r['country_code'] for r in results if r['country_code'])
        stats['country_distribution'] = dict(country_dist.most_common(20))
        
        # Version distribution
        version_dist = Counter()
        for r in results:
            version = self.extract_version_from_banner(r)
            if version:
                version_dist[version] += 1
        stats['version_distribution'] = dict(version_dist.most_common(50))
        
        # ASN distribution
        asn_dist = Counter(r['asn'] for r in results if r['asn'])
        stats['asn_distribution'] = dict(asn_dist.most_common(20))
        
        # Risk distribution
        risk_dist = Counter()
        for r in results:
            risk = self.analyze_risk_level(r)
            risk_dist[risk] += 1
        stats['risk_distribution'] = dict(risk_dist)
        
        # Vulnerable nodes count
        vulnerable_versions = list(self.config.VULNERABLE_VERSIONS.keys())
        vulnerable_count = sum(
            1 for r in results
            if is_vulnerable_core_version(
                core_version(_node_user_agent(r), r.get('banner') or ''), vulnerable_versions
            )
        )
        stats['vulnerable_nodes'] = vulnerable_count
        
        # RPC exposed count
        rpc_exposed = sum(1 for r in results if node_has_exposed_rpc(r))
        stats['rpc_exposed'] = rpc_exposed
        
        # Development versions count
        dev_versions = sum(1 for r in results if is_dev_core_version(r))
        stats['dev_versions'] = dev_versions
        
        return stats
    
    def identify_critical_nodes(self, results: List[Dict]) -> List[Dict]:
        """
        Identify and format critical/high-risk nodes
        
        Args:
            results: List of node data dictionaries
            
        Returns:
            List of critical node dictionaries
        """
        critical_nodes = []
        
        for result in results:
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
        
        # Sort by risk level (CRITICAL first, then HIGH)
        critical_nodes.sort(
            key=lambda x: (x['risk_level'] == 'CRITICAL', x['risk_level'] == 'HIGH'),
            reverse=True
        )
        
        return critical_nodes
    
    def get_vulnerability_details(self, version: str) -> Dict:
        """
        Get detailed vulnerability information for a version
        
        Args:
            version: Version string
            
        Returns:
            Dictionary with vulnerability details
        """
        details = {
            'is_vulnerable': self.is_vulnerable_version(version),
            'is_dev': self.is_dev_version(version),
            'cves': [],
            'severity': 'UNKNOWN',
        }
        
        # Find matching CVEs
        for vuln_ver, cve_info in self.config.VULNERABLE_VERSIONS.items():
            if vuln_ver in version:
                details['cves'].append(cve_info)
                
                # Determine severity
                if 'inflation' in cve_info.lower() or 'consensus' in cve_info.lower():
                    details['severity'] = 'CRITICAL'
                elif 'remote' in cve_info.lower() or 'crash' in cve_info.lower():
                    details['severity'] = 'HIGH'
                else:
                    details['severity'] = 'MEDIUM'
        
        return details
