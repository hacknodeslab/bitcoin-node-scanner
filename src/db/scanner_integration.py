"""
Database integration for BitcoinNodeScanner.

This module provides a mixin class that adds database persistence
capabilities to the scanner without modifying the original class.
"""
import json
import logging
import socket
import struct
import time
from datetime import datetime
from typing import Dict, List, Optional, Any

from sqlalchemy import select

from ..analyzer import is_dev_core_version, node_has_exposed_rpc
from ..example_ips import is_example_ip
from ..node_identity import client_family, protocol_version_from, stored_core_version
from ..peers.sightings import network_of
from .connection import get_db_session, is_database_configured, init_db
from .importer import vuln_id_list
from .repositories import NodeRepository, ScanRepository, VulnerabilityRepository
from .models import CVEEntry, Node, Scan

logger = logging.getLogger(__name__)


class DatabaseScannerMixin:
    """
    Mixin that adds database persistence to BitcoinNodeScanner.

    Usage:
        class MyScanner(DatabaseScannerMixin, BitcoinNodeScanner):
            pass

        scanner = MyScanner()
        scanner.run_full_scan()  # Results automatically saved to DB
    """

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._db_enabled = is_database_configured()
        self._current_scan: Optional[Scan] = None
        self._current_scan_id: Optional[int] = None
        self._scan_start_time: Optional[float] = None
        self._cve_matcher = None  # lazy CVEMatcher per scan session

        if self._db_enabled:
            init_db()
            self.log("Database persistence enabled")
        else:
            self.log("Database not configured, using file-only mode")

    def _get_cve_matcher(self, session):
        """Build (and cache for the scan) a CVEMatcher from cve_entries."""
        if self._cve_matcher is not None:
            return self._cve_matcher
        from ..nvd.matcher import CVEMatcher
        entries = list(session.scalars(select(CVEEntry)).all())
        self._cve_matcher = CVEMatcher(entries)
        return self._cve_matcher

    def _save_node_to_db(self, node_data: Dict[str, Any]) -> Optional[Node]:
        """
        Save a single node to the database.

        Args:
            node_data: Node data from parse_node_data()

        Returns:
            The saved Node object, or None if DB not configured
        """
        if not self._db_enabled:
            return None

        with get_db_session() as session:
            if session is None:
                return None

            node_repo = NodeRepository(session)

            # Map scanner data to DB model fields
            db_data = self._map_node_data(node_data)

            # Determine risk level
            risk_level = self.analyze_risk_level(node_data)
            db_data["risk_level"] = risk_level
            # `is_vulnerable` reflects whether the NVD-derived CVEMatcher links any
            # CVE to this version, so the dashboard pill stays consistent with
            # `node_vulnerabilities`.
            matcher = self._get_cve_matcher(session)
            expected = matcher.matches_for_node(node_data.get("product"), node_data.get("banner"))
            db_data["is_vulnerable"] = bool(expected)
            db_data["has_exposed_rpc"] = node_has_exposed_rpc(node_data)
            db_data["is_dev_version"] = is_dev_core_version(node_data)

            node = node_repo.upsert(db_data)

            # Associate with current scan (re-fetch to avoid DetachedInstanceError)
            if self._current_scan_id and node:
                scan_repo = ScanRepository(session)
                scan = scan_repo.get_by_id(self._current_scan_id)
                if scan:
                    scan_repo.add_node(scan, node)

            # Sync CVE links based on the current node version
            if node:
                vuln_repo = VulnerabilityRepository(session)
                vuln_repo.sync_node_links(node, expected)

            return node

    @staticmethod
    def _ip_to_int(ip: str) -> int:
        try:
            return struct.unpack("!I", socket.inet_aton(ip))[0]
        except Exception:
            return 0

    def _map_node_data(self, node_data: Dict[str, Any]) -> Dict[str, Any]:
        """Map scanner node data to database model fields."""
        ip = node_data.get("ip")

        # JSON-serialise list fields; None if empty/missing
        hostnames = node_data.get("hostnames") or []
        vulns = vuln_id_list(node_data.get("vulns"))
        cpe = node_data.get("cpe") or []
        tags = node_data.get("tags") or []

        # Enrichment (full host scan) — open_ports_json and tags override
        enrichment = node_data.get("enrichment") or {}
        all_services = enrichment.get("all_services") or []
        enrichment_tags = enrichment.get("tags") or tags  # prefer enrichment tags if present
        enrichment_os = enrichment.get("os") or node_data.get("os") or None

        mapped = {
            "ip": ip,
            "ip_numeric": self._ip_to_int(ip) if ip else None,
            "network": network_of(str(ip)) if ip else None,
            "port": node_data.get("port", 8333),
            "is_example": is_example_ip(ip),
            "country_code": node_data.get("country_code"),
            "country_name": node_data.get("country"),
            "city": node_data.get("city"),
            "subdivision": node_data.get("subdivision"),
            "latitude": node_data.get("latitude"),
            "longitude": node_data.get("longitude"),
            "asn": node_data.get("asn"),
            "asn_name": node_data.get("organization"),
            "geo_country_code": node_data.get("geo_country_code"),
            "geo_country_name": node_data.get("geo_country_name"),
            # Core version only from the P2P user-agent; Shodan's `version`
            # is the protocol version for Bitcoin nodes (#127).
            "version": stored_core_version(node_data.get("product"), node_data.get("banner")),
            # Filled only when empty: the repository upsert never overwrites
            # a stored (handshake) protocol version.
            "protocol_version": protocol_version_from(node_data.get("version")),
            "user_agent": node_data.get("product"),
            "client": client_family(node_data.get("product"), node_data.get("banner")),
            "banner": node_data.get("banner"),
            # Enrichment fields
            "hostname": hostnames[0] if hostnames else None,
            "os_info": enrichment_os or None,
            "isp": node_data.get("isp") or None,
            "org": node_data.get("organization") or None,
            "vulns_json": json.dumps(vulns) if vulns else None,
            "cpe_json": json.dumps(cpe) if cpe else None,
            "tags_json": json.dumps(enrichment_tags) if enrichment_tags else None,
            "open_ports_json": json.dumps(all_services) if all_services else None,
        }
        # Scanner results carry "" when Shodan has no product/banner. With no
        # identity evidence at all, leave the stored user-agent, banner, version
        # and implementation alone, so they keep agreeing with each other in
        # snapshots and db-reclassify (#132, CodeRabbit #133).
        if not (mapped["user_agent"] or mapped["banner"]):
            for key in ("user_agent", "banner", "version", "client"):
                del mapped[key]
        return mapped

    def _start_scan_session(self, queries: List[str]) -> Optional[Scan]:
        """
        Create a new scan session in the database.

        Args:
            queries: List of queries being executed

        Returns:
            The created Scan object, or None if DB not configured
        """
        if not self._db_enabled:
            return None

        self._scan_start_time = time.time()

        with get_db_session() as session:
            if session is None:
                return None

            scan_repo = ScanRepository(session)
            self._current_scan = scan_repo.create(
                queries_executed=queries,
                status="running"
            )
            # Flush to get the ID before session closes
            session.flush()
            self._current_scan_id = self._current_scan.id
            self.log(f"Database scan session created: ID={self._current_scan_id}")

            # Refresh the NVD catalog if stale (24h TTL). Without this hook the
            # cache only gets touched when someone hits /api/v1/vulnerabilities,
            # so a long-running deployment can drift months out of date and the
            # CVE pill stops reflecting reality. NVD outages must not block the
            # scan — log and continue.
            try:
                from ..nvd.service import NVDService
                NVDService(session).get_vulnerabilities(allow_refresh=True)
            except Exception as exc:
                self.log(f"NVD catalog refresh skipped: {exc}", level="WARNING")

            return self._current_scan

    def _complete_scan_session(self, stats: Dict[str, Any]) -> None:
        """
        Mark the scan session as completed and save statistics.

        Args:
            stats: Statistics dictionary from generate_statistics()
        """
        if not self._db_enabled or self._current_scan_id is None:
            return

        duration = None
        if self._scan_start_time:
            duration = time.time() - self._scan_start_time

        with get_db_session() as session:
            if session is None:
                return

            scan_repo = ScanRepository(session)

            # Fetch fresh scan object in this session
            scan = scan_repo.get_by_id(self._current_scan_id)
            if scan:
                scan_repo.complete(
                    scan,
                    total_nodes=stats.get("total_results", 0),
                    critical_nodes=stats.get("risk_distribution", {}).get("CRITICAL", 0),
                    high_risk_nodes=stats.get("risk_distribution", {}).get("HIGH", 0),
                    vulnerable_nodes=stats.get("vulnerable_nodes", 0),
                    credits_used=getattr(self, "credit_usage", {}).get("query_credits_used", 0),
                    duration_seconds=duration,
                )
                self.log(f"Database scan session completed: ID={scan.id}")

        self._current_scan = None
        self._current_scan_id = None
        self._scan_start_time = None
        self._cve_matcher = None

    def _save_nodes_bulk(self, nodes_data: List[Dict[str, Any]]) -> int:
        """
        Save multiple nodes to the database efficiently.

        Args:
            nodes_data: List of node data dictionaries

        Returns:
            Number of nodes saved
        """
        if not self._db_enabled:
            return 0

        with get_db_session() as session:
            if session is None:
                return 0

            node_repo = NodeRepository(session)

            # Build the matcher once; reused both for `is_vulnerable` derivation
            # and for syncing the per-node CVE links below.
            matcher = self._get_cve_matcher(session)

            # Map all node data
            db_nodes = []
            for node_data in nodes_data:
                db_data = self._map_node_data(node_data)
                db_data["risk_level"] = self.analyze_risk_level(node_data)
                db_data["is_vulnerable"] = bool(
                    matcher.matches_for_node(node_data.get("product"), node_data.get("banner"))
                )
                db_data["has_exposed_rpc"] = node_has_exposed_rpc(node_data)
                db_data["is_dev_version"] = is_dev_core_version(node_data)
                db_nodes.append(db_data)

            count = node_repo.bulk_upsert(db_nodes)
            self.log(f"Saved {count} nodes to database")

            # Sync CVE links for each persisted node
            vuln_repo = VulnerabilityRepository(session)
            scan_repo = ScanRepository(session) if self._current_scan_id else None
            scan = scan_repo.get_by_id(self._current_scan_id) if scan_repo else None

            for db_data in db_nodes:
                ip = db_data.get("ip")
                port = db_data.get("port", 8333)
                if not ip:
                    continue
                node = node_repo.find_by_ip_port(ip, port)
                if not node:
                    continue
                if scan:
                    scan_repo.add_node(scan, node)
                expected = matcher.matches_for_node(node.user_agent, node.banner)
                vuln_repo.sync_node_links(node, expected)

            return count


class DatabaseEnabledScanner(DatabaseScannerMixin):
    """
    A wrapper that adds database capabilities to any scanner.

    This class can wrap either BitcoinNodeScanner or OptimizedBitcoinScanner.
    """

    def __init__(self, scanner_class, *args, **kwargs):
        """
        Initialize with a specific scanner class.

        Args:
            scanner_class: The scanner class to wrap (BitcoinNodeScanner or OptimizedBitcoinScanner)
            *args, **kwargs: Arguments passed to the scanner class
        """
        # Store scanner class for reference
        self._scanner_class = scanner_class

        # Create mixin-enabled scanner dynamically
        class _DBScanner(DatabaseScannerMixin, scanner_class):
            pass

        self._scanner = _DBScanner(*args, **kwargs)

    def __getattr__(self, name):
        """Delegate attribute access to the wrapped scanner."""
        return getattr(self._scanner, name)

    def run_full_scan(self, *args, **kwargs):
        """Run full scan with database persistence."""
        # Start scan session
        self._scanner._start_scan_session(self._scanner.__class__.__bases__[1].QUERIES if hasattr(self._scanner.__class__.__bases__[1], 'QUERIES') else [])

        try:
            # Run the original scan
            result = self._scanner.run_full_scan(*args, **kwargs)

            # Save results to database
            if self._scanner.results:
                self._scanner._save_nodes_bulk(self._scanner.results)

            # Complete scan session with statistics
            stats = self._scanner.generate_statistics()
            self._scanner._complete_scan_session(stats)

            return result
        except Exception as e:
            # Mark scan as failed
            if self._scanner._current_scan:
                with get_db_session() as session:
                    if session:
                        scan_repo = ScanRepository(session)
                        scan = scan_repo.get_by_id(self._scanner._current_scan.id)
                        if scan:
                            scan_repo.fail(scan, str(e))
            raise

    def run_optimized_scan(self, *args, **kwargs):
        """Run optimized scan with database persistence."""
        from ..scanner import OptimizedConfig

        # Start scan session
        self._scanner._start_scan_session(OptimizedConfig.QUERIES_OPTIMIZED)

        try:
            # Run the original scan
            result = self._scanner.run_optimized_scan(*args, **kwargs)

            # Save results to database
            if self._scanner.results:
                self._scanner._save_nodes_bulk(self._scanner.results)

            # Complete scan session with statistics
            stats = self._scanner.generate_statistics()
            self._scanner._complete_scan_session(stats)

            return result
        except Exception as e:
            # Mark scan as failed
            if self._scanner._current_scan:
                with get_db_session() as session:
                    if session:
                        scan_repo = ScanRepository(session)
                        scan = scan_repo.get_by_id(self._scanner._current_scan.id)
                        if scan:
                            scan_repo.fail(scan, str(e))
            raise


def create_db_scanner(use_optimized: bool = False, **kwargs):
    """
    Factory function to create a database-enabled scanner.

    Args:
        use_optimized: Use OptimizedBitcoinScanner instead of BitcoinNodeScanner
        **kwargs: Arguments passed to the scanner

    Returns:
        DatabaseEnabledScanner instance
    """
    from ..scanner import BitcoinNodeScanner, OptimizedBitcoinScanner

    scanner_class = OptimizedBitcoinScanner if use_optimized else BitcoinNodeScanner
    return DatabaseEnabledScanner(scanner_class, **kwargs)
