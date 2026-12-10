"""Tests for the scanner's --ips host-lookup flow (Shodan mocked)."""
from unittest.mock import MagicMock

import pytest
import shodan

from src.scanner import BitcoinNodeScanner, Config


@pytest.fixture
def scanner(tmp_path, monkeypatch):
    """A scanner with output dirs in tmp and the Shodan client mocked out."""
    for attr, sub in [
        ("OUTPUT_DIR", ""), ("RAW_DATA_DIR", "raw"),
        ("REPORTS_DIR", "reports"), ("LOGS_DIR", "logs"),
    ]:
        monkeypatch.setattr(Config, attr, str(tmp_path / sub))
    s = BitcoinNodeScanner(api_key="test-key")
    s.api = MagicMock()
    return s


def _bitcoin_banner(ip, port, version="25.0"):
    return {
        "ip_str": ip, "port": port, "transport": "tcp",
        "product": "Bitcoin", "version": version,
        "data": f"/Satoshi:{version}/",
        "location": {"country_name": "United States", "country_code": "US", "city": "NY"},
    }


# IP → Shodan host-lookup response (or sentinel for not-found).
HOSTS = {
    # found: a Bitcoin service on 8333; banner omits asn → host-root fallback
    "1.1.1.1": {"data": [_bitcoin_banner("1.1.1.1", 8333)], "asn": "AS1", "org": "OrgA"},
    # found via caller-supplied non-default port 9333
    "4.4.4.4": {"data": [_bitcoin_banner("4.4.4.4", 9333, "24.0")]},
    # found: Bitcoin 8333 + unrelated 22 → only 8333 kept
    "5.5.5.5": {
        "data": [_bitcoin_banner("5.5.5.5", 8333), {"ip_str": "5.5.5.5", "port": 22, "product": "OpenSSH"}],
        "vulns": ["CVE-2099-0001"],
        "os": "Linux",
        "tags": ["ssh"],
    },
    # in Shodan but no Bitcoin-relevant service
    "3.3.3.3": {"data": [{"ip_str": "3.3.3.3", "port": 80, "product": "nginx"}]},
}


def _host_side_effect(ip):
    if ip == "2.2.2.2":
        raise shodan.APIError("No information available for that IP.")
    return HOSTS[ip]


def _write(tmp_path, lines):
    p = tmp_path / "peers.txt"
    p.write_text("\n".join(lines) + "\n")
    return str(p)


class TestScanFromIpList:
    def test_counts_and_records(self, scanner, tmp_path):
        scanner.api.host.side_effect = _host_side_effect
        path = _write(tmp_path, [
            "1.1.1.1:8333", "2.2.2.2:8333", "3.3.3.3:8333",
            "4.4.4.4:9333", "5.5.5.5:8333",
        ])
        summary = scanner.scan_from_ip_list(path, rate=0)

        assert summary["lookups"] == 5
        assert summary["found"] == 3        # 1.1.1.1, 4.4.4.4, 5.5.5.5
        assert summary["not_found"] == 1    # 2.2.2.2
        assert summary["no_service"] == 1   # 3.3.3.3
        assert len(scanner.results) == 3    # one Bitcoin record each

    def test_non_bitcoin_ports_excluded(self, scanner, tmp_path):
        scanner.api.host.side_effect = _host_side_effect
        path = _write(tmp_path, ["5.5.5.5:8333"])
        scanner.scan_from_ip_list(path, rate=0)
        ports = [n["port"] for n in scanner.results]
        assert ports == [8333]              # the :22 OpenSSH banner is dropped

    def test_host_enrichment_attached(self, scanner, tmp_path):
        """The host object is already paid for: every service and the
        host-level vulns ride along as enrichment for db-import to persist."""
        scanner.api.host.side_effect = _host_side_effect
        path = _write(tmp_path, ["5.5.5.5:8333"])
        scanner.scan_from_ip_list(path, rate=0)
        node = scanner.results[0]
        enr = node["enrichment"]
        assert enr["all_ports"] == [8333, 22]     # non-Bitcoin services kept here
        assert [s["port"] for s in enr["all_services"]] == [8333, 22]
        assert enr["vulns"] == ["CVE-2099-0001"]
        assert enr["os"] == "Linux"

    def test_caller_supplied_port_honored(self, scanner, tmp_path):
        scanner.api.host.side_effect = _host_side_effect
        path = _write(tmp_path, ["4.4.4.4:9333"])  # 9333 not in default set
        scanner.scan_from_ip_list(path, rate=0)
        assert [n["port"] for n in scanner.results] == [9333]

    def test_host_root_field_fallback(self, scanner, tmp_path):
        scanner.api.host.side_effect = _host_side_effect
        path = _write(tmp_path, ["1.1.1.1:8333"])
        scanner.scan_from_ip_list(path, rate=0)
        assert scanner.results[0]["asn"] == "AS1"   # filled from host root

    def test_not_found_skipped_and_no_scan_called(self, scanner, tmp_path):
        scanner.api.host.side_effect = _host_side_effect
        path = _write(tmp_path, ["2.2.2.2:8333"])
        summary = scanner.scan_from_ip_list(path, rate=0)
        assert summary["not_found"] == 1
        assert scanner.results == []
        scanner.api.scan.assert_not_called()    # never on-demand scans

    def test_max_ips_cap_stops_run(self, scanner, tmp_path):
        scanner.api.host.side_effect = _host_side_effect
        path = _write(tmp_path, ["1.1.1.1:8333", "4.4.4.4:9333", "5.5.5.5:8333"])
        summary = scanner.scan_from_ip_list(path, max_ips=2, rate=0)
        assert summary["lookups"] == 2
        assert scanner.api.host.call_count == 2

    def test_rejects_negative_rate_and_max_ips(self, scanner, tmp_path):
        path = _write(tmp_path, ["1.1.1.1:8333"])
        with pytest.raises(ValueError):
            scanner.scan_from_ip_list(path, rate=-1)
        with pytest.raises(ValueError):
            scanner.scan_from_ip_list(path, max_ips=-5)
        scanner.api.host.assert_not_called()  # failed fast, before any lookup


class TestIpListReviewFixes:
    def test_records_carry_source_tag(self, scanner, tmp_path):
        scanner.api.host.side_effect = _host_side_effect
        path = _write(tmp_path, ["1.1.1.1:8333"])
        scanner.scan_from_ip_list(path, rate=0, source_tag="peer-observer")
        assert scanner.results[0]["source_tag"] == "peer-observer"
        assert scanner.results[0]["query"] == "ip-list:peers.txt"

    def test_default_source_tag_is_neutral(self, scanner, tmp_path):
        scanner.api.host.side_effect = _host_side_effect
        scanner.scan_from_ip_list(_write(tmp_path, ["1.1.1.1"]), rate=0)
        assert scanner.results[0]["source_tag"] == "ip-list"

    @pytest.mark.parametrize("tag", ["Peer", "", "a b", "x" * 41, "-lead"])
    def test_invalid_source_tag_rejected(self, scanner, tmp_path, tag):
        with pytest.raises(ValueError):
            scanner.scan_from_ip_list(_write(tmp_path, ["1.1.1.1"]), rate=0, source_tag=tag)

    def test_empty_run_still_writes_json_dump(self, scanner, tmp_path):
        import json
        import os
        scanner.api.host.side_effect = _host_side_effect
        scanner.api.info.return_value = {"query_credits": 1, "scan_credits": 1, "plan": "dev"}
        scanner.run_ip_list_scan(_write(tmp_path, ["2.2.2.2", "3.3.3.3"]), rate=0)
        dumps = [f for f in os.listdir(Config.RAW_DATA_DIR) if f.endswith(".json")]
        assert len(dumps) == 1
        with open(os.path.join(Config.RAW_DATA_DIR, dumps[0])) as f:
            dump = json.load(f)
        # --ips dumps are an envelope: no matches, but both lookups (a miss and
        # a host without a Bitcoin service) are listed for shodan_checked_at.
        assert dump["nodes"] == []
        assert sorted(x["ip"] for x in dump["lookups"]) == ["2.2.2.2", "3.3.3.3"]


def test_quick_mode_honors_no_enrich(monkeypatch):
    import sys
    import src.scanner as scanner_mod
    calls = {}

    class FakeScanner:
        def __init__(self, **kw):
            pass

        def run_optimized_scan(self, **kw):
            calls.update(kw)

    monkeypatch.setattr(scanner_mod, "OptimizedBitcoinScanner", FakeScanner)
    monkeypatch.setattr(sys, "argv", ["scanner", "--quick", "--no-enrich"])
    scanner_mod.main()
    assert calls["enrich"] is False
    assert calls["max_enrichments"] == 50


class TestIpListRobustness:
    """Issue #105: bounded requests, deadline, clean stop, visible progress."""

    def test_request_timeout_is_applied_by_default(self):
        import requests
        from types import SimpleNamespace
        from src.scanner import apply_request_timeout

        session = requests.Session()
        seen = {}

        def fake_request(method, url, **kwargs):
            seen.update(kwargs)
            return "resp"
        session.request = fake_request
        api = SimpleNamespace(_session=session)
        apply_request_timeout(api, 7)
        assert session.get("https://api.shodan.io/x") == "resp"
        assert seen["timeout"] == 7
        session.get("https://api.shodan.io/x", timeout=3)
        assert seen["timeout"] == 3  # an explicit timeout wins

    def test_real_client_gets_a_timeout(self, monkeypatch):
        """BitcoinNodeScanner's own shodan client sends the default timeout."""
        import requests
        from src.scanner import DEFAULT_SHODAN_TIMEOUT
        from src.scanner import BitcoinNodeScanner as S
        monkeypatch.delenv("SHODAN_TIMEOUT", raising=False)
        seen = {}
        # Patch the class before the scanner wraps its session's bound method.
        monkeypatch.setattr(requests.Session, "request",
                            lambda self, method, url, **kw: seen.update(kw) or "resp")
        s = S(api_key="test-key")
        assert s.api._session.get("https://api.shodan.io/x") == "resp"
        assert seen["timeout"] == DEFAULT_SHODAN_TIMEOUT

    def test_timeout_env(self, monkeypatch):
        from src.scanner import DEFAULT_SHODAN_TIMEOUT, shodan_timeout_from_env
        monkeypatch.setenv("SHODAN_TIMEOUT", "5")
        assert shodan_timeout_from_env() == 5
        for bad in ("", "x", "0", "-3"):
            monkeypatch.setenv("SHODAN_TIMEOUT", bad)
            assert shodan_timeout_from_env() == DEFAULT_SHODAN_TIMEOUT

    def test_deadline_stops_and_reports(self, scanner, tmp_path, monkeypatch):
        import src.scanner as mod
        clock = iter(range(0, 10_000, 6))
        monkeypatch.setattr(mod.time, "time", lambda: next(clock))
        scanner.api.host.side_effect = _host_side_effect
        path = _write(tmp_path, ["1.1.1.1:8333", "3.3.3.3:8333", "5.5.5.5:8333"])
        summary = scanner.scan_from_ip_list(path, rate=0, deadline_sec=10)
        assert summary["stopped"] == "deadline"
        assert summary["lookups"] == 1
        assert summary["left"] == 2
        assert len(scanner.ip_lookups) == 1  # what was done is still recorded

    def test_stop_request_stops_cleanly(self, scanner, tmp_path):
        calls = []

        def host(ip):
            calls.append(ip)
            scanner._stop_requested = True  # as if SIGTERM arrived mid-lookup
            return HOSTS[ip]
        scanner.api.host.side_effect = host
        path = _write(tmp_path, ["1.1.1.1:8333", "3.3.3.3:8333", "5.5.5.5:8333"])
        summary = scanner.scan_from_ip_list(path, rate=0)
        assert calls == ["1.1.1.1"]  # the in-flight lookup finishes, no new ones
        assert summary["stopped"] == "signal"
        assert summary["found"] == 1 and len(scanner.results) == 1

    def test_sigterm_handler_sets_flag_and_is_restored(self, scanner):
        import os
        import signal
        before = signal.getsignal(signal.SIGTERM)
        previous = scanner._install_stop_handler()
        try:
            os.kill(os.getpid(), signal.SIGTERM)
            assert scanner._stop_requested is True
        finally:
            scanner._restore_stop_handler(previous)
        assert signal.getsignal(signal.SIGTERM) == before

    def test_dump_is_saved_while_stop_handler_is_installed(self, scanner, tmp_path, monkeypatch):
        import signal
        before = signal.getsignal(signal.SIGTERM)
        seen = []
        monkeypatch.setattr(scanner, "save_raw_data",
                            lambda: seen.append(signal.getsignal(signal.SIGTERM)))
        scanner.api.host.side_effect = _host_side_effect
        scanner.api.info.return_value = {"query_credits": 1, "scan_credits": 1, "plan": "dev"}
        scanner.run_ip_list_scan(_write(tmp_path, ["2.2.2.2"]), rate=0)
        assert len(seen) == 1 and seen[0] != before  # our handler, not the default
        assert signal.getsignal(signal.SIGTERM) == before  # restored afterwards

    def test_progress_line(self, scanner, tmp_path, monkeypatch):
        import src.scanner as mod
        monkeypatch.setattr(mod, "IP_LIST_PROGRESS_EVERY", 1)
        logged = []
        monkeypatch.setattr(scanner, "log", lambda msg, level="INFO": logged.append(msg))
        scanner.api.host.side_effect = _host_side_effect
        path = _write(tmp_path, ["1.1.1.1:8333", "3.3.3.3:8333", "5.5.5.5:8333"])
        scanner.scan_from_ip_list(path, rate=0)
        progress = [m for m in logged if m.startswith("IP-list progress")]
        assert progress and "s/IP" in progress[-1]

    def test_invalid_deadline(self, scanner, tmp_path):
        path = _write(tmp_path, ["1.1.1.1:8333"])
        with pytest.raises(ValueError):
            scanner.scan_from_ip_list(path, rate=0, deadline_sec=0)
