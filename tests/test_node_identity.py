"""Core-family detection and RPC-exposure evidence (fix-data-quality-cve-critical)."""
import pytest

from src.node_identity import (
    EVIDENCE_OTHER_SERVICE,
    EVIDENCE_P2P,
    EVIDENCE_UNVERIFIED,
    EVIDENCE_VERIFIED,
    core_version,
    effective_user_agent,
    has_exposed_rpc,
    is_core_family,
    rpc_evidence,
)

JSONRPC_401 = (
    "HTTP/1.1 401 Unauthorized\r\n"
    'WWW-Authenticate: Basic realm="jsonrpc"\r\n'
    "Date: Wed, 03 Dec 2026 10:00:00 GMT\r\n"
    "Content-Length: 0"
)


@pytest.mark.parametrize(
    "ua,expected",
    [
        ("/Satoshi:30.2.0/", "30.2.0"),
        ("/Satoshi:29.3.0/Knots:20260210/", "29.3.0"),
        ("/Satoshi:29.1.knots20250903/", "29.1"),
        ("/Satoshi:28.1.knots20250305/", "28.1"),
        ("/Satoshi:28.1.0/Knots:20250305/", "28.1.0"),
        ("/Satoshi:28.1.0(FutureBit-Apollo-Node)/", "28.1.0"),
        ("/Satoshi:0.21.0/", "0.21.0"),
        ("/Satoshi:25.0/", "25.0"),
        ("/Satoshi:dev-build/", None),
        ("", None),
        (None, None),
        ("SimpleHTTPServer", None),
        ("OpenSSH", None),
        ("Plex Media Server", None),
        ("/btcwire:0.5.0/btcd:0.24.0/", None),
        ("foo /Satoshi:30.0.0/", None),
    ],
)
def test_core_version(ua, expected):
    assert core_version(ua) == expected
    assert is_core_family(ua) is (expected is not None)


def test_core_version_falls_back_to_banner_user_agent():
    banner = "Bitcoin:\n  User-Agent: /Satoshi:25.1.0/\n  Version: 70016\n  Lastblock: 952958"
    assert effective_user_agent("", banner) == "/Satoshi:25.1.0/"
    assert core_version(None, banner) == "25.1.0"


def test_stored_user_agent_wins_over_banner():
    banner = "Bitcoin:\n  User-Agent: /Satoshi:25.1.0/\n"
    assert core_version("OpenSSH", banner) is None


@pytest.mark.parametrize("port", [8332, 18443, 9999])
def test_jsonrpc_signature_is_verified_on_any_port(port):
    assert rpc_evidence(port, JSONRPC_401, None) == EVIDENCE_VERIFIED
    assert has_exposed_rpc(port, JSONRPC_401, None) is True


def test_jsonrpc_signature_is_case_insensitive():
    assert rpc_evidence(8332, 'www-authenticate: Basic REALM="JSONRPC"', None) == EVIDENCE_VERIFIED


@pytest.mark.parametrize(
    "ua,banner",
    [
        ("OpenSSH", "SSH-2.0-OpenSSH_7.4"),
        ("VNC", "RFB 003.008\n"),
        ("nginx", "HTTP/1.1 400 Bad Request\r\nServer: nginx"),
        ("", "\\x16\\x03\\x01\\x00"),
        ("Socks4A", "\\x00[\\x00\\x00"),
        ("SimpleHTTPServer", "HTTP/1.0 200 OK\r\nServer: SimpleHTTP/0.6 Python/2.7"),
    ],
)
def test_other_services_on_8332(ua, banner):
    assert rpc_evidence(8332, banner, ua) == EVIDENCE_OTHER_SERVICE
    assert has_exposed_rpc(8332, banner, ua) is False


@pytest.mark.parametrize("banner", ["", None, "   "])
def test_empty_banner_on_8332_is_unverified(banner):
    assert rpc_evidence(8332, banner, None) == EVIDENCE_UNVERIFIED
    assert has_exposed_rpc(8332, banner, None) is False


def test_satoshi_user_agent_on_8332_is_p2p():
    assert rpc_evidence(8332, "", "/Satoshi:27.0.0/") == EVIDENCE_P2P
    assert has_exposed_rpc(8332, "", "/Satoshi:27.0.0/") is False


def test_off_rpc_port_without_signature_has_no_evidence():
    assert rpc_evidence(8333, "", "/Satoshi:30.0.0/") is None
    assert rpc_evidence(8333, "SSH-2.0-OpenSSH_7.4", "OpenSSH") is None


def test_protocol_version_from():
    from src.node_identity import protocol_version_from
    assert protocol_version_from("70016") == 70016
    assert protocol_version_from(70015) == 70015
    assert protocol_version_from("0.6") is None
    assert protocol_version_from("") is None
    assert protocol_version_from(None) is None
    assert protocol_version_from("/Satoshi:27.0.0/") is None
    assert protocol_version_from(True) is None


def test_stored_core_version_falls_back_to_banner():
    from src.node_identity import stored_core_version
    banner = "Bitcoin:\n  User-Agent: /Satoshi:27.0.0/\n  Version: 70016\n"
    assert stored_core_version("Bitcoin Core", banner) == "27.0.0"
    assert stored_core_version(None, banner) == "27.0.0"
    assert stored_core_version("/Satoshi:28.1.0/", banner) == "28.1.0"  # stored UA wins
    assert stored_core_version("OpenSSH", "SSH-2.0-OpenSSH_7.4") is None


def test_stored_core_version_real_non_core_ua_wins_over_stale_banner():
    """CodeRabbit #130: a P2P user-agent is identity; a stale Core banner
    must not turn a bcoin node into Core."""
    from src.node_identity import stored_core_version
    banner = "Bitcoin:\n  User-Agent: /Satoshi:27.0.0/\n"
    assert stored_core_version("/bcoin:2.2.0/", banner) is None
    assert stored_core_version("  /Satoshi:28.1.0/ ", banner) == "28.1.0"
    assert stored_core_version("", banner) == "27.0.0"


def test_client_family():
    """#132: implementation from the P2P user-agent (stored UA wins; banner fallback)."""
    from src.node_identity import client_family
    assert client_family("/Satoshi:30.2.0/") == "core"
    assert client_family("/Satoshi:28.1.0(FutureBit-Apollo-Node)/") == "core"
    assert client_family("/Satoshi:29.3.0/Knots:20260210/") == "knots"
    assert client_family("/Satoshi:29.1.knots20250903/") == "knots"
    assert client_family("/btcwire:0.5.0/btcd:0.24.2/") == "btcd"
    assert client_family("/bcoin:2.2.0/") == "bcoin"
    assert client_family("/libbitcoin:3.8.0/") == "other"
    assert client_family(None) is None
    assert client_family("") is None
    banner = "Bitcoin:\n  User-Agent: /Satoshi:28.1.0/Knots:20250305/\n"
    assert client_family(None, banner) == "knots"
    assert client_family("Bitcoin Core", banner) == "knots"   # label, not a UA
    assert client_family("/bcoin:2.2.0/", banner) == "bcoin"  # real UA wins
