"""Unit tests for the nostr.watch API v2 relay-list fetcher. All HTTP access
is mocked; the fixture records the real v2 response shape so contract drift
fails loudly."""
import json
import urllib.error
from pathlib import Path
from unittest.mock import patch

import pytest

from src.nostr import fetch_relays

FIXTURE = Path(__file__).parent / "fixtures" / "nostr_watch_online.json"


class _Resp:
    def __init__(self, body: bytes, status: int = 200):
        self._body = body
        self.status = status

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def read(self, n: int = -1) -> bytes:
        return self._body[:n]


def _patch_urlopen(body: bytes, status: int = 200):
    return patch("urllib.request.urlopen", return_value=_Resp(body, status))


class TestFetchOnlineRelays:
    def test_success_with_contract_fixture(self):
        body = FIXTURE.read_bytes()
        with _patch_urlopen(body):
            relays = fetch_relays.fetch_online_relays()
        expected = sorted(set(json.loads(body)["relays"]))
        assert relays == expected

    def test_dedup_and_sort(self):
        body = json.dumps({"relays": ["wss://b.example", "wss://a.example", "wss://b.example"]}).encode()
        with _patch_urlopen(body):
            relays = fetch_relays.fetch_online_relays()
        assert relays == ["wss://a.example", "wss://b.example"]

    def test_non_wss_urls_accepted(self):
        body = json.dumps({"relays": ["ws://plain.example", "wss://tls.example"]}).encode()
        with _patch_urlopen(body):
            relays = fetch_relays.fetch_online_relays()
        assert relays == ["ws://plain.example", "wss://tls.example"]

    @pytest.mark.parametrize("status", [402, 429, 502])
    def test_http_error_statuses(self, status):
        err = urllib.error.HTTPError("u", status, "x", {}, None)
        with patch("urllib.request.urlopen", side_effect=err):
            with pytest.raises(fetch_relays.FetchError):
                fetch_relays.fetch_online_relays()

    def test_network_error(self):
        with patch("urllib.request.urlopen", side_effect=urllib.error.URLError("boom")):
            with pytest.raises(fetch_relays.FetchError):
                fetch_relays.fetch_online_relays()

    def test_non_https_url_refused(self):
        with patch("urllib.request.urlopen", side_effect=AssertionError("must not open")):
            with pytest.raises(fetch_relays.FetchError, match="https"):
                fetch_relays.fetch_online_relays(url="file:///etc/passwd")

    def test_non_200_2xx_rejected(self):
        body = json.dumps({"relays": ["wss://a.example"]}).encode()
        with _patch_urlopen(body, status=206):
            with pytest.raises(fetch_relays.FetchError, match="HTTP 206"):
                fetch_relays.fetch_online_relays()

    def test_oversized_response(self):
        body = b"x" * 101
        with _patch_urlopen(body):
            with pytest.raises(fetch_relays.FetchError, match="exceeds"):
                fetch_relays.fetch_online_relays(max_bytes=100)

    def test_invalid_json(self):
        with _patch_urlopen(b"not json"):
            with pytest.raises(fetch_relays.FetchError):
                fetch_relays.fetch_online_relays()

    @pytest.mark.parametrize("payload", [
        [],
        {},
        {"relays": []},
        {"relays": "wss://a.example"},
        {"relays": ["wss://a.example", 42]},
        {"relays": ["wss://a.example", "  "]},
    ])
    def test_invalid_payload_shapes(self, payload):
        with _patch_urlopen(json.dumps(payload).encode()):
            with pytest.raises(fetch_relays.FetchError):
                fetch_relays.fetch_online_relays()


class TestWriteRelayList:
    def test_writes_one_url_per_line(self, tmp_path, monkeypatch):
        monkeypatch.setenv("INPUT_DIR", str(tmp_path))
        target = str(tmp_path / "relays.txt")
        fetch_relays.write_relay_list(["wss://b.example", "wss://a.example"], target)
        assert (tmp_path / "relays.txt").read_text() == "wss://b.example\nwss://a.example\n"

    def test_previous_list_byte_identical_after_failure(self, tmp_path, monkeypatch):
        monkeypatch.setenv("INPUT_DIR", str(tmp_path))
        target = str(tmp_path / "relays.txt")
        (tmp_path / "relays.txt").write_text("wss://old.example\n")
        before = (tmp_path / "relays.txt").read_bytes()

        def _boom(*a, **k):
            raise RuntimeError("interrupted mid-write")

        with patch("pathlib.Path.write_text", side_effect=_boom):
            with pytest.raises(RuntimeError):
                fetch_relays.write_relay_list(["wss://new.example"], target)
        assert (tmp_path / "relays.txt").read_bytes() == before
        assert not (tmp_path / "relays.txt.tmp").exists()
