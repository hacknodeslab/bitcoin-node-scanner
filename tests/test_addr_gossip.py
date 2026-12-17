"""Tests for openspec addr-gossip-export.

Covers the node01 tool parser/aggregator (tools/addr-gossip/addr_gossip_tool.py)
and the CT side (src/peers/addr_gossip.py, repository and fleets endpoint).
"""
import gzip
import json
import os
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools" / "addr-gossip"))
import addr_gossip_tool as tool  # noqa: E402

from src.db.models import AddrGossipObservation, Base  # noqa: E402
from src.peers import addr_gossip  # noqa: E402
from src.db.repositories import addr_gossip_repository as repo  # noqa: E402

os.environ["WEB_API_KEY"] = "integration-test-key"
os.environ["DATABASE_URL"] = "sqlite://"

_RECENT_DAY_DT = (
    datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(days=1)
).replace(hour=0, minute=0, second=0, microsecond=0)
DAY = _RECENT_DAY_DT.strftime("%Y-%m-%d")
NEXT_DAY = (_RECENT_DAY_DT + timedelta(days=1)).strftime("%Y-%m-%d")
TS1 = f"{DAY}T04:00:00Z"
TS2 = f"{DAY}T05:00:00Z"

# Real `logger --messages` output (simple_logger prefix + MessageEvent Display
# in peer-observer shared/src/protobuf/ebpf_extractor/message.rs).
LOGGER_LINE = (
    "2026-12-15T10:00:00.432Z INFO  [logger] message: inbound from id=10162242 "
    "addr=203.0.113.5:8333 (conn_type=outbound-full-relay): "
    "AddrV2([Address(timestamp=1750941674, address=IPv4(198.51.100.7), port=58333, services=3081), "
    "Address(timestamp=1750941953, address=IPv6(2001:db8::1), port=8333, services=1032)])"
)
LOGGER_OUTBOUND = (
    "2026-12-15T10:00:00.364Z INFO  [logger] message: outbound to id=11937171 "
    "addr=[2001:db8::2]:8333 (conn_type=inbound): "
    "AddrV2([Address(timestamp=1750941674, address=IPv4(198.51.100.9), port=8333, services=3077)])"
)
ONION = "abcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcd.onion"
I2P = "abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrst.b32.i2p"
LOGGER_ONION = (
    "2026-12-15T10:00:00.432Z INFO  [logger] message: inbound from id=10162242 "
    "addr=203.0.113.5:8333 (conn_type=outbound-full-relay): "
    f"AddrV2([Address(timestamp=1750941674, address=TorV3({ONION}), port=8333, services=3081), "
    f"Address(timestamp=1750941674, address=I2p({I2P}), port=0, services=3081)])"
)
LOGGER_OTHER = (
    "2026-12-15T10:00:00.364Z INFO  [logger] message: outbound to id=11937171 "
    "addr=203.0.113.5:8333 (conn_type=inbound): verack"
)
LOGGER_LEGACY = (
    "2025-06-26T12:52:08.432Z INFO  [logger] <-- from id=10162242 (conn_type=1): "
    "AddrV2([Address(timestamp=1750941674, address=IPv4(198.51.100.7), port=58333, services=3081)])"
)


def test_parse_logger_line_inbound_addrv2():
    parsed = tool.parse_logger_line(LOGGER_LINE)
    assert parsed is not None
    peer, records = parsed
    assert peer == "10162242"
    assert records[0]["address"] == "198.51.100.7"
    assert records[0]["port"] == 58333
    assert records[0]["services"] == "3081"
    assert records[1]["address"] == "2001:db8::1"
    assert records[1]["services"] == "1032"


def test_parse_logger_line_drops_outbound_and_non_addr():
    assert tool.parse_logger_line(LOGGER_OUTBOUND) is None
    assert tool.parse_logger_line(LOGGER_OTHER) is None


def test_parse_logger_line_maps_overlay_without_doubling_suffix():
    """peer-observer already prints `.onion` / `.b32.i2p`: keep them as-is."""
    parsed = tool.parse_logger_line(LOGGER_ONION)
    assert parsed is not None
    _, records = parsed
    assert records[0]["address"] == ONION
    assert records[1]["address"] == I2P


def test_map_address_adds_missing_suffix():
    assert tool.map_address("TorV3", "abcd") == "abcd.onion"
    assert tool.map_address("I2p", "abcd") == "abcd.b32.i2p"
    assert tool.map_address("Unknown", "x") is None


def test_parse_logger_line_ignores_made_up_legacy_format():
    """The arrow format never existed in peer-observer; don't match it."""
    assert tool.parse_logger_line(LOGGER_LEGACY) is None


def test_aggregator_rollover_and_counts():
    agg = tool.Aggregator()
    assert agg.rollover(DAY) is None
    peer, records = tool.parse_logger_line(LOGGER_LINE)
    agg.add(peer, records)
    agg.add(peer, records[:1])  # same tuple again
    assert agg.tuples["198.51.100.7|58333|3081"]["count"] == 2
    export = agg.to_records()
    by_addr = {r["address"]: r for r in export}
    assert by_addr["198.51.100.7"]["count"] == 2
    assert by_addr["198.51.100.7"]["relayed_by"] == 1
    # rollover returns the finished day and clears state
    assert agg.rollover(NEXT_DAY) == DAY
    assert agg.tuples == {}


def _rec(address, port=58333, services="3081", first=TS1, last=TS2, count=2):
    return {"address": address, "port": port, "services": services,
            "first_seen": first, "last_seen": last, "count": count, "relayed_by": 1}


@pytest.fixture
def db_session():
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine)()
    yield session
    session.close()
    engine.dispose()


def _obs(session, address, port=58333, services="3081", day=DAY,
         source="peer-observer:node01", last=None):
    last_dt = last or (_RECENT_DAY_DT + timedelta(hours=5))
    first_dt = min(_RECENT_DAY_DT + timedelta(hours=4), last_dt)
    obs = AddrGossipObservation(
        address=address, port=port, services=services, day=day,
        first_seen=first_dt, last_seen=last_dt,
        times_seen=2, source=source,
    )
    session.add(obs)
    session.commit()
    return obs


def test_parse_record_validation():
    good = addr_gossip.parse_record(json.dumps(_rec("198.51.100.1")))
    assert good is not None
    assert good["address"] == "198.51.100.1"
    assert good["first_seen"] < good["last_seen"]
    # rejects
    assert addr_gossip.parse_record("not json") is None
    assert addr_gossip.parse_record(json.dumps({"address": "x", "port": 1})) is None
    bad_port = _rec("198.51.100.2", port=99999)
    assert addr_gossip.parse_record(json.dumps(bad_port)) is None
    inverted = _rec("198.51.100.3", first=TS2, last=TS1)
    assert addr_gossip.parse_record(json.dumps(inverted)) is None


def test_fleet_ports_default_and_env(monkeypatch):
    ports = addr_gossip.fleet_ports()
    assert ports[58333] == "Start9"
    assert ports[9333] == "Umbrel-Knots"
    assert ports[28333] == "unknown"
    monkeypatch.setenv("ADDR_GOSSIP_FLEET_PORTS", "8333=Core,11111")
    ports = addr_gossip.fleet_ports()
    assert ports == {8333: "Core", 11111: "unknown"}


def test_import_records_idempotent_same_file(db_session):
    records = [addr_gossip.parse_record(json.dumps(_rec(f"198.51.100.{i}")))
               for i in range(1, 4)]
    records = [r for r in records if r]
    new1, upd1 = addr_gossip.import_records(db_session, "peer-observer:node01", DAY, records)
    db_session.commit()
    assert (new1, upd1) == (3, 0)
    # re-import the same file: 0 new, rows updated in place
    new2, upd2 = addr_gossip.import_records(db_session, "peer-observer:node01", DAY, records)
    db_session.commit()
    assert (new2, upd2) == (0, 3)
    assert db_session.query(AddrGossipObservation).count() == 3


def test_prune_observations(db_session):
    old = _obs(db_session, "198.51.100.9", last=_RECENT_DAY_DT - timedelta(days=9))
    fresh = _obs(db_session, "198.51.100.10")
    cutoff = _RECENT_DAY_DT - timedelta(days=7)
    pruned = addr_gossip.prune_observations(db_session, cutoff)
    db_session.commit()
    assert pruned == 1
    remaining = {o.address for o in db_session.query(AddrGossipObservation).all()}
    assert "198.51.100.10" in remaining
    assert "198.51.100.9" not in remaining


def test_run_import_from_local_dir(db_session, tmp_path, monkeypatch):
    monkeypatch.setenv("ADDR_GOSSIP_DIR", str(tmp_path))
    monkeypatch.setenv("INPUT_DIR", str(tmp_path.parent))
    # INPUT_DIR must contain the dir; use data subdir for the containment check
    data_dir = tmp_path.parent / "data"
    data_dir.mkdir(exist_ok=True)
    monkeypatch.setenv("ADDR_GOSSIP_DIR", str(data_dir))
    monkeypatch.setenv("INPUT_DIR", str(tmp_path.parent / "data"))
    lines = "\n".join(json.dumps(_rec(f"198.51.100.{i}")) for i in range(1, 6))
    (data_dir / f"{DAY}.jsonl").write_text(lines, encoding="utf-8")
    summary = addr_gossip.run_import(db_session)
    assert summary["new"] == 5
    assert summary["rejected"] == 0
    # second run: same file → 0 new
    summary2 = addr_gossip.run_import(db_session)
    assert summary2["new"] == 0
    assert summary2["updated"] == 5


def test_fleet_metrics_window(db_session):
    cutoff = repo.window_cutoff(7, now=datetime(2026, 12, 10, 12))
    _obs(db_session, "198.51.100.1", last=datetime(2026, 12, 10, 5))
    _obs(db_session, "198.51.100.2", port=39388, last=datetime(2026, 12, 10, 5))
    # same address twice (two days) counts once
    _obs(db_session, "198.51.100.1", day="2026-12-09", last=datetime(2026, 12, 9, 5))
    # out of window
    _obs(db_session, "198.51.100.99", last=datetime(2026, 12, 1, 5))
    fleets = repo.fleet_counts(db_session, cutoff, {58333: "Start9", 39388: "BTCPay"})
    by_port = {f["port"]: f for f in fleets}
    assert by_port[58333]["distinct_addresses"] == 1
    assert by_port[39388]["distinct_addresses"] == 1
    assert by_port[58333]["by_network"] == {"ipv4": 1}
    hist = repo.services_histogram(db_session, cutoff)
    assert hist["3081"] == 2  # two distinct addresses with 3081 in window


@pytest.fixture
def client(db_session):
    from src.web.main import app
    from src.web.routers.nodes import get_db

    def override_get_db():
        yield db_session

    app.dependency_overrides[get_db] = override_get_db
    with TestClient(app) as test_client:
        yield test_client
    app.dependency_overrides.clear()


def test_fleets_endpoint_aggregates_only(client, db_session):
    _obs(db_session, "198.51.100.1")
    _obs(db_session, "abcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefab.onion",
         port=58333)
    response = client.get("/api/v1/addr-gossip/fleets")
    assert response.status_code == 200
    payload = response.json()
    assert payload["window"] == "7d"
    assert "warning" in payload
    fleets = {f["port"]: f for f in payload["fleets"]}
    assert fleets[58333]["label"] == "Start9"
    assert fleets[58333]["distinct_addresses"] == 2
    assert fleets[58333]["by_network"]["onion"] == 1
    assert fleets[28333]["label"] == "unknown"
    # no address string anywhere in the payload
    text = json.dumps(payload)
    assert "198.51.100" not in text
    assert ".onion" not in text


# ---------------------------------------------------------------------------
# Coverage for config/env parsing, _parse_ts variants, and source plumbing
# ---------------------------------------------------------------------------

def test_fleet_ports_rejects_bad_entries(monkeypatch):
    monkeypatch.setenv("ADDR_GOSSIP_FLEET_PORTS",
                       ",8333=Core,not-a-port,70000=TooHigh,0,11111,")
    ports = addr_gossip.fleet_ports()
    assert ports == {8333: "Core", 11111: "unknown"}


def test_retention_and_window_days_env(monkeypatch):
    for name in ("ADDR_GOSSIP_RETENTION_DAYS", "ADDR_GOSSIP_WINDOW_DAYS"):
        for bad in ("abc", "0", "-3"):
            monkeypatch.setenv(name, bad)
            assert addr_gossip._days(name, 7) == 7
    monkeypatch.setenv("ADDR_GOSSIP_RETENTION_DAYS", "14")
    assert addr_gossip.retention_days() == 14
    monkeypatch.setenv("ADDR_GOSSIP_WINDOW_DAYS", "3")
    assert addr_gossip.window_days() == 3


def test_parse_ts_variants():
    epoch = addr_gossip._parse_ts(1765400000)
    assert epoch is not None
    assert epoch.tzinfo is None
    assert addr_gossip._parse_ts(0) is not None
    assert addr_gossip._parse_ts(10**20) is None  # overflow
    assert addr_gossip._parse_ts(TS1) is not None  # ISO_Z
    aware = addr_gossip._parse_ts("2026-12-10T06:00:00+01:00")
    assert aware is not None
    assert aware.hour == 5  # converted to naive UTC
    assert addr_gossip._parse_ts("garbage") is None
    assert addr_gossip._parse_ts(None) is None
    assert addr_gossip._parse_ts({"x": 1}) is None


def test_parse_record_more_rejections():
    assert addr_gossip.parse_record(json.dumps(["not", "a", "dict"])) is None
    assert addr_gossip.parse_record(json.dumps(_rec(""))) is None
    assert addr_gossip.parse_record(json.dumps(_rec("x" * 101))) is None
    no_port = _rec("198.51.100.4")
    del no_port["port"]
    assert addr_gossip.parse_record(json.dumps(no_port)) is None
    bad_count = _rec("198.51.100.5")
    bad_count["count"] = "many"
    assert addr_gossip.parse_record(json.dumps(bad_count)) is None
    # services None → "", and long services truncated
    svc_none = _rec("198.51.100.6")
    svc_none["services"] = None
    rec = addr_gossip.parse_record(json.dumps(svc_none))
    assert rec["services"] == ""
    long_svc = _rec("198.51.100.7")
    long_svc["services"] = "9" * 80
    rec = addr_gossip.parse_record(json.dumps(long_svc))
    assert len(rec["services"]) == 50


def test_read_lines_skips_blank_and_flags_rejected():
    text = "\n  \n" + json.dumps(_rec("198.51.100.1")) + "\nnot json\n"
    items = list(addr_gossip._read_lines(text))
    assert len(items) == 2
    assert items[0][0] is not None
    assert items[1][0] is None  # rejected line


def _local_env(monkeypatch, tmp_path):
    data_dir = tmp_path / "data"
    data_dir.mkdir()
    monkeypatch.setenv("INPUT_DIR", str(data_dir))
    monkeypatch.setenv("ADDR_GOSSIP_DIR", str(data_dir))
    return data_dir


def test_local_exports_requires_env(monkeypatch):
    monkeypatch.delenv("ADDR_GOSSIP_DIR", raising=False)
    assert list(addr_gossip._local_exports(7)) == []


def test_local_exports_rejects_outside_and_non_dir(monkeypatch, tmp_path):
    data_dir = tmp_path / "data"
    data_dir.mkdir()
    monkeypatch.setenv("INPUT_DIR", str(data_dir))
    monkeypatch.setenv("ADDR_GOSSIP_DIR", str(tmp_path / "outside"))
    with pytest.raises(addr_gossip.UnsafePathError):
        list(addr_gossip._local_exports(7))
    file_path = data_dir / "a-file"
    file_path.write_text("x")
    monkeypatch.setenv("ADDR_GOSSIP_DIR", str(file_path))
    with pytest.raises(addr_gossip.UnsafePathError):
        list(addr_gossip._local_exports(7))


def test_local_exports_gz_and_window_slice(monkeypatch, tmp_path):
    data_dir = _local_env(monkeypatch, tmp_path)
    rec = json.dumps(_rec("198.51.100.1"))
    (data_dir / "2026-12-08.jsonl").write_text(rec)
    (data_dir / "2026-12-09.jsonl.gz").write_bytes(gzip.compress(rec.encode()))
    (data_dir / "2026-12-10.jsonl").write_text(rec)
    (data_dir / "no-date.jsonl").write_text(rec)  # ignored
    days = [day for day, _ in addr_gossip._local_exports(7)]
    assert days == ["2026-12-08", "2026-12-09", "2026-12-10"]
    days1 = [day for day, _ in addr_gossip._local_exports(1)]
    assert days1 == ["2026-12-10"]


class _FakeS3:
    """Minimal boto3 stand-in: one bucket, files keyed by name."""

    def __init__(self, files):
        self._files = files  # {key: bytes}

    def get_paginator(self, _name):
        class _Paginator:
            def paginate(self2, Bucket, Prefix):
                contents = [{"Key": k} for k in sorted(self._files)
                            if k.startswith(Prefix)]
                return [{"Contents": contents}]
        return _Paginator()

    def get_object(self, Bucket, Key):
        import io
        return {"Body": io.BytesIO(self._files[Key])}


def test_configured_sources_s3_and_local(monkeypatch, tmp_path):
    from src.peers import peer_observer
    monkeypatch.setattr(
        peer_observer, "configured_sites",
        lambda: [("node01", "s3://bucket/node01"), ("ftp", "ftp://x")])
    rec = json.dumps(_rec("198.51.100.1")).encode()
    fake = _FakeS3({
        "node01/addr-gossip/2026-12-09.jsonl.gz": gzip.compress(rec),
        "node01/addr-gossip/2026-12-10.jsonl": rec,
        "node01/addr-gossip/readme.txt": b"nope",
    })
    monkeypatch.setattr(addr_gossip, "_s3_client", lambda: fake)
    data_dir = _local_env(monkeypatch, tmp_path)
    (data_dir / "2026-12-08.jsonl").write_text(json.dumps(_rec("198.51.100.2")))

    sources = list(addr_gossip.configured_sources())
    by_source = {s: (d, t) for s, d, t in sources}
    assert set(by_source) == {"peer-observer:node01", "local"}
    # gz and plain both decoded; newest window files only
    s3_days = sorted(d for s, d, _ in sources if s == "peer-observer:node01")
    assert s3_days == ["2026-12-09", "2026-12-10"]
    local = by_source["local"]
    assert local[0] == "2026-12-08"


def test_run_import_rejected_and_prune(db_session, monkeypatch, tmp_path):
    data_dir = _local_env(monkeypatch, tmp_path)
    good = json.dumps(_rec("198.51.100.1"))
    (data_dir / f"{DAY}.jsonl").write_text(good + "\nBAD LINE\n" + good)
    monkeypatch.setenv("ADDR_GOSSIP_RETENTION_DAYS", "7")
    # stale row beyond retention
    _obs(db_session, "198.51.100.99", last=_RECENT_DAY_DT - timedelta(days=20))
    summary = addr_gossip.run_import(db_session)
    db_session.commit()
    assert summary["new"] == 1
    assert summary["rejected"] == 1
    assert summary["files"] == 1
    assert summary["pruned"] == 1
    assert db_session.query(AddrGossipObservation).count() == 1


def test_import_records_merges_seen_bounds(db_session):
    rec = addr_gossip.parse_record(json.dumps(_rec("198.51.100.1")))
    addr_gossip.import_records(db_session, "src", DAY, [rec])
    db_session.commit()
    wider = dict(rec)
    wider["first_seen"] = rec["first_seen"] - timedelta(hours=1)
    wider["last_seen"] = rec["last_seen"] + timedelta(hours=1)
    wider["count"] = 9
    new, upd = addr_gossip.import_records(db_session, "src", DAY, [wider])
    db_session.commit()
    assert (new, upd) == (0, 1)
    row = db_session.query(AddrGossipObservation).one()
    assert row.first_seen == wider["first_seen"]
    assert row.last_seen == wider["last_seen"]
    assert row.times_seen == 9


# ---------------------------------------------------------------------------
# db-import-addr-gossip CLI command (src/db/cli.py)
# ---------------------------------------------------------------------------

def _cli_args(**kwargs):
    from argparse import Namespace
    defaults = {"dry_run": False}
    defaults.update(kwargs)
    return Namespace(**defaults)


def _fake_session_ctx(session):
    from contextlib import contextmanager

    @contextmanager
    def ctx():
        yield session
    return ctx


class TestCliImportAddrGossip:
    def test_db_not_configured(self, capsys):
        from unittest.mock import patch
        from src.db.cli import cmd_import_addr_gossip
        with patch("src.db.cli.is_database_configured", return_value=False):
            assert cmd_import_addr_gossip(_cli_args()) == 1
        assert "DATABASE_URL not configured" in capsys.readouterr().out

    def test_happy_path_and_dry_run(self, db_session, monkeypatch, tmp_path, capsys):
        from unittest.mock import patch
        from src.db.cli import cmd_import_addr_gossip
        data_dir = _local_env(monkeypatch, tmp_path)
        lines = "\n".join(json.dumps(_rec(f"198.51.100.{i}")) for i in (1, 2))
        (data_dir / f"{DAY}.jsonl").write_text(lines + "\nbad\n")
        patches = (
            patch("src.db.cli.is_database_configured", return_value=True),
            patch("src.db.cli.init_db"),
            patch("src.db.cli.get_db_session", _fake_session_ctx(db_session)),
        )
        with patches[0], patches[1], patches[2]:
            assert cmd_import_addr_gossip(_cli_args(dry_run=True)) == 0
        out = capsys.readouterr().out
        assert "(dry run" in out
        assert "Sources:             local" in out
        assert "New observations:    2" in out
        assert "Rejected lines:      1" in out
        assert db_session.query(AddrGossipObservation).count() == 0  # rolled back
        with patches[0], patches[1], patches[2]:
            assert cmd_import_addr_gossip(_cli_args()) == 0
        db_session.commit()
        out = capsys.readouterr().out
        assert "IMPORT ADDR GOSSIP COMPLETE" in out
        assert db_session.query(AddrGossipObservation).count() == 2

    def test_import_error_returns_1(self, db_session, monkeypatch, capsys):
        from unittest.mock import patch
        from src.db.cli import cmd_import_addr_gossip

        def boom(session, window=None):
            raise RuntimeError("s3 down")
        monkeypatch.setattr("src.peers.addr_gossip.run_import", boom)
        with patch("src.db.cli.is_database_configured", return_value=True), \
             patch("src.db.cli.init_db"), \
             patch("src.db.cli.get_db_session", _fake_session_ctx(db_session)):
            assert cmd_import_addr_gossip(_cli_args()) == 1
        assert "addr-gossip import failed: s3 down" in capsys.readouterr().out


def test_consume_rolls_over_mid_run_and_writes_finished_day(tmp_path, monkeypatch):
    """A long-running consumer closes the day when the UTC day changes."""
    # start-up → 12-14, first ADDR line → 12-14, second ADDR line → 12-15:
    # the day is checked before every ADDR line, whatever the traffic.
    days = iter(["2026-12-14", "2026-12-14"] + ["2026-12-15"] * 10)
    monkeypatch.setattr(tool, "_utc_day", lambda: next(days))
    lines = [LOGGER_LINE, LOGGER_OTHER, LOGGER_OTHER, LOGGER_ONION]
    monkeypatch.setattr(sys, "stdin", iter(l + "\n" for l in lines))
    state = tmp_path / "state.json"
    args = type("A", (), {"state": str(state), "out_dir": str(tmp_path)})()
    assert tool.cmd_consume(args) == 0
    finished = tmp_path / "addr-gossip" / "2026-12-14.jsonl.gz"
    assert finished.is_file()
    with gzip.open(finished, "rt") as fh:
        rows = [json.loads(l) for l in fh]
    assert {r["address"] for r in rows} == {"198.51.100.7", "2001:db8::1"}
    saved = json.loads(state.read_text())
    assert saved["day"] == "2026-12-15"
    assert {t["address"] for t in saved["tuples"].values()} == {ONION, I2P}


def test_s3_key_matches_ct_layout():
    for prefix in ("s3://b/node01/", "s3://b/node01", "s3://b/node01/addr-gossip/"):
        assert tool.s3_key(prefix, "2026-12-14") == ("b", "node01/addr-gossip/2026-12-14.jsonl.gz")
    # only a whole segment is stripped
    assert tool.s3_key("s3://b/site-addr-gossip/", "2026-12-14") == (
        "b", "site-addr-gossip/addr-gossip/2026-12-14.jsonl.gz")
    assert tool.s3_key("s3://b/addr-gossip/", "2026-12-14") == ("b", "addr-gossip/2026-12-14.jsonl.gz")


def test_upload_defaults_to_yesterday_and_refuses_missing_file(tmp_path, capsys):
    args = type("A", (), {"day": None, "out_dir": str(tmp_path),
                          "s3_prefix": "s3://b/node01/", "state": str(tmp_path / "s.json")})()
    assert tool.cmd_upload(args) == 1
    assert "no export for" in capsys.readouterr().err


def test_upload_closes_a_day_left_open_by_a_quiet_feed(tmp_path, monkeypatch):
    """No ADDR line since midnight: the state still holds yesterday, complete."""
    monkeypatch.setattr(tool, "_utc_day", lambda: "2026-12-15")
    agg = tool.Aggregator()
    agg.rollover("2026-12-14")
    agg.add("1", tool.parse_logger_line(LOGGER_LINE)[1])
    tool.save_state(agg, tmp_path / "state.json")
    calls = []
    monkeypatch.setitem(sys.modules, "boto3", None)  # force the aws-cli path
    monkeypatch.setattr("subprocess.run", lambda cmd, check: calls.append(cmd))
    args = type("A", (), {"day": "2026-12-14", "out_dir": str(tmp_path),
                          "s3_prefix": "s3://b/node01/", "state": str(tmp_path / "state.json")})()
    assert tool.cmd_upload(args) == 0
    assert (tmp_path / "addr-gossip" / "2026-12-14.jsonl.gz").is_file()
    assert calls[0][-1] == "s3://b/node01/addr-gossip/2026-12-14.jsonl.gz"


def test_upload_never_exports_the_current_day(tmp_path, monkeypatch):
    monkeypatch.setattr(tool, "_utc_day", lambda: "2026-12-15")
    agg = tool.Aggregator()
    agg.rollover("2026-12-15")
    tool.save_state(agg, tmp_path / "state.json")
    args = type("A", (), {"day": "2026-12-15", "out_dir": str(tmp_path),
                          "s3_prefix": "s3://b/node01/", "state": str(tmp_path / "state.json")})()
    assert tool.cmd_upload(args) == 1
