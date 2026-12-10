"""Tests for openspec addr-gossip-export.

Covers the node01 tool parser/aggregator (tools/addr-gossip/addr_gossip_tool.py)
and the CT side (src/peers/addr_gossip.py, repository and fleets endpoint).
"""
import gzip
import json
import os
import sys
from datetime import datetime, timedelta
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

DAY = "2026-12-10"
TS1 = "2026-12-10T04:00:00Z"
TS2 = "2026-12-10T05:00:00Z"

LOGGER_LINE = (
    "2025-06-26T12:52:08.432Z INFO  [logger] <-- from id=10162242 (conn_type=1): "
    "AddrV2([Address(timestamp=1750941674, address=IPv4(198.51.100.7), port=58333, services=3081), "
    "Address(timestamp=1750941953, address=IPv6(2001:db8::1), port=8333, services=1032)])"
)
LOGGER_OUTBOUND = (
    "2025-06-26T12:52:08.364Z INFO  [logger] --> to id=11937171 (conn_type=1): "
    "AddrV2([Address(timestamp=1750941674, address=IPv4(198.51.100.9), port=8333, services=3077)])"
)
LOGGER_ONION = (
    "2025-06-26T12:52:08.432Z INFO  [logger] <-- from id=10162242 (conn_type=1): "
    "AddrV2([Address(timestamp=1750941674, address=TorV3(abcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdab), port=8333, services=3081)])"
)
LOGGER_OTHER = (
    "2025-06-26T12:52:08.364Z INFO  [logger] --> to id=11937171 (conn_type=1): verack"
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


def test_parse_logger_line_maps_onion():
    parsed = tool.parse_logger_line(LOGGER_ONION)
    assert parsed is not None
    _, records = parsed
    assert records[0]["address"].endswith(".onion")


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
    assert agg.rollover("2026-12-11") == DAY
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
    obs = AddrGossipObservation(
        address=address, port=port, services=services, day=day,
        first_seen=datetime(2026, 12, 10, 4), last_seen=last or datetime(2026, 12, 10, 5),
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
    old = _obs(db_session, "198.51.100.9", last=datetime(2026, 12, 1, 5))
    fresh = _obs(db_session, "198.51.100.10")
    cutoff = datetime(2026, 12, 10, 0) - timedelta(days=7)
    pruned = addr_gossip.prune_observations(db_session, cutoff)
    db_session.commit()
    assert pruned == 1
    remaining = {o.address for o in db_session.query(AddrGossipObservation).all()}
    assert "198.51.100.10" in remaining and "198.51.100.9" not in remaining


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
    assert summary2["new"] == 0 and summary2["updated"] == 5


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
    assert "198.51.100" not in text and ".onion" not in text
