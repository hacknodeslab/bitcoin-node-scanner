"""API side of openspec peer-observer-altbitnodes-merge: network and
reachability filters, payload fields, sightings in the detail view, overlay
nodes under the same per-IP gate, stats by network."""
import os
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

os.environ["WEB_API_KEY"] = "integration-test-key"
os.environ["DATABASE_URL"] = "sqlite://"

from src.db.models import Base, Node, NodeSighting  # noqa: E402
from src.web.routers.nodes import get_db as nodes_get_db  # noqa: E402

API_KEY = "integration-test-key"
HEADERS = {"X-API-Key": API_KEY}
ONION = "a" * 56 + ".onion"


def _now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


@pytest.fixture(autouse=True)
def _pin_env(monkeypatch):
    monkeypatch.setenv("WEB_API_KEY", API_KEY)
    monkeypatch.delenv("RISK_ACCESS_TOKENS", raising=False)


@pytest.fixture
def db_session():
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False},
                           poolclass=StaticPool)
    Base.metadata.create_all(bind=engine)
    session = sessionmaker(bind=engine)()
    yield session
    session.close()
    engine.dispose()


@pytest.fixture
def client(db_session):
    from src.web.main import app
    from src.web.routers import stats as stats_router

    def override():
        yield db_session

    app.dependency_overrides[nodes_get_db] = override
    if hasattr(stats_router, "get_db"):
        app.dependency_overrides[stats_router.get_db] = override
    yield TestClient(app, raise_server_exceptions=True)
    app.dependency_overrides.clear()


@pytest.fixture
def seeded(db_session):
    now = _now()
    onion = Node(ip=ONION, port=8333, network="onion", user_agent="/Satoshi:0.20.1/",
                 risk_level="LOW", is_vulnerable=True, has_exposed_rpc=False,
                 first_seen=now, last_seen=now, last_reachable_at=now - timedelta(hours=2))
    v4 = Node(ip="8.8.8.8", port=8333, network="ipv4", risk_level="LOW",
              first_seen=now, last_seen=now, last_reachable_at=now - timedelta(hours=60))
    shodan_only = Node(ip="9.9.9.9", port=8333, network="ipv4", risk_level="LOW",
                       first_seen=now, last_seen=now)
    db_session.add_all([onion, v4, shodan_only])
    db_session.flush()
    db_session.add(NodeSighting(node_id=onion.id, source="bitnodes",
                                first_seen=now - timedelta(days=1),
                                last_seen=now - timedelta(hours=2)))
    db_session.commit()
    return {"onion": onion.id, "v4": v4.id, "shodan_only": shodan_only.id}


def _ips(resp):
    assert resp.status_code == 200, resp.text
    body = resp.json()
    items = body["items"] if isinstance(body, dict) and "items" in body else body
    return sorted(n["ip"] for n in items)


def test_network_filter(client, seeded):
    assert _ips(client.get("/api/v1/nodes?network=onion,i2p", headers=HEADERS)) == [ONION]
    assert _ips(client.get("/api/v1/nodes?network=ipv4", headers=HEADERS)) == ["8.8.8.8", "9.9.9.9"]


def test_unknown_network_is_422(client, seeded):
    assert client.get("/api/v1/nodes?network=tor", headers=HEADERS).status_code == 422


def test_reachable_within_hours(client, seeded):
    # 60 h-old and never-sighted nodes are both excluded
    assert _ips(client.get("/api/v1/nodes?reachable_within_hours=48", headers=HEADERS)) == [ONION]


def test_tor_filter_includes_onion_addresses(client, seeded):
    assert ONION in _ips(client.get("/api/v1/nodes?tor=true", headers=HEADERS))


def test_reachability_public_sightings_gated(client, seeded):
    detail = client.get(f"/api/v1/nodes/{seeded['onion']}", headers=HEADERS)
    assert detail.status_code == 200
    body = detail.json()
    assert body["network"] == "onion"
    assert body["last_reachable_at"]
    assert "sightings" not in body


def test_sightings_with_risk_token(client, seeded, monkeypatch):
    monkeypatch.setenv("RISK_ACCESS_TOKENS", "risk-token")
    detail = client.get(f"/api/v1/nodes/{seeded['onion']}", headers={"X-API-Key": "risk-token"})
    assert detail.status_code == 200
    assert [s["source"] for s in detail.json()["sightings"]] == ["bitnodes"]


def test_risk_flag_tor_matches_onion_address(client, seeded, monkeypatch):
    monkeypatch.setenv("RISK_ACCESS_TOKENS", "risk-token")
    resp = client.get("/api/v1/nodes?risk_flag=tor", headers={"X-API-Key": "risk-token"})
    assert resp.status_code == 200, resp.text
    items = resp.json()["items"] if "items" in resp.json() else resp.json()
    onion = next(n for n in items if n["ip"] == ONION)
    assert "tor" in [f["name"] for f in onion["risk_flags"]]


def test_overlay_under_same_gate(client, seeded):
    """Without a risk token the onion node is listed with its address and
    network, and the gated exploitability fields are withheld exactly as for
    a clearnet node."""
    resp = client.get("/api/v1/nodes?network=onion,ipv4", headers=HEADERS)
    items = resp.json()["items"] if "items" in resp.json() else resp.json()
    by_ip = {n["ip"]: n for n in items}
    onion, v4 = by_ip[ONION], by_ip["8.8.8.8"]
    assert onion["network"] == "onion"
    for field in ("has_exposed_rpc", "cve_count", "top_cve", "risk_score", "risk_flags"):
        assert onion.get(field) is None
        assert v4.get(field) is None


def test_stats_by_network_and_reachable(client, seeded, monkeypatch):
    monkeypatch.delenv("PEER_FRESH_HOURS", raising=False)
    resp = client.get("/api/v1/stats", headers=HEADERS)
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["by_network"] == {"onion": 1, "ipv4": 2}
    assert body["reachable_count"] == 1
    assert body["reachable_window_hours"] == 48
