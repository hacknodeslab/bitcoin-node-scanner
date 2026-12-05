"""openspec dashboard-fresh-by-default: the shared fresh rule, the scoped
stats, the `fresh=true` node filter, and non-scan writes that must not
refresh a node."""
import os
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

os.environ["WEB_API_KEY"] = "integration-test-key"
os.environ["DATABASE_URL"] = "sqlite://"

from src.db.geo_enrichment import enrich_nodes_geo  # noqa: E402
from src.db.models import Base, Node  # noqa: E402
from src.db.repositories.node_repository import NodeRepository, update_derived_fields  # noqa: E402
from src.node_freshness import FreshRule, fresh_rule, stale_threshold_days  # noqa: E402
from src.web.routers.nodes import get_db as nodes_get_db  # noqa: E402

API_KEY = "integration-test-key"
HEADERS = {"X-API-Key": API_KEY}
ONION = "b" * 56 + ".onion"


def _now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


@pytest.fixture(autouse=True)
def _pin_env(monkeypatch):
    monkeypatch.setenv("WEB_API_KEY", API_KEY)
    monkeypatch.delenv("RISK_ACCESS_TOKENS", raising=False)
    monkeypatch.delenv("PEER_FRESH_HOURS", raising=False)
    monkeypatch.delenv("STALE_THRESHOLD_DAYS", raising=False)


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
    app.dependency_overrides[stats_router.get_db] = override
    yield TestClient(app, raise_server_exceptions=True)
    app.dependency_overrides.clear()


def _node(ip, *, seen_days, reach_hours=None, **kw):
    now = _now()
    return Node(ip=ip, port=8333, network=kw.pop("network", "ipv4"),
                risk_level=kw.pop("risk_level", "LOW"),
                first_seen=now - timedelta(days=60),
                last_seen=now - timedelta(days=seen_days),
                last_reachable_at=(now - timedelta(hours=reach_hours)
                                   if reach_hours is not None else None),
                **kw)


@pytest.fixture
def seeded(db_session):
    """Fresh: reachable (old scan), shodan_only (scanned 2 d), onion.
    Stale: old_both (sighted 3 d, scanned 10 d), never (no sighting, 10 d)."""
    nodes = {
        "reachable": _node("1.1.1.1", seen_days=30, reach_hours=10),
        "shodan_only": _node("2.2.2.2", seen_days=2, has_exposed_rpc=True,
                             risk_level="HIGH", is_vulnerable=True, country_code="DE"),
        "onion": _node(ONION, seen_days=1, reach_hours=5, network="onion"),
        "old_both": _node("3.3.3.3", seen_days=10, reach_hours=72),
        "never": _node("4.4.4.4", seen_days=10, has_exposed_rpc=True),
    }
    db_session.add_all(nodes.values())
    db_session.commit()
    return {k: n.id for k, n in nodes.items()}


def _ids(db_session, cond):
    return {n.ip for n in db_session.query(Node).filter(cond)}


# --- the rule -------------------------------------------------------------

def test_rule_defaults_and_env(monkeypatch):
    assert fresh_rule() == FreshRule(reachable_hours=48, scanned_days=7)
    monkeypatch.setenv("STALE_THRESHOLD_DAYS", "nope")
    assert stale_threshold_days() == 7
    monkeypatch.setenv("STALE_THRESHOLD_DAYS", "0")
    assert stale_threshold_days() == 1
    monkeypatch.setenv("PEER_FRESH_HOURS", "24")
    monkeypatch.setenv("STALE_THRESHOLD_DAYS", "3")
    assert fresh_rule() == FreshRule(reachable_hours=24, scanned_days=3)


def test_fresh_and_stale_sets(db_session, seeded):
    now = _now()
    fresh = _ids(db_session, NodeRepository.fresh_condition(now))
    stale = _ids(db_session, NodeRepository.stale_condition(now))
    assert fresh == {"1.1.1.1", "2.2.2.2", ONION}
    # A node never sighted is stale, not lost between both sets.
    assert stale == {"3.3.3.3", "4.4.4.4"}


def test_counts_add_up(db_session, seeded):
    repo, now = NodeRepository(db_session), _now()
    assert repo.count_all(now) + repo.count_stale(now) == repo.count_all() == 5


def test_scoped_counts(db_session, seeded):
    repo, now = NodeRepository(db_session), _now()
    assert repo.count_exposed() == 2
    assert repo.count_exposed(now) == 1
    assert repo.count_by_network(now) == {"ipv4": 2, "onion": 1}
    assert repo.count_by_risk_level(now) == {"LOW": 2, "HIGH": 1}
    assert repo.count_vulnerable(now) == 1
    assert repo.count_tor(now) == 1
    assert repo.count_ok(now) == 2  # LOW, not exposed, fresh


# --- non-scan writes ------------------------------------------------------

class _Geo:
    country_code, country_name, city = "DE", "Germany", "Berlin"
    asn, asn_name, subdivision, latitude, longitude = "AS1", "Net", "BE", 52.5, 13.4


class _GeoService:
    def lookup(self, ip):
        return _Geo()


def test_geo_and_derived_writes_keep_stale_nodes_stale(db_session, seeded):
    repo = NodeRepository(db_session)
    before = repo.count_all(_now())
    update_derived_fields(db_session, seeded["never"], risk_level="MEDIUM")
    result = enrich_nodes_geo(db_session, _GeoService())
    db_session.commit()
    assert result["updated"] == 4  # the onion row is skipped
    assert repo.count_all(_now()) == before
    never = db_session.get(Node, seeded["never"])
    db_session.refresh(never)
    assert never.geo_country_code == "DE"
    assert never.risk_level == "MEDIUM"
    assert never.last_seen < _now() - timedelta(days=9)


# --- API ------------------------------------------------------------------

def test_stats_default_scope_all(client, seeded):
    body = client.get("/api/v1/stats", headers=HEADERS).json()
    assert body["scope"] == "all"
    assert body["total_nodes"] == 5
    assert body["stale_count"] == 2
    assert body["fresh_rule"] == {"reachable_hours": 48, "scanned_days": 7}


def test_stats_fresh_scope(client, seeded):
    body = client.get("/api/v1/stats?scope=fresh", headers=HEADERS).json()
    assert body["scope"] == "fresh"
    assert body["total_nodes"] == 3
    assert body["stale_count"] == 2
    assert body["exposed_count"] == 1
    assert body["by_network"] == {"ipv4": 2, "onion": 1}
    assert body["by_country"].get("DE") == 1


def test_stats_invalid_scope(client, seeded):
    assert client.get("/api/v1/stats?scope=recent", headers=HEADERS).status_code == 422


def _ips(resp):
    assert resp.status_code == 200, resp.text
    return {n["ip"] for n in resp.json()}


def test_nodes_fresh_filter(client, seeded):
    resp = client.get("/api/v1/nodes?fresh=true", headers=HEADERS)
    assert _ips(resp) == {"1.1.1.1", "2.2.2.2", ONION}
    assert resp.headers["X-Total-Count"] == "3"
    assert len(_ips(client.get("/api/v1/nodes", headers=HEADERS))) == 5


def test_nodes_fresh_with_network(client, seeded):
    assert _ips(client.get("/api/v1/nodes?fresh=true&network=onion", headers=HEADERS)) == {ONION}


def test_nodes_fresh_false_rejected(client, seeded):
    assert client.get("/api/v1/nodes?fresh=false", headers=HEADERS).status_code == 422


# --- Shodan rechecks of known nodes ----------------------------------------

def test_known_rechecks(db_session):
    from src.peers import combined
    now = _now()
    db_session.add_all([
        # due: banner, checked 10 d ago; two ports → one entry
        Node(ip="5.5.5.5", port=8332, network="ipv4", banner="x", last_seen=now,
             shodan_checked_at=now - timedelta(days=10)),
        Node(ip="5.5.5.5", port=8333, network="ipv4", banner="x", last_seen=now,
             shodan_checked_at=now - timedelta(days=10)),
        # due first: never checked (pre-011 row, network NULL)
        Node(ip="6.6.6.6", port=8332, banner="x", last_seen=now - timedelta(days=150)),
        # not due: checked 2 d ago
        Node(ip="7.7.7.7", port=8332, network="ipv4", banner="x", last_seen=now,
             shodan_checked_at=now - timedelta(days=2)),
        # no banner: P2P-only, not a Shodan node
        Node(ip="8.8.4.4", port=8333, network="ipv4", last_seen=now),
        # overlay: never sent to Shodan
        Node(ip=ONION, port=8333, network="onion", banner="x", last_seen=now),
        # excluded: already a peer candidate this run
        Node(ip="9.9.9.9", port=8332, network="ipv4", banner="x", last_seen=now),
    ])
    db_session.commit()
    out = combined.known_rechecks(db_session, now, 7, exclude_ips={"9.9.9.9"})
    # every known port of a due IP, so the scanner keeps each service
    assert out == [("6.6.6.6", 8332), ("5.5.5.5", 8332), ("5.5.5.5", 8333)]


def test_known_recheck_days_runs_before_scan_freshness_expires():
    from src.peers import combined
    assert combined.known_recheck_days(7, 7) == 6
    assert combined.known_recheck_days(3, 7) == 3
    assert combined.known_recheck_days(7, 1) == 1
