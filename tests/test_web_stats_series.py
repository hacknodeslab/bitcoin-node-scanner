"""Integration tests for GET /api/v1/stats/series (openspec add-aggregated-time-series)."""
import os
from datetime import datetime

os.environ["WEB_API_KEY"] = "integration-test-key"
os.environ["DATABASE_URL"] = "sqlite://"

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from src.db.models import Base, DailySnapshot
from src.web.routers.nodes import get_db

NOW = datetime(2026, 12, 5, 12, 0, 0)


@pytest.fixture(scope="function")
def db_engine():
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(bind=engine)
    yield engine
    Base.metadata.drop_all(bind=engine)
    engine.dispose()


@pytest.fixture(scope="function")
def db_session(db_engine):
    factory = sessionmaker(bind=db_engine)
    session = factory()
    yield session
    session.close()


@pytest.fixture(scope="function")
def client(db_session):
    from src.web.main import app

    def override_get_db():
        yield db_session

    app.dependency_overrides[get_db] = override_get_db
    yield TestClient(app, raise_server_exceptions=True)
    app.dependency_overrides.clear()


def _seed(db_session):
    for day, total in (("2026-12-03", 1), ("2026-12-05", 3)):
        db_session.add(DailySnapshot(
            date=day, nodes_total=total, net_onion=total * 10, created_at=NOW))
    db_session.commit()


class TestStatsSeries:
    def test_valid_metric_ascending_skips_missing_days(self, client, db_session):
        _seed(db_session)
        resp = client.get("/api/v1/stats/series?metric=nodes_total&days=90")
        assert resp.status_code == 200
        body = resp.json()
        assert body["metric"] == "nodes_total"
        assert body["days"] == 90
        assert body["points"] == [
            {"date": "2026-12-03", "value": 1},
            {"date": "2026-12-05", "value": 3},
        ]  # 2026-12-04 omitted: no interpolation

    def test_unknown_metric_400_lists_available(self, client, db_session):
        resp = client.get("/api/v1/stats/series?metric=foo")
        assert resp.status_code == 400
        detail = resp.json()["detail"]
        assert "nodes_total" in detail["available_metrics"]
        assert "net_onion" in detail["available_metrics"]

    def test_anonymous_access(self, client, db_session):
        _seed(db_session)
        # No X-API-Key header at all: aggregates are public per data-policy.
        resp = client.get("/api/v1/stats/series?metric=net_onion")
        assert resp.status_code == 200
        assert resp.json()["points"][0] == {"date": "2026-12-03", "value": 10}

    def test_days_cap(self, client, db_session):
        resp = client.get("/api/v1/stats/series?metric=nodes_total&days=1000")
        assert resp.status_code == 422  # strict validation: days <= 365

    def test_empty_table_returns_empty_points(self, client, db_session):
        resp = client.get("/api/v1/stats/series?metric=nodes_total")
        assert resp.status_code == 200
        assert resp.json()["points"] == []
