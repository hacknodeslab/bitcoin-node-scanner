"""
Unit tests for the web API key authentication dependency.
"""
import os
import pytest
from unittest.mock import patch

from fastapi import Depends, FastAPI, HTTPException
from fastapi.testclient import TestClient

# Set a dummy key before importing main (main validates at import time)
os.environ.setdefault("WEB_API_KEY", "test-key-for-unit-tests")
os.environ.setdefault("DATABASE_URL", "sqlite:///./test_web_auth.db")

from src.web.auth import require_admin_api_key, require_api_key, require_csrf_token
from src.web.routers.csrf import router as csrf_router
from src.web.routers.nodes import get_db


@pytest.fixture
def simple_app():
    """Minimal FastAPI app with a single protected endpoint."""
    app = FastAPI()

    @app.get("/protected")
    def protected(key: str = __import__("fastapi").Depends(require_api_key)):
        return {"ok": True}

    return app


@pytest.fixture
def client(simple_app):
    return TestClient(simple_app, raise_server_exceptions=True)


class TestRequireApiKey:
    def test_valid_key_is_accepted(self, client):
        with patch.dict(os.environ, {"WEB_API_KEY": "secret"}):
            r = client.get("/protected", headers={"X-API-Key": "secret"})
        assert r.status_code == 200
        assert r.json() == {"ok": True}

    def test_missing_key_returns_401(self, client):
        with patch.dict(os.environ, {"WEB_API_KEY": "secret"}):
            r = client.get("/protected")
        assert r.status_code == 401

    def test_wrong_key_returns_401(self, client):
        with patch.dict(os.environ, {"WEB_API_KEY": "secret"}):
            r = client.get("/protected", headers={"X-API-Key": "wrong"})
        assert r.status_code == 401

    def test_non_ascii_key_returns_401_without_typeerror(self, client):
        with patch.dict(os.environ, {"WEB_API_KEY": "secret"}):
            r = client.get("/protected", headers=[(b"x-api-key", b"caf\xe9")])
        assert r.status_code == 401

        with patch.dict(os.environ, {"WEB_API_KEY": "secret"}):
            with pytest.raises(HTTPException) as exc_info:
                require_api_key("caf\xe9")
        assert exc_info.value.status_code == 401

    def test_non_ascii_expected_key_compares_without_typeerror(self, client):
        with patch.dict(os.environ, {"WEB_API_KEY": "caf\xe9"}):
            r_mismatch = client.get("/protected", headers={"X-API-Key": "secret"})
            assert require_api_key("caf\xe9") is None
        assert r_mismatch.status_code == 401


@pytest.fixture
def admin_app():
    """Minimal FastAPI app with a single admin-protected endpoint."""
    app = FastAPI()

    @app.post("/admin-protected", dependencies=[Depends(require_admin_api_key)])
    def admin_protected():
        return {"ok": True}

    return app


@pytest.fixture
def admin_client(admin_app):
    return TestClient(admin_app, raise_server_exceptions=True)


class TestRequireAdminApiKey:
    def test_valid_admin_key_is_accepted(self, admin_client, monkeypatch):
        monkeypatch.setenv("ADMIN_API_KEY", "admin-secret")
        monkeypatch.setenv("WEB_API_KEY", "public-secret")
        r = admin_client.post("/admin-protected", headers={"X-API-Key": "admin-secret"})
        assert r.status_code == 200
        assert r.json() == {"ok": True}

    def test_missing_key_returns_401(self, admin_client, monkeypatch):
        monkeypatch.setenv("ADMIN_API_KEY", "admin-secret")
        r = admin_client.post("/admin-protected")
        assert r.status_code == 401

    def test_wrong_key_returns_401(self, admin_client, monkeypatch):
        monkeypatch.setenv("ADMIN_API_KEY", "admin-secret")
        r = admin_client.post("/admin-protected", headers={"X-API-Key": "wrong"})
        assert r.status_code == 401

    def test_web_api_key_rejected_with_401(self, admin_client, monkeypatch):
        monkeypatch.setenv("ADMIN_API_KEY", "admin-secret")
        monkeypatch.setenv("WEB_API_KEY", "public-secret")
        r = admin_client.post("/admin-protected", headers={"X-API-Key": "public-secret"})
        assert r.status_code == 401

    def test_risk_token_rejected_with_401(self, admin_client, monkeypatch):
        monkeypatch.setenv("ADMIN_API_KEY", "admin-secret")
        monkeypatch.setenv("RISK_ACCESS_TOKENS", "risk-tok-1,risk-tok-2")
        r = admin_client.post("/admin-protected", headers={"X-API-Key": "risk-tok-1"})
        assert r.status_code == 401

    def test_non_ascii_key_rejected_without_typeerror(self, monkeypatch):
        monkeypatch.setenv("ADMIN_API_KEY", "admin-secret")
        with pytest.raises(HTTPException) as exc_info:
            require_admin_api_key("cl\u00e9-secr\u00e8te-\U0001f511")
        assert exc_info.value.status_code == 401

    def test_unset_admin_key_fails_closed_with_503(self, admin_client, monkeypatch):
        monkeypatch.delenv("ADMIN_API_KEY", raising=False)
        monkeypatch.setenv("WEB_API_KEY", "public-secret")
        r = admin_client.post("/admin-protected", headers={"X-API-Key": "public-secret"})
        assert r.status_code == 503

    @pytest.mark.parametrize("blank", ["", "   "])
    def test_empty_admin_key_fails_closed_with_503(self, admin_client, monkeypatch, blank):
        monkeypatch.setenv("ADMIN_API_KEY", blank)
        monkeypatch.setenv("WEB_API_KEY", "public-secret")
        r = admin_client.post("/admin-protected", headers={"X-API-Key": "public-secret"})
        assert r.status_code == 503


@pytest.fixture
def csrf_app():
    """Minimal FastAPI app exposing the CSRF token endpoint and a CSRF-protected POST."""
    from fastapi import Depends

    app = FastAPI()
    app.include_router(csrf_router, prefix="/api/v1")

    @app.post("/csrf-protected")
    def protected(_: None = Depends(require_csrf_token)):
        return {"ok": True}

    return app


@pytest.fixture
def csrf_client(csrf_app):
    return TestClient(csrf_app, raise_server_exceptions=True)


class TestCsrfDoubleSubmit:
    def test_cookie_uses_samesite_lax(self, csrf_client):
        r = csrf_client.get("/api/v1/csrf-token")
        assert r.status_code == 200
        cookie_header = r.headers.get("set-cookie", "")
        assert "samesite=lax" in cookie_header.lower()

    def test_matching_token_passes(self, csrf_client):
        token = csrf_client.get("/api/v1/csrf-token").json()["csrfToken"]
        r = csrf_client.post("/csrf-protected", headers={"X-CSRF-Token": token})
        assert r.status_code == 200

    def test_missing_header_rejected(self, csrf_client):
        csrf_client.get("/api/v1/csrf-token")
        r = csrf_client.post("/csrf-protected")
        assert r.status_code == 403

    def test_mismatched_header_rejected(self, csrf_client):
        csrf_client.get("/api/v1/csrf-token")
        r = csrf_client.post("/csrf-protected", headers={"X-CSRF-Token": "not-the-cookie-value"})
        assert r.status_code == 403

    def test_missing_cookie_rejected(self, csrf_app):
        # Fresh client — no prior /csrf-token call, so no cookie was set.
        client = TestClient(csrf_app, raise_server_exceptions=True)
        r = client.post("/csrf-protected", headers={"X-CSRF-Token": "anything"})
        assert r.status_code == 403

    def test_non_ascii_header_rejected_without_typeerror(self, csrf_client):
        csrf_client.get("/api/v1/csrf-token")
        r = csrf_client.post("/csrf-protected", headers=[(b"x-csrf-token", b"caf\xe9")])
        assert r.status_code == 403

        with pytest.raises(HTTPException) as exc_info:
            require_csrf_token(x_csrf_token="caf\xe9", csrftoken="expected-ascii-token")
        assert exc_info.value.status_code == 403

    def test_non_ascii_cookie_rejected_without_typeerror(self, csrf_app):
        client = TestClient(csrf_app, raise_server_exceptions=True)
        r = client.post(
            "/csrf-protected",
            headers=[
                (b"x-csrf-token", b"expected-ascii-token"),
                (b"cookie", b"csrftoken=caf\xe9"),
            ],
        )
        assert r.status_code == 403

        with pytest.raises(HTTPException) as exc_info:
            require_csrf_token(x_csrf_token="expected-ascii-token", csrftoken="caf\xe9")
        assert exc_info.value.status_code == 403
