"""
API key authentication dependency for the web interface.
"""
import os
import secrets
from typing import List, Optional

from fastapi import Cookie, Header, HTTPException, Security, status
from fastapi.security import APIKeyHeader

_api_key_header = APIKeyHeader(name="X-API-Key", auto_error=False)


def require_api_key(api_key: str = Security(_api_key_header)) -> str:
    """
    FastAPI dependency that validates the X-API-Key header.

    Returns the key on success; raises HTTP 401 on missing or incorrect key.
    """
    expected = os.getenv("WEB_API_KEY")
    if not expected:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Server misconfiguration: WEB_API_KEY not set.",
        )
    if not api_key or not secrets.compare_digest(
        api_key.encode("utf-8"), expected.encode("utf-8")
    ):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or missing API key.",
            headers={"WWW-Authenticate": "ApiKey"},
        )
    return None


def require_admin_api_key(api_key: Optional[str] = Security(_api_key_header)) -> None:
    """
    FastAPI dependency for operator-only mutating endpoints.

    Reads ADMIN_API_KEY from the environment and validates X-API-Key using
    constant-time UTF-8 byte comparison. Fails closed with HTTP 503 when
    ADMIN_API_KEY is unset or empty rather than falling back to WEB_API_KEY.
    """
    expected = (os.getenv("ADMIN_API_KEY") or "").strip()
    if not expected:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Admin endpoints are disabled: ADMIN_API_KEY is not configured.",
        )
    if not api_key or not secrets.compare_digest(
        api_key.encode("utf-8"), expected.encode("utf-8")
    ):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or missing admin API key.",
            headers={"WWW-Authenticate": "ApiKey"},
        )
    return None


def require_csrf_token(
    x_csrf_token: str = Header(default=None, alias="X-CSRF-Token"),
    csrftoken: str = Cookie(default=None),
) -> None:
    if not x_csrf_token or not csrftoken:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="CSRF token missing or invalid",
        )
    if not secrets.compare_digest(
        x_csrf_token.encode("utf-8"), csrftoken.encode("utf-8")
    ):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="CSRF token missing or invalid",
        )


def risk_access_tokens_from_env() -> List[str]:
    """Comma-separated RISK_ACCESS_TOKENS env list (may be empty)."""
    raw = os.getenv("RISK_ACCESS_TOKENS", "")
    return [t.strip() for t in raw.split(",") if t.strip()]


def is_risk_token(api_key: Optional[str]) -> bool:
    """True when the presented X-API-Key belongs to RISK_ACCESS_TOKENS.

    This gates the risk-classification surface; it is not a new auth
    mechanism — the same header is checked against a separate token set.
    Comparison runs on bytes so non-ASCII header values return False
    instead of raising TypeError (compare_digest requires ASCII for str).
    """
    if not api_key:
        return False
    key_bytes = api_key.encode()
    return any(
        secrets.compare_digest(key_bytes, token.encode())
        for token in risk_access_tokens_from_env()
    )
