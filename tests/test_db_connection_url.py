"""Bare PostgreSQL URLs are pinned to psycopg2 (SQLAlchemy 2.1 defaults to psycopg 3)."""
import pytest
from sqlalchemy import create_engine

from src.db.connection import get_database_url, normalize_database_url


@pytest.mark.parametrize("url, expected", [
    ("postgresql://u:p@h:5432/db", "postgresql+psycopg2://u:p@h:5432/db"),
    ("postgres://u:p@h/db", "postgresql+psycopg2://u:p@h/db"),
    ("postgresql+psycopg2://u:p@h/db", "postgresql+psycopg2://u:p@h/db"),
    ("postgresql+psycopg://u:p@h/db", "postgresql+psycopg://u:p@h/db"),
    ("sqlite:///./bitcoin_scanner.db", "sqlite:///./bitcoin_scanner.db"),
    (None, None),
    ("", ""),
])
def test_normalize_database_url(url, expected):
    assert normalize_database_url(url) == expected


def test_get_database_url_normalizes_env(monkeypatch):
    monkeypatch.setenv("DATABASE_URL", "postgresql://u:p@h/db")
    assert get_database_url() == "postgresql+psycopg2://u:p@h/db"


def test_bare_url_builds_an_engine_with_the_installed_driver():
    engine = create_engine(normalize_database_url("postgresql://u:p@h/db"))
    assert engine.dialect.driver == "psycopg2"
