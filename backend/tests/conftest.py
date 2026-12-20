"""Pytest fixtures providing isolated async SQLite DB and FastAPI test client."""

from __future__ import annotations

from collections.abc import AsyncIterator
from pathlib import Path

import pytest
from httpx import ASGITransport, AsyncClient

from app.core.config import get_settings
from app.db.session import init_db, reset_engine
from app.main import create_app


@pytest.fixture
async def client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> AsyncIterator[AsyncClient]:
    db_file = tmp_path / "test_brain.db"
    monkeypatch.setenv("APP_ENV", "test")
    monkeypatch.setenv("DATABASE_URL", f"sqlite+aiosqlite:///{db_file}")
    monkeypatch.setenv("AUTH_REQUIRE_TOKEN", "false")
    monkeypatch.setenv("LLM_PROVIDER", "mock")
    monkeypatch.setenv("LLM_ALLOW_CLOUD", "false")
    monkeypatch.setenv("ENFORCE_SEPARATION_OF_DUTIES", "true")

    get_settings.cache_clear()
    reset_engine()
    await init_db()

    app = create_app()
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as ac:
        yield ac

    reset_engine()
    get_settings.cache_clear()
