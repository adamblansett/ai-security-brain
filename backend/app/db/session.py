"""Async SQLAlchemy engine and session helpers."""

from __future__ import annotations

from collections.abc import AsyncIterator

from sqlalchemy import text
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)

from app.core.config import get_settings
from app.db.models import Base

_engine: AsyncEngine | None = None
_session_factory: async_sessionmaker[AsyncSession] | None = None


def get_engine() -> AsyncEngine:
    global _engine, _session_factory
    if _engine is None:
        settings = get_settings()
        _engine = create_async_engine(settings.database_url, future=True)
        _session_factory = async_sessionmaker(_engine, expire_on_commit=False)
    return _engine


def get_session_factory() -> async_sessionmaker[AsyncSession]:
    if _session_factory is None:
        get_engine()
    assert _session_factory is not None
    return _session_factory


async def init_db() -> None:
    """Initialize schema for SQLite dev/test; PostgreSQL must be migrated via Alembic."""
    engine = get_engine()
    if engine.dialect.name == "sqlite":
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
        return
    # On PostgreSQL, schema + FORCE ROW LEVEL SECURITY + pgvector HNSW are managed by Alembic
    # (executed by backend/entrypoint.sh before uvicorn starts). Verify alembic_version exists.
    async with engine.connect() as conn:
        res = await conn.execute(text("SELECT to_regclass('public.alembic_version')"))
        if res.scalar_one_or_none() is None:
            raise RuntimeError(
                "PostgreSQL schema is not initialized via Alembic. "
                "Run 'alembic upgrade head' before starting AegisBrain so FORCE RLS "
                "policies and pgvector indexes are applied."
            )


async def get_db() -> AsyncIterator[AsyncSession]:
    factory = get_session_factory()
    async with factory() as session:
        yield session


async def set_rls_tenant_context(db: AsyncSession, tenant_id: str) -> None:
    """Bind PostgreSQL session-local RLS tenant variable (no-op on SQLite dev)."""
    bind = db.get_bind()
    if bind is not None and bind.dialect.name == "postgresql":
        await db.execute(
            text("SELECT set_config('app.current_tenant_id', :tid, true)"),
            {"tid": tenant_id},
        )


def reset_engine() -> None:
    """Reset cached engine (used by tests switching DATABASE_URL)."""
    global _engine, _session_factory
    _engine = None
    _session_factory = None

