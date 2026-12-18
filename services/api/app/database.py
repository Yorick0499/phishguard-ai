"""Async SQLAlchemy database engine and session lifecycle."""

from __future__ import annotations

from collections.abc import AsyncGenerator
from pathlib import Path

from services.api.app.config import get_settings
from services.api.app.models import Base
from sqlalchemy import text
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)

_engine: AsyncEngine | None = None
_session_factory: async_sessionmaker[AsyncSession] | None = None


def get_engine() -> AsyncEngine:
    global _engine
    if _engine is None:
        settings = get_settings()
        db_url = settings.database_url
        if db_url.startswith("sqlite"):
            Path(".logs").mkdir(parents=True, exist_ok=True)
        _engine = create_async_engine(db_url, echo=False, pool_pre_ping=True)
    return _engine


def get_session_factory() -> async_sessionmaker[AsyncSession]:
    global _session_factory
    if _session_factory is None:
        _session_factory = async_sessionmaker(
            get_engine(), expire_on_commit=False, class_=AsyncSession
        )
    return _session_factory


async def init_db() -> None:
    """Initialize schema safely: SQLite create_all in dev/tests; advisory-locked for PostgreSQL.

    In production PostgreSQL deployments, prefer `alembic upgrade head` before starting workers.
    The transaction-scoped advisory lock prevents concurrent DDL races across Uvicorn workers.
    """
    settings = get_settings()
    engine = get_engine()
    if settings.database_url.startswith("sqlite"):
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
        return

    async with engine.begin() as conn:
        if engine.dialect.name == "postgresql":
            await conn.execute(text("SELECT pg_advisory_xact_lock(742918231)"))
        await conn.run_sync(Base.metadata.create_all)


async def get_db() -> AsyncGenerator[AsyncSession, None]:
    factory = get_session_factory()
    async with factory() as session:
        yield session
