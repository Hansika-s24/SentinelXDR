"""Async SQLAlchemy engine/session plumbing.

One declarative ``Base`` for all models, and a small helper to build an async
engine + session factory. Prod uses asyncpg (Postgres); tests use aiosqlite
(in-memory) — same ORM code, no Postgres required to run the suite.
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from sqlalchemy.ext.asyncio import (
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.orm import DeclarativeBase


class Base(DeclarativeBase):
    pass


class Database:
    def __init__(self, dsn: str, echo: bool = False) -> None:
        self._engine = create_async_engine(dsn, echo=echo, future=True)
        self._sessionmaker = async_sessionmaker(self._engine, expire_on_commit=False)

    @property
    def engine(self):
        return self._engine

    async def create_all(self) -> None:
        """Create tables directly. Used by tests and first-run bootstrap; prod
        schema changes go through Alembic migrations instead."""
        async with self._engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)

    @asynccontextmanager
    async def session(self) -> AsyncIterator[AsyncSession]:
        async with self._sessionmaker() as session:
            yield session

    async def dispose(self) -> None:
        await self._engine.dispose()
