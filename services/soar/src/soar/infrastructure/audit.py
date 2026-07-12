"""Audit trail: every action outcome is persisted, so there is a tamper-evident
record of exactly what the SOAR did (or would have done, in dry-run).

For a security product this log is non-negotiable — "the automation blocked an
IP" must be attributable and reviewable. Same async-SQLAlchemy pattern as the
incident service; SQLite in tests, Postgres in prod.
"""

from __future__ import annotations

import uuid
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import UTC, datetime

from sqlalchemy import Boolean, DateTime, String, select
from sqlalchemy.ext.asyncio import (
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


class Base(DeclarativeBase):
    pass


class AuditRow(Base):
    __tablename__ = "action_audit"

    id: Mapped[str] = mapped_column(
        String(36), primary_key=True, default=lambda: str(uuid.uuid4())
    )
    incident_id: Mapped[str] = mapped_column(String(36), index=True)
    playbook_id: Mapped[str] = mapped_column(String(64))
    action: Mapped[str] = mapped_column(String(64))
    status: Mapped[str] = mapped_column(String(16))
    dry_run: Mapped[bool] = mapped_column(Boolean, default=False)
    detail: Mapped[str] = mapped_column(String(1024))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC)
    )


class Database:
    def __init__(self, dsn: str) -> None:
        self._engine = create_async_engine(dsn, future=True)
        self._sessionmaker = async_sessionmaker(self._engine, expire_on_commit=False)

    async def create_all(self) -> None:
        async with self._engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)

    @asynccontextmanager
    async def session(self) -> AsyncIterator[AsyncSession]:
        async with self._sessionmaker() as session:
            yield session

    async def dispose(self) -> None:
        await self._engine.dispose()


class AuditRepository:
    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def record(
        self,
        *,
        incident_id: str,
        playbook_id: str,
        action: str,
        status: str,
        dry_run: bool,
        detail: str,
    ) -> None:
        self._session.add(
            AuditRow(
                incident_id=incident_id,
                playbook_id=playbook_id,
                action=action,
                status=status,
                dry_run=dry_run,
                detail=detail,
            )
        )
        await self._session.commit()

    async def for_incident(self, incident_id: str) -> list[AuditRow]:
        stmt = (
            select(AuditRow)
            .where(AuditRow.incident_id == incident_id)
            .order_by(AuditRow.created_at)
        )
        return list((await self._session.execute(stmt)).scalars().all())

    async def recent(self, limit: int = 100) -> list[AuditRow]:
        stmt = select(AuditRow).order_by(AuditRow.created_at.desc()).limit(limit)
        return list((await self._session.execute(stmt)).scalars().all())
