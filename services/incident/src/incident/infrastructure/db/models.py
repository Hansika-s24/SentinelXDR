"""ORM models: incidents and the asset inventory.

The full :class:`Incident` wire model is stored as a JSON ``payload`` (source of
truth for the API/stream), while a handful of columns are promoted for querying
and indexing (status, asset, risk). This "document + projections" shape keeps the
wire contract and the queryable schema from fighting each other.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

from sqlalchemy import JSON, DateTime, Integer, String
from sqlalchemy.orm import Mapped, mapped_column

from .base import Base


def _uuid() -> str:
    return str(uuid.uuid4())


def _utcnow() -> datetime:
    return datetime.now(UTC)


class IncidentRow(Base):
    __tablename__ = "incidents"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    title: Mapped[str] = mapped_column(String(512))
    status: Mapped[str] = mapped_column(String(32), index=True, default="new")
    severity: Mapped[str] = mapped_column(String(32), default="medium")
    risk_score: Mapped[int] = mapped_column(Integer, default=0, index=True)
    asset_hostname: Mapped[str | None] = mapped_column(String(255), index=True)
    external_ref: Mapped[str | None] = mapped_column(String(255))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, onupdate=_utcnow
    )
    #: Full Incident model serialized (model_dump mode="json").
    payload: Mapped[dict] = mapped_column(JSON, default=dict)


class AssetRow(Base):
    __tablename__ = "assets"

    hostname: Mapped[str] = mapped_column(String(255), primary_key=True)
    ip: Mapped[str | None] = mapped_column(String(64))
    criticality: Mapped[str] = mapped_column(String(32), default="medium")
    owner: Mapped[str | None] = mapped_column(String(255))
    tags: Mapped[list] = mapped_column(JSON, default=list)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, onupdate=_utcnow
    )
