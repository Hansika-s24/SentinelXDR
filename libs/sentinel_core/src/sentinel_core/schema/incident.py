"""Incident wire models: the case object the SOAR, AI-analyst, reporting and
gateway services all consume.

The incident service owns the *persistent* representation (SQLAlchemy rows +
history); this is the immutable snapshot that flows on the stream and over the
API. Keeping them separate means the DB schema can evolve without breaking the
wire contract other services depend on.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from enum import Enum

from pydantic import BaseModel, ConfigDict, Field

from .correlation import Signal
from .enums import Severity


def _utcnow() -> datetime:
    return datetime.now(UTC)


class IncidentStatus(str, Enum):
    NEW = "new"
    TRIAGED = "triaged"
    IN_PROGRESS = "in_progress"
    CONTAINED = "contained"
    RESOLVED = "resolved"
    CLOSED = "closed"


class AssetCriticality(str, Enum):
    """Business importance of an asset, used as a risk-score multiplier.

    A malicious-IP hit on a domain controller must outrank the same hit on a
    test VM; criticality is how that judgement enters the score transparently.
    """

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CROWN_JEWEL = "crown_jewel"

    @property
    def bonus(self) -> int:
        """Risk points contributed by hosting the activity on this asset."""
        return {
            AssetCriticality.LOW: 0,
            AssetCriticality.MEDIUM: 5,
            AssetCriticality.HIGH: 12,
            AssetCriticality.CROWN_JEWEL: 20,
        }[self]


class TimelineEntry(BaseModel):
    """One ordered, deduplicated moment in an incident's history."""

    model_config = ConfigDict(extra="forbid")

    timestamp: datetime
    kind: str          # "event", "signal", "note", "action"
    summary: str
    ref_id: str | None = None   # event_id / signal_id / action_id it points at


class Incident(BaseModel):
    """A security case aggregating one or more correlated signals."""

    model_config = ConfigDict(extra="forbid")

    incident_id: uuid.UUID = Field(default_factory=uuid.uuid4)
    title: str
    status: IncidentStatus = IncidentStatus.NEW
    severity: Severity = Severity.MEDIUM
    risk_score: int = Field(default=0, ge=0, le=100)

    signals: list[Signal] = Field(default_factory=list)
    timeline: list[TimelineEntry] = Field(default_factory=list)

    # Primary asset the incident is about, if resolvable — drives criticality.
    asset_id: str | None = None
    asset_hostname: str | None = None

    observables: list[str] = Field(default_factory=list)
    tags: list[str] = Field(default_factory=list)

    created_at: datetime = Field(default_factory=_utcnow)
    updated_at: datetime = Field(default_factory=_utcnow)

    # External case-management sync (TheHive). None until synced.
    external_ref: str | None = None
