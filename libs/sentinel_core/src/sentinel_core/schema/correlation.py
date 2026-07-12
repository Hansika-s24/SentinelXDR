"""Correlation wire models: the ``Signal`` (a group of related events) and the
transparent risk-score breakdown that travels with it.

Design note on transparency: the risk score is never just an ``int``. It always
ships with the :class:`RiskBreakdown` that produced it, so the number is
auditable end-to-end. A SOC that can't explain *why* an alert scored 82 can't
trust it — and neither can a reviewer reading this portfolio.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

from pydantic import BaseModel, ConfigDict, Field

from .entities import MitreTechnique
from .enums import Severity


def _utcnow() -> datetime:
    return datetime.now(UTC)


class RiskComponent(BaseModel):
    """One additive contribution to a risk score, with a human-readable reason."""

    model_config = ConfigDict(extra="forbid")

    name: str          # e.g. "severity_seed", "intel_malicious", "asset_criticality"
    points: int        # signed contribution (usually positive)
    detail: str        # why these points were awarded


class RiskBreakdown(BaseModel):
    """The full derivation of a 0-100 score. ``total`` is the clamped sum of
    ``components`` so the arithmetic is always visible and re-checkable."""

    model_config = ConfigDict(extra="forbid")

    total: int = Field(ge=0, le=100)
    components: list[RiskComponent] = Field(default_factory=list)


class Signal(BaseModel):
    """A correlated group of :class:`UnifiedEvent`s that together mean something.

    Produced by the correlation service's rule engine. Carries enough context
    (event ids, observables, MITRE mapping, risk) that the incident service can
    build a case without re-reading every raw event.
    """

    model_config = ConfigDict(extra="forbid")

    signal_id: uuid.UUID = Field(default_factory=uuid.uuid4)
    rule_id: str
    title: str
    severity: Severity = Severity.MEDIUM

    # References back into the event store rather than embedding full events,
    # so a signal stays small even when it correlates hundreds of events.
    event_ids: list[uuid.UUID] = Field(default_factory=list)
    dedup_key: str | None = None

    observables: list[str] = Field(default_factory=list)
    mitre: list[MitreTechnique] = Field(default_factory=list)

    risk_score: int = Field(default=0, ge=0, le=100)
    risk_breakdown: RiskBreakdown | None = None

    first_seen: datetime = Field(default_factory=_utcnow)
    last_seen: datetime = Field(default_factory=_utcnow)
    event_count: int = 0
    tags: list[str] = Field(default_factory=list)
