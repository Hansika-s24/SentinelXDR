"""The UnifiedEvent: the single internal representation every sensor is
normalized into. This is the most important contract in SentinelXDR — the
correlation engine, risk scorer, MITRE mapper and dashboards depend only on
this model and never on a raw source format.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

from pydantic import BaseModel, ConfigDict, Field

from .entities import (
    Actor,
    FileInfo,
    Host,
    MitreTechnique,
    NetworkEndpoint,
    NetworkInfo,
    Process,
)
from .enums import EventCategory, EventOutcome, Severity, SourceSystem


def _utcnow() -> datetime:
    return datetime.now(UTC)


class UnifiedEvent(BaseModel):
    """A single normalized security event.

    ``raw`` preserves the original record so nothing is ever lost in
    normalization — analysts and re-processing jobs can always recover the
    source of truth.
    """

    model_config = ConfigDict(extra="forbid")

    # --- identity & provenance ------------------------------------------
    event_id: uuid.UUID = Field(default_factory=uuid.uuid4)
    source: SourceSystem = SourceSystem.UNKNOWN
    timestamp: datetime                       # when the event occurred
    ingested_at: datetime = Field(default_factory=_utcnow)

    # --- classification --------------------------------------------------
    category: EventCategory = EventCategory.OTHER
    action: str | None = None                 # short verb, e.g. "process_create"
    outcome: EventOutcome = EventOutcome.UNKNOWN
    severity: Severity = Severity.INFORMATIONAL
    message: str | None = None

    # --- entities --------------------------------------------------------
    host: Host = Field(default_factory=Host)
    source_endpoint: NetworkEndpoint = Field(default_factory=NetworkEndpoint)
    destination_endpoint: NetworkEndpoint = Field(default_factory=NetworkEndpoint)
    actor: Actor = Field(default_factory=Actor)
    process: Process = Field(default_factory=Process)
    file: FileInfo = Field(default_factory=FileInfo)
    network: NetworkInfo = Field(default_factory=NetworkInfo)

    # --- intel / analytics (populated by enrichment & mapping stages) ----
    mitre: list[MitreTechnique] = Field(default_factory=list)
    observables: list[str] = Field(default_factory=list)  # IPs, domains, hashes
    tags: list[str] = Field(default_factory=list)
    risk_score: int = Field(default=0, ge=0, le=100)

    # --- source of truth -------------------------------------------------
    raw: dict = Field(default_factory=dict, repr=False)

    def dedup_key(self) -> str:
        """Stable key for detection deduplication in the correlation engine.

        Two events with the same source, action, host and primary endpoints
        collapse to one, which is what stops a noisy sensor from creating a
        thousand identical incidents.
        """
        parts = [
            self.source.value,
            self.action or "",
            self.host.hostname or self.host.ip or "",
            self.source_endpoint.ip or "",
            self.destination_endpoint.ip or "",
        ]
        return "|".join(parts)
