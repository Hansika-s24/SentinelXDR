"""Inbound API DTOs. Kept separate from the domain UnifiedEvent so the wire
contract and the internal model can evolve independently."""

from __future__ import annotations

from pydantic import BaseModel, Field
from sentinel_core.schema import SourceSystem, UnifiedEvent


class NormalizeRequest(BaseModel):
    source: SourceSystem
    raw: dict = Field(..., description="A single raw record from the sensor")


class NormalizeBatchRequest(BaseModel):
    source: SourceSystem
    records: list[dict] = Field(..., min_length=1)


class NormalizeBatchResponse(BaseModel):
    events: list[UnifiedEvent]
    errors: list[dict]
    total: int
    succeeded: int
    failed: int
