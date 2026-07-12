"""API DTOs for the incident service."""

from __future__ import annotations

from pydantic import BaseModel, Field
from sentinel_core.schema import AssetCriticality


class AssetUpsertRequest(BaseModel):
    hostname: str
    ip: str | None = None
    criticality: AssetCriticality = AssetCriticality.MEDIUM
    owner: str | None = None
    tags: list[str] = Field(default_factory=list)
