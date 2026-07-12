"""API DTOs for the intel service."""

from __future__ import annotations

from pydantic import BaseModel


class ProvidersResponse(BaseModel):
    """What the service can actually answer with, given configured keys."""

    enabled: list[str]
    total: int
