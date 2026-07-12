"""Inbound HTTP adapter. The enrichment service is stream-driven, but it also
exposes a synchronous /enrich endpoint: invaluable for the replay demo and for
debugging "what would this event look like enriched?" without touching Redis."""

from __future__ import annotations

from fastapi import APIRouter, Depends
from sentinel_core.schema import UnifiedEvent

from ..application.service import EnrichmentService
from .dependencies import get_service

router = APIRouter(prefix="/api/v1", tags=["enrichment"])


@router.get("/health")
async def health() -> dict:
    return {"status": "ok"}


@router.post("/enrich", response_model=UnifiedEvent)
async def enrich(
    event: UnifiedEvent, service: EnrichmentService = Depends(get_service)
) -> UnifiedEvent:
    return await service.enrich_one(event)
