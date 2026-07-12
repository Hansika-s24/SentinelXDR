"""Inbound HTTP adapter. Stream-driven, plus a debug /correlate that runs a
batch of events through the engine synchronously and returns the signals —
invaluable for the detection-validation harness and the replay demo."""

from __future__ import annotations

from fastapi import APIRouter, Depends
from sentinel_core.schema import Signal, UnifiedEvent

from ..application.service import CorrelationService
from .dependencies import get_service

router = APIRouter(prefix="/api/v1", tags=["correlation"])


@router.get("/health")
async def health(service: CorrelationService = Depends(get_service)) -> dict:
    return {"status": "ok", "rules": len(service._engine.rules)}


@router.get("/rules")
async def rules(service: CorrelationService = Depends(get_service)) -> list[dict]:
    return [
        {"id": r.id, "title": r.title, "severity": r.severity.value, "mitre": r.mitre}
        for r in service._engine.rules
    ]


@router.post("/correlate", response_model=list[Signal])
async def correlate(
    events: list[UnifiedEvent], service: CorrelationService = Depends(get_service)
) -> list[Signal]:
    """Feed events through correlation in order and return every signal raised."""
    signals: list[Signal] = []
    for event in events:
        signals.extend(await service.process_event(event))
    return signals
