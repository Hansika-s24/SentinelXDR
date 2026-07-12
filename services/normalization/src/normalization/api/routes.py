"""Inbound HTTP adapter. Thin: translate HTTP <-> application service, no
business logic here."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, status
from sentinel_core.schema import SourceSystem, UnifiedEvent

from ..application.service import NormalizationService
from ..domain.base import NormalizationError
from .dependencies import get_service
from .models import (
    NormalizeBatchRequest,
    NormalizeBatchResponse,
    NormalizeRequest,
)

router = APIRouter(prefix="/api/v1", tags=["normalization"])


@router.get("/health")
async def health() -> dict:
    return {"status": "ok"}


@router.get("/sources", response_model=list[SourceSystem])
async def supported_sources(
    service: NormalizationService = Depends(get_service),
) -> list[SourceSystem]:
    return service.supported_sources()


@router.post("/normalize", response_model=UnifiedEvent)
async def normalize(
    request: NormalizeRequest,
    service: NormalizationService = Depends(get_service),
) -> UnifiedEvent:
    try:
        return await service.normalize(request.source, request.raw)
    except NormalizationError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)
        ) from exc


@router.post("/normalize/batch", response_model=NormalizeBatchResponse)
async def normalize_batch(
    request: NormalizeBatchRequest,
    service: NormalizationService = Depends(get_service),
) -> NormalizeBatchResponse:
    events, errors = await service.normalize_batch(request.source, request.records)
    return NormalizeBatchResponse(
        events=events,
        errors=errors,
        total=len(request.records),
        succeeded=len(events),
        failed=len(errors),
    )
