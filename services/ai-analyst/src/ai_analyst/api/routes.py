"""Inbound HTTP adapter: POST an incident, get a structured analyst report."""

from __future__ import annotations

from fastapi import APIRouter, Depends
from sentinel_core.schema import Incident

from ..application.service import AnalystService
from ..domain.report import AnalystReport
from .dependencies import get_service

router = APIRouter(prefix="/api/v1", tags=["ai-analyst"])


@router.get("/health")
async def health() -> dict:
    return {"status": "ok"}


@router.post("/analyze", response_model=AnalystReport)
async def analyze(
    incident: Incident, service: AnalystService = Depends(get_service)
) -> AnalystReport:
    return await service.analyze(incident)
