"""Inbound HTTP adapter for report generation."""

from __future__ import annotations

from datetime import UTC, datetime

from fastapi import APIRouter, Depends, Request, Response
from pydantic import BaseModel, Field
from sentinel_core.schema import Incident

from ..application.service import ReportingService
from ..domain.report import ReportStats, compute_stats

router = APIRouter(prefix="/api/v1", tags=["reporting"])


class ReportRequest(BaseModel):
    incidents: list[Incident] = Field(default_factory=list)
    title: str = "Security Operations Summary"


def get_service(request: Request) -> ReportingService:
    return request.app.state.reporting_service


@router.get("/health")
async def health() -> dict:
    return {"status": "ok"}


@router.post("/report/stats", response_model=ReportStats)
async def stats(body: ReportRequest) -> ReportStats:
    """Return just the computed statistics (JSON) — handy for the dashboard."""
    return compute_stats(body.incidents)


@router.post("/report")
async def report(
    body: ReportRequest, service: ReportingService = Depends(get_service)
) -> Response:
    """Render the executive report. Content-type depends on the active renderer
    (application/pdf with WeasyPrint, text/html in the fallback)."""
    content = service.build_report(
        body.incidents, generated_at=datetime.now(UTC), title=body.title
    )
    return Response(content=content, media_type=service.media_type)
