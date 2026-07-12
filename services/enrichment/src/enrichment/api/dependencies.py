"""FastAPI dependency wiring."""

from __future__ import annotations

from fastapi import Request

from ..application.service import EnrichmentService


def get_service(request: Request) -> EnrichmentService:
    return request.app.state.enrichment_service
