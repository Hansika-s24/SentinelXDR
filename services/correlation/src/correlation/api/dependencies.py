"""FastAPI dependency wiring."""

from __future__ import annotations

from fastapi import Request

from ..application.service import CorrelationService


def get_service(request: Request) -> CorrelationService:
    return request.app.state.correlation_service
