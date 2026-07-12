"""FastAPI dependency wiring. The service is built once at startup and stored on
app.state; this indirection keeps routes testable via dependency_overrides."""

from __future__ import annotations

from fastapi import Request

from ..application.service import NormalizationService


def get_service(request: Request) -> NormalizationService:
    return request.app.state.normalization_service
