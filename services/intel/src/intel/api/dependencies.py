"""FastAPI dependency wiring. The service is built once at startup and stored on
app.state; routes read it here, which keeps them overridable in tests."""

from __future__ import annotations

from fastapi import Request

from ..application.service import IntelService


def get_service(request: Request) -> IntelService:
    return request.app.state.intel_service
