"""FastAPI dependency wiring."""

from __future__ import annotations

from fastapi import Request

from ..application.service import SoarService


def get_service(request: Request) -> SoarService:
    return request.app.state.soar_service
