"""FastAPI dependency wiring."""

from __future__ import annotations

from fastapi import Request

from ..application.service import AnalystService


def get_service(request: Request) -> AnalystService:
    return request.app.state.analyst_service
