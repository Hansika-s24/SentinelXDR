"""FastAPI dependency wiring for the incident service."""

from __future__ import annotations

from fastapi import Request

from ..application.asset_service import AssetService
from ..application.service import IncidentService


def get_incident_service(request: Request) -> IncidentService:
    return request.app.state.incident_service


def get_asset_service(request: Request) -> AssetService:
    return request.app.state.asset_service
