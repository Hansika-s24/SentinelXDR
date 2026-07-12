"""Inbound HTTP adapter: incidents (read + ingest) and the asset inventory.

The POST /incidents/from-signal endpoint lets the detection harness and replay
tool drive incident creation synchronously, without going through Redis."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException
from sentinel_core.schema import Incident, Signal

from ..application.asset_service import AssetService
from ..application.service import IncidentService
from .dependencies import get_asset_service, get_incident_service
from .models import AssetUpsertRequest

router = APIRouter(prefix="/api/v1", tags=["incident"])


@router.get("/health")
async def health() -> dict:
    return {"status": "ok"}


@router.get("/incidents", response_model=list[Incident])
async def list_incidents(
    limit: int = 100, service: IncidentService = Depends(get_incident_service)
) -> list[Incident]:
    return await service.list_incidents(limit)


@router.get("/incidents/{incident_id}", response_model=Incident)
async def get_incident(
    incident_id: str, service: IncidentService = Depends(get_incident_service)
) -> Incident:
    incident = await service.get_incident(incident_id)
    if incident is None:
        raise HTTPException(status_code=404, detail="incident not found")
    return incident


@router.post("/incidents/from-signal", response_model=Incident | None)
async def from_signal(
    signal: Signal, service: IncidentService = Depends(get_incident_service)
) -> Incident | None:
    return await service.handle_signal(signal)


# --- asset inventory -----------------------------------------------------


@router.get("/assets")
async def list_assets(service: AssetService = Depends(get_asset_service)) -> list[dict]:
    return await service.list()


@router.get("/assets/{hostname}")
async def get_asset(
    hostname: str, service: AssetService = Depends(get_asset_service)
) -> dict:
    asset = await service.get(hostname)
    if asset is None:
        raise HTTPException(status_code=404, detail="asset not found")
    return asset


@router.put("/assets/{hostname}")
async def upsert_asset(
    hostname: str,
    body: AssetUpsertRequest,
    service: AssetService = Depends(get_asset_service),
) -> dict:
    await service.upsert(
        hostname,
        ip=body.ip,
        criticality=body.criticality,
        owner=body.owner,
        tags=body.tags,
    )
    return {"status": "ok", "hostname": hostname}
