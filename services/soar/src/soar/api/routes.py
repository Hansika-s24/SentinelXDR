"""Inbound HTTP adapter. The POST /run endpoint executes playbooks for an
incident synchronously (used by the replay demo + tests), returning the action
results so you can see the dry-run decisions."""

from __future__ import annotations

from fastapi import APIRouter, Depends
from sentinel_core.schema import Incident

from ..application.service import SoarService
from .dependencies import get_service

router = APIRouter(prefix="/api/v1", tags=["soar"])


@router.get("/health")
async def health(service: SoarService = Depends(get_service)) -> dict:
    return {
        "status": "ok",
        "playbooks": len(service._engine.playbooks),
        "actions_enabled": service._settings.soar_actions_enabled,
    }


@router.get("/playbooks")
async def playbooks(service: SoarService = Depends(get_service)) -> list[dict]:
    return [
        {"id": pb.id, "title": pb.title, "actions": [a.type for a in pb.actions]}
        for pb in service._engine.playbooks
    ]


@router.post("/run")
async def run(
    incident: Incident, service: SoarService = Depends(get_service)
) -> list[dict]:
    results = await service.handle_incident(incident)
    return [
        {
            "action": r.action,
            "status": r.status.value,
            "dry_run": r.dry_run,
            "detail": r.detail,
        }
        for r in results
    ]


@router.get("/audit")
async def audit(
    limit: int = 100, service: SoarService = Depends(get_service)
) -> list[dict]:
    return await service.recent_audit(limit)


@router.get("/audit/{incident_id}")
async def audit_for(
    incident_id: str, service: SoarService = Depends(get_service)
) -> list[dict]:
    return await service.audit_for(incident_id)
