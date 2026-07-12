"""Inbound HTTP adapter. Thin: parse path/query, call the service, return the
Verdict. One endpoint per observable type keeps the contract obvious and lets
each validate its own input shape."""

from __future__ import annotations

from fastapi import APIRouter, Depends
from sentinel_core.schema import ObservableType, Verdict

from ..application.service import IntelService
from .dependencies import get_service
from .models import ProvidersResponse

router = APIRouter(prefix="/api/v1", tags=["intel"])


@router.get("/health")
async def health(service: IntelService = Depends(get_service)) -> dict:
    return {"status": "ok", "providers": service.active_sources()}


@router.get("/providers", response_model=ProvidersResponse)
async def providers(service: IntelService = Depends(get_service)) -> ProvidersResponse:
    enabled = service.active_sources()
    return ProvidersResponse(enabled=enabled, total=len(enabled))


@router.get("/enrich/ip", response_model=Verdict)
async def enrich_ip(ip: str, service: IntelService = Depends(get_service)) -> Verdict:
    return await service.enrich(ip, ObservableType.IP)


@router.get("/enrich/hash", response_model=Verdict)
async def enrich_hash(hash: str, service: IntelService = Depends(get_service)) -> Verdict:  # noqa: A002
    return await service.enrich(hash, ObservableType.HASH)


@router.get("/enrich/domain", response_model=Verdict)
async def enrich_domain(
    domain: str, service: IntelService = Depends(get_service)
) -> Verdict:
    return await service.enrich(domain, ObservableType.DOMAIN)


@router.get("/enrich/cve", response_model=Verdict)
async def enrich_cve(cve: str, service: IntelService = Depends(get_service)) -> Verdict:
    return await service.enrich(cve, ObservableType.CVE)
