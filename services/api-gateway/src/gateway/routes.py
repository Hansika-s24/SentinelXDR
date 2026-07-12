"""BFF routes: auth, aggregated dashboard data, and the live WebSocket feed."""

from __future__ import annotations

from fastapi import (
    APIRouter,
    Depends,
    HTTPException,
    Request,
    WebSocket,
    WebSocketDisconnect,
)
from fastapi.security import OAuth2PasswordRequestForm

from .config import GatewaySettings
from .security import authenticate, create_token, require_user, verify_token_value
from .upstream import Upstream

router = APIRouter(prefix="/api/v1", tags=["gateway"])


def _settings(request: Request) -> GatewaySettings:
    return request.app.state.settings


def _upstream(request: Request) -> Upstream:
    return request.app.state.upstream


@router.get("/health")
async def health() -> dict:
    return {"status": "ok"}


@router.post("/auth/login")
async def login(request: Request, form: OAuth2PasswordRequestForm = Depends()) -> dict:
    settings = _settings(request)
    if not authenticate(settings, form.username, form.password):
        raise HTTPException(status_code=401, detail="invalid credentials")
    return {"access_token": create_token(settings, form.username), "token_type": "bearer"}


@router.get("/incidents")
async def incidents(
    limit: int = 100,
    user: str = Depends(require_user),
    upstream: Upstream = Depends(_upstream),
) -> list[dict]:
    return await upstream.list_incidents(limit)


@router.get("/incidents/{incident_id}")
async def incident_detail(
    incident_id: str,
    user: str = Depends(require_user),
    upstream: Upstream = Depends(_upstream),
) -> dict:
    """Compose the incident with its AI analysis — one call for the detail view."""
    incident = await upstream.get_incident(incident_id)
    if incident is None:
        raise HTTPException(status_code=404, detail="incident not found")
    analysis = await upstream.analyze(incident)
    return {"incident": incident, "analysis": analysis}


@router.get("/dashboard")
async def dashboard(
    user: str = Depends(require_user), upstream: Upstream = Depends(_upstream)
) -> dict:
    """Everything the landing dashboard needs in a single aggregated payload."""
    incidents = await upstream.list_incidents(200)
    stats = await upstream.report_stats(incidents)
    return {
        "stats": stats,
        "recent_incidents": incidents[:10],
        "open_count": sum(
            1 for i in incidents if i.get("status") in ("new", "triaged", "in_progress")
        ),
    }


@router.get("/assets")
async def assets(
    user: str = Depends(require_user), upstream: Upstream = Depends(_upstream)
) -> list[dict]:
    return await upstream.list_assets()


@router.get("/enrich/ip")
async def enrich_ip(
    ip: str,
    user: str = Depends(require_user),
    upstream: Upstream = Depends(_upstream),
) -> dict:
    return await upstream.enrich_ip(ip)


@router.websocket("/ws/incidents")
async def ws_incidents(websocket: WebSocket) -> None:
    """Live incident feed. Auth via ?token= query param (WS can't use headers)."""
    settings: GatewaySettings = websocket.app.state.settings
    manager = websocket.app.state.connection_manager
    token = websocket.query_params.get("token", "")
    if not verify_token_value(settings, token):
        await websocket.close(code=1008)  # policy violation
        return
    await manager.connect(websocket)
    try:
        while True:
            # We only push; reading keeps the connection alive and detects close.
            await websocket.receive_text()
    except WebSocketDisconnect:
        await manager.disconnect(websocket)
