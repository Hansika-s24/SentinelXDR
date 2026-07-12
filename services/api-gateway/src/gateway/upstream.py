"""Client to the upstream microservices, behind a Protocol.

The gateway is a Backend-For-Frontend: it fans out to intel/incident/ai-analyst/
reporting and composes their responses into dashboard-shaped payloads. Hiding
that behind ``Upstream`` means the routes are testable with a fake that returns
canned data — no upstream services need to be running.
"""

from __future__ import annotations

import logging
from typing import Protocol

import httpx

from .config import GatewaySettings

logger = logging.getLogger(__name__)


class Upstream(Protocol):
    async def list_incidents(self, limit: int = 100) -> list[dict]: ...
    async def get_incident(self, incident_id: str) -> dict | None: ...
    async def analyze(self, incident: dict) -> dict: ...
    async def report_stats(self, incidents: list[dict]) -> dict: ...
    async def list_assets(self) -> list[dict]: ...
    async def enrich_ip(self, ip: str) -> dict: ...


class HttpUpstream:
    def __init__(self, settings: GatewaySettings, client: httpx.AsyncClient) -> None:
        self._s = settings
        self._c = client

    async def _get(self, url: str, **kw) -> httpx.Response:
        resp = await self._c.get(url, **kw)
        resp.raise_for_status()
        return resp

    async def list_incidents(self, limit: int = 100) -> list[dict]:
        r = await self._get(
            f"{self._s.incident_url}/api/v1/incidents", params={"limit": limit}
        )
        return r.json()

    async def get_incident(self, incident_id: str) -> dict | None:
        try:
            r = await self._get(f"{self._s.incident_url}/api/v1/incidents/{incident_id}")
            return r.json()
        except httpx.HTTPStatusError as exc:
            if exc.response.status_code == 404:
                return None
            raise

    async def analyze(self, incident: dict) -> dict:
        r = await self._c.post(f"{self._s.ai_analyst_url}/api/v1/analyze", json=incident)
        r.raise_for_status()
        return r.json()

    async def report_stats(self, incidents: list[dict]) -> dict:
        r = await self._c.post(
            f"{self._s.reporting_url}/api/v1/report/stats", json={"incidents": incidents}
        )
        r.raise_for_status()
        return r.json()

    async def list_assets(self) -> list[dict]:
        r = await self._get(f"{self._s.incident_url}/api/v1/assets")
        return r.json()

    async def enrich_ip(self, ip: str) -> dict:
        r = await self._get(f"{self._s.intel_url}/api/v1/enrich/ip", params={"ip": ip})
        return r.json()
