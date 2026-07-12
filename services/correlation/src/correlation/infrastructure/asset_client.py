"""Asset-criticality lookup behind a Protocol.

Criticality feeds the risk scorer (activity on a crown-jewel host outranks the
same activity on a test VM). The authoritative inventory lives in the incident
service, so in production this is an HTTP client to it; tests and the
scorer-in-isolation use the static/default implementations.
"""

from __future__ import annotations

import logging
from typing import Protocol

import httpx
from sentinel_core.schema import AssetCriticality

logger = logging.getLogger(__name__)


class AssetCriticalityProvider(Protocol):
    async def criticality_for(self, hostname: str | None) -> AssetCriticality: ...


class DefaultCriticality:
    """Everything is MEDIUM. Safe default when no inventory is wired up."""

    def __init__(self, default: AssetCriticality = AssetCriticality.MEDIUM) -> None:
        self._default = default

    async def criticality_for(self, hostname: str | None) -> AssetCriticality:
        return self._default


class StaticCriticality:
    """Lookup from an in-memory map; unknown hosts fall back to a default."""

    def __init__(
        self,
        mapping: dict[str, AssetCriticality],
        default: AssetCriticality = AssetCriticality.MEDIUM,
    ) -> None:
        self._mapping = mapping
        self._default = default

    async def criticality_for(self, hostname: str | None) -> AssetCriticality:
        if not hostname:
            return self._default
        return self._mapping.get(hostname, self._default)


class HttpAssetClient:
    """Queries the incident service's asset inventory. Any failure degrades to
    MEDIUM so scoring never blocks on inventory being reachable."""

    def __init__(self, base_url: str, client: httpx.AsyncClient) -> None:
        self._base = base_url.rstrip("/")
        self._client = client

    async def criticality_for(self, hostname: str | None) -> AssetCriticality:
        if not hostname:
            return AssetCriticality.MEDIUM
        try:
            resp = await self._client.get(f"{self._base}/api/v1/assets/{hostname}")
            if resp.status_code == 404:
                return AssetCriticality.MEDIUM
            resp.raise_for_status()
            return AssetCriticality(resp.json()["criticality"])
        except Exception as exc:  # noqa: BLE001
            logger.warning("asset lookup failed for %s: %s", hostname, exc)
            return AssetCriticality.MEDIUM
