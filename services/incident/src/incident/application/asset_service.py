"""Asset-inventory use cases. Thin wrapper over the AssetRepository so the API
and the correlation service's HTTP client share one code path."""

from __future__ import annotations

from sentinel_core.schema import AssetCriticality

from ..infrastructure.db.base import Database
from ..infrastructure.db.repository import AssetRepository


class AssetService:
    def __init__(self, db: Database) -> None:
        self._db = db

    async def upsert(
        self,
        hostname: str,
        *,
        ip: str | None = None,
        criticality: AssetCriticality = AssetCriticality.MEDIUM,
        owner: str | None = None,
        tags: list[str] | None = None,
    ) -> None:
        async with self._db.session() as session:
            await AssetRepository(session).upsert(
                hostname, ip=ip, criticality=criticality, owner=owner, tags=tags
            )

    async def criticality_for(self, hostname: str) -> AssetCriticality:
        async with self._db.session() as session:
            return await AssetRepository(session).criticality_for(hostname)

    async def get(self, hostname: str) -> dict | None:
        async with self._db.session() as session:
            row = await AssetRepository(session).get(hostname)
            if row is None:
                return None
            return {
                "hostname": row.hostname,
                "ip": row.ip,
                "criticality": row.criticality,
                "owner": row.owner,
                "tags": row.tags,
            }

    async def list(self) -> list[dict]:
        async with self._db.session() as session:
            rows = await AssetRepository(session).list()
            return [
                {
                    "hostname": r.hostname,
                    "ip": r.ip,
                    "criticality": r.criticality,
                    "owner": r.owner,
                    "tags": r.tags,
                }
                for r in rows
            ]
