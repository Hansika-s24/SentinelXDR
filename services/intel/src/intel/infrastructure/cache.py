"""Response cache behind a Protocol so the service never knows if it's talking
to Redis or an in-memory dict.

Caching is keyed per (provider, observable-type, observable). Two wins: we stay
under free-tier rate limits, and the enrichment service can re-ask about the
same indicator cheaply when it recurs across many events.
"""

from __future__ import annotations

import time
from typing import Protocol

from sentinel_core.schema import ProviderReport


class IntelCache(Protocol):
    async def get(self, key: str) -> ProviderReport | None: ...
    async def set(self, key: str, report: ProviderReport, ttl: int) -> None: ...


def cache_key(provider: str, otype: str, observable: str) -> str:
    return f"intel:{provider}:{otype}:{observable.lower()}"


class InMemoryCache:
    """Dict-backed cache with TTL. Used by tests and single-process demos."""

    def __init__(self) -> None:
        self._store: dict[str, tuple[float, str]] = {}

    async def get(self, key: str) -> ProviderReport | None:
        hit = self._store.get(key)
        if hit is None:
            return None
        expires_at, payload = hit
        if time.monotonic() >= expires_at:
            self._store.pop(key, None)
            return None
        report = ProviderReport.model_validate_json(payload)
        report.cached = True
        return report

    async def set(self, key: str, report: ProviderReport, ttl: int) -> None:
        self._store[key] = (time.monotonic() + ttl, report.model_dump_json())


class RedisCache:
    """Redis-backed cache. Stores the serialized report with native key TTL."""

    def __init__(self, redis_client) -> None:
        self._redis = redis_client

    async def get(self, key: str) -> ProviderReport | None:
        payload = await self._redis.get(key)
        if payload is None:
            return None
        report = ProviderReport.model_validate_json(payload)
        report.cached = True
        return report

    async def set(self, key: str, report: ProviderReport, ttl: int) -> None:
        await self._redis.set(key, report.model_dump_json(), ex=ttl)
