"""Outbound port for publishing normalized events downstream.

Two implementations:
- :class:`RedisStreamPublisher` for production (Redis Streams give us consumer
  groups so enrichment/correlation can scale horizontally).
- :class:`InMemoryPublisher` for tests and local runs with no Redis.

The service depends on the :class:`EventPublisher` Protocol, not a concrete
class — dependency inversion, so swapping transports never touches use cases.
"""

from __future__ import annotations

from typing import Protocol

from sentinel_core.schema import UnifiedEvent


class EventPublisher(Protocol):
    async def publish(self, event: UnifiedEvent) -> None: ...


class InMemoryPublisher:
    """Collects events in a list. Useful for unit tests and local demos."""

    def __init__(self) -> None:
        self.events: list[UnifiedEvent] = []

    async def publish(self, event: UnifiedEvent) -> None:
        self.events.append(event)


class RedisStreamPublisher:
    """Publishes events as entries on a Redis Stream."""

    def __init__(self, redis_client, stream: str) -> None:
        self._redis = redis_client
        self._stream = stream

    async def publish(self, event: UnifiedEvent) -> None:
        # Single JSON payload keeps the stream schema stable across schema
        # evolution; consumers parse UnifiedEvent.model_validate_json.
        await self._redis.xadd(
            self._stream,
            {"event": event.model_dump_json()},
        )
