"""Application/use-case layer.

Orchestrates the domain (registry + normalizers) and the infrastructure (event
bus) without either knowing about the other. This is where the transaction
script lives: normalize -> publish. Kept thin and I/O-boundary-aware so it's
easy to unit test with a fake bus.
"""

from __future__ import annotations

import logging

from sentinel_core.schema import SourceSystem, UnifiedEvent

from ..domain.base import NormalizationError, NormalizerRegistry
from ..infrastructure.event_bus import EventPublisher

logger = logging.getLogger(__name__)


class NormalizationService:
    def __init__(
        self,
        registry: NormalizerRegistry,
        publisher: EventPublisher | None = None,
    ) -> None:
        self._registry = registry
        self._publisher = publisher

    async def normalize(self, source: SourceSystem, raw: dict) -> UnifiedEvent:
        normalizer = self._registry.get(source)
        event = normalizer.normalize(raw)
        if self._publisher is not None:
            await self._publisher.publish(event)
        return event

    async def normalize_batch(
        self, source: SourceSystem, records: list[dict]
    ) -> tuple[list[UnifiedEvent], list[dict]]:
        """Normalize many records, isolating failures.

        Returns (events, errors) so one malformed record never sinks a batch —
        essential when ingesting from noisy, real-world sensors.
        """
        events: list[UnifiedEvent] = []
        errors: list[dict] = []
        for index, raw in enumerate(records):
            try:
                events.append(await self.normalize(source, raw))
            except NormalizationError as exc:
                logger.warning("normalization failed for record %d: %s", index, exc)
                errors.append({"index": index, "error": str(exc)})
        return events, errors

    def supported_sources(self) -> list[SourceSystem]:
        return self._registry.supported()
