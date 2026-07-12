"""Use-case layer: enrich one event, and run the stream-consuming loop.

``enrich_one`` is the reusable core (used by the consumer loop, the debug API,
and the tests). The loop is just: read normalized event -> enrich_one ->
publish enriched -> ack. Keeping enrich_one pure-of-transport means the whole
enrichment behaviour is testable without Redis.
"""

from __future__ import annotations

import asyncio
import logging

from sentinel_core.schema import ObservableType, UnifiedEvent, Verdict
from sentinel_core.streaming import StreamConsumer, StreamProducer

from ..domain.enricher import enrich_event
from ..domain.extract import extract_observables
from ..infrastructure.geoip import GeoIpLookup
from ..infrastructure.intel_client import IntelClient

logger = logging.getLogger(__name__)


class EnrichmentService:
    def __init__(
        self,
        intel: IntelClient,
        geoip: GeoIpLookup,
        *,
        max_observables: int = 25,
    ) -> None:
        self._intel = intel
        self._geoip = geoip
        self._max = max_observables

    async def enrich_one(self, event: UnifiedEvent) -> UnifiedEvent:
        """Extract observables, fetch verdicts concurrently, fold them in."""
        observables = extract_observables(event)[: self._max]
        verdicts: list[Verdict] = list(
            await asyncio.gather(
                *(self._intel.enrich(value, otype) for value, otype in observables)
            )
        )
        return enrich_event(event, verdicts, self._geoip.country)

    async def run(
        self,
        consumer: StreamConsumer,
        producer: StreamProducer,
        *,
        stop: asyncio.Event | None = None,
    ) -> None:
        """Long-running consume/enrich/publish loop with at-least-once semantics.

        Enrich then publish then ack: a crash before ack simply reprocesses the
        event, which is safe because enrichment is idempotent.
        """
        await consumer.ensure_group()
        stop = stop or asyncio.Event()
        while not stop.is_set():
            saw_message = False
            async for message in consumer.read():
                saw_message = True
                raw = message.fields.get("event")
                if raw is None:
                    await consumer.ack(message.id)
                    continue
                try:
                    event = UnifiedEvent.model_validate_json(raw)
                    enriched = await self.enrich_one(event)
                    await producer.publish_json(enriched.model_dump_json())
                except Exception:  # noqa: BLE001 - never let one bad event kill the loop
                    logger.exception("enrichment failed for message %s", message.id)
                finally:
                    await consumer.ack(message.id)
            # Yield to the event loop between polls. Essential when the broker
            # returns immediately (block_ms=0 or an empty stream) — without it
            # this loop would starve every other task, including shutdown.
            if not saw_message:
                await asyncio.sleep(0)


# Convenience for callers that only have observable pairs (e.g. debug tooling).
async def lookup_all(
    intel: IntelClient, observables: list[tuple[str, ObservableType]]
) -> list[Verdict]:
    return list(await asyncio.gather(*(intel.enrich(v, t) for v, t in observables)))
