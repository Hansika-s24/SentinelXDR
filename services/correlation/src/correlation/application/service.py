"""Use-case layer for correlation.

``process_event`` is the pure-of-transport core: dedup -> window -> rules ->
MITRE -> transparent score -> cooldown, returning the Signals to publish. ``run``
is the thin Redis loop around it. Keeping the core synchronous-shaped (only the
asset lookup is awaited) makes the whole correlation behaviour unit-testable
without Redis.
"""

from __future__ import annotations

import asyncio
import logging
from datetime import datetime, timedelta

from sentinel_core.schema import Signal, UnifiedEvent
from sentinel_core.streaming import StreamConsumer, StreamProducer

from ..domain.dedup import Deduplicator
from ..domain.mitre import MitreMapper
from ..domain.rules import RuleEngine
from ..domain.scoring import score_signal
from ..domain.window import EventWindow
from ..infrastructure.asset_client import AssetCriticalityProvider

logger = logging.getLogger(__name__)


class CorrelationService:
    def __init__(
        self,
        engine: RuleEngine,
        mapper: MitreMapper,
        assets: AssetCriticalityProvider,
        window: EventWindow,
        dedup: Deduplicator,
        *,
        signal_cooldown_seconds: int = 600,
        incident_score_threshold: int = 70,
    ) -> None:
        self._engine = engine
        self._mapper = mapper
        self._assets = assets
        self._window = window
        self._dedup = dedup
        self._cooldown = timedelta(seconds=signal_cooldown_seconds)
        self._threshold = incident_score_threshold
        self._emitted: dict[str, datetime] = {}

    async def process_event(self, event: UnifiedEvent) -> list[Signal]:
        """Fold one enriched event into correlation state; return new signals."""
        if self._dedup.is_duplicate(event):
            return []
        self._window.add(event)

        by_id = {e.event_id: e for e in self._window.events()}
        fresh: list[Signal] = []
        now = event.ingested_at
        for signal in self._engine.evaluate(self._window.events()):
            if self._on_cooldown(signal.dedup_key, now):
                continue
            events = [by_id[eid] for eid in signal.event_ids if eid in by_id]
            await self._finalize(signal, events)
            self._emitted[signal.dedup_key or signal.title] = now
            fresh.append(signal)
        return fresh

    async def _finalize(self, signal: Signal, events: list[UnifiedEvent]) -> None:
        """Attach resolved MITRE, asset-aware transparent score, and tags."""
        signal.mitre = self._mapper.enrich([m.technique_id for m in signal.mitre])
        hostname = next(
            (
                e.host.hostname or e.host.ip
                for e in events
                if e.host.hostname or e.host.ip
            ),
            None,
        )
        criticality = await self._assets.criticality_for(hostname)
        breakdown = score_signal(
            events, seed_severity=signal.severity, asset_criticality=criticality
        )
        signal.risk_score = breakdown.total
        signal.risk_breakdown = breakdown
        if breakdown.total >= self._threshold:
            signal.tags = sorted({*signal.tags, "incident-candidate"})

    def _on_cooldown(self, dedup_key: str | None, now: datetime) -> bool:
        key = dedup_key or ""
        last = self._emitted.get(key)
        return last is not None and (now - last) <= self._cooldown

    async def run(
        self,
        consumer: StreamConsumer,
        producer: StreamProducer,
        *,
        stop: asyncio.Event | None = None,
    ) -> None:
        await consumer.ensure_group()
        stop = stop or asyncio.Event()
        while not stop.is_set():
            saw = False
            async for message in consumer.read():
                saw = True
                raw = message.fields.get("event")
                try:
                    if raw:
                        event = UnifiedEvent.model_validate_json(raw)
                        for signal in await self.process_event(event):
                            await producer.publish_json(signal.model_dump_json())
                except Exception:  # noqa: BLE001 - one bad event mustn't stop the loop
                    logger.exception("correlation failed for message %s", message.id)
                finally:
                    await consumer.ack(message.id)
            if not saw:
                await asyncio.sleep(0)
