"""Incident use cases: create/merge incidents from signals, persist, sync, publish.

``handle_signal`` is the core: given a correlated Signal, decide whether it opens
a new case or folds into an open one for the same asset, persist the result,
mirror it to case management, and hand back the Incident to publish. The Redis
loop (``run``) is a thin wrapper so all the policy is testable against SQLite.
"""

from __future__ import annotations

import asyncio
import logging
from datetime import timedelta

from sentinel_core.schema import Incident, Signal
from sentinel_core.streaming import StreamConsumer, StreamProducer

from ..domain.builder import create_incident, is_incident_worthy, merge_signal
from ..infrastructure.db.base import Database
from ..infrastructure.db.repository import IncidentRepository
from ..infrastructure.thehive import CaseManager, NullCaseManager

logger = logging.getLogger(__name__)


class IncidentService:
    def __init__(
        self,
        db: Database,
        *,
        case_manager: CaseManager | None = None,
        merge_window_seconds: int = 3600,
    ) -> None:
        self._db = db
        self._cases = case_manager or NullCaseManager()
        self._merge_window = timedelta(seconds=merge_window_seconds)

    async def handle_signal(self, signal: Signal) -> Incident | None:
        """Turn an incident-worthy signal into a new or updated Incident."""
        if not is_incident_worthy(signal):
            return None

        async with self._db.session() as session:
            repo = IncidentRepository(session)
            asset = (
                signal.dedup_key.split(":", 1)[1]
                if signal.dedup_key and ":" in signal.dedup_key
                else None
            )

            existing = (
                await repo.find_open_for_asset(asset, self._merge_window)
                if asset
                else None
            )
            if existing is not None:
                incident = merge_signal(existing, signal)
                await repo.update(incident)
            else:
                incident = create_incident(signal)
                await repo.add(incident)

            # External case sync is best-effort and never blocks persistence.
            ref = await self._cases.create_or_update(incident)
            if ref and incident.external_ref != ref:
                incident.external_ref = ref
                await repo.update(incident)

        return incident

    async def list_incidents(self, limit: int = 100) -> list[Incident]:
        async with self._db.session() as session:
            return await IncidentRepository(session).list(limit)

    async def get_incident(self, incident_id: str) -> Incident | None:
        async with self._db.session() as session:
            return await IncidentRepository(session).get(incident_id)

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
                        signal = Signal.model_validate_json(raw)
                        incident = await self.handle_signal(signal)
                        if incident is not None:
                            await producer.publish_json(incident.model_dump_json())
                except Exception:  # noqa: BLE001 - never let one signal kill the loop
                    logger.exception("incident handling failed for %s", message.id)
                finally:
                    await consumer.ack(message.id)
            if not saw:
                await asyncio.sleep(0)
