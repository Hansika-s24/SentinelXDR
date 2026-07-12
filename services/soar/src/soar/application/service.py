"""SOAR use cases: match incidents to playbooks, run their actions safely, and
audit every outcome.

``handle_incident`` is the testable core: given an Incident, find matching
playbooks, resolve the safety flags into each ActionContext, execute each action
(which self-gates to dry-run when unsafe), and persist an audit row per result.
"""

from __future__ import annotations

import asyncio
import logging

from sentinel_core.schema import Incident
from sentinel_core.streaming import StreamConsumer

from ..config import SoarSettings
from ..domain.action import Action, ActionContext, ActionResult
from ..domain.playbook import PlaybookEngine
from ..infrastructure.audit import AuditRepository, Database

logger = logging.getLogger(__name__)


class SoarService:
    def __init__(
        self,
        engine: PlaybookEngine,
        actions: dict[str, Action],
        db: Database,
        settings: SoarSettings,
    ) -> None:
        self._engine = engine
        self._actions = actions
        self._db = db
        self._settings = settings

    def _per_action_flags(self) -> dict[str, bool]:
        return {
            "block_ip": self._settings.enable_block_ip,
            "run_query": self._settings.enable_run_query,
            "create_case": self._settings.enable_create_case,
        }

    async def handle_incident(self, incident: Incident) -> list[ActionResult]:
        """Run every action of every matching playbook; audit and return results."""
        results: list[ActionResult] = []
        matched = self._engine.match(incident)
        for playbook in matched:
            for spec in playbook.actions:
                action = self._actions.get(spec.type)
                if action is None:
                    logger.warning("unknown action '%s' in %s", spec.type, playbook.id)
                    continue
                ctx = ActionContext(
                    incident=incident,
                    params=spec.params,
                    actions_enabled=self._settings.soar_actions_enabled,
                    per_action_enabled=self._per_action_flags(),
                )
                result = await action.execute(ctx)
                results.append(result)
                await self._audit(incident, playbook.id, result)
        return results

    async def _audit(
        self, incident: Incident, playbook_id: str, result: ActionResult
    ) -> None:
        async with self._db.session() as session:
            await AuditRepository(session).record(
                incident_id=str(incident.incident_id),
                playbook_id=playbook_id,
                action=result.action,
                status=result.status.value,
                dry_run=result.dry_run,
                detail=result.detail,
            )

    async def audit_for(self, incident_id: str) -> list[dict]:
        async with self._db.session() as session:
            rows = await AuditRepository(session).for_incident(incident_id)
            return [_row_to_dict(r) for r in rows]

    async def recent_audit(self, limit: int = 100) -> list[dict]:
        async with self._db.session() as session:
            rows = await AuditRepository(session).recent(limit)
            return [_row_to_dict(r) for r in rows]

    async def run(
        self, consumer: StreamConsumer, *, stop: asyncio.Event | None = None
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
                        await self.handle_incident(Incident.model_validate_json(raw))
                except Exception:  # noqa: BLE001 - one bad incident mustn't stop SOAR
                    logger.exception("soar failed for message %s", message.id)
                finally:
                    await consumer.ack(message.id)
            if not saw:
                await asyncio.sleep(0)


def _row_to_dict(row) -> dict:
    return {
        "id": row.id,
        "incident_id": row.incident_id,
        "playbook_id": row.playbook_id,
        "action": row.action,
        "status": row.status,
        "dry_run": row.dry_run,
        "detail": row.detail,
        "created_at": row.created_at.isoformat(),
    }
