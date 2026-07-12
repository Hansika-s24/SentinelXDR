"""TheHive + Cortex case synchronization behind a Protocol.

Mirroring incidents into TheHive is optional and easy to break a demo with, so
the default wiring is :class:`NullCaseManager` — a no-op that returns no external
ref. Enable the real :class:`TheHiveClient` explicitly via config. Tests use the
recording fake, never the network.
"""

from __future__ import annotations

import logging
from typing import Protocol

import httpx
from sentinel_core.schema import Incident

logger = logging.getLogger(__name__)

# TheHive severity is 1..4 (low..critical); map our vocabulary onto it.
_SEVERITY = {"informational": 1, "low": 1, "medium": 2, "high": 3, "critical": 4}


class CaseManager(Protocol):
    async def create_or_update(self, incident: Incident) -> str | None:
        """Return the external case reference, or None if sync is disabled."""
        ...


class NullCaseManager:
    """Default: sync disabled. Keeps the pipeline self-contained."""

    async def create_or_update(self, incident: Incident) -> str | None:
        return None


class RecordingCaseManager:
    """Test double that records what it would have synced."""

    def __init__(self) -> None:
        self.synced: list[Incident] = []

    async def create_or_update(self, incident: Incident) -> str | None:
        self.synced.append(incident)
        return f"~thehive/{incident.incident_id}"


class TheHiveClient:
    """Creates/updates a TheHive case for an incident. Failures are swallowed to
    a warning — external case sync must never block incident creation."""

    def __init__(self, base_url: str, api_key: str, client: httpx.AsyncClient) -> None:
        self._base = base_url.rstrip("/")
        self._client = client
        self._headers = {"Authorization": f"Bearer {api_key}"}

    async def create_or_update(self, incident: Incident) -> str | None:
        payload = {
            "title": f"[SentinelXDR] {incident.title}",
            "description": _describe(incident),
            "severity": _SEVERITY.get(incident.severity.value, 2),
            "tags": incident.tags,
        }
        try:
            resp = await self._client.post(
                f"{self._base}/api/v1/case", json=payload, headers=self._headers
            )
            resp.raise_for_status()
            return resp.json().get("_id")
        except Exception as exc:  # noqa: BLE001
            logger.warning("TheHive sync failed for %s: %s", incident.incident_id, exc)
            return None


def _describe(incident: Incident) -> str:
    lines = [f"Risk score: {incident.risk_score}/100", "", "Signals:"]
    lines += [f"- [{s.rule_id}] {s.title}" for s in incident.signals]
    if incident.observables:
        lines += ["", "Observables:", *(f"- {o}" for o in incident.observables)]
    return "\n".join(lines)
