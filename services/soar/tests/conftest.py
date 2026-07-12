"""Test scaffolding for the SOAR service."""

from __future__ import annotations

import uuid

import httpx
import pytest
from sentinel_core.schema import Incident, MitreTechnique, Severity, Signal


@pytest.fixture
def anyio_backend() -> str:
    return "asyncio"


def incident(
    *,
    title: str = "Malicious outbound",
    risk: int = 90,
    severity: Severity = Severity.CRITICAL,
    tags: list[str] | None = None,
    observables: list[str] | None = None,
    hostname: str = "web01",
) -> Incident:
    signal = Signal(
        rule_id="R001",
        title=title,
        severity=severity,
        mitre=[MitreTechnique(technique_id="T1071")],
    )
    return Incident(
        incident_id=uuid.uuid4(),
        title=title,
        severity=severity,
        risk_score=risk,
        signals=[signal],
        asset_hostname=hostname,
        observables=observables or ["45.155.205.233"],
        tags=tags or ["intel:malicious"],
    )


def mock_client(recorder: list | None = None) -> httpx.AsyncClient:
    """An httpx client whose every request succeeds and is optionally recorded —
    lets 'live' action tests assert a call happened without a real endpoint."""

    def handler(request: httpx.Request) -> httpx.Response:
        if recorder is not None:
            recorder.append(str(request.url))
        return httpx.Response(200, json={"_id": "case-1", "ok": True})

    return httpx.AsyncClient(transport=httpx.MockTransport(handler))
