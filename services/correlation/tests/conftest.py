"""Test scaffolding for the correlation service."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from correlation.config import CorrelationSettings
from correlation.factory import build_service
from sentinel_core.schema import (
    EventCategory,
    Host,
    NetworkEndpoint,
    Severity,
    SourceSystem,
    UnifiedEvent,
)

_BASE_TS = datetime(2024, 1, 1, 12, 0, 0, tzinfo=UTC)


def event(
    *,
    offset_seconds: int = 0,
    category: EventCategory = EventCategory.NETWORK,
    source: SourceSystem = SourceSystem.SURICATA,
    severity: Severity = Severity.MEDIUM,
    hostname: str | None = "web01",
    dest_ip: str | None = None,
    src_ip: str | None = None,
    actor: str | None = None,
    message: str | None = None,
    tags: list[str] | None = None,
    observables: list[str] | None = None,
    action: str | None = None,
) -> UnifiedEvent:
    ts = _BASE_TS + timedelta(seconds=offset_seconds)
    kwargs: dict = dict(
        source=source,
        timestamp=ts,
        ingested_at=ts,
        category=category,
        severity=severity,
        action=action,
        message=message,
        host=Host(hostname=hostname),
        tags=tags or [],
        observables=observables or [],
    )
    if dest_ip:
        kwargs["destination_endpoint"] = NetworkEndpoint(ip=dest_ip)
    if src_ip:
        kwargs["source_endpoint"] = NetworkEndpoint(ip=src_ip)
    if actor:
        from sentinel_core.schema import Actor

        kwargs["actor"] = Actor(name=actor)
    return UnifiedEvent(**kwargs)


def _rules_dir() -> str:
    from pathlib import Path

    return str(Path(__file__).resolve().parents[1] / "rules")


def _data_path() -> str:
    from pathlib import Path

    return str(Path(__file__).resolve().parents[1] / "data" / "attack_techniques.json")


@pytest.fixture
def anyio_backend() -> str:
    return "asyncio"


@pytest.fixture
def settings() -> CorrelationSettings:
    return CorrelationSettings(
        environment="test",
        rules_path=_rules_dir(),
        mitre_data_path=_data_path(),
    )


@pytest.fixture
def service(settings):
    return build_service(settings)
