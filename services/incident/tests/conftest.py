"""Test scaffolding for the incident service.

Uses an in-process SQLite file (aiosqlite) so the real repositories, sessions,
and merge logic are exercised with zero Postgres.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

import pytest
from incident.infrastructure.db.base import Database
from sentinel_core.schema import RiskBreakdown, RiskComponent, Severity, Signal


@pytest.fixture
def anyio_backend() -> str:
    return "asyncio"


@pytest.fixture
async def db(tmp_path):
    dsn = f"sqlite+aiosqlite:///{(tmp_path / 'incident.db').as_posix()}"
    database = Database(dsn)
    await database.create_all()
    yield database
    await database.dispose()


def signal(
    *,
    rule_id: str = "R001-malicious-outbound",
    title: str = "Malicious outbound",
    host: str = "web01",
    severity: Severity = Severity.HIGH,
    risk: int = 82,
    incident_candidate: bool = True,
    observables: list[str] | None = None,
) -> Signal:
    tags = ["intel:malicious"]
    if incident_candidate:
        tags.append("incident-candidate")
    return Signal(
        signal_id=uuid.uuid4(),
        rule_id=rule_id,
        title=title,
        severity=severity,
        dedup_key=f"{rule_id}:{host}",
        risk_score=risk,
        risk_breakdown=RiskBreakdown(
            total=risk,
            components=[RiskComponent(name="severity_seed", points=risk, detail="x")],
        ),
        observables=observables or ["45.155.205.233"],
        first_seen=datetime(2024, 1, 1, 12, 0, tzinfo=UTC),
        last_seen=datetime(2024, 1, 1, 12, 5, tzinfo=UTC),
        event_count=3,
        tags=tags,
    )
