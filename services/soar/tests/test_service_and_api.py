"""Service-level: playbooks run, everything is audited, and the API round-trips."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from soar.config import SoarSettings
from soar.factory import build_service
from soar.infrastructure.audit import Database
from soar.main import create_app

from .conftest import incident, mock_client

pytestmark = pytest.mark.anyio

PLAYBOOKS = str(Path(__file__).resolve().parents[1] / "playbooks")


def _settings(tmp_path, **over) -> SoarSettings:
    dsn = f"sqlite+aiosqlite:///{(tmp_path / 'soar.db').as_posix()}"
    return SoarSettings(environment="test", db_dsn=dsn, playbooks_path=PLAYBOOKS, **over)


async def _db(settings) -> Database:
    db = Database(settings.effective_dsn())
    await db.create_all()
    return db


async def test_disabled_by_default_all_dry_run_and_audited(tmp_path):
    settings = _settings(tmp_path)  # soar_actions_enabled defaults False
    db = await _db(settings)
    service = build_service(settings, db, mock_client())
    inc = incident(risk=90, tags=["intel:malicious"])

    results = await service.handle_incident(inc)
    assert results and all(r.dry_run for r in results)  # nothing fired for real

    audit = await service.audit_for(str(inc.incident_id))
    assert len(audit) == len(results)
    assert all(row["dry_run"] for row in audit)
    await db.dispose()


async def test_enabling_master_and_flag_executes_block(tmp_path):
    settings = _settings(
        tmp_path,
        soar_actions_enabled=True,
        enable_block_ip=True,
        enable_create_case=True,
        firewall_api_url="http://fw.local",
        thehive_url="http://thehive.local",
        discord_webhook_url="http://discord.local",
    )
    db = await _db(settings)
    service = build_service(settings, db, mock_client())
    results = await service.handle_incident(incident(risk=90, severity="critical"))
    executed = {r.action for r in results if not r.dry_run}
    assert "block_ip" in executed
    assert "notify_discord" in executed
    await db.dispose()


async def test_run_query_still_dry_run_when_its_flag_off(tmp_path):
    settings = _settings(
        tmp_path,
        soar_actions_enabled=True,
        enable_block_ip=True,  # run_query flag OFF
    )
    db = await _db(settings)
    service = build_service(settings, db, mock_client())
    results = await service.handle_incident(incident(risk=90, severity="critical"))
    run_query = [r for r in results if r.action == "run_query"]
    assert run_query and run_query[0].dry_run is True
    await db.dispose()


def test_api_run_and_audit(tmp_path):
    settings = _settings(tmp_path)
    app = create_app(settings)
    with TestClient(app) as client:
        health = client.get("/api/v1/health")
        assert health.status_code == 200
        assert health.json()["actions_enabled"] is False

        inc = incident(risk=90).model_dump(mode="json")
        resp = client.post("/api/v1/run", json=inc)
        assert resp.status_code == 200
        results = resp.json()
        assert results and all(r["dry_run"] for r in results)

        audit = client.get("/api/v1/audit").json()
        assert len(audit) >= len(results)
