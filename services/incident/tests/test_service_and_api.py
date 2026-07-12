"""Service + repository + API tests against SQLite (no Postgres, no Redis)."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient
from incident.application.asset_service import AssetService
from incident.application.service import IncidentService
from incident.config import IncidentSettings
from incident.infrastructure.thehive import RecordingCaseManager
from incident.main import create_app
from sentinel_core.schema import AssetCriticality

from .conftest import signal

pytestmark = pytest.mark.anyio


async def test_handle_signal_creates_incident(db):
    service = IncidentService(db)
    incident = await service.handle_signal(signal(host="web01"))
    assert incident is not None
    stored = await service.list_incidents()
    assert len(stored) == 1
    assert stored[0].asset_hostname == "web01"


async def test_non_candidate_signal_creates_nothing(db):
    service = IncidentService(db)
    assert await service.handle_signal(signal(incident_candidate=False)) is None
    assert await service.list_incidents() == []


async def test_second_signal_same_asset_merges(db):
    service = IncidentService(db)
    await service.handle_signal(signal(host="web01", rule_id="R001-malicious-outbound"))
    await service.handle_signal(
        signal(host="web01", rule_id="R005-exploited-cve", risk=95)
    )
    incidents = await service.list_incidents()
    assert len(incidents) == 1  # merged, not duplicated
    assert len(incidents[0].signals) == 2
    assert incidents[0].risk_score == 95


async def test_different_assets_create_separate_incidents(db):
    service = IncidentService(db)
    await service.handle_signal(signal(host="web01"))
    await service.handle_signal(signal(host="dc01"))
    assert len(await service.list_incidents()) == 2


async def test_case_manager_sync_sets_external_ref(db):
    recorder = RecordingCaseManager()
    service = IncidentService(db, case_manager=recorder)
    incident = await service.handle_signal(signal(host="web01"))
    assert incident.external_ref and incident.external_ref.startswith("~thehive/")
    assert len(recorder.synced) == 1


async def test_asset_inventory_roundtrip(db):
    assets = AssetService(db)
    await assets.upsert("dc01", ip="10.0.0.10", criticality=AssetCriticality.CROWN_JEWEL)
    assert await assets.criticality_for("dc01") is AssetCriticality.CROWN_JEWEL
    assert await assets.criticality_for("unknown") is AssetCriticality.MEDIUM
    listing = await assets.list()
    assert listing[0]["hostname"] == "dc01"


def test_api_endpoints(tmp_path):
    dsn = f"sqlite+aiosqlite:///{(tmp_path / 'api.db').as_posix()}"
    settings = IncidentSettings(environment="test", db_dsn=dsn)
    app = create_app(settings)
    with TestClient(app) as client:
        # asset upsert + read
        r = client.put(
            "/api/v1/assets/dc01",
            json={"hostname": "dc01", "criticality": "crown_jewel"},
        )
        assert r.status_code == 200
        assert client.get("/api/v1/assets/dc01").json()["criticality"] == "crown_jewel"

        # create an incident from a signal
        r = client.post(
            "/api/v1/incidents/from-signal",
            json=signal(host="dc01").model_dump(mode="json"),
        )
        assert r.status_code == 200 and r.json()["asset_hostname"] == "dc01"
        assert len(client.get("/api/v1/incidents").json()) == 1
