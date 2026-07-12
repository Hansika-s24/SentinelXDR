"""Application-service and API integration tests."""

from __future__ import annotations

import pytest
from normalization.domain.base import NormalizationError
from sentinel_core.schema import SourceSystem

from .conftest import load_fixture


@pytest.mark.anyio
async def test_service_publishes_normalized_event(service, publisher):
    event = await service.normalize(
        SourceSystem.SURICATA, load_fixture("suricata_alert.json")
    )
    assert publisher.events == [event]  # published exactly once


@pytest.mark.anyio
async def test_batch_isolates_bad_records(service):
    good = load_fixture("sysmon_process.json")
    bad = {"EventID": 3}  # sysmon normalizer rejects non-process events
    events, errors = await service.normalize_batch(
        SourceSystem.SYSMON, [good, bad, good]
    )
    assert len(events) == 2
    assert len(errors) == 1
    assert errors[0]["index"] == 1


@pytest.mark.anyio
async def test_unknown_source_raises(service):
    with pytest.raises(NormalizationError):
        await service.normalize(SourceSystem.ELASTIC, {})  # not registered yet


def test_health_endpoint(client):
    resp = client.get("/api/v1/health")
    assert resp.status_code == 200
    assert resp.json() == {"status": "ok"}


def test_normalize_endpoint(client):
    resp = client.post(
        "/api/v1/normalize",
        json={"source": "zeek", "records": None, "raw": load_fixture("zeek_conn.json")},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["source"] == "zeek"
    assert body["destination_endpoint"]["ip"] == "203.0.113.77"


def test_normalize_endpoint_rejects_bad_record(client):
    resp = client.post(
        "/api/v1/normalize", json={"source": "sysmon", "raw": {"EventID": 3}}
    )
    assert resp.status_code == 422


@pytest.fixture
def anyio_backend():
    return "asyncio"
