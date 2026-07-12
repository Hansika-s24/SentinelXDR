"""Service + API tests wired with the real YAML rules and vendored ATT&CK data."""

from __future__ import annotations

import pytest
from correlation.factory import build_service
from correlation.main import create_app
from fastapi.testclient import TestClient
from sentinel_core.schema import EventCategory, Severity, SourceSystem

from .conftest import event

pytestmark = pytest.mark.anyio


async def test_malicious_outbound_raises_scored_signal(service):
    evt = event(
        tags=["intel:malicious"],
        observables=["45.155.205.233"],
        hostname="web01",
        src_ip="10.0.0.15",  # R001 groups malicious outbound by source host
    )
    signals = await service.process_event(evt)
    assert len(signals) == 1
    sig = signals[0]
    assert sig.rule_id == "R001-malicious-outbound"
    assert sig.risk_score > 0
    assert sig.risk_breakdown is not None  # transparent score travels with it
    # MITRE technique was resolved to a name from the vendored data.
    assert sig.mitre[0].technique_id == "T1071"
    assert sig.mitre[0].technique_name == "Application Layer Protocol"


async def test_powershell_rule_and_incident_candidate_tag(service):
    evt = event(
        category=EventCategory.PROCESS,
        source=SourceSystem.SYSMON,
        severity=Severity.HIGH,
        message="powershell -enc SQBFAFgA...",
        hostname="dc01",
    )
    signals = await service.process_event(evt)
    ps = [s for s in signals if s.rule_id == "R003-suspicious-powershell"]
    assert ps and ps[0].mitre[0].technique_id == "T1059.001"


async def test_cooldown_suppresses_repeat_signals(service):
    e1 = event(tags=["intel:malicious"], hostname="web01", src_ip="10.0.0.15")
    first = await service.process_event(e1)
    e2 = event(
        tags=["intel:malicious"], hostname="web01", src_ip="10.0.0.15", offset_seconds=1
    )
    second = await service.process_event(e2)
    assert len(first) == 1
    # Same rule+group within cooldown -> suppressed (e2 also isn't a dedup dup
    # because its endpoints differ only by time, so this exercises the cooldown).
    assert all(s.rule_id != "R001-malicious-outbound" for s in second)


def test_api_correlate_and_rules_endpoints(settings):
    app = create_app(settings)
    with TestClient(app) as client:
        client.app.state.correlation_service = build_service(settings)
        health = client.get("/api/v1/health")
        assert health.status_code == 200 and health.json()["rules"] >= 5

        rules = client.get("/api/v1/rules").json()
        assert any(r["id"] == "R001-malicious-outbound" for r in rules)

        evt = event(
            tags=["intel:malicious"], hostname="web01", src_ip="10.0.0.15"
        ).model_dump(mode="json")
        resp = client.post("/api/v1/correlate", json=[evt])
        assert resp.status_code == 200
        body = resp.json()
        assert body and body[0]["rule_id"] == "R001-malicious-outbound"
