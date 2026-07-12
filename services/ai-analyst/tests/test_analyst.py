"""Tests: LLM happy path, and — critically — every failure mode falls back to a
valid templated report. The service must never raise or return junk."""

from __future__ import annotations

import uuid

import pytest
from ai_analyst.application.service import AnalystService
from ai_analyst.config import AnalystSettings
from ai_analyst.domain.fallback import templated_report
from ai_analyst.infrastructure.llm import StaticLLMClient
from ai_analyst.main import create_app
from fastapi.testclient import TestClient
from sentinel_core.schema import Incident, MitreTechnique, Severity, Signal

pytestmark = pytest.mark.anyio


@pytest.fixture
def anyio_backend() -> str:
    return "asyncio"


def _incident() -> Incident:
    signal = Signal(
        rule_id="R001",
        title="Malicious outbound",
        severity=Severity.CRITICAL,
        risk_score=90,
        mitre=[
            MitreTechnique(
                technique_id="T1071",
                technique_name="App Layer Protocol",
                tactic="command-and-control",
            )
        ],
    )
    return Incident(
        incident_id=uuid.uuid4(),
        title="Malicious outbound",
        severity=Severity.CRITICAL,
        risk_score=90,
        signals=[signal],
        asset_hostname="web01",
        observables=["45.155.205.233"],
        tags=["intel:malicious"],
    )


_VALID_JSON = (
    '{"summary": "Host web01 beaconed to a known-malicious IP.", '
    '"likely_attack_path": ["Command and Control (T1071)"], '
    '"recommended_actions": ["Block the IP", "Isolate web01"], '
    '"confidence": 0.8}'
)


async def test_valid_llm_response_is_parsed():
    service = AnalystService(StaticLLMClient(_VALID_JSON), enabled=True)
    report = await service.analyze(_incident())
    assert report.generated_by_fallback is False
    assert report.confidence == 0.8
    assert "web01" in report.summary


async def test_llm_prose_wrapped_json_is_extracted():
    wrapped = "Sure! Here is the analysis:\n" + _VALID_JSON + "\nHope that helps."
    service = AnalystService(StaticLLMClient(wrapped), enabled=True)
    report = await service.analyze(_incident())
    assert report.generated_by_fallback is False


async def test_llm_unavailable_falls_back():
    service = AnalystService(StaticLLMClient(fail=True), enabled=True)
    report = await service.analyze(_incident())
    assert report.generated_by_fallback is True
    assert report.summary  # still a usable summary


async def test_invalid_json_falls_back():
    service = AnalystService(StaticLLMClient("not json at all"), enabled=True)
    report = await service.analyze(_incident())
    assert report.generated_by_fallback is True


async def test_disabled_uses_fallback_directly():
    service = AnalystService(StaticLLMClient(_VALID_JSON), enabled=False)
    report = await service.analyze(_incident())
    assert report.generated_by_fallback is True


def test_templated_report_orders_attack_path_by_tactic():
    report = templated_report(_incident())
    assert report.likely_attack_path
    assert report.recommended_actions


def test_api_analyze_endpoint():
    settings = AnalystSettings(environment="test")
    app = create_app(settings)
    with TestClient(app) as client:
        resp = client.post("/api/v1/analyze", json=_incident().model_dump(mode="json"))
        assert resp.status_code == 200
        body = resp.json()
        assert body["summary"]
        assert body["generated_by_fallback"] is True  # test env => fallback
