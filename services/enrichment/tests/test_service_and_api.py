"""Service-level tests: enrich_one, the full stream loop, and the API."""

from __future__ import annotations

import asyncio

import pytest
from enrichment.application.service import EnrichmentService
from enrichment.config import EnrichmentSettings
from enrichment.infrastructure.geoip import StaticGeoIp
from enrichment.infrastructure.intel_client import StaticIntelClient
from enrichment.main import create_app
from fastapi.testclient import TestClient
from sentinel_core.schema import ObservableType, Severity, UnifiedEvent
from sentinel_core.streaming import StreamConsumer, StreamProducer

from .conftest import FakeStreamRedis, make_event, malicious_verdict

pytestmark = pytest.mark.anyio


def _service() -> EnrichmentService:
    intel = StaticIntelClient()
    intel.seed(malicious_verdict("45.155.205.233", ObservableType.IP))
    geoip = StaticGeoIp({"45.155.205.233": "RU"})
    return EnrichmentService(intel=intel, geoip=geoip)


async def test_enrich_one_folds_intel_and_geo():
    enriched = await _service().enrich_one(make_event(severity=Severity.LOW))
    assert "intel:malicious" in enriched.tags
    assert enriched.severity is Severity.HIGH
    assert enriched.destination_endpoint.geo_country == "RU"
    assert "45.155.205.233" in enriched.observables


async def test_stream_loop_consumes_and_republishes():
    redis = FakeStreamRedis()
    # Seed the normalized stream with one event.
    await redis.xadd("in", {"event": make_event().model_dump_json()})
    consumer = StreamConsumer(redis, "in", group="enrichment", consumer="w1", block_ms=0)
    producer = StreamProducer(redis, "out")

    stop = asyncio.Event()

    async def run_once():
        # Let the loop process the backlog, then signal stop.
        task = asyncio.create_task(_service().run(consumer, producer, stop=stop))
        await asyncio.sleep(0.05)
        stop.set()
        await task

    await run_once()

    assert len(redis.streams["out"]) == 1
    assert redis.acked  # the input entry was acknowledged
    published = UnifiedEvent.model_validate_json(redis.streams["out"][0][1]["event"])
    assert "intel:malicious" in published.tags


def test_api_enrich_endpoint():
    settings = EnrichmentSettings(environment="test")
    app = create_app(settings)
    with TestClient(app) as client:
        client.app.state.enrichment_service = _service()
        resp = client.post("/api/v1/enrich", json=make_event().model_dump(mode="json"))
        assert resp.status_code == 200
        body = resp.json()
        assert "intel:malicious" in body["tags"]
        assert body["destination_endpoint"]["geo_country"] == "RU"
