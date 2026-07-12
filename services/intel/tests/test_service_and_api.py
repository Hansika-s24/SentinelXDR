"""Service fan-out + caching, and the FastAPI surface end to end (mocked)."""

from __future__ import annotations

import httpx
import pytest
from fastapi.testclient import TestClient
from intel.application.service import IntelService
from intel.domain.sources import build_default_sources
from intel.infrastructure.cache import InMemoryCache
from intel.main import create_app
from sentinel_core.schema import Disposition, ObservableType

from .conftest import all_keys_settings, make_client

pytestmark = pytest.mark.anyio


async def test_fan_out_aggregates_to_malicious(malicious_service: IntelService):
    verdict = await malicious_service.enrich("45.155.205.233", ObservableType.IP)
    assert verdict.disposition is Disposition.MALICIOUS
    # VT, AbuseIPDB, OTX, ThreatFox, GreyNoise all answer for IPs (5 providers).
    assert len(verdict.sources) == 5
    assert verdict.summary


async def test_cve_path_uses_kev_and_nvd(malicious_service: IntelService):
    verdict = await malicious_service.enrich("CVE-2021-44228", ObservableType.CVE)
    assert verdict.disposition is Disposition.MALICIOUS  # KEV wins
    assert {"cisa_kev", "nvd"}.issubset(set(verdict.provider_names()))


async def test_second_call_is_served_from_cache():
    calls = {"n": 0}

    def counting(request: httpx.Request) -> httpx.Response:
        calls["n"] += 1
        return httpx.Response(200, json={"data": {"abuseConfidenceScore": 100}})

    client = make_client({"api.abuseipdb.com": counting})
    settings = all_keys_settings()
    # Only AbuseIPDB enabled so we count exactly its calls.
    settings.virustotal_api_key = ""
    settings.otx_api_key = ""
    settings.greynoise_api_key = ""
    service = IntelService(
        sources=build_default_sources(client, settings),
        cache=InMemoryCache(),
        cache_ttl=3600,
    )
    await service.enrich("1.2.3.4", ObservableType.IP)
    await service.enrich("1.2.3.4", ObservableType.IP)
    assert calls["n"] == 1  # second lookup hit the cache


async def test_missing_all_keys_still_returns_unknown_not_error():
    # No keys at all: keyless sources (GreyNoise) still run; the rest skip.
    client = make_client({"api.greynoise.io": lambda r: httpx.Response(404, json={})})
    settings = all_keys_settings()
    for field in (
        "virustotal_api_key",
        "abuseipdb_api_key",
        "otx_api_key",
        "threatfox_auth_key",
        "greynoise_api_key",
        "nvd_api_key",
    ):
        setattr(settings, field, "")
    service = IntelService(build_default_sources(client, settings), InMemoryCache())
    verdict = await service.enrich("8.8.8.8", ObservableType.IP)
    assert verdict.disposition is Disposition.UNKNOWN


def test_api_health_and_enrich_endpoints(monkeypatch):
    """Full HTTP round-trip with the app's own service overridden to the mock."""
    from .conftest import _malicious_routes

    settings = all_keys_settings()
    app = create_app(settings)
    with TestClient(app) as client:
        client.app.state.intel_service = IntelService(
            sources=build_default_sources(make_client(_malicious_routes()), settings),
            cache=InMemoryCache(),
        )
        health = client.get("/api/v1/health")
        assert health.status_code == 200
        assert "virustotal" in health.json()["providers"]

        resp = client.get("/api/v1/enrich/ip", params={"ip": "45.155.205.233"})
        assert resp.status_code == 200
        assert resp.json()["disposition"] == "malicious"
