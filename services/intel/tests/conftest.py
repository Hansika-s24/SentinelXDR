"""Test scaffolding for the intel service.

Every provider is mocked with :class:`httpx.MockTransport`, which routes by host
to recorded fixtures — the suite makes zero network calls and needs zero keys.
Tests can supply a custom route map to simulate outages, 404s, and rate limits.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path

import httpx
import pytest
from intel.application.service import IntelService
from intel.config import IntelSettings
from intel.domain.sources import build_default_sources
from intel.infrastructure.cache import InMemoryCache

FIXTURES = Path(__file__).parent / "fixtures"


def load(name: str) -> dict:
    return json.loads((FIXTURES / name).read_text())


# Host -> handler returning an httpx.Response. This is the "malicious across the
# board" world used by the happy-path tests.
def _malicious_routes() -> dict[str, Callable[[httpx.Request], httpx.Response]]:
    return {
        "www.virustotal.com": lambda r: httpx.Response(
            200, json=load("virustotal_ip_malicious.json")
        ),
        "api.abuseipdb.com": lambda r: httpx.Response(
            200, json=load("abuseipdb_malicious.json")
        ),
        "otx.alienvault.com": lambda r: httpx.Response(
            200, json=load("otx_ip_malicious.json")
        ),
        "threatfox-api.abuse.ch": lambda r: httpx.Response(
            200, json=load("threatfox_malicious.json")
        ),
        "api.greynoise.io": lambda r: httpx.Response(
            200, json=load("greynoise_malicious.json")
        ),
        "www.cisa.gov": lambda r: httpx.Response(200, json=load("cisa_kev_feed.json")),
        "services.nvd.nist.gov": lambda r: httpx.Response(200, json=load("nvd_cve.json")),
    }


def make_client(
    routes: dict[str, Callable[[httpx.Request], httpx.Response]],
) -> httpx.AsyncClient:
    def handler(request: httpx.Request) -> httpx.Response:
        route = routes.get(request.url.host)
        if route is None:
            return httpx.Response(404, json={"error": "unrouted host"})
        return route(request)

    return httpx.AsyncClient(transport=httpx.MockTransport(handler))


def all_keys_settings() -> IntelSettings:
    """Settings with every key set, so all sources are enabled in tests. Retry
    backoff is zeroed so the suite never actually sleeps."""
    return IntelSettings(
        environment="test",
        virustotal_api_key="k",
        abuseipdb_api_key="k",
        otx_api_key="k",
        threatfox_auth_key="k",
        greynoise_api_key="k",
        nvd_api_key="k",
        intel_retry_base_delay=0.0,
        intel_min_interval=0.0,
    )


@pytest.fixture
def anyio_backend() -> str:
    return "asyncio"


@pytest.fixture
def malicious_service() -> IntelService:
    client = make_client(_malicious_routes())
    settings = all_keys_settings()
    return IntelService(
        sources=build_default_sources(client, settings),
        cache=InMemoryCache(),
        cache_ttl=settings.intel_cache_ttl,
    )
