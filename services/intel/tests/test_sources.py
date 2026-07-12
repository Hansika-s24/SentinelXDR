"""Per-source tests: correct parsing on the happy path, and — crucially — the
graceful-degradation contract (disabled without a key, error -> UNKNOWN report,
never a raise)."""

from __future__ import annotations

import httpx
import pytest
from intel.domain.sources import (
    AbuseIPDBSource,
    CisaKevSource,
    GreyNoiseSource,
    NvdSource,
    ThreatFoxSource,
    VirusTotalSource,
)
from intel.infrastructure.http import RetryPolicy
from sentinel_core.schema import Disposition, ObservableType

from .conftest import load, make_client

pytestmark = pytest.mark.anyio


def _client(host: str, response: httpx.Response) -> httpx.AsyncClient:
    return make_client({host: lambda r: response})


async def test_virustotal_parses_malicious():
    client = _client(
        "www.virustotal.com",
        httpx.Response(200, json=load("virustotal_ip_malicious.json")),
    )
    src = VirusTotalSource(client, api_key="k")
    report = await src.lookup("45.155.205.233", ObservableType.IP)
    assert report.disposition is Disposition.MALICIOUS
    assert report.error is None


async def test_virustotal_404_is_benign_not_error():
    client = _client("www.virustotal.com", httpx.Response(404, json={}))
    src = VirusTotalSource(client, api_key="k")
    report = await src.lookup("8.8.8.8", ObservableType.IP)
    assert report.disposition is Disposition.BENIGN
    assert report.error is None


async def test_source_disabled_without_key():
    client = _client("www.virustotal.com", httpx.Response(200, json={}))
    src = VirusTotalSource(client, api_key="")
    assert src.enabled is False
    report = await src.lookup("8.8.8.8", ObservableType.IP)
    assert report.disposition is Disposition.UNKNOWN
    assert report.error and "disabled" in report.error


async def test_outage_degrades_to_unknown_without_raising():
    # A 500 that survives all retries must become a well-formed error report.
    client = _client("api.abuseipdb.com", httpx.Response(500, json={}))
    src = AbuseIPDBSource(
        client, api_key="k", retry=RetryPolicy(attempts=2, base_delay=0.0)
    )
    report = await src.lookup("1.2.3.4", ObservableType.IP)
    assert report.disposition is Disposition.UNKNOWN
    assert report.error is not None


async def test_unsupported_type_is_skipped():
    client = _client("api.abuseipdb.com", httpx.Response(200, json={}))
    src = AbuseIPDBSource(client, api_key="k")
    report = await src.lookup("evil.com", ObservableType.DOMAIN)  # abuseipdb = IP only
    assert report.error and "does not support" in report.error


async def test_threatfox_no_result_is_benign():
    client = _client(
        "threatfox-api.abuse.ch", httpx.Response(200, json={"query_status": "no_result"})
    )
    src = ThreatFoxSource(client, auth_key="k")
    report = await src.lookup("safe.com", ObservableType.DOMAIN)
    assert report.disposition is Disposition.BENIGN


async def test_greynoise_enabled_without_key():
    client = _client(
        "api.greynoise.io", httpx.Response(200, json=load("greynoise_malicious.json"))
    )
    src = GreyNoiseSource(client, api_key="")
    assert src.enabled is True  # community endpoint is keyless
    report = await src.lookup("45.155.205.233", ObservableType.IP)
    assert report.disposition is Disposition.MALICIOUS


async def test_cisa_kev_membership():
    client = _client("www.cisa.gov", httpx.Response(200, json=load("cisa_kev_feed.json")))
    src = CisaKevSource(client)
    hit = await src.lookup("CVE-2021-44228", ObservableType.CVE)
    miss = await src.lookup("CVE-2000-0001", ObservableType.CVE)
    assert hit.disposition is Disposition.MALICIOUS and hit.score == 100
    assert miss.disposition is Disposition.BENIGN


async def test_nvd_cvss_to_suspicious():
    client = _client(
        "services.nvd.nist.gov", httpx.Response(200, json=load("nvd_cve.json"))
    )
    src = NvdSource(client)
    report = await src.lookup("CVE-2021-44228", ObservableType.CVE)
    assert report.disposition is Disposition.SUSPICIOUS
    assert report.score == 100  # CVSS 10.0 * 10
