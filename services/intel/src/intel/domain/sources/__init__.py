"""Concrete threat-intel sources + the factory that wires them.

Adding a provider = adding one file here and one line in
:func:`build_default_sources`. Nothing else in the service changes — the service
depends on the :class:`ThreatIntelSource` protocol, not on any concrete class.
"""

from __future__ import annotations

import httpx

from ...config import IntelSettings
from ...infrastructure.http import RateLimiter, RetryPolicy
from ..base import ThreatIntelSource
from .abuseipdb import AbuseIPDBSource
from .cisa_kev import CisaKevSource
from .greynoise import GreyNoiseSource
from .nvd import NvdSource
from .otx import OTXSource
from .threatfox import ThreatFoxSource
from .virustotal import VirusTotalSource


def build_default_sources(
    client: httpx.AsyncClient, settings: IntelSettings
) -> list[ThreatIntelSource]:
    """Instantiate every source with its key + a per-provider rate limiter."""
    retry = RetryPolicy(
        attempts=settings.intel_retry_attempts,
        base_delay=settings.intel_retry_base_delay,
    )

    def rl() -> RateLimiter:
        # A fresh limiter per source so one slow provider can't throttle another.
        return RateLimiter(settings.intel_min_interval)

    return [
        VirusTotalSource(
            client, api_key=settings.virustotal_api_key, rate_limiter=rl(), retry=retry
        ),
        AbuseIPDBSource(
            client, api_key=settings.abuseipdb_api_key, rate_limiter=rl(), retry=retry
        ),
        OTXSource(client, api_key=settings.otx_api_key, rate_limiter=rl(), retry=retry),
        ThreatFoxSource(
            client, auth_key=settings.threatfox_auth_key, rate_limiter=rl(), retry=retry
        ),
        GreyNoiseSource(
            client, api_key=settings.greynoise_api_key, rate_limiter=rl(), retry=retry
        ),
        CisaKevSource(
            client, feed_ttl=settings.feed_cache_ttl, rate_limiter=rl(), retry=retry
        ),
        NvdSource(client, api_key=settings.nvd_api_key, rate_limiter=rl(), retry=retry),
    ]


__all__ = [
    "build_default_sources",
    "AbuseIPDBSource",
    "CisaKevSource",
    "GreyNoiseSource",
    "NvdSource",
    "OTXSource",
    "ThreatFoxSource",
    "VirusTotalSource",
]
