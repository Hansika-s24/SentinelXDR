"""Intel-service settings.

Every provider key is optional and defaults to empty. A missing key doesn't
break anything: the owning source reports itself ``disabled`` and is skipped in
the fan-out. This is what lets the whole test suite — and a first-run demo —
work with no keys at all.
"""

from __future__ import annotations

from pydantic_settings import SettingsConfigDict
from sentinel_core.config import CoreSettings


class IntelSettings(CoreSettings):
    model_config = SettingsConfigDict(env_prefix="SENTINEL_", extra="ignore")

    # --- provider API keys (all optional) --------------------------------
    virustotal_api_key: str = ""
    abuseipdb_api_key: str = ""
    otx_api_key: str = ""
    threatfox_auth_key: str = ""  # abuse.ch now requires an Auth-Key
    greynoise_api_key: str = ""  # Community endpoint; key optional but nicer
    nvd_api_key: str = ""  # optional; raises NVD rate limits

    # --- caching ---------------------------------------------------------
    #: Default TTL (seconds) for cached provider answers. Reputation data is
    #: not real-time, so a few hours of caching massively cuts API usage.
    intel_cache_ttl: int = 3600
    #: KEV/NVD feeds change slowly; cache them much longer.
    feed_cache_ttl: int = 21600

    # --- resilience ------------------------------------------------------
    intel_timeout_seconds: float = 8.0
    intel_retry_attempts: int = 3
    intel_retry_base_delay: float = 0.5  # exponential backoff seed
    #: Minimum seconds between calls to a single provider (crude rate limit).
    intel_min_interval: float = 0.0
