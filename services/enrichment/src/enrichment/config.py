"""Enrichment-service settings."""

from __future__ import annotations

from pydantic_settings import SettingsConfigDict
from sentinel_core.config import CoreSettings


class EnrichmentSettings(CoreSettings):
    model_config = SettingsConfigDict(env_prefix="SENTINEL_", extra="ignore")

    #: Base URL of the intel service (used by the HTTP intel client).
    intel_service_url: str = "http://intel:8002"
    intel_client_timeout: float = 10.0

    #: Path to a MaxMind GeoLite2-Country .mmdb. Absent -> GeoIP silently skips,
    #: so the service still runs without the (licence-gated) database.
    geoip_db_path: str = "/data/GeoLite2-Country.mmdb"

    #: Consumer-group identity on the normalized-events stream.
    consumer_group: str = "enrichment"
    consumer_name: str = "enrichment-1"

    #: Only observables the intel layer can meaningfully judge are looked up;
    #: this caps fan-out so one noisy event can't trigger dozens of calls.
    max_observables_per_event: int = 25
