"""Shared, environment-driven settings base for all services.

Each service subclasses this so common infra config (Postgres, Redis, logging)
is defined once. Uses pydantic-settings so 12-factor env vars just work.
"""

from __future__ import annotations

from pydantic_settings import BaseSettings, SettingsConfigDict


class CoreSettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="SENTINEL_", extra="ignore")

    environment: str = "development"
    log_level: str = "INFO"

    postgres_dsn: str = "postgresql+asyncpg://sentinel:sentinel@postgres:5432/sentinel"
    redis_url: str = "redis://redis:6379/0"

    # --- pipeline stream names -------------------------------------------
    # The event-driven backbone. Each stage consumes the previous stage's
    # stream and publishes onto its own, so services stay decoupled and can be
    # scaled/replaced independently. Consumer *groups* (below) let several
    # replicas of a stage share the load without double-processing.
    events_stream: str = "sentinel:events:normalized"
    enriched_stream: str = "sentinel:events:enriched"
    signals_stream: str = "sentinel:signals"
    incidents_stream: str = "sentinel:incidents"

    #: How many stream entries a consumer reads per poll, and how long it
    #: blocks waiting for new ones. Small batch + short block keeps latency low
    #: while still amortising round-trips.
    stream_batch_size: int = 50
    stream_block_ms: int = 2000
