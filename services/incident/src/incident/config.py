"""Incident-service settings."""

from __future__ import annotations

from pydantic_settings import SettingsConfigDict
from sentinel_core.config import CoreSettings


class IncidentSettings(CoreSettings):
    model_config = SettingsConfigDict(env_prefix="SENTINEL_", extra="ignore")

    #: Tests point this at in-memory SQLite (aiosqlite); prod uses the inherited
    #: asyncpg DSN. Kept separate so a test never touches Postgres.
    db_dsn: str = ""

    #: An open incident for the same asset within this window absorbs new
    #: signals instead of spawning a duplicate case.
    incident_merge_window_seconds: int = 3600

    # --- TheHive / Cortex sync (optional) --------------------------------
    thehive_url: str = ""
    thehive_api_key: str = ""
    thehive_sync_enabled: bool = False

    consumer_group: str = "incident"
    consumer_name: str = "incident-1"

    def effective_dsn(self) -> str:
        return self.db_dsn or self.postgres_dsn
