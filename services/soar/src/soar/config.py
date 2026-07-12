"""SOAR-service settings.

Safety-first defaults: every destructive capability is OFF and every driver is
dry-run unless explicitly enabled here. Nothing fires against the real world by
accident.
"""

from __future__ import annotations

from pydantic_settings import SettingsConfigDict
from sentinel_core.config import CoreSettings


class SoarSettings(CoreSettings):
    model_config = SettingsConfigDict(env_prefix="SENTINEL_", extra="ignore")

    db_dsn: str = ""
    playbooks_path: str = "/app/services/soar/playbooks"
    consumer_group: str = "soar"
    consumer_name: str = "soar-1"

    # --- master safety switch --------------------------------------------
    #: When False (default), EVERY action runs in dry-run: it logs what it would
    #: do to the audit trail and returns success, but performs no side effect.
    soar_actions_enabled: bool = False

    # --- per-destructive-action enables (all default OFF) ----------------
    enable_block_ip: bool = False
    enable_run_query: bool = False
    enable_create_case: bool = False

    # --- integration endpoints (only used when the action is enabled) ----
    discord_webhook_url: str = ""
    slack_webhook_url: str = ""
    shuffle_webhook_url: str = ""
    email_smtp_host: str = ""
    email_from: str = "sentinelxdr@example.com"
    email_to: str = ""
    firewall_api_url: str = ""
    firewall_api_key: str = ""
    velociraptor_url: str = ""
    velociraptor_api_key: str = ""
    thehive_url: str = ""
    thehive_api_key: str = ""

    def effective_dsn(self) -> str:
        return self.db_dsn or self.postgres_dsn
