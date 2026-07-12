"""API-gateway settings: upstream service URLs, JWT, CORS."""

from __future__ import annotations

from pydantic_settings import SettingsConfigDict
from sentinel_core.config import CoreSettings


class GatewaySettings(CoreSettings):
    model_config = SettingsConfigDict(env_prefix="SENTINEL_", extra="ignore")

    # Upstream services the BFF aggregates.
    intel_url: str = "http://intel:8002"
    incident_url: str = "http://incident:8005"
    soar_url: str = "http://soar:8006"
    ai_analyst_url: str = "http://ai-analyst:8007"
    reporting_url: str = "http://reporting:8008"

    # --- auth ------------------------------------------------------------
    jwt_secret: str = "change-me-in-production-with-a-32b-min-secret"
    jwt_algorithm: str = "HS256"
    jwt_expire_minutes: int = 720
    # Demo credentials (single admin). In production these come from a real IdP.
    admin_username: str = "admin"
    admin_password: str = "sentinel"

    # --- CORS ------------------------------------------------------------
    cors_origins: list[str] = ["http://localhost:5173", "http://localhost:3000"]
