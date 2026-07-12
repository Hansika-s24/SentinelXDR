"""AI-analyst settings. The LLM is optional: if Ollama is unreachable the service
falls back to a deterministic templated summary, so the pipeline never depends on
a model being up."""

from __future__ import annotations

from pydantic_settings import SettingsConfigDict
from sentinel_core.config import CoreSettings


class AnalystSettings(CoreSettings):
    model_config = SettingsConfigDict(env_prefix="SENTINEL_", extra="ignore")

    ollama_url: str = "http://ollama:11434"
    ollama_model: str = "llama3"
    #: Keep this tight — analysts wait on this synchronously; better a fast
    #: templated fallback than a hung request.
    ollama_timeout_seconds: float = 30.0
    #: Low temperature: we want consistent, grounded summaries, not creativity.
    ollama_temperature: float = 0.2
    #: Master switch; when False the service always uses the templated fallback
    #: (handy for demos/CI where no GPU/Ollama is present).
    ai_enabled: bool = True
