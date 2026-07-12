"""LLM client behind a Protocol so the service is testable without Ollama.

``OllamaClient`` talks to a local Ollama server; ``StaticLLMClient`` returns a
canned response (or raises) so tests cover both the happy path and the fallback
path with zero model dependency.
"""

from __future__ import annotations

from typing import Protocol

import httpx


class LLMUnavailable(Exception):
    """Raised when the model can't be reached or times out."""


class LLMClient(Protocol):
    async def generate(self, prompt: str) -> str: ...


class OllamaClient:
    def __init__(
        self,
        base_url: str,
        model: str,
        client: httpx.AsyncClient,
        *,
        temperature: float = 0.2,
    ) -> None:
        self._base = base_url.rstrip("/")
        self._model = model
        self._client = client
        self._temperature = temperature

    async def generate(self, prompt: str) -> str:
        """Call Ollama's /api/generate with JSON mode. Any transport/timeout error
        is normalised to LLMUnavailable so the service can fall back cleanly."""
        try:
            resp = await self._client.post(
                f"{self._base}/api/generate",
                json={
                    "model": self._model,
                    "prompt": prompt,
                    "format": "json",  # ask Ollama to constrain output to JSON
                    "stream": False,
                    "options": {"temperature": self._temperature},
                },
            )
            resp.raise_for_status()
            return resp.json().get("response", "")
        except (httpx.HTTPError, httpx.TimeoutException) as exc:
            raise LLMUnavailable(str(exc)) from exc


class StaticLLMClient:
    """Test double: returns a fixed response, or raises to exercise the fallback."""

    def __init__(self, response: str | None = None, *, fail: bool = False) -> None:
        self._response = response
        self._fail = fail

    async def generate(self, prompt: str) -> str:
        if self._fail:
            raise LLMUnavailable("static client configured to fail")
        return self._response or ""
