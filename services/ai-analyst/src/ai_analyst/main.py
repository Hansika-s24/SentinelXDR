"""Composition root for the AI-analyst service."""

from __future__ import annotations

import logging
from contextlib import asynccontextmanager

import httpx
from fastapi import FastAPI

from .application.service import AnalystService
from .config import AnalystSettings
from .infrastructure.llm import OllamaClient, StaticLLMClient


@asynccontextmanager
async def lifespan(app: FastAPI):
    settings: AnalystSettings = app.state.settings
    logging.basicConfig(level=settings.log_level)

    if settings.environment == "test":
        # Default to a disabled LLM (pure fallback); tests inject their own.
        app.state.analyst_service = AnalystService(StaticLLMClient(), enabled=False)
        yield
        return

    client = httpx.AsyncClient(timeout=settings.ollama_timeout_seconds)
    app.state.http_client = client
    llm = OllamaClient(
        settings.ollama_url,
        settings.ollama_model,
        client,
        temperature=settings.ollama_temperature,
    )
    app.state.analyst_service = AnalystService(llm, enabled=settings.ai_enabled)
    try:
        yield
    finally:
        await client.aclose()


def create_app(settings: AnalystSettings | None = None) -> FastAPI:
    settings = settings or AnalystSettings()
    app = FastAPI(
        title="SentinelXDR AI-Analyst Service", version="0.1.0", lifespan=lifespan
    )
    app.state.settings = settings
    from .api.routes import router

    app.include_router(router)
    return app


app = create_app()
