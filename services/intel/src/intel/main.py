"""Composition root for the intel service.

Builds the shared httpx client, the source registry, and a cache (Redis in
prod, in-memory in test), then wires them into :class:`IntelService`. The app
factory lets tests construct an app with a mock transport + in-memory cache and
zero network.
"""

from __future__ import annotations

import logging
from contextlib import asynccontextmanager

import httpx
from fastapi import FastAPI

from .application.service import IntelService
from .config import IntelSettings
from .domain.sources import build_default_sources
from .infrastructure.cache import InMemoryCache, RedisCache


@asynccontextmanager
async def lifespan(app: FastAPI):
    settings: IntelSettings = app.state.settings
    logging.basicConfig(level=settings.log_level)

    client = httpx.AsyncClient(timeout=settings.intel_timeout_seconds)
    app.state.http_client = client

    if settings.environment == "test":
        cache = InMemoryCache()
    else:
        from redis import asyncio as aioredis

        redis_client = aioredis.from_url(settings.redis_url, decode_responses=True)
        app.state.redis_client = redis_client
        cache = RedisCache(redis_client)

    app.state.intel_service = IntelService(
        sources=build_default_sources(client, settings),
        cache=cache,
        cache_ttl=settings.intel_cache_ttl,
    )
    try:
        yield
    finally:
        await client.aclose()
        redis = getattr(app.state, "redis_client", None)
        if redis is not None:
            await redis.aclose()


def create_app(settings: IntelSettings | None = None) -> FastAPI:
    settings = settings or IntelSettings()
    app = FastAPI(title="SentinelXDR Intel Service", version="0.1.0", lifespan=lifespan)
    app.state.settings = settings
    from .api.routes import router

    app.include_router(router)
    return app


app = create_app()
