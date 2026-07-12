"""Composition root for the normalization service.

Wires domain + infrastructure + API together. The app factory pattern
(`create_app`) means tests can build an app with a fake publisher and no Redis.
"""

from __future__ import annotations

import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI
from sentinel_core.config import CoreSettings

from .api.routes import router
from .application.service import NormalizationService
from .domain.normalizers import build_default_registry
from .infrastructure.event_bus import EventPublisher, RedisStreamPublisher


@asynccontextmanager
async def lifespan(app: FastAPI):
    settings: CoreSettings = app.state.settings
    logging.basicConfig(level=settings.log_level)

    publisher: EventPublisher | None = None
    redis_client = None
    if settings.environment != "test":
        # Imported lazily so tests don't require redis to be installed/running.
        from redis import asyncio as aioredis

        redis_client = aioredis.from_url(settings.redis_url, decode_responses=True)
        publisher = RedisStreamPublisher(redis_client, settings.events_stream)

    app.state.normalization_service = NormalizationService(
        registry=build_default_registry(),
        publisher=publisher,
    )
    try:
        yield
    finally:
        if redis_client is not None:
            await redis_client.aclose()


def create_app(settings: CoreSettings | None = None) -> FastAPI:
    settings = settings or CoreSettings()
    app = FastAPI(title="SentinelXDR Normalization Service", version="0.1.0",
                  lifespan=lifespan)
    app.state.settings = settings
    app.include_router(router)
    return app


app = create_app()
