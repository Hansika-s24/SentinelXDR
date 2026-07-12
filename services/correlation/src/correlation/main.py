"""Composition root for the correlation service."""

from __future__ import annotations

import asyncio
import logging
from contextlib import asynccontextmanager, suppress

import httpx
from fastapi import FastAPI

from .config import CorrelationSettings
from .factory import build_service


@asynccontextmanager
async def lifespan(app: FastAPI):
    settings: CorrelationSettings = app.state.settings
    logging.basicConfig(level=settings.log_level)

    if settings.environment == "test":
        app.state.correlation_service = build_service(settings)
        yield
        return

    from redis import asyncio as aioredis
    from sentinel_core.streaming import StreamConsumer, StreamProducer

    from .infrastructure.asset_client import HttpAssetClient

    http_client = httpx.AsyncClient(timeout=10.0)
    redis_client = aioredis.from_url(settings.redis_url, decode_responses=True)

    incident_url = "http://incident:8005"
    service = build_service(settings, assets=HttpAssetClient(incident_url, http_client))
    app.state.correlation_service = service

    consumer = StreamConsumer(
        redis_client,
        settings.enriched_stream,
        group=settings.consumer_group,
        consumer=settings.consumer_name,
        batch_size=settings.stream_batch_size,
        block_ms=settings.stream_block_ms,
    )
    producer = StreamProducer(redis_client, settings.signals_stream)

    stop = asyncio.Event()
    task = asyncio.create_task(service.run(consumer, producer, stop=stop))
    try:
        yield
    finally:
        stop.set()
        task.cancel()
        with suppress(asyncio.CancelledError):
            await task
        await http_client.aclose()
        await redis_client.aclose()


def create_app(settings: CorrelationSettings | None = None) -> FastAPI:
    settings = settings or CorrelationSettings()
    app = FastAPI(
        title="SentinelXDR Correlation Service", version="0.1.0", lifespan=lifespan
    )
    app.state.settings = settings
    from .api.routes import router

    app.include_router(router)
    return app


app = create_app()
