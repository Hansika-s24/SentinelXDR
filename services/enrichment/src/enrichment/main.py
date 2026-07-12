"""Composition root for the enrichment service.

In non-test environments it wires the HTTP intel client + MaxMind GeoIP, opens
Redis stream consumer/producer, and launches the consume/enrich/publish loop as
a background task. In test it wires nothing external — the app is built with a
static intel client + static GeoIP injected by the test.
"""

from __future__ import annotations

import asyncio
import logging
from contextlib import asynccontextmanager, suppress

import httpx
from fastapi import FastAPI

from .application.service import EnrichmentService
from .config import EnrichmentSettings
from .infrastructure.geoip import load_geoip
from .infrastructure.intel_client import HttpIntelClient


@asynccontextmanager
async def lifespan(app: FastAPI):
    settings: EnrichmentSettings = app.state.settings
    logging.basicConfig(level=settings.log_level)

    if settings.environment == "test":
        # The test injects its own service onto app.state; do nothing external.
        yield
        return

    from redis import asyncio as aioredis
    from sentinel_core.streaming import StreamConsumer, StreamProducer

    http_client = httpx.AsyncClient(timeout=settings.intel_client_timeout)
    redis_client = aioredis.from_url(settings.redis_url, decode_responses=True)

    service = EnrichmentService(
        intel=HttpIntelClient(settings.intel_service_url, http_client),
        geoip=load_geoip(settings.geoip_db_path),
        max_observables=settings.max_observables_per_event,
    )
    app.state.enrichment_service = service

    consumer = StreamConsumer(
        redis_client,
        settings.events_stream,
        group=settings.consumer_group,
        consumer=settings.consumer_name,
        batch_size=settings.stream_batch_size,
        block_ms=settings.stream_block_ms,
    )
    producer = StreamProducer(redis_client, settings.enriched_stream)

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


def create_app(settings: EnrichmentSettings | None = None) -> FastAPI:
    settings = settings or EnrichmentSettings()
    app = FastAPI(
        title="SentinelXDR Enrichment Service", version="0.1.0", lifespan=lifespan
    )
    app.state.settings = settings
    from .api.routes import router

    app.include_router(router)
    return app


app = create_app()
