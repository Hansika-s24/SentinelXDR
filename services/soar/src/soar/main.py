"""Composition root for the SOAR service."""

from __future__ import annotations

import asyncio
import logging
from contextlib import asynccontextmanager, suppress

import httpx
from fastapi import FastAPI

from .config import SoarSettings
from .factory import build_service
from .infrastructure.audit import Database


@asynccontextmanager
async def lifespan(app: FastAPI):
    settings: SoarSettings = app.state.settings
    logging.basicConfig(level=settings.log_level)

    client = httpx.AsyncClient(timeout=10.0)
    db = Database(settings.effective_dsn())
    await db.create_all()
    app.state.http_client = client
    app.state.db = db
    service = build_service(settings, db, client)
    app.state.soar_service = service

    if settings.environment == "test":
        yield
        await client.aclose()
        await db.dispose()
        return

    from redis import asyncio as aioredis
    from sentinel_core.streaming import StreamConsumer

    redis_client = aioredis.from_url(settings.redis_url, decode_responses=True)
    consumer = StreamConsumer(
        redis_client,
        settings.incidents_stream,
        group=settings.consumer_group,
        consumer=settings.consumer_name,
        batch_size=settings.stream_batch_size,
        block_ms=settings.stream_block_ms,
    )
    stop = asyncio.Event()
    task = asyncio.create_task(service.run(consumer, stop=stop))
    try:
        yield
    finally:
        stop.set()
        task.cancel()
        with suppress(asyncio.CancelledError):
            await task
        await redis_client.aclose()
        await client.aclose()
        await db.dispose()


def create_app(settings: SoarSettings | None = None) -> FastAPI:
    settings = settings or SoarSettings()
    app = FastAPI(title="SentinelXDR SOAR Service", version="0.1.0", lifespan=lifespan)
    app.state.settings = settings
    from .api.routes import router

    app.include_router(router)
    return app


app = create_app()
