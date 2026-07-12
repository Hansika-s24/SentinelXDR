"""Composition root for the API gateway."""

from __future__ import annotations

import asyncio
import logging
from contextlib import asynccontextmanager, suppress

import httpx
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from .config import GatewaySettings
from .live import ConnectionManager, stream_incidents
from .upstream import HttpUpstream


@asynccontextmanager
async def lifespan(app: FastAPI):
    settings: GatewaySettings = app.state.settings
    logging.basicConfig(level=settings.log_level)

    app.state.connection_manager = ConnectionManager()

    if settings.environment == "test":
        # Tests inject a fake upstream; no HTTP client / Redis needed.
        yield
        return

    client = httpx.AsyncClient(timeout=15.0)
    app.state.http_client = client
    app.state.upstream = HttpUpstream(settings, client)

    from redis import asyncio as aioredis

    redis_client = aioredis.from_url(settings.redis_url, decode_responses=True)
    task = asyncio.create_task(
        stream_incidents(
            app.state.connection_manager, redis_client, settings.incidents_stream
        )
    )
    try:
        yield
    finally:
        task.cancel()
        with suppress(asyncio.CancelledError):
            await task
        await client.aclose()
        await redis_client.aclose()


def create_app(settings: GatewaySettings | None = None) -> FastAPI:
    settings = settings or GatewaySettings()
    app = FastAPI(title="SentinelXDR API Gateway", version="0.1.0", lifespan=lifespan)
    app.state.settings = settings
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )
    from .routes import router

    app.include_router(router)
    return app


app = create_app()
