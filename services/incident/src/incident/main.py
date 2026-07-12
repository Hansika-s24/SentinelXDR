"""Composition root for the incident service."""

from __future__ import annotations

import asyncio
import logging
from contextlib import asynccontextmanager, suppress

from fastapi import FastAPI

from .application.asset_service import AssetService
from .application.service import IncidentService
from .config import IncidentSettings
from .infrastructure.db.base import Database


def _build(
    db: Database, settings: IncidentSettings
) -> tuple[IncidentService, AssetService]:
    case_manager = None
    if settings.thehive_sync_enabled and settings.thehive_url:
        import httpx

        from .infrastructure.thehive import TheHiveClient

        client = httpx.AsyncClient(timeout=10.0)
        case_manager = TheHiveClient(
            settings.thehive_url, settings.thehive_api_key, client
        )
    incident_service = IncidentService(
        db,
        case_manager=case_manager,
        merge_window_seconds=settings.incident_merge_window_seconds,
    )
    return incident_service, AssetService(db)


@asynccontextmanager
async def lifespan(app: FastAPI):
    settings: IncidentSettings = app.state.settings
    logging.basicConfig(level=settings.log_level)

    db = Database(settings.effective_dsn())
    app.state.db = db
    incident_service, asset_service = _build(db, settings)
    app.state.incident_service = incident_service
    app.state.asset_service = asset_service

    if settings.environment == "test":
        # Create the schema on SQLite and skip Redis. Lets TestClient-based
        # tests hit the DB-backed endpoints with no external services.
        await db.create_all()
        yield
        await db.dispose()
        return

    # First-run convenience: ensure tables exist. Prod schema evolution is via
    # Alembic (`alembic upgrade head`); create_all is idempotent and harmless.
    await db.create_all()

    from redis import asyncio as aioredis
    from sentinel_core.streaming import StreamConsumer, StreamProducer

    redis_client = aioredis.from_url(settings.redis_url, decode_responses=True)
    consumer = StreamConsumer(
        redis_client,
        settings.signals_stream,
        group=settings.consumer_group,
        consumer=settings.consumer_name,
        batch_size=settings.stream_batch_size,
        block_ms=settings.stream_block_ms,
    )
    producer = StreamProducer(redis_client, settings.incidents_stream)

    stop = asyncio.Event()
    task = asyncio.create_task(incident_service.run(consumer, producer, stop=stop))
    try:
        yield
    finally:
        stop.set()
        task.cancel()
        with suppress(asyncio.CancelledError):
            await task
        await redis_client.aclose()
        await db.dispose()


def create_app(settings: IncidentSettings | None = None) -> FastAPI:
    settings = settings or IncidentSettings()
    app = FastAPI(
        title="SentinelXDR Incident Service", version="0.1.0", lifespan=lifespan
    )
    app.state.settings = settings
    from .api.routes import router

    app.include_router(router)
    return app


app = create_app()
