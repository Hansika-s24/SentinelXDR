"""Composition root for the reporting service."""

from __future__ import annotations

import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI
from sentinel_core.config import CoreSettings

from .application.service import ReportingService
from .infrastructure.pdf import default_renderer


@asynccontextmanager
async def lifespan(app: FastAPI):
    settings: CoreSettings = app.state.settings
    logging.basicConfig(level=settings.log_level)
    app.state.reporting_service = ReportingService(default_renderer())
    yield


def create_app(settings: CoreSettings | None = None) -> FastAPI:
    settings = settings or CoreSettings()
    app = FastAPI(
        title="SentinelXDR Reporting Service", version="0.1.0", lifespan=lifespan
    )
    app.state.settings = settings
    from .api.routes import router

    app.include_router(router)
    return app


app = create_app()
