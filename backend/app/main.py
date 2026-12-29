"""FastAPI application entrypoint for AegisBrain — AI IT Security Brain."""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

import structlog
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.v1.router import router as v1_router
from app.connectors.scheduler import collector_scheduler
from app.core.config import get_settings, validate_production_security
from app.core.security import RateLimitMiddleware, SecurityHeadersMiddleware
from app.db.session import init_db

log = structlog.get_logger()


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
    settings = get_settings()
    validate_production_security(settings)
    await init_db()
    if settings.collector_daemon_enabled:
        collector_scheduler.start()
    log.info("aegisbrain.started", env=settings.app_env, mode=settings.brain_mode)
    try:
        yield
    finally:
        await collector_scheduler.stop()


def create_app() -> FastAPI:
    settings = get_settings()
    app = FastAPI(
        title=settings.app_name,
        version=settings.app_version,
        lifespan=lifespan,
    )
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origin_list(),
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )
    app.add_middleware(SecurityHeadersMiddleware)
    app.add_middleware(
        RateLimitMiddleware, requests_per_minute=settings.rate_limit_requests_per_minute
    )
    app.include_router(v1_router, prefix="/api/v1")
    return app


app = create_app()
