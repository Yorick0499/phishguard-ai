"""FastAPI entrypoint with OWASP security headers and lifespan initialization."""

from __future__ import annotations

from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from services.api.app.batch_runner import close_arq_pool
from services.api.app.config import get_settings
from services.api.app.database import init_db
from services.api.app.enrichment import close_redis_clients
from services.api.app.routers import init_services, router
from services.api.app.security import rate_limiter


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncGenerator[None, None]:
    await init_db()
    init_services()
    try:
        yield
    finally:
        await close_arq_pool()
        await close_redis_clients()
        await rate_limiter.close()


def create_app() -> FastAPI:
    settings = get_settings()
    app = FastAPI(
        title="PhishGuard AI API",
        version="1.0.0",
        description="Production Hybrid AI Phishing URL Detection & Isolated Sandbox API",
        lifespan=lifespan,
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origin_list,
        allow_credentials=True,
        allow_methods=["GET", "POST", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", "X-API-Key"],
    )

    @app.middleware("http")
    async def owasp_security_headers(request: Request, call_next) -> Response:  # type: ignore[no-untyped-def]
        response: Response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Permissions-Policy"] = (
            "geolocation=(), microphone=(), camera=(), payment=()"
        )
        response.headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'"
        response.headers["Strict-Transport-Security"] = (
            "max-age=63072000; includeSubDomains; preload"
        )
        return response

    app.include_router(router)
    return app


app = create_app()
