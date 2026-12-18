"""ARQ async enrichment & durable batch worker (DNS/RDAP/TLS/Sandbox + BatchJob execution)."""

from __future__ import annotations

import asyncio
import logging
from typing import Any, ClassVar
from urllib.parse import urlparse

from arq.connections import RedisSettings
from services.api.app.batch_runner import process_batch_job_by_id, recover_orphaned_batch_jobs
from services.api.app.config import get_settings
from services.api.app.enrichment import (
    LocalThreatIntelStore,
    call_sandbox,
    close_redis_clients,
    enrich_dns,
    enrich_rdap,
    enrich_tls,
    get_cached_or_compute,
    validate_for_live_enrichment,
)
from services.api.app.ml_engine import PhishGuardMLEngine

from phishguard_core import canonicalize_url

logger = logging.getLogger(__name__)


async def startup(ctx: dict[str, Any]) -> None:
    """Initialize verified ML engine and Threat Intel store once per worker process."""
    settings = get_settings()
    ctx["ml_engine"] = PhishGuardMLEngine(
        settings.model_artifacts_dir,
        fail_closed=settings.is_production and not settings.allow_heuristic_fallback,
    )
    ctx["ti_store"] = LocalThreatIntelStore(settings.feeds_dir)
    ctx["recovery_task"] = asyncio.create_task(
        recover_orphaned_batch_jobs(ctx["ml_engine"], ctx["ti_store"])
    )
    logger.info("ARQ worker initialized (ml_mode=%s)", ctx["ml_engine"].mode)


async def shutdown(_ctx: dict[str, Any]) -> None:
    await close_redis_clients()


async def run_batch_job(ctx: dict[str, Any], job_id: str) -> dict[str, str]:
    """Execute a persisted BatchJob durably inside the ARQ worker."""
    await process_batch_job_by_id(
        job_id,
        engine=ctx.get("ml_engine"),
        ti_store=ctx.get("ti_store"),
    )
    return {"job_id": job_id, "status": "processed"}


async def enrich_url_job(
    _ctx: dict[str, object], raw_url: str, run_sandbox: bool = True
) -> dict[str, object]:
    """Run SSRF-guarded Layer C enrichment asynchronously and populate Redis cache."""
    settings = get_settings()
    c = canonicalize_url(raw_url)
    target, ssrf_err = await validate_for_live_enrichment(c.canonical_url)
    if target is None:
        return {"defanged_url": c.defanged_url, "ssrf_blocked": ssrf_err}

    dom = c.registered_domain
    dns_d, rdap_d, tls_d = await asyncio.gather(
        get_cached_or_compute(
            settings.redis_url, f"pg:dns:{target.hostname}", 600, lambda: enrich_dns(target, dom)
        ),
        get_cached_or_compute(settings.redis_url, f"pg:rdap:{dom}", 3600, lambda: enrich_rdap(dom)),
        get_cached_or_compute(
            settings.redis_url,
            f"pg:tls:{target.hostname}:{target.port}",
            900,
            lambda: enrich_tls(target),
        ),
    )
    sb_d = None
    if run_sandbox:
        sb = await call_sandbox(
            c.canonical_url,
            settings.sandbox_url,
            settings.sandbox_internal_token,
            settings.sandbox_timeout_seconds,
        )
        sb_d = sb.model_dump()

    return {
        "defanged_url": c.defanged_url,
        "dns": dns_d,
        "rdap": rdap_d,
        "tls": tls_d,
        "sandbox": sb_d,
    }


def _parse_redis_settings() -> RedisSettings:
    parsed = urlparse(get_settings().redis_url)
    return RedisSettings(
        host=parsed.hostname or "redis",
        port=parsed.port or 6379,
        password=parsed.password,
        database=int((parsed.path or "/0").lstrip("/") or 0),
    )


class WorkerSettings:
    functions: ClassVar[list[object]] = [enrich_url_job, run_batch_job]
    on_startup = startup
    on_shutdown = shutdown
    redis_settings = _parse_redis_settings()
    max_jobs = 16
    job_timeout = 180
    max_tries = 3
