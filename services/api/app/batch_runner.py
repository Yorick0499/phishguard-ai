"""Durable batch job execution (ARQ + in-process fallback), CSV formula neutralization, and query redaction."""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import re
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlparse

from fastapi import BackgroundTasks, HTTPException
from services.api.app.config import get_settings
from services.api.app.database import get_session_factory
from services.api.app.enrichment import LocalThreatIntelStore
from services.api.app.ml_engine import PhishGuardMLEngine
from services.api.app.models import BatchJob
from sqlalchemy import select

from phishguard_core import SensitivityProfile, defang_url, score_to_verdict

logger = logging.getLogger(__name__)

_CSV_FORMULA_PREFIXES: tuple[str, ...] = ("=", "+", "-", "@", "\t", "\r")
_SENSITIVE_QUERY_KEYS: frozenset[str] = frozenset(
    {
        "token",
        "access_token",
        "refresh_token",
        "id_token",
        "code",
        "key",
        "api_key",
        "apikey",
        "password",
        "passwd",
        "pwd",
        "secret",
        "auth",
        "jwt",
        "session",
        "session_id",
        "sid",
        "sig",
        "signature",
        "reset_token",
    }
)
_SAFE_FILENAME_RE = re.compile(r"[^a-zA-Z0-9_-]")


def neutralize_csv_cell(value: object) -> str:
    """Prevent CSV/Spreadsheet Formula Injection when exports are opened in Excel/LibreOffice."""
    text = "" if value is None else str(value)
    stripped = text.lstrip(" ")
    if stripped.startswith(_CSV_FORMULA_PREFIXES):
        return f"'{text}"
    return text


def safe_job_filename_fragment(job_id: str) -> str:
    cleaned = _SAFE_FILENAME_RE.sub("", job_id[:12])
    return cleaned or "batch"


def redact_query_string(query: str) -> str:
    """Mask values of sensitive query parameters before persisting or logging URLs."""
    if not query:
        return ""
    pairs = parse_qsl(query, keep_blank_values=True)
    if not pairs:
        return query
    redacted: list[tuple[str, str]] = []
    changed = False
    for k, v in pairs:
        if k.lower() in _SENSITIVE_QUERY_KEYS and v:
            redacted.append((k, "[REDACTED]"))
            changed = True
        else:
            redacted.append((k, v))
    return urlencode(redacted, safe="[]") if changed else query


def redact_defanged_url(defanged_url: str) -> str:
    """Apply sensitive query parameter redaction to a defanged URL string."""
    if "?" not in defanged_url:
        return defanged_url
    base, query = defanged_url.split("?", 1)
    return f"{base}?{redact_query_string(query)}"


async def process_batch_job_by_id(
    job_id: str,
    engine: PhishGuardMLEngine | None = None,
    ti_store: LocalThreatIntelStore | None = None,
) -> None:
    """Process a persisted BatchJob record safely (used by both ARQ worker and local fallback)."""
    settings = get_settings()
    eng = engine or PhishGuardMLEngine(
        settings.model_artifacts_dir,
        fail_closed=settings.is_production and not settings.allow_heuristic_fallback,
    )
    ti_svc = ti_store or LocalThreatIntelStore(settings.feeds_dir)
    factory = get_session_factory()

    async with factory() as db:
        job = (await db.execute(select(BatchJob).where(BatchJob.id == job_id))).scalar_one_or_none()
        if job is None:
            return
        urls: list[str] = json.loads(job.urls_json) if job.urls_json else []
        try:
            profile = SensitivityProfile(job.sensitivity_profile)
        except ValueError:
            profile = SensitivityProfile.BALANCED
        job.status = "running"
        await db.commit()

    results: list[dict[str, object]] = []
    try:
        for idx, raw_u in enumerate(urls, start=1):
            try:
                t1 = await asyncio.to_thread(eng.predict_tier1, raw_u)
                ti = ti_svc.lookup(t1.layer_a.canonical)
                score = (
                    max(t1.probability, 0.995)
                    if (ti.in_openphish or ti.in_urlhaus)
                    else t1.probability
                )
                verdict = score_to_verdict(score, profile).value
                results.append(
                    {
                        "defanged_url": redact_defanged_url(t1.layer_a.canonical.defanged_url),
                        "registered_domain": t1.layer_a.canonical.registered_domain,
                        "score": round(score, 5),
                        "verdict": verdict,
                        "ioc_hit": ti.in_openphish or ti.in_urlhaus,
                        "latency_ms": t1.breakdown.latency_ms,
                    }
                )
            except Exception as exc:
                results.append(
                    {
                        "defanged_url": redact_defanged_url(defang_url(raw_u[:120])),
                        "registered_domain": "",
                        "score": 0.0,
                        "verdict": "ERROR",
                        "ioc_hit": False,
                        "latency_ms": 0.0,
                        "error": f"scan_failed:{type(exc).__name__}",
                    }
                )

            if idx % 10 == 0 or idx == len(urls):
                async with factory() as db:
                    job = (
                        await db.execute(select(BatchJob).where(BatchJob.id == job_id))
                    ).scalar_one_or_none()
                    if job is not None:
                        job.completed_urls = idx
                        job.results_json = json.dumps(results)
                        if idx == len(urls):
                            job.status = "completed"
                            job.completed_at = datetime.now(UTC)
                        await db.commit()
    except Exception as exc:
        logger.exception("Batch job %s failed unexpectedly", job_id)
        async with factory() as db:
            job = (
                await db.execute(select(BatchJob).where(BatchJob.id == job_id))
            ).scalar_one_or_none()
            if job is not None:
                job.status = "failed"
                job.error_message = f"batch_error:{type(exc).__name__}"[:250]
                await db.commit()


async def recover_orphaned_batch_jobs(
    engine: PhishGuardMLEngine,
    ti_store: LocalThreatIntelStore,
    stale_minutes: int = 5,
) -> int:
    """Resume BatchJobs left in queued/running state after an unexpected restart."""
    cutoff = datetime.now(UTC) - timedelta(minutes=stale_minutes)
    factory = get_session_factory()
    async with factory() as db:
        rows = (
            (
                await db.execute(
                    select(BatchJob.id).where(
                        BatchJob.status.in_(("queued", "running")),
                        BatchJob.created_at <= cutoff,
                    )
                )
            )
            .scalars()
            .all()
        )
    for jid in rows:
        await process_batch_job_by_id(jid, engine=engine, ti_store=ti_store)
    return len(rows)


_arq_pool: Any = None
_arq_pool_url: str | None = None


async def _get_arq_pool(redis_url: str) -> Any:
    global _arq_pool, _arq_pool_url
    if _arq_pool is not None and _arq_pool_url == redis_url:
        return _arq_pool
    if _arq_pool is not None:
        await close_arq_pool()
    from arq import create_pool
    from arq.connections import RedisSettings

    parsed = urlparse(redis_url)
    redis_cfg = RedisSettings(
        host=parsed.hostname or "redis",
        port=parsed.port or 6379,
        password=parsed.password,
        database=int((parsed.path or "/0").lstrip("/") or 0),
        conn_timeout=1,
        conn_retries=0,
    )
    _arq_pool = await asyncio.wait_for(create_pool(redis_cfg), timeout=0.8)
    _arq_pool_url = redis_url
    return _arq_pool


async def close_arq_pool() -> None:
    """Close the module-level cached ARQ Redis pool on FastAPI shutdown."""
    global _arq_pool, _arq_pool_url
    if _arq_pool is not None:
        with contextlib.suppress(Exception):
            await _arq_pool.aclose()
        _arq_pool = None
        _arq_pool_url = None


async def enqueue_batch_job(
    job_id: str,
    background_tasks: BackgroundTasks,
    engine: PhishGuardMLEngine,
    ti_store: LocalThreatIntelStore,
) -> str:
    """Dispatch batch job to ARQ Redis worker; fail-closed (503) in production if Redis is down."""
    settings = get_settings()
    try:
        pool = await _get_arq_pool(settings.redis_url)
        await pool.enqueue_job("run_batch_job", job_id, _job_id=f"batch:{job_id}")
        return "arq"
    except Exception:
        await close_arq_pool()
        if settings.is_production:
            raise HTTPException(
                status_code=503,
                detail="Batch queue temporarily unavailable; please retry shortly.",
            ) from None
        background_tasks.add_task(process_batch_job_by_id, job_id, engine, ti_store)
        return "in_process"
