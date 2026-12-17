"""FastAPI routers: Live SSE Scanner, Sync Scan, Batch CSV, History, Auth/API Keys, Feedback, Model Health."""

from __future__ import annotations

import asyncio
import csv
import hashlib
import io
import json
import time
from collections.abc import AsyncGenerator
from datetime import UTC, datetime

from fastapi import (
    APIRouter,
    BackgroundTasks,
    Depends,
    File,
    HTTPException,
    Query,
    Request,
    UploadFile,
)
from fastapi.responses import PlainTextResponse, StreamingResponse
from pydantic import BaseModel, EmailStr, Field
from services.api.app.config import get_settings
from services.api.app.database import get_db, get_session_factory
from services.api.app.enrichment import (
    LocalThreatIntelStore,
    call_sandbox,
    enrich_dns,
    enrich_rdap,
    enrich_tls,
    get_cached_or_compute,
    validate_for_live_enrichment,
)
from services.api.app.ml_engine import PhishGuardMLEngine
from services.api.app.models import ApiKey, BatchJob, FeedbackRecord, ScanRecord, User
from services.api.app.security import (
    create_access_token,
    generate_api_key,
    get_optional_user,
    hash_password,
    rate_limiter,
    require_user,
    verify_password,
)
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from phishguard_core import (
    DnsEnrichment,
    EnrichmentBundle,
    RdapEnrichment,
    SensitivityProfile,
    TlsEnrichment,
    UrlAnatomy,
    canonicalize_url,
    map_reason_codes,
    score_to_verdict,
)

router = APIRouter(prefix="/api/v1")

# App-level singletons initialized on FastAPI startup
_ml_engine: PhishGuardMLEngine | None = None
_ti_store: LocalThreatIntelStore | None = None


def init_services() -> None:
    global _ml_engine, _ti_store
    settings = get_settings()
    _ml_engine = PhishGuardMLEngine(settings.model_artifacts_dir)
    _ti_store = LocalThreatIntelStore(settings.feeds_dir)


def get_engine_svc() -> PhishGuardMLEngine:
    if _ml_engine is None:
        init_services()
    assert _ml_engine is not None
    return _ml_engine


def get_ti_svc() -> LocalThreatIntelStore:
    if _ti_store is None:
        init_services()
    assert _ti_store is not None
    return _ti_store


# ----------------- Request / Response Schemas -----------------
class ScanRequest(BaseModel):
    url: str = Field(min_length=3, max_length=2048)
    deep: bool = True
    run_sandbox: bool = True
    sensitivity_profile: SensitivityProfile = SensitivityProfile.BALANCED


class AuthRequest(BaseModel):
    email: EmailStr
    password: str = Field(min_length=8, max_length=128)


class ApiKeyCreateRequest(BaseModel):
    name: str = Field(min_length=2, max_length=80)


class FeedbackCreateRequest(BaseModel):
    scan_id: str
    reported_label: str = Field(pattern="^(false_positive|false_negative|confirmed)$")
    comment: str = Field(default="", max_length=500)


def _build_anatomy(raw_url: str) -> UrlAnatomy:
    c = canonicalize_url(raw_url)
    return UrlAnatomy(
        defanged_url=c.defanged_url,
        scheme=c.scheme,
        subdomain=c.subdomain,
        domain=c.domain,
        suffix=c.suffix,
        registered_domain=c.registered_domain,
        path=c.path,
        query=c.query,
        port=c.port,
        is_ip=c.is_ip,
        is_punycode=c.is_punycode,
        has_mixed_scripts=c.has_mixed_scripts,
    )


def _client_key(request: Request, user: User | None) -> str:
    if user is not None:
        return f"user:{user.id}"
    host = request.client.host if request.client else "unknown"
    return f"ip:{host}"


# ----------------- 1. Sync Scan Endpoint -----------------
@router.post("/scan")
async def scan_url(
    payload: ScanRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
    user: User | None = Depends(get_optional_user),
) -> dict[str, object]:
    settings = get_settings()
    await rate_limiter.check(_client_key(request, user), settings.rate_limit_scan_rpm)

    engine = get_engine_svc()
    ti_store = get_ti_svc()
    t_start = time.perf_counter()

    t1 = engine.predict_tier1(payload.url)
    c = t1.layer_a.canonical
    anatomy = _build_anatomy(payload.url)
    t1_verdict = score_to_verdict(t1.probability, payload.sensitivity_profile)

    enrichment = EnrichmentBundle(threat_intel=ti_store.lookup(c))
    ssrf_error: str | None = None
    tier2_score: float | None = None
    tier2_verdict: str | None = None
    tier2_latency_ms: float | None = None
    final_breakdown = t1.breakdown

    if payload.deep:
        target, ssrf_error = await validate_for_live_enrichment(c.canonical_url)
        if target is not None:
            dom = c.registered_domain
            dns_d, rdap_d, tls_d = await asyncio.gather(
                get_cached_or_compute(
                    settings.redis_url,
                    f"pg:dns:{target.hostname}",
                    600,
                    lambda: enrich_dns(target, dom),
                ),
                get_cached_or_compute(
                    settings.redis_url, f"pg:rdap:{dom}", 3600, lambda: enrich_rdap(dom)
                ),
                get_cached_or_compute(
                    settings.redis_url,
                    f"pg:tls:{target.hostname}:{target.port}",
                    900,
                    lambda: enrich_tls(target),
                ),
            )
            enrichment.dns = DnsEnrichment.model_validate(dns_d)
            enrichment.rdap = RdapEnrichment.model_validate(rdap_d)
            enrichment.tls = TlsEnrichment.model_validate(tls_d)
            if payload.run_sandbox:
                enrichment.sandbox = await call_sandbox(
                    c.canonical_url,
                    settings.sandbox_url,
                    settings.sandbox_internal_token,
                    settings.sandbox_timeout_seconds,
                )
        else:
            enrichment.dns = DnsEnrichment(error=ssrf_error)

        tier2_latency_ms = round((time.perf_counter() - t_start) * 1000.0, 2)
        tier2_score, final_breakdown = engine.predict_tier2(t1, enrichment, tier2_latency_ms)
        tier2_verdict = score_to_verdict(tier2_score, payload.sensitivity_profile).value

    reasons = map_reason_codes(t1.layer_a, enrichment if payload.deep else None)
    final_score = tier2_score if tier2_score is not None else t1.probability
    final_verdict = tier2_verdict if tier2_verdict is not None else t1_verdict.value

    rec = ScanRecord(
        user_id=user.id if user else None,
        url_sha256=hashlib.sha256(c.canonical_url.encode("utf-8")).hexdigest(),
        defanged_url=c.defanged_url,
        registered_domain=c.registered_domain,
        sensitivity_profile=payload.sensitivity_profile.value,
        tier1_score=t1.probability,
        tier1_verdict=t1_verdict.value,
        tier2_score=tier2_score,
        tier2_verdict=tier2_verdict,
        final_verdict=final_verdict,
        tier1_latency_ms=t1.breakdown.latency_ms,
        tier2_latency_ms=tier2_latency_ms,
        reasons_json=json.dumps([r.model_dump() for r in reasons]),
        shap_json=json.dumps([s.model_dump() for s in t1.shap_top]),
        anatomy_json=anatomy.model_dump_json(),
        enrichment_json=enrichment.model_dump_json(),
        breakdown_json=final_breakdown.model_dump_json(),
    )
    db.add(rec)
    await db.commit()
    await db.refresh(rec)

    return {
        "scan_id": rec.id,
        "defanged_url": c.defanged_url,
        "verdict": final_verdict,
        "score": final_score,
        "tier1_score": t1.probability,
        "tier1_verdict": t1_verdict.value,
        "tier2_score": tier2_score,
        "tier2_verdict": tier2_verdict,
        "sensitivity_profile": payload.sensitivity_profile.value,
        "anatomy": anatomy.model_dump(),
        "reasons": [r.model_dump() for r in reasons],
        "shap": [s.model_dump() for s in t1.shap_top],
        "enrichment": enrichment.model_dump(),
        "breakdown": final_breakdown.model_dump(),
        "ssrf_blocked_reason": ssrf_error,
        "created_at": rec.created_at.isoformat(),
    }


# ----------------- 2. Progressive Live SSE Scanner -----------------
@router.get("/scan/stream")
async def scan_url_stream(
    request: Request,
    url: str = Query(min_length=3, max_length=2048),
    profile: SensitivityProfile = Query(default=SensitivityProfile.BALANCED),
    run_sandbox: bool = Query(default=True),
    user: User | None = Depends(get_optional_user),
) -> StreamingResponse:
    """Server-Sent Events progressive scan: Tier 1 (<50ms) -> DNS/RDAP/TLS/TI -> Sandbox -> Tier 2 Final."""
    settings = get_settings()
    await rate_limiter.check(_client_key(request, user), settings.rate_limit_scan_rpm)

    async def event_gen() -> AsyncGenerator[str, None]:
        def _sse(event: str, data: dict[str, object]) -> str:
            return f"event: {event}\ndata: {json.dumps(data)}\n\n"

        engine = get_engine_svc()
        ti_store = get_ti_svc()
        t_start = time.perf_counter()

        # Stage 1: Instant Tier 1 (< 40 ms)
        t1 = engine.predict_tier1(url)
        c = t1.layer_a.canonical
        anatomy = _build_anatomy(url)
        t1_verdict = score_to_verdict(t1.probability, profile)
        t1_reasons = map_reason_codes(t1.layer_a)

        yield _sse(
            "tier1",
            {
                "defanged_url": c.defanged_url,
                "score": t1.probability,
                "verdict": t1_verdict.value,
                "anatomy": anatomy.model_dump(),
                "reasons": [r.model_dump() for r in t1_reasons],
                "shap": [s.model_dump() for s in t1.shap_top],
                "breakdown": t1.breakdown.model_dump(),
            },
        )

        # Stage 2: Local Threat Intel (instant)
        ti = ti_store.lookup(c)
        enrichment = EnrichmentBundle(threat_intel=ti)
        yield _sse("threat_intel", ti.model_dump())

        # Stage 3: SSRF Guard + Live DNS / RDAP / TLS
        target, ssrf_error = await validate_for_live_enrichment(c.canonical_url)
        if target is None:
            enrichment.dns = DnsEnrichment(error=ssrf_error)
            yield _sse("ssrf_blocked", {"reason": ssrf_error})
        else:
            dom = c.registered_domain
            dns_task = asyncio.create_task(
                get_cached_or_compute(
                    settings.redis_url,
                    f"pg:dns:{target.hostname}",
                    600,
                    lambda: enrich_dns(target, dom),
                )
            )
            rdap_task = asyncio.create_task(
                get_cached_or_compute(
                    settings.redis_url, f"pg:rdap:{dom}", 3600, lambda: enrich_rdap(dom)
                )
            )
            tls_task = asyncio.create_task(
                get_cached_or_compute(
                    settings.redis_url,
                    f"pg:tls:{target.hostname}:{target.port}",
                    900,
                    lambda: enrich_tls(target),
                )
            )
            dns_d = await dns_task
            enrichment.dns = DnsEnrichment.model_validate(dns_d)
            yield _sse("dns", enrichment.dns.model_dump())

            tls_d = await tls_task
            enrichment.tls = TlsEnrichment.model_validate(tls_d)
            yield _sse("tls", enrichment.tls.model_dump())

            rdap_d = await rdap_task
            enrichment.rdap = RdapEnrichment.model_validate(rdap_d)
            yield _sse("rdap", enrichment.rdap.model_dump())

            if run_sandbox:
                sb = await call_sandbox(
                    c.canonical_url,
                    settings.sandbox_url,
                    settings.sandbox_internal_token,
                    settings.sandbox_timeout_seconds,
                )
                enrichment.sandbox = sb
                yield _sse("sandbox", sb.model_dump())

        # Stage 4: Tier 2 Final Fusion & Persistence
        total_ms = round((time.perf_counter() - t_start) * 1000.0, 2)
        t2_score, t2_breakdown = engine.predict_tier2(t1, enrichment, total_ms)
        t2_verdict = score_to_verdict(t2_score, profile)
        final_reasons = map_reason_codes(t1.layer_a, enrichment)

        factory = get_session_factory()
        async with factory() as db:
            rec = ScanRecord(
                user_id=user.id if user else None,
                url_sha256=hashlib.sha256(c.canonical_url.encode("utf-8")).hexdigest(),
                defanged_url=c.defanged_url,
                registered_domain=c.registered_domain,
                sensitivity_profile=profile.value,
                tier1_score=t1.probability,
                tier1_verdict=t1_verdict.value,
                tier2_score=t2_score,
                tier2_verdict=t2_verdict.value,
                final_verdict=t2_verdict.value,
                tier1_latency_ms=t1.breakdown.latency_ms,
                tier2_latency_ms=total_ms,
                reasons_json=json.dumps([r.model_dump() for r in final_reasons]),
                shap_json=json.dumps([s.model_dump() for s in t1.shap_top]),
                anatomy_json=anatomy.model_dump_json(),
                enrichment_json=enrichment.model_dump_json(),
                breakdown_json=t2_breakdown.model_dump_json(),
            )
            db.add(rec)
            await db.commit()
            await db.refresh(rec)
            scan_id = rec.id

        yield _sse(
            "tier2_final",
            {
                "scan_id": scan_id,
                "score": t2_score,
                "verdict": t2_verdict.value,
                "reasons": [r.model_dump() for r in final_reasons],
                "breakdown": t2_breakdown.model_dump(),
            },
        )

    return StreamingResponse(
        event_gen(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


# ----------------- 3. Scan History -----------------
@router.get("/scans")
async def list_scans(
    limit: int = Query(default=30, ge=1, le=200),
    verdict: str | None = Query(default=None),
    db: AsyncSession = Depends(get_db),
) -> list[dict[str, object]]:
    stmt = select(ScanRecord).order_by(ScanRecord.created_at.desc()).limit(limit)
    if verdict in ("SAFE", "SUSPICIOUS", "PHISHING"):
        stmt = stmt.where(ScanRecord.final_verdict == verdict)
    rows = (await db.execute(stmt)).scalars().all()
    return [
        {
            "scan_id": r.id,
            "defanged_url": r.defanged_url,
            "registered_domain": r.registered_domain,
            "tier1_score": r.tier1_score,
            "tier2_score": r.tier2_score,
            "final_verdict": r.final_verdict,
            "tier1_latency_ms": r.tier1_latency_ms,
            "tier2_latency_ms": r.tier2_latency_ms,
            "created_at": r.created_at.isoformat(),
        }
        for r in rows
    ]


@router.get("/scans/{scan_id}")
async def get_scan_detail(scan_id: str, db: AsyncSession = Depends(get_db)) -> dict[str, object]:
    rec = (
        await db.execute(select(ScanRecord).where(ScanRecord.id == scan_id))
    ).scalar_one_or_none()
    if rec is None:
        raise HTTPException(status_code=404, detail="Scan not found")
    return {
        "scan_id": rec.id,
        "defanged_url": rec.defanged_url,
        "registered_domain": rec.registered_domain,
        "sensitivity_profile": rec.sensitivity_profile,
        "tier1_score": rec.tier1_score,
        "tier1_verdict": rec.tier1_verdict,
        "tier2_score": rec.tier2_score,
        "tier2_verdict": rec.tier2_verdict,
        "final_verdict": rec.final_verdict,
        "tier1_latency_ms": rec.tier1_latency_ms,
        "tier2_latency_ms": rec.tier2_latency_ms,
        "reasons": json.loads(rec.reasons_json),
        "shap": json.loads(rec.shap_json),
        "anatomy": json.loads(rec.anatomy_json),
        "enrichment": json.loads(rec.enrichment_json),
        "breakdown": json.loads(rec.breakdown_json),
        "created_at": rec.created_at.isoformat(),
    }


# ----------------- 4. Batch CSV Scanner -----------------
async def _process_batch_job(job_id: str, urls: list[str], profile: SensitivityProfile) -> None:
    engine = get_engine_svc()
    ti_store = get_ti_svc()
    factory = get_session_factory()
    results: list[dict[str, object]] = []

    async with factory() as db:
        job = (await db.execute(select(BatchJob).where(BatchJob.id == job_id))).scalar_one_or_none()
        if job is None:
            return
        job.status = "running"
        await db.commit()

    for idx, raw_u in enumerate(urls, start=1):
        try:
            t1 = engine.predict_tier1(raw_u)
            ti = ti_store.lookup(t1.layer_a.canonical)
            score = (
                max(t1.probability, 0.995) if (ti.in_openphish or ti.in_urlhaus) else t1.probability
            )
            verdict = score_to_verdict(score, profile).value
            results.append(
                {
                    "defanged_url": t1.layer_a.canonical.defanged_url,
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
                    "defanged_url": raw_u[:120],
                    "score": 0.0,
                    "verdict": "ERROR",
                    "error": str(exc)[:80],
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


@router.post("/batch")
async def create_batch_scan(
    request: Request,
    background_tasks: BackgroundTasks,
    file: UploadFile = File(...),
    profile: SensitivityProfile = Query(default=SensitivityProfile.BALANCED),
    db: AsyncSession = Depends(get_db),
    user: User | None = Depends(get_optional_user),
) -> dict[str, object]:
    settings = get_settings()
    await rate_limiter.check(_client_key(request, user), settings.rate_limit_batch_rpm)

    raw_bytes = await file.read(1_048_576)  # 1 MB cap
    text = raw_bytes.decode("utf-8", errors="ignore")
    urls: list[str] = []
    reader = csv.reader(io.StringIO(text))
    for row in reader:
        if not row:
            continue
        candidate = row[0].strip()
        if not candidate or candidate.lower() in ("url", "urls", "link"):
            continue
        if len(candidate) <= 2048:
            urls.append(candidate)
        if len(urls) >= 500:
            break

    if not urls:
        raise HTTPException(status_code=400, detail="No valid URLs found in uploaded file")

    job = BatchJob(
        user_id=user.id if user else None,
        filename=(file.filename or "batch.csv")[:200],
        total_urls=len(urls),
        completed_urls=0,
        status="queued",
    )
    db.add(job)
    await db.commit()
    await db.refresh(job)

    background_tasks.add_task(_process_batch_job, job.id, urls, profile)
    return {"job_id": job.id, "total_urls": job.total_urls, "status": job.status}


@router.get("/batch/{job_id}")
async def get_batch_job(job_id: str, db: AsyncSession = Depends(get_db)) -> dict[str, object]:
    job = (await db.execute(select(BatchJob).where(BatchJob.id == job_id))).scalar_one_or_none()
    if job is None:
        raise HTTPException(status_code=404, detail="Batch job not found")
    return {
        "job_id": job.id,
        "filename": job.filename,
        "total_urls": job.total_urls,
        "completed_urls": job.completed_urls,
        "status": job.status,
        "results": json.loads(job.results_json),
        "created_at": job.created_at.isoformat(),
        "completed_at": job.completed_at.isoformat() if job.completed_at else None,
    }


@router.get("/batch/{job_id}/export.csv")
async def export_batch_csv(job_id: str, db: AsyncSession = Depends(get_db)) -> PlainTextResponse:
    job = (await db.execute(select(BatchJob).where(BatchJob.id == job_id))).scalar_one_or_none()
    if job is None:
        raise HTTPException(status_code=404, detail="Batch job not found")
    rows = json.loads(job.results_json)
    buf = io.StringIO()
    w = csv.DictWriter(
        buf,
        fieldnames=[
            "defanged_url",
            "registered_domain",
            "score",
            "verdict",
            "ioc_hit",
            "latency_ms",
        ],
    )
    w.writeheader()
    for r in rows:
        w.writerow({k: r.get(k, "") for k in w.fieldnames})
    return PlainTextResponse(
        buf.getvalue(),
        media_type="text/csv",
        headers={
            "Content-Disposition": f'attachment; filename="phishguard_batch_{job_id[:8]}.csv"'
        },
    )


# ----------------- 5. Auth & Developer API Keys -----------------
@router.post("/auth/register")
async def register_user(
    payload: AuthRequest, db: AsyncSession = Depends(get_db)
) -> dict[str, object]:
    exists = (
        await db.execute(select(User).where(User.email == payload.email.lower()))
    ).scalar_one_or_none()
    if exists is not None:
        raise HTTPException(status_code=409, detail="Email already registered")
    user = User(email=payload.email.lower(), password_hash=hash_password(payload.password))
    db.add(user)
    await db.commit()
    await db.refresh(user)
    return {
        "access_token": create_access_token(user.id, user.email),
        "token_type": "bearer",
        "email": user.email,
    }


@router.post("/auth/login")
async def login_user(payload: AuthRequest, db: AsyncSession = Depends(get_db)) -> dict[str, object]:
    user = (
        await db.execute(select(User).where(User.email == payload.email.lower()))
    ).scalar_one_or_none()
    if user is None or not verify_password(payload.password, user.password_hash):
        raise HTTPException(status_code=401, detail="Invalid email or password")
    return {
        "access_token": create_access_token(user.id, user.email),
        "token_type": "bearer",
        "email": user.email,
    }


@router.post("/auth/api-keys")
async def create_api_key(
    payload: ApiKeyCreateRequest,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(require_user),
) -> dict[str, object]:
    raw_key, prefix, key_hash = generate_api_key()
    ak = ApiKey(user_id=user.id, name=payload.name, key_prefix=prefix, key_hash=key_hash)
    db.add(ak)
    await db.commit()
    await db.refresh(ak)
    return {
        "id": ak.id,
        "name": ak.name,
        "key_prefix": prefix,
        "api_key": raw_key,
        "created_at": ak.created_at.isoformat(),
    }


@router.get("/auth/api-keys")
async def list_api_keys(
    db: AsyncSession = Depends(get_db),
    user: User = Depends(require_user),
) -> list[dict[str, object]]:
    rows = (
        (
            await db.execute(
                select(ApiKey)
                .where(ApiKey.user_id == user.id, ApiKey.revoked_at.is_(None))
                .order_by(ApiKey.created_at.desc())
            )
        )
        .scalars()
        .all()
    )
    return [
        {
            "id": k.id,
            "name": k.name,
            "key_prefix": k.key_prefix,
            "created_at": k.created_at.isoformat(),
            "last_used_at": k.last_used_at.isoformat() if k.last_used_at else None,
        }
        for k in rows
    ]


@router.delete("/auth/api-keys/{key_id}")
async def revoke_api_key(
    key_id: str,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(require_user),
) -> dict[str, str]:
    ak = (
        await db.execute(select(ApiKey).where(ApiKey.id == key_id, ApiKey.user_id == user.id))
    ).scalar_one_or_none()
    if ak is None:
        raise HTTPException(status_code=404, detail="API key not found")
    ak.revoked_at = datetime.now(UTC)
    await db.commit()
    return {"status": "revoked"}


# ----------------- 6. Feedback Loop & Model Health -----------------
@router.post("/feedback")
async def submit_feedback(
    payload: FeedbackCreateRequest,
    db: AsyncSession = Depends(get_db),
    user: User | None = Depends(get_optional_user),
) -> dict[str, object]:
    scan = (
        await db.execute(select(ScanRecord).where(ScanRecord.id == payload.scan_id))
    ).scalar_one_or_none()
    if scan is None:
        raise HTTPException(status_code=404, detail="Scan not found")
    fb = FeedbackRecord(
        scan_id=payload.scan_id,
        user_id=user.id if user else None,
        reported_label=payload.reported_label,
        comment=payload.comment,
    )
    db.add(fb)
    await db.commit()
    await db.refresh(fb)
    return {
        "id": fb.id,
        "scan_id": fb.scan_id,
        "reported_label": fb.reported_label,
        "created_at": fb.created_at.isoformat(),
    }


@router.get("/health")
async def health_check() -> dict[str, object]:
    engine = get_engine_svc()
    ti = get_ti_svc()
    return {
        "status": "ok",
        "ml_mode": engine.mode,
        "model_version": engine.model_version,
        "threat_intel": {
            "tranco_domains": len(ti.tranco_rank),
            "openphish_urls": len(ti.openphish_urls),
            "urlhaus_urls": len(ti.urlhaus_urls),
        },
    }


@router.get("/model-health")
async def model_health(db: AsyncSession = Depends(get_db)) -> dict[str, object]:
    settings = get_settings()
    engine = get_engine_svc()

    verdict_counts = dict(
        (
            await db.execute(
                select(ScanRecord.final_verdict, func.count(ScanRecord.id)).group_by(
                    ScanRecord.final_verdict
                )
            )
        ).all()
    )
    fb_counts = dict(
        (
            await db.execute(
                select(FeedbackRecord.reported_label, func.count(FeedbackRecord.id)).group_by(
                    FeedbackRecord.reported_label
                )
            )
        ).all()
    )
    avg_t1 = (await db.execute(select(func.avg(ScanRecord.tier1_latency_ms)))).scalar() or 0.0

    report_path = settings.reports_dir / "benchmark_report.json"
    benchmark = json.loads(report_path.read_text(encoding="utf-8")) if report_path.is_file() else {}

    return {
        "ml_mode": engine.mode,
        "model_version": engine.model_version,
        "live_stats": {
            "total_scans": sum(int(v) for v in verdict_counts.values()),
            "verdict_distribution": {str(k): int(v) for k, v in verdict_counts.items()},
            "feedback_distribution": {str(k): int(v) for k, v in fb_counts.items()},
            "avg_tier1_latency_ms": round(float(avg_t1), 2),
        },
        "benchmark": benchmark,
    }
