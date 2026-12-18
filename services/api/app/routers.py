"""FastAPI routers: Live POST-SSE Scanner, Sync Scan, Durable Batch CSV, Private History, Auth/API Keys, Feedback, Model Health."""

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
from services.api.app.batch_runner import (
    enqueue_batch_job,
    neutralize_csv_cell,
    redact_defanged_url,
    redact_query_string,
    safe_job_filename_fragment,
)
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
    extract_client_ip,
    generate_api_key,
    get_optional_user,
    hash_password,
    rate_limiter,
    require_user,
    verify_password,
)
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from phishguard_core import (
    DnsEnrichment,
    EnrichmentBundle,
    RdapEnrichment,
    SandboxSummary,
    SensitivityProfile,
    TlsEnrichment,
    UrlAnatomy,
    canonicalize_url,
    map_reason_codes,
    score_to_verdict,
)

router = APIRouter(prefix="/api/v1")

MAX_BATCH_BYTES = 1_048_576  # 1 MiB strict upload cap
MAX_BATCH_URLS = 500

# App-level singletons initialized on FastAPI startup
_ml_engine: PhishGuardMLEngine | None = None
_ti_store: LocalThreatIntelStore | None = None


def init_services() -> None:
    global _ml_engine, _ti_store
    settings = get_settings()
    _ml_engine = PhishGuardMLEngine(
        settings.model_artifacts_dir,
        fail_closed=settings.is_production and not settings.allow_heuristic_fallback,
    )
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
        defanged_url=redact_defanged_url(c.defanged_url),
        scheme=c.scheme,
        subdomain=c.subdomain,
        domain=c.domain,
        suffix=c.suffix,
        registered_domain=c.registered_domain,
        path=c.path,
        query=redact_query_string(c.query),
        port=c.port,
        is_ip=c.is_ip,
        is_punycode=c.is_punycode,
        has_mixed_scripts=c.has_mixed_scripts,
    )


def _client_key(request: Request, user: User | None) -> str:
    if user is not None:
        return f"user:{user.id}"
    return f"ip:{extract_client_ip(request)}"


def _sandbox_allowed(user: User | None, requested: bool) -> bool:
    if not requested:
        return False
    if user is not None:
        return True
    return get_settings().allow_anonymous_sandbox


# ----------------- 1. Sync Scan Endpoint -----------------
@router.post("/scan")
async def scan_url(
    payload: ScanRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
    user: User | None = Depends(get_optional_user),
) -> dict[str, object]:
    settings = get_settings()
    rpm = settings.rate_limit_scan_rpm if user is not None else settings.rate_limit_anon_scan_rpm
    await rate_limiter.check(_client_key(request, user), rpm)

    engine = get_engine_svc()
    ti_store = get_ti_svc()
    t_start = time.perf_counter()

    t1 = await asyncio.to_thread(engine.predict_tier1, payload.url)
    c = t1.layer_a.canonical
    safe_defanged = redact_defanged_url(c.defanged_url)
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
            if _sandbox_allowed(user, payload.run_sandbox):
                enrichment.sandbox = await call_sandbox(
                    c.canonical_url,
                    settings.sandbox_url,
                    settings.sandbox_internal_token,
                    settings.sandbox_timeout_seconds,
                )
            elif payload.run_sandbox:
                enrichment.sandbox = SandboxSummary(executed=False, error="sandbox_auth_required")
        else:
            enrichment.dns = DnsEnrichment(error=ssrf_error)

        tier2_latency_ms = round((time.perf_counter() - t_start) * 1000.0, 2)
        tier2_score, final_breakdown = engine.predict_tier2(t1, enrichment, tier2_latency_ms)
        tier2_verdict = score_to_verdict(tier2_score, payload.sensitivity_profile).value

    reasons = map_reason_codes(t1.layer_a, enrichment if payload.deep else None)
    final_score = tier2_score if tier2_score is not None else t1.probability
    final_verdict = tier2_verdict if tier2_verdict is not None else t1_verdict.value

    scan_id: str | None = None
    created_at_iso = datetime.now(UTC).isoformat()

    # Persist strictly for authenticated users (anonymous scans remain stateless — zero cross-user history exposure)
    if user is not None:
        rec = ScanRecord(
            user_id=user.id,
            url_sha256=hashlib.sha256(c.canonical_url.encode("utf-8")).hexdigest(),
            defanged_url=safe_defanged,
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
        scan_id = rec.id
        created_at_iso = rec.created_at.isoformat()

    return {
        "scan_id": scan_id,
        "persisted": user is not None,
        "defanged_url": safe_defanged,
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
        "created_at": created_at_iso,
    }


# ----------------- 2. Progressive Live POST-SSE Scanner -----------------
@router.post("/scan/stream")
async def scan_url_stream(
    payload: ScanRequest,
    request: Request,
    user: User | None = Depends(get_optional_user),
) -> StreamingResponse:
    """Server-Sent Events progressive scan via POST JSON (never puts URLs in query strings or access logs)."""
    settings = get_settings()
    rpm = settings.rate_limit_scan_rpm if user is not None else settings.rate_limit_anon_scan_rpm
    await rate_limiter.check(_client_key(request, user), rpm)

    async def event_gen() -> AsyncGenerator[str, None]:
        def _sse(event: str, data: dict[str, object]) -> str:
            return f"event: {event}\ndata: {json.dumps(data)}\n\n"

        engine = get_engine_svc()
        ti_store = get_ti_svc()
        t_start = time.perf_counter()

        # Stage 1: Instant Tier 1 (< 40 ms, offloaded to thread pool)
        t1 = await asyncio.to_thread(engine.predict_tier1, payload.url)
        c = t1.layer_a.canonical
        safe_defanged = redact_defanged_url(c.defanged_url)
        anatomy = _build_anatomy(payload.url)
        t1_verdict = score_to_verdict(t1.probability, payload.sensitivity_profile)
        t1_reasons = map_reason_codes(t1.layer_a)

        yield _sse(
            "tier1",
            {
                "defanged_url": safe_defanged,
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

        # Stage 3: SSRF Guard + Live DNS / RDAP / TLS / Sandbox
        if payload.deep:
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
                try:
                    dns_d = await dns_task
                    enrichment.dns = DnsEnrichment.model_validate(dns_d)
                    yield _sse("dns", enrichment.dns.model_dump())

                    tls_d = await tls_task
                    enrichment.tls = TlsEnrichment.model_validate(tls_d)
                    yield _sse("tls", enrichment.tls.model_dump())

                    rdap_d = await rdap_task
                    enrichment.rdap = RdapEnrichment.model_validate(rdap_d)
                    yield _sse("rdap", enrichment.rdap.model_dump())
                finally:
                    pending_tasks = [t for t in (dns_task, rdap_task, tls_task) if not t.done()]
                    for t in pending_tasks:
                        t.cancel()
                    if pending_tasks:
                        await asyncio.gather(*pending_tasks, return_exceptions=True)

                if _sandbox_allowed(user, payload.run_sandbox):
                    sb = await call_sandbox(
                        c.canonical_url,
                        settings.sandbox_url,
                        settings.sandbox_internal_token,
                        settings.sandbox_timeout_seconds,
                    )
                    enrichment.sandbox = sb
                    yield _sse("sandbox", sb.model_dump())
                elif payload.run_sandbox:
                    sb_denied = SandboxSummary(executed=False, error="sandbox_auth_required")
                    enrichment.sandbox = sb_denied
                    yield _sse("sandbox", sb_denied.model_dump())

        # Stage 4: Tier 2 Evidence Fusion & Authenticated Persistence
        total_ms = round((time.perf_counter() - t_start) * 1000.0, 2)
        t2_score, t2_breakdown = engine.predict_tier2(t1, enrichment, total_ms)
        t2_verdict = score_to_verdict(t2_score, payload.sensitivity_profile)
        final_reasons = map_reason_codes(t1.layer_a, enrichment)

        scan_id: str | None = None
        if user is not None:
            factory = get_session_factory()
            async with factory() as db:
                rec = ScanRecord(
                    user_id=user.id,
                    url_sha256=hashlib.sha256(c.canonical_url.encode("utf-8")).hexdigest(),
                    defanged_url=safe_defanged,
                    registered_domain=c.registered_domain,
                    sensitivity_profile=payload.sensitivity_profile.value,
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
                "persisted": user is not None,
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


# ----------------- 3. Private Scan History (Strict Ownership) -----------------
@router.get("/scans")
async def list_scans(
    limit: int = Query(default=30, ge=1, le=200),
    verdict: str | None = Query(default=None),
    db: AsyncSession = Depends(get_db),
    user: User = Depends(require_user),
) -> list[dict[str, object]]:
    stmt = (
        select(ScanRecord)
        .where(ScanRecord.user_id == user.id)
        .order_by(ScanRecord.created_at.desc())
        .limit(limit)
    )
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
async def get_scan_detail(
    scan_id: str,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(require_user),
) -> dict[str, object]:
    rec = (
        await db.execute(
            select(ScanRecord).where(ScanRecord.id == scan_id, ScanRecord.user_id == user.id)
        )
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


# ----------------- 4. Durable Batch CSV Scanner (Strict Ownership) -----------------
@router.post("/batch")
async def create_batch_scan(
    request: Request,
    background_tasks: BackgroundTasks,
    file: UploadFile = File(...),
    profile: SensitivityProfile = Query(default=SensitivityProfile.BALANCED),
    db: AsyncSession = Depends(get_db),
    user: User = Depends(require_user),
) -> dict[str, object]:
    settings = get_settings()
    await rate_limiter.check(_client_key(request, user), settings.rate_limit_batch_rpm)

    raw_bytes = await file.read(MAX_BATCH_BYTES + 1)
    if len(raw_bytes) > MAX_BATCH_BYTES:
        raise HTTPException(status_code=413, detail="Uploaded CSV exceeds 1 MB limit")

    text = raw_bytes.decode("utf-8", errors="ignore")
    urls: list[str] = []
    seen: set[str] = set()
    reader = csv.reader(io.StringIO(text))
    for row in reader:
        if not row:
            continue
        candidate = row[0].strip()
        if not candidate or candidate.lower() in ("url", "urls", "link"):
            continue
        if len(candidate) <= 2048 and candidate not in seen:
            seen.add(candidate)
            urls.append(candidate)
        if len(urls) >= MAX_BATCH_URLS:
            break

    if not urls:
        raise HTTPException(status_code=400, detail="No valid URLs found in uploaded file")

    job = BatchJob(
        user_id=user.id,
        filename=(file.filename or "batch.csv")[:200],
        sensitivity_profile=profile.value,
        urls_json=json.dumps(urls),
        total_urls=len(urls),
        completed_urls=0,
        status="queued",
    )
    db.add(job)
    await db.commit()
    await db.refresh(job)

    try:
        dispatch_mode = await enqueue_batch_job(
            job.id, background_tasks, get_engine_svc(), get_ti_svc()
        )
    except HTTPException:
        job.status = "failed"
        job.error_message = "batch_queue_unavailable"
        await db.commit()
        raise
    return {
        "job_id": job.id,
        "total_urls": job.total_urls,
        "status": job.status,
        "dispatch": dispatch_mode,
    }


@router.get("/batch/{job_id}")
async def get_batch_job(
    job_id: str,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(require_user),
) -> dict[str, object]:
    job = (
        await db.execute(select(BatchJob).where(BatchJob.id == job_id, BatchJob.user_id == user.id))
    ).scalar_one_or_none()
    if job is None:
        raise HTTPException(status_code=404, detail="Batch job not found")
    return {
        "job_id": job.id,
        "filename": job.filename,
        "total_urls": job.total_urls,
        "completed_urls": job.completed_urls,
        "status": job.status,
        "error_message": job.error_message,
        "results": json.loads(job.results_json),
        "created_at": job.created_at.isoformat(),
        "completed_at": job.completed_at.isoformat() if job.completed_at else None,
    }


@router.get("/batch/{job_id}/export.csv")
async def export_batch_csv(
    job_id: str,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(require_user),
) -> PlainTextResponse:
    job = (
        await db.execute(select(BatchJob).where(BatchJob.id == job_id, BatchJob.user_id == user.id))
    ).scalar_one_or_none()
    if job is None:
        raise HTTPException(status_code=404, detail="Batch job not found")
    rows = json.loads(job.results_json)
    buf = io.StringIO()
    fieldnames = [
        "defanged_url",
        "registered_domain",
        "score",
        "verdict",
        "ioc_hit",
        "latency_ms",
    ]
    w = csv.DictWriter(buf, fieldnames=fieldnames)
    w.writeheader()
    for r in rows:
        w.writerow({k: neutralize_csv_cell(r.get(k, "")) for k in fieldnames})
    frag = safe_job_filename_fragment(job.id)
    return PlainTextResponse(
        buf.getvalue(),
        media_type="text/csv",
        headers={"Content-Disposition": f'attachment; filename="phishguard_batch_{frag}.csv"'},
    )


# ----------------- 5. Auth & Developer API Keys -----------------
_DUMMY_PASSWORD_HASH: str = (
    "scrypt$AAAAAAAAAAAAAAAAAAAAAA==$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
)


@router.post("/auth/register")
async def register_user(
    payload: AuthRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
) -> dict[str, object]:
    settings = get_settings()
    await rate_limiter.check(f"auth:reg:{extract_client_ip(request)}", settings.rate_limit_auth_rpm)
    exists = (
        await db.execute(select(User).where(User.email == payload.email.lower()))
    ).scalar_one_or_none()
    if exists is not None:
        raise HTTPException(status_code=409, detail="Email already registered")
    user = User(email=payload.email.lower(), password_hash=hash_password(payload.password))
    db.add(user)
    try:
        await db.commit()
    except IntegrityError:
        await db.rollback()
        raise HTTPException(status_code=409, detail="Email already registered") from None
    await db.refresh(user)
    return {
        "access_token": create_access_token(user.id, user.email, user.token_version),
        "token_type": "bearer",
        "email": user.email,
    }


@router.post("/auth/login")
async def login_user(
    payload: AuthRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
) -> dict[str, object]:
    settings = get_settings()
    await rate_limiter.check(
        f"auth:login:{extract_client_ip(request)}", settings.rate_limit_auth_rpm
    )
    user = (
        await db.execute(select(User).where(User.email == payload.email.lower()))
    ).scalar_one_or_none()
    pw_hash = user.password_hash if user is not None else _DUMMY_PASSWORD_HASH
    pw_ok = verify_password(payload.password, pw_hash)
    if user is None or not user.is_active or not pw_ok:
        raise HTTPException(status_code=401, detail="Invalid email or password")
    return {
        "access_token": create_access_token(user.id, user.email, user.token_version),
        "token_type": "bearer",
        "email": user.email,
    }


@router.post("/auth/logout")
async def logout_user(
    db: AsyncSession = Depends(get_db),
    user: User = Depends(require_user),
) -> dict[str, str]:
    """Invalidate all previously issued JWTs for this account by bumping token_version."""
    user.token_version += 1
    await db.commit()
    return {"status": "logged_out"}


@router.get("/auth/me")
async def get_me(user: User = Depends(require_user)) -> dict[str, object]:
    return {
        "id": user.id,
        "email": user.email,
        "created_at": user.created_at.isoformat(),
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


# ----------------- 6. Feedback Loop (Ownership + Rate Limit) & Model Health -----------------
@router.post("/feedback")
async def submit_feedback(
    payload: FeedbackCreateRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(require_user),
) -> dict[str, object]:
    settings = get_settings()
    await rate_limiter.check(f"fb:{_client_key(request, user)}", settings.rate_limit_feedback_rpm)
    scan = (
        await db.execute(
            select(ScanRecord).where(
                ScanRecord.id == payload.scan_id, ScanRecord.user_id == user.id
            )
        )
    ).scalar_one_or_none()
    if scan is None:
        raise HTTPException(status_code=404, detail="Scan not found")
    fb = FeedbackRecord(
        scan_id=payload.scan_id,
        user_id=user.id,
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
async def model_health(
    db: AsyncSession = Depends(get_db),
    user: User | None = Depends(get_optional_user),
) -> dict[str, object]:
    settings = get_settings()
    engine = get_engine_svc()

    live_stats: dict[str, object] | None = None
    if user is not None:
        verdict_counts = dict(
            (
                await db.execute(
                    select(ScanRecord.final_verdict, func.count(ScanRecord.id))
                    .where(ScanRecord.user_id == user.id)
                    .group_by(ScanRecord.final_verdict)
                )
            ).all()
        )
        fb_counts = dict(
            (
                await db.execute(
                    select(FeedbackRecord.reported_label, func.count(FeedbackRecord.id))
                    .where(FeedbackRecord.user_id == user.id)
                    .group_by(FeedbackRecord.reported_label)
                )
            ).all()
        )
        avg_t1 = (
            await db.execute(
                select(func.avg(ScanRecord.tier1_latency_ms)).where(ScanRecord.user_id == user.id)
            )
        ).scalar() or 0.0
        live_stats = {
            "scope": "user",
            "total_scans": sum(int(v) for v in verdict_counts.values()),
            "verdict_distribution": {str(k): int(v) for k, v in verdict_counts.items()},
            "feedback_distribution": {str(k): int(v) for k, v in fb_counts.items()},
            "avg_tier1_latency_ms": round(float(avg_t1), 2),
        }

    report_path = settings.reports_dir / "benchmark_report.json"
    benchmark = json.loads(report_path.read_text(encoding="utf-8")) if report_path.is_file() else {}

    return {
        "ml_mode": engine.mode,
        "model_version": engine.model_version,
        "live_stats": live_stats,
        "benchmark": benchmark,
    }
