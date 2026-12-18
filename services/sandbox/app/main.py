"""Isolated Hardened Playwright Sandbox Microservice (ZERO direct internet, ZERO access to DB/Redis).

All outbound browser traffic is forced through the dedicated SSRF-Enforcing Egress Proxy
(SANDBOX_EGRESS_PROXY) over an internal-only Docker network (sandbox_proxy_net).
"""

from __future__ import annotations

import asyncio
import base64
import hmac
import logging
import os
import re
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager, suppress
from typing import Any

from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel, Field

from phishguard_core import (
    MAX_REDIRECT_HOPS,
    SandboxSummary,
    SSRFBlockedError,
    canonicalize_url,
    defang_url,
    validate_url_async,
)
from phishguard_core.brands import BRAND_OFFICIAL_DOMAINS, normalize_confusables
from phishguard_core.ssrf_guard import ALLOWED_EGRESS_PORTS

logger = logging.getLogger(__name__)

_PLACEHOLDER_MARKERS: tuple[str, ...] = ("change_me", "dev-only", "replace_me", "example")


def validate_sandbox_runtime_config() -> tuple[str, str]:
    """Fail-closed validation of sandbox token and egress proxy in production."""
    app_env = os.environ.get("APP_ENV", "development").strip().lower()
    token = os.environ.get("SANDBOX_INTERNAL_TOKEN", "dev-only-sandbox-token").strip()
    egress_proxy = os.environ.get("SANDBOX_EGRESS_PROXY", "").strip()

    if app_env in ("production", "prod", "staging"):
        if len(token) < 24 or any(m in token.lower() for m in _PLACEHOLDER_MARKERS):
            raise RuntimeError(
                "Fail-closed: refusing to start sandbox in production with weak/placeholder SANDBOX_INTERNAL_TOKEN"
            )
        if not egress_proxy:
            raise RuntimeError(
                "Fail-closed: SANDBOX_EGRESS_PROXY must be configured in production (2-container zero-trust mode)"
            )
    return token, egress_proxy


SANDBOX_TOKEN = os.environ.get("SANDBOX_INTERNAL_TOKEN", "dev-only-sandbox-token")
SANDBOX_EGRESS_PROXY = os.environ.get("SANDBOX_EGRESS_PROXY", "")
NAV_TIMEOUT_MS = int(float(os.environ.get("SANDBOX_TIMEOUT_SECONDS", "5")) * 1000)
SEMAPHORE_WAIT_SECONDS = float(os.environ.get("SANDBOX_QUEUE_WAIT_SECONDS", "4.0"))
MAX_SCREENSHOT_BYTES = 512_000

_playwright_obj: Any = None
_browser_obj: Any = None
_browser_lock = asyncio.Lock()
_scan_semaphore = asyncio.Semaphore(3)


async def _launch_browser() -> Any:
    assert _playwright_obj is not None
    launch_args = [
        "--disable-dev-shm-usage",
        "--disable-gpu",
        "--disable-software-rasterizer",
        "--disable-background-networking",
        "--disable-default-apps",
        "--disable-extensions",
        "--disable-sync",
        "--disable-translate",
        "--disable-webrtc",
        "--disable-quic",
        "--disable-features=WebRtcHideLocalIpsWithMdns,AudioServiceOutOfProcess",
        "--no-first-run",
        "--mute-audio",
        "--js-flags=--max-old-space-size=128",
    ]
    kwargs: dict[str, Any] = {"headless": True, "args": launch_args}
    if SANDBOX_EGRESS_PROXY:
        kwargs["proxy"] = {"server": SANDBOX_EGRESS_PROXY}
    return await _playwright_obj.chromium.launch(**kwargs)


async def _ensure_browser() -> Any:
    """Return a healthy Chromium instance, restarting cleanly if the process crashed."""
    global _browser_obj
    if _browser_obj is not None and _browser_obj.is_connected():
        return _browser_obj
    async with _browser_lock:
        if _browser_obj is not None and _browser_obj.is_connected():
            return _browser_obj
        if _playwright_obj is None:
            return None
        if _browser_obj is not None:
            with suppress(Exception):
                await _browser_obj.close()
        _browser_obj = await _launch_browser()
        logger.info("Playwright hardened Chromium browser (re)initialized.")
        return _browser_obj


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncGenerator[None, None]:
    global SANDBOX_TOKEN, SANDBOX_EGRESS_PROXY, _playwright_obj, _browser_obj
    SANDBOX_TOKEN, SANDBOX_EGRESS_PROXY = validate_sandbox_runtime_config()
    try:
        from playwright.async_api import async_playwright

        _playwright_obj = await async_playwright().start()
        _browser_obj = await _launch_browser()
        logger.info(
            "Playwright hardened Chromium initialized (egress_proxy=%s).",
            SANDBOX_EGRESS_PROXY or "direct-dev",
        )
    except Exception as exc:
        logger.warning("Playwright failed to start (sandbox will return unavailable): %s", exc)
    yield
    if _browser_obj is not None:
        with suppress(Exception):
            await _browser_obj.close()
    if _playwright_obj is not None:
        with suppress(Exception):
            await _playwright_obj.stop()


app = FastAPI(title="PhishGuard Isolated Sandbox", version="2.0.0", lifespan=lifespan)


class SandboxRequest(BaseModel):
    url: str = Field(min_length=4, max_length=2048)


def _check_title_mismatch(title: str, registered_domain: str) -> bool:
    if not title or not registered_domain:
        return False
    norm_t = normalize_confusables(title)
    reg_l = registered_domain.lower()
    for brand, official_domains in BRAND_OFFICIAL_DOMAINS.items():
        if (
            len(brand) >= 5
            and re.search(rf"\b{re.escape(brand)}\b", norm_t)
            and reg_l not in official_domains
        ):
            return True
    return False


@app.get("/health")
async def health() -> dict[str, object]:
    ready = _browser_obj is not None and bool(_browser_obj.is_connected())
    return {
        "status": "ok",
        "browser_ready": ready,
        "egress_proxy_enforced": bool(SANDBOX_EGRESS_PROXY),
    }


@app.post("/analyze", response_model=SandboxSummary)
async def analyze_url(
    payload: SandboxRequest,
    x_sandbox_token: str = Header(default=""),
) -> SandboxSummary:
    if not hmac.compare_digest(x_sandbox_token, SANDBOX_TOKEN):
        raise HTTPException(status_code=403, detail="Forbidden")

    # 1. Pre-flight syntax & SSRF validation (secondary check; egress proxy enforces connection-level pinning)
    try:
        if not SANDBOX_EGRESS_PROXY:
            await validate_url_async(payload.url, timeout=4.0, allowed_ports=ALLOWED_EGRESS_PORTS)
        else:
            from phishguard_core.ssrf_guard import validate_url_syntax

            validate_url_syntax(payload.url, allowed_ports=ALLOWED_EGRESS_PORTS)
    except SSRFBlockedError as exc:
        return SandboxSummary(executed=False, error=f"ssrf_blocked:{exc.reason}")

    browser = await _ensure_browser()
    if browser is None:
        return SandboxSummary(executed=False, error="browser_not_initialized")

    # Acquire concurrency slot with bounded wait to avoid cascading Nginx timeouts
    try:
        await asyncio.wait_for(_scan_semaphore.acquire(), timeout=SEMAPHORE_WAIT_SECONDS)
    except TimeoutError:
        return SandboxSummary(executed=False, error="sandbox_busy")

    context = None
    try:
        context = await browser.new_context(
            viewport={"width": 1280, "height": 720},
            java_script_enabled=True,
            accept_downloads=False,
            service_workers="block",
            ignore_https_errors=False,
            user_agent="Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/126.0.0.0 Safari/537.36",
        )
        page = await context.new_page()
        redirect_chain: list[str] = []

        async def _route_guard(route: Any) -> None:
            req = route.request
            req_url: str = req.url
            # Block non-HTTP(S) schemes (file://, ws://, data:, blob:, etc.) and heavy/streaming types
            if not req_url.startswith(("http://", "https://")):
                await route.abort("blockedbyclient")
                return
            if req.resource_type in ("media", "font", "websocket", "eventsource"):
                await route.abort("blockedbyclient")
                return
            # Without egress proxy (local dev), validate every single request (NO host cache!)
            if not SANDBOX_EGRESS_PROXY:
                try:
                    await validate_url_async(
                        req_url, timeout=3.0, allowed_ports=ALLOWED_EGRESS_PORTS
                    )
                except SSRFBlockedError:
                    await route.abort("blockedbyclient")
                    return
            if req.is_navigation_request():
                if len(redirect_chain) > MAX_REDIRECT_HOPS:
                    await route.abort("blockedbyclient")
                    return
                redirect_chain.append(defang_url(req_url))
            await route.continue_()

        await page.route("**/*", _route_guard)

        resp = await page.goto(payload.url, wait_until="domcontentloaded", timeout=NAV_TIMEOUT_MS)
        await page.wait_for_timeout(450)

        final_url = page.url
        final_c = canonicalize_url(final_url)
        http_status = resp.status if resp is not None else None
        title = (await page.title())[:180]

        dom_stats: dict[str, Any] = await page.evaluate(
            """() => {
                const pwdInputs = document.querySelectorAll('input[type="password"]').length;
                const forms = Array.from(document.querySelectorAll('form'));
                const formActions = forms.map(f => f.getAttribute('action') || '').filter(Boolean);
                const authRe = /(login|log-in|signin|sign-in|auth|passwd|password|username|userid|email)/i;
                const loginForms = forms.filter(f => {
                    if (f.querySelector('input[type="password"]')) return true;
                    const meta = [f.getAttribute('action'), f.id, f.getAttribute('name'), f.className].join(' ');
                    if (authRe.test(meta)) return true;
                    const inputs = Array.from(f.querySelectorAll('input'));
                    return inputs.some(i => {
                        const t = (i.getAttribute('type') || '').toLowerCase();
                        const im = [i.getAttribute('name'), i.id, i.getAttribute('autocomplete'), i.getAttribute('placeholder')].join(' ');
                        return t === 'email' || authRe.test(im);
                    });
                }).length;
                const links = Array.from(document.querySelectorAll('a[href]')).map(a => a.href).slice(0, 150);
                return {
                    pwdInputs,
                    formCount: forms.length,
                    loginFormCount: loginForms,
                    formActions: formActions.slice(0, 20),
                    links
                };
            }"""
        )

        has_password = int(dom_stats.get("pwdInputs", 0)) > 0
        has_login_form = has_password or int(dom_stats.get("loginFormCount", 0)) > 0

        ext_form = False
        for act in dom_stats.get("formActions", []):
            act_s = str(act)
            if act_s.startswith(("http://", "https://")):
                act_c = canonicalize_url(act_s)
                if act_c.registered_domain != final_c.registered_domain:
                    ext_form = True
                    break

        links = dom_stats.get("links", [])
        ext_ratio: float | None = None
        if isinstance(links, list) and links:
            ext_cnt = 0
            for lnk in links:
                s_lnk = str(lnk)
                if s_lnk.startswith(("http://", "https://")):
                    lc = canonicalize_url(s_lnk)
                    if lc.registered_domain and lc.registered_domain != final_c.registered_domain:
                        ext_cnt += 1
            ext_ratio = round(ext_cnt / len(links), 3)

        shot_bytes = await page.screenshot(type="jpeg", quality=60, full_page=False, timeout=2000)
        shot_b64 = (
            base64.b64encode(shot_bytes).decode("ascii")
            if len(shot_bytes) <= MAX_SCREENSHOT_BYTES
            else None
        )

        return SandboxSummary(
            executed=True,
            final_defanged_url=final_c.defanged_url,
            redirect_count=max(0, len(redirect_chain) - 1),
            redirect_chain_defanged=redirect_chain,
            http_status=http_status,
            page_title=title,
            has_password_input=has_password,
            has_login_form=has_login_form,
            external_form_action=ext_form,
            external_link_ratio=ext_ratio,
            title_domain_mismatch=_check_title_mismatch(title, final_c.registered_domain),
            screenshot_base64=shot_b64,
            screenshot_mime="image/jpeg",
        )
    except Exception as exc:
        return SandboxSummary(executed=False, error=f"sandbox_exec_error:{type(exc).__name__}")
    finally:
        if context is not None:
            with suppress(Exception):
                await context.close()
        _scan_semaphore.release()
