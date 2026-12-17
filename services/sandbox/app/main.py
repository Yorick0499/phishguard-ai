"""Isolated Hardened Playwright Sandbox Microservice (ZERO access to DB/Redis/internal network)."""

from __future__ import annotations

import asyncio
import base64
import hmac
import logging
import os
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

logger = logging.getLogger(__name__)

SANDBOX_TOKEN = os.environ.get("SANDBOX_INTERNAL_TOKEN", "dev-only-sandbox-token")
NAV_TIMEOUT_MS = int(float(os.environ.get("SANDBOX_TIMEOUT_SECONDS", "5")) * 1000)

_playwright_obj: Any = None
_browser_obj: Any = None
_scan_semaphore = asyncio.Semaphore(3)


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncGenerator[None, None]:
    global _playwright_obj, _browser_obj
    try:
        from playwright.async_api import async_playwright

        _playwright_obj = await async_playwright().start()
        _browser_obj = await _playwright_obj.chromium.launch(  # type: ignore[attr-defined]
            headless=True,
            args=[
                "--disable-dev-shm-usage",
                "--disable-gpu",
                "--disable-software-rasterizer",
                "--disable-background-networking",
                "--disable-default-apps",
                "--disable-extensions",
                "--disable-sync",
                "--disable-translate",
                "--disable-webrtc",
                "--disable-features=WebRtcHideLocalIpsWithMdns,AudioServiceOutOfProcess",
                "--no-first-run",
                "--mute-audio",
                "--js-flags=--max-old-space-size=128",
            ],
        )
        logger.info("Playwright hardened Chromium browser initialized.")
    except Exception as exc:
        logger.warning("Playwright failed to start (sandbox will return unavailable): %s", exc)
    yield
    if _browser_obj is not None:
        await _browser_obj.close()  # type: ignore[attr-defined]
    if _playwright_obj is not None:
        await _playwright_obj.stop()  # type: ignore[attr-defined]


app = FastAPI(title="PhishGuard Isolated Sandbox", version="1.0.0", lifespan=lifespan)


class SandboxRequest(BaseModel):
    url: str = Field(min_length=4, max_length=2048)


def _check_title_mismatch(title: str, registered_domain: str) -> bool:
    if not title or not registered_domain:
        return False
    norm_t = normalize_confusables(title)
    reg_l = registered_domain.lower()
    for brand, official_domains in BRAND_OFFICIAL_DOMAINS.items():
        if len(brand) >= 5 and brand in norm_t and reg_l not in official_domains:
            return True
    return False


@app.get("/health")
async def health() -> dict[str, object]:
    return {"status": "ok", "browser_ready": _browser_obj is not None}


@app.post("/analyze", response_model=SandboxSummary)
async def analyze_url(
    payload: SandboxRequest,
    x_sandbox_token: str = Header(default=""),
) -> SandboxSummary:
    if not hmac.compare_digest(x_sandbox_token, SANDBOX_TOKEN):
        raise HTTPException(status_code=403, detail="Forbidden")

    # 1. Mandatory SSRF & DNS Rebinding validation BEFORE opening browser context
    try:
        await validate_url_async(payload.url, timeout=4.0)
    except SSRFBlockedError as exc:
        return SandboxSummary(executed=False, error=f"ssrf_blocked:{exc.reason}")

    if _browser_obj is None:
        return SandboxSummary(executed=False, error="browser_not_initialized")

    async with _scan_semaphore:
        context = None
        try:
            context = await _browser_obj.new_context(  # type: ignore[attr-defined]
                viewport={"width": 1280, "height": 720},
                java_script_enabled=True,
                accept_downloads=False,
                service_workers="block",
                ignore_https_errors=True,
                user_agent="Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/126.0.0.0 Safari/537.36",
            )
            page = await context.new_page()
            redirect_chain: list[str] = []
            # Short-lived per-scan cache avoids redundant DNS lookups for static subresources
            # while still re-validating every navigation/redirect hop cleanly
            validated_hosts: dict[str, bool] = {}

            async def _route_guard(route) -> None:  # type: ignore[no-untyped-def]
                req = route.request
                req_url = req.url
                # Block non-HTTP(S) schemes (file://, ws://, data:, etc.) and media/downloads
                if not req_url.startswith(("http://", "https://")):
                    await route.abort("blockedbyclient")
                    return
                if req.resource_type in ("media", "font", "websocket", "eventsource"):
                    await route.abort("blockedbyclient")
                    return
                # Re-validate EVERY navigation hop and every unseen subresource host
                host_key = canonicalize_url(req_url).hostname_ascii
                if req.is_navigation_request() or host_key not in validated_hosts:
                    try:
                        await validate_url_async(req_url, timeout=3.0)
                        validated_hosts[host_key] = True
                    except SSRFBlockedError:
                        validated_hosts[host_key] = False
                        await route.abort("blockedbyclient")
                        return
                elif not validated_hosts[host_key]:
                    await route.abort("blockedbyclient")
                    return
                if req.is_navigation_request():
                    if len(redirect_chain) > MAX_REDIRECT_HOPS:
                        await route.abort("blockedbyclient")
                        return
                    redirect_chain.append(defang_url(req_url))
                await route.continue_()

            await page.route("**/*", _route_guard)

            resp = await page.goto(
                payload.url, wait_until="domcontentloaded", timeout=NAV_TIMEOUT_MS
            )
            await page.wait_for_timeout(450)

            final_url = page.url
            final_c = canonicalize_url(final_url)
            http_status = resp.status if resp is not None else None
            title = (await page.title())[:180]

            # Safe read-only DOM inspection via structured JS evaluation (no eval on untrusted strings)
            dom_stats: dict[str, Any] = await page.evaluate(
                """() => {
                    const pwdInputs = document.querySelectorAll('input[type="password"]').length;
                    const forms = Array.from(document.querySelectorAll('form'));
                    const formActions = forms.map(f => f.getAttribute('action') || '').filter(Boolean);
                    const links = Array.from(document.querySelectorAll('a[href]')).map(a => a.href).slice(0, 150);
                    return {
                        pwdInputs,
                        formCount: forms.length,
                        formActions: formActions.slice(0, 20),
                        links
                    };
                }"""
            )

            has_password = int(dom_stats.get("pwdInputs", 0)) > 0
            has_login_form = has_password or int(dom_stats.get("formCount", 0)) > 0

            ext_form = False
            for act in dom_stats.get("formActions", []):  # type: ignore[attr-defined]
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
                        if (
                            lc.registered_domain
                            and lc.registered_domain != final_c.registered_domain
                        ):
                            ext_cnt += 1
                ext_ratio = round(ext_cnt / len(links), 3)

            shot_bytes = await page.screenshot(
                type="jpeg", quality=60, full_page=False, timeout=2000
            )
            shot_b64 = base64.b64encode(shot_bytes).decode("ascii")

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
            return SandboxSummary(executed=False, error=f"sandbox_exec_error: {type(exc).__name__}")
        finally:
            if context is not None:
                with suppress(Exception):
                    await context.close()
