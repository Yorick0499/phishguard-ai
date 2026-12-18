"""Integration tests for FastAPI endpoints: Auth, Cross-User IDOR (F-02), POST-SSE, CSV Injection, Redaction, Logout."""

from __future__ import annotations

import os
from pathlib import Path

# Isolate local integration tests from Docker hostnames inside .env (e.g. @postgres:5432)
TEST_DB = Path(".logs/phishguard_test.db")
if TEST_DB.exists():
    TEST_DB.unlink()

os.environ["APP_ENV"] = "development"
os.environ["DATABASE_URL"] = "sqlite+aiosqlite:///./.logs/phishguard_test.db"
os.environ["REDIS_URL"] = "redis://127.0.0.1:6399/0"
os.environ["MODEL_ARTIFACTS_DIR"] = "ml/artifacts/prod"

import pytest  # noqa: E402
from httpx import ASGITransport, AsyncClient  # noqa: E402
from services.api.app.database import init_db  # noqa: E402
from services.api.app.main import app  # noqa: E402


async def _register_or_login(client: AsyncClient, email: str, password: str) -> str:
    r = await client.post("/api/v1/auth/register", json={"email": email, "password": password})
    if r.status_code == 409:
        r = await client.post("/api/v1/auth/login", json={"email": email, "password": password})
    assert r.status_code == 200
    return str(r.json()["access_token"])


@pytest.mark.asyncio
async def test_api_end_to_end_and_idor_isolation() -> None:
    await init_db()
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://testserver") as client:
        # 1. Health check + OWASP headers
        r_health = await client.get("/api/v1/health")
        assert r_health.status_code == 200
        assert r_health.headers["x-content-type-options"] == "nosniff"
        assert r_health.headers["x-frame-options"] == "DENY"
        assert "default-src 'none'" in r_health.headers["content-security-policy"]

        # 2. Unauthenticated access to history, batch, export, and feedback MUST return 401 (F-02)
        assert (await client.get("/api/v1/scans")).status_code == 401
        assert (await client.get("/api/v1/scans/nonexistent")).status_code == 401
        assert (
            await client.post(
                "/api/v1/batch",
                files={"file": ("u.csv", b"url\nhttps://example.com\n", "text/csv")},
            )
        ).status_code == 401
        assert (await client.get("/api/v1/batch/nonexistent")).status_code == 401
        assert (await client.get("/api/v1/batch/nonexistent/export.csv")).status_code == 401
        assert (
            await client.post(
                "/api/v1/feedback", json={"scan_id": "x", "reported_label": "confirmed"}
            )
        ).status_code == 401

        # 3. Invalid credentials MUST fail-closed (401), NEVER silently downgrade to anonymous
        r_bad_tok = await client.post(
            "/api/v1/scan",
            json={"url": "https://example.com", "deep": False},
            headers={"Authorization": "Bearer invalid.jwt.token"},
        )
        assert r_bad_tok.status_code == 401
        r_bad_key = await client.post(
            "/api/v1/scan",
            json={"url": "https://example.com", "deep": False},
            headers={"X-API-Key": "pg_live_invalid_key_12345"},
        )
        assert r_bad_key.status_code == 401

        # 4. Anonymous fast preview scan works statelessly (persisted=False, scan_id=None)
        r_anon = await client.post(
            "/api/v1/scan",
            json={"url": "https://www.microsoft.com/en-us/", "deep": False},
        )
        assert r_anon.status_code == 200
        d_anon = r_anon.json()
        assert d_anon["persisted"] is False
        assert d_anon["scan_id"] is None
        assert d_anon["defanged_url"].startswith("hxxps://www[.]microsoft[.]com/")

        # 5. Deep scan against SSRF metadata IP MUST be blocked cleanly & use tier2_evidence (not synthetic GBDT)
        r_ssrf = await client.post(
            "/api/v1/scan",
            json={
                "url": "http://169.254.169.254/latest/meta-data/",
                "deep": True,
                "run_sandbox": False,
            },
        )
        assert r_ssrf.status_code == 200
        d_s = r_ssrf.json()
        assert d_s["ssrf_blocked_reason"] is not None
        assert "private_ip_literal" in d_s["ssrf_blocked_reason"]
        assert d_s["breakdown"]["tier"] in ("tier2_evidence", "tier2_ioc_override")

        # 6. POST-SSE Progressive Stream (no URL in query string!)
        r_sse = await client.post(
            "/api/v1/scan/stream",
            json={"url": "http://127.0.0.1/admin", "deep": True, "run_sandbox": False},
        )
        assert r_sse.status_code == 200
        body = r_sse.text
        assert "event: tier1" in body
        assert "event: ssrf_blocked" in body
        assert "event: tier2_final" in body

        # 7. Register two distinct users (User A and User B) for strict IDOR testing
        jwt_a = await _register_or_login(client, "user_a@example.com", "StrongPasswordA123!")
        jwt_b = await _register_or_login(client, "user_b@example.com", "StrongPasswordB123!")
        hdr_a = {"Authorization": f"Bearer {jwt_a}"}
        hdr_b = {"Authorization": f"Bearer {jwt_b}"}

        # User A mints an API key and uses it to run a persisted scan with a sensitive query token
        r_key = await client.post(
            "/api/v1/auth/api-keys", json={"name": "User A Key"}, headers=hdr_a
        )
        assert r_key.status_code == 200
        raw_api_key_a = r_key.json()["api_key"]
        key_id_a = r_key.json()["id"]
        assert raw_api_key_a.startswith("pg_live_")

        r_scan_a = await client.post(
            "/api/v1/scan",
            json={
                "url": "https://www.microsoft.com/reset?token=SecretToken999&lang=en",
                "deep": False,
            },
            headers={"X-API-Key": raw_api_key_a},
        )
        assert r_scan_a.status_code == 200
        d_a = r_scan_a.json()
        assert d_a["persisted"] is True
        scan_id_a = d_a["scan_id"]
        assert scan_id_a is not None
        # Sensitive query token MUST be redacted before persistence/display
        assert "SecretToken999" not in d_a["defanged_url"]
        assert "REDACTED" in d_a["defanged_url"]

        # User A can read own scan & submit feedback
        assert (await client.get(f"/api/v1/scans/{scan_id_a}", headers=hdr_a)).status_code == 200
        r_hist_a = await client.get("/api/v1/scans", headers=hdr_a)
        assert any(s["scan_id"] == scan_id_a for s in r_hist_a.json())
        r_fb_a = await client.post(
            "/api/v1/feedback",
            json={"scan_id": scan_id_a, "reported_label": "confirmed", "comment": "Mine"},
            headers=hdr_a,
        )
        assert r_fb_a.status_code == 200

        # IDOR CHECK: User B MUST NOT see, read, or submit feedback on User A's scan!
        r_hist_b = await client.get("/api/v1/scans", headers=hdr_b)
        assert r_hist_b.status_code == 200
        assert not any(s["scan_id"] == scan_id_a for s in r_hist_b.json())
        assert (await client.get(f"/api/v1/scans/{scan_id_a}", headers=hdr_b)).status_code == 404
        assert (
            await client.post(
                "/api/v1/feedback",
                json={"scan_id": scan_id_a, "reported_label": "false_positive"},
                headers=hdr_b,
            )
        ).status_code == 404

        # 8. Batch CSV upload (User A) + CSV Formula Injection neutralization + Cross-User IDOR check
        csv_content = "url\nhttps://example.com\n=CMD|' /C calc'!A0\n"
        r_batch_a = await client.post(
            "/api/v1/batch",
            files={"file": ("urls.csv", csv_content.encode("utf-8"), "text/csv")},
            headers=hdr_a,
        )
        assert r_batch_a.status_code == 200
        job_id_a = r_batch_a.json()["job_id"]

        r_job_a = await client.get(f"/api/v1/batch/{job_id_a}", headers=hdr_a)
        assert r_job_a.status_code == 200
        assert r_job_a.json()["total_urls"] == 2

        r_csv_a = await client.get(f"/api/v1/batch/{job_id_a}/export.csv", headers=hdr_a)
        assert r_csv_a.status_code == 200
        assert "defanged_url" in r_csv_a.text
        # Formula payload must not appear as unescaped leading '=' in any CSV line
        for line in r_csv_a.text.splitlines()[1:]:
            assert not line.startswith("=")

        # IDOR CHECK: User B MUST NOT read or export User A's batch job!
        assert (await client.get(f"/api/v1/batch/{job_id_a}", headers=hdr_b)).status_code == 404
        assert (
            await client.get(f"/api/v1/batch/{job_id_a}/export.csv", headers=hdr_b)
        ).status_code == 404

        # Oversized batch upload (>1 MB) MUST return 413
        r_big = await client.post(
            "/api/v1/batch",
            files={"file": ("huge.csv", b"a" * (1_048_576 + 10), "text/csv")},
            headers=hdr_a,
        )
        assert r_big.status_code == 413

        # 9. API Key revocation MUST cause 401 (fail-closed)
        assert (
            await client.delete(f"/api/v1/auth/api-keys/{key_id_a}", headers=hdr_a)
        ).status_code == 200
        assert (
            await client.get("/api/v1/scans", headers={"X-API-Key": raw_api_key_a})
        ).status_code == 401

        # 10. JWT Logout revocation MUST invalidate previously issued token immediately
        assert (await client.post("/api/v1/auth/logout", headers=hdr_a)).status_code == 200
        assert (await client.get("/api/v1/auth/me", headers=hdr_a)).status_code == 401

        # 11. Model Health: public callers get benchmark only (live_stats hidden); auth user gets scoped stats
        r_mh_pub = await client.get("/api/v1/model-health")
        assert r_mh_pub.status_code == 200
        assert r_mh_pub.json()["live_stats"] is None
        assert "tier2_deep_fusion_val" not in str(r_mh_pub.json()["benchmark"])

        r_mh_auth = await client.get("/api/v1/model-health", headers=hdr_b)
        assert r_mh_auth.status_code == 200
        assert r_mh_auth.json()["live_stats"]["scope"] == "user"
        assert r_mh_auth.json()["live_stats"]["total_scans"] == 0

        # 12. POST /api/v1/scan/stream with deep=false skips live DNS/TLS/RDAP/sandbox stages
        r_stream = await client.post(
            "/api/v1/scan/stream",
            json={"url": "https://example.com/path", "deep": False},
        )
        assert r_stream.status_code == 200
        sse_events = [
            line.split(":", 1)[1].strip()
            for line in r_stream.text.splitlines()
            if line.startswith("event:")
        ]
        assert "tier1" in sse_events
        assert "tier2_final" in sse_events
        for live_ev in ("dns", "tls", "rdap", "sandbox", "ssrf_blocked"):
            assert live_ev not in sse_events
