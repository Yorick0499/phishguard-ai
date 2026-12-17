"""Integration tests for FastAPI endpoints (sync scan, SSE stream, SSRF defense, auth, API keys, batch, feedback)."""

from __future__ import annotations

import os

# Isolate local integration tests from Docker hostnames inside .env (e.g. @postgres:5432)
os.environ["DATABASE_URL"] = "sqlite+aiosqlite:///./.logs/phishguard_test.db"
os.environ["REDIS_URL"] = "redis://127.0.0.1:6399/0"
os.environ["MODEL_ARTIFACTS_DIR"] = "ml/artifacts/prod"

import pytest  # noqa: E402
from httpx import ASGITransport, AsyncClient  # noqa: E402
from services.api.app.database import init_db  # noqa: E402
from services.api.app.main import app  # noqa: E402


@pytest.mark.asyncio
async def test_api_end_to_end_flow() -> None:
    await init_db()
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://testserver") as client:
        # 1. Health check + OWASP headers
        r_health = await client.get("/api/v1/health")
        assert r_health.status_code == 200
        assert r_health.headers["x-content-type-options"] == "nosniff"
        assert r_health.headers["x-frame-options"] == "DENY"
        assert "default-src 'none'" in r_health.headers["content-security-policy"]

        # 2. Fast Tier 1 scan (benign)
        r_benign = await client.post(
            "/api/v1/scan",
            json={"url": "https://www.microsoft.com/en-us/", "deep": False},
        )
        assert r_benign.status_code == 200
        d_b = r_benign.json()
        assert d_b["defanged_url"].startswith("hxxps://www[.]microsoft[.]com/")
        assert d_b["verdict"] in ("SAFE", "SUSPICIOUS", "PHISHING")
        scan_id = d_b["scan_id"]

        # 3. Deep scan against SSRF internal metadata IP MUST be blocked cleanly (never connects!)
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

        # 4. SSE Progressive Stream (against SSRF target so test runs offline in <50ms)
        r_sse = await client.get(
            "/api/v1/scan/stream",
            params={"url": "http://127.0.0.1/admin", "run_sandbox": "false"},
        )
        assert r_sse.status_code == 200
        body = r_sse.text
        assert "event: tier1" in body
        assert "event: ssrf_blocked" in body
        assert "event: tier2_final" in body

        # 5. Feedback Loop
        r_fb = await client.post(
            "/api/v1/feedback",
            json={"scan_id": scan_id, "reported_label": "confirmed", "comment": "Verified benign"},
        )
        assert r_fb.status_code == 200

        # 6. History & Detail
        r_hist = await client.get("/api/v1/scans")
        assert r_hist.status_code == 200
        assert len(r_hist.json()) >= 2

        r_det = await client.get(f"/api/v1/scans/{scan_id}")
        assert r_det.status_code == 200
        assert r_det.json()["scan_id"] == scan_id

        # 7. Auth register + API Key creation + API Key auth + revocation
        email = "analyst_test@example.com"
        r_reg = await client.post(
            "/api/v1/auth/register", json={"email": email, "password": "StrongPassword123!"}
        )
        if r_reg.status_code == 409:
            r_reg = await client.post(
                "/api/v1/auth/login", json={"email": email, "password": "StrongPassword123!"}
            )
        assert r_reg.status_code == 200
        jwt_tok = r_reg.json()["access_token"]

        r_key = await client.post(
            "/api/v1/auth/api-keys",
            json={"name": "CI Test Key"},
            headers={"Authorization": f"Bearer {jwt_tok}"},
        )
        assert r_key.status_code == 200
        raw_api_key = r_key.json()["api_key"]
        key_id = r_key.json()["id"]
        assert raw_api_key.startswith("pg_live_")

        # Use API Key to list keys
        r_keys = await client.get("/api/v1/auth/api-keys", headers={"X-API-Key": raw_api_key})
        assert r_keys.status_code == 200
        assert any(k["id"] == key_id for k in r_keys.json())

        # Revoke API Key
        r_del = await client.delete(
            f"/api/v1/auth/api-keys/{key_id}", headers={"Authorization": f"Bearer {jwt_tok}"}
        )
        assert r_del.status_code == 200

        # 8. Batch CSV upload & export
        csv_content = "url\nhttps://example.com\nhttps://paypal-verify.evil.xyz/login\n"
        r_batch = await client.post(
            "/api/v1/batch",
            files={"file": ("urls.csv", csv_content.encode("utf-8"), "text/csv")},
        )
        assert r_batch.status_code == 200
        job_id = r_batch.json()["job_id"]

        r_job = await client.get(f"/api/v1/batch/{job_id}")
        assert r_job.status_code == 200
        assert r_job.json()["total_urls"] == 2

        r_csv = await client.get(f"/api/v1/batch/{job_id}/export.csv")
        assert r_csv.status_code == 200
        assert "defanged_url" in r_csv.text

        # 9. Model Health
        r_mh = await client.get("/api/v1/model-health")
        assert r_mh.status_code == 200
        assert "live_stats" in r_mh.json()
