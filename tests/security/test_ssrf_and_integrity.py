"""Security test suite: SSRF guard, DNS Rebinding proxy, IPv6 dual-stack, RDAP SSRF, fail-closed secrets, and SHA-256 integrity."""

from __future__ import annotations

import asyncio
import socket
from pathlib import Path

import httpx
import pytest
from pydantic import ValidationError
from services.api.app.config import Settings
from services.api.app.enrichment import fetch_rdap_json_ssrf_safe
from services.api.app.ml_engine import PhishGuardMLEngine
from services.egress_proxy.app.proxy import start_egress_proxy
from services.sandbox.app.main import validate_sandbox_runtime_config

from phishguard_core import (
    ArtifactIntegrityError,
    SSRFBlockedError,
    defang_url,
    extract_layer_a,
    is_ip_public,
    validate_url_async,
    validate_url_syntax,
    verify_manifest,
    write_manifest,
)
from phishguard_core.ssrf_guard import ALLOWED_EGRESS_PORTS, ValidatedTarget, validate_resolved_ips


@pytest.mark.parametrize(
    "malicious_url",
    [
        "http://127.0.0.1/admin",
        "http://127.0.0.2:8080/secret",
        "http://169.254.169.254/latest/meta-data/",
        "http://[::1]/",
        "http://[::ffff:127.0.0.1]/",
        "http://[::ffff:169.254.169.254]/",
        "http://2130706433/",  # Decimal 127.0.0.1
        "http://0x7f000001/",  # Hex 127.0.0.1
        "http://0177.0.0.1/",  # Octal 127.0.0.1
        "http://0.0.0.0/",
        "http://10.0.0.1/internal",
        "http://172.16.5.4/internal",
        "http://192.168.1.1/router",
        "http://100.64.0.1/cgnat",
        "http://localhost/health",
        "http://metadata.google.internal/computeMetadata/v1/",
        "http://postgres:5432/",
        "http://redis:6379/",
        "http://sandbox:8090/",
        "http://foo.internal/",
        "file:///etc/passwd",
        "ftp://example.com/file",
        "javascript:alert(1)",
        "data:text/html,<script>alert(1)</script>",
        "http://example.com/" + "a" * 3000,
        "http://example.com/a\r\nX-Injected: true",
    ],
)
def test_ssrf_blocks_all_forbidden_targets(malicious_url: str) -> None:
    with pytest.raises(SSRFBlockedError):
        validate_url_syntax(malicious_url)


def test_ssrf_blocks_disallowed_egress_ports() -> None:
    with pytest.raises(SSRFBlockedError) as exc_info:
        validate_url_syntax("https://example.com:6379/", allowed_ports=ALLOWED_EGRESS_PORTS)
    assert exc_info.value.reason == "disallowed_port"


def test_ssrf_blocks_dual_homed_dns_rebinding() -> None:
    """If a domain resolves to both a public IP and an internal IP, block it completely."""
    assert is_ip_public("93.184.216.34") is True
    assert is_ip_public("127.0.0.1") is False
    assert is_ip_public("169.254.169.254") is False
    assert is_ip_public("100.64.1.1") is False
    assert is_ip_public("fc00::1") is False
    assert is_ip_public("fe80::1") is False

    assert validate_resolved_ips("example.com", ["93.184.216.34"]) == ("93.184.216.34",)

    with pytest.raises(SSRFBlockedError):
        validate_resolved_ips("rebind.attacker.com", ["93.184.216.34", "169.254.169.254"])

    with pytest.raises(SSRFBlockedError):
        validate_resolved_ips("empty.attacker.com", [])


@pytest.mark.asyncio
async def test_ssrf_catches_slow_private_ipv6_dual_stack(monkeypatch: pytest.MonkeyPatch) -> None:
    """Slow AAAA returning ::1 (>0.15s) MUST still be caught concurrently with fast public A record."""
    loop = asyncio.get_running_loop()

    async def fake_getaddrinfo(
        host: str,
        port: int,
        *,
        family: int = 0,
        type: int = 0,
        proto: int = 0,
        flags: int = 0,
    ) -> list[tuple[object, ...]]:
        _ = (host, port, type, proto, flags)
        if family == socket.AF_INET:
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))]
        await asyncio.sleep(0.22)
        return [(socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("::1", 443, 0, 0))]

    monkeypatch.setattr(loop, "getaddrinfo", fake_getaddrinfo)
    with pytest.raises(SSRFBlockedError) as exc_info:
        await validate_url_async("https://dualstack-evil.example/", timeout=1.0)
    assert exc_info.value.reason == "private_resolved_ip"


@pytest.mark.asyncio
async def test_egress_proxy_blocks_ssrf_ports_and_dns_rebinding() -> None:
    """Adversarial test against the real Zero-Trust Egress Proxy (F-03)."""
    server = await start_egress_proxy(host="127.0.0.1", port=0)
    port = server.sockets[0].getsockname()[1]

    async def send_raw(req_bytes: bytes) -> str:
        r, w = await asyncio.open_connection("127.0.0.1", port)
        w.write(req_bytes)
        await w.drain()
        data = await asyncio.wait_for(r.read(4096), timeout=2.0)
        w.close()
        await w.wait_closed()
        return data.decode("latin-1", errors="ignore")

    try:
        # 1. Metadata CONNECT must be blocked with 403
        r_meta = await send_raw(
            b"CONNECT 169.254.169.254:443 HTTP/1.1\r\nHost: 169.254.169.254\r\n\r\n"
        )
        assert r_meta.startswith("HTTP/1.1 403 Forbidden")
        assert "X-PhishGuard-SSRF-Blocked: private_ip_literal" in r_meta

        # 2. Loopback HTTP request must be blocked with 403
        r_loop = await send_raw(b"GET http://127.0.0.1/admin HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
        assert r_loop.startswith("HTTP/1.1 403 Forbidden")

        # 3. Non-80/443 port CONNECT must be blocked with 403
        r_port = await send_raw(
            b"CONNECT example.com:6379 HTTP/1.1\r\nHost: example.com:6379\r\n\r\n"
        )
        assert r_port.startswith("HTTP/1.1 403 Forbidden")
        assert "disallowed_port" in r_port
    finally:
        server.close()
        await server.wait_closed()

    # 4. Simulated DNS Rebinding validator returning private IP on connection
    async def rebinding_validator(url: str) -> ValidatedTarget:
        _ = url
        raise SSRFBlockedError("Rebound to 169.254.169.254", "private_resolved_ip")

    srv2 = await start_egress_proxy(host="127.0.0.1", port=0, validator=rebinding_validator)
    port2 = srv2.sockets[0].getsockname()[1]
    try:
        r, w = await asyncio.open_connection("127.0.0.1", port2)
        w.write(
            b"CONNECT rebind.attacker.example:443 HTTP/1.1\r\nHost: rebind.attacker.example\r\n\r\n"
        )
        await w.drain()
        resp_text = (await asyncio.wait_for(r.read(4096), timeout=2.0)).decode("latin-1")
        w.close()
        await w.wait_closed()
        assert resp_text.startswith("HTTP/1.1 403 Forbidden")
        assert "private_resolved_ip" in resp_text
    finally:
        srv2.close()
        await srv2.wait_closed()


@pytest.mark.asyncio
async def test_egress_proxy_pins_validated_ip_under_dns_rebinding_race() -> None:
    """Real TCP test proving egress_proxy connects ONLY to validated.pinned_ip with zero second DNS lookup."""
    hits: list[str] = []

    async def fake_target(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        raw = await asyncio.wait_for(reader.read(4096), timeout=2.0)
        hits.append(raw.decode("latin-1", errors="ignore").splitlines()[0])
        body = b"PINNED_TARGET_OK"
        writer.write(
            f"HTTP/1.1 200 OK\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode()
            + body
        )
        await writer.drain()
        writer.close()
        await writer.wait_closed()

    target_srv = await asyncio.start_server(fake_target, "127.0.0.1", 0)
    target_port = target_srv.sockets[0].getsockname()[1]

    # Stateful validator simulating TTL=0 DNS rebinding:
    # - Call 1: resolves to our controlled target IP and flips rebinding flag immediately
    # - Call 2: simulates attacker flipping DNS to metadata IP -> blocked with 403!
    calls = 0

    async def racing_validator(url: str) -> ValidatedTarget:
        nonlocal calls
        calls += 1
        if calls == 1:
            return ValidatedTarget(
                url=url,
                scheme="http",
                hostname="race.attacker.example",
                port=target_port,
                pinned_ip="127.0.0.1",
                resolved_ips=("127.0.0.1",),
            )
        raise SSRFBlockedError("DNS rebound to 169.254.169.254", "private_resolved_ip")

    proxy_srv = await start_egress_proxy("127.0.0.1", 0, validator=racing_validator)
    proxy_port = proxy_srv.sockets[0].getsockname()[1]

    try:
        # Request 1: must connect directly to pinned_ip:target_port with exactly 1 validation call (no 2nd DNS!)
        r1, w1 = await asyncio.open_connection("127.0.0.1", proxy_port)
        w1.write(
            b"GET http://race.attacker.example/check HTTP/1.1\r\nHost: race.attacker.example\r\n\r\n"
        )
        await w1.drain()
        resp1 = (await asyncio.wait_for(r1.read(4096), timeout=2.0)).decode("latin-1")
        w1.close()
        await w1.wait_closed()
        assert "200 OK" in resp1
        assert "PINNED_TARGET_OK" in resp1
        assert calls == 1
        assert hits == ["GET /check HTTP/1.1"]

        # Request 2: flipped DNS record MUST be rejected with 403 and NEVER reach target_srv
        r2, w2 = await asyncio.open_connection("127.0.0.1", proxy_port)
        w2.write(
            b"GET http://race.attacker.example/second HTTP/1.1\r\nHost: race.attacker.example\r\n\r\n"
        )
        await w2.drain()
        resp2 = (await asyncio.wait_for(r2.read(4096), timeout=2.0)).decode("latin-1")
        w2.close()
        await w2.wait_closed()
        assert resp2.startswith("HTTP/1.1 403 Forbidden")
        assert "private_resolved_ip" in resp2
        assert len(hits) == 1
    finally:
        proxy_srv.close()
        await proxy_srv.wait_closed()
        target_srv.close()
        await target_srv.wait_closed()


@pytest.mark.asyncio
async def test_rdap_blocks_ssrf_redirect_to_metadata() -> None:
    """RDAP redirect to internal/metadata IP MUST be blocked by per-hop ssrf_guard."""

    def handler(request: httpx.Request) -> httpx.Response:
        if request.headers.get("host") == "rdap.org":
            return httpx.Response(
                302, headers={"Location": "https://169.254.169.254/latest/meta-data/"}
            )
        return httpx.Response(200, json={"events": []})

    async def fake_validator(url: str) -> ValidatedTarget:
        if "rdap.org" in url:
            return ValidatedTarget(
                url=url,
                scheme="https",
                hostname="rdap.org",
                port=443,
                pinned_ip="93.184.216.34",
                resolved_ips=("93.184.216.34",),
            )
        # Delegate actual check for redirect target
        return await validate_url_async(url, allowed_ports=frozenset({443}))

    with pytest.raises(SSRFBlockedError) as exc_info:
        await fetch_rdap_json_ssrf_safe(
            "https://rdap.org/domain/example.com",
            validator=fake_validator,
            transport=httpx.MockTransport(handler),
        )
    assert exc_info.value.reason == "private_ip_literal"


def test_xss_payload_in_url_is_defanged() -> None:
    xss = 'https://evil.com/"><script>alert(1)</script>'
    defanged = defang_url(xss)
    assert defanged.startswith("hxxps://evil[.]com/")


def test_artifact_manifest_integrity_completeness_and_prefix_safety(tmp_path: Path) -> None:
    model_file = tmp_path / "model.onnx"
    model_file.write_bytes(b"fake-onnx-model-bytes-v1")
    write_manifest(tmp_path, ["model.onnx"])

    verified = verify_manifest(tmp_path, required_files=["model.onnx"])
    assert "model.onnx" in verified

    # Missing required artifact in manifest MUST raise ArtifactIntegrityError
    with pytest.raises(ArtifactIntegrityError):
        verify_manifest(tmp_path, required_files=["model.onnx", "missing.txt"])

    # Tampering MUST raise ArtifactIntegrityError
    model_file.write_bytes(b"tampered-bytes")
    with pytest.raises(ArtifactIntegrityError):
        verify_manifest(tmp_path)

    # Path traversal AND sibling-prefix bypass MUST raise ArtifactIntegrityError
    sibling_dir = tmp_path.parent / f"{tmp_path.name}_evil"
    sibling_dir.mkdir(exist_ok=True)
    (sibling_dir / "evil.onnx").write_bytes(b"evil")
    manifest = tmp_path / "manifest.sha256.json"
    manifest.write_text(
        f'{{"artifacts": {{"../{sibling_dir.name}/evil.onnx": {{"sha256": "00"}}}}}}',
        encoding="utf-8",
    )
    with pytest.raises(ArtifactIntegrityError):
        verify_manifest(tmp_path)

    # Fail-closed ML engine MUST refuse startup when manifest is absent
    empty_dir = tmp_path / "empty"
    empty_dir.mkdir()
    with pytest.raises(RuntimeError, match="Fail-closed"):
        PhishGuardMLEngine(empty_dir, fail_closed=True)


def test_production_secrets_fail_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    """F-04: Production Settings and Sandbox MUST refuse placeholder or weak secrets."""
    with pytest.raises(ValidationError):
        Settings(
            _env_file=None,  # type: ignore[call-arg]
            app_env="production",
            jwt_secret_key="change_me_generate_64_hex_chars",
            api_key_pepper="a" * 64,
            sandbox_internal_token="b" * 48,
            database_url="postgresql+asyncpg://u:strongpass@postgres:5432/db",
            redis_url="redis://:strongredis@redis:6379/0",
        )

    strong = Settings(
        _env_file=None,  # type: ignore[call-arg]
        app_env="production",
        jwt_secret_key="a9f4c2e1" * 8,
        api_key_pepper="b8e3d1f0" * 8,
        sandbox_internal_token="c7d2a9e4" * 6,
        database_url="postgresql+asyncpg://u:Str0ngPgPass!99@postgres:5432/db",
        redis_url="redis://:Str0ngRed1sPass!99@redis:6379/0",
    )
    assert strong.is_production is True

    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.setenv("SANDBOX_INTERNAL_TOKEN", "dev-only-sandbox-token")
    monkeypatch.setenv("SANDBOX_EGRESS_PROXY", "http://sandbox-egress-proxy:3128")
    with pytest.raises(RuntimeError, match="SANDBOX_INTERNAL_TOKEN"):
        validate_sandbox_runtime_config()

    monkeypatch.setenv("SANDBOX_INTERNAL_TOKEN", "z9x8c7v6b5n4m3k2j1h0g9f8d7s6")
    monkeypatch.setenv("SANDBOX_EGRESS_PROXY", "")
    with pytest.raises(RuntimeError, match="SANDBOX_EGRESS_PROXY"):
        validate_sandbox_runtime_config()


def test_google_apex_not_flagged_as_free_hosting() -> None:
    """google.com apex MUST NOT be flagged as free hosting, while sites.google.com MUST be."""
    f_root = extract_layer_a("https://www.google.com/search?q=security")
    assert f_root.numeric["is_free_hosting"] == 0.0

    f_sites = extract_layer_a("https://sites.google.com/view/fake-bank-login")
    assert f_sites.numeric["is_free_hosting"] == 1.0


def test_trusted_proxy_client_ip_extraction() -> None:
    """Spoofed X-Forwarded-For from untrusted peer MUST be ignored; Nginx peer extracts real client IP."""
    from services.api.app.security import extract_client_ip
    from starlette.requests import Request

    def _make_req(peer: str, xff: str) -> Request:
        scope = {
            "type": "http",
            "method": "GET",
            "path": "/api/v1/scan",
            "headers": [(b"x-forwarded-for", xff.encode("ascii"))],
            "client": (peer, 12345),
        }
        return Request(scope)

    # Untrusted direct internet client trying to spoof XFF -> ignored!
    assert extract_client_ip(_make_req("198.51.100.77", "1.2.3.4")) == "198.51.100.77"
    # Trusted Nginx container on Docker bridge -> extracts real right-most untrusted client IP!
    assert extract_client_ip(_make_req("172.18.0.5", "9.9.9.9, 203.0.113.42")) == "203.0.113.42"


@pytest.mark.asyncio
async def test_egress_proxy_strips_spoofed_host_and_completes_get_fast() -> None:
    """Egress proxy MUST overwrite spoofed Host header and finish GET without hanging IDLE_TIMEOUT."""
    import time

    received_headers: list[str] = []

    async def fake_target(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        raw = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=2.0)
        received_headers.append(raw.decode("latin-1", errors="ignore"))
        body = b"HOST_CHECK_OK"
        writer.write(
            f"HTTP/1.1 200 OK\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode()
            + body
        )
        await writer.drain()
        writer.close()
        await writer.wait_closed()

    target_srv = await asyncio.start_server(fake_target, "127.0.0.1", 0)
    target_port = target_srv.sockets[0].getsockname()[1]

    async def target_validator(url: str) -> ValidatedTarget:
        return ValidatedTarget(
            url=url,
            scheme="http",
            hostname="target.example",
            port=target_port,
            pinned_ip="127.0.0.1",
            resolved_ips=("127.0.0.1",),
        )

    proxy_srv = await start_egress_proxy("127.0.0.1", 0, validator=target_validator)
    proxy_port = proxy_srv.sockets[0].getsockname()[1]
    try:
        t0 = time.monotonic()
        r, w = await asyncio.open_connection("127.0.0.1", proxy_port)
        w.write(
            b"GET http://target.example/test HTTP/1.1\r\n"
            b"Host: spoofed.internal\r\n"
            b"X-Test: 1\r\n\r\n"
        )
        await w.drain()
        resp = (await asyncio.wait_for(r.read(), timeout=3.0)).decode("latin-1")
        elapsed = time.monotonic() - t0
        w.close()
        await w.wait_closed()

        assert "200 OK" in resp
        assert "HOST_CHECK_OK" in resp
        assert elapsed < 3.0, f"GET hung waiting for IDLE_TIMEOUT ({elapsed:.2f}s)"
        assert len(received_headers) == 1
        assert "spoofed.internal" not in received_headers[0].lower()
        assert f"Host: target.example:{target_port}\r\n" in received_headers[0]
    finally:
        proxy_srv.close()
        await proxy_srv.wait_closed()
        target_srv.close()
        await target_srv.wait_closed()
