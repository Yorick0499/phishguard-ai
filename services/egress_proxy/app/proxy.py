"""Zero-Trust SSRF-Enforcing Forward Proxy (HTTP & CONNECT) with Connection-Level IP Pinning.

Eliminates DNS Rebinding / TOCTOU in Playwright Chromium by validating every target hostname via
phishguard_core.ssrf_guard and connecting directly to the validated pinned IP address.
"""

from __future__ import annotations

import asyncio
import logging
import os
from collections.abc import Awaitable, Callable
from contextlib import suppress
from urllib.parse import urlsplit

from phishguard_core.ssrf_guard import (
    ALLOWED_EGRESS_PORTS,
    SSRFBlockedError,
    ValidatedTarget,
    validate_url_async,
)

logger = logging.getLogger(__name__)

MAX_HEADER_BYTES = 16_384
MAX_TUNNEL_BYTES = int(os.environ.get("EGRESS_MAX_BYTES_PER_CONN", str(15 * 1024 * 1024)))
CONNECT_TIMEOUT = float(os.environ.get("EGRESS_CONNECT_TIMEOUT", "4.0"))
IDLE_TIMEOUT = float(os.environ.get("EGRESS_IDLE_TIMEOUT", "10.0"))
PROXY_HOST = os.environ.get("EGRESS_PROXY_HOST", "127.0.0.1")
PROXY_PORT = int(os.environ.get("EGRESS_PROXY_PORT", "3128"))

ValidatorFn = Callable[[str], Awaitable[ValidatedTarget]]


async def _default_validator(url: str) -> ValidatedTarget:
    return await validate_url_async(
        url, timeout=CONNECT_TIMEOUT, allowed_ports=ALLOWED_EGRESS_PORTS
    )


async def _send_error(
    writer: asyncio.StreamWriter, status: int, reason_phrase: str, ssrf_reason: str = ""
) -> None:
    extra = f"X-PhishGuard-SSRF-Blocked: {ssrf_reason}\r\n" if ssrf_reason else ""
    body = f"{status} {reason_phrase}\n".encode()
    resp = (
        f"HTTP/1.1 {status} {reason_phrase}\r\n"
        f"{extra}"
        f"Content-Type: text/plain\r\n"
        f"Content-Length: {len(body)}\r\n"
        f"Connection: close\r\n\r\n"
    ).encode("ascii") + body
    writer.write(resp)
    with suppress(Exception):
        await writer.drain()


async def _pipe(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    max_bytes: int,
    idle_timeout: float,
) -> None:
    transferred = 0
    try:
        while True:
            chunk = await asyncio.wait_for(reader.read(32_768), timeout=idle_timeout)
            if not chunk:
                break
            transferred += len(chunk)
            if transferred > max_bytes:
                break
            writer.write(chunk)
            await writer.drain()
    except (TimeoutError, ConnectionError, OSError):
        pass
    finally:
        with suppress(Exception):
            if writer.can_write_eof():
                writer.write_eof()


async def _handle_connect(
    target_authority: str,
    client_reader: asyncio.StreamReader,
    client_writer: asyncio.StreamWriter,
    validator: ValidatorFn,
) -> None:
    # Authority format: host:port or [ipv6]:port
    url = f"https://{target_authority}/"
    try:
        validated = await validator(url)
    except SSRFBlockedError as exc:
        logger.warning("Egress proxy blocked CONNECT %s: %s", target_authority, exc.reason)
        await _send_error(client_writer, 403, "Forbidden", exc.reason)
        return

    try:
        up_reader, up_writer = await asyncio.wait_for(
            asyncio.open_connection(validated.pinned_ip, validated.port),
            timeout=CONNECT_TIMEOUT,
        )
    except Exception:
        await _send_error(client_writer, 502, "Bad Gateway")
        return

    try:
        client_writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        await client_writer.drain()
        c2u = asyncio.create_task(_pipe(client_reader, up_writer, MAX_TUNNEL_BYTES, IDLE_TIMEOUT))
        u2c = asyncio.create_task(_pipe(up_reader, client_writer, MAX_TUNNEL_BYTES, IDLE_TIMEOUT))
        try:
            _, pending = await asyncio.wait({c2u, u2c}, return_when=asyncio.FIRST_COMPLETED)
            if pending:
                _, still_pending = await asyncio.wait(pending, timeout=min(1.0, IDLE_TIMEOUT))
                for t in still_pending:
                    t.cancel()
                if still_pending:
                    await asyncio.gather(*still_pending, return_exceptions=True)
        finally:
            for t in (c2u, u2c):
                if not t.done():
                    t.cancel()
            await asyncio.gather(c2u, u2c, return_exceptions=True)
    finally:
        up_writer.close()
        with suppress(Exception):
            await up_writer.wait_closed()


async def _handle_http_forward(
    method: str,
    target_url: str,
    http_version: str,
    raw_headers: list[bytes],
    client_reader: asyncio.StreamReader,
    client_writer: asyncio.StreamWriter,
    validator: ValidatorFn,
) -> None:
    try:
        validated = await validator(target_url)
    except SSRFBlockedError as exc:
        logger.warning("Egress proxy blocked HTTP %s: %s", target_url[:120], exc.reason)
        await _send_error(client_writer, 403, "Forbidden", exc.reason)
        return

    parsed = urlsplit(target_url)
    origin_path = parsed.path or "/"
    if parsed.query:
        origin_path = f"{origin_path}?{parsed.query}"

    try:
        up_reader, up_writer = await asyncio.wait_for(
            asyncio.open_connection(validated.pinned_ip, validated.port),
            timeout=CONNECT_TIMEOUT,
        )
    except Exception:
        await _send_error(client_writer, 502, "Bad Gateway")
        return

    try:
        out_headers: list[bytes] = [f"{method} {origin_path} {http_version}\r\n".encode("latin-1")]
        for hline in raw_headers:
            low = hline.lower()
            if low.startswith(
                (b"proxy-connection:", b"proxy-authorization:", b"connection:", b"host:")
            ):
                continue
            out_headers.append(hline + b"\r\n")
        host_hdr = (
            validated.hostname
            if validated.port in (80, 443)
            else f"{validated.hostname}:{validated.port}"
        )
        out_headers.append(f"Host: {host_hdr}\r\n".encode("ascii"))
        out_headers.append(b"Connection: close\r\n\r\n")
        up_writer.write(b"".join(out_headers))
        await up_writer.drain()

        c2u = asyncio.create_task(_pipe(client_reader, up_writer, MAX_TUNNEL_BYTES, IDLE_TIMEOUT))
        u2c = asyncio.create_task(_pipe(up_reader, client_writer, MAX_TUNNEL_BYTES, IDLE_TIMEOUT))
        try:
            done, _ = await asyncio.wait({c2u, u2c}, return_when=asyncio.FIRST_COMPLETED)
            if u2c in done:
                if not c2u.done():
                    c2u.cancel()
                    await asyncio.gather(c2u, return_exceptions=True)
            else:
                await u2c
        finally:
            for t in (c2u, u2c):
                if not t.done():
                    t.cancel()
            await asyncio.gather(c2u, u2c, return_exceptions=True)
    finally:
        up_writer.close()
        with suppress(Exception):
            await up_writer.wait_closed()


async def handle_proxy_client(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    validator: ValidatorFn = _default_validator,
) -> None:
    try:
        header_blob = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=CONNECT_TIMEOUT)
        if len(header_blob) > MAX_HEADER_BYTES:
            await _send_error(writer, 431, "Request Header Fields Too Large")
            return
        lines = header_blob[:-4].split(b"\r\n")
        if not lines:
            await _send_error(writer, 400, "Bad Request")
            return
        req_parts = lines[0].decode("latin-1").split()
        if len(req_parts) != 3:
            await _send_error(writer, 400, "Bad Request")
            return
        method, target, version = req_parts
        if method.upper() == "CONNECT":
            await _handle_connect(target, reader, writer, validator)
        elif target.startswith(("http://", "https://")):
            await _handle_http_forward(
                method.upper(), target, version, lines[1:], reader, writer, validator
            )
        else:
            await _send_error(writer, 400, "Bad Request")
    except (TimeoutError, asyncio.IncompleteReadError, asyncio.LimitOverrunError):
        pass
    except Exception:
        logger.debug("Proxy client handler closed with exception", exc_info=True)
    finally:
        writer.close()
        with suppress(Exception):
            await writer.wait_closed()


async def start_egress_proxy(
    host: str = PROXY_HOST,
    port: int = PROXY_PORT,
    validator: ValidatorFn = _default_validator,
) -> asyncio.Server:
    """Start SSRF-enforcing pinned-IP proxy server (used in Docker and adversarial tests)."""

    async def _cb(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
        await handle_proxy_client(r, w, validator=validator)

    server = await asyncio.start_server(_cb, host=host, port=port, limit=MAX_HEADER_BYTES)
    return server


async def _main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    server = await start_egress_proxy(PROXY_HOST, PROXY_PORT)
    logger.info("PhishGuard SSRF-Enforcing Egress Proxy listening on %s:%d", PROXY_HOST, PROXY_PORT)
    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    asyncio.run(_main())
