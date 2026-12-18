"""Layer C Live Enrichment: SSRF-guarded DNS, IP-pinned RDAP, IP-pinned TLS, Threat Intel, Sandbox client & shared Redis pool."""

from __future__ import annotations

import asyncio
import contextlib
import csv
import json
import logging
import socket
import ssl
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urljoin, urlsplit

import httpx

from phishguard_core import (
    CanonicalURL,
    DnsEnrichment,
    RdapEnrichment,
    SandboxSummary,
    SSRFBlockedError,
    ThreatIntelEnrichment,
    TlsEnrichment,
    ValidatedTarget,
    validate_url_async,
)
from phishguard_core.constants import SHARED_HOSTING_HOSTS, SHARED_HOSTING_TRANCO_EXCLUDE

logger = logging.getLogger(__name__)

MAX_RDAP_BYTES = 524_288  # 512 KiB strict cap on RDAP responses
MAX_RDAP_REDIRECTS = 3
_RDAP_ALLOWED_PORTS: frozenset[int] = frozenset({443})

# Shared async Redis client pool (avoid per-request connection pool churn/leaks)
_redis_clients: dict[str, Any] = {}


def get_redis_client(redis_url: str) -> Any:
    """Return a shared redis.asyncio client for redis_url (reusing connection pool)."""
    client = _redis_clients.get(redis_url)
    if client is None:
        import redis.asyncio as aioredis

        client = aioredis.from_url(
            redis_url,
            socket_connect_timeout=0.3,
            socket_timeout=0.4,
            max_connections=32,
        )
        _redis_clients[redis_url] = client
    return client


async def close_redis_clients() -> None:
    """Close all shared Redis pools cleanly on app shutdown."""
    for client in list(_redis_clients.values()):
        with contextlib.suppress(Exception):
            await client.aclose()
    _redis_clients.clear()


class LocalThreatIntelStore:
    """Fast in-memory lookup for locally synced Tranco Top 200k + OpenPhish + URLhaus feeds."""

    def __init__(self, feeds_dir: Path) -> None:
        self.tranco_rank: dict[str, int] = {}
        self.openphish_urls: set[str] = set()
        self.openphish_hosts: set[str] = set()
        self.urlhaus_urls: set[str] = set()
        self.urlhaus_hosts: set[str] = set()
        self._load(feeds_dir)

    def _load(self, feeds_dir: Path) -> None:
        tranco_path = feeds_dir / "tranco_top200k.csv"
        if tranco_path.is_file():
            with tranco_path.open(newline="", encoding="utf-8", errors="ignore") as f:
                for row in csv.DictReader(f):
                    rank_s = row.get("rank", "")
                    dom_s = (row.get("domain") or "").strip().lower()
                    if dom_s and rank_s.isdigit():
                        self.tranco_rank[dom_s] = int(rank_s)

        for fname, url_set, host_set in (
            ("openphish.txt", self.openphish_urls, self.openphish_hosts),
            ("urlhaus.txt", self.urlhaus_urls, self.urlhaus_hosts),
        ):
            p = feeds_dir / fname
            if p.is_file():
                for line in p.read_text(encoding="utf-8", errors="ignore").splitlines():
                    u = line.strip()
                    if u:
                        url_set.add(u.lower())
                        parts = u.split("/", 3)
                        if len(parts) >= 3:
                            host_set.add(parts[2].split(":")[0].lower())

    def lookup(self, canonical: CanonicalURL) -> ThreatIntelEnrichment:
        reg = canonical.registered_domain.lower()
        host = canonical.hostname_ascii.lower()
        c_lower = canonical.canonical_url.lower()

        excluded = (reg in SHARED_HOSTING_TRANCO_EXCLUDE) or (host in SHARED_HOSTING_HOSTS)
        rank = None if excluded else self.tranco_rank.get(reg)
        in_op = (c_lower in self.openphish_urls) or (host in self.openphish_hosts and not excluded)
        in_uh = (c_lower in self.urlhaus_urls) or (host in self.urlhaus_hosts and not excluded)
        feeds = []
        if in_op:
            feeds.append("OpenPhish")
        if in_uh:
            feeds.append("URLhaus")
        return ThreatIntelEnrichment(
            tranco_rank=rank,
            tranco_excluded_shared_host=excluded,
            in_openphish=in_op,
            in_urlhaus=in_uh,
            matched_feeds=feeds,
        )


async def enrich_dns(
    target: ValidatedTarget, registered_domain: str, timeout: float = 1.5
) -> DnsEnrichment:
    """Query DNS A/AAAA/MX/NS/SPF/DMARC with strict timeout and explicit failure tracking."""
    result = DnsEnrichment(
        resolved_ips=list(target.resolved_ips),
        has_a=any(":" not in ip for ip in target.resolved_ips),
        has_aaaa=any(":" in ip for ip in target.resolved_ips),
    )
    try:
        import dns.asyncresolver
        import dns.resolver

        resolver = dns.asyncresolver.Resolver()
        resolver.lifetime = timeout
        had_transient_failure = False

        async def _q(name: str, rtype: str) -> list[str]:
            nonlocal had_transient_failure
            try:
                ans = await asyncio.wait_for(resolver.resolve(name, rtype), timeout=timeout)
                if ans.rrset is not None:
                    ttl = int(ans.rrset.ttl)
                    if result.min_ttl is None or ttl < result.min_ttl:
                        result.min_ttl = ttl
                return [r.to_text() for r in ans]
            except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
                return []
            except Exception:
                had_transient_failure = True
                return []

        mx, ns, txt, dmarc = await asyncio.gather(
            _q(registered_domain, "MX"),
            _q(registered_domain, "NS"),
            _q(registered_domain, "TXT"),
            _q(f"_dmarc.{registered_domain}", "TXT"),
        )
        result.has_mx = len(mx) > 0
        result.has_ns = len(ns) > 0
        result.has_spf = any("v=spf1" in t.lower() for t in txt)
        result.has_dmarc = any("v=dmarc1" in t.lower() for t in dmarc)
        if had_transient_failure:
            result.error = "partial_dns_timeout"
    except Exception as exc:
        result.error = f"dns_error:{type(exc).__name__}"
    return result


async def fetch_rdap_json_ssrf_safe(
    initial_url: str,
    timeout: float = 1.8,
    *,
    validator: Callable[[str], Awaitable[ValidatedTarget]] | None = None,
    transport: httpx.AsyncBaseTransport | None = None,
) -> tuple[int, dict[str, Any]]:
    """Fetch RDAP JSON enforcing SSRF validation + IP pinning on EVERY redirect hop and a 512 KB cap."""
    current_url = initial_url
    val_fn = validator or (
        lambda u: validate_url_async(u, timeout=timeout, allowed_ports=_RDAP_ALLOWED_PORTS)
    )

    async with httpx.AsyncClient(
        timeout=timeout, follow_redirects=False, transport=transport
    ) as client:
        for _hop in range(MAX_RDAP_REDIRECTS + 1):
            validated = await val_fn(current_url)
            if validated.scheme != "https":
                raise SSRFBlockedError("RDAP requires HTTPS scheme", "disallowed_scheme")

            parsed = urlsplit(current_url)
            path_q = parsed.path or "/"
            if parsed.query:
                path_q = f"{path_q}?{parsed.query}"

            ip_host = (
                f"[{validated.pinned_ip}]" if ":" in validated.pinned_ip else validated.pinned_ip
            )
            pinned_url = f"https://{ip_host}:{validated.port}{path_q}"
            headers = {
                "Host": validated.hostname,
                "Accept": "application/rdap+json",
            }
            async with client.stream(
                "GET",
                pinned_url,
                headers=headers,
                extensions={"sni_hostname": validated.hostname},
            ) as resp:
                if resp.status_code in (301, 302, 303, 307, 308):
                    loc = resp.headers.get("location", "").strip()
                    if not loc:
                        return resp.status_code, {}
                    current_url = urljoin(current_url, loc)
                    continue
                if resp.status_code != 200:
                    return resp.status_code, {}

                chunks: list[bytes] = []
                total = 0
                async for chunk in resp.aiter_bytes(16_384):
                    total += len(chunk)
                    if total > MAX_RDAP_BYTES:
                        raise ValueError("rdap_response_too_large")
                    chunks.append(chunk)
                data = json.loads(b"".join(chunks).decode("utf-8"))
                return 200, data if isinstance(data, dict) else {}

    raise ValueError("rdap_too_many_redirects")


async def enrich_rdap(registered_domain: str, timeout: float = 1.8) -> RdapEnrichment:
    """Query public RDAP bootstrap (rdap.org) with per-hop SSRF + IP-pinning defense."""
    if not registered_domain or "." not in registered_domain:
        return RdapEnrichment(error="not_a_domain")
    url = f"https://rdap.org/domain/{registered_domain}"
    try:
        status_code, data = await fetch_rdap_json_ssrf_safe(url, timeout=timeout)
        if status_code != 200:
            return RdapEnrichment(error=f"rdap_http_{status_code}")

        created_dt: datetime | None = None
        expires_dt: datetime | None = None
        for ev in data.get("events", []):
            action = str(ev.get("eventAction", "")).lower()
            date_str = str(ev.get("eventDate", ""))
            if not date_str:
                continue
            try:
                dt = datetime.fromisoformat(date_str.replace("Z", "+00:00"))
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=UTC)
            except ValueError:
                continue
            if action == "registration" and created_dt is None:
                created_dt = dt
            elif action == "expiration" and expires_dt is None:
                expires_dt = dt

        registrar: str | None = None
        for ent in data.get("entities", []):
            if "registrar" in [str(r).lower() for r in ent.get("roles", [])]:
                vcard = ent.get("vcardArray", [])
                if isinstance(vcard, list) and len(vcard) >= 2:
                    for item in vcard[1]:
                        if isinstance(item, list) and len(item) >= 4 and item[0] == "fn":
                            registrar = str(item[3])
                            break
                if registrar:
                    break

        now = datetime.now(UTC)
        age_days = max(0, (now - created_dt).days) if created_dt else None
        exp_days = (expires_dt - now).days if expires_dt else None
        return RdapEnrichment(
            domain_age_days=age_days,
            days_until_expiry=exp_days,
            registrar=registrar,
            created_at=created_dt.isoformat() if created_dt else None,
        )
    except SSRFBlockedError as exc:
        return RdapEnrichment(error=f"rdap_ssrf_blocked:{exc.reason}")
    except Exception as exc:
        return RdapEnrichment(error=f"rdap_error:{type(exc).__name__}")


def _tls_handshake_sync(pinned_ip: str, hostname: str, port: int, timeout: float) -> TlsEnrichment:
    """Connect directly to pinned public IP with SNI=hostname (immune to DNS Rebinding)."""
    ctx = ssl.create_default_context()
    family = socket.AF_INET6 if ":" in pinned_ip else socket.AF_INET
    raw_sock = socket.socket(family, socket.SOCK_STREAM)
    raw_sock.settimeout(timeout)
    try:
        raw_sock.connect((pinned_ip, port))
        with ctx.wrap_socket(raw_sock, server_hostname=hostname) as tls_sock:
            cert = tls_sock.getpeercert()
            proto = tls_sock.version()
        if not cert:
            return TlsEnrichment(valid=True, protocol=proto)

        not_before_str = str(cert.get("notBefore", ""))
        not_after_str = str(cert.get("notAfter", ""))
        now = datetime.now(UTC)
        cert_age_days: int | None = None
        exp_days: int | None = None
        if not_before_str:
            nb = datetime.strptime(not_before_str, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=UTC)
            cert_age_days = max(0, (now - nb).days)
        if not_after_str:
            na = datetime.strptime(not_after_str, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=UTC)
            exp_days = (na - now).days

        issuer_parts: list[str] = []
        issuer_raw = cert.get("issuer", ())
        if isinstance(issuer_raw, tuple):
            for rdn in issuer_raw:
                if isinstance(rdn, tuple):
                    for item in rdn:
                        if (
                            isinstance(item, tuple)
                            and len(item) == 2
                            and item[0] in ("organizationName", "commonName")
                        ):
                            issuer_parts.append(str(item[1]))
        san_count = len(cert.get("subjectAltName", ()))
        return TlsEnrichment(
            valid=True,
            cert_age_days=cert_age_days,
            days_until_expiry=exp_days,
            issuer=" / ".join(issuer_parts)[:120] if issuer_parts else None,
            san_count=san_count,
            protocol=proto,
        )
    except ssl.SSLCertVerificationError as exc:
        return TlsEnrichment(valid=False, error=f"cert_invalid: {exc.verify_message}"[:160])
    except Exception as exc:
        return TlsEnrichment(valid=None, error=f"tls_error:{type(exc).__name__}")
    finally:
        with contextlib.suppress(Exception):
            raw_sock.close()


async def enrich_tls(target: ValidatedTarget, timeout: float = 1.8) -> TlsEnrichment:
    if target.scheme != "https" and target.port != 443:
        return TlsEnrichment(valid=None, error="non_https_target")
    return await asyncio.to_thread(
        _tls_handshake_sync, target.pinned_ip, target.hostname, target.port, timeout
    )


async def call_sandbox(
    canonical_url: str,
    sandbox_url: str,
    token: str,
    timeout: float = 9.0,
) -> SandboxSummary:
    """Invoke the isolated Playwright sandbox microservice over the internal bridge."""
    http_timeout = max(timeout, 9.0)
    try:
        async with httpx.AsyncClient(timeout=http_timeout) as client:
            resp = await client.post(
                f"{sandbox_url.rstrip('/')}/analyze",
                json={"url": canonical_url},
                headers={"X-Sandbox-Token": token},
            )
            if resp.status_code != 200:
                return SandboxSummary(executed=False, error=f"sandbox_http_{resp.status_code}")
            return SandboxSummary.model_validate(resp.json())
    except Exception as exc:
        return SandboxSummary(executed=False, error=f"sandbox_unavailable:{type(exc).__name__}")


async def get_cached_or_compute(
    redis_url: str,
    cache_key: str,
    ttl_seconds: int,
    coro_fn: Callable[[], Awaitable[Any]],
) -> dict[str, object]:
    """Read/write JSON enrichment result via shared Redis pool with transparent fallback if Redis is down."""
    try:
        r = get_redis_client(redis_url)
        cached = await r.get(cache_key)
        if cached:
            return dict(json.loads(cached))
        val = await coro_fn()
        payload: dict[str, object] = val.model_dump() if hasattr(val, "model_dump") else dict(val)
        with contextlib.suppress(Exception):
            await r.setex(cache_key, ttl_seconds, json.dumps(payload))
        return payload
    except Exception:
        val = await coro_fn()
        return dict(val.model_dump()) if hasattr(val, "model_dump") else dict(val)


async def validate_for_live_enrichment(
    canonical_url: str,
) -> tuple[ValidatedTarget | None, str | None]:
    """Run mandatory SSRF & DNS Rebinding guard before ANY live network enrichment."""
    try:
        target = await validate_url_async(canonical_url, timeout=4.0)
        return target, None
    except SSRFBlockedError as exc:
        return None, f"{exc.reason}: {exc}"
