"""SSRF and DNS Rebinding defense-in-depth guard for all outbound network calls."""

from __future__ import annotations

import asyncio
import ipaddress
import socket
from dataclasses import dataclass
from urllib.parse import urlsplit

ALLOWED_SCHEMES: frozenset[str] = frozenset({"http", "https"})
ALLOWED_EGRESS_PORTS: frozenset[int] = frozenset({80, 443})
MAX_URL_LENGTH: int = 2048
MAX_REDIRECT_HOPS: int = 5

# Explicitly blocked IPv4 and IPv6 ranges (in addition to ipaddress .is_global check)
_BLOCKED_V4_NETS: tuple[ipaddress.IPv4Network, ...] = (
    ipaddress.IPv4Network("0.0.0.0/8"),  # Unspecified / "this network"
    ipaddress.IPv4Network("10.0.0.0/8"),  # RFC1918 private
    ipaddress.IPv4Network("100.64.0.0/10"),  # CGNAT (RFC6598)
    ipaddress.IPv4Network("127.0.0.0/8"),  # Loopback
    ipaddress.IPv4Network("169.254.0.0/16"),  # Link-local & cloud metadata (169.254.169.254)
    ipaddress.IPv4Network("172.16.0.0/12"),  # RFC1918 private
    ipaddress.IPv4Network("192.0.0.0/24"),  # IETF protocol assignments
    ipaddress.IPv4Network("192.0.2.0/24"),  # TEST-NET-1
    ipaddress.IPv4Network("192.168.0.0/16"),  # RFC1918 private
    ipaddress.IPv4Network("198.18.0.0/15"),  # Benchmarking
    ipaddress.IPv4Network("198.51.100.0/24"),  # TEST-NET-2
    ipaddress.IPv4Network("203.0.113.0/24"),  # TEST-NET-3
    ipaddress.IPv4Network("224.0.0.0/4"),  # Multicast
    ipaddress.IPv4Network("240.0.0.0/4"),  # Reserved + broadcast
)

_BLOCKED_V6_NETS: tuple[ipaddress.IPv6Network, ...] = (
    ipaddress.IPv6Network("::/128"),  # Unspecified
    ipaddress.IPv6Network("::1/128"),  # Loopback
    ipaddress.IPv6Network("fc00::/7"),  # Unique local address (ULA)
    ipaddress.IPv6Network("fe80::/10"),  # Link-local
    ipaddress.IPv6Network("ff00::/8"),  # Multicast
    ipaddress.IPv6Network("2001:db8::/32"),  # Documentation
    ipaddress.IPv6Network("100::/64"),  # Discard-Only
    ipaddress.IPv6Network("::ffff:0:0/96"),  # IPv4-mapped (checked via unpacked IPv4 too)
)

_BLOCKED_HOSTNAMES: frozenset[str] = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "ip6-localhost",
        "ip6-loopback",
        "metadata.google.internal",
        "metadata",
        "instance-data",
        "postgres",
        "redis",
        "sandbox",
        "api",
        "worker",
        "nginx",
        "web",
    }
)


class SSRFBlockedError(ValueError):
    """Raised when a URL or resolved IP fails SSRF / DNS Rebinding validation."""

    def __init__(self, message: str, reason: str = "ssrf_blocked") -> None:
        super().__init__(message)
        self.reason = reason


@dataclass(frozen=True, slots=True)
class ValidatedTarget:
    url: str
    scheme: str
    hostname: str
    port: int
    pinned_ip: str
    resolved_ips: tuple[str, ...]


def is_ip_public(ip_str: str) -> bool:
    """Return True strictly if ip_str is a publicly routable unicast global IP."""
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return False

    # Unwrap IPv4-mapped IPv6 addresses (e.g. ::ffff:127.0.0.1 or ::ffff:169.254.169.254)
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped

    if (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
        or not ip.is_global
    ):
        return False

    if isinstance(ip, ipaddress.IPv4Address):
        return not any(ip in net for net in _BLOCKED_V4_NETS)

    return not any(ip in net for net in _BLOCKED_V6_NETS)


def _parse_c_ipv4_part(part: str) -> int:
    """Parse C-style inet_aton integer part (hex 0x.., octal 0.., or decimal)."""
    if not part:
        raise ValueError("empty part")
    low = part.lower()
    if low.startswith("0x"):
        return int(low, 16)
    if len(low) > 1 and low.startswith("0"):
        return int(low, 8)
    return int(low, 10)


def _decode_obfuscated_ip(hostname: str) -> str | None:
    """Detect integer / hex / C-octal IPv4 encodings (e.g. 2130706433, 0x7f000001, 0177.0.0.1)."""
    if not hostname:
        return None
    try:
        return str(ipaddress.ip_address(hostname))
    except ValueError:
        pass

    parts = hostname.split(".")
    if 1 <= len(parts) <= 4:
        try:
            vals = [_parse_c_ipv4_part(p) for p in parts]
        except ValueError:
            return None
        if len(vals) == 1 and 0 <= vals[0] <= 0xFFFFFFFF:
            return str(ipaddress.IPv4Address(vals[0]))
        if len(vals) == 2 and 0 <= vals[0] <= 0xFF and 0 <= vals[1] <= 0xFFFFFF:
            return str(ipaddress.IPv4Address((vals[0] << 24) | vals[1]))
        if (
            len(vals) == 3
            and 0 <= vals[0] <= 0xFF
            and 0 <= vals[1] <= 0xFF
            and 0 <= vals[2] <= 0xFFFF
        ):
            return str(ipaddress.IPv4Address((vals[0] << 24) | (vals[1] << 16) | vals[2]))
        if len(vals) == 4 and all(0 <= v <= 0xFF for v in vals):
            return str(
                ipaddress.IPv4Address((vals[0] << 24) | (vals[1] << 16) | (vals[2] << 8) | vals[3])
            )
    return None


def validate_url_syntax(
    url: str, *, allowed_ports: frozenset[int] | None = None
) -> tuple[str, str, int]:
    """Validate URL scheme, length, hostname syntax, port policy, and literal/obfuscated IPs before DNS."""
    if not url or len(url) > MAX_URL_LENGTH:
        raise SSRFBlockedError(
            f"URL exceeds max length ({MAX_URL_LENGTH}) or is empty", "invalid_length"
        )

    if any(ch in url for ch in ("\r", "\n", "\x00")):
        raise SSRFBlockedError("URL contains forbidden control characters", "control_chars")

    parsed = urlsplit(url.strip())
    scheme = parsed.scheme.lower()
    if scheme not in ALLOWED_SCHEMES:
        raise SSRFBlockedError(f"Disallowed URL scheme: {scheme!r}", "disallowed_scheme")

    if not parsed.hostname:
        raise SSRFBlockedError("URL missing hostname", "missing_hostname")

    hostname = parsed.hostname.strip().rstrip(".").lower()
    if not hostname:
        raise SSRFBlockedError("Empty hostname", "missing_hostname")

    if hostname in _BLOCKED_HOSTNAMES or hostname.endswith((".local", ".internal", ".localhost")):
        raise SSRFBlockedError(f"Blocked internal hostname: {hostname}", "internal_hostname")

    try:
        port = parsed.port or (443 if scheme == "https" else 80)
    except ValueError as exc:
        raise SSRFBlockedError("Invalid URL port", "invalid_port") from exc

    if not (1 <= port <= 65535):
        raise SSRFBlockedError(f"Invalid port: {port}", "invalid_port")

    if allowed_ports is not None and port not in allowed_ports:
        raise SSRFBlockedError(f"Disallowed destination port: {port}", "disallowed_port")

    # Check literal or obfuscated IP directly before DNS
    decoded_ip = _decode_obfuscated_ip(hostname)
    if decoded_ip is not None and not is_ip_public(decoded_ip):
        raise SSRFBlockedError(f"Blocked non-public IP literal: {decoded_ip}", "private_ip_literal")

    return scheme, hostname, port


def validate_resolved_ips(hostname: str, ips: list[str]) -> tuple[str, ...]:
    """Verify EVERY resolved IP is public (anti-DNS-rebinding & dual-homed internal bypass)."""
    if not ips:
        raise SSRFBlockedError(f"No IP addresses resolved for {hostname}", "dns_no_records")
    unique_ips = tuple(dict.fromkeys(ips))
    for ip_str in unique_ips:
        if not is_ip_public(ip_str):
            raise SSRFBlockedError(
                f"Hostname {hostname} resolved to non-public IP {ip_str}",
                "private_resolved_ip",
            )
    return unique_ips


def validate_url_sync(url: str, *, allowed_ports: frozenset[int] | None = None) -> ValidatedTarget:
    """Synchronously validate URL syntax, resolve DNS, and pin a verified public IP."""
    scheme, hostname, port = validate_url_syntax(url, allowed_ports=allowed_ports)
    decoded_ip = _decode_obfuscated_ip(hostname)
    if decoded_ip is not None:
        validated = validate_resolved_ips(hostname, [decoded_ip])
        return ValidatedTarget(
            url=url,
            scheme=scheme,
            hostname=hostname,
            port=port,
            pinned_ip=validated[0],
            resolved_ips=validated,
        )

    try:
        infos = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise SSRFBlockedError(f"DNS resolution failed for {hostname}: {exc}", "dns_error") from exc

    ips = [str(info[4][0]) for info in infos if info[4]]
    validated = validate_resolved_ips(hostname, ips)
    return ValidatedTarget(
        url=url,
        scheme=scheme,
        hostname=hostname,
        port=port,
        pinned_ip=validated[0],
        resolved_ips=validated,
    )


async def validate_url_async(
    url: str,
    timeout: float = 4.0,
    *,
    allowed_ports: frozenset[int] | None = None,
) -> ValidatedTarget:
    """Asynchronously validate URL syntax, resolve BOTH IPv4 and IPv6 in parallel, and pin a verified public IP."""
    scheme, hostname, port = validate_url_syntax(url, allowed_ports=allowed_ports)
    decoded_ip = _decode_obfuscated_ip(hostname)
    if decoded_ip is not None:
        validated = validate_resolved_ips(hostname, [decoded_ip])
        return ValidatedTarget(
            url=url,
            scheme=scheme,
            hostname=hostname,
            port=port,
            pinned_ip=validated[0],
            resolved_ips=validated,
        )

    loop = asyncio.get_running_loop()

    async def _resolve_family(family: socket.AddressFamily) -> list[str]:
        infos = await asyncio.wait_for(
            loop.getaddrinfo(hostname, port, family=family, type=socket.SOCK_STREAM),
            timeout=timeout,
        )
        return [str(info[4][0]) for info in infos if info[4]]

    # Query IPv4 and IPv6 concurrently with identical timeout so dual-homed private AAAA cannot slip through
    res_v4, res_v6 = await asyncio.gather(
        _resolve_family(socket.AF_INET),
        _resolve_family(socket.AF_INET6),
        return_exceptions=True,
    )

    ips: list[str] = []
    last_err: BaseException | None = None
    for res in (res_v4, res_v6):
        if isinstance(res, list):
            ips.extend(res)
        elif isinstance(res, BaseException):
            last_err = res

    if not ips:
        err_msg = (str(last_err) or type(last_err).__name__) if last_err else "unknown"
        raise SSRFBlockedError(
            f"Async DNS resolution failed for {hostname}: {err_msg}", "dns_error"
        ) from (last_err if isinstance(last_err, Exception) else None)

    validated = validate_resolved_ips(hostname, ips)
    return ValidatedTarget(
        url=url,
        scheme=scheme,
        hostname=hostname,
        port=port,
        pinned_ip=validated[0],
        resolved_ips=validated,
    )
