"""RFC 3986 URL canonicalization, IDNA/Punycode decoding, and safe defanging."""

from __future__ import annotations

import ipaddress
import re
import unicodedata
from dataclasses import dataclass
from urllib.parse import unquote, urlsplit

import idna
import tldextract

# Strictly offline Public Suffix List extractor (zero network requests)
_TLD_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)

_SCHEME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*://")
_OBFUSCATED_IPV4_RE = re.compile(
    r"^(?:0x[0-9a-fA-F]+|0[0-7]+|\d+)(?:\.(?:0x[0-9a-fA-F]+|0[0-7]+|\d+)){0,3}$"
)


@dataclass(frozen=True, slots=True)
class CanonicalURL:
    raw_url: str
    canonical_url: str
    defanged_url: str
    scheme: str
    had_explicit_scheme: bool
    has_userinfo: bool
    hostname_ascii: str
    hostname_unicode: str
    port: int | None
    subdomain: str
    domain: str
    suffix: str
    registered_domain: str
    path: str
    path_raw: str
    query: str
    fragment: str
    is_ip: bool
    is_ipv6: bool
    is_obfuscated_ip: bool
    is_punycode: bool
    has_non_ascii_host: bool
    has_mixed_scripts: bool


def _parse_c_int(part: str) -> int:
    low = part.lower()
    if low.startswith("0x"):
        return int(low, 16)
    if len(low) > 1 and low.startswith("0"):
        return int(low, 8)
    return int(low, 10)


def _parse_obfuscated_ipv4(host: str) -> tuple[bool, bool]:
    """Return (is_ip, is_obfuscated_ip) for standard and hex/C-octal/integer IPv4 forms."""
    if not host:
        return False, False
    try:
        ipaddress.IPv4Address(host)
        return True, False
    except ValueError:
        pass
    if not _OBFUSCATED_IPV4_RE.match(host):
        return False, False
    parts = host.split(".")
    try:
        vals = [_parse_c_int(p) for p in parts]
    except ValueError:
        return False, False
    if len(vals) == 1 and 0 <= vals[0] <= 0xFFFFFFFF:
        return True, True
    if len(vals) == 2 and 0 <= vals[0] <= 0xFF and 0 <= vals[1] <= 0xFFFFFF:
        return True, True
    if len(vals) == 3 and 0 <= vals[0] <= 0xFF and 0 <= vals[1] <= 0xFF and 0 <= vals[2] <= 0xFFFF:
        return True, True
    if len(vals) == 4 and all(0 <= v <= 0xFF for v in vals):
        # e.g. 0177.0.0.1 or 0x7f.0.0.1
        return True, True
    return False, False


def _detect_mixed_scripts(text: str) -> bool:
    """Detect mixed Unicode writing scripts (e.g. Latin + Cyrillic) typical of IDN homograph attacks."""
    scripts: set[str] = set()
    for ch in text:
        if not ch.isalpha():
            continue
        name = unicodedata.name(ch, "")
        if "LATIN" in name:
            scripts.add("LATIN")
        elif "CYRILLIC" in name:
            scripts.add("CYRILLIC")
        elif "GREEK" in name:
            scripts.add("GREEK")
        elif "HEBREW" in name:
            scripts.add("HEBREW")
        elif "ARABIC" in name:
            scripts.add("ARABIC")
        elif "CJK" in name or "HIRAGANA" in name or "KATAKANA" in name:
            scripts.add("CJK")
        if len(scripts) > 1:
            return True
    return False


def defang_url(url: str) -> str:
    """Convert URL into non-clickable defanged representation (hxxp[s]:// and [.])."""
    out = re.sub(r"^https://", "hxxps://", url, flags=re.IGNORECASE)
    out = re.sub(r"^http://", "hxxp://", out, flags=re.IGNORECASE)
    # Defang dots in authority only or full string safely
    parts = out.split("/", 3)
    if len(parts) >= 3 and parts[0].lower() in ("hxxp:", "hxxps:"):
        parts[2] = parts[2].replace(".", "[.]")
        return "/".join(parts)
    return out.replace(".", "[.]")


def canonicalize_url(raw_url: str, default_scheme: str = "https") -> CanonicalURL:
    """Parse and canonicalize any raw URL string safely (never returns empty netloc for bare domains)."""
    cleaned = raw_url.strip().replace("\r", "").replace("\n", "").replace("\t", "")
    # Normalize leading backslashes or stray whitespace
    cleaned = cleaned.replace("\\", "/")

    had_scheme = bool(_SCHEME_RE.match(cleaned))
    if not had_scheme:
        if cleaned.startswith("//"):
            to_parse = f"{default_scheme}:{cleaned}"
        else:
            to_parse = f"{default_scheme}://{cleaned}"
    else:
        to_parse = cleaned

    parsed = urlsplit(to_parse)
    scheme = (parsed.scheme or default_scheme).lower()
    netloc = parsed.netloc
    has_userinfo = "@" in netloc
    host_port = netloc.rsplit("@", 1)[-1] if has_userinfo else netloc

    # Extract hostname & port safely (supporting IPv6 literals like [::1]:8080)
    port: int | None = None
    hostname_raw = ""
    is_ipv6 = False
    if host_port.startswith("["):
        end_bracket = host_port.find("]")
        if end_bracket != -1:
            hostname_raw = host_port[1:end_bracket]
            rest = host_port[end_bracket + 1 :]
            if rest.startswith(":") and rest[1:].isdigit():
                port = int(rest[1:])
        else:
            hostname_raw = host_port.strip("[]")
    else:
        if ":" in host_port:
            h_part, p_part = host_port.rsplit(":", 1)
            if p_part.isdigit():
                hostname_raw = h_part
                port = int(p_part)
            else:
                hostname_raw = host_port
        else:
            hostname_raw = host_port

    hostname_raw = hostname_raw.strip().rstrip(".").lower()

    # Check IPv6 / IPv4 / obfuscated IP
    is_ip = False
    is_obfuscated_ip = False
    try:
        ip_obj = ipaddress.ip_address(hostname_raw)
        is_ip = True
        is_ipv6 = isinstance(ip_obj, ipaddress.IPv6Address)
    except ValueError:
        is_ip, is_obfuscated_ip = _parse_obfuscated_ipv4(hostname_raw)

    # IDNA / Punycode handling
    is_punycode = "xn--" in hostname_raw
    has_non_ascii_host = any(ord(c) > 127 for c in hostname_raw)
    hostname_ascii = hostname_raw
    hostname_unicode = hostname_raw

    if not is_ip and hostname_raw:
        if has_non_ascii_host:
            try:
                hostname_ascii = idna.encode(hostname_raw, uts46=True).decode("ascii")
                is_punycode = is_punycode or ("xn--" in hostname_ascii)
            except idna.IDNAError:
                hostname_ascii = hostname_raw.encode("ascii", errors="ignore").decode("ascii")
            hostname_unicode = hostname_raw
        elif is_punycode:
            try:
                hostname_unicode = idna.decode(hostname_raw)
                has_non_ascii_host = any(ord(c) > 127 for c in hostname_unicode)
            except idna.IDNAError:
                hostname_unicode = hostname_raw

    has_mixed_scripts = _detect_mixed_scripts(hostname_unicode)

    # Offline PSL extraction
    if is_ip or not hostname_ascii:
        subdomain = ""
        domain = hostname_ascii
        suffix = ""
        registered_domain = hostname_ascii
    else:
        ext = _TLD_EXTRACTOR(hostname_ascii)
        subdomain = ext.subdomain
        domain = ext.domain
        suffix = ext.suffix
        registered_domain = ext.top_domain_under_public_suffix or (
            f"{domain}.{suffix}" if domain and suffix else hostname_ascii
        )

    # Preserve case in raw path for obfuscation signals; normalize default port
    path_raw = parsed.path or "/"
    path_decoded = unquote(path_raw)
    query = parsed.query or ""
    fragment = parsed.fragment or ""

    default_port = (scheme == "http" and port == 80) or (scheme == "https" and port == 443)
    host_display = f"[{hostname_ascii}]" if is_ipv6 else hostname_ascii
    port_suffix = "" if (port is None or default_port) else f":{port}"
    canonical_url = f"{scheme}://{host_display}{port_suffix}{path_raw}"
    if query:
        canonical_url = f"{canonical_url}?{query}"

    return CanonicalURL(
        raw_url=raw_url,
        canonical_url=canonical_url,
        defanged_url=defang_url(canonical_url),
        scheme=scheme,
        had_explicit_scheme=had_scheme,
        has_userinfo=has_userinfo,
        hostname_ascii=hostname_ascii,
        hostname_unicode=hostname_unicode,
        port=port,
        subdomain=subdomain,
        domain=domain,
        suffix=suffix,
        registered_domain=registered_domain,
        path=path_decoded,
        path_raw=path_raw,
        query=query,
        fragment=fragment,
        is_ip=is_ip,
        is_ipv6=is_ipv6,
        is_obfuscated_ip=is_obfuscated_ip,
        is_punycode=is_punycode,
        has_non_ascii_host=has_non_ascii_host,
        has_mixed_scripts=has_mixed_scripts,
    )
