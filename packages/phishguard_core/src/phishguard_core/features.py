"""Layer A offline lexical, structural, statistical, and brand feature extraction (<2 ms)."""

from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import dataclass

from phishguard_core.brands import BrandMatchResult, detect_brand_impersonation
from phishguard_core.canonicalize import CanonicalURL, canonicalize_url
from phishguard_core.constants import (
    COMMON_TLD_TOKENS,
    EXECUTABLE_OR_ARCHIVE_EXTS,
    FREE_HOSTING_DOMAINS,
    HIGH_ABUSE_TLDS,
    KNOWN_SHORTENERS,
    SHARED_HOSTING_HOSTS,
    SUSPICIOUS_KEYWORDS,
    WEB_SCRIPT_EXTS,
)

_VOWELS = frozenset("aeiou")
_HEX_TOKEN_RE = re.compile(r"[0-9a-fA-F]{16,}")
_BASE64_TOKEN_RE = re.compile(r"[A-Za-z0-9+/=_-]{24,}")
_WORD_SPLIT_RE = re.compile(r"[^a-zA-Z0-9]+")
_EMAIL_IN_URL_RE = re.compile(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}")


def shannon_entropy(text: str) -> float:
    """Compute Shannon entropy (bits/char) of text."""
    n = len(text)
    if n <= 1:
        return 0.0
    counts = Counter(text)
    inv_n = 1.0 / n
    return -sum((c * inv_n) * math.log2(c * inv_n) for c in counts.values())


def _max_run_length(text: str, predicate_type: str) -> int:
    max_run = 0
    cur = 0
    for ch in text:
        if predicate_type == "digit":
            ok = ch.isdigit()
        else:
            ok = ch.isalpha() and ch.lower() not in _VOWELS
        if ok:
            cur += 1
            if cur > max_run:
                max_run = cur
        else:
            cur = 0
    return max_run


def _char_ratios(text: str) -> tuple[float, float, float, float]:
    """Return (digit_ratio, alpha_ratio, vowel_ratio, special_ratio)."""
    n = len(text)
    if n == 0:
        return 0.0, 0.0, 0.0, 0.0
    digits = sum(1 for c in text if c.isdigit())
    alphas = sum(1 for c in text if c.isalpha())
    vowels = sum(1 for c in text if c.lower() in _VOWELS)
    specials = n - digits - alphas
    return digits / n, alphas / n, vowels / max(alphas, 1), specials / n


def _extract_extension(path: str) -> str:
    last_seg = path.rstrip("/").rsplit("/", 1)[-1]
    if "." in last_seg and not last_seg.startswith("."):
        ext = "." + last_seg.rsplit(".", 1)[-1].lower()
        if 2 <= len(ext) <= 8 and ext[1:].isalnum():
            return ext
    return ""


# Ordered list of numeric Layer A features (guaranteed train/serve parity)
# NOTE: Deliberately excludes raw_had_scheme and avoids relying on HTTP-only bias!
NUMERIC_FEATURE_NAMES: tuple[str, ...] = (
    # Lengths & structural ratios
    "url_len",
    "host_len",
    "subdomain_len",
    "domain_len",
    "suffix_len",
    "path_len",
    "query_len",
    "fragment_len",
    "subdomain_to_host_ratio",
    "domain_to_host_ratio",
    "path_to_url_ratio",
    "query_to_url_ratio",
    "host_to_url_ratio",
    # Depth & counts
    "subdomain_count",
    "path_depth",
    "query_param_count",
    "dot_count_url",
    "dot_count_host",
    "hyphen_count_host",
    "hyphen_count_domain",
    "hyphen_count_path",
    "underscore_count_url",
    "slash_count_path",
    "percent_count_url",
    "at_count_url",
    "question_count_url",
    "equal_count_url",
    "ampersand_count_url",
    "tilde_count_url",
    "semicolon_count_url",
    # Character distribution & randomness
    "entropy_host",
    "entropy_subdomain",
    "entropy_domain",
    "entropy_path",
    "entropy_query",
    "digit_ratio_host",
    "digit_ratio_domain",
    "digit_ratio_path",
    "vowel_ratio_domain",
    "special_ratio_url",
    "uppercase_ratio_path",
    "max_digit_run_host",
    "max_digit_run_path",
    "max_consonant_run_domain",
    "max_token_len_host",
    "max_token_len_path",
    "avg_token_len_host",
    "has_long_hex_token",
    "has_long_base64_token",
    # Protocol, port, IP & obfuscation indicators
    "has_nonstandard_port",
    "has_userinfo",
    "is_ip",
    "is_ipv6",
    "is_obfuscated_ip",
    "is_punycode",
    "has_non_ascii_host",
    "has_mixed_scripts",
    "has_double_slash_in_path",
    "has_http_token_in_path_or_query",
    "has_www_in_wrong_position",
    "has_email_in_url",
    # Domain category & exact-match indicators (NO t.co substring bug!)
    "is_shortener",
    "is_free_hosting",
    "is_high_abuse_tld",
    "tld_in_subdomain",
    "tld_in_path",
    "suspicious_keyword_count_host",
    "suspicious_keyword_count_path",
    "has_executable_ext",
    "has_web_script_ext",
    "has_double_extension",
    # Brand impersonation & typosquatting
    "brand_in_subdomain",
    "brand_in_path",
    "brand_in_domain_token",
    "brand_typosquat",
    "brand_min_typosquat_dist",
)

CATEGORICAL_FEATURE_NAMES: tuple[str, ...] = ("tld_suffix", "path_extension")


@dataclass(frozen=True, slots=True)
class ExtractedLayerA:
    canonical: CanonicalURL
    numeric: dict[str, float]
    categorical: dict[str, str]
    brand_match: BrandMatchResult


def extract_layer_a(raw_url: str, *, parsed: CanonicalURL | None = None) -> ExtractedLayerA:
    """Extract all Layer A lexical/structural/brand features offline in <2 ms."""
    c = parsed if parsed is not None else canonicalize_url(raw_url)

    # Use scheme-stripped canonical body (host + path + query) so missing scheme never leaks
    host = c.hostname_ascii
    path = c.path
    path_raw = c.path_raw
    query = c.query
    url_body = f"{host}{path_raw}" + (f"?{query}" if query else "")

    url_len = len(url_body)
    host_len = len(host)
    sub_len = len(c.subdomain)
    dom_len = len(c.domain)
    suf_len = len(c.suffix)
    path_len = len(path_raw)
    query_len = len(query)
    frag_len = len(c.fragment)

    sub_parts = [p for p in c.subdomain.split(".") if p]
    path_segs = [s for s in path.split("/") if s]
    query_params = [p for p in query.split("&") if p] if query else []

    host_tokens = [t for t in _WORD_SPLIT_RE.split(host) if t]
    path_tokens = [t for t in _WORD_SPLIT_RE.split(path) if t]
    sub_tokens_lower = {t.lower() for t in _WORD_SPLIT_RE.split(c.subdomain) if t}
    dom_tokens_lower = {t.lower() for t in _WORD_SPLIT_RE.split(c.domain) if t}
    path_query_lower = f"{path} {query}".lower()
    path_tokens_lower = [t.lower() for t in _WORD_SPLIT_RE.split(path_query_lower) if t]

    digit_ratio_host, _, _, _ = _char_ratios(host)
    digit_ratio_dom, _, vowel_ratio_dom, _ = _char_ratios(c.domain)
    digit_ratio_path, _, _, _ = _char_ratios(path_raw)
    _, _, _, special_ratio_url = _char_ratios(url_body)
    uppercase_path = sum(1 for ch in path_raw if ch.isupper())
    uppercase_ratio_path = uppercase_path / max(path_len, 1)

    ext = _extract_extension(path)
    last_seg = path.rstrip("/").rsplit("/", 1)[-1].lower()
    dot_parts_seg = last_seg.split(".")
    has_double_ext = (
        len(dot_parts_seg) >= 3
        and ("." + dot_parts_seg[-1]) in (EXECUTABLE_OR_ARCHIVE_EXTS | WEB_SCRIPT_EXTS)
        and len(dot_parts_seg[-2]) in range(2, 6)
    )

    # Exact-match shortener & free hosting (eliminates the t.co -> microsoft.com bug!)
    reg_dom = c.registered_domain.lower()
    is_shortener = 1.0 if reg_dom in KNOWN_SHORTENERS else 0.0
    has_non_www_sub = bool(c.subdomain) and c.subdomain.lower() != "www"
    is_free_hosting = (
        1.0
        if (
            (reg_dom in FREE_HOSTING_DOMAINS and has_non_www_sub)
            or host in SHARED_HOSTING_HOSTS
            or reg_dom
            in {"forms.gle", "godaddysites.com", "000webhostapp.com", "trycloudflare.com"}
        )
        else 0.0
    )

    tld_lower = c.suffix.lower()
    primary_tld = tld_lower.rsplit(".", 1)[-1] if tld_lower else ""
    is_high_abuse_tld = 1.0 if primary_tld in HIGH_ABUSE_TLDS else 0.0

    tld_in_sub = 1.0 if any(tok in COMMON_TLD_TOKENS for tok in sub_tokens_lower) else 0.0
    tld_in_path = 1.0 if any(tok in COMMON_TLD_TOKENS for tok in path_tokens_lower[:6]) else 0.0

    kw_host = sum(1 for kw in SUSPICIOUS_KEYWORDS if kw in host)
    kw_path = sum(1 for kw in SUSPICIOUS_KEYWORDS if kw in path_query_lower)

    # www in wrong position (e.g. www-paypal.com or login.www.domain.com)
    has_www_wrong = 0.0
    if ("www" in host and not host.startswith("www.")) or (
        host.startswith("www.") and "www" in host[4:]
    ):
        has_www_wrong = 1.0

    # Brand impersonation & typosquatting (uses Unicode decoded host!)
    ext_unicode_dom = c.domain
    if c.has_non_ascii_host and c.hostname_unicode:
        # Extract corresponding domain label in Unicode for homoglyph detection
        u_parts = c.hostname_unicode.split(".")
        suf_parts_n = len(c.suffix.split(".")) if c.suffix else 0
        if len(u_parts) > suf_parts_n:
            ext_unicode_dom = u_parts[-(suf_parts_n + 1)]

    brand = detect_brand_impersonation(
        registered_domain=reg_dom,
        domain_label=ext_unicode_dom,
        subdomain=c.subdomain,
        path=path,
    )

    nonstandard_port = 1.0 if (c.port is not None and c.port not in (80, 443)) else 0.0

    numeric: dict[str, float] = {
        "url_len": float(url_len),
        "host_len": float(host_len),
        "subdomain_len": float(sub_len),
        "domain_len": float(dom_len),
        "suffix_len": float(suf_len),
        "path_len": float(path_len),
        "query_len": float(query_len),
        "fragment_len": float(frag_len),
        "subdomain_to_host_ratio": sub_len / max(host_len, 1),
        "domain_to_host_ratio": dom_len / max(host_len, 1),
        "path_to_url_ratio": path_len / max(url_len, 1),
        "query_to_url_ratio": query_len / max(url_len, 1),
        "host_to_url_ratio": host_len / max(url_len, 1),
        "subdomain_count": float(len(sub_parts)),
        "path_depth": float(len(path_segs)),
        "query_param_count": float(len(query_params)),
        "dot_count_url": float(url_body.count(".")),
        "dot_count_host": float(host.count(".")),
        "hyphen_count_host": float(host.count("-")),
        "hyphen_count_domain": float(c.domain.count("-")),
        "hyphen_count_path": float(path_raw.count("-")),
        "underscore_count_url": float(url_body.count("_")),
        "slash_count_path": float(path_raw.count("/")),
        "percent_count_url": float(url_body.count("%")),
        "at_count_url": float(url_body.count("@") + (1 if c.has_userinfo else 0)),
        "question_count_url": float(url_body.count("?")),
        "equal_count_url": float(url_body.count("=")),
        "ampersand_count_url": float(url_body.count("&")),
        "tilde_count_url": float(url_body.count("~")),
        "semicolon_count_url": float(url_body.count(";")),
        "entropy_host": shannon_entropy(host),
        "entropy_subdomain": shannon_entropy(c.subdomain),
        "entropy_domain": shannon_entropy(c.domain),
        "entropy_path": shannon_entropy(path_raw),
        "entropy_query": shannon_entropy(query),
        "digit_ratio_host": digit_ratio_host,
        "digit_ratio_domain": digit_ratio_dom,
        "digit_ratio_path": digit_ratio_path,
        "vowel_ratio_domain": vowel_ratio_dom,
        "special_ratio_url": special_ratio_url,
        "uppercase_ratio_path": uppercase_ratio_path,
        "max_digit_run_host": float(_max_run_length(host, "digit")),
        "max_digit_run_path": float(_max_run_length(path_raw, "digit")),
        "max_consonant_run_domain": float(_max_run_length(c.domain, "consonant")),
        "max_token_len_host": float(max((len(t) for t in host_tokens), default=0)),
        "max_token_len_path": float(max((len(t) for t in path_tokens), default=0)),
        "avg_token_len_host": sum(len(t) for t in host_tokens) / max(len(host_tokens), 1),
        "has_long_hex_token": 1.0 if _HEX_TOKEN_RE.search(url_body) else 0.0,
        "has_long_base64_token": 1.0 if _BASE64_TOKEN_RE.search(path_raw + query) else 0.0,
        "has_nonstandard_port": nonstandard_port,
        "has_userinfo": 1.0 if c.has_userinfo else 0.0,
        "is_ip": 1.0 if c.is_ip else 0.0,
        "is_ipv6": 1.0 if c.is_ipv6 else 0.0,
        "is_obfuscated_ip": 1.0 if c.is_obfuscated_ip else 0.0,
        "is_punycode": 1.0 if c.is_punycode else 0.0,
        "has_non_ascii_host": 1.0 if c.has_non_ascii_host else 0.0,
        "has_mixed_scripts": 1.0 if c.has_mixed_scripts else 0.0,
        "has_double_slash_in_path": 1.0 if "//" in path_raw else 0.0,
        "has_http_token_in_path_or_query": 1.0 if ("http" in path_query_lower) else 0.0,
        "has_www_in_wrong_position": has_www_wrong,
        "has_email_in_url": 1.0 if _EMAIL_IN_URL_RE.search(url_body) else 0.0,
        "is_shortener": is_shortener,
        "is_free_hosting": is_free_hosting,
        "is_high_abuse_tld": is_high_abuse_tld,
        "tld_in_subdomain": tld_in_sub,
        "tld_in_path": tld_in_path,
        "suspicious_keyword_count_host": float(kw_host),
        "suspicious_keyword_count_path": float(kw_path),
        "has_executable_ext": 1.0 if ext in EXECUTABLE_OR_ARCHIVE_EXTS else 0.0,
        "has_web_script_ext": 1.0 if ext in WEB_SCRIPT_EXTS else 0.0,
        "has_double_extension": 1.0 if has_double_ext else 0.0,
        "brand_in_subdomain": 1.0 if brand.impersonation_in_subdomain else 0.0,
        "brand_in_path": 1.0 if brand.impersonation_in_path else 0.0,
        "brand_in_domain_token": 1.0 if brand.impersonation_in_domain_token else 0.0,
        "brand_typosquat": 1.0 if brand.typosquat_detected else 0.0,
        "brand_min_typosquat_dist": float(brand.min_typosquat_distance),
    }

    categorical: dict[str, str] = {
        "tld_suffix": tld_lower if tld_lower else "__none__",
        "path_extension": ext if ext else "__none__",
    }
    _ = dom_tokens_lower  # reserved for future expansion

    return ExtractedLayerA(
        canonical=c,
        numeric=numeric,
        categorical=categorical,
        brand_match=brand,
    )


def features_to_vector(extracted: ExtractedLayerA) -> list[float]:
    """Return numeric features strictly ordered by NUMERIC_FEATURE_NAMES."""
    return [extracted.numeric[name] for name in NUMERIC_FEATURE_NAMES]
