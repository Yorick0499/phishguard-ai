"""Unit & regression tests for phishguard_core canonicalization, Layer A features, and brands."""

from __future__ import annotations

import time

import pytest

from phishguard_core import (
    NUMERIC_FEATURE_NAMES,
    canonicalize_url,
    defang_url,
    extract_layer_a,
    features_to_vector,
    map_reason_codes,
)


def test_tco_shortener_regression_fixed() -> None:
    """Fix legacy bug where 't.co' substring matched microsoft.com / walmart.com (100% FP)."""
    for benign in (
        "https://www.microsoft.com/en-us/",
        "https://walmart.com/cart",
        "https://target.com/p/item",
        "https://credit.com/cards",
        "https://account.com/login",
    ):
        feat = extract_layer_a(benign)
        assert feat.numeric["is_shortener"] == 0.0, f"False positive shortener on {benign}"

    for short_url in ("https://t.co/xyz123", "http://bit.ly/3abc", "tinyurl.com/abc"):
        feat = extract_layer_a(short_url)
        assert feat.numeric["is_shortener"] == 1.0, f"Missed real shortener: {short_url}"


def test_missing_scheme_and_multipart_psl() -> None:
    c1 = canonicalize_url("google.com")
    assert c1.hostname_ascii == "google.com"
    assert c1.registered_domain == "google.com"
    assert c1.had_explicit_scheme is False

    c2 = canonicalize_url("news.bbc.co.uk/world?id=42")
    assert c2.subdomain == "news"
    assert c2.domain == "bbc"
    assert c2.suffix == "co.uk"
    assert c2.registered_domain == "bbc.co.uk"

    c3 = canonicalize_url("https://www.pekao.com.pl:443/logowanie")
    assert c3.registered_domain == "pekao.com.pl"
    assert ":443" not in c3.canonical_url


def test_nonstandard_port_and_userinfo() -> None:
    feat = extract_layer_a("http://paypal.com@evil.xyz:8443/login.php")
    assert feat.numeric["has_userinfo"] == 1.0
    assert feat.numeric["has_nonstandard_port"] == 1.0
    assert feat.canonical.registered_domain == "evil.xyz"


def test_idn_homoglyph_and_punycode() -> None:
    # Cyrillic 'а' (\u0430) in pаypal.com
    homoglyph_url = "https://p\u0430ypal.com/signin"
    feat = extract_layer_a(homoglyph_url)
    assert feat.canonical.is_punycode is True
    assert feat.canonical.has_mixed_scripts is True
    assert feat.numeric["has_mixed_scripts"] == 1.0
    assert feat.numeric["brand_typosquat"] == 1.0
    assert feat.brand_match.matched_brand == "paypal"


def test_polish_and_global_brand_impersonation_vs_official() -> None:
    # Official domains MUST NOT trigger impersonation
    for official in (
        "https://inpost.pl/sledzenie-przesylek",
        "https://www.ipko.pl/login",
        "https://www.paypal.com/signin",
        "https://allegro.pl/kategoria/elektronika",
    ):
        feat = extract_layer_a(official)
        assert feat.numeric["brand_in_subdomain"] == 0.0, official
        assert feat.numeric["brand_in_domain_token"] == 0.0, official
        assert feat.numeric["brand_typosquat"] == 0.0, official

    # Spoofed domains MUST trigger
    f_sub = extract_layer_a("https://inpost.paczkomat.doplata-1zl.xyz/odbior")
    assert f_sub.numeric["brand_in_subdomain"] == 1.0

    f_typo = extract_layer_a("https://paypa1-secure.com/verify")
    assert (
        f_typo.numeric["brand_in_domain_token"] == 1.0 or f_typo.numeric["brand_typosquat"] == 1.0
    )

    f_dom = extract_layer_a("https://allegro-lokalnie-platnosc.top/zamowienie")
    assert f_dom.numeric["brand_in_domain_token"] == 1.0
    reasons = map_reason_codes(f_dom)
    assert any(r.code in {"BRAND_IN_DOMAIN", "HIGH_ABUSE_TLD"} for r in reasons)


def test_defang_url_non_clickable() -> None:
    assert (
        defang_url("https://evil.example.com/login?a=1") == "hxxps://evil[.]example[.]com/login?a=1"
    )
    assert defang_url("http://1.2.3.4/a.exe") == "hxxp://1[.]2[.]3[.]4/a.exe"


def test_feature_vector_ordering_and_latency() -> None:
    t0 = time.perf_counter()
    for _ in range(100):
        feat = extract_layer_a(
            "https://login-secure.paypal.com.evil-host.xyz/wp-content/verify.php?id=987654321"
        )
        vec = features_to_vector(feat)
        assert len(vec) == len(NUMERIC_FEATURE_NAMES)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0 / 100.0
    assert elapsed_ms < 5.0, f"Layer A extraction too slow: {elapsed_ms:.2f} ms/URL"


@pytest.mark.asyncio
async def test_get_cached_or_compute_no_double_invoke_and_no_error_caching(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from services.api.app import enrichment as enr

    setex_calls: list[tuple[str, int, str]] = []

    class FakeRedis:
        async def get(self, _key: str) -> str | None:
            return None

        async def setex(self, key: str, ttl: int, val: str) -> None:
            setex_calls.append((key, ttl, val))

    monkeypatch.setattr(enr, "get_redis_client", lambda _url: FakeRedis())

    # 1. coro_fn raising must propagate and NEVER be invoked twice
    calls = 0

    async def failing_coro() -> dict[str, object]:
        nonlocal calls
        calls += 1
        raise RuntimeError("upstream_boom")

    with pytest.raises(RuntimeError, match="upstream_boom"):
        await enr.get_cached_or_compute("redis://fake", "k:fail", 600, failing_coro)
    assert calls == 1

    # 2. Error payloads must NOT be cached
    async def error_coro() -> dict[str, object]:
        return {"error": "dns_timeout"}

    res_err = await enr.get_cached_or_compute("redis://fake", "k:err", 600, error_coro)
    assert res_err == {"error": "dns_timeout"}
    assert setex_calls == []

    # 3. Healthy payloads are cached for full TTL
    async def ok_coro() -> dict[str, object]:
        return {"ok": True}

    res_ok = await enr.get_cached_or_compute("redis://fake", "k:ok", 600, ok_coro)
    assert res_ok == {"ok": True}
    assert len(setex_calls) == 1
    assert setex_calls[0][1] == 600


@pytest.mark.asyncio
async def test_rate_limiter_local_fallback_prunes_and_caps() -> None:
    from collections import deque

    from services.api.app.security import SlidingWindowRateLimiter

    class BrokenRedis:
        async def eval(self, *_args: object, **_kwargs: object) -> object:
            raise ConnectionError("redis down")

    limiter = SlidingWindowRateLimiter()
    limiter.MAX_LOCAL_KEYS = 5
    limiter._redis_client = BrokenRedis()

    stale_ts = time.time() - 120.0
    limiter._local["stale-a"] = deque([stale_ts])
    limiter._local["stale-b"] = deque([stale_ts])

    for i in range(10):
        await limiter.check(f"client-{i}", limit_per_minute=10)

    assert len(limiter._local) <= limiter.MAX_LOCAL_KEYS
    assert "stale-a" not in limiter._local
    assert "stale-b" not in limiter._local


def test_sandbox_title_mismatch_word_boundaries() -> None:
    from services.sandbox.app.main import _check_title_mismatch

    # Substring collision ("apple" inside "pineapple") must NOT false-positive
    assert _check_title_mismatch("Pineapple recipes and smoothies", "recipes.example") is False
    # Exact brand word on unofficial domain MUST trigger
    assert _check_title_mismatch("Apple Account Sign In", "evil-phish.example") is True
    # Official domain must NOT trigger
    assert _check_title_mismatch("Apple Account Sign In", "apple.com") is False
