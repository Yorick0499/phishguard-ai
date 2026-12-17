"""Unit & regression tests for phishguard_core canonicalization, Layer A features, and brands."""

from __future__ import annotations

import time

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
