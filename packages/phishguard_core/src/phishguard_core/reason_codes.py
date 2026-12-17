"""Deterministic ReasonCodeMapper turning Layer A/C signals & SHAP into human explanations."""

from __future__ import annotations

from phishguard_core.features import ExtractedLayerA
from phishguard_core.schemas import EnrichmentBundle, ReasonItem


def map_reason_codes(
    layer_a: ExtractedLayerA,
    enrichment: EnrichmentBundle | None = None,
) -> list[ReasonItem]:
    """Produce deterministic, human-readable risk/safety explanations."""
    reasons: list[ReasonItem] = []
    n = layer_a.numeric
    brand = layer_a.brand_match

    # Critical / High Layer A signals
    if brand.impersonation_in_subdomain and brand.matched_brand:
        reasons.append(
            ReasonItem(
                code="BRAND_IN_SUBDOMAIN",
                severity="critical",
                title="Podszywanie się pod znaną markę w subdomenie",
                detail=f"Wykryto markę '{brand.matched_brand}' w subdomenie przy obcej domenie głównej ({layer_a.canonical.registered_domain}).",
            )
        )
    if brand.typosquat_detected and brand.matched_brand:
        reasons.append(
            ReasonItem(
                code="BRAND_TYPOSQUAT",
                severity="critical",
                title="Podejrzenie typosquattingu / homoglyphu marki",
                detail=f"Domena '{layer_a.canonical.domain}' jest wizualnie lub znakowo bardzo zbliżona do marki '{brand.matched_brand}'.",
            )
        )
    if brand.impersonation_in_domain_token and brand.matched_brand and not brand.typosquat_detected:
        reasons.append(
            ReasonItem(
                code="BRAND_IN_DOMAIN",
                severity="high",
                title="Nazwa znanej marki w obcej domenie",
                detail=f"Domena zawiera frazę '{brand.matched_brand}', ale nie należy do oficjalnych domen tej marki.",
            )
        )
    if brand.impersonation_in_path and brand.matched_brand:
        reasons.append(
            ReasonItem(
                code="BRAND_IN_PATH",
                severity="medium",
                title="Nazwa marki w ścieżce URL obcej domeny",
                detail=f"Ścieżka URL zawiera odniesienie do marki '{brand.matched_brand}' na niepowiązanej domenie.",
            )
        )
    if n["has_mixed_scripts"] > 0 or n["is_punycode"] > 0:
        reasons.append(
            ReasonItem(
                code="IDN_HOMOGRAPH",
                severity="high",
                title="Podejrzane kodowanie IDN / Punycode",
                detail="Domena wykorzystuje znaki spoza ASCII lub mieszane alfabety (potencjalny atak homograficzny).",
            )
        )
    if n["is_ip"] > 0 or n["is_obfuscated_ip"] > 0:
        reasons.append(
            ReasonItem(
                code="RAW_IP_HOST",
                severity="high",
                title="Bezpośredni adres IP zamiast domeny",
                detail="Adres URL kieruje bezpośrednio na adres IP (w tym potencjalnie obfuskowany).",
            )
        )
    if n["has_userinfo"] > 0:
        reasons.append(
            ReasonItem(
                code="USERINFO_IN_URL",
                severity="high",
                title="Znak '@' w sekcji hosta",
                detail="Znak '@' w authority URL bywa używany do maskowania docelowej domeny.",
            )
        )
    if n["is_free_hosting"] > 0:
        reasons.append(
            ReasonItem(
                code="FREE_HOSTING_PLATFORM",
                severity="medium",
                title="Darmowy hosting / platforma SaaS",
                detail=f"Strona działa na współdzielonej platformie ({layer_a.canonical.registered_domain}), często nadużywanej w phishingu.",
            )
        )
    if n["is_shortener"] > 0:
        reasons.append(
            ReasonItem(
                code="URL_SHORTENER",
                severity="medium",
                title="Skracacz adresów URL",
                detail=f"Domena {layer_a.canonical.registered_domain} maskuje ostateczny cel przekierowania.",
            )
        )
    if n["is_high_abuse_tld"] > 0:
        reasons.append(
            ReasonItem(
                code="HIGH_ABUSE_TLD",
                severity="medium",
                title="Rozszerzenie TLD o podwyższonym ryzyku",
                detail=f"Domena używa TLD '.{layer_a.canonical.suffix}', statystycznie częściej spotykanego w kampaniach phishingowych.",
            )
        )
    if n["suspicious_keyword_count_host"] >= 1 or n["suspicious_keyword_count_path"] >= 2:
        reasons.append(
            ReasonItem(
                code="SENSITIVE_KEYWORDS",
                severity="medium",
                title="Słowa kluczowe związane z logowaniem lub płatnością",
                detail="Adres URL zawiera wrażliwe frazy (np. login, verify, account, payment, weryfikacja).",
            )
        )
    if n["entropy_subdomain"] >= 3.8 or n["entropy_domain"] >= 3.9:
        reasons.append(
            ReasonItem(
                code="HIGH_ENTROPY_HOST",
                severity="medium",
                title="Wysoka losowość (entropia) nazwy hosta",
                detail="Nazwa domeny lub subdomeny wykazuje strukturę losową / generowaną automatycznie (DGA).",
            )
        )
    if n["has_executable_ext"] > 0 or n["has_double_extension"] > 0:
        reasons.append(
            ReasonItem(
                code="SUSPICIOUS_FILE_EXT",
                severity="high",
                title="Podejrzane rozszerzenie pliku w URL",
                detail="URL wskazuje na plik wykonywalny, archiwum lub podwójne rozszerzenie.",
            )
        )

    # Layer C Live Enrichment & Sandbox signals
    if enrichment is not None:
        ti = enrichment.threat_intel
        if ti.in_openphish or ti.in_urlhaus:
            reasons.append(
                ReasonItem(
                    code="THREAT_INTEL_HIT",
                    severity="critical",
                    title="Obecność na liście Threat Intelligence (IOC)",
                    detail=f"URL lub domena figuruje w aktywnych bazach zagrożeń: {', '.join(ti.matched_feeds)}.",
                )
            )
        if ti.tranco_rank is not None and not ti.tranco_excluded_shared_host:
            reasons.append(
                ReasonItem(
                    code="TRANCO_TOP_DOMAIN",
                    severity="info",
                    title="Popularna domena w rankingu Tranco",
                    detail=f"Domena zajmuje pozycję #{ti.tranco_rank:,} w globalnym rankingu popularności Tranco.",
                )
            )

        rdap = enrichment.rdap
        if rdap.domain_age_days is not None and rdap.domain_age_days <= 30:
            reasons.append(
                ReasonItem(
                    code="NEWLY_REGISTERED_DOMAIN",
                    severity="high" if rdap.domain_age_days <= 7 else "medium",
                    title="Bardzo młoda domena",
                    detail=f"Domena została zarejestrowana zaledwie {rdap.domain_age_days} dni temu.",
                )
            )

        tls = enrichment.tls
        if tls.valid is False:
            reasons.append(
                ReasonItem(
                    code="INVALID_TLS_CERT",
                    severity="high",
                    title="Nieprawidłowy certyfikat TLS",
                    detail="Weryfikacja certyfikatu SSL/TLS zakończyła się niepowodzeniem.",
                )
            )
        elif tls.cert_age_days is not None and tls.cert_age_days <= 14:
            reasons.append(
                ReasonItem(
                    code="FRESH_TLS_CERT",
                    severity="low",
                    title="Świeżo wystawiony certyfikat TLS",
                    detail=f"Certyfikat TLS został wystawiony {tls.cert_age_days} dni temu ({tls.issuer or 'nieznany wystawca'}).",
                )
            )

        dns = enrichment.dns
        if dns.has_a and not dns.has_spf and not dns.has_dmarc:
            reasons.append(
                ReasonItem(
                    code="MISSING_EMAIL_AUTH",
                    severity="low",
                    title="Brak rekordów SPF i DMARC",
                    detail="Domena nie publikuje podstawowych rekordów uwierzytelniania poczty (SPF/DMARC).",
                )
            )

        sb = enrichment.sandbox
        if sb is not None and sb.executed:
            if sb.has_password_input and sb.external_form_action:
                reasons.append(
                    ReasonItem(
                        code="EXTERNAL_CREDENTIAL_FORM",
                        severity="critical",
                        title="Formularz hasła wysyłający dane na zewnętrzną domenę",
                        detail="Sandbox wykrył pole hasła przesyłające formularz poza domenę docelową.",
                    )
                )
            elif sb.has_password_input:
                reasons.append(
                    ReasonItem(
                        code="PASSWORD_FORM_DETECTED",
                        severity="medium",
                        title="Wykryto formularz logowania / hasła",
                        detail="Strona renderuje pole typu password w DOM.",
                    )
                )
            if sb.title_domain_mismatch:
                reasons.append(
                    ReasonItem(
                        code="TITLE_BRAND_MISMATCH",
                        severity="high",
                        title="Niezgodność tytułu strony z domeną",
                        detail=f"Tytuł strony ('{sb.page_title}') sugeruje inną markę niż domena docelowa.",
                    )
                )
            if sb.redirect_count >= 3:
                reasons.append(
                    ReasonItem(
                        code="LONG_REDIRECT_CHAIN",
                        severity="medium",
                        title="Długi łańcuch przekierowań",
                        detail=f"Wykryto {sb.redirect_count} kolejnych przekierowań HTTP przed stroną docelową.",
                    )
                )

    return reasons
