"""Shared Pydantic v2 data contracts across ML, API, workers, and sandbox."""

from __future__ import annotations

from enum import StrEnum

from pydantic import BaseModel, Field


class ScanVerdict(StrEnum):
    SAFE = "SAFE"
    SUSPICIOUS = "SUSPICIOUS"
    PHISHING = "PHISHING"


class SensitivityProfile(StrEnum):
    BALANCED = "balanced"
    HIGH_SECURITY = "high_security"
    LOW_FPR = "low_fpr"


# Thresholds (suspicious_threshold, phishing_threshold) calibrated per sensitivity profile
PROFILE_THRESHOLDS: dict[SensitivityProfile, tuple[float, float]] = {
    SensitivityProfile.BALANCED: (0.35, 0.70),
    SensitivityProfile.HIGH_SECURITY: (0.20, 0.50),
    SensitivityProfile.LOW_FPR: (0.50, 0.85),
}


def score_to_verdict(
    score: float, profile: SensitivityProfile = SensitivityProfile.BALANCED
) -> ScanVerdict:
    susp_thr, phish_thr = PROFILE_THRESHOLDS[profile]
    if score >= phish_thr:
        return ScanVerdict.PHISHING
    if score >= susp_thr:
        return ScanVerdict.SUSPICIOUS
    return ScanVerdict.SAFE


class UrlAnatomy(BaseModel):
    defanged_url: str
    scheme: str
    subdomain: str
    domain: str
    suffix: str
    registered_domain: str
    path: str
    query: str
    port: int | None = None
    is_ip: bool = False
    is_punycode: bool = False
    has_mixed_scripts: bool = False


class ReasonItem(BaseModel):
    code: str
    severity: str = Field(pattern="^(info|low|medium|high|critical)$")
    title: str
    detail: str


class ShapContribution(BaseModel):
    feature: str
    value: float
    shap_value: float
    direction: str = Field(pattern="^(risk|safe)$")


class DnsEnrichment(BaseModel):
    resolved_ips: list[str] = Field(default_factory=list)
    has_a: bool = False
    has_aaaa: bool = False
    has_mx: bool = False
    has_ns: bool = False
    has_spf: bool = False
    has_dmarc: bool = False
    min_ttl: int | None = None
    asn: str | None = None
    error: str | None = None


class RdapEnrichment(BaseModel):
    domain_age_days: int | None = None
    days_until_expiry: int | None = None
    registrar: str | None = None
    created_at: str | None = None
    error: str | None = None


class TlsEnrichment(BaseModel):
    valid: bool | None = None
    cert_age_days: int | None = None
    days_until_expiry: int | None = None
    issuer: str | None = None
    san_count: int | None = None
    protocol: str | None = None
    error: str | None = None


class ThreatIntelEnrichment(BaseModel):
    tranco_rank: int | None = None
    tranco_excluded_shared_host: bool = False
    in_openphish: bool = False
    in_urlhaus: bool = False
    matched_feeds: list[str] = Field(default_factory=list)


class SandboxSummary(BaseModel):
    executed: bool = False
    final_defanged_url: str | None = None
    redirect_count: int = 0
    redirect_chain_defanged: list[str] = Field(default_factory=list)
    http_status: int | None = None
    page_title: str | None = None
    has_password_input: bool = False
    has_login_form: bool = False
    external_form_action: bool = False
    external_link_ratio: float | None = None
    title_domain_mismatch: bool = False
    screenshot_base64: str | None = None
    screenshot_mime: str = "image/webp"
    error: str | None = None


class EnrichmentBundle(BaseModel):
    dns: DnsEnrichment = Field(default_factory=DnsEnrichment)
    rdap: RdapEnrichment = Field(default_factory=RdapEnrichment)
    tls: TlsEnrichment = Field(default_factory=TlsEnrichment)
    threat_intel: ThreatIntelEnrichment = Field(default_factory=ThreatIntelEnrichment)
    sandbox: SandboxSummary | None = None


class ModelBreakdown(BaseModel):
    tier: str
    gbdt_prob: float | None = None
    linear_prob: float | None = None
    deep_prob: float | None = None
    calibrated_prob: float
    latency_ms: float
