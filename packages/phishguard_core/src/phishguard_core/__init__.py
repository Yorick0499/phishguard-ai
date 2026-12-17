"""PhishGuard Core — Single Source of Truth for URL analysis and security guards."""

from phishguard_core.brands import (
    BrandMatchResult,
    detect_brand_impersonation,
    normalize_confusables,
)
from phishguard_core.canonicalize import CanonicalURL, canonicalize_url, defang_url
from phishguard_core.features import (
    CATEGORICAL_FEATURE_NAMES,
    NUMERIC_FEATURE_NAMES,
    ExtractedLayerA,
    extract_layer_a,
    features_to_vector,
    shannon_entropy,
)
from phishguard_core.integrity import (
    ArtifactIntegrityError,
    sha256_file,
    verify_manifest,
    write_manifest,
)
from phishguard_core.reason_codes import map_reason_codes
from phishguard_core.schemas import (
    DnsEnrichment,
    EnrichmentBundle,
    ModelBreakdown,
    RdapEnrichment,
    ReasonItem,
    SandboxSummary,
    ScanVerdict,
    SensitivityProfile,
    ShapContribution,
    ThreatIntelEnrichment,
    TlsEnrichment,
    UrlAnatomy,
    score_to_verdict,
)
from phishguard_core.ssrf_guard import (
    MAX_REDIRECT_HOPS,
    MAX_URL_LENGTH,
    SSRFBlockedError,
    ValidatedTarget,
    is_ip_public,
    validate_url_async,
    validate_url_sync,
    validate_url_syntax,
)

__version__ = "0.1.0"

__all__ = [
    "CATEGORICAL_FEATURE_NAMES",
    "MAX_REDIRECT_HOPS",
    "MAX_URL_LENGTH",
    "NUMERIC_FEATURE_NAMES",
    "ArtifactIntegrityError",
    "BrandMatchResult",
    "CanonicalURL",
    "DnsEnrichment",
    "EnrichmentBundle",
    "ExtractedLayerA",
    "ModelBreakdown",
    "RdapEnrichment",
    "ReasonItem",
    "SSRFBlockedError",
    "SandboxSummary",
    "ScanVerdict",
    "SensitivityProfile",
    "ShapContribution",
    "ThreatIntelEnrichment",
    "TlsEnrichment",
    "UrlAnatomy",
    "ValidatedTarget",
    "__version__",
    "canonicalize_url",
    "defang_url",
    "detect_brand_impersonation",
    "extract_layer_a",
    "features_to_vector",
    "is_ip_public",
    "map_reason_codes",
    "normalize_confusables",
    "score_to_verdict",
    "sha256_file",
    "shannon_entropy",
    "validate_url_async",
    "validate_url_sync",
    "validate_url_syntax",
    "verify_manifest",
    "write_manifest",
]
