export type ScanVerdict = "SAFE" | "SUSPICIOUS" | "PHISHING";
export type SensitivityProfile = "balanced" | "high_security" | "low_fpr";

export interface UrlAnatomy {
  defanged_url: string;
  scheme: string;
  subdomain: string;
  domain: string;
  suffix: string;
  registered_domain: string;
  path: string;
  query: string;
  port: number | null;
  is_ip: boolean;
  is_punycode: boolean;
  has_mixed_scripts: boolean;
}

export interface ReasonItem {
  code: string;
  severity: "info" | "low" | "medium" | "high" | "critical";
  title: string;
  detail: string;
}

export interface ShapContribution {
  feature: string;
  value: number;
  shap_value: number;
  direction: "risk" | "safe";
}

export interface DnsEnrichment {
  resolved_ips: string[];
  has_a: boolean;
  has_aaaa: boolean;
  has_mx: boolean;
  has_ns: boolean;
  has_spf: boolean;
  has_dmarc: boolean;
  min_ttl: number | null;
  asn: string | null;
  error: string | null;
}

export interface RdapEnrichment {
  domain_age_days: number | null;
  days_until_expiry: number | null;
  registrar: string | null;
  created_at: string | null;
  error: string | null;
}

export interface TlsEnrichment {
  valid: boolean | null;
  cert_age_days: number | null;
  days_until_expiry: number | null;
  issuer: string | null;
  san_count: number | null;
  protocol: string | null;
  error: string | null;
}

export interface ThreatIntelEnrichment {
  tranco_rank: number | null;
  tranco_excluded_shared_host: boolean;
  in_openphish: boolean;
  in_urlhaus: boolean;
  matched_feeds: string[];
}

export interface SandboxSummary {
  executed: boolean;
  final_defanged_url: string | null;
  redirect_count: number;
  redirect_chain_defanged: string[];
  http_status: number | null;
  page_title: string | null;
  has_password_input: boolean;
  has_login_form: boolean;
  external_form_action: boolean;
  external_link_ratio: number | null;
  title_domain_mismatch: boolean;
  screenshot_base64: string | null;
  screenshot_mime: string;
  error: string | null;
}

export interface ModelBreakdown {
  tier: string;
  gbdt_prob: number | null;
  linear_prob: number | null;
  deep_prob: number | null;
  calibrated_prob: number;
  latency_ms: number;
}

export interface ScanHistoryItem {
  scan_id: string;
  defanged_url: string;
  registered_domain: string;
  tier1_score: number;
  tier2_score: number | null;
  final_verdict: ScanVerdict;
  tier1_latency_ms: number;
  tier2_latency_ms: number | null;
  created_at: string;
}

export interface BatchJobResultRow {
  defanged_url: string;
  registered_domain?: string;
  score: number;
  verdict: string;
  ioc_hit?: boolean;
  latency_ms?: number;
  error?: string;
}

export interface BatchJobResponse {
  job_id: string;
  filename: string;
  total_urls: number;
  completed_urls: number;
  status: string;
  results: BatchJobResultRow[];
  created_at: string;
  completed_at: string | null;
}

export interface ApiKeyInfo {
  id: string;
  name: string;
  key_prefix: string;
  created_at: string;
  last_used_at: string | null;
}
