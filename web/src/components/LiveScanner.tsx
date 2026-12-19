"use client";

import { useRef, useState } from "react";
import {
  Activity,
  Camera,
  CheckCircle2,
  Globe,
  Loader2,
  Lock,
  Search,
  ShieldAlert,
  ShieldCheck,
  ShieldQuestion,
  ThumbsDown,
  ThumbsUp,
  Zap,
} from "lucide-react";
import { apiFetch, apiUrl } from "@/lib/api";
import { useAuth } from "@/lib/auth";
import type {
  DnsEnrichment,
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
} from "@/lib/types";
import { UrlAnatomyXai } from "./UrlAnatomyXai";

const QUICK_EXAMPLES = [
  { label: "Benign (Microsoft)", url: "https://www.microsoft.com/en-us/security" },
  { label: "Brand Spoof (Polish)", url: "https://inpost.paczkomat-doplata1zl.xyz/odbior/verify.php" },
  { label: "Homoglyph (PayPal)", url: "https://p\u0430ypal-secure-login.top/account/confirm" },
  { label: "SSRF Defense Test", url: "http://169.254.169.254/latest/meta-data/" },
];

const VERDICT_BADGE: Record<ScanVerdict, { cls: string; label: string }> = {
  SAFE: { cls: "border-emerald-500/60 bg-emerald-950/60 text-emerald-300", label: "SAFE" },
  SUSPICIOUS: { cls: "border-amber-500/60 bg-amber-950/60 text-amber-300", label: "SUSPICIOUS" },
  PHISHING: { cls: "border-rose-500/60 bg-rose-950/60 text-rose-300", label: "PHISHING" },
};

export function LiveScanner({ onRequireAuth }: { onRequireAuth?: () => void }) {
  const { authHeaders, isAuthenticated } = useAuth();
  const [urlInput, setUrlInput] = useState("");
  const [profile, setProfile] = useState<SensitivityProfile>("balanced");
  const [runSandbox, setRunSandbox] = useState(true);
  const [scanning, setScanning] = useState(false);
  const [stage, setStage] = useState<string>("");
  const [error, setError] = useState<string | null>(null);

  const [scanId, setScanId] = useState<string | null>(null);
  const [verdict, setVerdict] = useState<ScanVerdict | null>(null);
  const [score, setScore] = useState<number | null>(null);
  const [anatomy, setAnatomy] = useState<UrlAnatomy | null>(null);
  const [reasons, setReasons] = useState<ReasonItem[]>([]);
  const [shap, setShap] = useState<ShapContribution[]>([]);
  const [breakdown, setBreakdown] = useState<ModelBreakdown | null>(null);
  const [ti, setTi] = useState<ThreatIntelEnrichment | null>(null);
  const [dns, setDns] = useState<DnsEnrichment | null>(null);
  const [tls, setTls] = useState<TlsEnrichment | null>(null);
  const [rdap, setRdap] = useState<RdapEnrichment | null>(null);
  const [sandbox, setSandbox] = useState<SandboxSummary | null>(null);
  const [ssrfBlocked, setSsrfBlocked] = useState<string | null>(null);
  const [feedbackSent, setFeedbackSent] = useState<string | null>(null);

  const abortRef = useRef<AbortController | null>(null);

  const resetResults = () => {
    setError(null);
    setScanId(null);
    setVerdict(null);
    setScore(null);
    setAnatomy(null);
    setReasons([]);
    setShap([]);
    setBreakdown(null);
    setTi(null);
    setDns(null);
    setTls(null);
    setRdap(null);
    setSandbox(null);
    setSsrfBlocked(null);
    setFeedbackSent(null);
  };

  const handleSseEvent = (eventName: string, rawData: string) => {
    const d = JSON.parse(rawData);
    switch (eventName) {
      case "tier1":
        setScore(d.score);
        setVerdict(d.verdict);
        setAnatomy(d.anatomy);
        setReasons(d.reasons ?? []);
        setShap(d.shap ?? []);
        setBreakdown(d.breakdown);
        setStage("Enriching DNS / RDAP / TLS / Sandbox...");
        break;
      case "threat_intel":
        setTi(d);
        break;
      case "ssrf_blocked":
        setSsrfBlocked(d.reason);
        setStage("SSRF Guard blocked internal target; finalizing...");
        break;
      case "dns":
        setDns(d);
        break;
      case "tls":
        setTls(d);
        break;
      case "rdap":
        setRdap(d);
        break;
      case "sandbox":
        setSandbox(d);
        break;
      case "tier2_final":
        setScanId(d.scan_id ?? null);
        setScore(d.score);
        setVerdict(d.verdict);
        setReasons(d.reasons ?? []);
        setBreakdown(d.breakdown);
        setStage(d.persisted ? "Completed (Saved to private history)" : "Completed (Stateless preview)");
        setScanning(false);
        break;
      default:
        break;
    }
  };

  const startScan = async (targetUrl?: string) => {
    const u = (targetUrl ?? urlInput).trim();
    if (!u) return;
    if (targetUrl) setUrlInput(targetUrl);
    if (abortRef.current) {
      abortRef.current.abort();
    }
    const controller = new AbortController();
    abortRef.current = controller;

    resetResults();
    setScanning(true);
    setStage("Tier 1 Fast ML (<50ms)...");

    try {
      const resp = await fetch(apiUrl("/api/v1/scan/stream"), {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          ...authHeaders,
        },
        body: JSON.stringify({
          url: u,
          deep: true,
          run_sandbox: runSandbox,
          sensitivity_profile: profile,
        }),
        signal: controller.signal,
      });
      if (!resp.ok || !resp.body) {
        const msg = await resp.text();
        throw new Error(msg || `HTTP ${resp.status}`);
      }

      const reader = resp.body.getReader();
      const decoder = new TextDecoder();
      let buffer = "";

      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        buffer += decoder.decode(value, { stream: true });
        const blocks = buffer.split("\n\n");
        buffer = blocks.pop() ?? "";
        for (const block of blocks) {
          let evName = "message";
          const dataLines: string[] = [];
          for (const line of block.split("\n")) {
            if (line.startsWith("event:")) {
              evName = line.slice(6).trim();
            } else if (line.startsWith("data:")) {
              dataLines.push(line.slice(5).trim());
            }
          }
          if (dataLines.length > 0) {
            handleSseEvent(evName, dataLines.join("\n"));
          }
        }
      }
      setScanning(false);
    } catch (e) {
      if ((e as Error).name === "AbortError") return;
      setScanning(false);
      setError(`Live scanner stream error: ${String(e)}`);
    }
  };

  const sendFeedback = async (reportedLabel: "confirmed" | "false_positive" | "false_negative") => {
    if (!scanId || !isAuthenticated) return;
    try {
      await apiFetch("/api/v1/feedback", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          ...authHeaders,
        },
        body: JSON.stringify({ scan_id: scanId, reported_label: reportedLabel }),
      });
      setFeedbackSent(reportedLabel);
    } catch (e) {
      setError(String(e));
    }
  };

  return (
    <div className="space-y-6">
      {/* Scanner Input Card */}
      <div className="rounded-2xl border border-slate-800 bg-slate-900/90 p-5 shadow-xl">
        <form
          onSubmit={(e) => {
            e.preventDefault();
            startScan();
          }}
          className="flex flex-col gap-3 md:flex-row"
        >
          <div className="relative flex-1">
            <Search className="pointer-events-none absolute left-3.5 top-3.5 h-5 w-5 text-slate-400" />
            <input
              type="text"
              value={urlInput}
              onChange={(e) => setUrlInput(e.target.value)}
              placeholder="Paste suspicious URL or domain (e.g. https://login-verify.example.xyz)..."
              className="w-full rounded-xl border border-slate-700 bg-slate-950 py-3 pl-11 pr-4 font-mono text-sm text-slate-100 placeholder-slate-500 focus:border-cyan-500 focus:outline-none"
            />
          </div>
          <select
            value={profile}
            onChange={(e) => setProfile(e.target.value as SensitivityProfile)}
            className="rounded-xl border border-slate-700 bg-slate-950 px-3 py-3 text-sm text-slate-200 focus:border-cyan-500 focus:outline-none"
            aria-label="Sensitivity profile"
          >
            <option value="balanced">Profile: Balanced</option>
            <option value="high_security">Profile: High-Security</option>
            <option value="low_fpr">Profile: Low-FPR</option>
          </select>
          <button
            type="submit"
            disabled={scanning || !urlInput.trim()}
            className="inline-flex items-center justify-center gap-2 rounded-xl bg-cyan-500 px-6 py-3 text-sm font-semibold text-slate-950 transition hover:bg-cyan-400 disabled:opacity-50"
          >
            {scanning ? <Loader2 className="h-4 w-4 animate-spin" /> : <Zap className="h-4 w-4" />}
            {scanning ? "Scanning..." : "Scan URL"}
          </button>
        </form>

        <div className="mt-3 flex flex-wrap items-center justify-between gap-2 text-xs text-slate-400">
          <div className="flex flex-wrap items-center gap-2">
            <span>Quick test:</span>
            {QUICK_EXAMPLES.map((ex) => (
              <button
                key={ex.label}
                type="button"
                onClick={() => startScan(ex.url)}
                className="rounded-md border border-slate-700 bg-slate-800/70 px-2.5 py-1 text-slate-300 hover:border-cyan-500/60 hover:text-cyan-300"
              >
                {ex.label}
              </button>
            ))}
          </div>
          <label className="inline-flex cursor-pointer items-center gap-2">
            <input
              type="checkbox"
              checked={runSandbox}
              onChange={(e) => setRunSandbox(e.target.checked)}
              className="accent-cyan-500"
            />
            <span>Run Isolated Playwright Sandbox</span>
          </label>
        </div>

        {error && (
          <div className="mt-3 rounded-lg border border-rose-500/50 bg-rose-950/40 px-3 py-2 text-xs text-rose-200">
            {error}
          </div>
        )}
      </div>

      {/* Verdict Summary Banner */}
      {verdict && score !== null && (
        <div className={`rounded-2xl border p-5 ${VERDICT_BADGE[verdict].cls}`}>
          <div className="flex flex-wrap items-center justify-between gap-4">
            <div className="flex items-center gap-3">
              {verdict === "SAFE" && <ShieldCheck className="h-9 w-9" />}
              {verdict === "SUSPICIOUS" && <ShieldQuestion className="h-9 w-9" />}
              {verdict === "PHISHING" && <ShieldAlert className="h-9 w-9" />}
              <div>
                <div className="flex items-center gap-2">
                  <span className="text-2xl font-bold tracking-tight">{VERDICT_BADGE[verdict].label}</span>
                  <span className="rounded-full bg-slate-950/60 px-2.5 py-0.5 font-mono text-xs">
                    Risk Score: {(score * 100).toFixed(1)}%
                  </span>
                </div>
                <p className="mt-0.5 text-xs opacity-85">
                  {stage}
                  {breakdown ? ` • Latency: ${breakdown.latency_ms} ms (${breakdown.tier})` : ""}
                </p>
              </div>
            </div>

            {/* Ensemble Breakdown Pills */}
            {breakdown && (
              <div className="flex flex-wrap gap-2 font-mono text-xs">
                {breakdown.gbdt_prob !== null && (
                  <span className="rounded-lg bg-slate-950/60 px-2.5 py-1">
                    GBDT: {(breakdown.gbdt_prob * 100).toFixed(1)}%
                  </span>
                )}
                {breakdown.linear_prob !== null && (
                  <span className="rounded-lg bg-slate-950/60 px-2.5 py-1">
                    Char-Ngram: {(breakdown.linear_prob * 100).toFixed(1)}%
                  </span>
                )}
                {breakdown.deep_prob !== null && (
                  <span className="rounded-lg bg-slate-950/60 px-2.5 py-1">
                    CharCNN-BiGRU: {(breakdown.deep_prob * 100).toFixed(1)}%
                  </span>
                )}
              </div>
            )}
          </div>

          {/* Feedback Loop Buttons */}
          {scanId && (
            <div className="mt-4 flex flex-wrap items-center gap-2 border-t border-white/10 pt-3 text-xs">
              <span className="opacity-80">Analyst Feedback:</span>
              {feedbackSent ? (
                <span className="inline-flex items-center gap-1 font-medium">
                  <CheckCircle2 className="h-3.5 w-3.5" /> Recorded ({feedbackSent})
                </span>
              ) : (
                <>
                  <button
                    type="button"
                    onClick={() => sendFeedback("confirmed")}
                    className="inline-flex items-center gap-1 rounded-md bg-slate-950/50 px-2.5 py-1 hover:bg-slate-950/80"
                  >
                    <ThumbsUp className="h-3 w-3" /> Confirm
                  </button>
                  <button
                    type="button"
                    onClick={() => sendFeedback("false_positive")}
                    className="inline-flex items-center gap-1 rounded-md bg-slate-950/50 px-2.5 py-1 hover:bg-slate-950/80"
                  >
                    <ThumbsDown className="h-3 w-3" /> Report FP
                  </button>
                  <button
                    type="button"
                    onClick={() => sendFeedback("false_negative")}
                    className="inline-flex items-center gap-1 rounded-md bg-slate-950/50 px-2.5 py-1 hover:bg-slate-950/80"
                  >
                    <ShieldAlert className="h-3 w-3" /> Report FN
                  </button>
                </>
              )}
            </div>
          )}
        </div>
      )}

      {/* SSRF Protection / DNS Unreachable Notice */}
      {ssrfBlocked && (
        <div className="rounded-xl border border-amber-500/60 bg-amber-950/40 p-4 text-sm text-amber-200">
          {ssrfBlocked.startsWith("dns_error:") ? (
            <>
              <strong>Live Target Unreachable (DNS):</strong> Could not resolve hostname for live enrichment &amp;
              sandbox ({ssrfBlocked}). Tier 1 ML analysis completed safely offline.
            </>
          ) : (
            <>
              <strong>SSRF / DNS Rebinding Guard Triggered:</strong> Live network enrichment &amp; sandbox were blocked
              because the target resolved to a forbidden or non-public destination ({ssrfBlocked}).
            </>
          )}
        </div>
      )}

      {/* URL Anatomy + XAI */}
      {anatomy && <UrlAnatomyXai anatomy={anatomy} reasons={reasons} shap={shap} />}

      {/* Live Layer C Enrichment Cards */}
      {(ti || dns || tls || rdap) && (
        <div className="grid grid-cols-1 gap-4 md:grid-cols-2 lg:grid-cols-4">
          <div className="rounded-xl border border-slate-800 bg-slate-900/80 p-4 text-xs">
            <div className="mb-2 flex items-center gap-2 font-semibold text-slate-200">
              <Activity className="h-4 w-4 text-cyan-400" /> Threat Intel &amp; Tranco
            </div>
            {ti ? (
              <dl className="space-y-1 text-slate-300">
                <div>IOC Feeds: {ti.matched_feeds.length ? ti.matched_feeds.join(", ") : "Clean"}</div>
                <div>
                  Tranco Rank:{" "}
                  {ti.tranco_excluded_shared_host
                    ? "Excluded (Shared Host)"
                    : ti.tranco_rank
                      ? `#${ti.tranco_rank.toLocaleString()}`
                      : "Unranked"}
                </div>
              </dl>
            ) : (
              <p className="text-slate-500">Checking...</p>
            )}
          </div>

          <div className="rounded-xl border border-slate-800 bg-slate-900/80 p-4 text-xs">
            <div className="mb-2 flex items-center gap-2 font-semibold text-slate-200">
              <Globe className="h-4 w-4 text-cyan-400" /> DNS &amp; Mail Auth
            </div>
            {dns ? (
              <dl className="space-y-1 text-slate-300">
                <div>IPs: {dns.resolved_ips.slice(0, 2).join(", ") || "None"}</div>
                <div>
                  SPF: {dns.has_spf ? "Yes" : "No"} • DMARC: {dns.has_dmarc ? "Yes" : "No"} • MX:{" "}
                  {dns.has_mx ? "Yes" : "No"}
                </div>
                {dns.error && <div className="text-amber-400 truncate">{dns.error}</div>}
              </dl>
            ) : (
              <p className="text-slate-500">{scanning ? "Resolving..." : "—"}</p>
            )}
          </div>

          <div className="rounded-xl border border-slate-800 bg-slate-900/80 p-4 text-xs">
            <div className="mb-2 flex items-center gap-2 font-semibold text-slate-200">
              <Lock className="h-4 w-4 text-cyan-400" /> TLS Certificate
            </div>
            {tls ? (
              <dl className="space-y-1 text-slate-300">
                <div>Valid: {tls.valid === null ? "N/A" : tls.valid ? "Verified" : "INVALID"}</div>
                <div>Cert Age: {tls.cert_age_days !== null ? `${tls.cert_age_days} days` : "—"}</div>
                <div className="truncate">Issuer: {tls.issuer || tls.error || "—"}</div>
              </dl>
            ) : (
              <p className="text-slate-500">{scanning ? "Handshaking..." : "—"}</p>
            )}
          </div>

          <div className="rounded-xl border border-slate-800 bg-slate-900/80 p-4 text-xs">
            <div className="mb-2 flex items-center gap-2 font-semibold text-slate-200">
              <Globe className="h-4 w-4 text-cyan-400" /> RDAP Domain Age
            </div>
            {rdap ? (
              <dl className="space-y-1 text-slate-300">
                <div>Age: {rdap.domain_age_days !== null ? `${rdap.domain_age_days} days` : "Unknown"}</div>
                <div className="truncate">Registrar: {rdap.registrar || rdap.error || "—"}</div>
              </dl>
            ) : (
              <p className="text-slate-500">{scanning ? "Querying RDAP..." : "—"}</p>
            )}
          </div>
        </div>
      )}

      {/* Isolated Sandbox Card + Safe Screenshot */}
      {sandbox && (
        <div className="rounded-xl border border-slate-800 bg-slate-900/80 p-4">
          <div className="mb-3 flex items-center justify-between">
            <h3 className="flex items-center gap-2 text-sm font-semibold text-slate-200">
              <Camera className="h-4 w-4 text-cyan-400" /> Isolated Playwright Sandbox Inspection
            </h3>
            <span className="font-mono text-xs text-slate-400">
              {sandbox.executed ? `HTTP ${sandbox.http_status ?? "—"} • ${sandbox.redirect_count} redirects` : sandbox.error}
            </span>
          </div>
          {!sandbox.executed && sandbox.error === "sandbox_auth_required" && (
            <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-cyan-500/30 bg-cyan-950/30 px-3 py-2.5 text-xs text-cyan-200">
              <span>
                Sign in or provide an API key to run the isolated Playwright sandbox and view the live page screenshot.
              </span>
              {onRequireAuth && (
                <button
                  type="button"
                  onClick={onRequireAuth}
                  className="rounded-md bg-cyan-500 px-3 py-1 font-semibold text-slate-950 hover:bg-cyan-400"
                >
                  Sign In / API Key
                </button>
              )}
            </div>
          )}
          {sandbox.executed && (
            <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
              <div className="space-y-2 text-xs text-slate-300">
                <div>
                  <strong>Page Title:</strong> {sandbox.page_title || "(empty)"}
                </div>
                <div>
                  <strong>Final Defanged URL:</strong>{" "}
                  <span className="font-mono break-all">{sandbox.final_defanged_url}</span>
                </div>
                <div className="flex flex-wrap gap-2 pt-1">
                  <span
                    className={`rounded px-2 py-0.5 ${sandbox.has_password_input ? "bg-amber-900/70 text-amber-200" : "bg-slate-800"}`}
                  >
                    Password Input: {sandbox.has_password_input ? "YES" : "No"}
                  </span>
                  <span
                    className={`rounded px-2 py-0.5 ${sandbox.external_form_action ? "bg-rose-900/70 text-rose-200" : "bg-slate-800"}`}
                  >
                    External Form Action: {sandbox.external_form_action ? "YES" : "No"}
                  </span>
                  <span
                    className={`rounded px-2 py-0.5 ${sandbox.title_domain_mismatch ? "bg-rose-900/70 text-rose-200" : "bg-slate-800"}`}
                  >
                    Title Mismatch: {sandbox.title_domain_mismatch ? "YES" : "No"}
                  </span>
                </div>
              </div>
              {sandbox.screenshot_base64 && (
                <div className="overflow-hidden rounded-lg border border-slate-700 bg-slate-950">
                  {/* eslint-disable-next-line @next/next/no-img-element */}
                  <img
                    src={`data:${sandbox.screenshot_mime};base64,${sandbox.screenshot_base64}`}
                    alt="Sandboxed page render preview"
                    className="h-48 w-full object-cover object-top"
                  />
                </div>
              )}
            </div>
          )}
        </div>
      )}
    </div>
  );
}
