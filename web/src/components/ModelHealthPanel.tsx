"use client";

import { useEffect, useState } from "react";
import { Activity, Cpu } from "lucide-react";
import { apiFetch } from "@/lib/api";
import { useAuth } from "@/lib/auth";

interface ModelHealthResponse {
  ml_mode: string;
  model_version: string;
  live_stats: {
    scope?: string;
    total_scans: number;
    verdict_distribution: Record<string, number>;
    feedback_distribution: Record<string, number>;
    avg_tier1_latency_ms: number;
  } | null;
  benchmark: {
    benchmark_models?: Record<
      string,
      {
        test?: Record<string, number>;
        oot?: Record<string, number>;
      }
    >;
    tier1_cpu_latency?: { p50_ms: number; p95_ms: number; mean_ms: number };
  };
}

export function ModelHealthPanel() {
  const { authHeaders } = useAuth();
  const [data, setData] = useState<ModelHealthResponse | null>(null);

  useEffect(() => {
    apiFetch<ModelHealthResponse>("/api/v1/model-health", { headers: authHeaders })
      .then(setData)
      .catch(() => {});
  }, [authHeaders]);

  if (!data) {
    return <p className="text-xs text-slate-400">Loading model health telemetry...</p>;
  }

  const benchModels = data.benchmark?.benchmark_models ?? {};
  const rows = Object.entries(benchModels).filter(([, v]) => Boolean(v.test));

  return (
    <div className="space-y-4">
      <div className="grid grid-cols-1 gap-4 md:grid-cols-4">
        <div className="rounded-xl border border-slate-800 bg-slate-900/80 p-4">
          <div className="text-xs text-slate-400">Inference Mode</div>
          <div className="mt-1 font-mono text-sm font-semibold text-emerald-300">{data.ml_mode}</div>
          <div className="text-[11px] text-slate-500">SHA-256 Verified • v{data.model_version}</div>
        </div>
        <div className="rounded-xl border border-slate-800 bg-slate-900/80 p-4">
          <div className="text-xs text-slate-400">Your Live Scans</div>
          <div className="mt-1 font-mono text-xl font-bold text-slate-100">
            {data.live_stats ? data.live_stats.total_scans : "Sign in"}
          </div>
        </div>
        <div className="rounded-xl border border-slate-800 bg-slate-900/80 p-4">
          <div className="text-xs text-slate-400">Tier 1 Latency (p50 / p95)</div>
          <div className="mt-1 font-mono text-lg font-bold text-cyan-300">
            {data.benchmark.tier1_cpu_latency
              ? `${data.benchmark.tier1_cpu_latency.p50_ms} / ${data.benchmark.tier1_cpu_latency.p95_ms} ms`
              : data.live_stats
                ? `${data.live_stats.avg_tier1_latency_ms} ms`
                : "—"}
          </div>
        </div>
        <div className="rounded-xl border border-slate-800 bg-slate-900/80 p-4">
          <div className="text-xs text-slate-400">Your Analyst Feedback</div>
          <div className="mt-1 font-mono text-xs text-slate-200">
            {data.live_stats
              ? `FP: ${data.live_stats.feedback_distribution.false_positive ?? 0} • FN: ${data.live_stats.feedback_distribution.false_negative ?? 0} • OK: ${data.live_stats.feedback_distribution.confirmed ?? 0}`
              : "Auth required"}
          </div>
        </div>
      </div>

      <div className="rounded-2xl border border-slate-800 bg-slate-900/80 p-5">
        <h2 className="mb-3 flex items-center gap-2 text-base font-semibold text-slate-100">
          <Cpu className="h-5 w-5 text-cyan-400" /> Domain-Grouped &amp; Out-of-Time Benchmark
        </h2>
        {rows.length === 0 ? (
          <p className="text-xs text-slate-400">Run `make train && make eval` to populate benchmark metrics.</p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left font-mono text-xs">
              <thead className="border-b border-slate-800 text-slate-400">
                <tr>
                  <th className="py-2 pr-3">Model</th>
                  <th className="py-2 pr-3">Test ROC-AUC</th>
                  <th className="py-2 pr-3">Test PR-AUC</th>
                  <th className="py-2 pr-3">Test F1</th>
                  <th className="py-2 pr-3">Rec@0.5%FPR</th>
                  <th className="py-2 pr-3">OOT ROC-AUC</th>
                  <th className="py-2">OOT F1</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60 text-slate-200">
                {rows.map(([name, entry]) => (
                  <tr key={name} className={name.includes("stacking") ? "bg-cyan-950/30 font-semibold" : ""}>
                    <td className="py-2 pr-3">{name}</td>
                    <td className="py-2 pr-3">{entry.test?.roc_auc?.toFixed(4)}</td>
                    <td className="py-2 pr-3">{entry.test?.pr_auc?.toFixed(4)}</td>
                    <td className="py-2 pr-3">{entry.test?.f1?.toFixed(4)}</td>
                    <td className="py-2 pr-3">{entry.test?.recall_at_fpr_0_5pct?.toFixed(4)}</td>
                    <td className="py-2 pr-3">{entry.oot?.roc_auc?.toFixed(4)}</td>
                    <td className="py-2">{entry.oot?.f1?.toFixed(4)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      <div className="rounded-xl border border-slate-800 bg-slate-900/80 p-4 text-xs text-slate-300">
        <div className="flex items-center gap-2 font-semibold text-slate-100">
          <Activity className="h-4 w-4 text-cyan-400" /> Live Verdict Distribution (Account Scoped)
        </div>
        {data.live_stats ? (
          <div className="mt-2 flex flex-wrap gap-3 font-mono">
            <span>SAFE: {data.live_stats.verdict_distribution.SAFE ?? 0}</span>
            <span>SUSPICIOUS: {data.live_stats.verdict_distribution.SUSPICIOUS ?? 0}</span>
            <span>PHISHING: {data.live_stats.verdict_distribution.PHISHING ?? 0}</span>
          </div>
        ) : (
          <p className="mt-2 text-slate-400">Sign in or provide an API key to view your live scan statistics.</p>
        )}
      </div>
    </div>
  );
}
