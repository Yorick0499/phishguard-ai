"use client";

import { useEffect, useState } from "react";
import { Download, FileSpreadsheet, Loader2, Lock, Upload } from "lucide-react";
import { apiFetch, apiFetchBlob } from "@/lib/api";
import { useAuth } from "@/lib/auth";
import type { BatchJobResponse, SensitivityProfile } from "@/lib/types";

export function BatchScanner({ onRequireAuth }: { onRequireAuth?: () => void }) {
  const { isAuthenticated, authHeaders } = useAuth();
  const [file, setFile] = useState<File | null>(null);
  const [profile, setProfile] = useState<SensitivityProfile>("balanced");
  const [job, setJob] = useState<BatchJobResponse | null>(null);
  const [uploading, setUploading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleUpload = async () => {
    if (!file || !isAuthenticated) return;
    setUploading(true);
    setError(null);
    try {
      const fd = new FormData();
      fd.append("file", file);
      const created = await apiFetch<{ job_id: string }>(`/api/v1/batch?profile=${profile}`, {
        method: "POST",
        headers: authHeaders,
        body: fd,
      });
      const detail = await apiFetch<BatchJobResponse>(`/api/v1/batch/${created.job_id}`, {
        headers: authHeaders,
      });
      setJob(detail);
    } catch (e) {
      setError(String(e));
    } finally {
      setUploading(false);
    }
  };

  useEffect(() => {
    if (!job || job.status === "completed" || job.status === "failed" || !isAuthenticated) return;
    const timer = setInterval(async () => {
      try {
        const updated = await apiFetch<BatchJobResponse>(`/api/v1/batch/${job.job_id}`, {
          headers: authHeaders,
        });
        setJob(updated);
      } catch {
        // Ignore transient poll error
      }
    }, 1000);
    return () => clearInterval(timer);
  }, [job, isAuthenticated, authHeaders]);

  const exportCsv = async () => {
    if (!job || !isAuthenticated) return;
    try {
      const blob = await apiFetchBlob(`/api/v1/batch/${job.job_id}/export.csv`, {
        headers: authHeaders,
      });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `phishguard_batch_${job.job_id.slice(0, 8)}.csv`;
      a.click();
      URL.revokeObjectURL(url);
    } catch (e) {
      setError(String(e));
    }
  };

  const exportJson = () => {
    if (!job) return;
    const blob = new Blob([JSON.stringify(job.results, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `phishguard_batch_${job.job_id.slice(0, 8)}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  if (!isAuthenticated) {
    return (
      <div className="rounded-2xl border border-slate-800 bg-slate-900/80 p-6 text-center">
        <Lock className="mx-auto mb-2 h-6 w-6 text-cyan-400" />
        <h2 className="text-sm font-semibold text-slate-100">Authentication Required for Batch CSV Scanning</h2>
        <p className="mt-1 text-xs text-slate-400">
          Batch jobs and exports are isolated per user. Sign in or enter your API key to upload and export batches.
        </p>
        {onRequireAuth && (
          <button
            type="button"
            onClick={onRequireAuth}
            className="mt-3 rounded-lg bg-cyan-500 px-4 py-2 text-xs font-semibold text-slate-950 hover:bg-cyan-400"
          >
            Go to Auth &amp; API Keys
          </button>
        )}
      </div>
    );
  }

  return (
    <div className="space-y-4">
      <div className="rounded-2xl border border-slate-800 bg-slate-900/80 p-5">
        <h2 className="mb-2 flex items-center gap-2 text-base font-semibold text-slate-100">
          <FileSpreadsheet className="h-5 w-5 text-cyan-400" /> Batch CSV URL Scanner (Up to 500 URLs)
        </h2>
        <p className="mb-4 text-xs text-slate-400">
          Upload a CSV or newline-delimited text file (max 1 MB, first column = URL). Jobs execute durably with
          Tier 1 + local Threat Intel IOC matching.
        </p>

        <div className="flex flex-wrap items-center gap-3">
          <input
            type="file"
            accept=".csv,.txt"
            onChange={(e) => setFile(e.target.files?.[0] ?? null)}
            className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-300"
          />
          <select
            value={profile}
            onChange={(e) => setProfile(e.target.value as SensitivityProfile)}
            className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-200"
          >
            <option value="balanced">Balanced</option>
            <option value="high_security">High-Security</option>
            <option value="low_fpr">Low-FPR</option>
          </select>
          <button
            type="button"
            disabled={!file || uploading}
            onClick={() => void handleUpload()}
            className="inline-flex items-center gap-2 rounded-lg bg-cyan-500 px-4 py-2 text-xs font-semibold text-slate-950 hover:bg-cyan-400 disabled:opacity-50"
          >
            {uploading ? <Loader2 className="h-4 w-4 animate-spin" /> : <Upload className="h-4 w-4" />}
            Start Batch Scan
          </button>
        </div>
        {error && <p className="mt-2 text-xs text-rose-400">{error}</p>}
      </div>

      {job && (
        <div className="rounded-2xl border border-slate-800 bg-slate-900/80 p-5">
          <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
            <div>
              <span className="text-sm font-semibold text-slate-100">{job.filename}</span>
              <span className="ml-2 rounded bg-slate-800 px-2 py-0.5 font-mono text-xs text-cyan-300">
                {job.completed_urls}/{job.total_urls} ({job.status})
              </span>
            </div>
            {job.status === "completed" && (
              <div className="flex gap-2">
                <button
                  type="button"
                  onClick={() => void exportCsv()}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs text-slate-200 hover:bg-slate-700"
                >
                  <Download className="h-3.5 w-3.5" /> CSV
                </button>
                <button
                  type="button"
                  onClick={exportJson}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs text-slate-200 hover:bg-slate-700"
                >
                  <Download className="h-3.5 w-3.5" /> JSON
                </button>
              </div>
            )}
          </div>

          <div className="mb-4 h-2 w-full overflow-hidden rounded-full bg-slate-800">
            <div
              className="h-full bg-cyan-500 transition-all"
              style={{ width: `${Math.round((job.completed_urls / Math.max(job.total_urls, 1)) * 100)}%` }}
            />
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-800 text-slate-400">
                <tr>
                  <th className="py-2 pr-3">Defanged URL (Non-Clickable)</th>
                  <th className="py-2 pr-3">Verdict</th>
                  <th className="py-2 pr-3">Score</th>
                  <th className="py-2 pr-3">IOC</th>
                  <th className="py-2">Latency</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60 font-mono">
                {job.results.slice(0, 100).map((r, i) => (
                  <tr key={i} className="text-slate-200">
                    <td className="max-w-md truncate py-2 pr-3">{r.defanged_url}</td>
                    <td className="py-2 pr-3">
                      <span
                        className={`rounded px-1.5 py-0.5 text-[11px] font-semibold ${
                          r.verdict === "PHISHING"
                            ? "bg-rose-950 text-rose-300"
                            : r.verdict === "SUSPICIOUS"
                              ? "bg-amber-950 text-amber-300"
                              : "bg-emerald-950 text-emerald-300"
                        }`}
                      >
                        {r.verdict}
                      </span>
                    </td>
                    <td className="py-2 pr-3">{(r.score * 100).toFixed(1)}%</td>
                    <td className="py-2 pr-3">{r.ioc_hit ? "HIT" : "—"}</td>
                    <td className="py-2">{r.latency_ms ? `${r.latency_ms} ms` : "—"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}
