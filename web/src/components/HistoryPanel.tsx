"use client";

import { useCallback, useEffect, useState } from "react";
import { Clock, Lock, RefreshCw } from "lucide-react";
import { apiFetch } from "@/lib/api";
import { useAuth } from "@/lib/auth";
import type { ScanHistoryItem } from "@/lib/types";

export function HistoryPanel({ onRequireAuth }: { onRequireAuth?: () => void }) {
  const { isAuthenticated, authHeaders } = useAuth();
  const [items, setItems] = useState<ScanHistoryItem[]>([]);
  const [filter, setFilter] = useState<string>("ALL");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    if (!isAuthenticated) {
      setItems([]);
      return;
    }
    setLoading(true);
    setError(null);
    try {
      const qs = filter === "ALL" ? "" : `?verdict=${filter}`;
      const data = await apiFetch<ScanHistoryItem[]>(`/api/v1/scans${qs}`, {
        headers: authHeaders,
      });
      setItems(data);
    } catch (e) {
      setError(String(e));
    } finally {
      setLoading(false);
    }
  }, [filter, isAuthenticated, authHeaders]);

  useEffect(() => {
    void load();
  }, [load]);

  if (!isAuthenticated) {
    return (
      <div className="rounded-2xl border border-slate-800 bg-slate-900/80 p-6 text-center">
        <Lock className="mx-auto mb-2 h-6 w-6 text-cyan-400" />
        <h2 className="text-sm font-semibold text-slate-100">Authentication Required for Scan History</h2>
        <p className="mt-1 text-xs text-slate-400">
          Scan history is private per account. Sign in or enter your API key to view your scans.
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
    <div className="rounded-2xl border border-slate-800 bg-slate-900/80 p-5">
      <div className="mb-4 flex flex-wrap items-center justify-between gap-2">
        <h2 className="flex items-center gap-2 text-base font-semibold text-slate-100">
          <Clock className="h-5 w-5 text-cyan-400" /> Private Scan History
        </h2>
        <div className="flex items-center gap-2">
          {(["ALL", "PHISHING", "SUSPICIOUS", "SAFE"] as const).map((v) => (
            <button
              key={v}
              type="button"
              onClick={() => setFilter(v)}
              className={`rounded-md px-2.5 py-1 text-xs font-medium ${
                filter === v ? "bg-cyan-500 text-slate-950" : "bg-slate-800 text-slate-300 hover:bg-slate-700"
              }`}
            >
              {v}
            </button>
          ))}
          <button
            type="button"
            onClick={() => void load()}
            className="rounded-md bg-slate-800 p-1.5 text-slate-300 hover:bg-slate-700"
            aria-label="Refresh history"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
          </button>
        </div>
      </div>

      {error && <p className="mb-3 text-xs text-rose-400">{error}</p>}

      {items.length === 0 ? (
        <p className="text-xs text-slate-400">No scans recorded for your account yet. Run a scan in the Live Scanner tab.</p>
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-800 text-slate-400">
              <tr>
                <th className="py-2 pr-3">Defanged URL</th>
                <th className="py-2 pr-3">Verdict</th>
                <th className="py-2 pr-3">Tier 1</th>
                <th className="py-2 pr-3">Tier 2</th>
                <th className="py-2">Time</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60 font-mono">
              {items.map((it) => (
                <tr key={it.scan_id} className="text-slate-200">
                  <td className="max-w-md truncate py-2 pr-3">{it.defanged_url}</td>
                  <td className="py-2 pr-3">
                    <span
                      className={`rounded px-1.5 py-0.5 text-[11px] font-semibold ${
                        it.final_verdict === "PHISHING"
                          ? "bg-rose-950 text-rose-300"
                          : it.final_verdict === "SUSPICIOUS"
                            ? "bg-amber-950 text-amber-300"
                            : "bg-emerald-950 text-emerald-300"
                      }`}
                    >
                      {it.final_verdict}
                    </span>
                  </td>
                  <td className="py-2 pr-3">
                    {(it.tier1_score * 100).toFixed(1)}% ({it.tier1_latency_ms}ms)
                  </td>
                  <td className="py-2 pr-3">
                    {it.tier2_score !== null ? `${(it.tier2_score * 100).toFixed(1)}%` : "—"}
                  </td>
                  <td className="py-2 text-slate-400">{new Date(it.created_at).toLocaleTimeString()}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
