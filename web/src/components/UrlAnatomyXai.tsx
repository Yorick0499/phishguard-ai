"use client";

import { useState } from "react";
import { AlertTriangle, Check, Copy, ShieldAlert, ShieldCheck, ShieldQuestion } from "lucide-react";
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import type { ReasonItem, ShapContribution, UrlAnatomy } from "@/lib/types";

interface Props {
  anatomy: UrlAnatomy;
  reasons: ReasonItem[];
  shap: ShapContribution[];
}

const SEV_STYLE: Record<ReasonItem["severity"], string> = {
  critical: "border-rose-500/60 bg-rose-950/50 text-rose-200",
  high: "border-orange-500/60 bg-orange-950/40 text-orange-200",
  medium: "border-amber-500/50 bg-amber-950/40 text-amber-200",
  low: "border-sky-500/40 bg-sky-950/30 text-sky-200",
  info: "border-emerald-500/40 bg-emerald-950/30 text-emerald-200",
};

export function UrlAnatomyXai({ anatomy, reasons, shap }: Props) {
  const [copied, setCopied] = useState(false);

  const handleCopyDefanged = async () => {
    try {
      await navigator.clipboard.writeText(anatomy.defanged_url);
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    } catch {
      // Clipboard unavailable in insecure context
    }
  };

  const shapChartData = shap.slice(0, 8).map((s) => ({
    name: s.feature.replaceAll("_", " "),
    value: Number(s.shap_value.toFixed(3)),
    rawValue: s.value,
    direction: s.direction,
  }));

  return (
    <div className="space-y-4">
      {/* Defanged Non-Clickable URL Anatomy */}
      <div className="rounded-xl border border-slate-800 bg-slate-900/80 p-4">
        <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-slate-400">
            <AlertTriangle className="h-4 w-4 text-amber-400" />
            <span>Defanged URL Anatomy (Non-Clickable)</span>
          </div>
          <button
            type="button"
            onClick={handleCopyDefanged}
            className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-slate-800 px-2.5 py-1 text-xs font-medium text-slate-200 hover:bg-slate-700"
            title="Copies defanged text only (hxxp://). Never paste into a browser address bar."
          >
            {copied ? <Check className="h-3.5 w-3.5 text-emerald-400" /> : <Copy className="h-3.5 w-3.5" />}
            {copied ? "Copied Defanged" : "Copy Defanged"}
          </button>
        </div>

        <p className="mb-3 break-all rounded-lg border border-slate-800 bg-slate-950 px-3 py-2 font-mono text-sm text-slate-100 select-all">
          {anatomy.defanged_url}
        </p>

        <div className="flex flex-wrap gap-2 font-mono text-xs">
          <span className="rounded bg-slate-800 px-2 py-1 text-slate-300">
            scheme: <strong>{anatomy.scheme}</strong>
          </span>
          {anatomy.subdomain && (
            <span className="rounded bg-amber-950/70 px-2 py-1 text-amber-200 border border-amber-700/40">
              subdomain: <strong>{anatomy.subdomain}</strong>
            </span>
          )}
          <span className="rounded bg-cyan-950/70 px-2 py-1 text-cyan-200 border border-cyan-700/40">
            domain: <strong>{anatomy.domain || "—"}</strong>
          </span>
          {anatomy.suffix && (
            <span className="rounded bg-indigo-950/70 px-2 py-1 text-indigo-200 border border-indigo-700/40">
              tld: <strong>.{anatomy.suffix}</strong>
            </span>
          )}
          {anatomy.path && anatomy.path !== "/" && (
            <span className="rounded bg-slate-800 px-2 py-1 text-slate-300 max-w-md truncate">
              path: <strong>{anatomy.path}</strong>
            </span>
          )}
          {anatomy.is_ip && <span className="rounded bg-rose-900/70 px-2 py-1 text-rose-100">RAW IP</span>}
          {anatomy.is_punycode && <span className="rounded bg-rose-900/70 px-2 py-1 text-rose-100">PUNYCODE/IDN</span>}
          {anatomy.has_mixed_scripts && (
            <span className="rounded bg-rose-900/70 px-2 py-1 text-rose-100">MIXED SCRIPTS</span>
          )}
        </div>
      </div>

      {/* XAI Grid: Reason Codes + TreeSHAP Chart */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <div className="rounded-xl border border-slate-800 bg-slate-900/80 p-4">
          <h3 className="mb-3 text-sm font-semibold text-slate-200">Key Risk & Safety Signals</h3>
          {reasons.length === 0 ? (
            <div className="flex items-center gap-2 rounded-lg border border-emerald-500/30 bg-emerald-950/20 p-3 text-sm text-emerald-200">
              <ShieldCheck className="h-4 w-4 shrink-0" />
              <span>No high-risk lexical or threat intelligence red flags triggered.</span>
            </div>
          ) : (
            <div className="space-y-2 max-h-72 overflow-y-auto pr-1">
              {reasons.map((r, i) => (
                <div key={`${r.code}-${i}`} className={`rounded-lg border p-2.5 text-xs ${SEV_STYLE[r.severity]}`}>
                  <div className="flex items-center justify-between gap-2 font-semibold">
                    <span className="flex items-center gap-1.5">
                      {r.severity === "info" ? (
                        <ShieldCheck className="h-3.5 w-3.5" />
                      ) : r.severity === "critical" || r.severity === "high" ? (
                        <ShieldAlert className="h-3.5 w-3.5" />
                      ) : (
                        <ShieldQuestion className="h-3.5 w-3.5" />
                      )}
                      {r.title}
                    </span>
                    <span className="uppercase opacity-75">{r.severity}</span>
                  </div>
                  <p className="mt-1 opacity-90">{r.detail}</p>
                </div>
              ))}
            </div>
          )}
        </div>

        <div className="rounded-xl border border-slate-800 bg-slate-900/80 p-4">
          <h3 className="mb-3 text-sm font-semibold text-slate-200">
            TreeSHAP Feature Attribution <span className="text-xs font-normal text-slate-400">(+ Risk / - Safe)</span>
          </h3>
          {shapChartData.length === 0 ? (
            <p className="text-xs text-slate-400">No significant feature attributions for this URL.</p>
          ) : (
            <div className="h-64 w-full">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={shapChartData} layout="vertical" margin={{ top: 4, right: 16, left: 8, bottom: 4 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                  <XAxis type="number" stroke="#94a3b8" fontSize={11} />
                  <YAxis type="category" dataKey="name" width={145} stroke="#cbd5e1" fontSize={11} />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: "#0f172a",
                      borderColor: "#334155",
                      borderRadius: "8px",
                      fontSize: "12px",
                    }}
                  />
                  <Bar dataKey="value" radius={[4, 4, 4, 4]}>
                    {shapChartData.map((entry, idx) => (
                      <Cell key={`cell-${idx}`} fill={entry.value >= 0 ? "#f43f5e" : "#10b981"} />
                    ))}
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
