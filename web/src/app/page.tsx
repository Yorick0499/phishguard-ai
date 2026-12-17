"use client";

import { useState } from "react";
import { Activity, Clock, FileSpreadsheet, KeyRound, Shield, Zap } from "lucide-react";
import { ApiKeysPanel } from "@/components/ApiKeysPanel";
import { BatchScanner } from "@/components/BatchScanner";
import { HistoryPanel } from "@/components/HistoryPanel";
import { LiveScanner } from "@/components/LiveScanner";
import { ModelHealthPanel } from "@/components/ModelHealthPanel";

type TabId = "scanner" | "batch" | "history" | "apikeys" | "health";

const TABS: { id: TabId; label: string; icon: typeof Zap }[] = [
  { id: "scanner", label: "Live Scanner", icon: Zap },
  { id: "batch", label: "Batch CSV", icon: FileSpreadsheet },
  { id: "history", label: "History", icon: Clock },
  { id: "apikeys", label: "API Keys", icon: KeyRound },
  { id: "health", label: "Model Health", icon: Activity },
];

export default function HomePage() {
  const [tab, setTab] = useState<TabId>("scanner");

  return (
    <div className="min-h-screen bg-gradient-to-b from-slate-950 via-slate-950 to-slate-900">
      <header className="sticky top-0 z-20 border-b border-slate-800/80 bg-slate-950/90 backdrop-blur">
        <div className="mx-auto flex max-w-6xl flex-wrap items-center justify-between gap-4 px-4 py-3.5">
          <div className="flex items-center gap-2.5">
            <div className="flex h-9 w-9 items-center justify-center rounded-xl bg-cyan-500/15 ring-1 ring-cyan-500/40">
              <Shield className="h-5 w-5 text-cyan-400" />
            </div>
            <div>
              <h1 className="text-base font-bold tracking-tight text-slate-100">PhishGuard AI</h1>
              <p className="text-[11px] text-slate-400">
                Two-Tier Hybrid ML • SSRF-Guarded Enrichment • Isolated Sandbox • XAI
              </p>
            </div>
          </div>

          <nav className="flex flex-wrap gap-1.5" aria-label="Main navigation">
            {TABS.map((t) => {
              const Icon = t.icon;
              const active = tab === t.id;
              return (
                <button
                  key={t.id}
                  type="button"
                  onClick={() => setTab(t.id)}
                  className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium transition ${
                    active
                      ? "bg-cyan-500 text-slate-950 shadow"
                      : "text-slate-300 hover:bg-slate-800/80 hover:text-slate-100"
                  }`}
                >
                  <Icon className="h-3.5 w-3.5" />
                  {t.label}
                </button>
              );
            })}
          </nav>
        </div>
      </header>

      <main className="mx-auto max-w-6xl px-4 py-6">
        {tab === "scanner" && <LiveScanner />}
        {tab === "batch" && <BatchScanner />}
        {tab === "history" && <HistoryPanel />}
        {tab === "apikeys" && <ApiKeysPanel />}
        {tab === "health" && <ModelHealthPanel />}
      </main>
    </div>
  );
}
