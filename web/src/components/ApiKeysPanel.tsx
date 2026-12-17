"use client";

import { useState } from "react";
import { KeyRound, Plus, Trash2 } from "lucide-react";
import { apiFetch } from "@/lib/api";
import type { ApiKeyInfo } from "@/lib/types";

export function ApiKeysPanel() {
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [token, setToken] = useState<string | null>(null);
  const [keys, setKeys] = useState<ApiKeyInfo[]>([]);
  const [keyName, setKeyName] = useState("");
  const [createdKey, setCreatedKey] = useState<string | null>(null);
  const [msg, setMsg] = useState<string | null>(null);

  const loadKeys = async (jwt: string) => {
    const data = await apiFetch<ApiKeyInfo[]>("/api/v1/auth/api-keys", {
      headers: { Authorization: `Bearer ${jwt}` },
    });
    setKeys(data);
  };

  const authAction = async (mode: "login" | "register") => {
    setMsg(null);
    try {
      const res = await apiFetch<{ access_token: string }>(`/api/v1/auth/${mode}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email, password }),
      });
      setToken(res.access_token);
      await loadKeys(res.access_token);
    } catch (e) {
      setMsg(String(e));
    }
  };

  const createKey = async () => {
    if (!token || !keyName.trim()) return;
    setMsg(null);
    try {
      const res = await apiFetch<{ api_key: string }>("/api/v1/auth/api-keys", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${token}`,
        },
        body: JSON.stringify({ name: keyName.trim() }),
      });
      setCreatedKey(res.api_key);
      setKeyName("");
      await loadKeys(token);
    } catch (e) {
      setMsg(String(e));
    }
  };

  const revokeKey = async (id: string) => {
    if (!token) return;
    await apiFetch(`/api/v1/auth/api-keys/${id}`, {
      method: "DELETE",
      headers: { Authorization: `Bearer ${token}` },
    });
    await loadKeys(token);
  };

  return (
    <div className="space-y-4">
      <div className="rounded-2xl border border-slate-800 bg-slate-900/80 p-5">
        <h2 className="mb-3 flex items-center gap-2 text-base font-semibold text-slate-100">
          <KeyRound className="h-5 w-5 text-cyan-400" /> Developer API Keys (SHA-256 Hashed)
        </h2>

        {!token ? (
          <div className="max-w-md space-y-3">
            <p className="text-xs text-slate-400">
              Sign in or register an analyst account to mint revocable API keys for programmatic CI/SOC integration.
            </p>
            <input
              type="email"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              placeholder="analyst@company.com"
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100"
            />
            <input
              type="password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              placeholder="Password (min 8 chars)"
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100"
            />
            <div className="flex gap-2">
              <button
                type="button"
                onClick={() => authAction("login")}
                className="rounded-lg bg-cyan-500 px-4 py-2 text-xs font-semibold text-slate-950 hover:bg-cyan-400"
              >
                Sign In
              </button>
              <button
                type="button"
                onClick={() => authAction("register")}
                className="rounded-lg border border-slate-700 bg-slate-800 px-4 py-2 text-xs text-slate-200 hover:bg-slate-700"
              >
                Register
              </button>
            </div>
            {msg && <p className="text-xs text-rose-400">{msg}</p>}
          </div>
        ) : (
          <div className="space-y-4">
            <div className="flex flex-wrap gap-2">
              <input
                type="text"
                value={keyName}
                onChange={(e) => setKeyName(e.target.value)}
                placeholder="Key label (e.g. SIEM Webhook)"
                className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-100"
              />
              <button
                type="button"
                onClick={createKey}
                className="inline-flex items-center gap-1.5 rounded-lg bg-cyan-500 px-4 py-2 text-xs font-semibold text-slate-950 hover:bg-cyan-400"
              >
                <Plus className="h-3.5 w-3.5" /> Generate Key
              </button>
            </div>

            {createdKey && (
              <div className="rounded-lg border border-emerald-500/50 bg-emerald-950/40 p-3 font-mono text-xs text-emerald-200">
                <div className="mb-1 font-sans font-semibold">Copy once — never stored in plaintext:</div>
                <div className="break-all select-all">{createdKey}</div>
              </div>
            )}

            <div className="space-y-2">
              {keys.map((k) => (
                <div
                  key={k.id}
                  className="flex items-center justify-between rounded-lg border border-slate-800 bg-slate-950/70 px-3 py-2 text-xs"
                >
                  <div>
                    <span className="font-semibold text-slate-200">{k.name}</span>
                    <span className="ml-2 font-mono text-slate-400">{k.key_prefix}...</span>
                  </div>
                  <button
                    type="button"
                    onClick={() => revokeKey(k.id)}
                    className="inline-flex items-center gap-1 text-rose-400 hover:text-rose-300"
                  >
                    <Trash2 className="h-3.5 w-3.5" /> Revoke
                  </button>
                </div>
              ))}
            </div>
          </div>
        )}
      </div>

      <div className="rounded-2xl border border-slate-800 bg-slate-900/80 p-5">
        <h3 className="mb-2 text-xs font-semibold uppercase tracking-wider text-slate-400">API Quickstart</h3>
        <pre className="overflow-x-auto rounded-lg bg-slate-950 p-3 font-mono text-xs text-cyan-200">
{`curl -X POST http://localhost:8080/api/v1/scan \\
  -H "Content-Type: application/json" \\
  -H "X-API-Key: pg_live_YOUR_KEY" \\
  -d '{"url": "https://example.com/login", "deep": true}'`}
        </pre>
      </div>
    </div>
  );
}
