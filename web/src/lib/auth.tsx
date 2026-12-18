"use client";

import { createContext, useCallback, useContext, useMemo, useState, type ReactNode } from "react";
import { apiFetch } from "./api";

interface AuthContextValue {
  token: string | null;
  apiKey: string | null;
  email: string | null;
  isAuthenticated: boolean;
  authHeaders: Record<string, string>;
  login: (email: string, password: string) => Promise<void>;
  register: (email: string, password: string) => Promise<void>;
  setApiKeySession: (rawKey: string) => Promise<void>;
  logout: () => Promise<void>;
}

const AuthContext = createContext<AuthContextValue | null>(null);

export function AuthProvider({ children }: { children: ReactNode }) {
  // Keep credentials strictly in React memory (never localStorage) to minimize XSS token theft
  const [token, setToken] = useState<string | null>(null);
  const [apiKey, setApiKey] = useState<string | null>(null);
  const [email, setEmail] = useState<string | null>(null);

  const authHeaders = useMemo<Record<string, string>>(() => {
    const hdrs: Record<string, string> = {};
    if (token) {
      hdrs.Authorization = `Bearer ${token}`;
    } else if (apiKey) {
      hdrs["X-API-Key"] = apiKey;
    }
    return hdrs;
  }, [token, apiKey]);

  const login = useCallback(async (userEmail: string, password: string) => {
    const res = await apiFetch<{ access_token: string; email: string }>("/api/v1/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: userEmail, password }),
    });
    setApiKey(null);
    setToken(res.access_token);
    setEmail(res.email);
  }, []);

  const register = useCallback(async (userEmail: string, password: string) => {
    const res = await apiFetch<{ access_token: string; email: string }>("/api/v1/auth/register", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: userEmail, password }),
    });
    setApiKey(null);
    setToken(res.access_token);
    setEmail(res.email);
  }, []);

  const setApiKeySession = useCallback(async (rawKey: string) => {
    const trimmed = rawKey.trim();
    const me = await apiFetch<{ email: string }>("/api/v1/auth/me", {
      headers: { "X-API-Key": trimmed },
    });
    setToken(null);
    setApiKey(trimmed);
    setEmail(me.email);
  }, []);

  const logout = useCallback(async () => {
    if (token) {
      try {
        await apiFetch("/api/v1/auth/logout", {
          method: "POST",
          headers: { Authorization: `Bearer ${token}` },
        });
      } catch {
        // Clear local state regardless of network failure
      }
    }
    setToken(null);
    setApiKey(null);
    setEmail(null);
  }, [token]);

  const value = useMemo<AuthContextValue>(
    () => ({
      token,
      apiKey,
      email,
      isAuthenticated: Boolean(token || apiKey),
      authHeaders,
      login,
      register,
      setApiKeySession,
      logout,
    }),
    [token, apiKey, email, authHeaders, login, register, setApiKeySession, logout]
  );

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) {
    throw new Error("useAuth must be used within AuthProvider");
  }
  return ctx;
}
