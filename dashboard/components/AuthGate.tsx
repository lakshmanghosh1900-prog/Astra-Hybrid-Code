"use client";

import { createContext, type FormEvent, type ReactNode, useContext, useEffect, useState } from "react";
import Link from "next/link";
import { denied } from "../lib/api";
import { canAccessAuditAndCost, isDashboardRole, type DashboardRole } from "../lib/roles";

type AuthState = "loading" | "anonymous" | "authenticated" | "error";
export type DashboardIdentity = { actorId: string; role: DashboardRole };

const DashboardIdentityContext = createContext<DashboardIdentity | null>(null);

export function useDashboardIdentity(): DashboardIdentity {
  const identity = useContext(DashboardIdentityContext);
  if (!identity) throw new Error("Dashboard identity is unavailable.");
  return identity;
}

function dashboardIdentity(value: unknown): DashboardIdentity | undefined {
  if (typeof value !== "object" || value === null) return undefined;
  const session = value as { actorId?: unknown; role?: unknown };
  if (typeof session.actorId !== "string" || !session.actorId || !isDashboardRole(session.role)) {
    return undefined;
  }
  return { actorId: session.actorId, role: session.role };
}

async function responseMessage(response: Response, fallback: string): Promise<string> {
  if (response.status === 401 || response.status === 403) return denied(response.status);
  try {
    const body = await response.json() as { detail?: unknown };
    return typeof body.detail === "string" ? body.detail : fallback;
  } catch {
    return fallback;
  }
}

function csrfToken(): string | undefined {
  const prefix = "astra_dashboard_csrf=";
  const value = document.cookie
    .split(";")
    .map((cookie) => cookie.trim())
    .find((cookie) => cookie.startsWith(prefix))
    ?.slice(prefix.length);
  try {
    return value ? decodeURIComponent(value) : undefined;
  } catch {
    return undefined;
  }
}

export function AuthGate({ children }: { children: ReactNode }) {
  const [state, setState] = useState<AuthState>("loading");
  const [loginToken, setLoginToken] = useState("");
  const [identity, setIdentity] = useState<DashboardIdentity>();
  const [error, setError] = useState<string>();
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    let active = true;
    void fetch("/api/auth/session", { credentials: "same-origin", cache: "no-store" })
      .then(async (response) => {
        if (!active) return;
        if (response.status === 401) {
          setState("anonymous");
          return;
        }
        const session = response.ok ? dashboardIdentity(await response.json()) : undefined;
        if (!session) {
          setState("error");
          setError(response.status === 403 ? denied(403) : "Dashboard authentication or API identity is unavailable.");
          return;
        }
        setIdentity(session);
        setState("authenticated");
      })
      .catch(() => {
        if (active) {
          setState("error");
          setError("Dashboard authentication is unavailable.");
        }
      });
    return () => {
      active = false;
    };
  }, []);

  async function login(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setBusy(true);
    setError(undefined);
    try {
      const response = await fetch("/api/auth/login", {
        method: "POST",
        credentials: "same-origin",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ loginToken }),
      });
      if (!response.ok) {
        setError(await responseMessage(response, "Login failed."));
        setState("anonymous");
        return;
      }
      const session = dashboardIdentity(await response.json());
      if (!session) {
        setError("Dashboard authentication or API identity is unavailable.");
        setState("error");
        return;
      }
      setIdentity(session);
      setLoginToken("");
      setState("authenticated");
    } catch {
      setError("Dashboard authentication is unavailable.");
      setState("error");
    } finally {
      setBusy(false);
    }
  }

  async function logout() {
    setBusy(true);
    setError(undefined);
    try {
      const csrf = csrfToken();
      const response = await fetch("/api/auth/logout", {
        method: "POST",
        credentials: "same-origin",
        headers: csrf ? { "X-Astra-CSRF": csrf } : undefined,
      });
      if (!response.ok) {
        setError(await responseMessage(response, "Logout failed."));
        return;
      }
      setIdentity(undefined);
      setState("anonymous");
    } catch {
      setError("Dashboard authentication is unavailable.");
      setState("error");
    } finally {
      setBusy(false);
    }
  }

  if (state === "loading") {
    return <main className="mx-auto min-h-screen max-w-2xl px-6 py-16"><p role="status">Checking dashboard session…</p></main>;
  }

  if (state !== "authenticated" || !identity) {
    return <main className="mx-auto min-h-screen max-w-md px-6 py-16">
      <h1 className="text-3xl font-bold">Astra Coder</h1>
      <p className="mt-2 text-slate-400">Sign in to review tasks and independent evidence.</p>
      {error && <p role="alert" className="mt-4 rounded border border-rose-700 bg-rose-950/40 p-3 text-rose-200">{error}</p>}
      <form onSubmit={(event) => void login(event)} className="mt-6 space-y-4">
        <label className="block text-sm font-medium" htmlFor="dashboard-login-token">Dashboard login token</label>
        <input
          id="dashboard-login-token"
          type="password"
          autoComplete="current-password"
          value={loginToken}
          onChange={(event) => setLoginToken(event.target.value)}
          required
          className="w-full rounded-md border border-slate-700 bg-slate-950 px-3 py-2"
        />
        <button type="submit" disabled={busy} className="rounded-md bg-sky-600 px-4 py-2 font-medium disabled:opacity-60">
          {busy ? "Signing in…" : "Sign in"}
        </button>
      </form>
    </main>;
  }

  return <DashboardIdentityContext.Provider value={identity}>
    <nav aria-label="Dashboard navigation" className="flex h-12 items-center gap-3 overflow-x-auto whitespace-nowrap border-b border-zinc-800 px-4 text-sm">
      <Link href="/" className="font-bold text-cyan-300">&gt;_ Astra</Link>
      <Link href="/tasks" className="text-sm hover:text-sky-300">Tasks</Link>
      {canAccessAuditAndCost(identity.role) && <>
        <Link href="/audit" className="text-sm hover:text-sky-300">Audit</Link>
        <Link href="/cost" className="text-sm hover:text-sky-300">Cost</Link>
      </>}
      <span className="ml-auto text-xs text-slate-400">Role: {identity.role}</span>
      <button type="button" onClick={() => void logout()} disabled={busy} className="rounded-md border border-slate-700 px-3 py-2 text-sm disabled:opacity-60">
        {busy ? "Signing out…" : "Sign out"}
      </button>
    </nav>
    {error && <p role="alert">{error}</p>}
    {children}
  </DashboardIdentityContext.Provider>;
}
