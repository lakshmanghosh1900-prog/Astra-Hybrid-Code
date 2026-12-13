import { afterEach, describe, expect, it, vi } from "vitest";
import {
  CSRF_COOKIE,
  DashboardSessionStore,
  resolveDashboardPrincipal,
  SESSION_COOKIE,
  requireDashboardAuthConfig,
  sameOrigin,
  serializeCookie,
} from "../lib/server/auth";
import { canMutateDashboard } from "../lib/roles";

const config = {
  apiUrl: "http://api:8000",
  dashboardOrigin: "https://dashboard.test",
  apiToken: "server-api-token",
  loginToken: "server-login-token",
  sessionSecret: "a".repeat(32),
  sessionTtlSeconds: 3_600,
  secureCookies: true,
} as const;

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("dashboard server authentication", () => {
  it("round-trips an expiring signed session and validates CSRF", () => {
    const store = new DashboardSessionStore(config);
    const session = store.authenticate(config.loginToken, { actorId: "operator-1", role: "operator" });
    expect(session).not.toBeNull();
    if (!session) return;

    const request = new Request("https://dashboard.test/api/proxy/tasks", {
      headers: {
        cookie: [
          serializeCookie(SESSION_COOKIE, store.cookieFor(session), { httpOnly: true, secure: true, sameSite: "Lax", maxAge: 3_600 }),
          serializeCookie(CSRF_COOKIE, session.csrfToken, { httpOnly: false, secure: true, sameSite: "Lax", maxAge: 3_600 }),
        ].join("; "),
        origin: "https://dashboard.test",
        "x-astra-csrf": session.csrfToken,
      },
    });
    expect(store.sessionFrom(request)?.sessionId).toBe(session.sessionId);
    expect(store.sessionFrom(request)?.role).toBe("operator");
    expect(store.csrfMatches(request, session)).toBe(true);
    expect(sameOrigin(request)).toBe(true);
  });

  it("rejects short session secrets and cross-origin mutations", () => {
    expect(() => requireDashboardAuthConfig({
      NODE_ENV: "test",
      ASTRA_API_URL: "http://api:8000",
      ASTRA_DASHBOARD_ORIGIN: "https://dashboard.test",
      ASTRA_DASHBOARD_API_TOKEN: "api-token",
      ASTRA_DASHBOARD_LOGIN_TOKEN: "login-token",
      ASTRA_DASHBOARD_SESSION_SECRET: "too-short",
    })).toThrow(/at least 32/);
    expect(sameOrigin(new Request("https://dashboard.test/api/auth/logout", {
      method: "POST",
      headers: { origin: "https://evil.test" },
    }), "https://dashboard.test")).toBe(false);
  });

  it("fails closed on malformed cookie encoding", () => {
    const store = new DashboardSessionStore(config);
    const request = new Request("https://dashboard.test/api/proxy/tasks", {
      headers: { cookie: `${SESSION_COOKIE}=%invalid` },
    });
    expect(store.sessionFrom(request)).toBeNull();
  });

  it("binds the session to the role resolved by the Stage 13 API", async () => {
    const fetchMock = vi.fn().mockResolvedValue(Response.json({ actor_id: "reviewer-1", role: "reviewer" }));
    vi.stubGlobal("fetch", fetchMock);

    await expect(resolveDashboardPrincipal(config)).resolves.toEqual({ actorId: "reviewer-1", role: "reviewer" });
    expect(fetchMock.mock.calls[0]?.[0]).toBe("http://api:8000/api/v1/session");
    expect(new Headers(fetchMock.mock.calls[0]?.[1]?.headers).get("authorization")).toBe("Bearer server-api-token");
  });

  it("rejects unknown API roles and limits dashboard mutations to operators and admins", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(Response.json({ actor_id: "unknown", role: "root" })));
    await expect(resolveDashboardPrincipal(config)).rejects.toThrow("identity could not be verified");
    expect(canMutateDashboard("viewer")).toBe(false);
    expect(canMutateDashboard("developer")).toBe(false);
    expect(canMutateDashboard("reviewer")).toBe(false);
    expect(canMutateDashboard("operator")).toBe(true);
    expect(canMutateDashboard("admin")).toBe(true);
  });
});
