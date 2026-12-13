import { createHmac, randomBytes, timingSafeEqual } from "node:crypto";
import { isDashboardRole, type DashboardRole } from "../roles";

export const SESSION_COOKIE = "astra_dashboard_session";
export const CSRF_COOKIE = "astra_dashboard_csrf";

export type DashboardAuthConfig = {
  apiUrl: string;
  dashboardOrigin: string;
  apiToken: string;
  loginToken: string;
  sessionSecret: string;
  sessionTtlSeconds: number;
  secureCookies: boolean;
};

export type DashboardSession = {
  sessionId: string;
  csrfToken: string;
  expiresAt: number;
  actorId: string;
  role: DashboardRole;
};

export type DashboardPrincipal = { actorId: string; role: DashboardRole };

type SignedSession = Pick<DashboardSession, "sessionId" | "expiresAt">;

export async function resolveDashboardPrincipal(
  config: DashboardAuthConfig,
): Promise<DashboardPrincipal> {
  let response: Response;
  try {
    response = await fetch(`${config.apiUrl}/api/v1/session`, {
      headers: { Authorization: `Bearer ${config.apiToken}`, Accept: "application/json" },
      cache: "no-store",
      signal: AbortSignal.timeout(5_000),
      redirect: "error",
    });
  } catch {
    throw new Error("The Stage 13 API identity could not be verified.");
  }
  if (!response.ok) throw new Error("The Stage 13 API identity could not be verified.");
  let identity: unknown;
  try {
    identity = await response.json();
  } catch {
    throw new Error("The Stage 13 API identity could not be verified.");
  }
  if (typeof identity !== "object" || identity === null) {
    throw new Error("The Stage 13 API identity could not be verified.");
  }
  const value = identity as { actor_id?: unknown; role?: unknown };
  if (typeof value.actor_id !== "string" || !value.actor_id || !isDashboardRole(value.role)) {
    throw new Error("The Stage 13 API identity could not be verified.");
  }
  return { actorId: value.actor_id, role: value.role };
}

function parsePositiveInteger(value: string | undefined, fallback: number): number {
  const parsed = Number.parseInt(value ?? "", 10);
  return Number.isInteger(parsed) && parsed > 0 ? parsed : fallback;
}

export function loadDashboardAuthConfig(
  environment: NodeJS.ProcessEnv = process.env,
): DashboardAuthConfig {
  const base = environment.NEXT_PUBLIC_API_BASE_URL?.trim();
  const apiUrl = environment.ASTRA_API_URL?.trim() || (base?.startsWith("/") ? undefined : base) || "http://127.0.0.1:8000";
  const dashboardOrigin = environment.ASTRA_DASHBOARD_ORIGIN?.trim() || "";
  const apiToken = environment.ASTRA_DASHBOARD_API_TOKEN?.trim() || "";
  const loginToken = environment.ASTRA_DASHBOARD_LOGIN_TOKEN?.trim() || "";
  const sessionSecret = environment.ASTRA_DASHBOARD_SESSION_SECRET?.trim() || "";
  const secureCookies = environment.NODE_ENV === "production"
    ? true
    : environment.ASTRA_DASHBOARD_COOKIE_SECURE === "true";

  return {
    apiUrl: validateApiUrl(apiUrl),
    dashboardOrigin: dashboardOrigin ? validateOrigin(dashboardOrigin) : "",
    apiToken,
    loginToken,
    sessionSecret,
    sessionTtlSeconds: parsePositiveInteger(
      environment.ASTRA_DASHBOARD_SESSION_TTL_SECONDS,
      3_600,
    ),
    secureCookies,
  };
}

function validateApiUrl(value: string): string {
  let parsed: URL;
  try {
    parsed = new URL(value);
  } catch {
    throw new Error("ASTRA_API_URL must be an http(s) URL");
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new Error("ASTRA_API_URL must be an http(s) URL");
  }
  return parsed.toString().replace(/\/$/, "");
}

function validateOrigin(value: string): string {
  let parsed: URL;
  try {
    parsed = new URL(value);
  } catch {
    throw new Error("ASTRA_DASHBOARD_ORIGIN must be an http(s) origin");
  }
  if ((parsed.protocol !== "http:" && parsed.protocol !== "https:") || parsed.pathname !== "/"
    || parsed.search || parsed.hash || parsed.username || parsed.password) {
    throw new Error("ASTRA_DASHBOARD_ORIGIN must be an http(s) origin");
  }
  return parsed.origin;
}

export function requireDashboardAuthConfig(
  environment: NodeJS.ProcessEnv = process.env,
): DashboardAuthConfig {
  const config = loadDashboardAuthConfig(environment);
  if (!config.dashboardOrigin || !config.apiToken || !config.loginToken || !config.sessionSecret) {
    throw new Error(
      "Dashboard local authentication is not configured; set server-side ASTRA_DASHBOARD_ORIGIN, "
        + "ASTRA_DASHBOARD_API_TOKEN, ASTRA_DASHBOARD_LOGIN_TOKEN, and ASTRA_DASHBOARD_SESSION_SECRET.",
    );
  }
  if (config.sessionSecret.length < 32) {
    throw new Error("ASTRA_DASHBOARD_SESSION_SECRET must be at least 32 characters");
  }
  return config;
}

function safeEqual(left: string, right: string): boolean {
  const leftHash = createHmac("sha256", "astra-dashboard-compare").update(left).digest();
  const rightHash = createHmac("sha256", "astra-dashboard-compare").update(right).digest();
  return timingSafeEqual(leftHash, rightHash);
}

function signPayload(payload: string, secret: string): string {
  return createHmac("sha256", secret).update(payload).digest("base64url");
}

function encodeSession(session: SignedSession, secret: string): string {
  const payload = Buffer.from(JSON.stringify(session), "utf8").toString("base64url");
  return `${payload}.${signPayload(payload, secret)}`;
}

function decodeSession(value: string, secret: string): SignedSession | null {
  const [payload, signature] = value.split(".");
  if (!payload || !signature || !safeEqual(signature, signPayload(payload, secret))) {
    return null;
  }
  try {
    const parsed = JSON.parse(Buffer.from(payload, "base64url").toString("utf8")) as Partial<SignedSession>;
    if (
      typeof parsed.sessionId !== "string"
      || !parsed.sessionId
      || typeof parsed.expiresAt !== "number"
      || !Number.isSafeInteger(parsed.expiresAt)
    ) {
      return null;
    }
    return { sessionId: parsed.sessionId, expiresAt: parsed.expiresAt };
  } catch {
    return null;
  }
}

function readCookie(request: Request, name: string): string | null {
  const cookieHeader = request.headers.get("cookie") ?? "";
  for (const value of cookieHeader.split(";")) {
    const separator = value.indexOf("=");
    if (separator < 0) continue;
    const key = value.slice(0, separator).trim();
    if (key === name) {
      try {
        return decodeURIComponent(value.slice(separator + 1).trim());
      } catch {
        return null;
      }
    }
  }
  return null;
}

function cookieValue(value: string): string {
  return encodeURIComponent(value);
}

export function serializeCookie(
  name: string,
  value: string,
  options: {
    httpOnly: boolean;
    secure: boolean;
    sameSite: "Lax" | "Strict";
    maxAge: number;
  },
): string {
  return [
    `${name}=${cookieValue(value)}`,
    "Path=/",
    `Max-Age=${options.maxAge}`,
    `SameSite=${options.sameSite}`,
    ...(options.httpOnly ? ["HttpOnly"] : []),
    ...(options.secure ? ["Secure"] : []),
  ].join("; ");
}

export function clearCookie(name: string, secure: boolean): string {
  return serializeCookie(name, "", {
    httpOnly: name === SESSION_COOKIE,
    secure,
    sameSite: "Lax",
    maxAge: 0,
  });
}

export class DashboardSessionStore {
  private readonly sessions = new Map<string, DashboardSession>();

  constructor(private readonly config: DashboardAuthConfig) {}

  acceptsLoginToken(loginToken: string): boolean {
    return safeEqual(loginToken, this.config.loginToken);
  }

  authenticate(loginToken: string, principal: DashboardPrincipal): DashboardSession | null {
    if (!safeEqual(loginToken, this.config.loginToken)) return null;
    if (!isDashboardRole(principal.role) || !principal.actorId) return null;
    const now = Math.floor(Date.now() / 1_000);
    const session: DashboardSession = {
      sessionId: randomBytes(32).toString("base64url"),
      csrfToken: randomBytes(32).toString("base64url"),
      expiresAt: now + this.config.sessionTtlSeconds,
      actorId: principal.actorId,
      role: principal.role,
    };
    this.sessions.set(session.sessionId, session);
    return session;
  }

  cookieFor(session: DashboardSession): string {
    return encodeSession(
      { sessionId: session.sessionId, expiresAt: session.expiresAt },
      this.config.sessionSecret,
    );
  }

  sessionFrom(request: Request): DashboardSession | null {
    const cookie = readCookie(request, SESSION_COOKIE);
    if (!cookie) return null;
    const signed = decodeSession(cookie, this.config.sessionSecret);
    if (!signed) return null;
    const session = this.sessions.get(signed.sessionId);
    const now = Math.floor(Date.now() / 1_000);
    if (!session || session.expiresAt !== signed.expiresAt || session.expiresAt <= now) {
      this.sessions.delete(signed.sessionId);
      return null;
    }
    return session;
  }

  revoke(request: Request): void {
    const session = this.sessionFrom(request);
    if (session) this.sessions.delete(session.sessionId);
  }

  csrfMatches(request: Request, session: DashboardSession): boolean {
    const cookieToken = readCookie(request, CSRF_COOKIE);
    const headerToken = request.headers.get("x-astra-csrf");
    return Boolean(cookieToken && headerToken)
      && safeEqual(cookieToken ?? "", session.csrfToken)
      && safeEqual(headerToken ?? "", session.csrfToken);
  }
}

const registry = globalThis as typeof globalThis & {
  astraDashboard?: { key: string; store: DashboardSessionStore };
};

export function getDashboardSessionStore(
  config: DashboardAuthConfig = requireDashboardAuthConfig(),
): DashboardSessionStore {
  const key = JSON.stringify(config);
  if (registry.astraDashboard?.key !== key) {
    registry.astraDashboard = { key, store: new DashboardSessionStore(config) };
  }
  return registry.astraDashboard.store;
}

export function sameOrigin(request: Request, expectedOrigin?: string): boolean {
  const origin = request.headers.get("origin");
  if (!origin) return false;
  try {
    if (expectedOrigin) return new URL(origin).origin === expectedOrigin;
    const requestUrl = new URL(request.url);
    const host = request.headers.get("host");
    if (host) requestUrl.host = host;
    return new URL(origin).origin === requestUrl.origin;
  } catch {
    return false;
  }
}

export function dashboardCookieHeaders(
  config: DashboardAuthConfig,
  store: DashboardSessionStore,
  session: DashboardSession,
): string[] {
  return [
    serializeCookie(SESSION_COOKIE, store.cookieFor(session), {
      httpOnly: true,
      secure: config.secureCookies,
      sameSite: "Lax",
      maxAge: config.sessionTtlSeconds,
    }),
    serializeCookie(CSRF_COOKIE, session.csrfToken, {
      httpOnly: false,
      secure: config.secureCookies,
      sameSite: "Lax",
      maxAge: config.sessionTtlSeconds,
    }),
  ];
}
