import {
  getDashboardSessionStore,
  requireDashboardAuthConfig,
  sameOrigin,
} from "../../../../lib/server/auth";
import { canAccessAuditAndCost, canMutateDashboard } from "../../../../lib/roles";
import { redactSensitive } from "../../../../lib/display";

type RouteContext = { params: Promise<{ path?: string[] }> };

function jsonResponse(body: unknown, status: number): Response {
  return Response.json(body, {
    status,
    headers: { "Cache-Control": "no-store" },
  });
}

async function proxy(request: Request, context: RouteContext, method: "GET" | "POST") {
  let config;
  let store;
  try {
    config = requireDashboardAuthConfig();
    store = getDashboardSessionStore(config);
  } catch {
    return jsonResponse({ detail: "dashboard authentication is unavailable" }, 503);
  }

  const session = store.sessionFrom(request);
  if (!session) return jsonResponse({ detail: "authentication required" }, 401);
  if (method === "POST") {
    if (!sameOrigin(request, config.dashboardOrigin)) {
      return jsonResponse({ detail: "same-origin request required" }, 403);
    }
    if (!store.csrfMatches(request, session)) {
      return jsonResponse({ detail: "CSRF validation failed" }, 403);
    }
    if (!canMutateDashboard(session.role)) {
      return jsonResponse({ detail: "role is not permitted to perform dashboard mutations" }, 403);
    }
  }

  const segments = (await context.params).path ?? [];
  if (!segments.length || segments.some((segment) => !segment || segment === "." || segment === "..")) {
    return jsonResponse({ detail: "invalid API path" }, 400);
  }
  const path = segments.join("/");
  const report = /^api\/v1\/(audit\/(events|verify)|cost\/report)$/.test(path);
  const allowed = method === "GET"
    ? report || /^api\/v1\/tasks(\/[a-f0-9-]{36}(\/(events|diff|result))?)?$/i.test(path)
    : path === "api/v1/tasks" || /^api\/v1\/tasks\/[a-f0-9-]{36}\/(approve|deny|cancel)$/i.test(path);
  if (!allowed) return jsonResponse({ detail: "Unknown dashboard operation" }, 404);
  if (report && !canAccessAuditAndCost(session.role)) return jsonResponse({ detail: "Access denied" }, 403);
  const upstreamUrl = `${config.apiUrl}/${path}${new URL(request.url).search}`;
  const headers = new Headers({ Authorization: `Bearer ${config.apiToken}` });
  for (const name of ["accept", "content-type", "last-event-id"]) {
    const value = request.headers.get(name);
    if (value) headers.set(name, value);
  }

  try {
    let body: string | undefined;
    if (method === "POST") {
      const input = await request.json().catch(() => null);
      if (!input || typeof input !== "object" || Array.isArray(input)) {
        return jsonResponse({ detail: "Invalid action" }, 400);
      }
      const approver_id = process.env.ASTRA_DASHBOARD_APPROVER_ID || input.approver_id;
      body = JSON.stringify(path === "api/v1/tasks"
        ? { prompt: input.prompt, repo_path: input.repo_path, approver_id }
        : { reason: path.endsWith("/deny") ? input.reason : undefined, approver_id });
      headers.set("content-type", "application/json");
    }
    const upstream = await fetch(upstreamUrl, {
      method,
      headers,
      body,
      redirect: "error",
      signal: request.signal,
      cache: "no-store",
    });
    if (!upstream.ok || !path.endsWith("/events") || report) {
      return jsonResponse(redactSensitive(await upstream.json()), upstream.status);
    }
    const responseHeaders = new Headers({ "Cache-Control": "no-store" });
    const contentType = upstream.headers.get("content-type");
    if (contentType) responseHeaders.set("content-type", contentType);
    return new Response(upstream.body, {
      status: upstream.status,
      headers: responseHeaders,
    });
  } catch {
    return jsonResponse({ detail: "Astra API is unavailable" }, 502);
  }
}

export function GET(request: Request, context: RouteContext) {
  return proxy(request, context, "GET");
}

export function POST(request: Request, context: RouteContext) {
  return proxy(request, context, "POST");
}
