import type { MobileScope } from "./scope.ts";

export type DeepLinkReason =
  | "ok"
  | "invalid_scheme"
  | "invalid_path"
  | "role_denied"
  | "scope_override";

export interface DeepLinkDecision {
  readonly allowed: boolean;
  readonly normalizedPath: string | null;
  readonly reason: DeepLinkReason;
  readonly releaseAuthorized: false;
  readonly stage17Authorized: false;
  readonly productionAuthorized: false;
}

const DEEP_LINK_PATH = /^\/(?:tasks|audit|settings)(?:\/[A-Za-z0-9._-]{1,64})?$/;
const FORBIDDEN_QUERY_KEYS = new Set(["tenant", "tenant_id", "identity", "identity_id", "actor_id"]);
export const DEFAULT_DEEP_LINK_ROLES: Readonly<Record<string, readonly string[]>> = {
  "/tasks": ["developer", "reviewer", "operator", "admin"],
  "/audit": ["reviewer", "operator", "admin"],
  "/settings": ["admin"],
};

function deny(reason: DeepLinkReason): DeepLinkDecision {
  return {
    allowed: false,
    normalizedPath: null,
    reason,
    releaseAuthorized: false,
    stage17Authorized: false,
    productionAuthorized: false,
  };
}

export function authorizeDeepLink(
  deepLink: string,
  role: string,
  active?: MobileScope,
  roles: Readonly<Record<string, readonly string[]>> = DEFAULT_DEEP_LINK_ROLES,
): DeepLinkDecision {
  void active;
  if (deepLink.length > 2048 || [...deepLink].some((char) => char.charCodeAt(0) < 32)) {
    return deny("invalid_path");
  }
  if (!deepLink.startsWith("astra://")) return deny("invalid_scheme");
  const remainder = deepLink.slice("astra://".length);
  const hashIndex = remainder.indexOf("#");
  if (hashIndex >= 0) return deny("scope_override");
  const queryIndex = remainder.indexOf("?");
  const authorityAndPath = queryIndex >= 0 ? remainder.slice(0, queryIndex) : remainder;
  const query = queryIndex >= 0 ? remainder.slice(queryIndex + 1) : "";
  if (authorityAndPath.includes("@")) return deny("invalid_scheme");
  if (/^[^/]*:\d/.test(authorityAndPath)) return deny("invalid_path");
  const path = authorityAndPath.startsWith("/") ? authorityAndPath : `/${authorityAndPath}`;
  if (path.includes("..") || path.includes("\\") || !DEEP_LINK_PATH.test(path)) {
    return deny("invalid_path");
  }
  for (const pair of query.split("&")) {
    if (!pair) continue;
    const rawKey = pair.split("=", 1)[0];
    let key: string;
    try {
      key = decodeURIComponent(rawKey.replace(/\+/g, " "));
    } catch {
      return deny("invalid_path");
    }
    if (FORBIDDEN_QUERY_KEYS.has(key.toLowerCase())) return deny("scope_override");
  }
  const base = `/${path.replace(/^\/+|\/+$/g, "").split("/", 1)[0]}`;
  const allowedRoles = roles[base] ?? [];
  if (!allowedRoles.includes(role)) return deny("role_denied");
  return {
    allowed: true,
    normalizedPath: path,
    reason: "ok",
    releaseAuthorized: false,
    stage17Authorized: false,
    productionAuthorized: false,
  };
}
