import { canonicalJson, sha256Hex } from "./crypto.ts";
import { authorizeDeepLink } from "./deepLinks.ts";
import type { DeepLinkDecision } from "./deepLinks.ts";
import { PUSH_REGISTRATION_ENDPOINT } from "./contract.ts";
import type { MobileScope } from "./scope.ts";
import { secureStorageKey, validateScope } from "./scope.ts";

const MAX_PUSH_PAYLOAD_BYTES = 16384;

export type PushDecisionReason =
  | "ok"
  | "scope_mismatch"
  | "expired"
  | "digest_mismatch"
  | "deep_link_denied"
  | "invalid_payload";

export interface PushEnvelope {
  readonly notificationId: string;
  readonly targetTenantId: string;
  readonly targetIdentityId: string;
  readonly payloadDigest: string;
  readonly expiresAt: number;
  readonly deepLink: string | null;
}

export interface PushRouteDecision {
  readonly accepted: boolean;
  readonly reason: PushDecisionReason;
  readonly targetPath: string | null;
  readonly releaseAuthorized: false;
  readonly stage17Authorized: false;
  readonly productionAuthorized: false;
}

export function pushPayloadDigest(payload: Record<string, unknown>): string {
  let encoded = canonicalJson(payload);
  if (new TextEncoder().encode(encoded).length > MAX_PUSH_PAYLOAD_BYTES) {
    throw new Error("push_payload_too_large");
  }
  return sha256Hex(encoded);
}

export function parsePushEnvelope(raw: unknown): PushEnvelope {
  if (typeof raw !== "object" || raw === null) throw new Error("invalid_push_envelope");
  const record = raw as Record<string, unknown>;
  for (const key of [
    "notification_id",
    "target_tenant_id",
    "target_identity_id",
    "payload_digest",
  ]) {
    if (typeof record[key] !== "string" || record[key] === "") {
      throw new Error("invalid_push_envelope");
    }
  }
  if (typeof record.expires_at !== "string" || Number.isNaN(Date.parse(record.expires_at))) {
    throw new Error("invalid_push_expiry");
  }
  const deepLink =
    record.deep_link === null || record.deep_link === undefined
      ? null
      : typeof record.deep_link === "string"
        ? record.deep_link
        : (() => {
            throw new Error("invalid_push_deep_link");
          })();
  return {
    notificationId: String(record.notification_id),
    targetTenantId: String(record.target_tenant_id),
    targetIdentityId: String(record.target_identity_id),
    payloadDigest: String(record.payload_digest),
    expiresAt: Date.parse(String(record.expires_at)),
    deepLink,
  };
}

function routeDecision(
  accepted: boolean,
  reason: PushDecisionReason,
  targetPath: string | null = null,
): PushRouteDecision {
  return {
    accepted,
    reason,
    targetPath,
    releaseAuthorized: false,
    stage17Authorized: false,
    productionAuthorized: false,
  };
}

export function routePush(
  envelope: PushEnvelope,
  active: MobileScope,
  payload: Record<string, unknown>,
  role: string,
  now = Date.now(),
): PushRouteDecision {
  validateScope(active);
  if (
    envelope.targetTenantId !== active.tenant ||
    envelope.targetIdentityId !== active.identity
  ) {
    return routeDecision(false, "scope_mismatch");
  }
  if (now >= envelope.expiresAt) return routeDecision(false, "expired");
  let observed: string;
  try {
    observed = pushPayloadDigest(payload);
  } catch {
    return routeDecision(false, "invalid_payload");
  }
  if (observed !== envelope.payloadDigest) return routeDecision(false, "digest_mismatch");
  if (envelope.deepLink !== null) {
    const decision: DeepLinkDecision = authorizeDeepLink(envelope.deepLink, role, active);
    if (!decision.allowed || decision.normalizedPath === null) {
      return routeDecision(false, "deep_link_denied");
    }
    return routeDecision(true, "ok", decision.normalizedPath);
  }
  return routeDecision(true, "ok");
}

export interface PushRegistration {
  readonly scope: MobileScope;
  readonly platform: "android" | "ios";
  readonly deviceTokenDigest: string;
  readonly endpoint: string;
  readonly registered: boolean;
  readonly releaseAuthorized: false;
  readonly stage17Authorized: false;
  readonly productionAuthorized: false;
}

export function registrationKey(scope: MobileScope): string {
  return secureStorageKey(scope, "push_registration");
}

export function buildPushRegistration(
  scope: MobileScope,
  platform: "android" | "ios",
  deviceToken: string,
  registered = true,
): PushRegistration {
  validateScope(scope);
  if (!deviceToken) throw new Error("invalid_device_token");
  const digest = sha256Hex(deviceToken);
  return {
    scope,
    platform,
    deviceTokenDigest: digest,
    endpoint: PUSH_REGISTRATION_ENDPOINT,
    registered,
    releaseAuthorized: false,
    stage17Authorized: false,
    productionAuthorized: false,
  };
}

export function filterPushEnvelopes(
  envelopes: readonly (PushEnvelope & { readonly payload: Record<string, unknown> })[],
  active: MobileScope,
  role: string,
  now = Date.now(),
): readonly (PushEnvelope & { readonly payload: Record<string, unknown> })[] {
  return envelopes.filter((entry) => routePush(entry, active, entry.payload, role, now).accepted);
}
