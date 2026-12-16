import * as Crypto from "expo-crypto";
import * as Linking from "expo-linking";
import * as Notifications from "expo-notifications";

import { authorizeDeepLink } from "../core/deepLinks.ts";
import type { DeepLinkDecision } from "../core/deepLinks.ts";
import { parsePushEnvelope, pushPayloadDigest, routePush } from "../core/push.ts";
import type { PushEnvelope, PushRouteDecision } from "../core/push.ts";
import type { MobileScope } from "../core/scope.ts";

Notifications.setNotificationHandler({
  handleNotification: async () => ({
    shouldShowBanner: false,
    shouldShowList: false,
    shouldPlaySound: false,
    shouldSetBadge: false,
  }),
});

export async function deviceTokenDigest(): Promise<string> {
  const token = await Notifications.getDevicePushTokenAsync();
  const value = typeof token.data === "string" ? token.data : JSON.stringify(token.data);
  if (!value) throw new Error("missing_device_token");
  return Crypto.digestStringAsync(Crypto.CryptoDigestAlgorithm.SHA256, value);
}

export interface ParsedNotification {
  readonly envelope: PushEnvelope;
  readonly payload: Record<string, unknown>;
}

export function parseNotificationData(data: unknown, now = Date.now()): ParsedNotification | null {
  if (typeof data !== "object" || data === null) return null;
  const record = data as Record<string, unknown>;
  if (typeof record.expires_at === "number") {
    record.expires_at = new Date(record.expires_at).toISOString();
  }
  if (typeof record.payload === "object" && record.payload !== null) {
    const payload = record.payload as Record<string, unknown>;
    if (record.payload_digest === undefined) {
      record.payload_digest = pushPayloadDigest(payload);
    }
    void now;
    return { envelope: parsePushEnvelope(record), payload };
  }
  return null;
}

export function filterNotification(
  notification: ParsedNotification,
  active: MobileScope,
  role: string,
  now = Date.now(),
): PushRouteDecision {
  return routePush(notification.envelope, active, notification.payload, role, now);
}

export async function handleIncomingDeepLink(
  url: string,
  active: MobileScope,
  role: string,
): Promise<DeepLinkDecision> {
  const parsed = Linking.parse(url);
  if (parsed.scheme !== "astra") {
    return authorizeDeepLink(`https://rejected/${parsed.path ?? ""}`, role, active);
  }
  return authorizeDeepLink(url, role, active);
}

export async function subscribeNotificationResponses(
  active: MobileScope,
  role: string,
  onAuthorizedPath: (path: string) => void,
): Promise<{ remove: () => void }> {
  const subscription = Notifications.addNotificationResponseReceivedListener((response) => {
    const url = response.notification.request.content.data?.deep_link;
    if (typeof url !== "string") return;
    const decision = authorizeDeepLink(url, role, active);
    if (decision.allowed && decision.normalizedPath) onAuthorizedPath(decision.normalizedPath);
  });
  return { remove: () => subscription.remove() };
}
