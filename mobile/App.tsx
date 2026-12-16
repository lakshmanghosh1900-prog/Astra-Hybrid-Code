import React, { useCallback, useEffect, useMemo, useState } from "react";
import {
  ActivityIndicator,
  Button,
  SafeAreaView,
  ScrollView,
  StyleSheet,
  Switch,
  Text,
  TextInput,
  View,
} from "react-native";

import { MobileApiClient } from "./src/core/apiClient.ts";
import { authorizeDeepLink } from "./src/core/deepLinks.ts";
import { DurableOfflineQueue } from "./src/core/queue.ts";
import { pushPayloadDigest, routePush } from "./src/core/push.ts";
import { ScopedSecureStorage } from "./src/core/secureStorage.ts";
import { SessionController } from "./src/core/sessionController.ts";
import type { MobileScope } from "./src/core/scope.ts";
import { ExpoSecureStoreBackend } from "./src/native/expoSecureStorage.ts";
import { ExpoSqliteQueueBackend } from "./src/native/expoSqliteBackend.ts";
import { deviceTokenDigest } from "./src/native/notifications.ts";

const API_BASE_URL = "http://10.0.2.2:8000";
const CONTRACT_VERSION = "v1";
const EMPTY_SCOPE: MobileScope = { tenant: "demo", identity: "alice" };

export default function App(): React.JSX.Element {
  const [tenant, setTenant] = useState(EMPTY_SCOPE.tenant);
  const [identity, setIdentity] = useState(EMPTY_SCOPE.identity);
  const [token, setToken] = useState("");
  const [role, setRole] = useState("developer");
  const [status, setStatus] = useState("Signed out");
  const [offline, setOffline] = useState(true);
  const [pending, setPending] = useState(0);
  const [deepLink, setDeepLink] = useState("");
  const [busy, setBusy] = useState(false);

  const backend = useMemo(() => new ExpoSecureStoreBackend(), []);
  const storage = useMemo(() => new ScopedSecureStorage(backend, "expo-secure-store"), [backend]);
  const queueBackend = useMemo(() => new ExpoSqliteQueueBackend(), []);
  const api = useMemo(() => new MobileApiClient(API_BASE_URL), []);
  const [activeScope, setActiveScope] = useState<MobileScope | null>(null);

  const queue = useMemo(
    () =>
      activeScope
        ? new DurableOfflineQueue(activeScope, queueBackend, undefined, () => Date.now())
        : null,
    [activeScope, queueBackend],
  );

  const controller = useMemo(
    () =>
      new SessionController({
        storage,
        stopNetworkSync: () => setOffline(true),
        clearMemoryCache: () => setStatus("Memory cache cleared"),
        clearLocalCache: async () => {
          if (activeScope) await queueBackend.wipeScopeDatabase(activeScope);
          setPending(0);
        },
        resetAppState: async () => {
          if (activeScope) await queueBackend.wipeScopeDatabase(activeScope);
          setDeepLink("");
          setPending(0);
          setOffline(true);
        },
        quarantineOfflineQueue: async (previous, next) => {
          if (!queue) {
            return {
              active: next,
              quarantined: [],
              requiresExplicitConfirmation: true,
              releaseAuthorized: false,
              stage17Authorized: false,
              productionAuthorized: false,
            };
          }
          void previous;
          return queue.quarantineForSwitch(previous, next);
        },
        setActiveScope: (scope) => setActiveScope(scope),
      }),
    [activeScope, queue, queueBackend, storage],
  );

  useEffect(() => {
    if (!queue) return;
    queue.pending({ tenant, identity }).then(
      (writes) => setPending(writes.length),
      () => setPending(0),
    );
  }, [identity, queue, tenant]);

  const login = useCallback(async () => {
    setBusy(true);
    try {
      const scope = { tenant, identity };
      api.setToken(token);
      const session = await api.session();
      if (session.tenant_id !== tenant || session.identity_id !== identity) {
        throw new Error("authenticated_scope_mismatch");
      }
      await controller.login(scope, token, 3600);
      setRole(session.role);
      setStatus(`Signed in as ${session.role} (${session.tenant_id}/${session.identity_id})`);
    } catch (error) {
      setStatus(error instanceof Error ? error.message : "login_failed");
    } finally {
      setBusy(false);
    }
  }, [api, controller, identity, tenant, token]);

  const logout = useCallback(async () => {
    setBusy(true);
    try {
      await controller.logout();
      api.setToken(null);
      setToken("");
      setStatus("Logged out; scoped state wiped");
    } catch (error) {
      setStatus(error instanceof Error ? error.message : "logout_failed");
    } finally {
      setBusy(false);
    }
  }, [api, controller]);

  const syncQueue = useCallback(async () => {
    if (!queue || !activeScope) return;
    setBusy(true);
    try {
      const result = await queue.drain((write, key) =>
        api
          .mobileWrite(activeScope, "task:create", write.payloadDigest, key)
          .then((response) => response.status),
      );
      setPending(result.queuePending);
      setStatus(
        `Drained ${result.applied.length}; pending ${result.queuePending}; circuit ${result.circuitState}`,
      );
    } catch (error) {
      setStatus(error instanceof Error ? error.message : "drain_failed");
    } finally {
      setBusy(false);
    }
  }, [activeScope, api, queue]);

  const enqueueSample = useCallback(async () => {
    if (!queue || !activeScope) return;
    const payloadDigest = pushPayloadDigest({ task: `task-${Date.now()}`, offline });
    await queue.enqueueOperation({
      method: "POST",
      path: "/api/mobile/writes/task%3Acreate",
      payloadDigest,
      contractVersion: CONTRACT_VERSION,
      clientSequenceId: Date.now(),
    });
    setPending((await queue.pending(activeScope)).length);
    setStatus("Queued write with stable idempotency key");
  }, [activeScope, offline, queue]);

  const registerPush = useCallback(async () => {
    if (!activeScope) return;
    setBusy(true);
    try {
      const digest = await deviceTokenDigest();
      await api.registerPush(activeScope, "android", digest);
      setStatus("Push registration stored (digest only)");
    } catch (error) {
      setStatus(error instanceof Error ? error.message : "push_registration_failed");
    } finally {
      setBusy(false);
    }
  }, [activeScope, api]);

  const checkDeepLink = useCallback(() => {
    if (!activeScope) return;
    const decision = authorizeDeepLink(deepLink, role, activeScope);
    setStatus(
      decision.allowed && decision.normalizedPath
        ? `Authorized route ${decision.normalizedPath}`
        : `Deep link denied: ${decision.reason}`,
    );
  }, [activeScope, deepLink, role]);

  const pendingNotificationDecision = useCallback(() => {
    if (!activeScope) return;
    const payload = { status: "updated" };
    const envelope = {
      notificationId: "demo",
      targetTenantId: activeScope.tenant,
      targetIdentityId: activeScope.identity,
      payloadDigest: pushPayloadDigest(payload),
      expiresAt: Date.now() + 60000,
      deepLink: deepLink || null,
    };
    const decision = routePush(envelope, activeScope, payload, role);
    setStatus(
      decision.accepted
        ? `Notification accepted${decision.targetPath ? ` -> ${decision.targetPath}` : ""}`
        : `Notification dropped: ${decision.reason}`,
    );
  }, [activeScope, deepLink, role]);

  return (
    <SafeAreaView style={styles.root}>
      <ScrollView contentContainerStyle={styles.content}>
        <Text style={styles.title}>Astra Mobile</Text>
        <Text style={styles.subtitle}>
          W9.7 client scaffold (release/stage17/production locked false)
        </Text>

        <Text style={styles.label}>Tenant</Text>
        <TextInput style={styles.input} value={tenant} onChangeText={setTenant} autoCapitalize="none" />
        <Text style={styles.label}>Identity</Text>
        <TextInput style={styles.input} value={identity} onChangeText={setIdentity} autoCapitalize="none" />
        <Text style={styles.label}>Bearer token</Text>
        <TextInput
          style={styles.input}
          value={token}
          onChangeText={setToken}
          secureTextEntry
          autoCapitalize="none"
        />
        <Text style={styles.label}>Active role: {role}</Text>

        <View style={styles.row}>
          <Button title="Sign in" onPress={() => void login()} disabled={busy} />
          <Button title="Logout + wipe" onPress={() => void logout()} disabled={busy || !activeScope} />
        </View>
        <View style={styles.row}>
          <Button title="Queue write" onPress={() => void enqueueSample()} disabled={!queue} />
          <Button title="Drain queue" onPress={() => void syncQueue()} disabled={!queue || busy} />
        </View>
        <View style={styles.row}>
          <Button title="Register push" onPress={() => void registerPush()} disabled={!activeScope || busy} />
          <Button title="Check push" onPress={pendingNotificationDecision} disabled={!activeScope} />
        </View>

        <Text style={styles.label}>Deep link</Text>
        <TextInput
          style={styles.input}
          value={deepLink}
          onChangeText={setDeepLink}
          autoCapitalize="none"
          placeholder="astra://tasks/1"
        />
        <Button title="Authorize deep link" onPress={checkDeepLink} disabled={!activeScope} />

        <View style={styles.row}>
          <Text>Offline mode</Text>
          <Switch value={offline} onValueChange={setOffline} />
        </View>
        <Text style={styles.status}>Pending writes: {pending}</Text>
        {busy ? <ActivityIndicator /> : null}
        <Text style={styles.status}>{status}</Text>
      </ScrollView>
    </SafeAreaView>
  );
}

const styles = StyleSheet.create({
  root: { flex: 1, backgroundColor: "#0f172a" },
  content: { padding: 20, gap: 8 },
  title: { color: "#f8fafc", fontSize: 28, fontWeight: "700" },
  subtitle: { color: "#94a3b8", fontSize: 13, marginBottom: 12 },
  label: { color: "#e2e8f0", marginTop: 8 },
  input: {
    backgroundColor: "#1e293b",
    color: "#f8fafc",
    borderRadius: 8,
    paddingHorizontal: 12,
    paddingVertical: 8,
  },
  row: { flexDirection: "row", gap: 12, marginTop: 12, alignItems: "center" },
  status: { color: "#cbd5e1", marginTop: 12 },
});
