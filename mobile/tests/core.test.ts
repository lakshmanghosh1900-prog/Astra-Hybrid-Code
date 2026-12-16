import assert from "node:assert/strict";
import { test } from "node:test";

import { MobileApiClient } from "../src/core/apiClient.ts";
import {
  SHARED_BACKEND_CONTRACT,
  parseSessionContract,
  sealBackendContract,
  verifyBackendContract,
} from "../src/core/contract.ts";
import { canonicalJson, sha256Hex } from "../src/core/crypto.ts";
import { authorizeDeepLink } from "../src/core/deepLinks.ts";
import { classifyStatus, createQueuedWrite, idempotencyKey } from "../src/core/idempotency.ts";
import { parsePushEnvelope, pushPayloadDigest, routePush } from "../src/core/push.ts";
import { DurableOfflineQueue, MemoryQueueBackend } from "../src/core/queue.ts";
import type { MobileScope } from "../src/core/scope.ts";
import { localStoreName, secureStorageKey, validateScope } from "../src/core/scope.ts";
import {
  MemorySecureBackend,
  ScopedSecureStorage,
  SecureStorageFailure,
  SessionLifecycle,
} from "../src/core/secureStorage.ts";
import { SessionController } from "../src/core/sessionController.ts";
import { TenantPartition, MemoryPartitionBackend } from "../src/core/tenant.ts";
import { WIPE_SEQUENCE, executeSessionWipe, planSessionWipe } from "../src/core/wipe.ts";

const ALICE_A: MobileScope = { tenant: "tenant-a", identity: "alice" };
const ALICE_B: MobileScope = { tenant: "tenant-b", identity: "alice" };
const DIGEST_A = "a".repeat(64);
const DIGEST_B = "b".repeat(64);

test("crypto matches known SHA-256 vectors and canonical JSON", () => {
  assert.equal(
    sha256Hex("abc"),
    "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
  );
  assert.equal(
    sha256Hex(""),
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
  );
  assert.equal(canonicalJson({ b: 1, a: { d: 2, c: 3 } }), '{"a":{"c":3,"d":2},"b":1}');
});

test("backend contract digest matches shared Python contract value", () => {
  const contract = sealBackendContract();
  assert.equal(verifyBackendContract(contract), true);
  assert.equal(SHARED_BACKEND_CONTRACT.apiVersion, "v1");
  assert.equal(
    contract.contractDigest,
    "2a15145ed3e512a082bbb6987b6eccf312d3ae1f999af1def3ccc00cf8a9decb",
  );
});

test("scope validation, namespaced keys and local partition names", () => {
  assert.throws(() => validateScope({ tenant: "bad:name", identity: "alice" }), /invalid_scope_component/);
  assert.equal(secureStorageKey(ALICE_A, "session_token"), "astra:tenant-a:alice:session_token");
  assert.equal(localStoreName(ALICE_A), "astra_tenant-a_alice.db");
  assert.throws(() => secureStorageKey(ALICE_A, "Bad-Name"), /invalid_storage_key_name/);
});

test("secure storage session lifecycle rotates, expires and wipes only its scope", async () => {
  let now = 1_000_000;
  const backend = new MemorySecureBackend();
  const storage = new ScopedSecureStorage(backend, "memory");
  const lifecycle = new SessionLifecycle(storage, () => now);
  const issued = await lifecycle.issue(ALICE_A, "token-one", 60);
  assert.equal(issued.generation, 1);
  assert.notEqual(issued.tokenDigest, "token-one");
  assert.deepEqual(await backend.keys("astra:tenant-a:alice:"), [
    "astra:tenant-a:alice:session_token",
  ]);
  await assert.rejects(() => lifecycle.issue(ALICE_A, "token-two", 60), /session_already_active/);
  const rotated = await lifecycle.rotate(ALICE_A, "token-one", "token-two", 60);
  assert.equal(rotated.generation, 2);
  await assert.rejects(() => lifecycle.validate(ALICE_A, "token-one"), /token_mismatch/);
  assert.equal((await lifecycle.validate(ALICE_A, "token-two")).generation, 2);
  await assert.rejects(() => lifecycle.validate(ALICE_B, "token-two"), /session_missing/);
  now += 61000;
  await assert.rejects(() => lifecycle.validate(ALICE_A, "token-two"), /session_expired_or_revoked/);
  await lifecycle.issue(ALICE_A, "token-three", 60);
  await lifecycle.logout(ALICE_A);
  assert.deepEqual(await backend.keys("astra:tenant-a:alice:"), []);
});

test("secure storage fails closed on unavailable backend and corrupt records", async () => {
  const unavailable = new ScopedSecureStorage(new MemorySecureBackend(), "memory", false);
  await assert.rejects(
    () => unavailable.put("astra:tenant-a:alice:x", "y"),
    /secure_storage_unavailable/,
  );
  const backend = new MemorySecureBackend();
  const storage = new ScopedSecureStorage(backend, "memory");
  await storage.put("astra:tenant-a:alice:session_token", "{broken");
  const lifecycle = new SessionLifecycle(storage);
  assert.ok(lifecycle instanceof SessionLifecycle);
  await assert.rejects(() => lifecycle.validate(ALICE_A, "t"), /session_record_corrupt/);
  assert.equal(await backend.get("astra:tenant-a:alice:session_token"), null);
  const failing: ScopedSecureStorage = new ScopedSecureStorage(
    {
      get: async () => {
        throw new Error("keystore failure");
      },
      set: async () => {},
      delete: async () => {},
      keys: async () => [],
    },
    "memory",
  );
  await assert.rejects(() => failing.get("k"), SecureStorageFailure);
});

test("tenant partitions isolate scopes and enforce request fencing", async () => {
  const backend = new MemoryPartitionBackend();
  const partition = new TenantPartition(ALICE_A, backend);
  await partition.putCache(ALICE_A, "tasks", DIGEST_A);
  assert.equal(await partition.getCache(ALICE_A, "tasks"), DIGEST_A);
  await assert.rejects(() => partition.getCache(ALICE_B, "tasks"), /cross_tenant_access/);
  await assert.rejects(
    () => partition.putCache(ALICE_A, "tasks2", DIGEST_B, "v2"),
    /contract_version_mismatch/,
  );
  const fence = await partition.fenceGeneration(ALICE_A);
  assert.equal(await partition.getCache(ALICE_A, "tasks", fence), DIGEST_A);
  const advanced = await partition.advanceFence(ALICE_A);
  assert.equal(advanced, fence + 1);
  await assert.rejects(() => partition.getCache(ALICE_A, "tasks", fence), /stale_request_fence/);
  await partition.putCache(ALICE_A, "notes", DIGEST_B);
  await backend.write(partition.storeName, "__cache_marker", "1");
  await assert.rejects(() => partition.clearCache(ALICE_B), /cross_tenant_access/);
  await partition.clearCache(ALICE_A);
  assert.equal(await partition.getCache(ALICE_A, "tasks"), null);
  assert.equal(await partition.getCache(ALICE_A, "notes"), null);
  assert.equal(await backend.read(partition.storeName, "__cache_marker"), null);
  assert.deepEqual(
    (await backend.keys(partition.storeName)).filter(
      (key) => key.startsWith("cache:") || key === "__cache_marker",
    ),
    [],
  );
  // Non-cache entries (scope metadata and fence) survive a cache wipe.
  assert.equal(await partition.fenceGeneration(ALICE_A), advanced);
  await partition.resetAppState(ALICE_A);
  assert.equal(await partition.getCache(ALICE_A, "tasks"), null);
});

test("wipe executes in fixed order and stops at the first failed step", async () => {
  const plan = planSessionWipe(ALICE_A, ALICE_B);
  const order: string[] = [];
  const handlers = Object.fromEntries(
    WIPE_SEQUENCE.map((step) => [step, () => void order.push(step)]),
  );
  const execution = await executeSessionWipe(plan, handlers);
  assert.equal(execution.completed, true);
  assert.deepEqual(order, [...WIPE_SEQUENCE]);
  assert.equal(execution.releaseAuthorized, false);
  assert.equal(execution.stage17Authorized, false);
  assert.equal(execution.productionAuthorized, false);
  const failing = { ...handlers, clear_memory_cache: () => Promise.reject(new Error("disk")) };
  await assert.rejects(
    () => executeSessionWipe(plan, failing),
    (error: Error & { execution?: { failedStep: string; executedSteps: string[] } }) => {
      assert.equal(error.execution?.failedStep, "clear_memory_cache");
      assert.deepEqual(error.execution?.executedSteps, [
        "stop_network_sync",
        "delete_session_tokens",
      ]);
      return true;
    },
  );
});

test("session controller switches scope, wipes and quarantines queued writes", async () => {
  const backend = new MemorySecureBackend();
  const storage = new ScopedSecureStorage(backend, "memory");
  const queueBackend = new MemoryQueueBackend();
  let active: MobileScope | null = null;
  const queue = new DurableOfflineQueue(ALICE_A, queueBackend, undefined, () => 1000);
  const controller = new SessionController({
    storage,
    stopNetworkSync: () => {},
    clearMemoryCache: () => {},
    clearLocalCache: () => {},
    resetAppState: () => {},
    quarantineOfflineQueue: (previous, next) => queue.quarantineForSwitch(previous, next),
    setActiveScope: (scope) => {
      active = scope;
    },
    now: () => 1000,
  });
  await controller.login(ALICE_A, "token-one");
  assert.deepEqual(active, ALICE_A);
  await queue.enqueueOperation({
    method: "POST",
    path: "/api/mobile/writes/task%3Acreate",
    payloadDigest: DIGEST_A,
    contractVersion: "v1",
    clientSequenceId: 1,
  });
  const switched = await controller.switchScope(ALICE_B);
  assert.equal(switched.execution.completed, true);
  assert.equal(switched.quarantine.quarantined.length, 1);
  assert.equal(switched.quarantine.requiresExplicitConfirmation, true);
  assert.deepEqual(active, ALICE_B);
  assert.equal((await backend.keys("astra:tenant-a:alice:")).length, 0);
});

test("durable queue persists FIFO writes, deduplicates and stops on terminal status", async () => {
  const backend = new MemoryQueueBackend();
  const queue = new DurableOfflineQueue(ALICE_A, backend, undefined, () => 1000);
  const first = createQueuedWrite({
    method: "POST",
    path: "/api/mobile/writes/task%3Acreate",
    payloadDigest: DIGEST_A,
    identity: "alice",
    tenant: "tenant-a",
    contractVersion: "v1",
    clientSequenceId: 1,
  });
  const second = createQueuedWrite({
    method: "POST",
    path: "/api/mobile/writes/task%3Acreate",
    payloadDigest: DIGEST_B,
    identity: "alice",
    tenant: "tenant-a",
    contractVersion: "v1",
    clientSequenceId: 2,
  });
  assert.equal(first.operationId, idempotencyKey("tenant-a", "alice", "POST", 1));
  await queue.enqueue(first);
  await queue.enqueue(first);
  await assert.rejects(() => queue.enqueue({ ...first, payloadDigest: DIGEST_B }), /operation_id_conflict/);
  await assert.rejects(
    () => queue.enqueue({ ...first, operationId: "next-op", tenant: "tenant-b" }),
    /cross_scope_write/,
  );
  await queue.enqueue(second);
  const reopened = new DurableOfflineQueue(ALICE_A, backend, undefined, () => 1000);
  assert.deepEqual(
    (await reopened.pending(ALICE_A)).map((w) => w.operationId),
    [first.operationId, second.operationId],
  );
  const applied: string[] = [];
  const result = await reopened.drain(async (write) => {
    applied.push(write.operationId);
    return 201;
  });
  assert.deepEqual(result.applied, [first.operationId, second.operationId]);
  assert.equal(result.queuePending, 0);
  assert.equal(result.circuitState, "closed");
  assert.equal(result.releaseAuthorized, false);
  const terminalQueue = new DurableOfflineQueue(ALICE_A, new MemoryQueueBackend(), undefined, () => 1000);
  const third = { ...first, operationId: "op-3", clientSequenceId: 3 };
  await terminalQueue.enqueue({ ...third, operationId: third.operationId });
  const terminal = await terminalQueue.drain(async () => 403);
  assert.equal(terminal.terminalFailure, third.operationId);
  assert.equal((await terminalQueue.allWrites())[0].state, "FAILED_TERMINAL");
  assert.deepEqual(await terminalQueue.pending(ALICE_A), []);
  await assert.rejects(() => terminalQueue.markTerminal(third.operationId), /write_terminal/);
});

test("queue circuit breaker opens, suppresses, half-opens and closes on success", async () => {
  let now = 0;
  const queue = new DurableOfflineQueue(
    ALICE_A,
    new MemoryQueueBackend(),
    { failureThreshold: 2, cooldownMs: 10 },
    () => now,
  );
  await queue.enqueueOperation({
    method: "POST",
    path: "/api/mobile/writes/task%3Acreate",
    payloadDigest: DIGEST_A,
    contractVersion: "v1",
    clientSequenceId: 1,
  });
  const first = await queue.drain(async () => 503);
  assert.equal(first.circuitState, "closed");
  const second = await queue.drain(async () => 503);
  assert.equal(second.circuitState, "open");
  assert.equal(second.circuitOpened, true);
  let sent = 0;
  const suppressed = await queue.drain(async () => {
    sent += 1;
    return 201;
  });
  assert.equal(suppressed.applied.length, 0);
  assert.equal(sent, 0);
  now = 11;
  const halfOpenFail = await queue.drain(async () => 503);
  assert.equal(halfOpenFail.circuitState, "open");
  assert.equal(halfOpenFail.circuitOpened, true);
  now = 25;
  const closed = await queue.drain(async () => 201);
  assert.equal(closed.circuitState, "closed");
  assert.equal(closed.queuePending, 0);
});

test("queue quarantine requires explicit confirmation", async () => {
  const queue = new DurableOfflineQueue(ALICE_A, new MemoryQueueBackend(), undefined, () => 5);
  await queue.enqueueOperation({
    method: "POST",
    path: "/api/mobile/writes/task%3Acreate",
    payloadDigest: DIGEST_A,
    contractVersion: "v1",
    clientSequenceId: 1,
  });
  const record = await queue.quarantineForSwitch(ALICE_A, ALICE_B);
  assert.equal(record.quarantined.length, 1);
  assert.equal(record.active, ALICE_B);
  assert.equal(record.requiresExplicitConfirmation, true);
  assert.equal((await queue.pending(ALICE_A)).length, 0);
  assert.equal(await queue.resolveQuarantine(false), 0);
  assert.equal(await queue.resolveQuarantine(true), 1);
  assert.equal(await queue.resolveQuarantine(true), 0);
  await assert.rejects(() => queue.quarantineForSwitch(ALICE_B, ALICE_A), /cross_scope_write/);
});

test("push routing filters scope, expiry, digest and role-authorized deep links", () => {
  const payload = { task: "task-1", status: "done" };
  const envelope = parsePushEnvelope({
    notification_id: "n1",
    target_tenant_id: "tenant-a",
    target_identity_id: "alice",
    payload_digest: pushPayloadDigest(payload),
    expires_at: new Date(1_000_000).toISOString(),
    deep_link: "astra://tasks/task-1?view=compact",
  });
  const accepted = routePush(envelope, ALICE_A, payload, "developer", 999_000);
  assert.equal(accepted.accepted, true);
  assert.equal(accepted.targetPath, "/tasks/task-1");
  assert.equal(accepted.releaseAuthorized, false);
  assert.equal(
    routePush({ ...envelope, targetTenantId: "tenant-b" }, ALICE_A, payload, "developer", 999_000).reason,
    "scope_mismatch",
  );
  assert.equal(routePush(envelope, ALICE_A, payload, "developer", 1_000_000).reason, "expired");
  assert.equal(
    routePush(envelope, ALICE_A, { task: "task-1" }, "developer", 999_000).reason,
    "digest_mismatch",
  );
  assert.equal(routePush(envelope, ALICE_A, payload, "viewer", 999_000).reason, "deep_link_denied");
  assert.equal(authorizeDeepLink("https://evil.example/tasks/1", "admin").reason, "invalid_scheme");
  assert.equal(
    authorizeDeepLink("astra://tasks/1?tenant_id=tenant-b", "admin").reason,
    "scope_override",
  );
  assert.equal(authorizeDeepLink("astra://tasks/../settings", "admin").reason, "invalid_path");
  assert.equal(authorizeDeepLink("astra://tasks/1#fragment", "admin").reason, "scope_override");
  assert.equal(authorizeDeepLink("astra://settings/1", "admin").allowed, true);
  assert.equal(authorizeDeepLink("astra://audit/1", "developer").reason, "role_denied");
});

test("status classification and idempotency keys stay deterministic", () => {
  assert.equal(classifyStatus(201), "success");
  assert.equal(classifyStatus(401), "terminal");
  assert.equal(classifyStatus(403), "terminal");
  assert.equal(classifyStatus(422), "terminal");
  assert.equal(classifyStatus(503), "retryable");
  const key = idempotencyKey("tenant-a", "alice", "POST", 7);
  assert.match(key, /^[0-9a-f]{64}$/);
  assert.equal(key, idempotencyKey("tenant-a", "alice", "POST", 7));
});

test("API client rejects contract drift and scope mismatch responses", async () => {
  const contract = sealBackendContract();
  const validSession = {
    actor_id: "alice",
    identity_id: "alice",
    tenant_id: "tenant-a",
    role: "developer",
    api_version: contract.apiVersion,
    auth_scheme: contract.authScheme,
    rbac_model: contract.rbacModel,
    tenant_model: contract.tenantModel,
    contract_digest: contract.contractDigest,
  };
  assert.equal(parseSessionContract(validSession).tenant_id, "tenant-a");
  assert.throws(
    () => parseSessionContract({ ...validSession, release_authorized: true }),
    /authorization_lock_violated/,
  );
  assert.throws(() => parseSessionContract({ ...validSession, contract_digest: DIGEST_A }), /contract_digest_mismatch/);
  const fakeFetch = (async (url: string) => {
    if (url.endsWith("/api/v1/session")) {
      return new Response(JSON.stringify(validSession), { status: 200 });
    }
    if (url.endsWith("/api/push/registrations")) {
      return new Response(
        JSON.stringify({
          tenant_id: "tenant-a",
          identity_id: "alice",
          platform: "android",
          device_token_digest: DIGEST_A,
          endpoint: "/api/push/registrations",
          registered: true,
          release_authorized: false,
          stage17_authorized: false,
          production_authorized: false,
        }),
        { status: 201 },
      );
    }
    return new Response(JSON.stringify({ accepted: true }), { status: 201 });
  }) as typeof fetch;
  const client = new MobileApiClient("http://127.0.0.1:8000", fakeFetch);
  client.setToken("header.payload.signature");
  const session = await client.session();
  assert.equal(session.identity_id, "alice");
  const registered = await client.registerPush(ALICE_A, "android", DIGEST_A);
  assert.equal(registered.status, 201);
  const write = await client.mobileWrite(ALICE_A, "task:create", DIGEST_A, "key-00000001");
  assert.equal(write.disposition, "success");
  await assert.rejects(() => client.registerPush(ALICE_A, "android", "bad"), /invalid_device_token_digest/);
  const driftClient = new MobileApiClient("http://127.0.0.1:8000", (async () =>
    new Response(JSON.stringify({ ...validSession, contract_digest: "c".repeat(64) }), { status: 200 })) as typeof fetch);
  await assert.rejects(() => driftClient.session(), /contract_digest_mismatch/);
});
