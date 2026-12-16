import { classifyStatus, createQueuedWrite, operationRequestDigest } from "./idempotency.ts";
import type { QueuedWrite } from "./idempotency.ts";
import { sameScope, validateScope } from "./scope.ts";
import type { MobileScope } from "./scope.ts";

export const MAX_QUEUE_WRITES = 128;
export const MAX_WRITE_ATTEMPTS = 100;
export const DEFAULT_FAILURE_THRESHOLD = 3;
export const DEFAULT_COOLDOWN_MS = 30000;

export interface CircuitBreakerConfig {
  readonly failureThreshold: number;
  readonly cooldownMs: number;
}

export type CircuitStatus = "closed" | "open" | "half_open";

export interface CircuitState {
  readonly state: CircuitStatus;
  readonly failures: number;
  readonly nextRetryAt: number | null;
}

export interface QuarantineEntry {
  readonly surface: "offline_queue";
  readonly identity: string;
  readonly tenant: string;
  readonly entryDigest: string;
}

export interface QuarantineRecord {
  readonly active: MobileScope;
  readonly quarantined: readonly QuarantineEntry[];
  readonly requiresExplicitConfirmation: true;
  readonly releaseAuthorized: false;
  readonly stage17Authorized: false;
  readonly productionAuthorized: false;
}

export interface QueueState {
  readonly writes: readonly QueuedWrite[];
  readonly circuit: CircuitState;
  readonly quarantined: readonly (QueuedWrite & { readonly quarantinedAt: number })[];
}

export function emptyQueueState(): QueueState {
  return {
    writes: [],
    circuit: { state: "closed", failures: 0, nextRetryAt: null },
    quarantined: [],
  };
}

export interface QueueBackend {
  load(scope: MobileScope): Promise<QueueState | null>;
  save(scope: MobileScope, state: QueueState): Promise<void>;
  clear(scope: MobileScope): Promise<void>;
}

export class MemoryQueueBackend implements QueueBackend {
  private readonly states = new Map<string, QueueState>();

  private key(scope: MobileScope): string {
    return `${scope.tenant}:${scope.identity}`;
  }

  async load(scope: MobileScope): Promise<QueueState | null> {
    const stored = this.states.get(this.key(scope));
    return stored ? (JSON.parse(JSON.stringify(stored)) as QueueState) : null;
  }

  async save(scope: MobileScope, state: QueueState): Promise<void> {
    this.states.set(this.key(scope), JSON.parse(JSON.stringify(state)) as QueueState);
  }

  async clear(scope: MobileScope): Promise<void> {
    this.states.delete(this.key(scope));
  }
}

export interface DurableDrainResult {
  readonly applied: readonly string[];
  readonly queuePending: number;
  readonly terminalFailure: string | null;
  readonly retryStopped: string | null;
  readonly circuitState: CircuitStatus;
  readonly circuitOpened: boolean;
  readonly releaseAuthorized: false;
  readonly stage17Authorized: false;
  readonly productionAuthorized: false;
}

export type SendOperation = (write: QueuedWrite, idempotencyKey: string) => Promise<number>;

export class DurableOfflineQueue {
  private readonly scope: MobileScope;
  private readonly backend: QueueBackend;
  private readonly circuitConfig: CircuitBreakerConfig;
  private readonly now: () => number;
  private state: QueueState = emptyQueueState();
  private loaded = false;

  constructor(
    scope: MobileScope,
    backend: QueueBackend,
    circuit: CircuitBreakerConfig = {
      failureThreshold: DEFAULT_FAILURE_THRESHOLD,
      cooldownMs: DEFAULT_COOLDOWN_MS,
    },
    now: () => number = () => Date.now(),
  ) {
    this.scope = validateScope(scope);
    if (
      !Number.isInteger(circuit.failureThreshold) ||
      circuit.failureThreshold < 1 ||
      circuit.failureThreshold > 100 ||
      !Number.isInteger(circuit.cooldownMs) ||
      circuit.cooldownMs < 1 ||
      circuit.cooldownMs > 3600000
    ) {
      throw new Error("invalid_circuit_breaker_config");
    }
    this.backend = backend;
    this.circuitConfig = circuit;
    this.now = now;
  }

  private async ensureLoaded(): Promise<void> {
    if (this.loaded) return;
    const stored = await this.backend.load(this.scope);
    this.state = stored ?? emptyQueueState();
    this.loaded = true;
  }

  private async persist(): Promise<void> {
    await this.backend.save(this.scope, this.state);
  }

  private verifyScope(scope: MobileScope): void {
    if (!sameScope(scope, this.scope)) throw new Error("cross_scope_write");
  }

  async enqueue(write: QueuedWrite): Promise<QueuedWrite> {
    this.verifyScope({ tenant: write.tenant, identity: write.identity });
    await this.ensureLoaded();
    const existing = this.state.writes.find((item) => item.operationId === write.operationId);
    if (existing) {
      const same =
        existing.method === write.method &&
        existing.path === write.path &&
        existing.payloadDigest === write.payloadDigest &&
        existing.identity === write.identity &&
        existing.tenant === write.tenant;
      if (same) return existing;
      throw new Error("operation_id_conflict");
    }
    if (this.state.writes.length >= MAX_QUEUE_WRITES) throw new Error("queue_full");
    this.state = { ...this.state, writes: [...this.state.writes, write] };
    await this.persist();
    return write;
  }

  async enqueueOperation(input: {
    method: "POST" | "PUT" | "PATCH" | "DELETE";
    path: string;
    payloadDigest: string;
    contractVersion: string;
    clientSequenceId: number;
  }): Promise<QueuedWrite> {
    const write = createQueuedWrite({
      ...input,
      identity: this.scope.identity,
      tenant: this.scope.tenant,
    });
    return this.enqueue(write);
  }

  async pending(active: MobileScope): Promise<readonly QueuedWrite[]> {
    if (!sameScope(active, this.scope)) throw new Error("cross_identity_replay");
    await this.ensureLoaded();
    return this.state.writes.filter((write) => write.state === "PENDING");
  }

  async allWrites(): Promise<readonly QueuedWrite[]> {
    await this.ensureLoaded();
    return this.state.writes;
  }

  private async updateWrite(operationId: string, update: Partial<QueuedWrite>): Promise<QueuedWrite> {
    await this.ensureLoaded();
    const index = this.state.writes.findIndex((write) => write.operationId === operationId);
    if (index < 0) throw new Error("unknown_operation");
    const updated = { ...this.state.writes[index], ...update };
    const writes = [...this.state.writes];
    writes[index] = updated;
    this.state = { ...this.state, writes };
    await this.persist();
    return updated;
  }

  async recordAttempt(operationId: string): Promise<number> {
    await this.ensureLoaded();
    const write = this.state.writes.find((item) => item.operationId === operationId);
    if (!write) throw new Error("unknown_operation");
    if (write.state === "FAILED_TERMINAL") throw new Error("write_terminal");
    if (write.attempts >= MAX_WRITE_ATTEMPTS) throw new Error("attempts_exhausted");
    const updated = await this.updateWrite(operationId, { attempts: write.attempts + 1 });
    return updated.attempts;
  }

  async markTerminal(operationId: string): Promise<void> {
    await this.ensureLoaded();
    const write = this.state.writes.find((item) => item.operationId === operationId);
    if (!write) throw new Error("unknown_operation");
    if (write.state === "FAILED_TERMINAL") throw new Error("write_terminal");
    await this.updateWrite(operationId, { state: "FAILED_TERMINAL" });
  }

  async acknowledge(operationId: string): Promise<void> {
    await this.ensureLoaded();
    if (!this.state.writes.some((write) => write.operationId === operationId)) {
      throw new Error("unknown_operation");
    }
    this.state = {
      ...this.state,
      writes: this.state.writes.filter((write) => write.operationId !== operationId),
    };
    await this.persist();
  }

  async circuitState(): Promise<CircuitState> {
    await this.ensureLoaded();
    const current = this.state.circuit;
    if (
      current.state === "open" &&
      current.nextRetryAt !== null &&
      this.now() >= current.nextRetryAt
    ) {
      const halfOpen: CircuitState = { ...current, state: "half_open" };
      this.state = { ...this.state, circuit: halfOpen };
      await this.persist();
      return halfOpen;
    }
    return current;
  }

  private async setCircuit(
    state: CircuitStatus,
    failures: number,
    nextRetryAt: number | null,
  ): Promise<void> {
    this.state = { ...this.state, circuit: { state, failures, nextRetryAt } };
    await this.persist();
  }

  private async retryableFailure(): Promise<{ state: CircuitStatus; opened: boolean }> {
    const current = await this.circuitState();
    const failures = current.failures + 1;
    if (current.state === "half_open" || failures >= this.circuitConfig.failureThreshold) {
      await this.setCircuit("open", failures, this.now() + this.circuitConfig.cooldownMs);
      return { state: "open", opened: true };
    }
    await this.setCircuit("closed", failures, null);
    return { state: "closed", opened: false };
  }

  async drain(send: SendOperation): Promise<DurableDrainResult> {
    const initial = await this.circuitState();
    let pending = await this.pending(this.scope);
    if (initial.state === "open") {
      return {
        applied: [],
        queuePending: pending.length,
        terminalFailure: null,
        retryStopped: pending[0]?.operationId ?? null,
        circuitState: "open",
        circuitOpened: false,
        releaseAuthorized: false,
        stage17Authorized: false,
        productionAuthorized: false,
      };
    }
    const applied: string[] = [];
    let terminalFailure: string | null = null;
    let retryStopped: string | null = null;
    let circuitOpened = false;
    let circuitState: CircuitStatus = initial.state;
    while (pending.length > 0) {
      const head = pending[0];
      const statusCode = await send(head, head.operationId);
      const disposition = classifyStatus(statusCode);
      if (disposition === "success") {
        await this.acknowledge(head.operationId);
        await this.setCircuit("closed", 0, null);
        circuitState = "closed";
        applied.push(head.operationId);
      } else if (disposition === "terminal") {
        await this.markTerminal(head.operationId);
        terminalFailure = head.operationId;
        break;
      } else {
        await this.recordAttempt(head.operationId);
        const failure = await this.retryableFailure();
        circuitState = failure.state;
        circuitOpened = circuitOpened || failure.opened;
        retryStopped = head.operationId;
        break;
      }
      pending = await this.pending(this.scope);
    }
    return {
      applied,
      queuePending: (await this.pending(this.scope)).length,
      terminalFailure,
      retryStopped,
      circuitState,
      circuitOpened,
      releaseAuthorized: false,
      stage17Authorized: false,
      productionAuthorized: false,
    };
  }

  async quarantineForSwitch(previous: MobileScope, next: MobileScope): Promise<QuarantineRecord> {
    if (!sameScope(previous, this.scope)) throw new Error("cross_scope_write");
    validateScope(next);
    await this.ensureLoaded();
    const stamp = this.now();
    const entries = this.state.writes.map((write) => ({
      surface: "offline_queue" as const,
      identity: write.identity,
      tenant: write.tenant,
      entryDigest: write.payloadDigest,
    }));
    const quarantined = [
      ...this.state.quarantined,
      ...this.state.writes.map((write) => ({ ...write, quarantinedAt: stamp })),
    ];
    this.state = { writes: [], circuit: emptyQueueState().circuit, quarantined };
    await this.persist();
    return {
      active: next,
      quarantined: entries,
      requiresExplicitConfirmation: true,
      releaseAuthorized: false,
      stage17Authorized: false,
      productionAuthorized: false,
    };
  }

  async resolveQuarantine(confirm: boolean): Promise<number> {
    await this.ensureLoaded();
    if (!confirm) return 0;
    const removed = this.state.quarantined.length;
    this.state = { ...this.state, quarantined: [] };
    await this.persist();
    return removed;
  }

  async clearAll(): Promise<void> {
    await this.backend.clear(this.scope);
    this.state = emptyQueueState();
    this.loaded = false;
  }
}

export { operationRequestDigest };
