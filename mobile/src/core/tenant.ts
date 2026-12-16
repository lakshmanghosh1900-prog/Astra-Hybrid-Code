import { localStoreName, sameScope, validateScope } from "./scope.ts";
import type { MobileScope } from "./scope.ts";

export interface PartitionBackend {
  read(storeName: string, key: string): Promise<string | null>;
  write(storeName: string, key: string, value: string): Promise<void>;
  remove(storeName: string, key: string): Promise<void>;
  clear(storeName: string): Promise<void>;
  keys(storeName: string): Promise<readonly string[]>;
}

export class MemoryPartitionBackend implements PartitionBackend {
  private readonly stores = new Map<string, Map<string, string>>();

  private partition(storeName: string): Map<string, string> {
    let store = this.stores.get(storeName);
    if (!store) {
      store = new Map<string, string>();
      this.stores.set(storeName, store);
    }
    return store;
  }

  async read(storeName: string, key: string): Promise<string | null> {
    return this.partition(storeName).get(key) ?? null;
  }

  async write(storeName: string, key: string, value: string): Promise<void> {
    this.partition(storeName).set(key, value);
  }

  async remove(storeName: string, key: string): Promise<void> {
    this.partition(storeName).delete(key);
  }

  async clear(storeName: string): Promise<void> {
    this.stores.delete(storeName);
  }

  async keys(storeName: string): Promise<readonly string[]> {
    return [...this.partition(storeName).keys()].sort();
  }
}

interface PartitionMeta {
  readonly tenant: string;
  readonly identity: string;
  readonly contractVersion: string;
}

interface FenceState {
  readonly generation: number;
}

export class PartitionIsolationError extends Error {
  constructor(code: string) {
    super(code);
    this.name = "PartitionIsolationError";
  }
}

export class TenantPartition {
  private readonly scope: MobileScope;
  private readonly backend: PartitionBackend;
  private readonly contractVersion: string;
  readonly storeName: string;

  constructor(scope: MobileScope, backend: PartitionBackend, contractVersion = "v1") {
    this.scope = validateScope(scope);
    this.backend = backend;
    this.contractVersion = contractVersion;
    this.storeName = localStoreName(this.scope);
  }

  private async ensureMeta(): Promise<void> {
    const raw = await this.backend.read(this.storeName, "__meta");
    if (raw === null) {
      const meta: PartitionMeta = {
        tenant: this.scope.tenant,
        identity: this.scope.identity,
        contractVersion: this.contractVersion,
      };
      await this.backend.write(this.storeName, "__meta", JSON.stringify(meta));
      return;
    }
    let meta: PartitionMeta;
    try {
      meta = JSON.parse(raw) as PartitionMeta;
    } catch {
      throw new PartitionIsolationError("partition_meta_corrupt");
    }
    if (
      meta.tenant !== this.scope.tenant ||
      meta.identity !== this.scope.identity ||
      meta.contractVersion !== this.contractVersion
    ) {
      throw new PartitionIsolationError("partition_scope_mismatch");
    }
  }

  private verify(active: MobileScope): void {
    if (!sameScope(active, this.scope)) throw new PartitionIsolationError("cross_tenant_access");
  }

  private async readFence(): Promise<number> {
    const raw = await this.backend.read(this.storeName, "__fence");
    if (raw === null) {
      const initial: FenceState = { generation: 0 };
      await this.backend.write(this.storeName, "__fence", JSON.stringify(initial));
      return 0;
    }
    return (JSON.parse(raw) as FenceState).generation;
  }

  async putCache(
    active: MobileScope,
    key: string,
    valueDigest: string,
    contractVersion = "v1",
    fenceGeneration?: number,
  ): Promise<void> {
    this.verify(active);
    await this.ensureMeta();
    if (contractVersion !== this.contractVersion) {
      throw new PartitionIsolationError("contract_version_mismatch");
    }
    if (fenceGeneration !== undefined) await this.requireFence(active, fenceGeneration);
    const entry = {
      tenant: this.scope.tenant,
      identity: this.scope.identity,
      contractVersion,
      valueDigest,
      fence: await this.readFence(),
    };
    await this.backend.write(this.storeName, `cache:${key}`, JSON.stringify(entry));
  }

  async getCache(
    active: MobileScope,
    key: string,
    fenceGeneration?: number,
  ): Promise<string | null> {
    this.verify(active);
    await this.ensureMeta();
    if (fenceGeneration !== undefined) await this.requireFence(active, fenceGeneration);
    const raw = await this.backend.read(this.storeName, `cache:${key}`);
    if (raw === null) return null;
    const entry = JSON.parse(raw) as {
      tenant: string;
      identity: string;
      contractVersion: string;
      valueDigest: string;
    };
    if (
      entry.tenant !== this.scope.tenant ||
      entry.identity !== this.scope.identity ||
      entry.contractVersion !== this.contractVersion
    ) {
      throw new PartitionIsolationError("cross_tenant_cache_entry");
    }
    return entry.valueDigest;
  }

  async clearCache(active: MobileScope): Promise<void> {
    this.verify(active);
    // The native backend scopes keys by prefix; here every cache entry is
    // removed individually and the result is verified by reading keys back.
    const keys = await this.backend.keys(this.storeName);
    for (const key of keys) {
      if (key.startsWith("cache:")) await this.backend.remove(this.storeName, key);
    }
    await this.backend.remove(this.storeName, "__cache_marker");
    const remaining = (await this.backend.keys(this.storeName)).filter(
      (key) => key.startsWith("cache:") || key === "__cache_marker",
    );
    if (remaining.length > 0) throw new PartitionIsolationError("cache_clear_incomplete");
  }

  async fenceGeneration(active: MobileScope): Promise<number> {
    this.verify(active);
    await this.ensureMeta();
    return this.readFence();
  }

  async advanceFence(active: MobileScope): Promise<number> {
    this.verify(active);
    await this.ensureMeta();
    const next = (await this.readFence()) + 1;
    const state: FenceState = { generation: next };
    await this.backend.write(this.storeName, "__fence", JSON.stringify(state));
    return next;
  }

  async requireFence(active: MobileScope, generation: number): Promise<void> {
    this.verify(active);
    if ((await this.fenceGeneration(active)) !== generation) {
      throw new PartitionIsolationError("stale_request_fence");
    }
  }

  async resetAppState(active: MobileScope): Promise<void> {
    this.verify(active);
    await this.backend.clear(this.storeName);
  }
}
