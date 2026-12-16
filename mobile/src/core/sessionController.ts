import { SessionLifecycle } from "./secureStorage.ts";
import type { ScopedSecureStorage } from "./secureStorage.ts";
import { sameScope, validateScope } from "./scope.ts";
import type { MobileScope } from "./scope.ts";
import { executeSessionWipe, planSessionWipe } from "./wipe.ts";
import type { WipeExecution } from "./wipe.ts";
import type { QuarantineRecord } from "./queue.ts";

export interface ScopeSwitchDeps {
  readonly storage: ScopedSecureStorage;
  readonly stopNetworkSync: () => void | Promise<void>;
  readonly clearMemoryCache: () => void | Promise<void>;
  readonly clearLocalCache: () => void | Promise<void>;
  readonly resetAppState: () => void | Promise<void>;
  readonly quarantineOfflineQueue: (
    previous: MobileScope,
    next: MobileScope,
  ) => Promise<QuarantineRecord>;
  readonly setActiveScope: (scope: MobileScope) => void;
  readonly now?: () => number;
}

export interface ScopeSwitchResult {
  readonly active: MobileScope;
  readonly execution: WipeExecution;
  readonly quarantine: QuarantineRecord;
}

export class SessionController {
  private active: MobileScope | null = null;
  private readonly lifecycle: SessionLifecycle;
  private readonly deps: ScopeSwitchDeps;

  constructor(deps: ScopeSwitchDeps) {
    this.deps = deps;
    this.lifecycle = new SessionLifecycle(deps.storage, deps.now);
  }

  get activeScope(): MobileScope | null {
    return this.active;
  }

  async login(scope: MobileScope, tokenMaterial: string, ttlSeconds = 3600): Promise<void> {
    validateScope(scope);
    if (this.active && !sameScope(this.active, scope)) {
      await this.switchScope(scope);
    }
    await this.lifecycle.issue(scope, tokenMaterial, ttlSeconds);
    this.active = scope;
    this.deps.setActiveScope(scope);
  }

  async switchScope(nextScope: MobileScope): Promise<ScopeSwitchResult> {
    validateScope(nextScope);
    if (!this.active) throw new Error("no_active_session");
    const previous = this.active;
    const plan = planSessionWipe(previous, nextScope);
    let quarantine: QuarantineRecord = {
      active: nextScope,
      quarantined: [],
      requiresExplicitConfirmation: true,
      releaseAuthorized: false,
      stage17Authorized: false,
      productionAuthorized: false,
    };
    const execution = await executeSessionWipe(plan, {
      stop_network_sync: async () => this.deps.stopNetworkSync(),
      delete_session_tokens: async () => {
        await this.deps.storage.clearScope(previous);
      },
      clear_memory_cache: async () => this.deps.clearMemoryCache(),
      clear_local_cache: async () => this.deps.clearLocalCache(),
      reset_app_state: async () => this.deps.resetAppState(),
      quarantine_offline_queue: async () => {
        quarantine = await this.deps.quarantineOfflineQueue(previous, nextScope);
      },
    });
    this.active = nextScope;
    this.deps.setActiveScope(nextScope);
    return { active: nextScope, execution, quarantine };
  }

  async logout(): Promise<WipeExecution> {
    if (!this.active) throw new Error("no_active_session");
    return this.switchScope(this.active).then((result) => result.execution);
  }

  async revoke(): Promise<void> {
    if (!this.active) return;
    await this.lifecycle.revoke(this.active);
  }
}
