import { sameScope, validateScope } from "./scope.ts";
import type { MobileScope } from "./scope.ts";

export const WIPE_SEQUENCE = [
  "stop_network_sync",
  "delete_session_tokens",
  "clear_memory_cache",
  "clear_local_cache",
  "reset_app_state",
  "quarantine_offline_queue",
] as const;

export type WipeStep = (typeof WIPE_SEQUENCE)[number];

export interface SessionWipePlan {
  readonly previous: MobileScope;
  readonly next: MobileScope;
  readonly steps: readonly WipeStep[];
}

export interface WipeExecution {
  readonly previous: MobileScope;
  readonly next: MobileScope;
  readonly executedSteps: readonly WipeStep[];
  readonly completed: boolean;
  readonly failedStep: WipeStep | null;
  readonly releaseAuthorized: false;
  readonly stage17Authorized: false;
  readonly productionAuthorized: false;
}

export function planSessionWipe(previous: MobileScope, next: MobileScope): SessionWipePlan {
  validateScope(previous);
  validateScope(next);
  return { previous, next, steps: [...WIPE_SEQUENCE] };
}

export async function executeSessionWipe(
  plan: SessionWipePlan,
  handlers: Partial<Record<WipeStep, () => Promise<void> | void>>,
): Promise<WipeExecution> {
  if (
    plan.steps.length !== WIPE_SEQUENCE.length ||
    plan.steps.some((step, index) => step !== WIPE_SEQUENCE[index])
  ) {
    throw new Error("wipe_sequence_invalid");
  }
  for (const step of WIPE_SEQUENCE) {
    if (typeof handlers[step] !== "function") throw new Error(`wipe_handler_missing:${step}`);
  }
  const executed: WipeStep[] = [];
  for (const step of plan.steps) {
    try {
      await handlers[step]?.();
    } catch (error) {
      const failed: WipeExecution = {
        previous: plan.previous,
        next: plan.next,
        executedSteps: executed,
        completed: false,
        failedStep: step,
        releaseAuthorized: false,
        stage17Authorized: false,
        productionAuthorized: false,
      };
      throw Object.assign(new Error("wipe_step_failed"), { execution: failed, cause: error });
    }
    executed.push(step);
  }
  return {
    previous: plan.previous,
    next: plan.next,
    executedSteps: executed,
    completed: true,
    failedStep: null,
    releaseAuthorized: false,
    stage17Authorized: false,
    productionAuthorized: false,
  };
}

export function isSameScopeWipe(plan: SessionWipePlan): boolean {
  return sameScope(plan.previous, plan.next);
}
