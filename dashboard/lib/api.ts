import { parseEventStream, type EventBatch } from "./events";

export type TaskState =
  | "received" | "policy_checked" | "awaiting_approval" | "approved" | "context_built"
  | "planned" | "editing" | "observing" | "verifying" | "reviewing"
  | "repairing" | "succeeded" | "failed" | "cancelled" | "blocked";

export type TaskLifecycleState = "pending" | "approved" | "running" | "succeeded" | "failed" | "cancelled";

export type Task = {
  model?: string;
  max_tokens?: number;
  id: string;
  prompt: string;
  repo_path: string;
  state: TaskState;
  risk: "T0" | "T1" | "T2" | "T3" | "T4";
  steps: number;
  tokens: number;
  repairs: number;
  failure_reason?: string | null;
  plan?: unknown;
};

export type AuditEvent = {
  message?: string;
  sequence: number;
  action: string;
  decision: string;
  target: string;
  occurred_at: string;
  metadata?: Record<string, unknown>;
  actor?: string;
  cursor?: number;
  eventType?: string;
  state?: string;
};

export type TaskDiff = {
  task_id: string;
  diff: string;
};

export type AuditVerification = {
  verified: boolean;
  ledger_events: number;
  audit_events: number;
};

export type CostModel = {
  model: string;
  prompt_tokens: number;
  completion_tokens: number;
  estimated_cost: string;
};

export type CostReport = {
  records: number;
  prompt_tokens: number;
  completion_tokens: number;
  total_tokens: number;
  estimated_cost: string;
  models: CostModel[];
};

export type ApiErrorKind = "auth" | "config" | "http" | "integrity" | "invalid" | "offline";

export class ApiError extends Error {
  readonly kind: ApiErrorKind;
  readonly status?: number;

  constructor(message: string, kind: ApiErrorKind, status?: number) {
    super(message);
    this.name = "ApiError";
    this.kind = kind;
    this.status = status;
  }
}

function apiBasePath(): string {
  const configured = process.env.NEXT_PUBLIC_API_BASE_URL?.trim() || "/api/proxy";
  if (!configured.startsWith("/") || configured.startsWith("//") || configured.includes("..")
    || configured.includes("?") || configured.includes("#")) return "/api/proxy";
  return configured.replace(/\/+$/, "") || "/api/proxy";
}

const DASHBOARD_API_PATH = apiBasePath();

export function taskLifecycleState(state: TaskState): TaskLifecycleState {
  if (state === "approved" || state === "context_built" || state === "policy_checked") return "approved";
  if (state === "succeeded") return "succeeded";
  if (state === "failed" || state === "blocked") return "failed";
  if (state === "cancelled") return "cancelled";
  if (state === "received" || state === "awaiting_approval") {
    return "pending";
  }
  return "running";
}

export function isTerminalTask(task: Task): boolean {
  return taskLifecycleState(task.state) === "succeeded"
    || taskLifecycleState(task.state) === "failed"
    || taskLifecycleState(task.state) === "cancelled";
}

function csrfToken(): string | undefined {
  if (typeof document === "undefined") return undefined;
  const prefix = "astra_dashboard_csrf=";
  const value = document.cookie
    .split(";")
    .map((cookie) => cookie.trim())
    .find((cookie) => cookie.startsWith(prefix))
    ?.slice(prefix.length);
  return value ? decodeURIComponent(value) : undefined;
}

function explainApiFailure(status: number, detail: string): ApiError {
  if (status === 401) {
    return new ApiError("401: Your dashboard session is invalid or expired. Sign in again.", "auth", status);
  }
  if (status === 403) {
    if (/audit ledger verification failed|audit log hash-chain verification failed/i.test(detail)) {
      return new ApiError("Audit integrity verification failed; the signed ledger or hash chain may be tampered.", "integrity", status);
    }
    if (/REA gate denied/i.test(detail)) {
      const gates = [...new Set(detail.match(/\bR[123]\b/g) ?? [])];
      const suffix = gates.length ? ` (${gates.join(", ")})` : "";
      return new ApiError(`403: REA blocked this action${suffix}. Check R1 authorization, R2 license and R3 evidence manifest.`, "auth", status);
    }
    return new ApiError("403: Your role or approval scope does not authorize this action.", "auth", status);
  }
  if (status === 409) return new ApiError("This task cannot be changed in its current state.", "http", status);
  if (status === 404) return new ApiError("The requested task or report is not available.", "http", status);
  return new ApiError(`Astra API request failed (${status}).`, "http", status);
}

async function responseDetail(response: Response): Promise<string> {
  try {
    const body = JSON.parse(await response.text()) as { detail?: unknown };
    return typeof body.detail === "string" ? body.detail : "";
  } catch {
    return "";
  }
}

async function requestText(path: string, options: RequestInit = {}): Promise<string> {
  const headers = new Headers(options.headers);
  if (options.method?.toUpperCase() === "POST") {
    const token = csrfToken();
    if (token) headers.set("X-Astra-CSRF", token);
  }
  let response: Response;
  try {
    response = await fetch(`${DASHBOARD_API_PATH}${path}`, {
      cache: "no-store",
      credentials: "same-origin",
      ...options,
      headers,
    });
  } catch {
    throw new ApiError(
      "Astra API is offline or unreachable. Check the API URL and network connection.",
      "offline",
    );
  }

  if (!response.ok) {
    throw explainApiFailure(response.status, await responseDetail(response));
  }
  return response.text();
}

async function requestJson<T>(path: string, options: RequestInit = {}): Promise<T> {
  const text = await requestText(path, options);
  try {
    return JSON.parse(text) as T;
  } catch {
    throw new ApiError("Astra API returned invalid JSON.", "invalid");
  }
}

export function denied(status: number) {
  return `[ERROR ${status}] RBAC_DENIED: Action not permitted`;
}

export function errorMessage(reason: unknown): string {
  if (reason instanceof ApiError && reason.kind === "auth" && reason.status) {
    return denied(reason.status) + (reason.message.includes("REA") ? ` · ${reason.message}` : "");
  }
  return reason instanceof Error ? reason.message : "The Astra API request failed.";
}

export function isOfflineError(reason: unknown): boolean {
  return reason instanceof ApiError && reason.kind === "offline";
}

function submit(path: string, data: Record<string, string | undefined>, approver?: string) {
  return requestJson<Task>(path, {
    method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ ...data, approver_id: approver?.trim() || undefined }),
  });
}

export function createTask(prompt: string, repo_path: string, approver?: string) {
  return submit("/api/v1/tasks", { prompt, repo_path }, approver);
}

export async function listTasks(): Promise<Task[]> {
  return requestJson<Task[]>("/api/v1/tasks");
}

export async function getTask(id: string): Promise<Task> {
  return requestJson<Task>(`/api/v1/tasks/${encodeURIComponent(id)}`);
}

export async function getTaskDiff(id: string): Promise<TaskDiff> {
  return requestJson<TaskDiff>(`/api/v1/tasks/${encodeURIComponent(id)}/diff`);
}

export function approveTask(id: string, approver?: string) {
  return submit(`/api/v1/tasks/${encodeURIComponent(id)}/approve`, {}, approver);
}

export function denyTask(id: string, reason: string, approver?: string) {
  return submit(`/api/v1/tasks/${encodeURIComponent(id)}/deny`, { reason }, approver);
}

export function cancelTask(id: string, approver?: string) {
  return submit(`/api/v1/tasks/${encodeURIComponent(id)}/cancel`, {}, approver);
}

export async function getTaskResult(id: string): Promise<{ plan?: unknown }> {
  return requestJson(`/api/v1/tasks/${encodeURIComponent(id)}/result`);
}

export function taskEstimate(tokens: number, report: CostReport): string {
  const cost = Number(report.estimated_cost);
  if (!Number.isSafeInteger(tokens) || tokens < 0 || !Number.isSafeInteger(report.total_tokens)
    || report.total_tokens <= 0 || !Number.isFinite(cost) || cost < 0) return "Rate unavailable";
  const estimate = cost * (tokens / report.total_tokens);
  return Number.isFinite(estimate) ? estimate.toFixed(6) : "Rate unavailable";
}

export async function getAuditVerification(): Promise<AuditVerification> {
  return requestJson<AuditVerification>("/api/v1/audit/verify");
}

export async function getAuditEvents(): Promise<AuditEvent[]> {
  return requestJson<AuditEvent[]>("/api/v1/audit/events");
}

export async function getCostReport(): Promise<CostReport> {
  return requestJson<CostReport>("/api/v1/cost/report");
}

export async function loadEvents(id: string, after = 0): Promise<EventBatch> {
  const text = await requestText(
    `/api/v1/tasks/${encodeURIComponent(id)}/events?after=${encodeURIComponent(String(after))}`,
    { headers: { Accept: "text/event-stream" } },
  );
  return parseEventStream(text, after);
}

export async function streamTaskEvents(
  id: string,
  after: number,
  signal: AbortSignal,
  onEvents: (events: AuditEvent[], cursor: number) => void,
): Promise<number> {
  const path = `${DASHBOARD_API_PATH}/api/v1/tasks/${encodeURIComponent(id)}/events?after=${after}`;
  let response: Response;
  try {
    response = await fetch(path, {
      cache: "no-store",
      credentials: "same-origin",
      headers: { Accept: "text/event-stream", "Last-Event-ID": String(after) },
      signal,
    });
  } catch {
    if (signal.aborted) return after;
    throw new ApiError(
      "Astra API is offline or unreachable. Check the API URL and network connection.",
      "offline",
    );
  }
  if (!response.ok) throw explainApiFailure(response.status, await responseDetail(response));
  if (!response.body) throw new ApiError("Astra API returned no event stream.", "invalid");

  const reader = response.body.getReader();
  const decoder = new TextDecoder();
  let buffer = "";
  let cursor = after;
  const consume = (block: string) => {
    const batch = parseEventStream(`${block}\n\n`, cursor);
    if (batch.cursor <= cursor) return;
    cursor = batch.cursor;
    onEvents(batch.events, cursor);
  };

  try {
    while (true) {
      const result = await reader.read();
      buffer += decoder.decode(result.value, { stream: !result.done });
      let separator = buffer.match(/\r\n\r\n|\n\n|\r\r/);
      while (separator?.index !== undefined) {
        consume(buffer.slice(0, separator.index));
        buffer = buffer.slice(separator.index + separator[0].length);
        separator = buffer.match(/\r\n\r\n|\n\n|\r\r/);
      }
      if (result.done) break;
    }
    if (buffer.trim()) consume(buffer);
    return cursor;
  } catch (reason) {
    if (signal.aborted) return cursor;
    if (reason instanceof ApiError) throw reason;
    throw new ApiError("The task event stream disconnected. Reconnecting…", "offline");
  } finally {
    reader.releaseLock();
  }
}
