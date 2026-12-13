"use client";

import { useEffect, useState } from "react";
import {
  approveTask,
  cancelTask,
  denyTask,
  errorMessage,
  getTask,
  getTaskDiff,
  getTaskResult,
  getCostReport,
  taskEstimate,
  type CostReport,
  isOfflineError,
  isTerminalTask,
  streamTaskEvents,
  type AuditEvent,
  type Task,
} from "../lib/api";
import { mergeEvents, reconnectDelay } from "../lib/events";
import { safeDisplayJson, safeDisplayText } from "../lib/display";
import { canAccessAuditAndCost, canMutateDashboard, type DashboardRole } from "../lib/roles";
import { DiffViewer } from "./DiffViewer";
import { EventStream } from "./EventStream";
import { StatusBadge } from "./StatusBadge";
import { Approver } from "./Approver";

type EventState = "loading" | "live" | "reconnecting" | "offline" | "complete" | "error";

function waitForRetry(milliseconds: number, signal: AbortSignal): Promise<void> {
  return new Promise((resolve) => {
    const timer = setTimeout(resolve, milliseconds);
    signal.addEventListener("abort", () => {
      clearTimeout(timer);
      resolve();
    }, { once: true });
  });
}

export function TaskDetailPage({ taskId, role }: { taskId: string; role: DashboardRole }) {
  const [task, setTask] = useState<Task>();
  const [events, setEvents] = useState<AuditEvent[]>([]);
  const [eventState, setEventState] = useState<EventState>("loading");
  const [eventError, setEventError] = useState<string>();
  const [diff, setDiff] = useState<string>();
  const [diffState, setDiffState] = useState<"loading" | "ready" | "error">("loading");
  const [diffError, setDiffError] = useState<string>();
  const [result, setResult] = useState<{ plan?: unknown }>();
  const [cost, setCost] = useState<CostReport>();
  const [costError, setCostError] = useState<string>();
  const [resultError, setResultError] = useState<string>();
  const [error, setError] = useState<string>();
  const [pending, setPending] = useState(false);
  const [denyReason, setDenyReason] = useState("");
  const canMutate = canMutateDashboard(role);
  const [approver, setApprover] = useState("");

  useEffect(() => {
    let active = true;
    if (!task?.state) return;
    if (canAccessAuditAndCost(role)) {
      void getCostReport().then((report) => {
        if (active) { setCost(report); setCostError(undefined); }
      }).catch((reason) => { if (active) setCostError(errorMessage(reason)); });
    }
    setResultError(undefined);
    setDiffError(undefined);
    void getTaskDiff(taskId).then((response) => {
      if (active) {
        setDiff(response.diff);
        setDiffState("ready");
      }
    }).catch((reason: unknown) => {
      if (active) {
        setDiffError(errorMessage(reason));
        setDiffState("error");
      }
    });
    void getTaskResult(taskId).then((response) => {
      if (active) setResult(response);
    }).catch((reason: unknown) => {
      if (active) setResultError(errorMessage(reason));
    });
    return () => {
      active = false;
    };
  }, [taskId, task?.state, role]);

  useEffect(() => {
    const controller = new AbortController();
    let cursor = 0;
    let attempts = 0;
    const loadAndStream = async () => {
      try {
        const current = await getTask(taskId);
        if (controller.signal.aborted) return;
        setTask(current);
        setError(undefined);
      } catch (reason) {
        if (!controller.signal.aborted) {
          setError(errorMessage(reason));
          setEventState("error");
        }
        return;
      }

      while (!controller.signal.aborted) {
        setEventState(attempts === 0 ? "loading" : "reconnecting");
        try {
          cursor = await streamTaskEvents(taskId, cursor, controller.signal, (batch, nextCursor) => {
            cursor = nextCursor;
            setEvents((current) => mergeEvents(current, batch));
            setEventState("live");
            setEventError(undefined);
            void getTask(taskId).then((updated) => {
              if (!controller.signal.aborted) setTask(updated);
            }).catch((reason: unknown) => {
              if (!controller.signal.aborted) setEventError(errorMessage(reason));
            });
          });
          if (controller.signal.aborted) return;
          const updated = await getTask(taskId);
          if (controller.signal.aborted) return;
          setTask(updated);
          if (isTerminalTask(updated)) {
            setEventState("complete");
            return;
          }
          attempts += 1;
          setEventState("reconnecting");
          await waitForRetry(reconnectDelay(attempts, 500, 5_000), controller.signal);
        } catch (reason) {
          if (controller.signal.aborted) return;
          const message = errorMessage(reason);
          setEventError(message);
          if (!isOfflineError(reason)) {
            setEventState("error");
            return;
          }
          setEventState("offline");
          attempts += 1;
          await waitForRetry(reconnectDelay(attempts, 500, 5_000), controller.signal);
        }
      }
    };
    void loadAndStream();
    return () => controller.abort();
  }, [taskId]);

  const runOperation = async (operation: "approve" | "deny" | "cancel") => {
    if (operation === "deny" && !denyReason.trim()) {
      setError("A denial reason is required.");
      return;
    }
    setPending(true);
    try {
      const updated = operation === "approve"
        ? await approveTask(taskId, approver)
        : operation === "deny"
          ? await denyTask(taskId, denyReason.trim(), approver)
          : await cancelTask(taskId, approver);
      setApprover("");
      setTask(updated);
      setDenyReason("");
      setError(undefined);
    } catch (reason) {
      setError(errorMessage(reason));
    } finally {
      setPending(false);
    }
  };

  return <main className="mx-auto min-h-screen max-w-5xl px-6 py-8">
    <header className="mb-6"><p className="text-sm uppercase tracking-[0.3em] text-sky-400">Astra Coder</p><h1 className="mt-2 text-3xl font-bold">Task details</h1></header>
    {error && <p role="alert" className="mb-4 rounded border border-rose-700 bg-rose-950/40 p-3 text-rose-200">{error}</p>}
    {!task && !error && <p role="status">Loading task…</p>}
    {task && <>
      <section className="rounded-xl border border-slate-800 bg-slate-900 p-5">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <h2 className="text-xl font-semibold">{safeDisplayText(task.prompt)}</h2>
          <StatusBadge state={task.state} />
        </div>
        <dl className="mt-4 grid gap-2 text-sm text-slate-400 sm:grid-cols-2">
          <div><dt className="inline">Task ID: </dt><dd className="inline">{task.id}</dd></div>
          <div><dt className="inline">Risk: </dt><dd className="inline">{task.risk}</dd></div>
          <div><dt className="inline">Repository: </dt><dd className="inline">{safeDisplayText(task.repo_path)}</dd></div>
          <div><dt className="inline">Task tokens: </dt><dd className="inline">{task.tokens.toLocaleString()}</dd></div>
        </dl>
        {task.failure_reason && <p className="mt-3 text-sm text-rose-300">{safeDisplayText(task.failure_reason)}</p>}
        <div className="mt-4 flex flex-wrap items-center gap-2">
          {canMutate && !isTerminalTask(task) && <Approver value={approver} onChange={setApprover} />}
          {canMutate && task.state === "awaiting_approval" && <>
            <button type="button" disabled={pending} onClick={() => void runOperation("approve")} className="rounded-md bg-emerald-600 px-3 py-2 text-sm disabled:opacity-60">{pending ? "Approving…" : "Approve"}</button>
            <input aria-label="Denial reason" value={denyReason} onChange={(event) => setDenyReason(event.target.value)} placeholder="Reason for denial" className="rounded-md border border-slate-700 bg-slate-950 px-3 py-2 text-sm" />
            <button type="button" disabled={pending || !denyReason.trim()} onClick={() => void runOperation("deny")} className="rounded-md border border-rose-700 px-3 py-2 text-sm text-rose-200 disabled:opacity-60">Deny</button>
          </>}
          {canMutate && !isTerminalTask(task) && <button type="button" disabled={pending} onClick={() => void runOperation("cancel")} className="rounded-md border border-slate-600 px-3 py-2 text-sm disabled:opacity-60">Cancel task</button>}
        </div>
      </section>
      <section className="mt-5 rounded-xl border border-slate-800 bg-slate-900 p-5">
        <h2 className="font-semibold">Plan</h2>
        <pre className="mt-3 whitespace-pre-wrap text-sm text-slate-300">{safeDisplayJson(result?.plan ?? task.plan ?? "No plan recorded yet.")}</pre>
      </section>
      <section className="mt-5 rounded-xl border border-slate-800 bg-slate-900 p-5">
        <h2 className="font-semibold">Execution result</h2>
        {resultError ? <p role="alert" className="mt-3 text-sm text-rose-300">{resultError}</p>
          : result === undefined ? <p role="status" className="mt-3 text-sm text-slate-400">Loading execution result…</p>
            : <pre className="mt-3 max-h-96 overflow-auto whitespace-pre-wrap rounded bg-slate-950 p-3 text-xs text-slate-300">{safeDisplayJson(result)}</pre>}
        {costError && <p role="alert">{costError}</p>}
        {cost && <p className="mt-3 text-sm text-slate-400">Estimated task cost at blended rate: {taskEstimate(task.tokens, cost)}</p>}
      </section>
      <div className="mt-5"><DiffViewer diff={diff ? safeDisplayText(diff) : diff} state={diffState} error={diffError} /></div>
      <div className="mt-5"><EventStream events={events} state={eventState} error={eventError} /></div>
    </>}
  </main>;
}
