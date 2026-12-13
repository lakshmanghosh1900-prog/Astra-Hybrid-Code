"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import Link from "next/link";
import {
  approveTask,
  denyTask,
  errorMessage,
  listTasks,
  isTerminalTask,
  streamTaskEvents,
  type Task,
} from "../lib/api";
import { safeDisplayText } from "../lib/display";
import { canMutateDashboard, type DashboardRole } from "../lib/roles";
import { ApprovalInbox, type PendingAction } from "./ApprovalInbox";
import { StatusBadge } from "./StatusBadge";
import { Approver } from "./Approver";

export function TaskDashboardPage({ role }: { role: DashboardRole }) {
  const [tasks, setTasks] = useState<Task[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string>();
  const [pendingAction, setPendingAction] = useState<PendingAction>();
  const canApprove = canMutateDashboard(role);
  const [approver, setApprover] = useState("");
  const revision = useRef(0);

  const refreshTasks = useCallback(async () => {
    const request = ++revision.current;
    try {
      const updated = await listTasks();
      if (request !== revision.current) return;
      setTasks(updated);
      setError(undefined);
    } catch (reason) {
      if (request === revision.current) setError(errorMessage(reason));
    } finally {
      if (request === revision.current) setLoading(false);
    }
  }, []);

  useEffect(() => {
    void refreshTasks();
    const timer = setInterval(refreshTasks, 10000);
    return () => clearInterval(timer);
  }, [refreshTasks]);

  const watched = tasks.filter((task) => !isTerminalTask(task)).slice(0, 3).map((task) => task.id).join(",");
  useEffect(() => {
    const controller = new AbortController();
    let timer: ReturnType<typeof setTimeout>;
    const follow = async (id: string) => {
      let cursor = 0;
      while (!controller.signal.aborted) {
        try {
          await streamTaskEvents(id, cursor, controller.signal, (_, next) => {
            cursor = next;
            clearTimeout(timer);
            timer = setTimeout(refreshTasks, 150);
          });
        } catch (reason) {
          if (!controller.signal.aborted) setError(errorMessage(reason));
        }
        if (!controller.signal.aborted) await new Promise((resolve) => setTimeout(resolve, 2000));
      }
    };
    if (watched) watched.split(",").forEach((id) => void follow(id));
    return () => { controller.abort(); clearTimeout(timer); };
  }, [watched, refreshTasks]);

  const runTaskOperation = async (operation: "approve" | "deny", task: Task, reason = "") => {
    setPendingAction({ taskId: task.id, operation });
    try {
      const updated = operation === "approve"
        ? await approveTask(task.id, approver)
        : await denyTask(task.id, reason.trim(), approver);
      setApprover("");
      revision.current += 1;
      setTasks((current) => current.map((item) => item.id === updated.id ? updated : item));
      setError(undefined);
    } catch (failure) {
      setError(errorMessage(failure));
    } finally {
      setPendingAction(undefined);
    }
  };

  return <main className="mx-auto min-h-screen max-w-7xl px-6 py-8">
    <header className="mb-8">
      <p className="text-sm uppercase tracking-[0.3em] text-sky-400">Astra Coder</p>
      <h1 className="mt-2 text-3xl font-bold">Task dashboard</h1>
      <p className="mt-2 text-slate-400">Live task state and authorized review actions.</p>
    </header>
    {error && <p role="alert" className="mb-4 rounded border border-rose-700 bg-rose-950/40 p-3 text-rose-200">{error}</p>}
    {canApprove && <div className="mb-6">
      <Approver value={approver} onChange={setApprover} />
      <ApprovalInbox
        tasks={tasks}
        onApprove={(task) => void runTaskOperation("approve", task)}
        onDeny={(task, reason) => void runTaskOperation("deny", task, reason)}
        pendingAction={pendingAction}
      />
    </div>}
    <section aria-labelledby="task-list-heading" className="rounded-xl border border-slate-800 bg-slate-900 p-5">
      <h2 id="task-list-heading" className="font-semibold">Tasks</h2>
      {loading && <p role="status" className="mt-3 text-sm text-slate-400">Loading tasks…</p>}
      {!loading && tasks.length === 0 && <p className="mt-3 text-sm text-slate-400">No tasks yet.</p>}
      {!loading && tasks.length > 0 && <ul className="mt-4 divide-y divide-slate-800">
        {tasks.map((task) => <li key={task.id} className="py-4">
          <Link href={`/tasks/${encodeURIComponent(task.id)}`} className="block rounded-md focus:outline-none focus:ring-2 focus:ring-sky-400">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <span className="font-medium">{safeDisplayText(task.prompt)}</span>
              <StatusBadge state={task.state} />
            </div>
            <p className="mt-2 text-xs text-slate-500">{task.id} · {task.risk} · {task.tokens.toLocaleString()} tokens</p>
          </Link>
        </li>)}
      </ul>}
    </section>
  </main>;
}
