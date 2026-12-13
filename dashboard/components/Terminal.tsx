"use client";

import Link from "next/link";
import { useEffect, useRef, useState } from "react";
import {
  approveTask, cancelTask, createTask, denyTask, errorMessage, getTask, isOfflineError,
  isTerminalTask, listTasks, streamTaskEvents, taskLifecycleState, type AuditEvent, type Task,
} from "../lib/api";
import { safeDisplayJson, safeDisplayText } from "../lib/display";
import { reconnectDelay } from "../lib/events";
import { canMutateDashboard } from "../lib/roles";
import { useDashboardIdentity } from "./AuthGate";
import { StatusBadge } from "./StatusBadge";
import { Approver } from "./Approver";

function Entry({ event }: { event: AuditEvent }) {
  const kind = event.eventType || event.action;
  const tone = /failed|error/.test(kind) ? "text-red-400" : /success|passed|completed/.test(kind)
    ? "text-green-400" : /tool_call|code_applied/.test(kind) ? "text-cyan-300" : "text-zinc-400";
  const description = [event.action !== kind && event.action, event.decision, event.state, event.message].filter(Boolean).join(" · ");
  return <div className={`border-l border-zinc-800 pl-3 ${tone}`}>
    <span className="mr-3 text-zinc-500">{String(event.cursor).padStart(3, "0")}</span>
    <strong>{safeDisplayText(kind)}</strong> {safeDisplayText(description)}
    {event.metadata && Object.keys(event.metadata).length > 0 &&
      <pre className="whitespace-pre-wrap text-xs">{safeDisplayJson(event.metadata)}</pre>}
  </div>;
}

function ExecutionLog({ id, update }: { id: string; update: (task: Task) => void }) {
  const [events, setEvents] = useState<AuditEvent[]>([]);
  const [error, setError] = useState<string>();
  const [status, setStatus] = useState("Connecting");
  const panel = useRef<HTMLDivElement>(null);
  const follow = useRef(true);
  const latestUpdate = useRef(update);
  latestUpdate.current = update;

  useEffect(() => {
    const controller = new AbortController();
    const { signal } = controller;
    let cursor = 0;
    let retries = 0;
    let timer: ReturnType<typeof setTimeout>;
    let refresh: ReturnType<typeof setTimeout>;
    let version = 0;
    async function sync() {
      const request = ++version;
      const task = await getTask(id);
      if (!signal.aborted && request === version) latestUpdate.current(task);
      return task;
    }
    async function connect() {
      try {
        await streamTaskEvents(id, cursor, signal, (batch, next) => {
          if (signal.aborted) return;
          cursor = next;
          retries = 0;
          setStatus("Live");
          setError(undefined);
          setEvents((previous) => previous.concat(batch));
          clearTimeout(refresh);
          refresh = setTimeout(() => void sync().catch((reason) => setError(errorMessage(reason))), 150);
        });
        clearTimeout(refresh);
        if (signal.aborted) return;
        const current = await sync();
        if (signal.aborted) return;
        if (isTerminalTask(current)) return setStatus("Complete");
        setStatus("Reconnecting");
      } catch (reason) {
        if (signal.aborted) return;
        setError(errorMessage(reason));
        if (!isOfflineError(reason)) return setStatus("Stopped");
        setStatus("Offline · retrying");
      }
      timer = setTimeout(connect, reconnectDelay(retries++));
    }
    void connect();
    return () => {
      controller.abort();
      clearTimeout(timer);
      clearTimeout(refresh);
    };
  }, [id]);

  useEffect(() => {
    if (panel.current && follow.current) panel.current.scrollTop = panel.current.scrollHeight;
  }, [events]);

  return <div ref={panel} className="min-h-0 flex-1 overflow-auto scroll-smooth p-4" onScroll={({ currentTarget }) => {
    follow.current = currentTarget.scrollHeight - currentTarget.scrollTop - currentTarget.clientHeight < 50;
  }}>
    <div role="log" aria-label="Task events" className="space-y-3 whitespace-pre-wrap break-words">
      {events.map((event) => <Entry key={event.cursor} event={event} />)}
    </div>
    <p className="mt-4 text-xs text-zinc-400">{status} · {events.length} events</p>
    {error && <p role="alert" className="text-red-400">{error}</p>}
  </div>;
}

export function Terminal() {
  const { role } = useDashboardIdentity();
  const writable = canMutateDashboard(role);
  const [tasks, setTasks] = useState<Task[]>([]);
  const [selected, setSelected] = useState<string>();
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string>();
  const [prompt, setPrompt] = useState("");
  const [repo, setRepo] = useState(".");
  const [reason, setReason] = useState("");
  const [approver, setApprover] = useState("");
  const palette = useRef<HTMLDialogElement>(null);
  const input = useRef<HTMLInputElement>(null);
  const denial = useRef<HTMLInputElement>(null);
  const active = tasks.find((task) => task.id === selected);
  const waiting = active?.state === "awaiting_approval";
  const idle = !active || isTerminalTask(active);
  const state = busy ? "Running" : idle ? "Idle" : taskLifecycleState(active.state) === "pending" ? "Waiting" : "Running";

  useEffect(() => {
    let mounted = true;
    void listTasks().then((items) => {
      if (!mounted) return;
      setTasks(items);
      setSelected((items.find((task) => !isTerminalTask(task)) ?? items[0])?.id);
    }).catch((failure) => {
      if (mounted) setError(errorMessage(failure));
    }).finally(() => { if (mounted) setLoading(false); });
    function shortcut(event: KeyboardEvent) {
      if (!(event.metaKey || event.ctrlKey) || event.key.toLowerCase() !== "k") return;
      event.preventDefault();
      if (palette.current?.open) palette.current.close();
      else palette.current?.showModal();
    }
    window.addEventListener("keydown", shortcut);
    return () => {
      mounted = false;
      window.removeEventListener("keydown", shortcut);
    };
  }, []);

  function select(id: string) {
    setSelected(id);
    setApprover("");
    setReason("");
    setError(undefined);
  }

  function update(current: Task) {
    setTasks((items) => items.map((item) => item.id === current.id ? current : item));
  }

  async function run(action: "Approve" | "Deny" | "Cancel" | "Send") {
    palette.current?.close();
    if (!writable || busy || loading) return;
    if (action === "Send" && (!repo.trim() || !prompt.trim())) return;
    if (action !== "Send" && (!active || idle || (!waiting && action !== "Cancel"))) return;
    if (action === "Deny" && !reason.trim()) return denial.current?.focus();
    setBusy(true);
    setError(undefined);
    try {
      if (action === "Send") {
        const created = await createTask(prompt.trim(), repo.trim(), approver);
        setTasks((items) => [created, ...items]);
        select(created.id);
        setPrompt("");
      } else if (active) {
        update(await (action === "Approve" ? approveTask(active.id, approver) : action === "Deny"
          ? denyTask(active.id, reason.trim(), approver) : cancelTask(active.id, approver)));
        setApprover("");
        setReason("");
      }
    } catch (failure) {
      setError(errorMessage(failure));
    } finally {
      setBusy(false);
    }
  }

  const actions = writable && !idle && <>
    {waiting && <>
      <button disabled={busy} className="text-green-400" onClick={() => void run("Approve")}>[Approve]</button>
      <button disabled={busy} className="text-red-400" onClick={() => void run("Deny")}>[Deny]</button>
    </>}
    <button disabled={busy} onClick={() => void run("Cancel")}>[Cancel]</button>
  </>;

  return <main className="flex h-[calc(100dvh-3rem)] flex-col bg-zinc-950 font-mono text-sm text-zinc-300">
    <div className="flex min-h-0 flex-1 flex-col sm:flex-row">
      <aside aria-label="Sessions" className="max-h-36 overflow-auto border-zinc-800 bg-zinc-900/40 sm:max-h-none sm:w-64 sm:border-r">
        <h2 className="p-4 text-xs uppercase tracking-widest text-zinc-400">Sessions / {tasks.length}</h2>
        {tasks.map((task) => <button key={task.id} aria-pressed={task.id === selected} disabled={busy}
          className="block w-full border-l-2 border-transparent p-3 text-left hover:bg-zinc-900 aria-pressed:border-cyan-300 aria-pressed:bg-zinc-800/60"
          onClick={() => select(task.id)}>
          <span className="mb-2 block truncate">{safeDisplayText(task.prompt)}</span><StatusBadge state={task.state} />
        </button>)}
      </aside>
      <section className="flex min-h-0 min-w-0 flex-1 flex-col">
        <header className="flex items-center gap-4 border-b border-zinc-800 p-4">
          <h1 className="truncate">{active ? safeDisplayText(active.prompt) : "Terminal"}</h1>
          {active && <Link className="text-xs text-cyan-300" href={`/tasks/${encodeURIComponent(active.id)}`}>Details</Link>}
          <button className="ml-auto whitespace-nowrap text-xs text-zinc-400" onClick={() => palette.current?.showModal()}>[⌘/Ctrl K]</button>
        </header>
        {active ? <>
          <p className="break-all px-4 pt-3 text-xs text-zinc-400">{safeDisplayText(active.repo_path)} · {active.risk} · {active.state}</p>
          <ExecutionLog key={active.id} id={active.id} update={update} />
        </> : <p className="flex-1 p-4 text-zinc-400">{loading ? "Loading sessions…" : error ? "" : "No tasks yet."}</p>}
        {error && <p role="alert" className="p-3 text-red-400">{error}</p>}
        {writable && <div className="space-y-3 border-t border-zinc-800 p-4">
          <Approver value={approver} onChange={setApprover} />
          {!idle && <div className="flex flex-wrap gap-3">
            {waiting && <input ref={denial} aria-label="Denial reason" className="min-w-0 flex-1 bg-transparent" maxLength={2000} placeholder="Reason for denial" value={reason} onChange={(event) => setReason(event.target.value)} />}
            {actions}
          </div>}
          <form className="flex gap-3 bg-zinc-900 p-3" onSubmit={(event) => { event.preventDefault(); void run("Send"); }}>
            <input aria-label="Repository" className="w-1/5 bg-transparent text-zinc-400" required maxLength={4096} value={repo} onChange={(event) => setRepo(event.target.value)} />
            <span className="text-cyan-300">&gt;</span>
            <input ref={input} aria-label="New task" className="min-w-0 flex-1 bg-transparent" disabled={busy} required maxLength={100000} value={prompt} onChange={(event) => setPrompt(event.target.value)} placeholder="Enter a task…" />
            <button disabled={loading || busy || !prompt.trim() || !repo.trim()} className="text-cyan-300">[Send]</button>
          </form>
        </div>}
      </section>
    </div>
    <footer className="flex flex-wrap gap-4 border-t border-zinc-800 px-4 py-2 text-xs">
      <span>{active?.model || "Model unavailable"}</span>
      <span>{active?.tokens ?? 0}/{active?.max_tokens ?? "—"} tokens</span>
      <span className="ml-auto text-cyan-300">● {state}</span>
    </footer>
    <dialog ref={palette} aria-label="Command palette" className="w-80 border border-zinc-700 bg-zinc-900 p-5 text-zinc-100">
      <div className="flex flex-col items-start gap-4">
        <h2>Command palette</h2>
        {writable && <button onClick={() => { palette.current?.close(); input.current?.focus(); }}>[New task]</button>}
        {actions}
        <Link href="/tasks">[All tasks]</Link>
        <button onClick={() => palette.current?.close()}>[Close]</button>
      </div>
    </dialog>
  </main>;
}
