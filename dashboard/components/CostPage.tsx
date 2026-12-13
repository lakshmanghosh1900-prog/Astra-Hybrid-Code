"use client";

import { useEffect, useState } from "react";
import { errorMessage, getCostReport, listTasks, taskEstimate, type Task, type CostReport } from "../lib/api";
import { safeDisplayText } from "../lib/display";
import { canAccessAuditAndCost } from "../lib/roles";
import { useDashboardIdentity } from "./AuthGate";

export function CostPage() {
  const { role } = useDashboardIdentity();
  const [report, setReport] = useState<CostReport>();
  const [tasks, setTasks] = useState<Task[]>([]);
  const [error, setError] = useState<string>();

  useEffect(() => {
    if (!canAccessAuditAndCost(role)) return;
    let active = true;
    void listTasks().then((items) => {
      if (active) setTasks(items);
    }).catch((reason) => { if (active) setError(errorMessage(reason)); });
    void getCostReport().then((value) => {
      if (active) setReport(value);
    }).catch((reason: unknown) => {
      if (active) setError(errorMessage(reason));
    });
    return () => {
      active = false;
    };
  }, [role]);

  if (!canAccessAuditAndCost(role)) {
    return <main className="p-6"><p role="alert">[ERROR 403] RBAC_DENIED: Action not permitted</p></main>;
  }

  return <main className="mx-auto min-h-screen max-w-7xl px-6 py-8">
    <header className="mb-8"><p className="text-sm uppercase tracking-[0.3em] text-sky-400">Astra Coder</p><h1 className="mt-2 text-3xl font-bold">Cost monitor</h1></header>
    {error && <p role="alert" className="mb-4 rounded border border-rose-700 bg-rose-950/40 p-3 text-rose-200">{error}</p>}
    {!report && !error && <p role="status">Loading cost report…</p>}
    {report && <>
      <section className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <article className="rounded-xl border border-slate-800 bg-slate-900 p-5"><p className="text-xs text-slate-400">Total tokens</p><p className="mt-2 text-2xl font-semibold">{report.total_tokens.toLocaleString()}</p></article>
        <article className="rounded-xl border border-slate-800 bg-slate-900 p-5"><p className="text-xs text-slate-400">Prompt tokens</p><p className="mt-2 text-2xl font-semibold">{report.prompt_tokens.toLocaleString()}</p></article>
        <article className="rounded-xl border border-slate-800 bg-slate-900 p-5"><p className="text-xs text-slate-400">Completion tokens</p><p className="mt-2 text-2xl font-semibold">{report.completion_tokens.toLocaleString()}</p></article>
        <article className="rounded-xl border border-slate-800 bg-slate-900 p-5"><p className="text-xs text-slate-400">Estimated aggregate cost</p><p className="mt-2 text-2xl font-semibold">{report.estimated_cost}</p></article>
      </section>
      <section className="mt-6 rounded-xl border border-slate-800 bg-slate-900 p-5">
        <h2 className="font-semibold">Usage by model</h2>
        {report.models.length === 0 ? <p className="mt-3 text-sm text-slate-400">No model usage recorded.</p> : <div className="mt-3 overflow-x-auto"><table className="w-full text-left text-sm">
          <thead className="text-slate-400"><tr><th className="py-2 pr-4">Model</th><th className="py-2 pr-4">Prompt tokens</th><th className="py-2 pr-4">Completion tokens</th><th className="py-2">Estimated cost</th></tr></thead>
          <tbody className="divide-y divide-slate-800">{report.models.map((model) => <tr key={model.model}>
            <td className="py-2 pr-4">{safeDisplayText(model.model)}</td><td className="py-2 pr-4">{model.prompt_tokens.toLocaleString()}</td><td className="py-2 pr-4">{model.completion_tokens.toLocaleString()}</td><td className="py-2">{model.estimated_cost}</td>
          </tr>)}</tbody>
        </table></div>}
      </section>
      <section className="mt-6 rounded-xl border border-slate-800 bg-slate-900 p-5">
        <h2 className="font-semibold">Task estimates</h2>
        <p className="mt-2 text-sm text-slate-400">Task tokens × average cost per token across all models. These estimates are approximate and may differ from billed usage.</p>
        {tasks.map((task) => <div className="mt-3 flex flex-wrap justify-between gap-3 text-sm" key={task.id}>
          <span>{task.id} · {task.tokens.toLocaleString()} tokens</span><span>{taskEstimate(task.tokens, report)}</span>
        </div>)}
      </section>
    </>}
  </main>;
}
