"use client";

import { useEffect, useState } from "react";
import { ApiError, errorMessage, getAuditEvents, getAuditVerification, type AuditEvent, type AuditVerification } from "../lib/api";
import { safeDisplayText } from "../lib/display";

type VerificationState = "loading" | "verified" | "tampered" | "error";

export function AuditPage() {
  const [verification, setVerification] = useState<AuditVerification>();
  const [verificationState, setVerificationState] = useState<VerificationState>("loading");
  const [verificationError, setVerificationError] = useState<string>();
  const [events, setEvents] = useState<AuditEvent[]>([]);
  const [eventsError, setEventsError] = useState<string>();

  useEffect(() => {
    let active = true;
    void getAuditVerification().then((result) => {
      if (!active) return;
      setVerification(result);
      setVerificationState(result.verified === true ? "verified" : "tampered");
    }).catch((reason: unknown) => {
      if (!active) return;
      if (reason instanceof ApiError && reason.kind === "integrity") {
        setVerificationState("tampered");
        setVerificationError(errorMessage(reason));
      } else {
        setVerificationState("error");
        setVerificationError(errorMessage(reason));
      }
    });
    void getAuditEvents().then((result) => {
      if (active) setEvents(result);
    }).catch((reason: unknown) => {
      if (active) setEventsError(errorMessage(reason));
    });
    return () => {
      active = false;
    };
  }, []);

  const indicator = verificationState === "verified" ? "VERIFIED"
    : verificationState === "tampered" ? "TAMPERED"
    : verificationState === "loading" ? "Checking…"
    : "UNAVAILABLE";

  return <main className="mx-auto min-h-screen max-w-7xl px-6 py-8">
    <header className="mb-8"><p className="text-sm uppercase tracking-[0.3em] text-sky-400">Astra Coder</p><h1 className="mt-2 text-3xl font-bold">Audit viewer</h1></header>
    <section aria-label="Audit verification" className="rounded-xl border border-slate-800 bg-slate-900 p-5">
      <h2 className="font-semibold">Ed25519 signed ledger and hash-chain status</h2>
      <p role={verificationState === "error" ? "alert" : "status"} className={`mt-3 text-lg font-bold ${verificationState === "verified" ? "text-emerald-300" : verificationState === "tampered" ? "text-rose-300" : "text-slate-300"}`}>{indicator}</p>
      {verificationError && <p className="mt-2 text-sm text-rose-300">{verificationError}</p>}
      {verification && <p className="mt-2 text-sm text-slate-400">{verification.ledger_events} signed ledger events · {verification.audit_events} audit events</p>}
    </section>
    <section className="mt-6 rounded-xl border border-slate-800 bg-slate-900 p-5">
      <h2 className="font-semibold">Audit events</h2>
      {eventsError && <p role="alert" className="mt-3 text-sm text-rose-300">{eventsError}</p>}
      {!eventsError && events.length === 0 && <p className="mt-3 text-sm text-slate-400">No audit events.</p>}
      {events.length > 0 && <div className="mt-3 overflow-x-auto"><table className="w-full text-left text-sm">
        <thead className="text-zinc-400"><tr><th>Sequence</th><th>Time</th><th>Actor</th><th>Event type</th><th>Decision</th></tr></thead>
        <tbody className="divide-y divide-slate-800">{events.map((event) => <tr key={event.sequence}>
          <td>{event.sequence}</td>
          <td className="py-2 pr-4">{event.occurred_at ? new Date(event.occurred_at).toLocaleString() : "—"}</td>
          <td className="py-2 pr-4">{safeDisplayText(event.actor ?? "Unknown")}</td>
          <td className="py-2 pr-4">{safeDisplayText(event.action)}</td>
          <td className="py-2">{safeDisplayText(event.decision)}</td>
        </tr>)}</tbody>
      </table></div>}
    </section>
  </main>;
}
