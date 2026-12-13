import type { AuditEvent } from "./api";

export type EventBatch = {
  events: AuditEvent[];
  cursor: number;
};

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null;
}

function parseSequence(value: unknown): number | undefined {
  return typeof value === "number" && Number.isInteger(value) && value >= 0 ? value : undefined;
}

function toAuditEvent(
  value: unknown,
  sequenceFromId?: number,
  eventType?: string,
): AuditEvent | undefined {
  if (!isRecord(value)) return undefined;
  const sequence = parseSequence(value.sequence) ?? sequenceFromId;
  if (sequence === undefined) return undefined;
  return {
    sequence,
    cursor: sequenceFromId ?? sequence,
    action: typeof value.action === "string" ? value.action : eventType ?? "progress",
    decision: typeof value.decision === "string" ? value.decision : "",
    target: typeof value.target === "string" ? value.target : "",
    occurred_at: typeof value.occurred_at === "string" ? value.occurred_at : "",
    metadata: isRecord(value.metadata) ? value.metadata : {},
    actor: typeof value.actor === "string" ? value.actor : undefined,
    eventType: eventType || (typeof value.type === "string" ? value.type : undefined),
    message: typeof value.message === "string" ? value.message : typeof value.content === "string" ? value.content : undefined,
    state: typeof value.state === "string" ? value.state : undefined,
  };
}

/** Parse one finite SSE response and return its replay cursor. */
export function parseEventStream(text: string, after = 0): EventBatch {
  const events: AuditEvent[] = [];
  let cursor = after;

  for (const block of text.split(/\r?\n\r?\n/)) {
    let id: number | undefined;
    let eventType: string | undefined;
    const data: string[] = [];
    for (const line of block.split(/\r?\n/)) {
      if (line.startsWith("id:")) {
        const candidate = Number.parseInt(line.slice(3).trim(), 10);
        id = Number.isInteger(candidate) && candidate >= 0 ? candidate : undefined;
      } else if (line.startsWith("event:")) {
        eventType = line.slice(6).trim();
      } else if (line.startsWith("data:")) {
        data.push(line.slice(5).trimStart());
      }
    }
    if (data.length === 0) continue;

    try {
      const event = toAuditEvent(JSON.parse(data.join("\n")) as unknown, id, eventType);
      if (!event) continue;
      const eventCursor = event.cursor ?? event.sequence;
      cursor = Math.max(cursor, eventCursor);
      if (eventCursor > after) events.push(event);
    } catch {
      // Ignore a malformed event so the next reconnect can resume at the last valid cursor.
    }
  }

  return { events: mergeEvents([], events), cursor };
}

export function mergeEvents(existing: AuditEvent[], incoming: AuditEvent[]): AuditEvent[] {
  const bySequence = new Map<number, AuditEvent>();
  for (const event of [...existing, ...incoming]) {
    bySequence.set(event.cursor ?? event.sequence, event);
  }
  return [...bySequence.values()].sort(
    (left, right) => (left.cursor ?? left.sequence) - (right.cursor ?? right.sequence),
  );
}

/** Exponential backoff for finite snapshot reconnects, capped for offline clients. */
export function reconnectDelay(attempt: number, base = 1_000, maximum = 30_000): number {
  const safeAttempt = Math.max(0, Math.floor(attempt));
  return Math.min(maximum, base * (2 ** safeAttempt));
}
