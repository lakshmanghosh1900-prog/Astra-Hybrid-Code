const SENSITIVE_FIELD = /(api.?key|access.?token|secret|signature|private.?key|credential|password)/i;

export function safeDisplayText(value: string): string {
  return value
    .replace(/-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/gi, "[REDACTED PRIVATE KEY]")
    .replace(/\b(?:Bearer\s+)?(?:sk-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9_]{16,}|xox[baprs]-[A-Za-z0-9-]{16,})\b/gi, "[REDACTED CREDENTIAL]")
    .replace(/\bBearer\s+[^\s,;]+/gi, "[REDACTED]")
    .replace(/(?:api[_ -]?key|private[_ -]?key|access[_ -]?token|secret|signature|password)["']?\s*[:=]\s*(?:"[^"]*"|'[^']*'|[^,\s;]+)/gi, "[REDACTED]");
}

export function redactSensitive(value: unknown, fieldName = "", depth = 0): unknown {
  if (SENSITIVE_FIELD.test(fieldName)) return "[REDACTED]";
  if (typeof value === "string") return safeDisplayText(value);
  if (depth >= 8) return "[TRUNCATED]";
  if (Array.isArray(value)) return value.map((item) => redactSensitive(item, "", depth + 1));
  if (typeof value === "object" && value !== null) {
    return Object.fromEntries(
      Object.entries(value).filter(([key]) => !SENSITIVE_FIELD.test(key)).map(([key, item]) => [key, redactSensitive(item, key, depth + 1)]),
    );
  }
  return value;
}

export function safeDisplayJson(value: unknown): string {
  try {
    return JSON.stringify(redactSensitive(value), null, 2) ?? "No execution result available.";
  } catch {
    return "Execution result could not be displayed safely.";
  }
}
