import { sha256Hex } from "./crypto.ts";

export type WriteDisposition = "success" | "terminal" | "retryable";

export const TERMINAL_STATUSES: readonly number[] = [401, 403, 422];

export function classifyStatus(statusCode: number): WriteDisposition {
  if (statusCode >= 200 && statusCode < 300) return "success";
  if (TERMINAL_STATUSES.includes(statusCode)) return "terminal";
  return "retryable";
}

export function idempotencyKey(
  tenant: string,
  identity: string,
  method: string,
  clientSequenceId: number,
): string {
  const material = `${tenant}\x1f${identity}\x1f${method}\x1f${clientSequenceId}`;
  return sha256Hex(material);
}

export function operationRequestDigest(operation: string, payloadDigest: string): string {
  return sha256Hex(`${operation}\x1f${payloadDigest}`);
}

export interface QueuedWrite {
  readonly operationId: string;
  readonly method: "POST" | "PUT" | "PATCH" | "DELETE";
  readonly path: string;
  readonly payloadDigest: string;
  readonly identity: string;
  readonly tenant: string;
  readonly contractVersion: string;
  readonly clientSequenceId: number;
  readonly attempts: number;
  readonly state: "PENDING" | "FAILED_TERMINAL";
}

export function createQueuedWrite(input: {
  method: "POST" | "PUT" | "PATCH" | "DELETE";
  path: string;
  payloadDigest: string;
  identity: string;
  tenant: string;
  contractVersion: string;
  clientSequenceId: number;
}): QueuedWrite {
  if (!input.path.startsWith("/") || input.path.includes("\\") || input.path.split("/").includes("..")) {
    throw new Error("invalid_endpoint_path");
  }
  return {
    operationId: idempotencyKey(input.tenant, input.identity, input.method, input.clientSequenceId),
    method: input.method,
    path: input.path,
    payloadDigest: input.payloadDigest,
    identity: input.identity,
    tenant: input.tenant,
    contractVersion: input.contractVersion,
    clientSequenceId: input.clientSequenceId,
    attempts: 0,
    state: "PENDING",
  };
}
