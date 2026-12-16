import { canonicalJson, sha256Hex } from "./crypto.ts";
import type { MobileScope } from "./scope.ts";

export interface BackendContract {
  readonly apiVersion: string;
  readonly authScheme: string;
  readonly rbacModel: string;
  readonly tenantModel: string;
  readonly contractDigest: string;
}

export const SHARED_BACKEND_CONTRACT = {
  apiVersion: "v1",
  authScheme: "bearer+jwt",
  rbacModel: "role-capability",
  tenantModel: "authenticated-actor-tenant",
} as const;

export const PUSH_REGISTRATION_ENDPOINT = "/api/push/registrations";

export function backendContractDigest(contract: Omit<BackendContract, "contractDigest">): string {
  return sha256Hex(
    canonicalJson({
      api_version: contract.apiVersion,
      auth_scheme: contract.authScheme,
      rbac_model: contract.rbacModel,
      tenant_model: contract.tenantModel,
    }),
  );
}

export function sealBackendContract(
  contract: Omit<BackendContract, "contractDigest"> = SHARED_BACKEND_CONTRACT,
): BackendContract {
  return {
    ...contract,
    contractDigest: backendContractDigest(contract),
  };
}

export function verifyBackendContract(contract: BackendContract): boolean {
  return contract.contractDigest === backendContractDigest(contract);
}

export type ParityArea = "api" | "auth" | "rbac" | "tenant";
export const PARITY_AREAS: readonly ParityArea[] = ["api", "auth", "rbac", "tenant"];

export interface MobileDeviation {
  readonly platform: "android" | "ios";
  readonly area: ParityArea;
  readonly description: string;
  readonly audited: boolean;
}

export interface PlatformParity {
  readonly platform: "android" | "ios";
  readonly boundContractDigest: string;
  readonly apiParity: boolean;
  readonly authParity: boolean;
  readonly rbacParity: boolean;
  readonly tenantParity: boolean;
  readonly deviations: readonly MobileDeviation[];
}

export const ROLES = ["viewer", "developer", "reviewer", "operator", "admin"] as const;
export type Role = (typeof ROLES)[number];

export interface WriteAuthorization {
  readonly allowed: boolean;
  readonly reason: "ok" | "invalid_role" | "scope_mismatch";
}

export function authorizeWrite(role: string, active: MobileScope, requested: MobileScope): WriteAuthorization {
  if (!(ROLES as readonly string[]).includes(role)) {
    return { allowed: false, reason: "invalid_role" };
  }
  if (active.tenant !== requested.tenant || active.identity !== requested.identity) {
    return { allowed: false, reason: "scope_mismatch" };
  }
  const allowed = role === "developer" || role === "operator" || role === "admin";
  return { allowed, reason: allowed ? "ok" : "invalid_role" };
}

export const SESSION_CONTRACT_KEYS = [
  "actor_id",
  "identity_id",
  "tenant_id",
  "role",
  "api_version",
  "auth_scheme",
  "rbac_model",
  "tenant_model",
  "contract_digest",
] as const;

export interface SessionContractView {
  readonly actor_id: string;
  readonly identity_id: string;
  readonly tenant_id: string;
  readonly role: Role;
  readonly api_version: string;
  readonly auth_scheme: string;
  readonly rbac_model: string;
  readonly tenant_model: string;
  readonly contract_digest: string;
  readonly release_authorized: false;
  readonly stage17_authorized: false;
  readonly production_authorized: false;
}

export function parseSessionContract(view: unknown): SessionContractView {
  if (typeof view !== "object" || view === null) throw new Error("invalid_session_contract");
  const record = view as Record<string, unknown>;
  for (const key of SESSION_CONTRACT_KEYS) {
    if (typeof record[key] !== "string" || record[key] === "") {
      throw new Error(`missing_session_field:${key}`);
    }
  }
  if (!(ROLES as readonly string[]).includes(String(record.role))) {
    throw new Error("invalid_session_role");
  }
  const expected = sealBackendContract().contractDigest;
  if (record.contract_digest !== expected) throw new Error("contract_digest_mismatch");
  if (
    record.release_authorized === true ||
    record.stage17_authorized === true ||
    record.production_authorized === true
  ) {
    throw new Error("authorization_lock_violated");
  }
  return {
    actor_id: String(record.actor_id),
    identity_id: String(record.identity_id),
    tenant_id: String(record.tenant_id),
    role: record.role as Role,
    api_version: String(record.api_version),
    auth_scheme: String(record.auth_scheme),
    rbac_model: String(record.rbac_model),
    tenant_model: String(record.tenant_model),
    contract_digest: String(record.contract_digest),
    release_authorized: false,
    stage17_authorized: false,
    production_authorized: false,
  };
}
