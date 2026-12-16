import { parseSessionContract } from "./contract.ts";
import type { SessionContractView } from "./contract.ts";
import { PUSH_REGISTRATION_ENDPOINT, SHARED_BACKEND_CONTRACT } from "./contract.ts";
import { classifyStatus } from "./idempotency.ts";
import type { WriteDisposition } from "./idempotency.ts";
import type { MobileScope } from "./scope.ts";

export interface ApiResponse {
  readonly status: number;
  readonly body: unknown;
}

export class ApiClientError extends Error {
  readonly status: number;
  constructor(message: string, status = 0) {
    super(message);
    this.name = "ApiClientError";
    this.status = status;
  }
}

export function jwtExpiryMs(token: string): number | null {
  const parts = token.split(".");
  if (parts.length !== 3) return null;
  try {
    const padded = parts[1].replace(/-/g, "+").replace(/_/g, "/");
    const payload = JSON.parse(atob(padded)) as Record<string, unknown>;
    return typeof payload.exp === "number" ? payload.exp * 1000 : null;
  } catch {
    return null;
  }
}

export class MobileApiClient {
  private readonly baseUrl: string;
  private token: string | null = null;
  private readonly fetchImpl: typeof fetch;

  constructor(baseUrl: string, fetchImpl: typeof fetch = fetch) {
    this.baseUrl = baseUrl.replace(/\/+$/, "");
    this.fetchImpl = fetchImpl;
  }

  setToken(token: string | null): void {
    if (token !== null && token.length > 8192) throw new ApiClientError("token_too_long");
    this.token = token;
  }

  private headers(extra: Record<string, string> = {}): Record<string, string> {
    const headers: Record<string, string> = { Accept: "application/json", ...extra };
    if (this.token) headers.Authorization = `Bearer ${this.token}`;
    return headers;
  }

  private async request(
    method: string,
    path: string,
    options: { body?: unknown; headers?: Record<string, string> } = {},
  ): Promise<ApiResponse> {
    if (!path.startsWith("/api/")) throw new ApiClientError("invalid_api_path");
    const headers = this.headers(options.headers);
    let body: string | undefined;
    if (options.body !== undefined) {
      headers["Content-Type"] = "application/json";
      body = JSON.stringify(options.body);
    }
    let response: Response;
    try {
      response = await this.fetchImpl(`${this.baseUrl}${path}`, { method, headers, body });
    } catch {
      throw new ApiClientError("network_unavailable");
    }
    let parsed: unknown = null;
    const text = await response.text();
    if (text) {
      try {
        parsed = JSON.parse(text);
      } catch {
        throw new ApiClientError("invalid_json_response", response.status);
      }
    }
    return { status: response.status, body: parsed };
  }

  async session(): Promise<SessionContractView> {
    const response = await this.request("GET", "/api/v1/session");
    if (response.status !== 200) throw new ApiClientError("session_denied", response.status);
    const contract = parseSessionContract(response.body);
    if (
      contract.api_version !== SHARED_BACKEND_CONTRACT.apiVersion ||
      contract.auth_scheme !== SHARED_BACKEND_CONTRACT.authScheme ||
      contract.rbac_model !== SHARED_BACKEND_CONTRACT.rbacModel ||
      contract.tenant_model !== SHARED_BACKEND_CONTRACT.tenantModel
    ) {
      throw new ApiClientError("backend_contract_drift");
    }
    return contract;
  }

  async registerPush(
    scope: MobileScope,
    platform: "android" | "ios",
    deviceTokenDigest: string,
  ): Promise<ApiResponse> {
    if (!/^[0-9a-f]{64}$/.test(deviceTokenDigest)) {
      throw new ApiClientError("invalid_device_token_digest");
    }
    const response = await this.request("POST", PUSH_REGISTRATION_ENDPOINT, {
      body: { platform, device_token_digest: deviceTokenDigest },
    });
    if (response.status !== 201) throw new ApiClientError("push_registration_failed", response.status);
    const body = response.body as Record<string, unknown>;
    if (body.tenant_id !== scope.tenant || body.identity_id !== scope.identity) {
      throw new ApiClientError("push_scope_mismatch");
    }
    return response;
  }

  async deregisterPush(deviceTokenDigest: string, platform: "android" | "ios"): Promise<ApiResponse> {
    if (!/^[0-9a-f]{64}$/.test(deviceTokenDigest)) {
      throw new ApiClientError("invalid_device_token_digest");
    }
    return this.request("DELETE", `${PUSH_REGISTRATION_ENDPOINT}/${deviceTokenDigest}`, {
      headers: { "X-Astra-Platform": platform },
    });
  }

  async mobileWrite(
    scope: MobileScope,
    operation: string,
    payloadDigest: string,
    key: string,
  ): Promise<ApiResponse & { readonly disposition: WriteDisposition }> {
    void scope;
    const response = await this.request(
      "POST",
      `/api/mobile/writes/${encodeURIComponent(operation)}`,
      {
        body: { payload_digest: payloadDigest },
        headers: { "Idempotency-Key": key },
      },
    );
    return { ...response, disposition: classifyStatus(response.status) };
  }
}
