import { canonicalJson, sha256Hex } from "./crypto.ts";
import { sameScope, secureStorageKey, validateScope } from "./scope.ts";
import type { MobileScope } from "./scope.ts";

export interface SecureStorageBackend {
  get(key: string): Promise<string | null>;
  set(key: string, value: string): Promise<void>;
  delete(key: string): Promise<void>;
  keys(prefix: string): Promise<readonly string[]>;
}

export class SecureStorageFailure extends Error {
  constructor(code: string) {
    super(code);
    this.name = "SecureStorageFailure";
  }
}

export class ScopedSecureStorage {
  private readonly backend: SecureStorageBackend;
  readonly platformLabel: string;
  private readonly available: boolean;

  constructor(backend: SecureStorageBackend, platformLabel: string, available = true) {
    this.backend = backend;
    this.platformLabel = platformLabel;
    this.available = available;
  }

  private requireAvailable(): void {
    if (!this.available) throw new SecureStorageFailure("secure_storage_unavailable");
  }

  async put(key: string, value: string): Promise<void> {
    this.requireAvailable();
    try {
      await this.backend.set(key, value);
    } catch (error) {
      if (error instanceof SecureStorageFailure) throw error;
      throw new SecureStorageFailure("secure_storage_write_failed");
    }
  }

  async get(key: string): Promise<string | null> {
    this.requireAvailable();
    try {
      return await this.backend.get(key);
    } catch (error) {
      if (error instanceof SecureStorageFailure) throw error;
      throw new SecureStorageFailure("secure_storage_read_failed");
    }
  }

  async delete(key: string): Promise<void> {
    this.requireAvailable();
    try {
      await this.backend.delete(key);
    } catch (error) {
      if (error instanceof SecureStorageFailure) throw error;
      throw new SecureStorageFailure("secure_storage_delete_failed");
    }
  }

  async clearScope(scope: MobileScope): Promise<void> {
    this.requireAvailable();
    validateScope(scope);
    const prefix = `astra:${scope.tenant}:${scope.identity}:`;
    try {
      const keys = await this.backend.keys(prefix);
      for (const key of keys) {
        if (!key.startsWith(prefix)) throw new SecureStorageFailure("cross_scope_storage_key");
        await this.backend.delete(key);
      }
      const remaining = await this.backend.keys(prefix);
      if (remaining.length > 0) throw new SecureStorageFailure("secure_storage_clear_incomplete");
    } catch (error) {
      if (error instanceof SecureStorageFailure) throw error;
      throw new SecureStorageFailure("secure_storage_clear_failed");
    }
  }
}

export interface SessionTokenRecord {
  readonly scope: MobileScope;
  readonly tokenDigest: string;
  readonly issuedAt: number;
  readonly expiresAt: number;
  readonly generation: number;
  readonly revoked: boolean;
}

export class SessionLifecycle {
  private readonly storage: ScopedSecureStorage;
  private readonly now: () => number;

  constructor(storage: ScopedSecureStorage, now: () => number = () => Date.now()) {
    this.storage = storage;
    this.now = now;
  }

  private key(scope: MobileScope): string {
    return secureStorageKey(scope, "session_token");
  }

  private async read(scope: MobileScope): Promise<SessionTokenRecord | null> {
    const raw = await this.storage.get(this.key(scope));
    if (raw === null) return null;
    let parsed: SessionTokenRecord;
    try {
      parsed = JSON.parse(raw) as SessionTokenRecord;
    } catch {
      await this.storage.delete(this.key(scope));
      throw new SecureStorageFailure("session_record_corrupt");
    }
    if (
      typeof parsed.tokenDigest !== "string" ||
      typeof parsed.expiresAt !== "number" ||
      typeof parsed.generation !== "number" ||
      typeof parsed.revoked !== "boolean" ||
      !parsed.scope ||
      !sameScope(parsed.scope, scope)
    ) {
      await this.storage.delete(this.key(scope));
      throw new SecureStorageFailure("session_scope_mismatch");
    }
    return parsed;
  }

  private async write(record: SessionTokenRecord): Promise<void> {
    await this.storage.put(this.key(record.scope), canonicalJson(record));
  }

  async issue(scope: MobileScope, tokenMaterial: string, ttlSeconds = 3600): Promise<SessionTokenRecord> {
    validateScope(scope);
    if (!tokenMaterial || ttlSeconds < 1 || ttlSeconds > 86400) {
      throw new SecureStorageFailure("invalid_session_ttl");
    }
    const existing = await this.read(scope);
    if (existing && !existing.revoked && this.now() < existing.expiresAt) {
      throw new SecureStorageFailure("session_already_active");
    }
    if (existing) await this.storage.delete(this.key(scope));
    const issuedAt = this.now();
    const record: SessionTokenRecord = {
      scope,
      tokenDigest: sha256Hex(tokenMaterial),
      issuedAt,
      expiresAt: issuedAt + ttlSeconds * 1000,
      generation: 1,
      revoked: false,
    };
    await this.write(record);
    return record;
  }

  async validate(scope: MobileScope, tokenMaterial: string): Promise<SessionTokenRecord> {
    const record = await this.read(scope);
    if (!record) throw new SecureStorageFailure("session_missing");
    if (record.revoked || this.now() >= record.expiresAt) {
      await this.storage.delete(this.key(scope));
      throw new SecureStorageFailure("session_expired_or_revoked");
    }
    if (record.tokenDigest !== sha256Hex(tokenMaterial)) {
      throw new SecureStorageFailure("token_mismatch");
    }
    return record;
  }

  async rotate(scope: MobileScope, currentToken: string, newToken: string, ttlSeconds = 3600): Promise<SessionTokenRecord> {
    if (!newToken || currentToken === newToken) throw new SecureStorageFailure("token_reuse");
    const current = await this.validate(scope, currentToken);
    const issuedAt = this.now();
    const replacement: SessionTokenRecord = {
      scope,
      tokenDigest: sha256Hex(newToken),
      issuedAt,
      expiresAt: issuedAt + ttlSeconds * 1000,
      generation: current.generation + 1,
      revoked: false,
    };
    await this.write(replacement);
    return replacement;
  }

  async revoke(scope: MobileScope): Promise<void> {
    await this.storage.delete(this.key(scope));
  }

  async logout(scope: MobileScope): Promise<void> {
    await this.storage.clearScope(scope);
  }
}

export class MemorySecureBackend implements SecureStorageBackend {
  private readonly values = new Map<string, string>();

  async get(key: string): Promise<string | null> {
    return this.values.get(key) ?? null;
  }

  async set(key: string, value: string): Promise<void> {
    this.values.set(key, value);
  }

  async delete(key: string): Promise<void> {
    this.values.delete(key);
  }

  async keys(prefix: string): Promise<readonly string[]> {
    return [...this.values.keys()].filter((key) => key.startsWith(prefix)).sort();
  }
}
