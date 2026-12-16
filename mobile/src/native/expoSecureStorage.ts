import * as SecureStore from "expo-secure-store";

import { sha256Hex } from "../core/crypto.ts";
import type { SecureStorageBackend } from "../core/secureStorage.ts";

/**
 * expo-secure-store adapter backed by Android Keystore (EncryptedSharedPreferences)
 * and iOS Keychain. Expo key names only allow [A-Za-z0-9._-], so logical
 * `astra:{tenant}:{identity}:{name}` keys are mapped to `astra_<sha256>` physical
 * keys and a per-scope index of logical names is kept hashed as well. No raw
 * secret material is written to logs or indexes.
 */
export class ExpoSecureStoreBackend implements SecureStorageBackend {
  private physicalKey(logicalKey: string): string {
    return `astra_${sha256Hex(logicalKey)}`;
  }

  private indexKey(prefix: string): string {
    return `astra_idx_${sha256Hex(prefix)}`;
  }

  private async readIndex(prefix: string): Promise<string[]> {
    const raw = await SecureStore.getItemAsync(this.indexKey(prefix));
    if (raw === null) return [];
    try {
      const parsed = JSON.parse(raw) as unknown;
      if (!Array.isArray(parsed) || parsed.some((item) => typeof item !== "string")) {
        throw new Error("invalid_secure_index");
      }
      return parsed;
    } catch {
      throw new Error("secure_index_corrupt");
    }
  }

  async get(key: string): Promise<string | null> {
    return SecureStore.getItemAsync(this.physicalKey(key));
  }

  async set(key: string, value: string): Promise<void> {
    const scopePrefix = key.slice(0, key.lastIndexOf(":") + 1);
    const current = await this.readIndex(scopePrefix);
    if (!current.includes(key)) {
      await SecureStore.setItemAsync(
        this.indexKey(scopePrefix),
        JSON.stringify([...current, key].sort()),
      );
    }
    await SecureStore.setItemAsync(this.physicalKey(key), value);
  }

  async delete(key: string): Promise<void> {
    const scopePrefix = key.slice(0, key.lastIndexOf(":") + 1);
    const current = await this.readIndex(scopePrefix);
    const next = current.filter((item) => item !== key);
    if (next.length === 0) {
      await SecureStore.deleteItemAsync(this.indexKey(scopePrefix));
    } else if (next.length !== current.length) {
      await SecureStore.setItemAsync(this.indexKey(scopePrefix), JSON.stringify(next));
    }
    await SecureStore.deleteItemAsync(this.physicalKey(key));
  }

  async keys(prefix: string): Promise<readonly string[]> {
    const current = await this.readIndex(prefix);
    return current.filter((key) => key.startsWith(prefix)).sort();
  }
}
