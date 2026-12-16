import * as SQLite from "expo-sqlite";

import { emptyQueueState } from "../core/queue.ts";
import type { QueueBackend, QueueState } from "../core/queue.ts";
import { localStoreName, sameScope, validateScope } from "../core/scope.ts";
import type { MobileScope } from "../core/scope.ts";

/**
 * Durable tenant/identity SQLite queue storage. Each partition is its own
 * database file `astra_{tenant}_{identity}.db` with immutable scope metadata;
 * opening a database that belongs to another scope fails closed.
 */
export class ExpoSqliteQueueBackend implements QueueBackend {
  private readonly databases = new Map<string, SQLite.SQLiteDatabase>();

  private async open(scope: MobileScope): Promise<SQLite.SQLiteDatabase> {
    validateScope(scope);
    const name = localStoreName(scope);
    const existing = this.databases.get(name);
    if (existing) return existing;
    const db = await SQLite.openDatabaseAsync(name);
    await db.execAsync(
      "CREATE TABLE IF NOT EXISTS partition_meta (id INTEGER PRIMARY KEY CHECK (id = 1), " +
        "tenant_id TEXT NOT NULL, identity_id TEXT NOT NULL, schema_version INTEGER NOT NULL);" +
        "CREATE TABLE IF NOT EXISTS queue_state (id INTEGER PRIMARY KEY CHECK (id = 1), " +
        "state_json TEXT NOT NULL);",
    );
    const meta = await db.getFirstAsync<{ tenant_id: string; identity_id: string }>(
      "SELECT tenant_id, identity_id FROM partition_meta WHERE id = 1",
    );
    if (meta === null) {
      await db.runAsync(
        "INSERT INTO partition_meta (id, tenant_id, identity_id, schema_version) VALUES (1, ?, ?, 1)",
        scope.tenant,
        scope.identity,
      );
    } else if (
      meta.tenant_id !== scope.tenant ||
      meta.identity_id !== scope.identity ||
      !sameScope({ tenant: meta.tenant_id, identity: meta.identity_id }, scope)
    ) {
      await db.closeAsync();
      throw new Error("partition_scope_mismatch");
    }
    this.databases.set(name, db);
    return db;
  }

  async load(scope: MobileScope): Promise<QueueState | null> {
    const db = await this.open(scope);
    const row = await db.getFirstAsync<{ state_json: string }>(
      "SELECT state_json FROM queue_state WHERE id = 1",
    );
    if (row === null) return null;
    try {
      return JSON.parse(row.state_json) as QueueState;
    } catch {
      throw new Error("queue_state_corrupt");
    }
  }

  async save(scope: MobileScope, state: QueueState): Promise<void> {
    const db = await this.open(scope);
    await db.runAsync(
      "INSERT INTO queue_state (id, state_json) VALUES (1, ?) " +
        "ON CONFLICT(id) DO UPDATE SET state_json = excluded.state_json",
      JSON.stringify(state),
    );
  }

  async clear(scope: MobileScope): Promise<void> {
    const db = await this.open(scope);
    await db.runAsync("DELETE FROM queue_state");
    this.databases.delete(localStoreName(scope));
    await db.closeAsync();
  }

  async wipeScopeDatabase(scope: MobileScope): Promise<void> {
    validateScope(scope);
    const name = localStoreName(scope);
    const open = this.databases.get(name);
    if (open) {
      await open.closeAsync();
      this.databases.delete(name);
    }
    await SQLite.deleteDatabaseAsync(name);
  }

  async closeAll(): Promise<void> {
    for (const db of this.databases.values()) await db.closeAsync();
    this.databases.clear();
  }
}

export function emptyStateForTest(): QueueState {
  return emptyQueueState();
}
