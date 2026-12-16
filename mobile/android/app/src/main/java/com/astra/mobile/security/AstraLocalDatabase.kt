package com.astra.mobile.security

import android.content.Context
import android.database.sqlite.SQLiteDatabase

/**
 * Tenant/identity partitioned SQLite database named `astra_{tenant}_{identity}.db`.
 * Scope metadata is validated on every open; a mismatch fails closed.
 */
class AstraLocalDatabase(
    context: Context,
    private val tenant: String,
    private val identity: String,
    private val contractVersion: String = "v1"
) {
    private val database: SQLiteDatabase

    init {
        require(SCOPE_COMPONENT.matches(tenant) && !tenant.contains(":")) { "invalid_scope_component" }
        require(SCOPE_COMPONENT.matches(identity) && !identity.contains(":")) { "invalid_scope_component" }
        val name = "astra_${tenant}_${identity}.db"
        database = SQLiteDatabase.openOrCreateDatabase(context.getDatabasePath(name), null)
        database.execSQL("PRAGMA foreign_keys=ON")
        database.execSQL(
            "CREATE TABLE IF NOT EXISTS partition_meta (" +
                "id INTEGER PRIMARY KEY CHECK (id = 1), tenant_id TEXT NOT NULL, " +
                "identity_id TEXT NOT NULL, contract_version TEXT NOT NULL)"
        )
        database.execSQL(
            "CREATE TABLE IF NOT EXISTS queue_state (" +
                "id INTEGER PRIMARY KEY CHECK (id = 1), state_json TEXT NOT NULL)"
        )
        val cursor = database.rawQuery(
            "SELECT tenant_id, identity_id, contract_version FROM partition_meta WHERE id = 1",
            null
        )
        try {
            if (!cursor.moveToFirst()) {
                database.execSQL(
                    "INSERT INTO partition_meta (id, tenant_id, identity_id, contract_version) " +
                        "VALUES (1, ?, ?, ?)",
                    arrayOf(tenant, identity, contractVersion)
                )
            } else {
                if (
                    cursor.getString(0) != tenant ||
                    cursor.getString(1) != identity ||
                    cursor.getString(2) != contractVersion
                ) {
                    throw IllegalStateException("partition_scope_mismatch")
                }
            }
        } finally {
            cursor.close()
        }
    }

    fun saveQueueState(stateJson: String) {
        database.execSQL(
            "INSERT INTO queue_state (id, state_json) VALUES (1, ?) " +
                "ON CONFLICT(id) DO UPDATE SET state_json = excluded.state_json",
            arrayOf(stateJson)
        )
    }

    fun loadQueueState(): String? {
        val cursor = database.rawQuery("SELECT state_json FROM queue_state WHERE id = 1", null)
        return try {
            if (cursor.moveToFirst()) cursor.getString(0) else null
        } finally {
            cursor.close()
        }
    }

    fun close() {
        database.close()
    }

    companion object {
        private val SCOPE_COMPONENT = Regex("^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
    }
}
