import Foundation
import SQLite3

/// Tenant/identity partitioned SQLite database named `astra_{tenant}_{identity}.db`.
/// Scope metadata is validated on every open; a mismatch fails closed.
final class AstraDatabase {
    private var handle: OpaquePointer?
    private static let scopeComponent = try! NSRegularExpression(
        pattern: "^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$"
    )

    init(tenant: String, identity: String, contractVersion: String = "v1") throws {
        for component in [tenant, identity] {
            let range = NSRange(component.startIndex..., in: component)
            let valid = !component.contains(":") &&
                Self.scopeComponent.firstMatch(in: component, range: range) != nil
            guard valid else {
                throw NSError(domain: "AstraDatabase", code: 1,
                              userInfo: [NSLocalizedDescriptionKey: "invalid_scope_component"])
            }
        }
        let fileManager = FileManager.default
        let base = try fileManager.url(
            for: .applicationSupportDirectory, in: .userDomainMask,
            appropriateFor: nil, create: true
        )
        let url = base.appendingPathComponent("astra_\(tenant)_\(identity).db")
        guard sqlite3_open(url.path, &handle) == SQLITE_OK else {
            throw NSError(domain: "AstraDatabase", code: 2,
                          userInfo: [NSLocalizedDescriptionKey: "database_open_failed"])
        }
        try exec(
            "CREATE TABLE IF NOT EXISTS partition_meta (" +
            "id INTEGER PRIMARY KEY CHECK (id = 1), tenant_id TEXT NOT NULL, " +
            "identity_id TEXT NOT NULL, contract_version TEXT NOT NULL)"
        )
        try exec(
            "CREATE TABLE IF NOT EXISTS queue_state (" +
            "id INTEGER PRIMARY KEY CHECK (id = 1), state_json TEXT NOT NULL)"
        )
        if let row = try queryMeta() {
            if row.tenant != tenant || row.identity != identity ||
                row.contractVersion != contractVersion {
                sqlite3_close(handle)
                handle = nil
                throw NSError(domain: "AstraDatabase", code: 3,
                              userInfo: [NSLocalizedDescriptionKey: "partition_scope_mismatch"])
            }
        } else {
            let statement = try prepare(
                "INSERT INTO partition_meta (id, tenant_id, identity_id, contract_version) " +
                "VALUES (1, ?, ?, ?)"
            )
            defer { sqlite3_finalize(statement) }
            sqlite3_bind_text(statement, 1, tenant, -1, SQLITE_TRANSIENT)
            sqlite3_bind_text(statement, 2, identity, -1, SQLITE_TRANSIENT)
            sqlite3_bind_text(statement, 3, contractVersion, -1, SQLITE_TRANSIENT)
            guard sqlite3_step(statement) == SQLITE_DONE else {
                throw NSError(domain: "AstraDatabase", code: 4,
                              userInfo: [NSLocalizedDescriptionKey: "meta_insert_failed"])
            }
        }
    }

    deinit {
        if handle != nil { sqlite3_close(handle) }
    }

    private func exec(_ sql: String) throws {
        guard sqlite3_exec(handle, sql, nil, nil, nil) == SQLITE_OK else {
            throw NSError(domain: "AstraDatabase", code: 5,
                          userInfo: [NSLocalizedDescriptionKey: "sql_exec_failed"])
        }
    }

    private func prepare(_ sql: String) throws -> OpaquePointer {
        var statement: OpaquePointer?
        guard sqlite3_prepare_v2(handle, sql, -1, &statement, nil) == SQLITE_OK,
              let prepared = statement else {
            throw NSError(domain: "AstraDatabase", code: 6,
                          userInfo: [NSLocalizedDescriptionKey: "sql_prepare_failed"])
        }
        return prepared
    }

    private func queryMeta() throws -> (tenant: String, identity: String, contractVersion: String)? {
        let statement = try prepare(
            "SELECT tenant_id, identity_id, contract_version FROM partition_meta WHERE id = 1"
        )
        defer { sqlite3_finalize(statement) }
        guard sqlite3_step(statement) == SQLITE_ROW else { return nil }
        func text(_ column: Int32) -> String {
            guard let pointer = sqlite3_column_text(statement, column) else { return "" }
            return String(cString: pointer)
        }
        return (text(0), text(1), text(2))
    }

    func saveQueueState(stateJson: String) throws {
        let statement = try prepare(
            "INSERT INTO queue_state (id, state_json) VALUES (1, ?) " +
            "ON CONFLICT(id) DO UPDATE SET state_json = excluded.state_json"
        )
        defer { sqlite3_finalize(statement) }
        sqlite3_bind_text(statement, 1, stateJson, -1, SQLITE_TRANSIENT)
        guard sqlite3_step(statement) == SQLITE_DONE else {
            throw NSError(domain: "AstraDatabase", code: 7,
                          userInfo: [NSLocalizedDescriptionKey: "queue_save_failed"])
        }
    }

    func loadQueueState() throws -> String? {
        let statement = try prepare("SELECT state_json FROM queue_state WHERE id = 1")
        defer { sqlite3_finalize(statement) }
        guard sqlite3_step(statement) == SQLITE_ROW,
              let pointer = sqlite3_column_text(statement, 0) else { return nil }
        return String(cString: pointer)
    }
}

private let SQLITE_TRANSIENT = unsafeBitCast(-1, to: sqlite3_destructor_type.self)
