import Foundation
import Security

/// iOS Keychain backed store for namespaced Astra keys.
/// Logical keys use the `astra:{tenant}:{identity}:{name}` format; values are
/// stored with `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`. Never logs values.
final class AstraKeychainStore {
    private let service = "com.astra.mobile.secure"

    private func baseQuery(key: String) -> [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: key
        ]
    }

    func put(key: String, value: String) throws {
        guard let data = value.data(using: .utf8) else {
            throw NSError(domain: "AstraSecureStore", code: 1, userInfo: nil)
        }
        let query = baseQuery(key: key)
        let attributes: [String: Any] = [
            kSecValueData as String: data,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        ]
        let status = SecItemUpdate(query as CFDictionary, attributes as CFDictionary)
        if status == errSecItemNotFound {
            var insert = query
            insert.merge(attributes) { _, new in new }
            let added = SecItemAdd(insert as CFDictionary, nil)
            if added != errSecSuccess {
                throw NSError(domain: "AstraSecureStore", code: Int(added), userInfo: nil)
            }
        } else if status != errSecSuccess {
            throw NSError(domain: "AstraSecureStore", code: Int(status), userInfo: nil)
        }
    }

    func get(key: String) throws -> String? {
        var query = baseQuery(key: key)
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var result: AnyObject?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess, let data = result as? Data else {
            throw NSError(domain: "AstraSecureStore", code: Int(status), userInfo: nil)
        }
        guard let value = String(data: data, encoding: .utf8) else {
            throw NSError(domain: "AstraSecureStore", code: 2, userInfo: nil)
        }
        return value
    }

    func delete(key: String) throws {
        let status = SecItemDelete(baseQuery(key: key) as CFDictionary)
        if status != errSecSuccess && status != errSecItemNotFound {
            throw NSError(domain: "AstraSecureStore", code: Int(status), userInfo: nil)
        }
    }

    func clearScope(prefix: String) throws {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecReturnAttributes as String: true,
            kSecMatchLimit as String: kSecMatchLimitAll
        ]
        var result: AnyObject?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecItemNotFound { return }
        guard status == errSecSuccess, let items = result as? [[String: Any]] else {
            throw NSError(domain: "AstraSecureStore", code: Int(status), userInfo: nil)
        }
        for item in items {
            guard let account = item[kSecAttrAccount as String] as? String else { continue }
            if account.hasPrefix(prefix) {
                try delete(key: account)
            }
        }
        var remainingQuery = query
        remainingQuery[kSecReturnData as String] = true
        var remaining: AnyObject?
        if SecItemCopyMatching(remainingQuery as CFDictionary, &remaining) == errSecSuccess,
           let leftovers = remaining as? [[String: Any]] {
            let scopeLeftovers = leftovers.filter {
                ($0[kSecAttrAccount as String] as? String)?.hasPrefix(prefix) == true
            }
            if !scopeLeftovers.isEmpty {
                throw NSError(domain: "AstraSecureStore", code: 3, userInfo: nil)
            }
        }
    }
}
