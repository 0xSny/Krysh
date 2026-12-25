import Foundation
import KryshCore

enum KryshCoreError: LocalizedError {
    case core(code: Int32, message: String)

    var errorDescription: String? {
        switch self {
        case let .core(_, message):
            return message
        }
    }
}

struct HostRecord: Identifiable, Codable, Hashable {
    struct DataPayload: Codable, Hashable {
        var schema_version: Int = 1
        var label: String
        var hostname: String
        var port: Int
        var username: String
        var auth_method: String
        var ssh_key_id: String?
        var password: String?
        var group_id: String?
        var jump_host_id: String?
        var tags: [String]?
        var startup_command: String?
        var notes: String?
        var pinned: Bool = false
    }
    var id: String
    var version: UInt64
    var updated_at_ms: Int64
    var sync_state: String
    var data: DataPayload
}

struct SshKeySummary: Identifiable, Codable, Hashable {
    var id: String
    var version: UInt64
    var label: String
    var key_type: String
    var has_passphrase: Bool
}

struct SnippetRecord: Identifiable, Codable, Hashable {
    struct DataPayload: Codable, Hashable {
        var schema_version: Int = 1
        var label: String
        var category: String
        var command: String
        var tags: [String]?
    }
    var id: String
    var version: UInt64
    var data: DataPayload
}

struct ScriptRecord: Identifiable, Codable, Hashable {
    struct DataPayload: Codable, Hashable {
        var schema_version: Int = 1
        var label: String
        var category: String = "General"
        var interpreter: String = "/bin/bash"
        var content: String
        var description: String?
        var tags: [String]?

        enum CodingKeys: String, CodingKey {
            case schema_version
            case label
            case category
            case interpreter
            case language
            case content
            case description
            case tags
        }

        init(
            schema_version: Int = 1,
            label: String,
            category: String = "General",
            interpreter: String = "/bin/bash",
            content: String,
            description: String? = nil,
            tags: [String]? = nil
        ) {
            self.schema_version = schema_version
            self.label = label
            self.category = category
            self.interpreter = interpreter
            self.content = content
            self.description = description
            self.tags = tags
        }

        init(from decoder: Decoder) throws {
            let c = try decoder.container(keyedBy: CodingKeys.self)
            self.schema_version = try c.decodeIfPresent(Int.self, forKey: .schema_version) ?? 1
            self.label = try c.decode(String.self, forKey: .label)
            self.category = try c.decodeIfPresent(String.self, forKey: .category) ?? "General"
            if let interp = try c.decodeIfPresent(String.self, forKey: .interpreter), !interp.isEmpty {
                self.interpreter = interp
            } else if let lang = try c.decodeIfPresent(String.self, forKey: .language), !lang.isEmpty {
                switch lang.lowercased() {
                case "bash": self.interpreter = "/bin/bash"
                case "sh": self.interpreter = "/bin/sh"
                case "python", "python3": self.interpreter = "/usr/bin/env python3"
                case "powershell": self.interpreter = "powershell"
                case "auto": self.interpreter = "auto"
                default: self.interpreter = lang
                }
            } else {
                self.interpreter = "/bin/bash"
            }
            self.content = try c.decode(String.self, forKey: .content)
            self.description = try c.decodeIfPresent(String.self, forKey: .description)
            self.tags = try c.decodeIfPresent([String].self, forKey: .tags)
        }

        func encode(to encoder: Encoder) throws {
            var c = encoder.container(keyedBy: CodingKeys.self)
            try c.encode(schema_version, forKey: .schema_version)
            try c.encode(label, forKey: .label)
            try c.encode(category, forKey: .category)
            try c.encode(interpreter, forKey: .interpreter)
            try c.encode(content, forKey: .content)
            try c.encodeIfPresent(description, forKey: .description)
            try c.encodeIfPresent(tags, forKey: .tags)
        }
    }
    var id: String
    var version: UInt64
    var data: DataPayload

    var normalizedCategory: String {
        let trimmed = data.category.trimmingCharacters(in: .whitespacesAndNewlines)
        return trimmed.isEmpty ? "General" : trimmed
    }

    var interpreterShortLabel: String {
        switch data.interpreter {
        case "/bin/sh": return "sh"
        case "/usr/bin/env python3", "python3": return "Py3"
        case "powershell": return "PS"
        case "auto": return "Auto"
        default: return "Bash"
        }
    }

    var previewText: String {
        if let desc = data.description?.trimmingCharacters(in: .whitespacesAndNewlines), !desc.isEmpty {
            return desc
        }
        for line in data.content.split(whereSeparator: \.isNewline) {
            let trimmed = line.trimmingCharacters(in: .whitespacesAndNewlines)
            if !trimmed.isEmpty && !trimmed.hasPrefix("#!") {
                return trimmed
            }
        }
        return ""
    }
}

struct KnownHostRecord: Identifiable, Codable, Hashable {
    struct DataPayload: Codable, Hashable {
        var schema_version: Int = 1
        var host_pattern: String
        var port: Int
        var algorithm: String
        var fingerprint_sha256: String
        var public_key_base64: String
        var trusted_at_ms: Int64?
    }
    var id: String
    var data: DataPayload
}

struct ImportStatsResult {
    var inserted: UInt64
    var updated: UInt64
    var skipped: UInt64
    var conflicts: UInt64
}

final class KryshVaultHandle {
    private var ptr: OpaquePointer?

    static func initializeCrypto() throws {
        let rc = krysh_init()
        if rc != KRYSH_OK {
            throw KryshCoreError.core(code: Int32(rc.rawValue), message: "Crypto init failed")
        }
    }

    static func create(dir: URL, password: String) throws -> (vault: KryshVaultHandle, recoveryKey: String) {
        var outPtr: OpaquePointer?
        var outRecovery: UnsafeMutablePointer<CChar>?
        var outErr: UnsafeMutablePointer<CChar>?
        defer {
            krysh_string_free(outRecovery)
            krysh_string_free(outErr)
        }
        let rc = krysh_vault_create(dir.path, password, 0, &outPtr, &outRecovery, &outErr)
        guard rc == KRYSH_OK, let validPtr = outPtr else {
            throw KryshCoreError.core(
                code: Int32(rc.rawValue),
                message: outErr.map { String(cString: $0) } ?? "Create vault failed"
            )
        }
        let rk = outRecovery.map { String(cString: $0) } ?? ""
        return (KryshVaultHandle(ptr: validPtr), rk)
    }

    static func open(dir: URL, password: String) throws -> KryshVaultHandle {
        var outPtr: OpaquePointer?
        var outErr: UnsafeMutablePointer<CChar>?
        defer { krysh_string_free(outErr) }
        let rc = krysh_vault_open(dir.path, password, &outPtr, &outErr)
        guard rc == KRYSH_OK, let validPtr = outPtr else {
            throw KryshCoreError.core(
                code: Int32(rc.rawValue),
                message: outErr.map { String(cString: $0) } ?? "Unlock failed"
            )
        }
        return KryshVaultHandle(ptr: validPtr)
    }

    static func openWithRecovery(dir: URL, recoveryKey: String) throws -> KryshVaultHandle {
        var outPtr: OpaquePointer?
        var outErr: UnsafeMutablePointer<CChar>?
        defer { krysh_string_free(outErr) }
        let rc = krysh_vault_open_with_recovery(dir.path, recoveryKey, &outPtr, &outErr)
        guard rc == KRYSH_OK, let validPtr = outPtr else {
            throw KryshCoreError.core(
                code: Int32(rc.rawValue),
                message: outErr.map { String(cString: $0) } ?? "Recovery unlock failed"
            )
        }
        return KryshVaultHandle(ptr: validPtr)
    }

    static func restoreFromHeader(dir: URL, headerJSON: String, password: String) throws -> KryshVaultHandle {
        var outPtr: OpaquePointer?
        var outErr: UnsafeMutablePointer<CChar>?
        defer { krysh_string_free(outErr) }
        let rc = krysh_vault_restore_from_header_json(dir.path, headerJSON, password, &outPtr, &outErr)
        guard rc == KRYSH_OK, let validPtr = outPtr else {
            throw KryshCoreError.core(
                code: Int32(rc.rawValue),
                message: outErr.map { String(cString: $0) } ?? "Restore failed"
            )
        }
        return KryshVaultHandle(ptr: validPtr)
    }

    static func deriveSyncAuthHash(preloginJSON: String, password: String) throws -> (authHashHex: String, vaultId: String) {
        var outAuthHash: UnsafeMutablePointer<CChar>?
        var outVaultId: UnsafeMutablePointer<CChar>?
        var outErr: UnsafeMutablePointer<CChar>?
        defer {
            krysh_string_free(outAuthHash)
            krysh_string_free(outVaultId)
            krysh_string_free(outErr)
        }
        let rc = krysh_derive_sync_auth_hash_from_prelogin_json(preloginJSON, password, &outAuthHash, &outVaultId, &outErr)
        guard rc == KRYSH_OK, let authPtr = outAuthHash, let vidPtr = outVaultId else {
            throw KryshCoreError.core(
                code: Int32(rc.rawValue),
                message: outErr.map { String(cString: $0) } ?? "Derive auth hash failed"
            )
        }
        return (String(cString: authPtr), String(cString: vidPtr))
    }

    private init(ptr: OpaquePointer) {
        self.ptr = ptr
    }

    deinit {
        if let p = ptr {
            krysh_vault_close(p)
            ptr = nil
        }
    }

    var rawPointer: OpaquePointer? { ptr }

    var vaultId: String {
        guard let p = ptr, let c = krysh_vault_id(p) else { return "" }
        return String(cString: c)
    }

    var authHashHex: String {
        guard let p = ptr, let c = krysh_vault_auth_hash_hex(p) else { return "" }
        return String(cString: c)
    }

    func headerJSON() throws -> String {
        guard let p = ptr else { throw KryshCoreError.core(code: -1, message: "Vault closed") }
        var outJSON: UnsafeMutablePointer<CChar>?
        var outErr: UnsafeMutablePointer<CChar>?
        defer {
            krysh_string_free(outJSON)
            krysh_string_free(outErr)
        }
        let rc = krysh_vault_header_json(p, &outJSON, &outErr)
        guard rc == KRYSH_OK, let jsonPtr = outJSON else {
            throw KryshCoreError.core(code: Int32(rc.rawValue), message: outErr.map { String(cString: $0) } ?? "Error")
        }
        return String(cString: jsonPtr)
    }

    func syncCursor() throws -> String {
        guard let p = ptr else { return "0" }
        var outCur: UnsafeMutablePointer<CChar>?
        var outErr: UnsafeMutablePointer<CChar>?
        defer {
            krysh_string_free(outCur)
            krysh_string_free(outErr)
        }
        let rc = krysh_vault_sync_cursor(p, &outCur, &outErr)
        guard rc == KRYSH_OK else {
            throw KryshCoreError.core(code: Int32(rc.rawValue), message: outErr.map { String(cString: $0) } ?? "Error")
        }
        return outCur.map { String(cString: $0) } ?? "0"
    }

    func listHosts() throws -> [HostRecord] {
        try fetchJSONArray { p, outJSON, outErr in
            krysh_vault_list_hosts_json(p, 0, outJSON, outErr)
        }
    }

    func putHost(_ payload: HostRecord.DataPayload, existingId: String? = nil) throws -> String {
        let data = try JSONEncoder().encode(payload)
        let jsonStr = String(decoding: data, as: UTF8.self)
        return try putJSON(existingId: existingId) { p, idPtr, outId, outErr in
            krysh_vault_put_host_json(p, jsonStr, idPtr, outId, outErr)
        }
    }

    func listSshKeys() throws -> [SshKeySummary] {
        try fetchJSONArray { p, outJSON, outErr in
            krysh_vault_list_ssh_keys_json(p, 0, outJSON, outErr)
        }
    }

    func putSshKey(label: String, keyType: String, privateKeyPem: String, passphrase: String?) throws -> String {
        let obj: [String: Any?] = [
            "schema_version": 1,
            "label": label,
            "key_type": keyType,
            "private_key_pem": privateKeyPem,
            "passphrase": (passphrase?.isEmpty == false) ? passphrase : nil,
        ]
        let jsonData = try JSONSerialization.data(withJSONObject: obj.compactMapValues { $0 })
        let jsonStr = String(decoding: jsonData, as: UTF8.self)
        return try putJSON(existingId: nil) { p, idPtr, outId, outErr in
            krysh_vault_put_ssh_key_json(p, jsonStr, idPtr, outId, outErr)
        }
    }

    func listSnippets() throws -> [SnippetRecord] {
        try fetchJSONArray { p, outJSON, outErr in
            krysh_vault_list_snippets_json(p, 0, outJSON, outErr)
        }
    }

    func putSnippet(_ payload: SnippetRecord.DataPayload, existingId: String? = nil) throws -> String {
        let data = try JSONEncoder().encode(payload)
        let jsonStr = String(decoding: data, as: UTF8.self)
        return try putJSON(existingId: existingId) { p, idPtr, outId, outErr in
            krysh_vault_put_snippet_json(p, jsonStr, idPtr, outId, outErr)
        }
    }

    func listScripts() throws -> [ScriptRecord] {
        try fetchJSONArray { p, outJSON, outErr in
            krysh_vault_list_scripts_json(p, 0, outJSON, outErr)
        }
    }

    func putScript(_ payload: ScriptRecord.DataPayload, existingId: String? = nil) throws -> String {
        let data = try JSONEncoder().encode(payload)
        let jsonStr = String(decoding: data, as: UTF8.self)
        return try putJSON(existingId: existingId) { p, idPtr, outId, outErr in
            krysh_vault_put_script_json(p, jsonStr, idPtr, outId, outErr)
        }
    }

    func listKnownHosts() throws -> [KnownHostRecord] {
        try fetchJSONArray { p, outJSON, outErr in
            krysh_vault_list_known_hosts_json(p, 0, outJSON, outErr)
        }
    }

    func trustHostKey(host: String, port: Int, algorithm: String, fingerprint: String, publicKeyB64: String) throws {
        guard let p = ptr else { return }
        var outErr: UnsafeMutablePointer<CChar>?
        defer { krysh_string_free(outErr) }
        let rc = krysh_vault_trust_host_key(p, host, Int32(port), algorithm, fingerprint, publicKeyB64, &outErr)
        if rc != KRYSH_OK {
            throw KryshCoreError.core(code: Int32(rc.rawValue), message: outErr.map { String(cString: $0) } ?? "Error")
        }
    }

    func deleteEntity(id: String) throws {
        guard let p = ptr else { return }
        var outErr: UnsafeMutablePointer<CChar>?
        defer { krysh_string_free(outErr) }
        let rc = krysh_vault_delete_entity(p, id, &outErr)
        if rc != KRYSH_OK {
            throw KryshCoreError.core(code: Int32(rc.rawValue), message: outErr.map { String(cString: $0) } ?? "Error")
        }
    }

    func exportBundleJSON() throws -> String {
        guard let p = ptr else { throw KryshCoreError.core(code: -1, message: "Vault closed") }
        var outJSON: UnsafeMutablePointer<CChar>?
        var outErr: UnsafeMutablePointer<CChar>?
        defer {
            krysh_string_free(outJSON)
            krysh_string_free(outErr)
        }
        let rc = krysh_vault_export_bundle_json(p, &outJSON, &outErr)
        guard rc == KRYSH_OK, let jsonPtr = outJSON else {
            throw KryshCoreError.core(code: Int32(rc.rawValue), message: outErr.map { String(cString: $0) } ?? "Error")
        }
        return String(cString: jsonPtr)
    }

    func importBundleJSON(_ bundleJSON: String) throws -> ImportStatsResult {
        guard let p = ptr else { throw KryshCoreError.core(code: -1, message: "Vault closed") }
        var stats = krysh_import_stats_t()
        var outErr: UnsafeMutablePointer<CChar>?
        defer { krysh_string_free(outErr) }
        let rc = krysh_vault_import_bundle_json(p, bundleJSON, &stats, &outErr)
        guard rc == KRYSH_OK else {
            throw KryshCoreError.core(code: Int32(rc.rawValue), message: outErr.map { String(cString: $0) } ?? "Error")
        }
        return ImportStatsResult(inserted: stats.inserted, updated: stats.updated, skipped: stats.skipped, conflicts: stats.conflicts)
    }

    func listDirtyRecordsJSON() throws -> String {
        guard let p = ptr else { throw KryshCoreError.core(code: -1, message: "Vault closed") }
        var outJSON: UnsafeMutablePointer<CChar>?
        var outErr: UnsafeMutablePointer<CChar>?
        defer {
            krysh_string_free(outJSON)
            krysh_string_free(outErr)
        }
        let rc = krysh_vault_list_dirty_records_json(p, &outJSON, &outErr)
        guard rc == KRYSH_OK, let ptrStr = outJSON else {
            throw KryshCoreError.core(code: Int32(rc.rawValue), message: outErr.map { String(cString: $0) } ?? "Error")
        }
        return String(cString: ptrStr)
    }

    func applyRemoteRecordsJSON(_ recordsJSON: String) throws -> ImportStatsResult {
        guard let p = ptr else { throw KryshCoreError.core(code: -1, message: "Vault closed") }
        var stats = krysh_import_stats_t()
        var outErr: UnsafeMutablePointer<CChar>?
        defer { krysh_string_free(outErr) }
        let rc = krysh_vault_apply_remote_records_json(p, recordsJSON, &stats, &outErr)
        guard rc == KRYSH_OK else {
            throw KryshCoreError.core(code: Int32(rc.rawValue), message: outErr.map { String(cString: $0) } ?? "Error")
        }
        return ImportStatsResult(inserted: stats.inserted, updated: stats.updated, skipped: stats.skipped, conflicts: stats.conflicts)
    }

    func markRecordsSynced(idVersions: [(id: String, version: UInt64)], cursor: String) throws {
        guard let p = ptr else { return }
        let payload: [[String: Any]] = idVersions.map { ["id": $0.id, "version": $0.version] }
        let idsData = try JSONSerialization.data(withJSONObject: payload)
        let idsStr = String(decoding: idsData, as: UTF8.self)
        var outErr: UnsafeMutablePointer<CChar>?
        defer { krysh_string_free(outErr) }
        let rc = krysh_vault_mark_records_synced(p, idsStr, cursor, &outErr)
        if rc != KRYSH_OK {
            throw KryshCoreError.core(code: Int32(rc.rawValue), message: outErr.map { String(cString: $0) } ?? "Error")
        }
    }

    private func fetchJSONArray<T: Decodable>(
        _ call: (OpaquePointer, UnsafeMutablePointer<UnsafeMutablePointer<CChar>?>, UnsafeMutablePointer<UnsafeMutablePointer<CChar>?>) -> krysh_status_t
    ) throws -> [T] {
        guard let p = ptr else { throw KryshCoreError.core(code: -1, message: "Vault closed") }
        var outJSON: UnsafeMutablePointer<CChar>?
        var outErr: UnsafeMutablePointer<CChar>?
        defer {
            krysh_string_free(outJSON)
            krysh_string_free(outErr)
        }
        let rc = call(p, &outJSON, &outErr)
        guard rc == KRYSH_OK, let jsonPtr = outJSON else {
            throw KryshCoreError.core(code: Int32(rc.rawValue), message: outErr.map { String(cString: $0) } ?? "Error")
        }
        let data = Data(String(cString: jsonPtr).utf8)
        return try JSONDecoder().decode([T].self, from: data)
    }

    private func putJSON(
        existingId: String?,
        _ call: (OpaquePointer, UnsafePointer<CChar>?, UnsafeMutablePointer<UnsafeMutablePointer<CChar>?>, UnsafeMutablePointer<UnsafeMutablePointer<CChar>?>) -> krysh_status_t
    ) throws -> String {
        guard let p = ptr else { throw KryshCoreError.core(code: -1, message: "Vault closed") }
        var outId: UnsafeMutablePointer<CChar>?
        var outErr: UnsafeMutablePointer<CChar>?
        defer {
            krysh_string_free(outId)
            krysh_string_free(outErr)
        }
        let rc: krysh_status_t
        if let existingId {
            rc = existingId.withCString { idPtr in call(p, idPtr, &outId, &outErr) }
        } else {
            rc = call(p, nil, &outId, &outErr)
        }
        guard rc == KRYSH_OK, let idPtr = outId else {
            throw KryshCoreError.core(code: Int32(rc.rawValue), message: outErr.map { String(cString: $0) } ?? "Error")
        }
        return String(cString: idPtr)
    }
}
