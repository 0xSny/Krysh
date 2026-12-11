import Foundation

final class CloudSyncClient {
    enum SyncError: LocalizedError {
        case server(String)
        var errorDescription: String? {
            if case let .server(msg) = self { return msg }
            return nil
        }
    }

    private let session: URLSession = {
        let cfg = URLSessionConfiguration.default
        cfg.timeoutIntervalForRequest = 15
        cfg.timeoutIntervalForResource = 60
        return URLSession(configuration: cfg)
    }()

    private func validatedEndpoint(serverURL: String, path: String) throws -> URL {
        let trimmed = serverURL.trimmingCharacters(in: .whitespacesAndNewlines)
        let base = trimmed.trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        guard let url = URL(string: base + path),
              let scheme = url.scheme?.lowercased(),
              let host = url.host,
              !host.isEmpty else {
            throw SyncError.server("无效的服务端地址")
        }
        if scheme == "https" {
            return url
        }
        if scheme == "http" {
            let host = (url.host ?? "").lowercased()
            if host == "localhost" || host == "127.0.0.1" || host == "::1" {
                return url
            }
            throw SyncError.server("安全策略拦截：非本机同步服务端必须使用 https://")
        }
        throw SyncError.server("不支持的协议：\(scheme)")
    }

    func prelogin(serverURL: String, username: String) async throws -> String {
        let url = try validatedEndpoint(serverURL: serverURL, path: "/v1/auth/prelogin")
        var req = URLRequest(url: url)
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.httpBody = try JSONSerialization.data(withJSONObject: [
            "username": username.trimmingCharacters(in: .whitespacesAndNewlines)
        ])

        let (data, resp) = try await session.data(for: req)
        let status = (resp as? HTTPURLResponse)?.statusCode ?? 0
        guard (200..<300).contains(status) else {
            let obj = (try? JSONSerialization.jsonObject(with: data) as? [String: Any]) ?? [:]
            throw SyncError.server((obj["error"] as? String) ?? "获取云端 Vault Header 失败 (\(status))")
        }
        return String(decoding: data, as: UTF8.self)
    }

    func authenticate(serverURL: String, username: String, authHashHex: String, deviceId: String, register: Bool) async throws -> String {
        let path = register ? "/v1/auth/register" : "/v1/auth/login"
        let url = try validatedEndpoint(serverURL: serverURL, path: path)

        var req = URLRequest(url: url)
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.httpBody = try JSONSerialization.data(withJSONObject: [
            "username": username.trimmingCharacters(in: .whitespacesAndNewlines),
            "auth_hash_hex": authHashHex,
            "device_id": deviceId,
        ])

        let (data, resp) = try await session.data(for: req)
        let http = resp as? HTTPURLResponse
        let obj = (try? JSONSerialization.jsonObject(with: data) as? [String: Any]) ?? [:]
        guard let status = http?.statusCode, (200..<300).contains(status), let tok = obj["token"] as? String else {
            throw SyncError.server((obj["error"] as? String) ?? "云端认证失败")
        }
        return tok
    }

    func putHeader(serverURL: String, token: String, vaultId: String, headerJSON: String) async throws {
        let url = try validatedEndpoint(serverURL: serverURL, path: "/v1/vault/header")
        guard let hdrObj = try JSONSerialization.jsonObject(with: Data(headerJSON.utf8)) as? [String: Any] else {
            throw SyncError.server("无效的 Header JSON")
        }

        var req = URLRequest(url: url)
        req.httpMethod = "PUT"
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        req.httpBody = try JSONSerialization.data(withJSONObject: [
            "vault_id": vaultId,
            "header_json": hdrObj,
        ] as [String: Any])

        let (data, resp) = try await session.data(for: req)
        let code = (resp as? HTTPURLResponse)?.statusCode ?? 0
        guard (200..<300).contains(code) else {
            let obj = (try? JSONSerialization.jsonObject(with: data) as? [String: Any]) ?? [:]
            throw SyncError.server((obj["error"] as? String) ?? "上传 Vault Header 失败 (\(code))")
        }
    }

    func getHeader(serverURL: String, token: String, vaultId: String) async throws -> String {
        let baseURL = try validatedEndpoint(serverURL: serverURL, path: "/v1/vault/header")
        var components = URLComponents(url: baseURL, resolvingAgainstBaseURL: false)
        components?.queryItems = [URLQueryItem(name: "vault_id", value: vaultId)]
        guard let url = components?.url else {
            throw SyncError.server("无效的服务端地址")
        }

        var req = URLRequest(url: url)
        req.httpMethod = "GET"
        req.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")

        let (data, resp) = try await session.data(for: req)
        let status = (resp as? HTTPURLResponse)?.statusCode ?? 0
        guard (200..<300).contains(status) else {
            let obj = (try? JSONSerialization.jsonObject(with: data) as? [String: Any]) ?? [:]
            throw SyncError.server((obj["error"] as? String) ?? "获取 Vault Header 失败 (\(status))")
        }
        return String(decoding: data, as: UTF8.self)
    }

    /// Pulls every record after `cursor`, following the server's pages (`has_more`) so each
    /// request stays small; the result is the concatenation of all pages.
    func pull(serverURL: String, token: String, vaultId: String, cursor: String) async throws -> (nextCursor: String, recordsJSON: String) {
        let url = try validatedEndpoint(serverURL: serverURL, path: "/v1/sync/pull")

        var current = cursor
        var allRecords: [Any] = []
        while true {
            var req = URLRequest(url: url)
            req.httpMethod = "POST"
            req.setValue("application/json", forHTTPHeaderField: "Content-Type")
            req.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
            req.httpBody = try JSONSerialization.data(withJSONObject: [
                "vault_id": vaultId,
                "cursor": current,
                "limit": 500,
            ] as [String: Any])

            let (data, resp) = try await session.data(for: req)
            let code = (resp as? HTTPURLResponse)?.statusCode ?? 0
            guard (200..<300).contains(code),
                  let obj = try JSONSerialization.jsonObject(with: data) as? [String: Any] else {
                let errObj = (try? JSONSerialization.jsonObject(with: data) as? [String: Any]) ?? [:]
                throw SyncError.server((errObj["error"] as? String) ?? "拉取云端增量失败 (\(code))")
            }

            allRecords.append(contentsOf: (obj["records"] as? [Any]) ?? [])
            let next = (obj["next_cursor"] as? String) ?? current
            // Older servers omit has_more and return everything in one response.
            let hasMore = (obj["has_more"] as? Bool) ?? false
            let advanced = next != current
            current = next
            if !hasMore || !advanced {
                break
            }
        }

        let recordsData = try JSONSerialization.data(withJSONObject: allRecords)
        return (current, String(decoding: recordsData, as: UTF8.self))
    }

    func push(serverURL: String, token: String, vaultId: String, recordsJSON: String) async throws -> (acceptedIds: [String], conflicts: Int, newCursor: String, serverRecordsJSON: String?) {
        let url = try validatedEndpoint(serverURL: serverURL, path: "/v1/sync/push")
        guard let recordsAny = try JSONSerialization.jsonObject(with: Data(recordsJSON.utf8)) as? [Any] else {
            throw SyncError.server("无效的同步数据")
        }

        var req = URLRequest(url: url)
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        req.httpBody = try JSONSerialization.data(withJSONObject: [
            "vault_id": vaultId,
            "records": recordsAny,
        ] as [String: Any])

        let (data, resp) = try await session.data(for: req)
        let status = (resp as? HTTPURLResponse)?.statusCode ?? 0
        let obj = (try? JSONSerialization.jsonObject(with: data) as? [String: Any]) ?? [:]
        guard status == 200 || status == 409 else {
            throw SyncError.server((obj["error"] as? String) ?? "上传云端失败 (\(status))")
        }
        let accepted = (obj["accepted_ids"] as? [String]) ?? []
        let conflictArr = (obj["conflicts"] as? [[String: Any]]) ?? []
        let cursor = (obj["new_cursor"] as? String) ?? ""
        let srvRecords = conflictArr.compactMap { $0["server_record"] }
        var srvRecordsJSON: String?
        if !srvRecords.isEmpty, let srvData = try? JSONSerialization.data(withJSONObject: srvRecords) {
            srvRecordsJSON = String(decoding: srvData, as: UTF8.self)
        }
        return (accepted, conflictArr.count, cursor, srvRecordsJSON)
    }
}
