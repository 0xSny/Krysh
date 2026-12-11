import Foundation
import KryshCore
import Observation
import SwiftUI
import UIKit

struct HostKeyChallenge: Identifiable {
    let id = UUID()
    let sessionId: UUID
    let status: Int
    let host: String
    let port: Int
    let algorithm: String
    let fingerprint: String
    let publicKeyB64: String
    let expectedFingerprint: String
    let continuation: CheckedContinuation<Bool, Never>
}

@MainActor
@Observable
final class TerminalSessionModel: Identifiable {
    let id = UUID()
    let hostId: String
    let title: String
    let subtitle: String

    var stateCode: Int = 0
    var statusText: String = "准备连接"
    var errorMessage: String?
    var damageTick: UInt64 = 0
    var userDisconnected: Bool = false
    var authOrHostKeyFailed: Bool = false

    @ObservationIgnored nonisolated(unsafe) fileprivate var termPtr: OpaquePointer?
    @ObservationIgnored nonisolated(unsafe) fileprivate var callbackBoxPtr: UnsafeMutableRawPointer?

    init(hostId: String, title: String, subtitle: String, cols: Int = 80, rows: Int = 24) {
        self.hostId = hostId
        self.title = title
        self.subtitle = subtitle
        self.termPtr = krysh_terminal_create(Int32(cols), Int32(rows))
    }

    deinit {
        if let p = termPtr {
            krysh_terminal_destroy(p)
            termPtr = nil
        }
        if let boxPtr = callbackBoxPtr {
            Unmanaged<CallbackBox>.fromOpaque(boxPtr).release()
            callbackBoxPtr = nil
        }
    }

    func disconnectAndRelease() {
        let p = termPtr
        let boxPtr = callbackBoxPtr
        termPtr = nil
        callbackBoxPtr = nil
        DispatchQueue.global(qos: .userInitiated).async {
            if let p {
                krysh_terminal_destroy(p)
            }
            if let boxPtr {
                Unmanaged<CallbackBox>.fromOpaque(boxPtr).release()
            }
        }
    }

    var isConnected: Bool { stateCode == 5 }

    func sendUTF8(_ text: String) {
        guard let p = termPtr, !text.isEmpty else { return }
        let bytes = Array(text.utf8)
        bytes.withUnsafeBytes { rawBuf in
            guard let base = rawBuf.bindMemory(to: CChar.self).baseAddress else { return }
            krysh_terminal_send_utf8(p, base, bytes.count)
        }
    }

    func sendKey(keyCode: Int32, modifiers: Int32) {
        guard let p = termPtr else { return }
        krysh_terminal_send_key(p, keyCode, modifiers)
    }

    func resize(cols: Int, rows: Int) {
        guard let p = termPtr else { return }
        krysh_terminal_resize(p, Int32(cols), Int32(rows))
    }

    fileprivate static let lifecycleQueue = DispatchQueue(label: "com.krysh.ssh.lifecycle")

    func disconnect() {
        userDisconnected = true
        guard let p = termPtr else { return }
        Self.lifecycleQueue.async {
            krysh_terminal_disconnect(p)
        }
    }

    func snapshotJSON(scrollOffset: Int = 0) -> String? {
        guard let p = termPtr else { return nil }
        var outJSON: UnsafeMutablePointer<CChar>?
        var outErr: UnsafeMutablePointer<CChar>?
        defer {
            krysh_string_free(outJSON)
            krysh_string_free(outErr)
        }
        let rc = krysh_terminal_snapshot_json(p, Int32(scrollOffset), &outJSON, &outErr)
        guard rc == KRYSH_OK, let ptr = outJSON else { return nil }
        return String(cString: ptr)
    }
}

@MainActor
@Observable
final class AppState {
    var vault: KryshVaultHandle?
    var hosts: [HostRecord] = []
    var sshKeys: [SshKeySummary] = []
    var snippets: [SnippetRecord] = []
    var scripts: [ScriptRecord] = []
    var knownHosts: [KnownHostRecord] = []
    var sessions: [TerminalSessionModel] = []
    var activeSessionId: UUID?
    var pendingChallenge: HostKeyChallenge?
    private var challengeQueue: [HostKeyChallenge] = []
    var pendingRecoveryKey: String?

    var lastError: String?
    var syncStatus: String = "未同步"
    var isSyncing: Bool = false
    var serverURL: String = UserDefaults.standard.string(forKey: "sync.serverURL") ?? ""
    var syncUsername: String = UserDefaults.standard.string(forKey: "sync.username") ?? ""
    var syncToken: String = ""

    private var lastAuthServerURL: String = ""
    private var lastAuthUsername: String = ""
    private let syncClient = CloudSyncClient()

    var vaultDirectory: URL {
        let appSupport = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first!
        return appSupport.appendingPathComponent("Krysh/vault", isDirectory: true)
    }

    var vaultExists: Bool {
        let hdr = vaultDirectory.appendingPathComponent("vault.header.json")
        let db = vaultDirectory.appendingPathComponent("vault.db")
        return FileManager.default.fileExists(atPath: hdr.path) &&
               FileManager.default.fileExists(atPath: db.path)
    }

    var isUnlocked: Bool { vault != nil }

    init() {
        try? KryshVaultHandle.initializeCrypto()
    }

    func createVault(password: String, saveFaceID: Bool) -> String? {
        lastError = nil
        do {
            let res = try KryshVaultHandle.create(dir: vaultDirectory, password: password)
            vault = res.vault
            pendingRecoveryKey = res.recoveryKey
            if saveFaceID {
                _ = KeychainStore.saveMasterPassword(password)
            } else {
                KeychainStore.clearMasterPassword()
            }
            refreshAll()
            return res.recoveryKey
        } catch {
            lastError = error.localizedDescription
            return nil
        }
    }

    func acknowledgeRecoveryKey() {
        pendingRecoveryKey = nil
    }

    func restoreFromCloud(serverURL: String, username: String, masterPassword: String, saveFaceID: Bool) async -> Bool {
        lastError = nil
        let trimmedURL = serverURL.trimmingCharacters(in: .whitespacesAndNewlines)
        let trimmedUser = username.trimmingCharacters(in: .whitespacesAndNewlines)
        self.serverURL = trimmedURL
        self.syncUsername = trimmedUser
        UserDefaults.standard.set(trimmedURL, forKey: "sync.serverURL")
        UserDefaults.standard.set(trimmedUser, forKey: "sync.username")
        let hadExistingVault = vaultExists
        do {
            let preloginJSON = try await syncClient.prelogin(serverURL: trimmedURL, username: trimmedUser)
            let derived = try KryshVaultHandle.deriveSyncAuthHash(preloginJSON: preloginJSON, password: masterPassword)
            let deviceId = UIDevice.current.identifierForVendor?.uuidString ?? UUID().uuidString
            let tok = try await syncClient.authenticate(
                serverURL: trimmedURL,
                username: trimmedUser,
                authHashHex: derived.authHashHex,
                deviceId: deviceId,
                register: false
            )
            let fullHeaderJSON = try await syncClient.getHeader(
                serverURL: trimmedURL,
                token: tok,
                vaultId: derived.vaultId
            )
            let restoredVault = try KryshVaultHandle.restoreFromHeader(dir: vaultDirectory, headerJSON: fullHeaderJSON, password: masterPassword)
            vault = restoredVault
            syncToken = tok
            lastAuthServerURL = trimmedURL
            lastAuthUsername = trimmedUser
            if saveFaceID {
                _ = KeychainStore.saveMasterPassword(masterPassword)
            } else {
                KeychainStore.clearMasterPassword()
            }
            refreshAll()
            let synced = await syncWithServer(register: false)
            if !synced {
                lastError = syncStatus
                return false
            }
            return true
        } catch {
            if !hadExistingVault && vault == nil {
                let fm = FileManager.default
                try? fm.removeItem(at: vaultDirectory.appendingPathComponent("vault.db"))
                try? fm.removeItem(at: vaultDirectory.appendingPathComponent("vault.header.json"))
            }
            lastError = error.localizedDescription
            return false
        }
    }

    func unlock(password: String, saveFaceID: Bool? = false) -> Bool {
        lastError = nil
        do {
            vault = try KryshVaultHandle.open(dir: vaultDirectory, password: password)
            if let saveFaceID {
                if saveFaceID {
                    _ = KeychainStore.saveMasterPassword(password)
                } else {
                    KeychainStore.clearMasterPassword()
                }
            }
            refreshAll()
            return true
        } catch {
            lastError = error.localizedDescription
            return false
        }
    }

    func unlockWithBiometrics() async -> Bool {
        guard let pw = await KeychainStore.loadMasterPasswordWithBiometrics() else {
            return false
        }
        return unlock(password: pw, saveFaceID: nil)
    }

    func unlockWithRecoveryKey(_ rk: String) -> Bool {
        lastError = nil
        do {
            vault = try KryshVaultHandle.openWithRecovery(dir: vaultDirectory, recoveryKey: rk)
            refreshAll()
            return true
        } catch {
            lastError = error.localizedDescription
            return false
        }
    }

    func clearSavedBiometrics() {
        KeychainStore.clearMasterPassword()
    }

    func lockVault() {
        if let active = pendingChallenge {
            pendingChallenge = nil
            active.continuation.resume(returning: false)
        }
        for queued in challengeQueue {
            queued.continuation.resume(returning: false)
        }
        challengeQueue.removeAll()
        for s in sessions { s.disconnectAndRelease() }
        sessions.removeAll()
        activeSessionId = nil
        pendingRecoveryKey = nil
        vault = nil
        hosts = []
        sshKeys = []
        snippets = []
        scripts = []
        knownHosts = []
        syncToken = ""
    }

    func closeSession(_ session: TerminalSessionModel) {
        if let active = pendingChallenge, active.sessionId == session.id {
            pendingChallenge = nil
            active.continuation.resume(returning: false)
            if !challengeQueue.isEmpty {
                pendingChallenge = challengeQueue.removeFirst()
            }
        }
        var remaining: [HostKeyChallenge] = []
        for q in challengeQueue {
            if q.sessionId == session.id {
                q.continuation.resume(returning: false)
            } else {
                remaining.append(q)
            }
        }
        challengeQueue = remaining
        session.disconnectAndRelease()
        sessions.removeAll { $0.id == session.id }
        if activeSessionId == session.id {
            activeSessionId = sessions.first?.id
        }
    }

    func refreshAll() {
        guard let v = vault else { return }
        do {
            hosts = try v.listHosts()
            sshKeys = try v.listSshKeys()
            snippets = try v.listSnippets()
            scripts = try v.listScripts()
            knownHosts = try v.listKnownHosts()
        } catch {
            lastError = error.localizedDescription
        }
    }

    func connectHost(_ host: HostRecord) {
        let subtitle = "\(host.data.username)@\(host.data.hostname):\(host.data.port)"
        let session = TerminalSessionModel(hostId: host.id, title: host.data.label, subtitle: subtitle)
        sessions.append(session)
        activeSessionId = session.id
        startSessionConnection(session)
    }

    /// Preserves terminal screen buffer across iOS background suspension;
    /// silently reconnects disconnected/error sessions when returning to foreground.
    func handleScenePhase(_ phase: ScenePhase) {
        if phase == .active {
            for s in sessions where (s.stateCode == 0 || s.stateCode == 7) && !s.userDisconnected && !s.authOrHostKeyFailed {
                startSessionConnection(s)
            }
        }
    }

    private func startSessionConnection(_ session: TerminalSessionModel) {
        guard let termPtr = session.termPtr else { return }
        session.userDisconnected = false
        session.authOrHostKeyFailed = false
        let payload: [String: Any] = ["host_id": session.hostId]
        guard let jsonData = try? JSONSerialization.data(withJSONObject: payload) else { return }
        let jsonStr = String(decoding: jsonData, as: UTF8.self)

        let prevBoxPtr = session.callbackBoxPtr
        session.callbackBoxPtr = nil
        let box = Unmanaged.passRetained(CallbackBox(state: self, session: session)).toOpaque()
        var cbs = krysh_terminal_callbacks_t()
        cbs.user_data = box
        cbs.on_state = { ud, st, errPtr in
            guard let ud else { return }
            let cbBox = Unmanaged<CallbackBox>.fromOpaque(ud).takeUnretainedValue()
            let errMsg = errPtr.map { String(cString: $0) }
            Task { @MainActor in
                guard let sess = cbBox.session else { return }
                sess.stateCode = Int(st)
                sess.errorMessage = errMsg
                sess.statusText = AppState.statusLabel(Int(st))
                if let errMsg, errMsg.contains("Host key") || errMsg.contains("authentication") || errMsg.contains("auth") {
                    sess.authOrHostKeyFailed = true
                }
            }
        }
        cbs.on_damage = { ud in
            guard let ud else { return }
            let cbBox = Unmanaged<CallbackBox>.fromOpaque(ud).takeUnretainedValue()
            Task { @MainActor in
                cbBox.session?.damageTick &+= 1
            }
        }
        cbs.on_verify_host_key = { ud, status, hostPtr, port, algPtr, fpPtr, pkPtr, expPtr in
            guard let ud, let hostPtr, let algPtr, let fpPtr, let pkPtr else { return 0 }
            let cbBox = Unmanaged<CallbackBox>.fromOpaque(ud).takeUnretainedValue()
            guard let state = cbBox.state, let sess = cbBox.session else { return 0 }
            let sessionId = sess.id
            let host = String(cString: hostPtr)
            let alg = String(cString: algPtr)
            let fp = String(cString: fpPtr)
            let pk = String(cString: pkPtr)
            let exp = expPtr.map { String(cString: $0) } ?? ""
            let sem = DispatchSemaphore(value: 0)
            let resultBox = DecisionResultBox()
            Task { @MainActor in
                resultBox.accepted = await state.requestHostKeyDecision(
                    sessionId: sessionId,
                    status: Int(status),
                    host: host,
                    port: Int(port),
                    algorithm: alg,
                    fingerprint: fp,
                    publicKeyB64: pk,
                    expectedFingerprint: exp
                )
                sem.signal()
            }
            sem.wait()
            return resultBox.accepted ? 1 : 0
        }

        let callbacks = cbs
        let vaultPtr = vault?.rawPointer
        TerminalSessionModel.lifecycleQueue.async {
            var outErr: UnsafeMutablePointer<CChar>?
            defer { krysh_string_free(outErr) }
            let rc = krysh_terminal_connect_json(termPtr, vaultPtr, jsonStr, callbacks, &outErr)
            let errMsg = outErr.map { String(cString: $0) }
            if let prevBoxPtr {
                Unmanaged<CallbackBox>.fromOpaque(prevBoxPtr).release()
            }
            Task { @MainActor in
                if rc == KRYSH_OK {
                    session.callbackBoxPtr = box
                } else {
                    Unmanaged<CallbackBox>.fromOpaque(box).release()
                    session.errorMessage = errMsg ?? "Connect error"
                    session.statusText = "连接失败"
                    session.stateCode = 7
                }
            }
        }
    }

    func requestHostKeyDecision(
        sessionId: UUID,
        status: Int,
        host: String,
        port: Int,
        algorithm: String,
        fingerprint: String,
        publicKeyB64: String,
        expectedFingerprint: String
    ) async -> Bool {
        guard vault != nil, sessions.contains(where: { $0.id == sessionId }) else {
            return false
        }
        return await withCheckedContinuation { cont in
            let challenge = HostKeyChallenge(
                sessionId: sessionId,
                status: status,
                host: host,
                port: port,
                algorithm: algorithm,
                fingerprint: fingerprint,
                publicKeyB64: publicKeyB64,
                expectedFingerprint: expectedFingerprint,
                continuation: cont
            )
            if pendingChallenge == nil {
                pendingChallenge = challenge
            } else {
                challengeQueue.append(challenge)
            }
        }
    }

    func resolveChallengeIfCurrent(id: UUID?, accept: Bool) {
        guard let id, pendingChallenge?.id == id else { return }
        resolveChallenge(accept: accept)
    }

    func resolveChallenge(accept: Bool) {
        guard let ch = pendingChallenge else { return }
        pendingChallenge = challengeQueue.isEmpty ? nil : challengeQueue.removeFirst()
        if accept, let v = vault {
            try? v.trustHostKey(
                host: ch.host,
                port: ch.port,
                algorithm: ch.algorithm,
                fingerprint: ch.fingerprint,
                publicKeyB64: ch.publicKeyB64
            )
            refreshAll()
        }
        if !accept {
            sessions.first(where: { $0.id == ch.sessionId })?.authOrHostKeyFailed = true
        }
        ch.continuation.resume(returning: accept)
    }

    @discardableResult
    func syncWithServer(register: Bool) async -> Bool {
        guard !isSyncing, let v = vault else { return false }
        let authHex = v.authHashHex
        guard !authHex.isEmpty else {
            syncStatus = "请用主密码解锁以启用云同步"
            return false
        }
        isSyncing = true
        defer { isSyncing = false }

        let trimmedURL = serverURL.trimmingCharacters(in: .whitespacesAndNewlines)
        let trimmedUser = syncUsername.trimmingCharacters(in: .whitespacesAndNewlines)
        serverURL = trimmedURL
        syncUsername = trimmedUser
        UserDefaults.standard.set(trimmedURL, forKey: "sync.serverURL")
        UserDefaults.standard.set(trimmedUser, forKey: "sync.username")
        if register || trimmedURL != lastAuthServerURL || trimmedUser != lastAuthUsername {
            syncToken = ""
        }
        syncStatus = "同步中..."
        do {
            let deviceId = UIDevice.current.identifierForVendor?.uuidString ?? UUID().uuidString
            if syncToken.isEmpty {
                syncToken = try await syncClient.authenticate(
                    serverURL: trimmedURL,
                    username: trimmedUser,
                    authHashHex: authHex,
                    deviceId: deviceId,
                    register: register
                )
                guard self.vault === v else { return false }
                lastAuthServerURL = trimmedURL
                lastAuthUsername = trimmedUser
            }
            let hdr = try v.headerJSON()
            try await syncClient.putHeader(serverURL: serverURL, token: syncToken, vaultId: v.vaultId, headerJSON: hdr)
            guard self.vault === v else { return false }

            let cursor = try v.syncCursor()
            let pulled = try await syncClient.pull(serverURL: serverURL, token: syncToken, vaultId: v.vaultId, cursor: cursor)
            guard self.vault === v else { return false }
            if pulled.recordsJSON != "[]" {
                _ = try v.applyRemoteRecordsJSON(pulled.recordsJSON)
            }
            try v.markRecordsSynced(idVersions: [], cursor: pulled.nextCursor)

            let dirtyJSON = try v.listDirtyRecordsJSON()
            if dirtyJSON != "[]" {
                var versionMap: [String: UInt64] = [:]
                if let dirtyArr = try? JSONSerialization.jsonObject(with: Data(dirtyJSON.utf8)) as? [[String: Any]] {
                    for item in dirtyArr {
                        if let rid = item["id"] as? String, let rver = item["version"] as? UInt64 {
                            versionMap[rid] = rver
                        }
                    }
                }
                let pushed = try await syncClient.push(serverURL: serverURL, token: syncToken, vaultId: v.vaultId, recordsJSON: dirtyJSON)
                guard self.vault === v else { return false }
                let idVers: [(id: String, version: UInt64)] = pushed.acceptedIds.compactMap { id in
                    guard let ver = versionMap[id] else { return nil }
                    return (id, ver)
                }
                // Never advance pull cursor using push's new_cursor to avoid skipping concurrent remote writes.
                try v.markRecordsSynced(idVersions: idVers, cursor: "")
                if let srvJSON = pushed.serverRecordsJSON {
                    _ = try v.applyRemoteRecordsJSON(srvJSON)
                }
                if !pushed.newCursor.isEmpty && pushed.newCursor != pulled.nextCursor {
                    let tailPull = try await syncClient.pull(serverURL: serverURL, token: syncToken, vaultId: v.vaultId, cursor: pulled.nextCursor)
                    guard self.vault === v else { return false }
                    if tailPull.recordsJSON != "[]" {
                        _ = try v.applyRemoteRecordsJSON(tailPull.recordsJSON)
                    }
                    try v.markRecordsSynced(idVersions: [], cursor: tailPull.nextCursor)
                }
                syncStatus = "已同步（上传 \(pushed.acceptedIds.count) 条，冲突 \(pushed.conflicts) 条）"
            } else {
                syncStatus = "云端已是最新"
            }
            refreshAll()
            return true
        } catch {
            if let syncErr = error as? CloudSyncClient.SyncError,
               case let .server(msg) = syncErr,
               msg.contains("401") || msg.contains("invalid or expired token") {
                syncToken = ""
            }
            syncStatus = "同步失败：\(error.localizedDescription)"
            return false
        }
    }

    private static func statusLabel(_ st: Int) -> String {
        switch st {
        case 0: return "已断开"
        case 1: return "连接中"
        case 2: return "握手中"
        case 3: return "校验指纹"
        case 4: return "认证中"
        case 5: return "已连接"
        case 6: return "断开中"
        default: return "连接异常"
        }
    }
}

private final class DecisionResultBox: @unchecked Sendable {
    var accepted = false
}

private final class CallbackBox {
    weak var state: AppState?
    weak var session: TerminalSessionModel?
    init(state: AppState, session: TerminalSessionModel) {
        self.state = state
        self.session = session
    }
}
