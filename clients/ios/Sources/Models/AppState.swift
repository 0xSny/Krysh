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
    var pendingScript: ScriptRecord?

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
    var syncStatus: String = "未开启云同步"
    var isSyncing: Bool = false
    var serverURL: String = UserDefaults.standard.string(forKey: "sync.serverURL") ?? ""
    var syncUsername: String = UserDefaults.standard.string(forKey: "sync.username") ?? ""
    var linkedVaultId: String = UserDefaults.standard.string(forKey: "sync.linkedVaultId") ?? ""
    var remotePasswordChanged: Bool = false
    var syncToken: String = ""

    private var lastAuthServerURL: String = ""
    private var lastAuthUsername: String = ""
    private let syncClient = CloudSyncClient()
    private var autoSyncDebounceTask: Task<Void, Never>?
    private var periodicSyncTask: Task<Void, Never>?
    private var pendingResync: Bool = false
    private var lastSyncCompletedAt: Date = .distantPast

    var isCloudLinked: Bool {
        guard let v = vault else { return false }
        let u = serverURL.trimmingCharacters(in: .whitespacesAndNewlines)
        let n = syncUsername.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !u.isEmpty, !n.isEmpty else { return false }
        return linkedVaultId.isEmpty || linkedVaultId == v.vaultId
    }

    var activeConnectedSession: TerminalSessionModel? {
        if let id = activeSessionId, let active = sessions.first(where: { $0.id == id }), active.isConnected {
            return active
        }
        return sessions.first(where: { $0.isConnected })
    }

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
            linkedVaultId = restoredVault.vaultId
            remotePasswordChanged = false
            UserDefaults.standard.set(restoredVault.vaultId, forKey: "sync.linkedVaultId")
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
            startPeriodicSync()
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
            scheduleAutoSync(immediate: true)
            startPeriodicSync()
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
            scheduleAutoSync(immediate: true)
            startPeriodicSync()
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
        autoSyncDebounceTask?.cancel()
        autoSyncDebounceTask = nil
        stopPeriodicSync()
        pendingResync = false
        remotePasswordChanged = false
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
        var firstError: String?
        do { hosts = try v.listHosts() } catch { firstError = firstError ?? error.localizedDescription }
        do { sshKeys = try v.listSshKeys() } catch { firstError = firstError ?? error.localizedDescription }
        do { snippets = try v.listSnippets() } catch { firstError = firstError ?? error.localizedDescription }
        do { scripts = try v.listScripts() } catch { firstError = firstError ?? error.localizedDescription }
        do { knownHosts = try v.listKnownHosts() } catch { firstError = firstError ?? error.localizedDescription }
        if let firstError {
            lastError = firstError
        }
    }

    func saveHost(_ payload: HostRecord.DataPayload, existingId: String? = nil) throws {
        guard let v = vault else { return }
        _ = try v.putHost(payload, existingId: existingId)
        refreshAll()
        scheduleAutoSync()
    }

    func deleteEntity(id: String) throws {
        guard let v = vault else { return }
        try v.deleteEntity(id: id)
        refreshAll()
        scheduleAutoSync()
    }

    func saveSshKey(label: String, keyType: String, privateKeyPem: String, passphrase: String?) throws {
        guard let v = vault else { return }
        _ = try v.putSshKey(label: label, keyType: keyType, privateKeyPem: privateKeyPem, passphrase: passphrase)
        refreshAll()
        scheduleAutoSync()
    }

    func saveSnippet(_ payload: SnippetRecord.DataPayload, existingId: String? = nil) throws {
        guard let v = vault else { return }
        _ = try v.putSnippet(payload, existingId: existingId)
        refreshAll()
        scheduleAutoSync()
    }

    func saveScript(_ payload: ScriptRecord.DataPayload, existingId: String? = nil) throws {
        guard let v = vault else { return }
        _ = try v.putScript(payload, existingId: existingId)
        refreshAll()
        scheduleAutoSync()
    }

    func importBundleJSON(_ json: String) throws -> ImportStatsResult? {
        guard let v = vault else { return nil }
        let stats = try v.importBundleJSON(json)
        refreshAll()
        if stats.inserted + stats.updated + stats.conflicts > 0 {
            scheduleAutoSync()
        }
        return stats
    }

    func connectHost(_ host: HostRecord, pendingScript: ScriptRecord? = nil) {
        let subtitle = "\(host.data.username)@\(host.data.hostname):\(host.data.port)"
        let session = TerminalSessionModel(hostId: host.id, title: host.data.label, subtitle: subtitle)
        session.pendingScript = pendingScript
        sessions.append(session)
        activeSessionId = session.id
        startSessionConnection(session)
    }

    static func buildScriptTerminalPayload(content: String, interpreter: String) -> String {
        var normalized = content
            .replacingOccurrences(of: "\r\n", with: "\n")
            .replacingOccurrences(of: "\r", with: "\n")
        let trimmed = normalized.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.isEmpty {
            return ""
        }

        let isSingleLine = !trimmed.contains("\n")
        let isPython = (interpreter == "/usr/bin/env python3" || interpreter == "python3")
        let isPowerShell = (interpreter == "powershell")

        if isPowerShell {
            if isSingleLine {
                return trimmed + "\r"
            }
            let b64 = Data(normalized.utf8).base64EncodedString()
            return "Invoke-Expression ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('\(b64)')))\r"
        }

        if isSingleLine && !trimmed.hasPrefix("#!") && !isPython {
            return trimmed + "\r"
        }

        if !normalized.hasSuffix("\n") {
            normalized.append("\n")
        }
        let b64 = Data(normalized.utf8).base64EncodedString()

        let runner: String
        if interpreter == "/bin/sh" {
            runner = "sh \"$_k\""
        } else if isPython {
            runner = "python3 \"$_k\""
        } else if interpreter == "auto" {
            runner = "_i=$(head -n 1 \"$_k\" | sed -n \"s/^#![[:space:]]*//p\"); if [ -n \"$_i\" ]; then $_i \"$_k\"; else sh \"$_k\"; fi"
        } else {
            runner = "if command -v bash >/dev/null 2>&1; then bash \"$_k\"; else sh \"$_k\"; fi"
        }

        if b64.count <= 2800 {
            return " sh -c '_k=$(mktemp) && trap \"rm -f \\\"\\$_k\\\"\" EXIT INT TERM HUP && printf \"%s\" \"\(b64)\" | { base64 -d 2>/dev/null || base64 -D; } > \"$_k\" && \(runner)'\r"
        }

        var wrapped = ""
        wrapped.reserveCapacity(b64.count + b64.count / 76 + 16)
        var idx = b64.startIndex
        var first = true
        while idx < b64.endIndex {
            let end = b64.index(idx, offsetBy: 76, limitedBy: b64.endIndex) ?? b64.endIndex
            if !first {
                wrapped.append("\r")
            }
            wrapped.append(contentsOf: b64[idx..<end])
            first = false
            idx = end
        }
        return " sh -c '_k=$(mktemp) && trap \"rm -f \\\"\\$_k\\\"\" EXIT INT TERM HUP && { base64 -d 2>/dev/null || base64 -D; } > \"$_k\" <<'\\''__KRYSH_EOF__'\\''\r\(wrapped)\r__KRYSH_EOF__\r\(runner)'\r"
    }

    func runScript(_ script: ScriptRecord, in session: TerminalSessionModel) {
        let payload = Self.buildScriptTerminalPayload(content: script.data.content, interpreter: script.data.interpreter)
        guard !payload.isEmpty else { return }
        session.sendUTF8(payload)
    }

    /// Preserves terminal screen buffer across iOS background suspension;
    /// silently reconnects disconnected/error sessions and triggers silent sync when returning to foreground.
    func handleScenePhase(_ phase: ScenePhase) {
        switch phase {
        case .active:
            for s in sessions where (s.stateCode == 0 || s.stateCode == 7) && !s.userDisconnected && !s.authOrHostKeyFailed {
                startSessionConnection(s)
            }
            if isUnlocked && isCloudLinked && !remotePasswordChanged {
                startPeriodicSync()
                if Date().timeIntervalSince(lastSyncCompletedAt) > 3 {
                    scheduleAutoSync(immediate: true)
                }
            }
        case .background, .inactive:
            stopPeriodicSync()
        @unknown default:
            break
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
                if Int(st) == 5, let pending = sess.pendingScript {
                    sess.pendingScript = nil
                    Task { @MainActor [weak cbBox, weak sess] in
                        try? await Task.sleep(for: .milliseconds(350))
                        guard let state = cbBox?.state, let sess, sess.isConnected else { return }
                        state.runScript(pending, in: sess)
                    }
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
            scheduleAutoSync()
        }
        if !accept {
            sessions.first(where: { $0.id == ch.sessionId })?.authOrHostKeyFailed = true
        }
        ch.continuation.resume(returning: accept)
    }

    func scheduleAutoSync(immediate: Bool = false) {
        guard isCloudLinked, let v = vault, !v.authHashHex.isEmpty, !remotePasswordChanged else {
            return
        }
        if isSyncing {
            pendingResync = true
            return
        }
        autoSyncDebounceTask?.cancel()
        autoSyncDebounceTask = Task { @MainActor [weak self] in
            if !immediate {
                try? await Task.sleep(for: .milliseconds(800))
            }
            guard !Task.isCancelled, let self, self.isCloudLinked, !self.remotePasswordChanged else {
                return
            }
            await self.syncWithServer(register: false)
        }
    }

    func startPeriodicSync() {
        stopPeriodicSync()
        guard isUnlocked, isCloudLinked, !remotePasswordChanged else { return }
        periodicSyncTask = Task { @MainActor [weak self] in
            while !Task.isCancelled {
                try? await Task.sleep(for: .seconds(60))
                guard !Task.isCancelled, let self, self.isUnlocked, self.isCloudLinked, !self.remotePasswordChanged else {
                    break
                }
                if !self.isSyncing {
                    await self.syncWithServer(register: false)
                }
            }
        }
    }

    func stopPeriodicSync() {
        periodicSyncTask?.cancel()
        periodicSyncTask = nil
    }

    func disconnectCloudAccount() {
        autoSyncDebounceTask?.cancel()
        autoSyncDebounceTask = nil
        stopPeriodicSync()
        pendingResync = false
        remotePasswordChanged = false
        syncToken = ""
        lastAuthServerURL = ""
        lastAuthUsername = ""
        linkedVaultId = ""
        serverURL = ""
        syncUsername = ""
        UserDefaults.standard.removeObject(forKey: "sync.linkedVaultId")
        UserDefaults.standard.removeObject(forKey: "sync.serverURL")
        UserDefaults.standard.removeObject(forKey: "sync.username")
        syncStatus = "未开启云同步"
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
        defer {
            isSyncing = false
            if pendingResync && !remotePasswordChanged && self.vault != nil && isCloudLinked {
                pendingResync = false
                scheduleAutoSync(immediate: true)
            }
        }

        let trimmedURL = serverURL.trimmingCharacters(in: .whitespacesAndNewlines)
        let trimmedUser = syncUsername.trimmingCharacters(in: .whitespacesAndNewlines)
        serverURL = trimmedURL
        syncUsername = trimmedUser
        UserDefaults.standard.set(trimmedURL, forKey: "sync.serverURL")
        UserDefaults.standard.set(trimmedUser, forKey: "sync.username")
        if register || trimmedURL != lastAuthServerURL || trimmedUser != lastAuthUsername {
            syncToken = ""
        }
        syncStatus = "后台同步中..."

        var reauthAttempted = false
        while true {
            let usedExistingToken = !syncToken.isEmpty
            do {
                let deviceId = UIDevice.current.identifierForVendor?.uuidString ?? UUID().uuidString
                if syncToken.isEmpty {
                    syncToken = try await syncClient.authenticate(
                        serverURL: trimmedURL,
                        username: trimmedUser,
                        authHashHex: authHex,
                        deviceId: deviceId,
                        register: register && !reauthAttempted
                    )
                    guard self.vault === v else { return false }
                    lastAuthServerURL = trimmedURL
                    lastAuthUsername = trimmedUser
                    linkedVaultId = v.vaultId
                    remotePasswordChanged = false
                    UserDefaults.standard.set(v.vaultId, forKey: "sync.linkedVaultId")
                }

                let hdr = try v.headerJSON()
                try await syncClient.putHeader(serverURL: trimmedURL, token: syncToken, vaultId: v.vaultId, headerJSON: hdr)
                guard self.vault === v else { return false }

                let cursor = try v.syncCursor()
                let pulled = try await syncClient.pull(serverURL: trimmedURL, token: syncToken, vaultId: v.vaultId, cursor: cursor)
                guard self.vault === v else { return false }
                if pulled.recordsJSON != "[]" {
                    _ = try v.applyRemoteRecordsJSON(pulled.recordsJSON)
                }
                try v.markRecordsSynced(idVersions: [], cursor: pulled.nextCursor)

                var latestPullCursor = pulled.nextCursor
                var lastPushCursor = ""
                var conflictRetries = 0
                while true {
                    let dirtyJSON = try v.listDirtyRecordsJSON()
                    if dirtyJSON == "[]" {
                        break
                    }
                    var versionMap: [String: UInt64] = [:]
                    if let dirtyArr = try? JSONSerialization.jsonObject(with: Data(dirtyJSON.utf8)) as? [[String: Any]] {
                        for item in dirtyArr {
                            if let rid = item["id"] as? String,
                               let rver = (item["version"] as? NSNumber)?.uint64Value {
                                versionMap[rid] = rver
                            }
                        }
                    }
                    let pushed = try await syncClient.push(serverURL: trimmedURL, token: syncToken, vaultId: v.vaultId, recordsJSON: dirtyJSON)
                    guard self.vault === v else { return false }
                    let idVers: [(id: String, version: UInt64)] = pushed.acceptedIds.compactMap { id in
                        guard let ver = versionMap[id] else { return nil }
                        return (id, ver)
                    }
                    // Never advance pull cursor using push's new_cursor to avoid skipping concurrent remote writes.
                    try v.markRecordsSynced(idVersions: idVers, cursor: "")
                    if !pushed.newCursor.isEmpty {
                        lastPushCursor = pushed.newCursor
                    }
                    if let srvJSON = pushed.serverRecordsJSON {
                        _ = try v.applyRemoteRecordsJSON(srvJSON)
                        if conflictRetries < 2 {
                            conflictRetries += 1
                            continue
                        }
                    }
                    break
                }

                if !lastPushCursor.isEmpty && lastPushCursor != latestPullCursor {
                    let tailPull = try await syncClient.pull(serverURL: trimmedURL, token: syncToken, vaultId: v.vaultId, cursor: latestPullCursor)
                    guard self.vault === v else { return false }
                    if tailPull.recordsJSON != "[]" {
                        _ = try v.applyRemoteRecordsJSON(tailPull.recordsJSON)
                    }
                    try v.markRecordsSynced(idVersions: [], cursor: tailPull.nextCursor)
                    latestPullCursor = tailPull.nextCursor
                }

                lastSyncCompletedAt = Date()
                syncStatus = "云端已自动同步"
                refreshAll()
                startPeriodicSync()
                return true
            } catch CloudSyncClient.SyncError.unauthorized(let msg) {
                syncToken = ""
                if usedExistingToken && !reauthAttempted && !remotePasswordChanged {
                    reauthAttempted = true
                    continue
                }
                pendingResync = false
                syncStatus = "同步认证失败：\(msg)"
                return false
            } catch CloudSyncClient.SyncError.conflict(let msg) {
                syncToken = ""
                remotePasswordChanged = true
                pendingResync = false
                stopPeriodicSync()
                syncStatus = "主密码已在其他设备修改（\(msg)），请锁定后用新主密码重新恢复"
                return false
            } catch {
                pendingResync = false
                syncStatus = "同步失败：\(error.localizedDescription)"
                return false
            }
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
