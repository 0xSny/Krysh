import SwiftUI

struct VaultUnlockView: View {
    @Bindable var appState: AppState
    @State private var password = ""
    @State private var confirmPassword = ""
    @State private var saveFaceID = true
    @State private var useRecovery = false
    @State private var cloudRestoreMode = false
    @State private var cloudServerURL = ""
    @State private var cloudUsername = ""
    @State private var restoring = false
    @State private var hasBiometricCredential = false

    var body: some View {
        NavigationStack {
            VStack(spacing: 20) {
                Spacer()

                VStack(spacing: 8) {
                    Image(systemName: "lock.shield")
                        .font(.system(size: 38, weight: .light))
                        .foregroundStyle(.secondary)
                    Text("Krysh")
                        .font(.title2.weight(.semibold))
                    Text(appState.vaultExists ? "解锁加密主机库" : (cloudRestoreMode ? "从云端零知识备份恢复" : "创建零知识加密主机库"))
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                }

                if let rk = appState.pendingRecoveryKey, !rk.isEmpty {
                    VStack(alignment: .leading, spacing: 12) {
                        Text("请离线备份恢复密钥")
                            .font(.headline)
                        Text(rk)
                            .font(.system(.caption, design: .monospaced))
                            .padding(12)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 8))
                            .textSelection(.enabled)
                        Button("已备份，进入工作台") {
                            appState.acknowledgeRecoveryKey()
                        }
                        .buttonStyle(.borderedProminent)
                        .frame(maxWidth: .infinity)
                    }
                    .padding()
                } else {
                    VStack(spacing: 12) {
                        if useRecovery {
                            TextField("输入恢复密钥 (XXXX-XXXX-...)", text: $password)
                                .textFieldStyle(.roundedBorder)
                                .font(.system(.body, design: .monospaced))
                                .autocorrectionDisabled()
                        } else {
                            if !appState.vaultExists && cloudRestoreMode {
                                TextField("同步服务端地址 (https://...)", text: $cloudServerURL)
                                    .textFieldStyle(.roundedBorder)
                                    .keyboardType(.URL)
                                    .textInputAutocapitalization(.never)
                                    .autocorrectionDisabled()
                                TextField("云端用户名", text: $cloudUsername)
                                    .textFieldStyle(.roundedBorder)
                                    .textInputAutocapitalization(.never)
                                    .autocorrectionDisabled()
                            }
                            SecureField(appState.vaultExists || cloudRestoreMode ? "输入主密码" : "设置主密码", text: $password)
                                .textFieldStyle(.roundedBorder)
                            if !appState.vaultExists && !cloudRestoreMode {
                                SecureField("确认主密码", text: $confirmPassword)
                                    .textFieldStyle(.roundedBorder)
                            }
                            Toggle("启用 Face ID / Touch ID 快速解锁", isOn: $saveFaceID)
                                .font(.footnote)
                                .foregroundStyle(.secondary)
                        }

                        if let err = appState.lastError {
                            Text(err)
                                .font(.footnote)
                                .foregroundStyle(.red)
                                .frame(maxWidth: .infinity, alignment: .leading)
                        }

                        Button(appState.vaultExists ? (useRecovery ? "恢复解锁" : "解锁") : (cloudRestoreMode ? (restoring ? "恢复中..." : "从云端恢复") : "创建 Vault")) {
                            if !appState.vaultExists {
                                if cloudRestoreMode {
                                    restoring = true
                                    Task {
                                        let ok = await appState.restoreFromCloud(
                                            serverURL: cloudServerURL,
                                            username: cloudUsername,
                                            masterPassword: password,
                                            saveFaceID: saveFaceID
                                        )
                                        if ok {
                                            password = ""
                                            hasBiometricCredential = KeychainStore.hasSavedMasterPassword()
                                        }
                                        restoring = false
                                    }
                                    return
                                }
                                guard password == confirmPassword else {
                                    appState.lastError = "两次输入的主密码不一致"
                                    return
                                }
                                if appState.createVault(password: password, saveFaceID: saveFaceID) != nil {
                                    password = ""
                                    confirmPassword = ""
                                    hasBiometricCredential = KeychainStore.hasSavedMasterPassword()
                                }
                            } else if useRecovery {
                                if appState.unlockWithRecoveryKey(password) {
                                    password = ""
                                }
                            } else {
                                if appState.unlock(password: password, saveFaceID: saveFaceID) {
                                    password = ""
                                    hasBiometricCredential = KeychainStore.hasSavedMasterPassword()
                                }
                            }
                        }
                        .buttonStyle(.borderedProminent)
                        .disabled(restoring)
                        .frame(maxWidth: .infinity)

                        if !appState.vaultExists {
                            Button(cloudRestoreMode ? "返回新建本地 Vault" : "已有同步账号？从云端恢复") {
                                cloudRestoreMode.toggle()
                                appState.lastError = nil
                            }
                            .font(.footnote)
                        }

                        if appState.vaultExists {
                            HStack {
                                if hasBiometricCredential && !useRecovery {
                                    Button("Face ID 解锁") {
                                        Task { _ = await appState.unlockWithBiometrics() }
                                    }
                                    .font(.footnote)
                                }
                                Spacer()
                                Button(useRecovery ? "返回密码解锁" : "使用恢复密钥") {
                                    useRecovery.toggle()
                                    password = ""
                                    appState.lastError = nil
                                }
                                .font(.footnote)
                            }
                        }
                    }
                    .padding(20)
                    .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 12))
                }

                Spacer()
            }
            .padding(.horizontal, 24)
            .background(Color(.systemGroupedBackground))
            .onAppear {
                if cloudServerURL.isEmpty { cloudServerURL = appState.serverURL }
                if cloudUsername.isEmpty { cloudUsername = appState.syncUsername }
                hasBiometricCredential = KeychainStore.hasSavedMasterPassword()
            }
        }
    }
}
