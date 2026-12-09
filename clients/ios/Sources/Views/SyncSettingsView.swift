import SwiftUI
import UniformTypeIdentifiers

struct SyncSettingsView: View {
    @Bindable var appState: AppState
    @State private var showExporter = false
    @State private var showImporter = false
    @State private var bundleURLToExport: URL?
    @State private var bundleResultText = ""

    var body: some View {
        NavigationStack {
            Form {
                Section("自建 VPS 零知识云同步") {
                    TextField("服务端地址 (https://sync.example.com)", text: $appState.serverURL)
                        .autocorrectionDisabled()
                        .textInputAutocapitalization(.never)
                        .keyboardType(.URL)
                    TextField("用户名", text: $appState.syncUsername)
                        .autocorrectionDisabled()
                        .textInputAutocapitalization(.never)
                    Text(appState.syncStatus)
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                    HStack {
                        Button("注册并同步") {
                            Task { await appState.syncWithServer(register: true) }
                        }
                        Spacer()
                        Button("立即同步") {
                            Task { await appState.syncWithServer(register: false) }
                        }
                        .buttonStyle(.borderedProminent)
                    }
                }

                Section("离线加密包 (.kryshvault)") {
                    Button("导出 .kryshvault") {
                        do {
                            guard let json = try appState.vault?.exportBundleJSON() else { return }
                            let tmp = FileManager.default.temporaryDirectory.appendingPathComponent("krysh_backup.kryshvault")
                            try Data(json.utf8).write(to: tmp)
                            bundleURLToExport = tmp
                            showExporter = true
                        } catch {
                            bundleResultText = "导出失败：\(error.localizedDescription)"
                        }
                    }
                    Button("导入 .kryshvault") {
                        showImporter = true
                    }
                    if !bundleResultText.isEmpty {
                        Text(bundleResultText)
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                    }
                }

                Section {
                    Button("清除 Face ID 自动解锁凭据") {
                        appState.clearSavedBiometrics()
                        bundleResultText = "已清除本地 Face ID 凭据"
                    }
                    Button("锁定加密库", role: .destructive) {
                        appState.lockVault()
                    }
                }
            }
            .navigationTitle("同步与安全")
            .fileImporter(isPresented: $showImporter, allowedContentTypes: [.json, .data]) { result in
                do {
                    let url = try result.get()
                    guard url.startAccessingSecurityScopedResource() else {
                        bundleResultText = "无法读取所选文件权限"
                        return
                    }
                    defer { url.stopAccessingSecurityScopedResource() }
                    let data = try Data(contentsOf: url)
                    if let stats = try appState.vault?.importBundleJSON(String(decoding: data, as: UTF8.self)) {
                        appState.refreshAll()
                        bundleResultText = "导入完成：新增 \(stats.inserted) · 更新 \(stats.updated) · 冲突 \(stats.conflicts)"
                    }
                } catch {
                    bundleResultText = "导入失败：\(error.localizedDescription)"
                }
            }
            .sheet(isPresented: $showExporter) {
                if let url = bundleURLToExport {
                    ShareLink(item: url)
                }
            }
        }
    }
}
