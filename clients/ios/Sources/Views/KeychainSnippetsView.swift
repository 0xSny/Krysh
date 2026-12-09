import SwiftUI

struct KeychainSnippetsView: View {
    @Bindable var appState: AppState
    let onRunSnippet: () -> Void

    @State private var showAddKey = false
    @State private var showAddSnippet = false
    @State private var showAddScript = false
    @State private var errorMessage: String?

    var body: some View {
        NavigationStack {
            List {
                Section("SSH 密钥 (Keychain)") {
                    ForEach(appState.sshKeys) { key in
                        VStack(alignment: .leading, spacing: 2) {
                            Text(key.label).font(.body.weight(.medium))
                            Text(key.key_type.uppercased() + (key.has_passphrase ? " · 口令保护" : ""))
                                .font(.system(.caption, design: .monospaced))
                                .foregroundStyle(.secondary)
                        }
                        .swipeActions {
                            Button(role: .destructive) {
                                do {
                                    try appState.vault?.deleteEntity(id: key.id)
                                    appState.refreshAll()
                                } catch {
                                    errorMessage = error.localizedDescription
                                }
                            } label: { Label("删除", systemImage: "trash") }
                        }
                    }
                }

                Section("命令片段 (Snippets)") {
                    ForEach(appState.snippets) { snip in
                        HStack {
                            VStack(alignment: .leading, spacing: 2) {
                                Text(snip.data.label).font(.body.weight(.medium))
                                Text(snip.data.command)
                                    .font(.system(.caption, design: .monospaced))
                                    .foregroundStyle(.secondary)
                                    .lineLimit(1)
                            }
                            Spacer()
                            Button("执行") {
                                if let active = appState.sessions.first(where: { $0.id == appState.activeSessionId }) {
                                    let normalized = snip.data.command
                                        .replacingOccurrences(of: "\r\n", with: "\r")
                                        .replacingOccurrences(of: "\n", with: "\r")
                                    active.sendUTF8(normalized + "\r")
                                    onRunSnippet()
                                }
                            }
                            .buttonStyle(.bordered)
                            .controlSize(.small)
                        }
                        .swipeActions {
                            Button(role: .destructive) {
                                do {
                                    try appState.vault?.deleteEntity(id: snip.id)
                                    appState.refreshAll()
                                } catch {
                                    errorMessage = error.localizedDescription
                                }
                            } label: { Label("删除", systemImage: "trash") }
                        }
                    }
                }

                Section("脚本 (Scripts)") {
                    ForEach(appState.scripts) { script in
                        HStack {
                            VStack(alignment: .leading, spacing: 2) {
                                Text(script.data.label).font(.body.weight(.medium))
                                Text("\(script.data.language) · \(script.data.content)")
                                    .font(.system(.caption, design: .monospaced))
                                    .foregroundStyle(.secondary)
                                    .lineLimit(1)
                            }
                            Spacer()
                            Button("执行") {
                                if let active = appState.sessions.first(where: { $0.id == appState.activeSessionId }) {
                                    let normalized = script.data.content
                                        .replacingOccurrences(of: "\r\n", with: "\r")
                                        .replacingOccurrences(of: "\n", with: "\r")
                                    active.sendUTF8(normalized + "\r")
                                    onRunSnippet()
                                }
                            }
                            .buttonStyle(.bordered)
                            .controlSize(.small)
                        }
                        .swipeActions {
                            Button(role: .destructive) {
                                do {
                                    try appState.vault?.deleteEntity(id: script.id)
                                    appState.refreshAll()
                                } catch {
                                    errorMessage = error.localizedDescription
                                }
                            } label: { Label("删除", systemImage: "trash") }
                        }
                    }
                }
            }
            .navigationTitle("密钥与片段")
            .toolbar {
                ToolbarItemGroup(placement: .topBarTrailing) {
                    Button("+ 密钥") { showAddKey = true }
                    Button("+ 片段") { showAddSnippet = true }
                    Button("+ 脚本") { showAddScript = true }
                }
            }
            .sheet(isPresented: $showAddKey) { AddKeySheet(appState: appState) }
            .sheet(isPresented: $showAddSnippet) { AddSnippetSheet(appState: appState) }
            .sheet(isPresented: $showAddScript) { AddScriptSheet(appState: appState) }
            .alert("操作失败", isPresented: Binding(
                get: { errorMessage != nil },
                set: { if !$0 { errorMessage = nil } }
            )) {
                Button("确定", role: .cancel) { errorMessage = nil }
            } message: {
                Text(errorMessage ?? "")
            }
        }
    }
}

private struct AddKeySheet: View {
    @Environment(\.dismiss) private var dismiss
    @Bindable var appState: AppState
    @State private var label = ""
    @State private var keyType = "ed25519"
    @State private var pem = ""
    @State private var passphrase = ""
    @State private var errorMessage: String?

    var body: some View {
        NavigationStack {
            Form {
                TextField("名称", text: $label)
                Picker("类型", selection: $keyType) {
                    Text("Ed25519").tag("ed25519")
                    Text("ECDSA").tag("ecdsa")
                    Text("RSA").tag("rsa")
                }
                TextEditor(text: $pem)
                    .font(.system(.caption, design: .monospaced))
                    .frame(minHeight: 140)
                SecureField("口令 Passphrase（可选）", text: $passphrase)
                if let errorMessage {
                    Text(errorMessage).foregroundStyle(.red).font(.footnote)
                }
            }
            .navigationTitle("导入 SSH 私钥")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button("取消") { dismiss() } }
                ToolbarItem(placement: .confirmationAction) {
                    Button("保存") {
                        do {
                            _ = try appState.vault?.putSshKey(label: label, keyType: keyType, privateKeyPem: pem, passphrase: passphrase)
                            appState.refreshAll()
                            dismiss()
                        } catch {
                            errorMessage = error.localizedDescription
                        }
                    }
                    .disabled(label.isEmpty || pem.isEmpty)
                }
            }
        }
    }
}

private struct AddSnippetSheet: View {
    @Environment(\.dismiss) private var dismiss
    @Bindable var appState: AppState
    @State private var label = ""
    @State private var command = ""
    @State private var errorMessage: String?

    var body: some View {
        NavigationStack {
            Form {
                TextField("名称", text: $label)
                TextEditor(text: $command)
                    .font(.system(.caption, design: .monospaced))
                    .frame(minHeight: 120)
                if let errorMessage {
                    Text(errorMessage).foregroundStyle(.red).font(.footnote)
                }
            }
            .navigationTitle("新增命令片段")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button("取消") { dismiss() } }
                ToolbarItem(placement: .confirmationAction) {
                    Button("保存") {
                        do {
                            _ = try appState.vault?.putSnippet(.init(label: label, category: "General", command: command))
                            appState.refreshAll()
                            dismiss()
                        } catch {
                            errorMessage = error.localizedDescription
                        }
                    }
                    .disabled(label.isEmpty || command.isEmpty)
                }
            }
        }
    }
}

private struct AddScriptSheet: View {
    @Environment(\.dismiss) private var dismiss
    @Bindable var appState: AppState
    @State private var label = ""
    @State private var language = "bash"
    @State private var content = ""
    @State private var errorMessage: String?

    var body: some View {
        NavigationStack {
            Form {
                TextField("脚本名称", text: $label)
                Picker("语言", selection: $language) {
                    Text("Bash").tag("bash")
                    Text("Shell (sh)").tag("sh")
                    Text("Python").tag("python")
                }
                TextEditor(text: $content)
                    .font(.system(.caption, design: .monospaced))
                    .frame(minHeight: 140)
                if let errorMessage {
                    Text(errorMessage).foregroundStyle(.red).font(.footnote)
                }
            }
            .navigationTitle("新增脚本")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button("取消") { dismiss() } }
                ToolbarItem(placement: .confirmationAction) {
                    Button("保存") {
                        do {
                            _ = try appState.vault?.putScript(.init(
                                label: label,
                                category: "General",
                                language: language,
                                content: content
                            ))
                            appState.refreshAll()
                            dismiss()
                        } catch {
                            errorMessage = error.localizedDescription
                        }
                    }
                    .disabled(label.isEmpty || content.isEmpty)
                }
            }
        }
    }
}
