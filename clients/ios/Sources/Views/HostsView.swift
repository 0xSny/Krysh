import SwiftUI

struct HostsView: View {
    @Bindable var appState: AppState
    let onOpenTerminal: () -> Void

    @State private var searchText = ""
    @State private var showAddSheet = false

    private var filteredHosts: [HostRecord] {
        if searchText.isEmpty { return appState.hosts }
        let q = searchText.lowercased()
        return appState.hosts.filter {
            $0.data.label.lowercased().contains(q) ||
            $0.data.hostname.lowercased().contains(q) ||
            $0.data.username.lowercased().contains(q)
        }
    }

    var body: some View {
        NavigationStack {
            List {
                ForEach(filteredHosts) { host in
                    Button {
                        appState.connectHost(host)
                        onOpenTerminal()
                    } label: {
                        HStack {
                            VStack(alignment: .leading, spacing: 3) {
                                Text(host.data.label)
                                    .font(.body.weight(.medium))
                                    .foregroundStyle(.primary)
                                Text("\(host.data.username)@\(host.data.hostname):\(host.data.port)")
                                    .font(.system(.caption, design: .monospaced))
                                    .foregroundStyle(.secondary)
                            }
                            Spacer()
                            Image(systemName: "chevron.right")
                                .font(.caption)
                                .foregroundStyle(.tertiary)
                        }
                    }
                    .swipeActions {
                        Button(role: .destructive) {
                            do {
                                try appState.vault?.deleteEntity(id: host.id)
                                appState.refreshAll()
                            } catch {
                                appState.lastError = error.localizedDescription
                            }
                        } label: {
                            Label("删除", systemImage: "trash")
                        }
                    }
                }
            }
            .searchable(text: $searchText, prompt: "搜索主机")
            .navigationTitle("主机")
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    Button {
                        showAddSheet = true
                    } label: {
                        Image(systemName: "plus")
                    }
                }
            }
            .sheet(isPresented: $showAddSheet) {
                AddHostSheet(appState: appState)
            }
        }
    }
}

private struct AddHostSheet: View {
    @Environment(\.dismiss) private var dismiss
    @Bindable var appState: AppState

    @State private var label = ""
    @State private var hostname = ""
    @State private var port = "22"
    @State private var username = "root"
    @State private var authMethod = "password"
    @State private var password = ""
    @State private var selectedKeyId = ""
    @State private var errorText: String?

    var body: some View {
        NavigationStack {
            Form {
                if let errorText {
                    Text(errorText)
                        .font(.footnote)
                        .foregroundStyle(.red)
                }
                TextField("名称", text: $label)
                TextField("主机 / IP", text: $hostname)
                    .autocorrectionDisabled()
                    .textInputAutocapitalization(.never)
                TextField("端口", text: $port)
                    .keyboardType(.numberPad)
                TextField("用户名", text: $username)
                    .autocorrectionDisabled()
                    .textInputAutocapitalization(.never)

                Picker("认证方式", selection: $authMethod) {
                    Text("密码").tag("password")
                    Text("SSH 私钥").tag("public_key")
                }

                if authMethod == "password" {
                    SecureField("密码", text: $password)
                } else {
                    Picker("私钥", selection: $selectedKeyId) {
                        ForEach(appState.sshKeys) { k in
                            Text(k.label).tag(k.id)
                        }
                    }
                }
            }
            .navigationTitle("新增主机")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("取消") { dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("保存") {
                        errorText = nil
                        guard let parsedPort = Int(port.trimmingCharacters(in: .whitespaces)),
                              (1...65535).contains(parsedPort) else {
                            errorText = "端口必须在 1 到 65535 之间"
                            return
                        }
                        let payload = HostRecord.DataPayload(
                            label: label.trimmingCharacters(in: .whitespacesAndNewlines),
                            hostname: hostname.trimmingCharacters(in: .whitespacesAndNewlines),
                            port: parsedPort,
                            username: username.trimmingCharacters(in: .whitespacesAndNewlines),
                            auth_method: authMethod,
                            ssh_key_id: (authMethod == "public_key" && !selectedKeyId.isEmpty) ? selectedKeyId : nil,
                            password: authMethod == "password" ? password : nil
                        )
                        do {
                            _ = try appState.vault?.putHost(payload)
                            appState.refreshAll()
                            dismiss()
                        } catch {
                            errorText = error.localizedDescription
                        }
                    }
                    .disabled(label.isEmpty || hostname.isEmpty || (authMethod == "public_key" && selectedKeyId.isEmpty))
                }
            }
            .onAppear {
                if selectedKeyId.isEmpty, let first = appState.sshKeys.first {
                    selectedKeyId = first.id
                }
            }
        }
    }
}
