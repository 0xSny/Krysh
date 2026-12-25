import SwiftUI
import UIKit
import UniformTypeIdentifiers

private let scriptInterpreterOptions: [(label: String, value: String)] = [
    ("Bash (/bin/bash)", "/bin/bash"),
    ("POSIX sh (/bin/sh)", "/bin/sh"),
    ("Python 3 (/usr/bin/env python3)", "/usr/bin/env python3"),
    ("PowerShell (powershell)", "powershell"),
    ("自动 Shebang (auto)", "auto"),
]

struct ScriptsView: View {
    @Bindable var appState: AppState
    let onOpenTerminal: () -> Void

    @State private var searchText = ""
    @State private var selectedCategory = ""
    @State private var showNewSheet = false
    @State private var editingScript: ScriptRecord?
    @State private var pendingRunScript: ScriptRecord?
    @State private var errorMessage: String?

    private var categories: [String] {
        var seen = Set<String>()
        var out: [String] = []
        for s in appState.scripts {
            let cat = s.normalizedCategory
            if seen.insert(cat).inserted {
                out.append(cat)
            }
        }
        return out
    }

    private var filteredScripts: [ScriptRecord] {
        let q = searchText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        return appState.scripts.filter { script in
            if !selectedCategory.isEmpty && script.normalizedCategory != selectedCategory {
                return false
            }
            if q.isEmpty { return true }
            let hay = [
                script.data.label,
                script.data.description ?? "",
                script.data.content,
                script.normalizedCategory,
                script.data.interpreter,
            ].joined(separator: " ").lowercased()
            return hay.contains(q)
        }
    }

    private func triggerRun(_ script: ScriptRecord) {
        if let active = appState.activeConnectedSession {
            appState.runScript(script, in: active)
            onOpenTerminal()
        } else {
            pendingRunScript = script
        }
    }

    private func deleteScript(_ script: ScriptRecord) {
        do {
            try appState.deleteEntity(id: script.id)
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    var body: some View {
        NavigationStack {
            VStack(spacing: 0) {
                if categories.count >= 2 {
                    ScrollView(.horizontal, showsIndicators: false) {
                        HStack(spacing: 8) {
                            categoryChip(title: "全部", value: "")
                            ForEach(categories, id: \.self) { cat in
                                categoryChip(title: cat, value: cat)
                            }
                        }
                        .padding(.horizontal, 16)
                        .padding(.vertical, 8)
                    }
                    .background(Color(.systemGroupedBackground))
                }

                if filteredScripts.isEmpty {
                    ContentUnavailableView {
                        Label(
                            appState.scripts.isEmpty ? "还没有脚本" : "没有匹配的脚本",
                            systemImage: "scroll"
                        )
                    } description: {
                        Text(appState.scripts.isEmpty
                             ? "添加常用运维脚本，连接主机后一键执行，并自动同步到所有设备"
                             : "尝试更换搜索关键词或切换分类")
                    } actions: {
                        if appState.scripts.isEmpty {
                            Button("+ 新增脚本") { showNewSheet = true }
                                .buttonStyle(.borderedProminent)
                        }
                    }
                } else {
                    List {
                        ForEach(filteredScripts) { script in
                            HStack(spacing: 12) {
                                VStack(alignment: .leading, spacing: 4) {
                                    HStack(spacing: 6) {
                                        Text(script.data.label)
                                            .font(.body.weight(.medium))
                                            .foregroundStyle(.primary)
                                            .lineLimit(1)
                                        Text(script.interpreterShortLabel)
                                            .font(.system(.caption2, design: .monospaced).weight(.medium))
                                            .padding(.horizontal, 6)
                                            .padding(.vertical, 2)
                                            .background(Color.accentColor.opacity(0.14), in: RoundedRectangle(cornerRadius: 4))
                                            .foregroundStyle(Color.accentColor)
                                    }
                                    let preview = script.previewText
                                    if !preview.isEmpty {
                                        Text(preview)
                                            .font(.system(.caption, design: .monospaced))
                                            .foregroundStyle(.secondary)
                                            .lineLimit(1)
                                    }
                                    if selectedCategory.isEmpty && categories.count >= 2 {
                                        Text(script.normalizedCategory)
                                            .font(.caption2)
                                            .foregroundStyle(.tertiary)
                                    }
                                }
                                .contentShape(Rectangle())
                                .onTapGesture {
                                    editingScript = script
                                }

                                Spacer(minLength: 4)

                                Button {
                                    triggerRun(script)
                                } label: {
                                    Image(systemName: "play.fill")
                                        .font(.caption.weight(.semibold))
                                }
                                .buttonStyle(.borderedProminent)
                                .controlSize(.small)
                                .accessibilityLabel("运行 \(script.data.label)")
                            }
                            .padding(.vertical, 2)
                            .contextMenu {
                                Button {
                                    triggerRun(script)
                                } label: {
                                    Label("运行", systemImage: "play.fill")
                                }
                                Button {
                                    pendingRunScript = script
                                } label: {
                                    Label("选择主机运行…", systemImage: "server.rack")
                                }
                                Button {
                                    UIPasteboard.general.string = script.data.content
                                } label: {
                                    Label("复制脚本内容", systemImage: "doc.on.doc")
                                }
                                Button {
                                    editingScript = script
                                } label: {
                                    Label("编辑", systemImage: "pencil")
                                }
                                Divider()
                                Button(role: .destructive) {
                                    deleteScript(script)
                                } label: {
                                    Label("删除", systemImage: "trash")
                                }
                            }
                            .swipeActions(edge: .trailing) {
                                Button(role: .destructive) {
                                    deleteScript(script)
                                } label: {
                                    Label("删除", systemImage: "trash")
                                }
                                Button {
                                    editingScript = script
                                } label: {
                                    Label("编辑", systemImage: "pencil")
                                }
                                .tint(.blue)
                            }
                        }
                    }
                    .listStyle(.insetGrouped)
                }
            }
            .searchable(text: $searchText, prompt: "搜索脚本")
            .navigationTitle("脚本")
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    Button {
                        showNewSheet = true
                    } label: {
                        Image(systemName: "plus")
                    }
                }
            }
            .sheet(isPresented: $showNewSheet) {
                ScriptEditorSheet(appState: appState, editing: nil)
            }
            .sheet(item: $editingScript) { script in
                ScriptEditorSheet(appState: appState, editing: script)
            }
            .sheet(item: $pendingRunScript) { script in
                ScriptHostPickerSheet(appState: appState, script: script) { host in
                    appState.connectHost(host, pendingScript: script)
                    onOpenTerminal()
                }
            }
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

    private func categoryChip(title: String, value: String) -> some View {
        let active = selectedCategory == value
        return Button(title) {
            selectedCategory = value
        }
        .font(.caption.weight(active ? .semibold : .regular))
        .padding(.horizontal, 12)
        .padding(.vertical, 6)
        .background(active ? Color.accentColor : Color(.secondarySystemGroupedBackground), in: Capsule())
        .foregroundStyle(active ? .white : .primary)
    }
}

struct ScriptEditorSheet: View {
    @Environment(\.dismiss) private var dismiss
    @Bindable var appState: AppState
    let editing: ScriptRecord?

    @State private var label = ""
    @State private var category = "General"
    @State private var interpreter = "/bin/bash"
    @State private var descriptionText = ""
    @State private var content = ""
    @State private var showFileImporter = false
    @State private var errorMessage: String?

    var body: some View {
        NavigationStack {
            Form {
                if let errorMessage {
                    Text(errorMessage)
                        .font(.footnote)
                        .foregroundStyle(.red)
                }

                Section("基本信息") {
                    TextField("脚本名称", text: $label)
                    TextField("分类（默认 General）", text: $category)
                    Picker("解释器", selection: $interpreter) {
                        ForEach(scriptInterpreterOptions, id: \.value) { opt in
                            Text(opt.label).tag(opt.value)
                        }
                    }
                    TextField("说明（可选）", text: $descriptionText)
                }

                Section {
                    TextEditor(text: $content)
                        .font(.system(.caption, design: .monospaced))
                        .frame(minHeight: 200)
                        .autocorrectionDisabled()
                        .textInputAutocapitalization(.never)
                } header: {
                    HStack {
                        Text("脚本内容")
                        Spacer()
                        Button("导入文件") {
                            showFileImporter = true
                        }
                        .font(.footnote)
                        .textCase(nil)
                    }
                }
            }
            .navigationTitle(editing == nil ? "新增脚本" : "编辑脚本")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("取消") { dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("保存") {
                        save()
                    }
                    .disabled(label.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ||
                              content.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                }
            }
            .fileImporter(isPresented: $showFileImporter, allowedContentTypes: [.plainText, .sourceCode, .data]) { result in
                do {
                    let url = try result.get()
                    guard url.startAccessingSecurityScopedResource() else {
                        errorMessage = "无法读取所选文件权限"
                        return
                    }
                    defer { url.stopAccessingSecurityScopedResource() }
                    let data = try Data(contentsOf: url)
                    let text = String(decoding: data, as: UTF8.self)
                    content = text
                    if label.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                        label = url.lastPathComponent
                    }
                } catch {
                    errorMessage = "导入文件失败：\(error.localizedDescription)"
                }
            }
            .onAppear {
                if let editing {
                    label = editing.data.label
                    category = editing.normalizedCategory
                    interpreter = editing.data.interpreter
                    descriptionText = editing.data.description ?? ""
                    content = editing.data.content
                }
            }
        }
    }

    private func save() {
        errorMessage = nil
        let trimmedLabel = label.trimmingCharacters(in: .whitespacesAndNewlines)
        let trimmedCat = category.trimmingCharacters(in: .whitespacesAndNewlines)
        let trimmedDesc = descriptionText.trimmingCharacters(in: .whitespacesAndNewlines)
        let payload = ScriptRecord.DataPayload(
            schema_version: editing?.data.schema_version ?? 1,
            label: trimmedLabel,
            category: trimmedCat.isEmpty ? "General" : trimmedCat,
            interpreter: interpreter,
            content: content,
            description: trimmedDesc.isEmpty ? nil : trimmedDesc,
            tags: editing?.data.tags
        )
        do {
            try appState.saveScript(payload, existingId: editing?.id)
            dismiss()
        } catch {
            errorMessage = error.localizedDescription
        }
    }
}

struct TerminalScriptDrawerSheet: View {
    @Environment(\.dismiss) private var dismiss
    @Bindable var appState: AppState
    let session: TerminalSessionModel

    @State private var searchText = ""
    @State private var selectedCategory = ""
    @State private var showNewSheet = false

    private var categories: [String] {
        var seen = Set<String>()
        var out: [String] = []
        for s in appState.scripts {
            let cat = s.normalizedCategory
            if seen.insert(cat).inserted {
                out.append(cat)
            }
        }
        return out
    }

    private var filteredScripts: [ScriptRecord] {
        let q = searchText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        return appState.scripts.filter { script in
            if !selectedCategory.isEmpty && script.normalizedCategory != selectedCategory {
                return false
            }
            if q.isEmpty { return true }
            let hay = [
                script.data.label,
                script.data.description ?? "",
                script.data.content,
                script.normalizedCategory,
            ].joined(separator: " ").lowercased()
            return hay.contains(q)
        }
    }

    var body: some View {
        NavigationStack {
            VStack(spacing: 0) {
                HStack(spacing: 6) {
                    Circle()
                        .fill(session.isConnected ? Color.green : Color.orange)
                        .frame(width: 7, height: 7)
                    Text("目标：\(session.title)\(session.isConnected ? "" : "（未连接）")")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    Spacer()
                }
                .padding(.horizontal, 16)
                .padding(.vertical, 6)
                .background(Color(.secondarySystemGroupedBackground))

                if categories.count >= 2 {
                    ScrollView(.horizontal, showsIndicators: false) {
                        HStack(spacing: 8) {
                            drawerCategoryChip(title: "全部", value: "")
                            ForEach(categories, id: \.self) { cat in
                                drawerCategoryChip(title: cat, value: cat)
                            }
                        }
                        .padding(.horizontal, 16)
                        .padding(.vertical, 8)
                    }
                }

                if filteredScripts.isEmpty {
                    ContentUnavailableView(
                        appState.scripts.isEmpty ? "还没有脚本" : "没有匹配的脚本",
                        systemImage: "scroll",
                        description: Text("点击右上角 + 添加脚本")
                    )
                } else {
                    List {
                        ForEach(filteredScripts) { script in
                            Button {
                                appState.runScript(script, in: session)
                                dismiss()
                            } label: {
                                HStack(spacing: 10) {
                                    Image(systemName: "play.circle.fill")
                                        .font(.title3)
                                        .foregroundStyle(session.isConnected ? Color.accentColor : Color.secondary)
                                    VStack(alignment: .leading, spacing: 2) {
                                        HStack(spacing: 6) {
                                            Text(script.data.label)
                                                .font(.body.weight(.medium))
                                                .foregroundStyle(.primary)
                                                .lineLimit(1)
                                            Text(script.interpreterShortLabel)
                                                .font(.system(.caption2, design: .monospaced))
                                                .padding(.horizontal, 5)
                                                .padding(.vertical, 1)
                                                .background(Color.accentColor.opacity(0.14), in: RoundedRectangle(cornerRadius: 4))
                                                .foregroundStyle(Color.accentColor)
                                        }
                                        let preview = script.previewText
                                        if !preview.isEmpty {
                                            Text(preview)
                                                .font(.system(.caption, design: .monospaced))
                                                .foregroundStyle(.secondary)
                                                .lineLimit(1)
                                        }
                                    }
                                    Spacer()
                                }
                            }
                            .disabled(!session.isConnected)
                        }
                    }
                    .listStyle(.plain)
                }
            }
            .searchable(text: $searchText, prompt: "搜索脚本")
            .navigationTitle("运行脚本")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("关闭") { dismiss() }
                }
                ToolbarItem(placement: .topBarTrailing) {
                    Button {
                        showNewSheet = true
                    } label: {
                        Image(systemName: "plus")
                    }
                }
            }
            .sheet(isPresented: $showNewSheet) {
                ScriptEditorSheet(appState: appState, editing: nil)
            }
        }
        .presentationDetents([.medium, .large])
    }

    private func drawerCategoryChip(title: String, value: String) -> some View {
        let active = selectedCategory == value
        return Button(title) {
            selectedCategory = value
        }
        .font(.caption.weight(active ? .semibold : .regular))
        .padding(.horizontal, 10)
        .padding(.vertical, 5)
        .background(active ? Color.accentColor : Color(.secondarySystemGroupedBackground), in: Capsule())
        .foregroundStyle(active ? .white : .primary)
    }
}

struct ScriptHostPickerSheet: View {
    @Environment(\.dismiss) private var dismiss
    @Bindable var appState: AppState
    let script: ScriptRecord
    let onSelectHost: (HostRecord) -> Void

    var body: some View {
        NavigationStack {
            Group {
                if appState.hosts.isEmpty {
                    ContentUnavailableView(
                        "还没有主机",
                        systemImage: "server.rack",
                        description: Text("请先在“主机”页添加一台服务器")
                    )
                } else {
                    List(appState.hosts) { host in
                        Button {
                            onSelectHost(host)
                            dismiss()
                        } label: {
                            VStack(alignment: .leading, spacing: 3) {
                                Text(host.data.label)
                                    .font(.body.weight(.medium))
                                    .foregroundStyle(.primary)
                                Text("\(host.data.username)@\(host.data.hostname):\(host.data.port)")
                                    .font(.system(.caption, design: .monospaced))
                                    .foregroundStyle(.secondary)
                            }
                        }
                    }
                }
            }
            .navigationTitle("选择主机运行")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("取消") { dismiss() }
                }
            }
        }
        .presentationDetents([.medium, .large])
    }
}
