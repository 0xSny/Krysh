import SwiftUI

struct TerminalWorkspaceView: View {
    @Bindable var appState: AppState
    @State private var showScriptsDrawer = false

    private var activeSession: TerminalSessionModel? {
        appState.sessions.first { $0.id == appState.activeSessionId } ?? appState.sessions.first
    }

    var body: some View {
        NavigationStack {
            VStack(spacing: 0) {
                if appState.sessions.isEmpty {
                    ContentUnavailableView(
                        "无活动终端",
                        systemImage: "terminal",
                        description: Text("从“主机”页选择一台服务器发起原生 SSH 会话")
                    )
                } else {
                    ScrollView(.horizontal, showsIndicators: false) {
                        HStack(spacing: 6) {
                            ForEach(appState.sessions) { s in
                                let selected = (s.id == activeSession?.id)
                                HStack(spacing: 6) {
                                    Circle()
                                        .fill(s.isConnected ? Color.green : Color.orange)
                                        .frame(width: 7, height: 7)
                                    Text(s.title)
                                        .font(.caption.weight(selected ? .semibold : .regular))
                                    Button {
                                        appState.closeSession(s)
                                    } label: {
                                        Image(systemName: "xmark")
                                            .font(.caption2)
                                            .foregroundStyle(.secondary)
                                    }
                                }
                                .padding(.horizontal, 10)
                                .padding(.vertical, 6)
                                .background(selected ? Color(.systemBackground) : Color(.secondarySystemBackground))
                                .clipShape(RoundedRectangle(cornerRadius: 6))
                                .onTapGesture {
                                    appState.activeSessionId = s.id
                                }
                            }
                        }
                        .padding(.horizontal, 10)
                        .padding(.vertical, 6)
                    }
                    .background(Color(.secondarySystemGroupedBackground))

                    if let session = activeSession {
                        HStack {
                            Text(session.subtitle)
                                .font(.system(.caption2, design: .monospaced))
                                .foregroundStyle(.secondary)
                            Spacer()
                            Text(session.errorMessage ?? session.statusText)
                                .font(.caption2)
                                .foregroundStyle(session.errorMessage != nil ? .red : .secondary)
                        }
                        .padding(.horizontal, 12)
                        .padding(.vertical, 4)
                        .background(Color(.tertiarySystemGroupedBackground))

                        TerminalCanvasRepresentable(session: session, damageTick: session.damageTick)
                    }
                }
            }
            .navigationTitle("终端")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                if activeSession != nil {
                    ToolbarItem(placement: .topBarTrailing) {
                        Button {
                            showScriptsDrawer = true
                        } label: {
                            Label("脚本", systemImage: "scroll")
                        }
                    }
                }
            }
            .sheet(isPresented: $showScriptsDrawer) {
                if let session = activeSession {
                    TerminalScriptDrawerSheet(appState: appState, session: session)
                }
            }
        }
    }
}
