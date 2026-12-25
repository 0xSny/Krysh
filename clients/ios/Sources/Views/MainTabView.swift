import SwiftUI

struct MainTabView: View {
    @Bindable var appState: AppState
    @State private var selectedTab = 0
    @State private var presentedChallengeId: UUID?

    var body: some View {
        TabView(selection: $selectedTab) {
            HostsView(appState: appState) {
                selectedTab = 1
            }
            .tabItem { Label("主机", systemImage: "server.rack") }
            .tag(0)

            TerminalWorkspaceView(appState: appState)
                .tabItem { Label("终端", systemImage: "terminal") }
                .tag(1)

            ScriptsView(appState: appState) {
                selectedTab = 1
            }
            .tabItem { Label("脚本", systemImage: "scroll") }
            .tag(2)

            KeychainSnippetsView(appState: appState) {
                selectedTab = 1
            }
            .tabItem { Label("密钥与片段", systemImage: "key") }
            .tag(3)

            SyncSettingsView(appState: appState)
                .tabItem { Label("设置", systemImage: "gearshape") }
                .tag(4)
        }
        .sheet(item: $appState.pendingChallenge, onDismiss: {
            appState.resolveChallengeIfCurrent(id: presentedChallengeId, accept: false)
            presentedChallengeId = nil
        }) { ch in
            NavigationStack {
                VStack(alignment: .leading, spacing: 14) {
                    Text(ch.status == 2 ? "警告：远程主机公钥已变更" : "确认远程主机指纹")
                        .font(.headline)
                        .foregroundStyle(ch.status == 2 ? .red : .primary)
                    Text("\(ch.host):\(ch.port) (\(ch.algorithm))")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                    Text(ch.fingerprint)
                        .font(.system(.caption, design: .monospaced))
                        .padding(10)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(Color(.secondarySystemBackground), in: RoundedRectangle(cornerRadius: 8))
                    if ch.status == 2 && !ch.expectedFingerprint.isEmpty {
                        Text("已存指纹: \(ch.expectedFingerprint)")
                            .font(.system(.caption, design: .monospaced))
                            .foregroundStyle(.red)
                    }
                    Spacer()
                    HStack {
                        Button("拒绝", role: .cancel) { appState.resolveChallenge(accept: false) }
                            .buttonStyle(.bordered)
                        Spacer()
                        Button("信任并继续") { appState.resolveChallenge(accept: true) }
                            .buttonStyle(.borderedProminent)
                    }
                }
                .padding()
                .navigationTitle("主机指纹验证")
                .navigationBarTitleDisplayMode(.inline)
                .task(id: ch.id) {
                    presentedChallengeId = ch.id
                }
            }
            .id(ch.id)
            .interactiveDismissDisabled(true)
            .presentationDetents([.medium])
        }
    }
}
