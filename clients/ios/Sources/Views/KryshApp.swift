import Darwin
import SwiftUI

@main
struct KryshApp: App {
    @Environment(\.scenePhase) private var scenePhase
    @State private var appState = AppState()

    init() {
        // Writing to a socket the peer already closed (common after the app was suspended)
        // must surface as an error the SSH core handles, not a SIGPIPE that kills the app.
        signal(SIGPIPE, SIG_IGN)
    }

    var body: some Scene {
        WindowGroup {
            Group {
                if appState.isUnlocked && appState.pendingRecoveryKey == nil {
                    MainTabView(appState: appState)
                } else {
                    VaultUnlockView(appState: appState)
                }
            }
            .tint(Color(red: 0.184, green: 0.290, blue: 0.400)) // Calm slate accent #2F4A66
            .onChange(of: scenePhase) { _, newPhase in
                appState.handleScenePhase(newPhase)
            }
        }
    }
}
