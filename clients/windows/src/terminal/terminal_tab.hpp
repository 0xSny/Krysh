#pragma once

#include "krysh/model/entities.hpp"
#include "krysh/ssh/ssh_session.hpp"
#include "krysh/terminal/terminal_screen.hpp"
#include "platform/conpty_session.hpp"

#include <QObject>
#include <QString>
#include <QTimer>
#include <atomic>
#include <condition_variable>
#include <memory>
#include <mutex>
#include <vector>

namespace krysh::win {

class TerminalTab final : public QObject {
    Q_OBJECT
    Q_PROPERTY(QString tabId READ tabId CONSTANT)
    Q_PROPERTY(QString title READ title NOTIFY titleChanged)
    Q_PROPERTY(QString subtitle READ subtitle CONSTANT)
    Q_PROPERTY(QString statusText READ statusText NOTIFY statusChanged)
    Q_PROPERTY(bool connected READ connected NOTIFY statusChanged)
    Q_PROPERTY(bool hasError READ hasError NOTIFY statusChanged)
    Q_PROPERTY(QString errorMessage READ errorMessage NOTIFY statusChanged)
    Q_PROPERTY(bool isLocalShell READ isLocalShell CONSTANT)
    Q_PROPERTY(bool reconnecting READ reconnecting NOTIFY statusChanged)
    Q_PROPERTY(bool busy READ busy NOTIFY statusChanged)
    Q_PROPERTY(bool activity READ activity NOTIFY activityChanged)

public:
    enum class BackendKind {
        Ssh = 0,
        LocalConPty,
    };

    TerminalTab(QString tabId,
                QString title,
                ssh::SshConnectConfig config,
                std::vector<model::KnownHostEntity> knownHostsSnapshot,
                QObject* parent = nullptr);

    TerminalTab(QString tabId,
                QString title,
                LocalShellKind shellKind,
                QObject* parent = nullptr);

    ~TerminalTab() override;

    [[nodiscard]] QString tabId() const { return tab_id_; }
    [[nodiscard]] QString title() const { return title_; }
    [[nodiscard]] QString subtitle() const { return subtitle_; }
    [[nodiscard]] QString statusText() const { return status_text_; }
    [[nodiscard]] bool connected() const noexcept { return state_ == ssh::SshState::Connected; }
    [[nodiscard]] bool hasError() const noexcept { return state_ == ssh::SshState::Error; }
    [[nodiscard]] QString errorMessage() const { return error_message_; }
    [[nodiscard]] bool isLocalShell() const noexcept { return backend_ == BackendKind::LocalConPty; }
    /// True while an automatic reconnect is counting down.
    [[nodiscard]] bool reconnecting() const noexcept { return retry_timer_.isActive(); }
    /// Connecting / handshaking / verifying / authenticating.
    [[nodiscard]] bool busy() const noexcept {
        return state_ == ssh::SshState::Connecting || state_ == ssh::SshState::Handshaking ||
               state_ == ssh::SshState::VerifyingHostKey || state_ == ssh::SshState::Authenticating;
    }
    /// New output arrived while the tab was not on screen.
    [[nodiscard]] bool activity() const noexcept { return activity_; }
    /// Called by SessionManager whenever the set of visible panes changes (GUI thread).
    void setShown(bool shown);

    [[nodiscard]] terminal::TerminalScreen* screen() noexcept { return &screen_; }

    void start();
    void reconnect();
    void disconnectSession();
    /// Cancels a pending automatic reconnect. Must run on the tab's (GUI) thread, before the tab
    /// is handed to a reaper thread.
    void stopAutoReconnect();
    void sendBytes(std::span<const std::uint8_t> bytes);
    void resizeTerminal(int cols, int rows);

    void resolveHostKeyVerification(bool accept);
    void cancelHostKeyPrompt();
    void updateTitleFromTerminal(const QString& vtTitle);

signals:
    void titleChanged();
    void statusChanged();
    void activityChanged();
    void hostKeyVerificationNeeded(const QString& tabId,
                                   int status,
                                   const QString& host,
                                   int port,
                                   const QString& algorithm,
                                   const QString& fingerprintSha256,
                                   const QString& publicKeyBase64,
                                   const QString& expectedFingerprintSha256);

private:
    void beginSession();
    void handleSessionLost(ErrorCode code, const QString& message);
    void handleCleanDisconnect();
    void scheduleRetry();
    void retryTick();
    void resetRemoteModes();
    void feedNotice(const QString& text);
    void noteOutput();  // any thread

    BackendKind backend_ = BackendKind::Ssh;
    QString tab_id_;
    QString base_title_;
    QString title_;
    QString subtitle_;

    ssh::SshConnectConfig config_{};
    std::vector<model::KnownHostEntity> known_hosts_snapshot_;
    LocalShellKind local_shell_kind_ = LocalShellKind::PowerShell;

    terminal::TerminalScreen screen_;
    ssh::SshSession ssh_session_;
    ConPtySession conpty_session_;

    ssh::SshState state_ = ssh::SshState::Disconnected;
    QString status_text_;
    QString error_message_;

    std::atomic<std::uint64_t> session_gen_{0};

    // Auto-reconnect (GUI thread only).
    QTimer retry_timer_;
    int retry_attempt_ = 0;       // attempts used in the current outage, 0 = none
    int retry_remaining_sec_ = 0;
    bool ever_connected_ = false;  // current session reached Connected

    // Background-output indicator.
    std::atomic<bool> shown_{false};
    std::atomic<bool> activity_post_pending_{false};
    bool activity_ = false;
    std::mutex hk_mutex_;
    std::condition_variable hk_cv_;
    bool hk_waiting_ = false;
    bool hk_resolved_ = false;
    bool hk_accepted_ = false;
    bool hk_cancelled_ = false;
};

}  // namespace krysh::win
