#pragma once

#include "krysh/model/entities.hpp"
#include "krysh/ssh/ssh_session.hpp"
#include "krysh/terminal/terminal_screen.hpp"
#include "platform/conpty_session.hpp"

#include <QObject>
#include <QString>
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

    [[nodiscard]] terminal::TerminalScreen* screen() noexcept { return &screen_; }

    void start();
    void reconnect();
    void disconnectSession();
    void sendBytes(std::span<const std::uint8_t> bytes);
    void resizeTerminal(int cols, int rows);

    void resolveHostKeyVerification(bool accept);
    void cancelHostKeyPrompt();
    void updateTitleFromTerminal(const QString& vtTitle);

signals:
    void titleChanged();
    void statusChanged();
    void hostKeyVerificationNeeded(const QString& tabId,
                                   int status,
                                   const QString& host,
                                   int port,
                                   const QString& algorithm,
                                   const QString& fingerprintSha256,
                                   const QString& publicKeyBase64,
                                   const QString& expectedFingerprintSha256);

private:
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
    std::mutex hk_mutex_;
    std::condition_variable hk_cv_;
    bool hk_waiting_ = false;
    bool hk_resolved_ = false;
    bool hk_accepted_ = false;
    bool hk_cancelled_ = false;
};

}  // namespace krysh::win
