#include "terminal/terminal_tab.hpp"

#include "krysh/ssh/known_hosts_verifier.hpp"

#include <QMetaObject>
#include <QSettings>
#include <QThread>
#include <array>
#include <sodium.h>

namespace krysh::win {
namespace {

QString state_display_text(ssh::SshState s) {
    switch (s) {
        case ssh::SshState::Disconnected: return QStringLiteral("已断开");
        case ssh::SshState::Connecting: return QStringLiteral("连接中...");
        case ssh::SshState::Handshaking: return QStringLiteral("SSH 握手中...");
        case ssh::SshState::VerifyingHostKey: return QStringLiteral("校验主机指纹...");
        case ssh::SshState::Authenticating: return QStringLiteral("身份认证中...");
        case ssh::SshState::Connected: return QStringLiteral("已连接");
        case ssh::SshState::Disconnecting: return QStringLiteral("断开中...");
        case ssh::SshState::Error: return QStringLiteral("连接异常");
    }
    return {};
}

constexpr std::array<int, 8> kRetryDelaysSec{2, 4, 8, 15, 30, 30, 30, 30};

bool auto_reconnect_enabled() {
    return QSettings(QStringLiteral("Krysh"), QStringLiteral("Krysh"))
        .value(QStringLiteral("terminal/autoReconnect"), true)
        .toBool();
}

/// Errors that mean "the link went away", as opposed to configuration / trust problems that a
/// retry can never fix (auth failure, rejected host key, bad arguments).
bool is_transient(ErrorCode code) {
    return code == ErrorCode::NetworkFailed || code == ErrorCode::SshChannelFailed ||
           code == ErrorCode::SshHandshakeFailed;
}

QString local_shell_subtitle(LocalShellKind kind) {
    switch (kind) {
        case LocalShellKind::PowerShell: return QStringLiteral("本地终端 · PowerShell (ConPTY)");
        case LocalShellKind::Cmd: return QStringLiteral("本地终端 · Command Prompt (ConPTY)");
        case LocalShellKind::Wsl: return QStringLiteral("本地终端 · WSL2 (ConPTY)");
    }
    return QStringLiteral("本地终端");
}

}  // namespace

TerminalTab::TerminalTab(QString tabId,
                         QString title,
                         ssh::SshConnectConfig config,
                         std::vector<model::KnownHostEntity> knownHostsSnapshot,
                         QObject* parent)
    : QObject(parent),
      backend_(BackendKind::Ssh),
      tab_id_(std::move(tabId)),
      base_title_(title),
      title_(std::move(title)),
      subtitle_(QString::fromStdString(config.username + "@" + config.host + ":" +
                                       std::to_string(config.port))),
      config_(std::move(config)),
      known_hosts_snapshot_(std::move(knownHostsSnapshot)),
      screen_(config_.initial_cols, config_.initial_rows, 10000),
      status_text_(QStringLiteral("准备连接")) {
    screen_.set_output_callback([this](std::span<const std::uint8_t> bytes) {
        sendBytes(bytes);
    });
    retry_timer_.setInterval(1000);
    connect(&retry_timer_, &QTimer::timeout, this, &TerminalTab::retryTick);
}

TerminalTab::TerminalTab(QString tabId,
                         QString title,
                         LocalShellKind shellKind,
                         QObject* parent)
    : QObject(parent),
      backend_(BackendKind::LocalConPty),
      tab_id_(std::move(tabId)),
      base_title_(title),
      title_(std::move(title)),
      subtitle_(local_shell_subtitle(shellKind)),
      local_shell_kind_(shellKind),
      screen_(80, 24, 10000),
      status_text_(QStringLiteral("启动中...")) {
    screen_.set_output_callback([this](std::span<const std::uint8_t> bytes) {
        sendBytes(bytes);
    });
}

TerminalTab::~TerminalTab() {
    disconnectSession();
    auto wipe_str = [](std::string& s) {
        if (!s.empty()) {
            sodium_memzero(s.data(), s.size());
            s.clear();
        }
    };
    wipe_str(config_.password);
    wipe_str(config_.private_key_pem);
    wipe_str(config_.passphrase);
    for (auto& hop : config_.jump_hosts) {
        wipe_str(hop.password);
        wipe_str(hop.private_key_pem);
        wipe_str(hop.passphrase);
    }
}

void TerminalTab::start() {
    // A start requested by the user begins a fresh outage budget.
    stopAutoReconnect();
    retry_attempt_ = 0;
    beginSession();
}

void TerminalTab::beginSession() {
    ever_connected_ = false;
    const std::uint64_t gen = session_gen_.fetch_add(1, std::memory_order_acq_rel) + 1;
    error_message_.clear();
    {
        std::lock_guard lock(hk_mutex_);
        hk_cancelled_ = false;
        hk_waiting_ = false;
        hk_resolved_ = false;
        hk_accepted_ = false;
    }

    if (backend_ == BackendKind::LocalConPty) {
        std::string err;
        const bool ok = conpty_session_.start(
            local_shell_kind_, screen_.cols(), screen_.rows(),
            [this](std::span<const std::uint8_t> bytes) {
                screen_.feed(bytes);
                noteOutput();
            },
            [this, gen](int exitCode) {
                QMetaObject::invokeMethod(
                    this,
                    [this, gen, exitCode]() {
                        if (gen != session_gen_.load(std::memory_order_acquire)) return;
                        state_ = ssh::SshState::Disconnected;
                        status_text_ = QStringLiteral("已退出 (code %1)").arg(exitCode);
                        emit statusChanged();
                    },
                    Qt::QueuedConnection);
            },
            &err);

        if (ok) {
            state_ = ssh::SshState::Connected;
            status_text_ = QStringLiteral("本地运行中");
        } else {
            state_ = ssh::SshState::Error;
            error_message_ = QString::fromStdString(err);
            status_text_ = QStringLiteral("启动失败");
        }
        emit statusChanged();
        return;
    }

    ssh::SshCallbacks cbs;
    cbs.on_state_changed = [this, gen](ssh::SshState next) {
        QMetaObject::invokeMethod(
            this,
            [this, gen, next]() {
                if (gen != session_gen_.load(std::memory_order_acquire)) return;
                if (next == ssh::SshState::Connected) {
                    if (retry_attempt_ > 0) {
                        feedNotice(QStringLiteral("\x1b[32m[已重新连接]\x1b[0m"));
                    }
                    ever_connected_ = true;
                    retry_attempt_ = 0;
                } else if (next == ssh::SshState::Disconnected && state_ != ssh::SshState::Error) {
                    handleCleanDisconnect();
                    return;
                } else if (next == ssh::SshState::Error) {
                    return;  // on_error follows with the reason
                }
                state_ = next;
                status_text_ = state_display_text(next);
                emit statusChanged();
            },
            Qt::QueuedConnection);
    };

    cbs.on_data = [this](std::span<const std::uint8_t> bytes) {
        screen_.feed(bytes);
        noteOutput();
    };

    cbs.on_error = [this, gen](const Error& err) {
        const QString msg = QString::fromStdString(err.message);
        const ErrorCode code = err.code;
        QMetaObject::invokeMethod(
            this,
            [this, gen, code, msg]() {
                if (gen != session_gen_.load(std::memory_order_acquire)) return;
                handleSessionLost(code, msg);
            },
            Qt::QueuedConnection);
    };

    cbs.on_verify_host_key = [this](const ssh::HostKeyInfo& info) -> bool {
        const auto check = ssh::verify_host_key(known_hosts_snapshot_, info);
        if (check.status == ssh::HostKeyStatus::Trusted) {
            return true;
        }

        std::unique_lock lock(hk_mutex_);
        if (hk_cancelled_) {
            return false;
        }
        hk_waiting_ = true;
        hk_resolved_ = false;
        hk_accepted_ = false;

        const QString host = QString::fromStdString(info.host);
        const int port = static_cast<int>(info.port);
        const QString alg = QString::fromStdString(info.algorithm);
        const QString fp = QString::fromStdString(info.fingerprint_sha256);
        const QString pk = QString::fromStdString(info.public_key_base64);
        const QString expFp = check.expected_fingerprint_sha256
                                  ? QString::fromStdString(*check.expected_fingerprint_sha256)
                                  : QString();
        const int statusInt = static_cast<int>(check.status);

        QMetaObject::invokeMethod(
            this,
            [this, statusInt, host, port, alg, fp, pk, expFp]() {
                emit hostKeyVerificationNeeded(tab_id_, statusInt, host, port, alg, fp, pk, expFp);
            },
            Qt::QueuedConnection);

        hk_cv_.wait(lock, [this]() { return hk_resolved_ || hk_cancelled_; });
        hk_waiting_ = false;
        const bool accepted = !hk_cancelled_ && hk_accepted_;

        if (accepted) {
            model::KnownHostEntity kh;
            kh.host_pattern = info.host;
            kh.port = info.port;
            kh.algorithm = info.algorithm;
            kh.fingerprint_sha256 = info.fingerprint_sha256;
            kh.public_key_base64 = info.public_key_base64;
            bool replaced = false;
            for (auto& existing : known_hosts_snapshot_) {
                if (existing.host_pattern == kh.host_pattern && existing.port == kh.port &&
                    existing.algorithm == kh.algorithm) {
                    existing = kh;
                    replaced = true;
                    break;
                }
            }
            if (!replaced) {
                known_hosts_snapshot_.push_back(std::move(kh));
            }
        }
        return accepted;
    };

    auto res = ssh_session_.connect(config_, std::move(cbs));
    if (!res) {
        handleSessionLost(res.error().code, QString::fromStdString(res.error().message));
    }
}

void TerminalTab::handleSessionLost(ErrorCode code, const QString& message) {
    const bool was_connected = ever_connected_;
    ever_connected_ = false;
    error_message_ = message;
    state_ = ssh::SshState::Error;
    status_text_ = was_connected ? QStringLiteral("连接中断") : QStringLiteral("连接失败");
    if (was_connected) {
        resetRemoteModes();
        feedNotice(QStringLiteral("\x1b[33m[连接中断：%1]\x1b[0m").arg(message));
    }

    const bool eligible = backend_ == BackendKind::Ssh && is_transient(code) &&
                          (was_connected || retry_attempt_ > 0) &&
                          retry_attempt_ < static_cast<int>(kRetryDelaysSec.size()) &&
                          auto_reconnect_enabled();
    if (eligible) {
        scheduleRetry();
        return;
    }
    if (retry_attempt_ > 0) {
        status_text_ = QStringLiteral("自动重连失败");
        feedNotice(QStringLiteral("\x1b[90m[自动重连已停止，按 Enter 重试]\x1b[0m"));
    } else if (was_connected) {
        feedNotice(QStringLiteral("\x1b[90m[按 Enter 重新连接]\x1b[0m"));
    }
    emit statusChanged();
}

void TerminalTab::handleCleanDisconnect() {
    // Remote side closed the shell (`exit`, logout): not an outage, never auto-retry.
    const bool was_connected = ever_connected_;
    ever_connected_ = false;
    state_ = ssh::SshState::Disconnected;
    status_text_ = state_display_text(state_);
    if (was_connected) {
        resetRemoteModes();
        feedNotice(QStringLiteral("\x1b[90m[会话已结束，按 Enter 重新连接]\x1b[0m"));
    }
    emit statusChanged();
}

void TerminalTab::scheduleRetry() {
    retry_remaining_sec_ = kRetryDelaysSec[static_cast<std::size_t>(retry_attempt_)];
    ++retry_attempt_;
    feedNotice(QStringLiteral("\x1b[90m[%1 秒后自动重连（第 %2/%3 次），按 Enter 立即重连]\x1b[0m")
                   .arg(retry_remaining_sec_)
                   .arg(retry_attempt_)
                   .arg(kRetryDelaysSec.size()));
    status_text_ = QStringLiteral("%1 秒后重连").arg(retry_remaining_sec_);
    retry_timer_.start();
    emit statusChanged();
}

void TerminalTab::retryTick() {
    if (--retry_remaining_sec_ > 0) {
        status_text_ = QStringLiteral("%1 秒后重连").arg(retry_remaining_sec_);
        emit statusChanged();
        return;
    }
    retry_timer_.stop();
    disconnectSession();
    beginSession();
}

void TerminalTab::noteOutput() {
    // Hot path: one atomic load while on screen, at most one queued call per burst otherwise.
    if (shown_.load(std::memory_order_relaxed) ||
        activity_post_pending_.exchange(true, std::memory_order_acq_rel)) {
        return;
    }
    QMetaObject::invokeMethod(
        this,
        [this]() {
            activity_post_pending_.store(false, std::memory_order_release);
            if (!shown_.load(std::memory_order_relaxed) && !activity_) {
                activity_ = true;
                emit activityChanged();
            }
        },
        Qt::QueuedConnection);
}

void TerminalTab::setShown(bool shown) {
    shown_.store(shown, std::memory_order_relaxed);
    if (shown && activity_) {
        activity_ = false;
        emit activityChanged();
    }
}

void TerminalTab::stopAutoReconnect() {
    if (retry_timer_.isActive()) {
        retry_timer_.stop();
        emit statusChanged();
    }
}

void TerminalTab::resetRemoteModes() {
    // The remote app (vim, htop, tmux) died mid-flight: leave the alternate screen and drop
    // mouse / bracketed-paste / cursor-key modes so the next shell starts from a sane state.
    static constexpr char kReset[] =
        "\x1b[?1049l\x1b[?1000l\x1b[?1002l\x1b[?1003l\x1b[?1006l\x1b[?2004l\x1b[!p\x1b[0m\x1b[?25h";
    screen_.feed(std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(kReset),
                                               sizeof(kReset) - 1));
}

void TerminalTab::feedNotice(const QString& text) {
    const QByteArray bytes = (QStringLiteral("\r\n") + text + QStringLiteral("\r\n")).toUtf8();
    screen_.feed(std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(bytes.constData()),
                                               static_cast<std::size_t>(bytes.size())));
}

void TerminalTab::reconnect() {
    disconnectSession();
    resetRemoteModes();
    start();
}

void TerminalTab::cancelHostKeyPrompt() {
    std::lock_guard lock(hk_mutex_);
    hk_cancelled_ = true;
    hk_accepted_ = false;
    hk_resolved_ = true;
    hk_cv_.notify_all();
}

void TerminalTab::disconnectSession() {
    session_gen_.fetch_add(1, std::memory_order_acq_rel);
    cancelHostKeyPrompt();
    if (backend_ == BackendKind::LocalConPty) {
        conpty_session_.stop();
    } else {
        ssh_session_.disconnect();
    }
}

void TerminalTab::sendBytes(std::span<const std::uint8_t> bytes) {
    // Enter on a dead SSH tab reconnects (skips any countdown). Only for keyboard input on the
    // GUI thread; terminal replies generated while feeding come from worker threads.
    if (backend_ == BackendKind::Ssh && bytes.size() == 1 && bytes[0] == '\r' &&
        (state_ == ssh::SshState::Disconnected || state_ == ssh::SshState::Error) &&
        QThread::currentThread() == thread()) {
        reconnect();
        return;
    }
    if (backend_ == BackendKind::LocalConPty) {
        conpty_session_.write(bytes);
    } else {
        ssh_session_.write(bytes);
    }
}

void TerminalTab::resizeTerminal(int cols, int rows) {
    config_.initial_cols = std::max(1, cols);
    config_.initial_rows = std::max(1, rows);
    screen_.resize(cols, rows);
    if (backend_ == BackendKind::LocalConPty) {
        conpty_session_.resize(cols, rows);
    } else {
        ssh_session_.resize(cols, rows);
    }
}

void TerminalTab::resolveHostKeyVerification(bool accept) {
    std::lock_guard lock(hk_mutex_);
    if (!hk_waiting_ && hk_resolved_) {
        return;
    }
    hk_accepted_ = accept;
    hk_resolved_ = true;
    hk_cv_.notify_all();
}

void TerminalTab::updateTitleFromTerminal(const QString& vtTitle) {
    const QString next = vtTitle.trimmed().isEmpty() ? base_title_ : vtTitle.trimmed();
    if (title_ != next) {
        title_ = next;
        emit titleChanged();
    }
}

}  // namespace krysh::win
