#include "terminal/terminal_tab.hpp"

#include "krysh/ssh/known_hosts_verifier.hpp"

#include <QMetaObject>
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
            [this](std::span<const std::uint8_t> bytes) { screen_.feed(bytes); },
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
                state_ = next;
                status_text_ = state_display_text(next);
                emit statusChanged();
            },
            Qt::QueuedConnection);
    };

    cbs.on_data = [this](std::span<const std::uint8_t> bytes) {
        screen_.feed(bytes);
    };

    cbs.on_error = [this, gen](const Error& err) {
        const QString msg = QString::fromStdString(err.message);
        QMetaObject::invokeMethod(
            this,
            [this, gen, msg]() {
                if (gen != session_gen_.load(std::memory_order_acquire)) return;
                error_message_ = msg;
                state_ = ssh::SshState::Error;
                status_text_ = QStringLiteral("连接失败");
                emit statusChanged();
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
        state_ = ssh::SshState::Error;
        error_message_ = QString::fromStdString(res.error().message);
        status_text_ = QStringLiteral("连接失败");
        emit statusChanged();
    }
}

void TerminalTab::reconnect() {
    disconnectSession();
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
