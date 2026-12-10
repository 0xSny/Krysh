#include "terminal/session_manager.hpp"

#include "krysh/core/uuid.hpp"

#include <QMetaObject>
#include <QSettings>
#include <QVariantMap>
#include <algorithm>
#include <unordered_set>

namespace krysh::win {

SessionManager::SessionManager(VaultController* vault, QObject* parent)
    : QObject(parent), vault_(vault) {
    QSettings settings(QStringLiteral("Krysh"), QStringLiteral("Krysh"));
    theme_id_ = settings.value(QStringLiteral("terminal/themeId"),
                               QStringLiteral("liquid_glass_light")).toString();
    font_size_ = std::clamp(settings.value(QStringLiteral("terminal/fontSize"), 10).toInt(), 8, 28);
    auto_reconnect_ = settings.value(QStringLiteral("terminal/autoReconnect"), true).toBool();
    connect(this, &SessionManager::activeTabChanged, this, &SessionManager::syncTabVisibility);
    connect(this, &SessionManager::splitChanged, this, &SessionManager::syncTabVisibility);
    connect(this, &SessionManager::tabsChanged, this, &SessionManager::syncTabVisibility);
}

void SessionManager::syncTabVisibility() {
    const QObject* primary = activeTab();
    const QObject* secondary = secondaryTab();
    for (TerminalTab* tab : tabs_) {
        tab->setShown(tab == primary || tab == secondary);
    }
}

void SessionManager::setAutoReconnect(bool on) {
    if (auto_reconnect_ == on) return;
    auto_reconnect_ = on;
    QSettings(QStringLiteral("Krysh"), QStringLiteral("Krysh"))
        .setValue(QStringLiteral("terminal/autoReconnect"), on);
    if (!on) {
        for (TerminalTab* tab : tabs_) tab->stopAutoReconnect();
    }
    emit autoReconnectChanged();
}

SessionManager::~SessionManager() {
    closeAllTabs();
    for (auto& r : reaper_threads_) {
        if (r.thread.joinable()) {
            r.thread.join();
        }
        for (TerminalTab* tab : r.tabs) {
            delete tab;
        }
    }
    reaper_threads_.clear();
}

void SessionManager::pruneFinishedReapers() {
    for (auto it = reaper_threads_.begin(); it != reaper_threads_.end();) {
        if (it->done && it->done->load(std::memory_order_acquire)) {
            if (it->thread.joinable()) {
                it->thread.join();
            }
            // Sessions are fully stopped (worker threads joined), so no new events can be
            // queued for these tabs; deleting on the GUI thread drops any still pending.
            for (TerminalTab* tab : it->tabs) {
                delete tab;
            }
            it = reaper_threads_.erase(it);
        } else {
            ++it;
        }
    }
}

void SessionManager::spawnReaper(std::vector<TerminalTab*> tabs) {
    auto done = std::make_shared<std::atomic<bool>>(false);
    std::thread worker([this, tabs, done]() {
        for (TerminalTab* tab : tabs) {
            tab->disconnectSession();
        }
        done->store(true, std::memory_order_release);
        QMetaObject::invokeMethod(this, [this]() { pruneFinishedReapers(); }, Qt::QueuedConnection);
    });
    reaper_threads_.push_back(ReaperEntry{std::move(worker), std::move(done), std::move(tabs)});
}

QVariantList SessionManager::tabs() const {
    QVariantList list;
    for (int i = 0; i < tabs_.size(); ++i) {
        TerminalTab* tab = tabs_[i];
        QVariantMap m;
        m.insert(QStringLiteral("index"), i);
        m.insert(QStringLiteral("tabId"), tab->tabId());
        m.insert(QStringLiteral("title"), tab->title());
        m.insert(QStringLiteral("subtitle"), tab->subtitle());
        m.insert(QStringLiteral("statusText"), tab->statusText());
        m.insert(QStringLiteral("connected"), tab->connected());
        m.insert(QStringLiteral("hasError"), tab->hasError());
        list.append(m);
    }
    return list;
}

void SessionManager::setActiveTabIndex(int index) {
    if (tabs_.isEmpty()) {
        if (active_index_ != -1) {
            active_index_ = -1;
            emit activeTabChanged();
        }
        return;
    }
    const int clamped = std::clamp(index, 0, static_cast<int>(tabs_.size()) - 1);
    if (active_index_ != clamped) {
        active_index_ = clamped;
        emit activeTabChanged();
    }
}

QObject* SessionManager::activeTab() const {
    if (active_index_ < 0 || active_index_ >= tabs_.size()) {
        return nullptr;
    }
    return tabs_[active_index_];
}

void SessionManager::setSecondaryTabIndex(int index) {
    if (tabs_.isEmpty()) {
        if (secondary_index_ != -1) {
            secondary_index_ = -1;
            emit splitChanged();
        }
        return;
    }
    const int clamped = std::clamp(index, 0, static_cast<int>(tabs_.size()) - 1);
    if (secondary_index_ != clamped) {
        secondary_index_ = clamped;
        emit splitChanged();
    }
}

QObject* SessionManager::secondaryTab() const {
    if (split_mode_ == QLatin1String("none")) {
        return nullptr;
    }
    if (secondary_index_ >= 0 && secondary_index_ < tabs_.size()) {
        return tabs_[secondary_index_];
    }
    if (tabs_.size() >= 2) {
        const int fallback = (active_index_ == 0) ? 1 : 0;
        return tabs_[fallback];
    }
    return activeTab();
}

void SessionManager::setSplitMode(const QString& mode) {
    QString normalized = mode;
    if (normalized != QLatin1String("horizontal") && normalized != QLatin1String("vertical")) {
        normalized = QStringLiteral("none");
    }
    if (split_mode_ != normalized) {
        split_mode_ = normalized;
        if (split_mode_ != QLatin1String("none") && secondary_index_ < 0 && !tabs_.isEmpty()) {
            secondary_index_ = (tabs_.size() >= 2 && active_index_ == 0) ? 1 : 0;
        }
        if (split_mode_ == QLatin1String("none")) {
            focused_pane_ = 0;
            emit focusedPaneChanged();
        }
        emit splitChanged();
    }
}

void SessionManager::setFocusedPane(int pane) {
    const int clamped = (pane == 1 && split_mode_ != QLatin1String("none")) ? 1 : 0;
    if (focused_pane_ != clamped) {
        focused_pane_ = clamped;
        emit focusedPaneChanged();
    }
}

void SessionManager::setBroadcastInput(bool enabled) {
    if (broadcast_input_ != enabled) {
        broadcast_input_ = enabled;
        emit broadcastChanged();
    }
}

void SessionManager::setThemeId(const QString& id) {
    if (theme_id_ != id) {
        theme_id_ = id;
        QSettings(QStringLiteral("Krysh"), QStringLiteral("Krysh"))
            .setValue(QStringLiteral("terminal/themeId"), theme_id_);
        emit themeChanged();
    }
}

void SessionManager::setFontSize(int size) {
    const int clamped = std::clamp(size, 8, 28);
    if (font_size_ != clamped) {
        font_size_ = clamped;
        QSettings(QStringLiteral("Krysh"), QStringLiteral("Krysh"))
            .setValue(QStringLiteral("terminal/fontSize"), font_size_);
        emit fontSizeChanged();
    }
}

void SessionManager::dispatchInput(TerminalTab* sourceTab, std::span<const std::uint8_t> bytes) {
    if (bytes.empty()) {
        return;
    }
    if (broadcast_input_) {
        for (TerminalTab* tab : tabs_) {
            if (tab && tab->connected()) {
                tab->sendBytes(bytes);
            }
        }
        return;
    }
    if (sourceTab) {
        sourceTab->sendBytes(bytes);
    }
}

void SessionManager::dispatchPaste(TerminalTab* sourceTab, std::string_view utf8Text) {
    if (utf8Text.empty()) {
        return;
    }
    if (broadcast_input_) {
        for (TerminalTab* tab : tabs_) {
            if (tab && tab->connected() && tab->screen()) {
                const auto bytes = tab->screen()->encode_paste(utf8Text);
                tab->sendBytes(bytes);
            }
        }
        return;
    }
    if (sourceTab && sourceTab->screen()) {
        const auto bytes = sourceTab->screen()->encode_paste(utf8Text);
        sourceTab->sendBytes(bytes);
    }
}

std::vector<model::KnownHostEntity> SessionManager::snapshotKnownHosts() const {
    std::vector<model::KnownHostEntity> out;
    if (!vault_ || !vault_->store()) {
        return out;
    }
    auto res = vault_->store()->list_known_hosts(false);
    if (res) {
        out.reserve(res->size());
        for (const auto& item : *res) {
            out.push_back(item.data);
        }
    }
    return out;
}

bool SessionManager::connectHost(const QString& hostId, const QString& overridePassword) {
    if (!vault_ || !vault_->store()) {
        emit errorOccurred(QStringLiteral("请先解锁加密库"));
        return false;
    }
    auto host_res = vault_->store()->get_host(hostId.toStdString());
    if (!host_res) {
        emit errorOccurred(QString::fromStdString(host_res.error().message));
        return false;
    }
    const auto& h = host_res->data;

    auto populate_auth = [&](const model::HostEntity& ent, auto& target_cfg,
                             const QString& pw_override) -> bool {
        target_cfg.host = ent.hostname;
        target_cfg.port = ent.port;
        target_cfg.username = ent.username;
        target_cfg.auth_method = ent.auth_method;
        if (ent.auth_method == model::AuthMethod::Password) {
            if (!pw_override.isEmpty()) {
                target_cfg.password = pw_override.toStdString();
            } else if (ent.password.has_value()) {
                target_cfg.password = *ent.password;
            }
            return true;
        }
        if (ent.auth_method == model::AuthMethod::PublicKey) {
            if (!ent.ssh_key_id.has_value()) {
                emit errorOccurred(QStringLiteral("主机 %1 未绑定 SSH 私钥")
                                       .arg(QString::fromStdString(ent.label)));
                return false;
            }
            auto key_res = vault_->store()->get_ssh_key(*ent.ssh_key_id);
            if (!key_res) {
                emit errorOccurred(QStringLiteral("找不到主机 %1 关联的 SSH 私钥")
                                       .arg(QString::fromStdString(ent.label)));
                return false;
            }
            target_cfg.private_key_pem = key_res->data.private_key_pem;
            if (key_res->data.passphrase.has_value()) {
                target_cfg.passphrase = *key_res->data.passphrase;
            }
            return true;
        }
        return false;
    };

    ssh::SshConnectConfig cfg;
    if (!populate_auth(h, cfg, overridePassword)) {
        return false;
    }
    if (h.startup_command.has_value()) {
        cfg.startup_command = *h.startup_command;
    }

    // Resolve Jump Host chain outer -> inner with cycle detection
    std::unordered_set<std::string> visited;
    visited.insert(host_res->meta.id);
    std::optional<std::string> next_jump = h.jump_host_id;
    while (next_jump && !next_jump->empty()) {
        if (!visited.insert(*next_jump).second) {
            emit errorOccurred(QStringLiteral("检测到跳板机循环引用，无法连接"));
            return false;
        }
        auto jh_res = vault_->store()->get_host(*next_jump);
        if (!jh_res) {
            emit errorOccurred(QStringLiteral("找不到跳板机配置"));
            return false;
        }
        ssh::SshHopConfig hop;
        if (!populate_auth(jh_res->data, hop, {})) {
            return false;
        }
        cfg.jump_hosts.push_back(std::move(hop));
        next_jump = jh_res->data.jump_host_id;
    }
    std::reverse(cfg.jump_hosts.begin(), cfg.jump_hosts.end());

    launchTab(QString::fromStdString(h.label), std::move(cfg));
    vault_->markHostUsed(hostId);
    return true;
}

bool SessionManager::quickConnect(const QString& host,
                                  int port,
                                  const QString& username,
                                  const QString& authMethod,
                                  const QString& password,
                                  const QString& sshKeyId) {
    if (host.trimmed().isEmpty() || username.trimmed().isEmpty()) {
        emit errorOccurred(QStringLiteral("主机地址和用户名不能为空"));
        return false;
    }
    if (port < 1 || port > 65535) {
        emit errorOccurred(QStringLiteral("端口号必须在 1 到 65535 之间"));
        return false;
    }

    ssh::SshConnectConfig cfg;
    cfg.host = host.trimmed().toStdString();
    cfg.port = static_cast<std::uint16_t>(port);
    cfg.username = username.trimmed().toStdString();

    if (authMethod == QStringLiteral("public_key")) {
        if (!vault_ || !vault_->store() || sshKeyId.trimmed().isEmpty()) {
            emit errorOccurred(QStringLiteral("请选择一个私钥"));
            return false;
        }
        auto key_res = vault_->store()->get_ssh_key(sshKeyId.toStdString());
        if (!key_res) {
            emit errorOccurred(QStringLiteral("找不到指定的 SSH 私钥"));
            return false;
        }
        cfg.auth_method = model::AuthMethod::PublicKey;
        cfg.private_key_pem = key_res->data.private_key_pem;
        if (key_res->data.passphrase.has_value()) {
            cfg.passphrase = *key_res->data.passphrase;
        }
    } else {
        cfg.auth_method = model::AuthMethod::Password;
        cfg.password = password.toStdString();
    }

    launchTab(host.trimmed(), std::move(cfg));
    return true;
}

void SessionManager::launchTab(const QString& title, ssh::SshConnectConfig config) {
    const QString tabId = QString::fromStdString(krysh::generate_uuid_v7());
    auto* tab = new TerminalTab(tabId, title, std::move(config), snapshotKnownHosts(), this);

    connect(tab, &TerminalTab::titleChanged, this, &SessionManager::tabsChanged);
    connect(tab, &TerminalTab::statusChanged, this, &SessionManager::tabsChanged);
    connect(tab, &TerminalTab::hostKeyVerificationNeeded, this,
            [this](const QString& tid, int status, const QString& host, int port,
                   const QString& algorithm, const QString& fp, const QString& pk,
                   const QString& expFp) {
                pending_verifications_.append(PendingHostKey{tid, host, port, algorithm, fp, pk});
                emit hostKeyVerificationRequested(tid, status, host, port, algorithm, fp, pk, expFp);
            });

    tabs_.append(tab);
    if (focused_pane_ == 1 && split_mode_ != QLatin1String("none")) {
        secondary_index_ = static_cast<int>(tabs_.size()) - 1;
        emit tabsChanged();
        emit splitChanged();
    } else {
        active_index_ = static_cast<int>(tabs_.size()) - 1;
        emit tabsChanged();
        emit activeTabChanged();
    }
    tab->start();
}

void SessionManager::openLocalShell(const QString& shellType) {
    LocalShellKind kind = LocalShellKind::PowerShell;
    QString title = QStringLiteral("PowerShell");
    if (shellType == QStringLiteral("cmd")) {
        kind = LocalShellKind::Cmd;
        title = QStringLiteral("CMD");
    } else if (shellType == QStringLiteral("wsl")) {
        kind = LocalShellKind::Wsl;
        title = QStringLiteral("WSL2");
    }

    const QString tabId = QString::fromStdString(krysh::generate_uuid_v7());
    auto* tab = new TerminalTab(tabId, title, kind, this);
    connect(tab, &TerminalTab::titleChanged, this, &SessionManager::tabsChanged);
    connect(tab, &TerminalTab::statusChanged, this, &SessionManager::tabsChanged);

    tabs_.append(tab);
    if (focused_pane_ == 1 && split_mode_ != QLatin1String("none")) {
        secondary_index_ = static_cast<int>(tabs_.size()) - 1;
        emit tabsChanged();
        emit splitChanged();
    } else {
        active_index_ = static_cast<int>(tabs_.size()) - 1;
        emit tabsChanged();
        emit activeTabChanged();
    }
    tab->start();
}

bool SessionManager::sendSnippetToActiveTab(const QString& command, bool appendNewline) {
    if (tabs_.isEmpty()) {
        emit errorOccurred(QStringLiteral("请先打开一个终端标签页再执行片段"));
        return false;
    }
    QString payload = command;
    if (appendNewline && !payload.endsWith(QLatin1Char('\n')) &&
        !payload.endsWith(QLatin1Char('\r'))) {
        payload.append(QLatin1Char('\r'));
    }
    const QByteArray u8 = payload.toUtf8();
    const std::span<const std::uint8_t> bytes(
        reinterpret_cast<const std::uint8_t*>(u8.constData()),
        static_cast<std::size_t>(u8.size()));

    auto* target = qobject_cast<TerminalTab*>(focused_pane_ == 1 ? secondaryTab() : activeTab());
    dispatchInput(target, bytes);
    return true;
}

bool SessionManager::sendScriptToActiveTab(const QString& content) {
    if (tabs_.isEmpty()) {
        emit errorOccurred(QStringLiteral("请先打开一个终端标签页再发送脚本"));
        return false;
    }
    QString normalized = content;
    normalized.replace(QStringLiteral("\r\n"), QStringLiteral("\r"));
    normalized.replace(QLatin1Char('\n'), QLatin1Char('\r'));
    return sendSnippetToActiveTab(normalized, true);
}

void SessionManager::closeTab(int index) {
    if (index < 0 || index >= tabs_.size()) {
        return;
    }
    pruneFinishedReapers();
    TerminalTab* tab = tabs_.takeAt(index);
    for (qsizetype i = pending_verifications_.size() - 1; i >= 0; --i) {
        if (pending_verifications_[i].tabId == tab->tabId()) {
            pending_verifications_.removeAt(i);
        }
    }
    tab->disconnect(this);
    tab->stopAutoReconnect();
    tab->cancelHostKeyPrompt();
    tab->setParent(nullptr);

    if (tabs_.isEmpty()) {
        active_index_ = -1;
        secondary_index_ = -1;
        split_mode_ = QStringLiteral("none");
        focused_pane_ = 0;
    } else {
        if (index < active_index_) {
            --active_index_;
        } else if (index == active_index_ && active_index_ >= tabs_.size()) {
            active_index_ = static_cast<int>(tabs_.size()) - 1;
        }
        if (index < secondary_index_) {
            --secondary_index_;
        } else if (index == secondary_index_ && secondary_index_ >= tabs_.size()) {
            secondary_index_ = static_cast<int>(tabs_.size()) - 1;
        }
    }
    emit tabsChanged();
    emit activeTabChanged();
    emit splitChanged();
    emit focusedPaneChanged();

    spawnReaper({tab});
}

void SessionManager::closeAllTabs() {
    QVector<TerminalTab*> doomed;
    doomed.swap(tabs_);
    pending_verifications_.clear();
    active_index_ = -1;
    secondary_index_ = -1;
    split_mode_ = QStringLiteral("none");
    focused_pane_ = 0;
    emit tabsChanged();
    emit activeTabChanged();
    emit splitChanged();
    emit focusedPaneChanged();

    if (doomed.isEmpty()) {
        return;
    }
    // Tear sessions down off the UI thread so locking the vault / quitting never freezes the
    // window while remote hosts time out. The destructor joins every reaper.
    pruneFinishedReapers();
    for (TerminalTab* tab : doomed) {
        tab->disconnect(this);
        tab->stopAutoReconnect();
        tab->cancelHostKeyPrompt();
        tab->setParent(nullptr);
    }
    spawnReaper(std::vector<TerminalTab*>(doomed.begin(), doomed.end()));
}

void SessionManager::reconnectTab(int index) {
    if (index < 0 || index >= tabs_.size()) {
        return;
    }
    tabs_[index]->reconnect();
}

void SessionManager::resolveHostKeyVerification(const QString& tabId,
                                                bool accept,
                                                bool saveToVault) {
    for (qsizetype i = 0; i < pending_verifications_.size(); ++i) {
        if (pending_verifications_[i].tabId == tabId) {
            const PendingHostKey item = pending_verifications_.takeAt(i);
            if (accept && saveToVault && vault_) {
                vault_->trustHostKey(item.host, item.port, item.algorithm, item.fingerprintSha256,
                                     item.publicKeyBase64);
            }
            break;
        }
    }
    for (TerminalTab* tab : tabs_) {
        if (tab->tabId() == tabId) {
            tab->resolveHostKeyVerification(accept);
            break;
        }
    }
}

}  // namespace krysh::win
