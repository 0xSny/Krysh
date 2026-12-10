#pragma once

#include "controller/vault_controller.hpp"
#include "terminal/terminal_tab.hpp"

#include <QList>
#include <QObject>
#include <QString>
#include <QVariantList>
#include <atomic>
#include <memory>
#include <span>
#include <string_view>
#include <thread>
#include <vector>

namespace krysh::win {

class SessionManager final : public QObject {
    Q_OBJECT
    Q_PROPERTY(QVariantList tabs READ tabs NOTIFY tabsChanged)
    Q_PROPERTY(int activeTabIndex READ activeTabIndex WRITE setActiveTabIndex NOTIFY activeTabChanged)
    Q_PROPERTY(QObject* activeTab READ activeTab NOTIFY activeTabChanged)
    Q_PROPERTY(int secondaryTabIndex READ secondaryTabIndex WRITE setSecondaryTabIndex NOTIFY splitChanged)
    Q_PROPERTY(QObject* secondaryTab READ secondaryTab NOTIFY splitChanged)
    Q_PROPERTY(QString splitMode READ splitMode WRITE setSplitMode NOTIFY splitChanged)
    Q_PROPERTY(int focusedPane READ focusedPane WRITE setFocusedPane NOTIFY focusedPaneChanged)
    Q_PROPERTY(bool broadcastInput READ broadcastInput WRITE setBroadcastInput NOTIFY broadcastChanged)
    Q_PROPERTY(QString themeId READ themeId WRITE setThemeId NOTIFY themeChanged)
    Q_PROPERTY(int fontSize READ fontSize WRITE setFontSize NOTIFY fontSizeChanged)
    Q_PROPERTY(bool autoReconnect READ autoReconnect WRITE setAutoReconnect NOTIFY autoReconnectChanged)

public:
    explicit SessionManager(VaultController* vault, QObject* parent = nullptr);
    ~SessionManager() override;

    [[nodiscard]] QVariantList tabs() const;
    [[nodiscard]] int activeTabIndex() const noexcept { return active_index_; }
    void setActiveTabIndex(int index);
    [[nodiscard]] QObject* activeTab() const;

    [[nodiscard]] int secondaryTabIndex() const noexcept { return secondary_index_; }
    void setSecondaryTabIndex(int index);
    [[nodiscard]] QObject* secondaryTab() const;

    [[nodiscard]] QString splitMode() const { return split_mode_; }
    void setSplitMode(const QString& mode);

    [[nodiscard]] int focusedPane() const noexcept { return focused_pane_; }
    void setFocusedPane(int pane);

    [[nodiscard]] bool broadcastInput() const noexcept { return broadcast_input_; }
    void setBroadcastInput(bool enabled);
    Q_INVOKABLE void toggleBroadcastInput() { setBroadcastInput(!broadcast_input_); }

    [[nodiscard]] QString themeId() const { return theme_id_; }
    void setThemeId(const QString& id);

    [[nodiscard]] int fontSize() const noexcept { return font_size_; }
    void setFontSize(int size);
    [[nodiscard]] bool autoReconnect() const noexcept { return auto_reconnect_; }
    void setAutoReconnect(bool on);

    void dispatchInput(TerminalTab* sourceTab, std::span<const std::uint8_t> bytes);
    void dispatchPaste(TerminalTab* sourceTab, std::string_view utf8Text);

    Q_INVOKABLE bool connectHost(const QString& hostId, const QString& overridePassword = {});
    Q_INVOKABLE bool quickConnect(const QString& host,
                                  int port,
                                  const QString& username,
                                  const QString& authMethod,
                                  const QString& password,
                                  const QString& sshKeyId);
    Q_INVOKABLE void openLocalShell(const QString& shellType);
    Q_INVOKABLE bool sendSnippetToActiveTab(const QString& command, bool appendNewline = true);
    Q_INVOKABLE bool sendScriptToActiveTab(const QString& content);
    Q_INVOKABLE void closeTab(int index);
    Q_INVOKABLE void closeAllTabs();
    Q_INVOKABLE void reconnectTab(int index);

    Q_INVOKABLE void resolveHostKeyVerification(const QString& tabId,
                                                  bool accept,
                                                  bool saveToVault);

signals:
    void tabsChanged();
    void activeTabChanged();
    void splitChanged();
    void focusedPaneChanged();
    void broadcastChanged();
    void themeChanged();
    void fontSizeChanged();
    void autoReconnectChanged();
    void errorOccurred(const QString& message);
    void hostKeyVerificationRequested(const QString& tabId,
                                      int status,
                                      const QString& host,
                                      int port,
                                      const QString& algorithm,
                                      const QString& fingerprintSha256,
                                      const QString& publicKeyBase64,
                                      const QString& expectedFingerprintSha256);

private:
    struct PendingHostKey {
        QString tabId;
        QString host;
        int port = 22;
        QString algorithm;
        QString fingerprintSha256;
        QString publicKeyBase64;
    };

    /// A reaper thread only tears sessions down (slow: remote timeouts). The tabs themselves are
    /// QObjects owned by the GUI thread and are deleted there, in pruneFinishedReapers().
    struct ReaperEntry {
        std::thread thread;
        std::shared_ptr<std::atomic<bool>> done;
        std::vector<TerminalTab*> tabs;
    };
    void spawnReaper(std::vector<TerminalTab*> tabs);

    void launchTab(const QString& title, ssh::SshConnectConfig config);
    void pruneFinishedReapers();
    void syncTabVisibility();
    [[nodiscard]] std::vector<model::KnownHostEntity> snapshotKnownHosts() const;

    VaultController* vault_ = nullptr;
    QList<TerminalTab*> tabs_;
    std::vector<ReaperEntry> reaper_threads_;
    int active_index_ = -1;
    int secondary_index_ = -1;
    QString split_mode_ = QStringLiteral("none");  // "none" | "horizontal" | "vertical"
    int focused_pane_ = 0;
    bool broadcast_input_ = false;
    QString theme_id_ = QStringLiteral("liquid_glass_light");
    int font_size_ = 10;
    bool auto_reconnect_ = true;
    QList<PendingHostKey> pending_verifications_;
};

}  // namespace krysh::win
