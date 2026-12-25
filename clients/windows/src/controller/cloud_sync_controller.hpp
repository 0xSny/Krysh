#pragma once

#include "controller/vault_controller.hpp"

#include <QList>
#include <QNetworkAccessManager>
#include <QNetworkReply>
#include <QObject>
#include <QPointer>
#include <QString>
#include <QTimer>
#include <cstdint>
#include <functional>

namespace krysh::win {

class CloudSyncController final : public QObject {
    Q_OBJECT
    Q_PROPERTY(QString serverUrl READ serverUrl WRITE setServerUrl NOTIFY configChanged)
    Q_PROPERTY(QString username READ username WRITE setUsername NOTIFY configChanged)
    Q_PROPERTY(bool loggedIn READ loggedIn NOTIFY stateChanged)
    Q_PROPERTY(bool syncing READ syncing NOTIFY stateChanged)
    Q_PROPERTY(QString statusText READ statusText NOTIFY stateChanged)
    Q_PROPERTY(QString lastError READ lastError NOTIFY stateChanged)
    /// The cloud header was re-keyed under a new master password on another device; this device
    /// must adopt it (adoptRemotePassword) before it can log in or sync again.
    Q_PROPERTY(bool remotePasswordChanged READ remotePasswordChanged NOTIFY stateChanged)
    /// The unlocked vault has authenticated with the configured cloud account before, so a master
    /// password change must also be applied on the server.
    Q_PROPERTY(bool cloudLinked READ cloudLinked NOTIFY configChanged)

public:
    explicit CloudSyncController(VaultController* vault, QObject* parent = nullptr);
    ~CloudSyncController() override;

    [[nodiscard]] QString serverUrl() const { return server_url_; }
    void setServerUrl(const QString& url);

    [[nodiscard]] QString username() const { return username_; }
    void setUsername(const QString& user);

    [[nodiscard]] bool loggedIn() const noexcept { return !token_.isEmpty(); }
    [[nodiscard]] bool syncing() const noexcept { return syncing_; }
    [[nodiscard]] QString statusText() const { return status_text_; }
    [[nodiscard]] QString lastError() const { return last_error_; }
    [[nodiscard]] bool remotePasswordChanged() const noexcept { return remote_password_changed_; }
    [[nodiscard]] bool cloudLinked() const;

    Q_INVOKABLE void registerAndLogin(const QString& serverUrl, const QString& username);
    Q_INVOKABLE void login(const QString& serverUrl, const QString& username);
    Q_INVOKABLE void restoreFromCloud(const QString& serverUrl,
                                        const QString& username,
                                        const QString& masterPassword,
                                        bool rememberWithDpapi);
    Q_INVOKABLE void logout();
    Q_INVOKABLE void disconnectAccount();
    Q_INVOKABLE void syncNow();

    /// Changes the master password. When the vault is linked to a cloud account the server is
    /// updated first (authenticated with the current password) and the local vault only after
    /// it accepted; otherwise only the local vault changes. Reports via passwordChangeFinished.
    Q_INVOKABLE void changeMasterPassword(const QString& currentPassword, const QString& newPassword);
    /// Adopts a master password changed on another device: logs in with `newPassword`, checks
    /// the cloud header unwraps this vault's key, then stores it locally and resumes syncing.
    Q_INVOKABLE void adoptRemotePassword(const QString& serverUrl,
                                         const QString& username,
                                         const QString& newPassword);

signals:
    void configChanged();
    void stateChanged();
    void syncCompleted(const QString& summary);
    void passwordChangeFinished(bool ok, const QString& message);

private:
    void trackReply(QNetworkReply* reply);
    void abortInflightReplies();
    void handleUnauthorized();
    void finishSyncCycle(const QString& summary);
    void failSync(const QString& status, const QString& error);
    void onVaultStateChanged();
    void scheduleAutoSync();
    void triggerAutoSyncNow();
    void scheduleAutoLoginRetry();
    void markLinked();
    /// The cloud account this vault is linked to (see cloudLinked); false if none.
    bool linkedAccount(QString* url, QString* user) const;
    void markRemotePasswordChanged();
    void probeRemotePasswordChange(std::uint64_t gen);
    void finishPasswordChange(bool ok, const QString& message);

    using HeaderHandler = std::function<void(const QString& token, const QByteArray& headerJson)>;
    /// prelogin -> derive auth hash from `masterPassword` -> login -> GET vault header; calls
    /// `onHeader` on success, reports errors through failSync. `expectedVaultId`, when set,
    /// must match the vault the account's prelogin points at.
    void passwordLoginFetchHeader(const QString& masterPassword,
                                  const QString& expectedVaultId,
                                  HeaderHandler onHeader);

    void authenticate(bool isRegister, const QString& url, const QString& user);
    void uploadHeaderThenSync();
    void pullFromServer(bool pushAfter = true);
    void pushDirtyToServer();
    void startSseStream();
    void stopSseStream();
    void saveConfig();
    void loadConfig();

    VaultController* vault_ = nullptr;
    QNetworkAccessManager nam_;
    QList<QPointer<QNetworkReply>> inflight_replies_;
    QPointer<QNetworkReply> sse_reply_;
    QByteArray sse_buffer_;
    QTimer sse_reconnect_timer_;
    int sse_backoff_ms_ = 2000;
    QTimer auto_sync_debounce_timer_;
    QTimer auto_login_retry_timer_;
    int auto_login_backoff_ms_ = 5000;
    QTimer periodic_sync_timer_;
    bool reauth_attempted_ = false;

    std::uint64_t auth_gen_ = 0;
    bool pending_resync_ = false;
    int conflict_retry_count_ = 0;

    QString server_url_ = QStringLiteral("http://127.0.0.1:8080");
    QString username_;
    QString token_;
    QString device_id_;
    QString last_pulled_cursor_;
    bool syncing_ = false;
    bool remote_password_changed_ = false;
    bool changing_password_ = false;
    QString status_text_ = QStringLiteral("未连接云端");
    QString last_error_;
};

}  // namespace krysh::win
