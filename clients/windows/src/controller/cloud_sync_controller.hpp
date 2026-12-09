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

namespace krysh::win {

class CloudSyncController final : public QObject {
    Q_OBJECT
    Q_PROPERTY(QString serverUrl READ serverUrl WRITE setServerUrl NOTIFY configChanged)
    Q_PROPERTY(QString username READ username WRITE setUsername NOTIFY configChanged)
    Q_PROPERTY(bool loggedIn READ loggedIn NOTIFY stateChanged)
    Q_PROPERTY(bool syncing READ syncing NOTIFY stateChanged)
    Q_PROPERTY(QString statusText READ statusText NOTIFY stateChanged)
    Q_PROPERTY(QString lastError READ lastError NOTIFY stateChanged)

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

    Q_INVOKABLE void registerAndLogin(const QString& serverUrl, const QString& username);
    Q_INVOKABLE void login(const QString& serverUrl, const QString& username);
    Q_INVOKABLE void restoreFromCloud(const QString& serverUrl,
                                        const QString& username,
                                        const QString& masterPassword,
                                        bool rememberWithDpapi);
    Q_INVOKABLE void logout();
    Q_INVOKABLE void syncNow();

signals:
    void configChanged();
    void stateChanged();
    void syncCompleted(const QString& summary);

private:
    void trackReply(QNetworkReply* reply);
    void abortInflightReplies();
    void handleUnauthorized();
    void finishSyncCycle(const QString& summary);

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

    std::uint64_t auth_gen_ = 0;
    bool pending_resync_ = false;
    int conflict_retry_count_ = 0;

    QString server_url_ = QStringLiteral("http://127.0.0.1:8080");
    QString username_;
    QString token_;
    QString device_id_;
    QString last_pulled_cursor_;
    bool syncing_ = false;
    QString status_text_ = QStringLiteral("未连接云端");
    QString last_error_;
};

}  // namespace krysh::win
