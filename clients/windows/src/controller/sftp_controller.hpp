#pragma once

#include "controller/vault_controller.hpp"
#include "krysh/ssh/sftp_client.hpp"

#include <QObject>
#include <QString>
#include <QVariantList>
#include <atomic>
#include <condition_variable>
#include <deque>
#include <functional>
#include <memory>
#include <mutex>
#include <thread>

namespace krysh::win {

class SftpController final : public QObject {
    Q_OBJECT
    Q_PROPERTY(bool connected READ connected NOTIFY stateChanged)
    Q_PROPERTY(bool busy READ busy NOTIFY stateChanged)
    Q_PROPERTY(QString statusText READ statusText NOTIFY stateChanged)
    Q_PROPERTY(QString currentHostLabel READ currentHostLabel NOTIFY stateChanged)
    Q_PROPERTY(QString localPath READ localPath NOTIFY localChanged)
    Q_PROPERTY(QString remotePath READ remotePath NOTIFY remoteChanged)
    Q_PROPERTY(QVariantList localEntries READ localEntries NOTIFY localChanged)
    Q_PROPERTY(QVariantList remoteEntries READ remoteEntries NOTIFY remoteChanged)
    Q_PROPERTY(double transferProgress READ transferProgress NOTIFY progressChanged)
    Q_PROPERTY(QString transferText READ transferText NOTIFY progressChanged)

public:
    explicit SftpController(VaultController* vault, QObject* parent = nullptr);
    ~SftpController() override;

    [[nodiscard]] bool connected() const noexcept { return connected_; }
    [[nodiscard]] bool busy() const noexcept { return busy_; }
    [[nodiscard]] QString statusText() const { return status_text_; }
    [[nodiscard]] QString currentHostLabel() const { return current_host_label_; }
    [[nodiscard]] QString localPath() const { return local_path_; }
    [[nodiscard]] QString remotePath() const { return remote_path_; }
    [[nodiscard]] QVariantList localEntries() const { return local_entries_; }
    [[nodiscard]] QVariantList remoteEntries() const { return remote_entries_; }
    [[nodiscard]] double transferProgress() const noexcept { return transfer_progress_; }
    [[nodiscard]] QString transferText() const { return transfer_text_; }

    Q_INVOKABLE void setLocalPath(const QString& path);
    Q_INVOKABLE void localGoUp();
    Q_INVOKABLE void refreshLocal();

    Q_INVOKABLE void connectHost(const QString& hostId);
    Q_INVOKABLE void disconnect();
    Q_INVOKABLE void setRemotePath(const QString& path);
    Q_INVOKABLE void remoteGoUp();
    Q_INVOKABLE void refreshRemote();

    Q_INVOKABLE void uploadLocalFile(const QString& localFullPath, const QString& fileName);
    Q_INVOKABLE void downloadRemoteFile(const QString& remoteFullPath, const QString& fileName);
    Q_INVOKABLE void makeRemoteDir(const QString& dirName);
    Q_INVOKABLE void deleteRemoteEntry(const QString& remoteFullPath, bool isDir);

    Q_INVOKABLE void resolveHostKeyVerification(bool accept, bool saveToVault);

signals:
    void stateChanged();
    void localChanged();
    void remoteChanged();
    void progressChanged();
    void errorOccurred(const QString& message);
    void hostKeyVerificationNeeded(int status,
                                   const QString& host,
                                   int port,
                                   const QString& algorithm,
                                   const QString& fingerprintSha256,
                                   const QString& publicKeyBase64,
                                   const QString& expectedFingerprintSha256);

private:
    void enqueueTask(std::function<void()> task);
    void workerLoop();
    void setBusy(bool b, const QString& status = {});
    void postProgress(double ratio, const QString& text);

    VaultController* vault_ = nullptr;
    ssh::SftpClient client_;

    bool connected_ = false;
    bool busy_ = false;
    QString status_text_ = QStringLiteral("未连接");
    QString current_host_label_;

    QString local_path_;
    QString remote_path_ = QStringLiteral("/");
    QVariantList local_entries_;
    QVariantList remote_entries_;

    double transfer_progress_ = 0.0;
    QString transfer_text_;

    std::atomic<bool> stop_worker_{false};
    std::shared_ptr<std::atomic<bool>> active_cancel_;
    std::mutex queue_mutex_;
    std::condition_variable queue_cv_;
    std::deque<std::function<void()>> task_queue_;
    std::thread worker_thread_;

    std::mutex hk_mutex_;
    std::condition_variable hk_cv_;
    bool hk_waiting_ = false;
    bool hk_resolved_ = false;
    bool hk_accepted_ = false;
    bool hk_cancelled_ = false;
    QString pending_hk_host_;
    int pending_hk_port_ = 22;
    QString pending_hk_alg_;
    QString pending_hk_fp_;
    QString pending_hk_pk_;
};

}  // namespace krysh::win
