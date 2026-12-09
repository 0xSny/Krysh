#pragma once

#include "controller/vault_controller.hpp"
#include "krysh/ssh/ssh_exec.hpp"

#include <QObject>
#include <QString>
#include <QStringList>
#include <QVariantList>
#include <QVariantMap>
#include <atomic>
#include <condition_variable>
#include <memory>
#include <mutex>
#include <thread>
#include <vector>

namespace krysh::win {

class RemoteOpsController final : public QObject {
    Q_OBJECT
    Q_PROPERTY(bool deploying READ deploying NOTIFY deployStateChanged)
    Q_PROPERTY(QString deployStatus READ deployStatus NOTIFY deployStateChanged)
    Q_PROPERTY(bool deploySuccess READ deploySuccess NOTIFY deployStateChanged)
    Q_PROPERTY(QString deployError READ deployError NOTIFY deployStateChanged)

    Q_PROPERTY(bool scriptRunning READ scriptRunning NOTIFY scriptStateChanged)
    Q_PROPERTY(QVariantList scriptResults READ scriptResults NOTIFY scriptResultsChanged)
    Q_PROPERTY(QString currentScriptTitle READ currentScriptTitle NOTIFY scriptStateChanged)

public:
    explicit RemoteOpsController(VaultController* vault, QObject* parent = nullptr);
    ~RemoteOpsController() override;

    [[nodiscard]] bool deploying() const noexcept { return deploying_; }
    [[nodiscard]] QString deployStatus() const { return deploy_status_; }
    [[nodiscard]] bool deploySuccess() const noexcept { return deploy_success_; }
    [[nodiscard]] QString deployError() const { return deploy_error_; }

    [[nodiscard]] bool scriptRunning() const noexcept { return script_running_; }
    [[nodiscard]] QVariantList scriptResults() const { return script_results_; }
    [[nodiscard]] QString currentScriptTitle() const { return current_script_title_; }

    Q_INVOKABLE QVariantMap previewSshKeyPublic(const QString& keyId) const;
    Q_INVOKABLE void deployKeyToHost(const QString& keyId,
                                     const QString& hostId,
                                     const QString& overridePassword,
                                     bool switchHostToPublicKey);
    Q_INVOKABLE void deployKeyDirect(const QString& keyId,
                                     const QString& host,
                                     int port,
                                     const QString& username,
                                     const QString& authMethod,
                                     const QString& password,
                                     const QString& authKeyId);
    Q_INVOKABLE void cancelDeploy();

    Q_INVOKABLE void runScriptOnHosts(const QString& scriptId, const QStringList& hostIds);
    Q_INVOKABLE void cancelScriptRun();
    Q_INVOKABLE void clearScriptResults();
    Q_INVOKABLE QString scriptResultOutput(const QString& hostId) const;

    Q_INVOKABLE void resolveHostKeyVerification(quint64 requestId, bool accept, bool saveToVault);
    Q_INVOKABLE void cancelAll();

signals:
    void deployStateChanged();
    void deployFinished(bool ok, const QString& message);
    void scriptStateChanged();
    void scriptResultsChanged();
    void scriptOutputUpdated(const QString& hostId);
    void errorOccurred(const QString& message);
    void hostKeyVerificationNeeded(quint64 requestId,
                                   int status,
                                   const QString& host,
                                   int port,
                                   const QString& algorithm,
                                   const QString& fingerprintSha256,
                                   const QString& publicKeyBase64,
                                   const QString& expectedFingerprintSha256);
    void hostKeyVerificationCancelled(quint64 requestId);

private:
    enum class HkOwner { None, Deploy, Script };

    struct SharedKnownHosts {
        std::mutex mutex;
        std::vector<model::KnownHostEntity> items;
    };

    bool verifyHostKeyInteractive(const ssh::HostKeyInfo& info,
                                  const std::shared_ptr<SharedKnownHosts>& knownHosts,
                                  const std::atomic<bool>& cancelFlag,
                                  HkOwner owner);
    void startDeployWorker(ssh::SshConnectConfig cfg,
                           std::string publicKeyLine,
                           QString keyId,
                           QString hostId,
                           bool switchHostToPublicKey);

    VaultController* vault_ = nullptr;

    bool deploying_ = false;
    QString deploy_status_;
    bool deploy_success_ = false;
    QString deploy_error_;
    std::atomic<bool> deploy_cancel_{false};
    std::thread deploy_thread_;

    bool script_running_ = false;
    QVariantList script_results_;
    QString current_script_title_;
    std::atomic<bool> script_cancel_{false};
    std::thread script_thread_;

    std::atomic<bool> shutting_down_{false};
    std::atomic<quint64> next_hk_req_id_{1};
    std::mutex hk_prompt_mutex_;
    std::mutex hk_mutex_;
    std::condition_variable hk_cv_;
    bool hk_waiting_ = false;
    bool hk_resolved_ = false;
    bool hk_accepted_ = false;
    bool hk_save_ = false;
    quint64 active_hk_req_id_ = 0;
    HkOwner hk_owner_ = HkOwner::None;
    ssh::HostKeyInfo hk_pending_;
    std::shared_ptr<SharedKnownHosts> active_hk_known_hosts_;
};

}  // namespace krysh::win
