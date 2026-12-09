#pragma once

#include "controller/vault_controller.hpp"
#include "krysh/ssh/port_forward.hpp"

#include <QObject>
#include <QString>
#include <QTimer>
#include <QVariantMap>
#include <atomic>
#include <condition_variable>
#include <memory>
#include <mutex>
#include <thread>
#include <unordered_map>
#include <unordered_set>

namespace krysh::win {

class PortForwardController final : public QObject {
    Q_OBJECT
    Q_PROPERTY(QVariantMap runtimeStates READ runtimeStates NOTIFY runtimeStatesChanged)

public:
    explicit PortForwardController(VaultController* vault, QObject* parent = nullptr);
    ~PortForwardController() override;

    [[nodiscard]] QVariantMap runtimeStates() const { return runtime_states_; }

    Q_INVOKABLE void startForward(const QString& pfId);
    Q_INVOKABLE void stopForward(const QString& pfId);
    Q_INVOKABLE void stopAll();

    Q_INVOKABLE void resolveHostKeyVerification(quint64 requestId, bool accept, bool saveToVault);

signals:
    void runtimeStatesChanged();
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
    struct ActiveTunnel {
        std::unique_ptr<ssh::PortForwardTunnel> tunnel;
        std::vector<std::unique_ptr<ssh::PortForwardTunnel>> jump_tunnels;
        std::shared_ptr<std::atomic<bool>> cancelled = std::make_shared<std::atomic<bool>>(false);
        std::atomic<bool> starting{true};
        std::thread start_thread;
    };

    struct ReaperEntry {
        std::thread thread;
        std::shared_ptr<std::atomic<bool>> done;
    };

    void pruneFinishedReapers();
    void refreshStats();

    VaultController* vault_ = nullptr;
    std::unordered_map<QString, std::unique_ptr<ActiveTunnel>> active_;
    std::unordered_set<QString> stopping_ids_;
    QVariantMap runtime_states_;
    QTimer stats_timer_;

    std::vector<ReaperEntry> reaper_threads_;
    std::atomic<quint64> next_hk_req_id_{1};
    std::mutex hk_prompt_mutex_;
    std::mutex hk_mutex_;
    std::condition_variable hk_cv_;
    bool hk_waiting_ = false;
    bool hk_resolved_ = false;
    bool hk_accepted_ = false;
    bool shutting_down_ = false;
    quint64 pending_hk_req_id_ = 0;
    QString pending_hk_pf_id_;
    QString pending_hk_host_;
    int pending_hk_port_ = 22;
    QString pending_hk_alg_;
    QString pending_hk_fp_;
    QString pending_hk_pk_;
};

}  // namespace krysh::win
