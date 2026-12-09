#include "controller/port_forward_controller.hpp"

#include "krysh/ssh/known_hosts_verifier.hpp"

#include <QMetaObject>
#include <sodium.h>
#include <unordered_set>

namespace krysh::win {
namespace {

QString format_traffic(std::uint64_t bytes) {
    if (bytes < 1024ULL) return QStringLiteral("%1 B").arg(bytes);
    if (bytes < 1024ULL * 1024ULL) return QStringLiteral("%1 KB").arg(bytes / 1024.0, 0, 'f', 1);
    return QStringLiteral("%1 MB").arg(bytes / (1024.0 * 1024.0), 0, 'f', 2);
}

}  // namespace

PortForwardController::PortForwardController(VaultController* vault, QObject* parent)
    : QObject(parent), vault_(vault) {
    stats_timer_.setInterval(500);
    connect(&stats_timer_, &QTimer::timeout, this, &PortForwardController::refreshStats);
}

PortForwardController::~PortForwardController() {
    {
        std::lock_guard lock(hk_mutex_);
        shutting_down_ = true;
        hk_accepted_ = false;
        hk_resolved_ = true;
        hk_cv_.notify_all();
    }
    stopAll();
    for (auto& entry : reaper_threads_) {
        if (entry.thread.joinable()) {
            entry.thread.join();
        }
    }
    reaper_threads_.clear();
}

void PortForwardController::pruneFinishedReapers() {
    for (auto it = reaper_threads_.begin(); it != reaper_threads_.end();) {
        if (it->done && it->done->load(std::memory_order_acquire)) {
            if (it->thread.joinable()) {
                it->thread.join();
            }
            it = reaper_threads_.erase(it);
        } else {
            ++it;
        }
    }
}

void PortForwardController::startForward(const QString& pfId) {
    if (!vault_ || !vault_->store()) {
        emit errorOccurred(QStringLiteral("请先解锁加密库"));
        return;
    }
    if (active_.contains(pfId)) {
        return;
    }
    if (stopping_ids_.contains(pfId)) {
        emit errorOccurred(QStringLiteral("该隧道正在关闭释放端口，请稍候再启动"));
        return;
    }

    auto list_res = vault_->store()->list_port_forwards(false);
    if (!list_res) {
        emit errorOccurred(QString::fromStdString(list_res.error().message));
        return;
    }

    std::optional<model::PortForwardEntity> pf_opt;
    for (const auto& item : *list_res) {
        if (item.meta.id == pfId.toStdString()) {
            pf_opt = item.data;
            break;
        }
    }
    if (!pf_opt) {
        emit errorOccurred(QStringLiteral("找不到该端口转发规则"));
        return;
    }
    if (!pf_opt->host_id.has_value() || pf_opt->host_id->empty()) {
        emit errorOccurred(QStringLiteral("请先为该规则绑定一个 SSH 主机"));
        return;
    }

    auto host_res = vault_->store()->get_host(*pf_opt->host_id);
    if (!host_res) {
        emit errorOccurred(QStringLiteral("找不到规则关联的 SSH 主机"));
        return;
    }

    auto fill_auth = [&](const model::HostEntity& h, ssh::SshConnectConfig& out) -> bool {
        out.host = h.hostname;
        out.port = h.port;
        out.username = h.username;
        out.auth_method = h.auth_method;
        if (h.auth_method == model::AuthMethod::Password) {
            if (h.password) out.password = *h.password;
            return true;
        }
        if (h.auth_method == model::AuthMethod::PublicKey) {
            if (!h.ssh_key_id) {
                emit errorOccurred(QStringLiteral("主机 %1 未绑定私钥").arg(QString::fromStdString(h.label)));
                return false;
            }
            auto k = vault_->store()->get_ssh_key(*h.ssh_key_id);
            if (!k) {
                emit errorOccurred(QStringLiteral("找不到主机 %1 关联的私钥").arg(QString::fromStdString(h.label)));
                return false;
            }
            out.private_key_pem = k->data.private_key_pem;
            if (k->data.passphrase) out.passphrase = *k->data.passphrase;
            return true;
        }
        return false;
    };

    ssh::PortForwardConfig pf_cfg;
    pf_cfg.direction = pf_opt->direction;
    pf_cfg.bind_address = pf_opt->bind_address;
    pf_cfg.bind_port = pf_opt->bind_port;
    pf_cfg.target_host = pf_opt->target_host;
    pf_cfg.target_port = pf_opt->target_port;
    if (!fill_auth(host_res->data, pf_cfg.ssh_config)) {
        return;
    }

    // Collect jump hosts outer -> inner with cycle check
    std::vector<ssh::SshConnectConfig> jump_chain;
    std::unordered_set<std::string> visited;
    visited.insert(host_res->meta.id);
    std::optional<std::string> next_jump = host_res->data.jump_host_id;
    while (next_jump && !next_jump->empty()) {
        if (!visited.insert(*next_jump).second) {
            emit errorOccurred(QStringLiteral("检测到跳板机循环引用"));
            return;
        }
        auto jh = vault_->store()->get_host(*next_jump);
        if (!jh) {
            emit errorOccurred(QStringLiteral("找不到跳板机配置"));
            return;
        }
        ssh::SshConnectConfig jcfg;
        if (!fill_auth(jh->data, jcfg)) {
            return;
        }
        jump_chain.push_back(std::move(jcfg));
        next_jump = jh->data.jump_host_id;
    }
    std::reverse(jump_chain.begin(), jump_chain.end());

    std::vector<model::KnownHostEntity> kh_snapshot;
    if (auto kh_res = vault_->store()->list_known_hosts(false); kh_res) {
        for (const auto& item : *kh_res) {
            kh_snapshot.push_back(item.data);
        }
    }

    auto entry = std::make_unique<ActiveTunnel>();
    entry->tunnel = std::make_unique<ssh::PortForwardTunnel>();
    ActiveTunnel* raw_entry = entry.get();
    active_.emplace(pfId, std::move(entry));

    QVariantMap starting;
    starting.insert(QStringLiteral("running"), false);
    starting.insert(QStringLiteral("starting"), true);
    starting.insert(QStringLiteral("connections"), 0);
    starting.insert(QStringLiteral("tx"), QStringLiteral("0 B"));
    starting.insert(QStringLiteral("rx"), QStringLiteral("0 B"));
    runtime_states_.insert(pfId, starting);
    emit runtimeStatesChanged();

    auto cancelled = raw_entry->cancelled;
    raw_entry->start_thread = std::thread(
        [this, pfId, raw_entry, cancelled, pf_cfg = std::move(pf_cfg),
         jump_chain = std::move(jump_chain), kh_snapshot = std::move(kh_snapshot)]() mutable {
            auto verify_cb = [this, pfId, cancelled, &kh_snapshot](const ssh::HostKeyInfo& info) -> bool {
                if (cancelled->load(std::memory_order_acquire)) {
                    return false;
                }
                const auto check = ssh::verify_host_key(kh_snapshot, info);
                if (check.status == ssh::HostKeyStatus::Trusted) {
                    return true;
                }
                std::lock_guard prompt_lock(hk_prompt_mutex_);
                if (cancelled->load(std::memory_order_acquire)) {
                    return false;
                }
                std::unique_lock lock(hk_mutex_);
                if (shutting_down_ || cancelled->load(std::memory_order_acquire)) {
                    return false;
                }
                const quint64 reqId = next_hk_req_id_.fetch_add(1, std::memory_order_relaxed);
                hk_waiting_ = true;
                hk_resolved_ = false;
                hk_accepted_ = false;
                pending_hk_req_id_ = reqId;
                pending_hk_pf_id_ = pfId;
                const QString hkHost = QString::fromStdString(info.host);
                const int hkPort = static_cast<int>(info.port);
                const QString hkAlg = QString::fromStdString(info.algorithm);
                const QString hkFp = QString::fromStdString(info.fingerprint_sha256);
                const QString hkPk = QString::fromStdString(info.public_key_base64);
                pending_hk_host_ = hkHost;
                pending_hk_port_ = hkPort;
                pending_hk_alg_ = hkAlg;
                pending_hk_fp_ = hkFp;
                pending_hk_pk_ = hkPk;
                const QString expFp =
                    check.expected_fingerprint_sha256
                        ? QString::fromStdString(*check.expected_fingerprint_sha256)
                        : QString();
                const int statusInt = static_cast<int>(check.status);

                QMetaObject::invokeMethod(
                    this,
                    [this, reqId, statusInt, hkHost, hkPort, hkAlg, hkFp, hkPk, expFp]() {
                        emit hostKeyVerificationNeeded(reqId, statusInt, hkHost, hkPort, hkAlg,
                                                       hkFp, hkPk, expFp);
                    },
                    Qt::QueuedConnection);

                hk_cv_.wait(lock, [this, &cancelled]() {
                    return hk_resolved_ || shutting_down_ ||
                           cancelled->load(std::memory_order_acquire);
                });
                hk_waiting_ = false;
                if (pending_hk_req_id_ == reqId) {
                    pending_hk_req_id_ = 0;
                }
                if (pending_hk_pf_id_ == pfId) {
                    pending_hk_pf_id_.clear();
                }
                return !shutting_down_ && !cancelled->load(std::memory_order_acquire) && hk_accepted_;
            };

            auto wipe_cfg = [](ssh::SshConnectConfig& c) {
                if (!c.password.empty()) {
                    sodium_memzero(c.password.data(), c.password.size());
                    c.password.clear();
                }
                if (!c.private_key_pem.empty()) {
                    sodium_memzero(c.private_key_pem.data(), c.private_key_pem.size());
                    c.private_key_pem.clear();
                }
                if (!c.passphrase.empty()) {
                    sodium_memzero(c.passphrase.data(), c.passphrase.size());
                    c.passphrase.clear();
                }
            };

            auto make_err_cb = [this, pfId, raw_entry]() {
                return [this, pfId, raw_entry](const Error& err) {
                    const QString msg = QString::fromStdString(err.message);
                    QMetaObject::invokeMethod(
                        this,
                        [this, pfId, raw_entry, msg]() {
                            auto it = active_.find(pfId);
                            if (it != active_.end() && it->second.get() == raw_entry) {
                                stopForward(pfId);
                                emit errorOccurred(msg);
                            }
                        },
                        Qt::QueuedConnection);
                };
            };

            std::string prev_host;
            std::uint16_t prev_port = 0;
            for (std::size_t i = 0; i < jump_chain.size(); ++i) {
                if (cancelled->load(std::memory_order_acquire) || shutting_down_) {
                    for (std::size_t k = i; k < jump_chain.size(); ++k) {
                        wipe_cfg(jump_chain[k]);
                    }
                    wipe_cfg(pf_cfg.ssh_config);
                    return;
                }
                ssh::PortForwardConfig jpf;
                jpf.ssh_config = std::move(jump_chain[i]);
                jpf.ssh_config.connect_host_override = prev_host;
                jpf.ssh_config.connect_port_override = prev_port;
                jpf.direction = model::PortForwardDirection::Local;
                jpf.bind_address = "127.0.0.1";
                jpf.bind_port = 0;
                jpf.target_host = (i + 1 < jump_chain.size()) ? jump_chain[i + 1].host
                                                              : pf_cfg.ssh_config.host;
                jpf.target_port = (i + 1 < jump_chain.size()) ? jump_chain[i + 1].port
                                                              : pf_cfg.ssh_config.port;

                auto jt = std::make_unique<ssh::PortForwardTunnel>();
                auto jres = jt->start(std::move(jpf), verify_cb, make_err_cb());
                if (!jres) {
                    wipe_cfg(pf_cfg.ssh_config);
                    for (std::size_t k = i + 1; k < jump_chain.size(); ++k) {
                        wipe_cfg(jump_chain[k]);
                    }
                    const QString err = QString::fromStdString(jres.error().message);
                    QMetaObject::invokeMethod(
                        this,
                        [this, pfId, raw_entry, err]() {
                            auto it = active_.find(pfId);
                            if (it != active_.end() && it->second.get() == raw_entry) {
                                stopForward(pfId);
                                emit errorOccurred(err);
                            }
                        },
                        Qt::QueuedConnection);
                    return;
                }
                prev_host = "127.0.0.1";
                prev_port = *jres;
                raw_entry->jump_tunnels.push_back(std::move(jt));
            }

            if (cancelled->load(std::memory_order_acquire) || shutting_down_) {
                wipe_cfg(pf_cfg.ssh_config);
                return;
            }

            if (!prev_host.empty()) {
                pf_cfg.ssh_config.connect_host_override = prev_host;
                pf_cfg.ssh_config.connect_port_override = prev_port;
            }

            auto res = raw_entry->tunnel->start(std::move(pf_cfg), verify_cb, make_err_cb());
            if (!res) {
                const QString err = QString::fromStdString(res.error().message);
                QMetaObject::invokeMethod(
                    this,
                    [this, pfId, raw_entry, err]() {
                        auto it = active_.find(pfId);
                        if (it != active_.end() && it->second.get() == raw_entry) {
                            stopForward(pfId);
                            emit errorOccurred(err);
                        }
                    },
                    Qt::QueuedConnection);
                return;
            }
            raw_entry->starting.store(false, std::memory_order_release);

            QMetaObject::invokeMethod(
                this,
                [this]() {
                    if (!stats_timer_.isActive()) {
                        stats_timer_.start();
                    }
                    refreshStats();
                },
                Qt::QueuedConnection);
        });
}

void PortForwardController::stopForward(const QString& pfId) {
    pruneFinishedReapers();
    auto it = active_.find(pfId);
    if (it != active_.end()) {
        std::unique_ptr<ActiveTunnel> doomed = std::move(it->second);
        active_.erase(it);
        if (doomed->cancelled) {
            doomed->cancelled->store(true, std::memory_order_release);
        }
        quint64 cancelledReqId = 0;
        {
            std::lock_guard lock(hk_mutex_);
            if (hk_waiting_ && pending_hk_pf_id_ == pfId) {
                cancelledReqId = pending_hk_req_id_;
                hk_cv_.notify_all();
            }
        }
        if (cancelledReqId != 0) {
            emit hostKeyVerificationCancelled(cancelledReqId);
        }
        stopping_ids_.insert(pfId);
        auto done = std::make_shared<std::atomic<bool>>(false);
        // Reclaim asynchronously so UI thread never blocks on start_thread.join()
        reaper_threads_.push_back(ReaperEntry{
            std::thread([this, pfId, doomed = std::move(doomed), done]() mutable {
                if (doomed->start_thread.joinable()) {
                    doomed->start_thread.join();
                }
                if (doomed->tunnel) {
                    doomed->tunnel->stop();
                }
                while (!doomed->jump_tunnels.empty()) {
                    doomed->jump_tunnels.back()->stop();
                    doomed->jump_tunnels.pop_back();
                }
                done->store(true, std::memory_order_release);
                QMetaObject::invokeMethod(
                    this, [this, pfId]() { stopping_ids_.erase(pfId); }, Qt::QueuedConnection);
            }),
            done});
    }
    runtime_states_.remove(pfId);
    if (active_.empty()) {
        stats_timer_.stop();
    }
    emit runtimeStatesChanged();
}

void PortForwardController::stopAll() {
    pruneFinishedReapers();
    stats_timer_.stop();
    for (auto& [id, item] : active_) {
        if (item->cancelled) {
            item->cancelled->store(true, std::memory_order_release);
        }
    }
    {
        std::lock_guard lock(hk_mutex_);
        if (hk_waiting_) {
            hk_accepted_ = false;
            hk_resolved_ = true;
            hk_cv_.notify_all();
        }
    }
    for (auto& [id, item] : active_) {
        std::unique_ptr<ActiveTunnel> doomed = std::move(item);
        auto done = std::make_shared<std::atomic<bool>>(false);
        reaper_threads_.push_back(ReaperEntry{
            std::thread([doomed = std::move(doomed), done]() mutable {
                if (doomed->start_thread.joinable()) {
                    doomed->start_thread.join();
                }
                if (doomed->tunnel) {
                    doomed->tunnel->stop();
                }
                while (!doomed->jump_tunnels.empty()) {
                    doomed->jump_tunnels.back()->stop();
                    doomed->jump_tunnels.pop_back();
                }
                done->store(true, std::memory_order_release);
            }),
            done});
    }
    active_.clear();
    runtime_states_.clear();
    emit runtimeStatesChanged();
}

void PortForwardController::refreshStats() {
    if (active_.empty()) {
        stats_timer_.stop();
        return;
    }
    for (const auto& [id, item] : active_) {
        if (!item->tunnel) continue;
        const auto st = item->tunnel->stats();
        QVariantMap m;
        m.insert(QStringLiteral("running"), st.running);
        m.insert(QStringLiteral("starting"), item->starting.load(std::memory_order_acquire));
        m.insert(QStringLiteral("connections"), static_cast<int>(st.active_connections));
        m.insert(QStringLiteral("boundPort"), static_cast<int>(st.bound_port));
        m.insert(QStringLiteral("tx"), format_traffic(st.bytes_tx));
        m.insert(QStringLiteral("rx"), format_traffic(st.bytes_rx));
        runtime_states_.insert(id, m);
    }
    emit runtimeStatesChanged();
}

void PortForwardController::resolveHostKeyVerification(quint64 requestId,
                                                       bool accept,
                                                       bool saveToVault) {
    std::lock_guard lock(hk_mutex_);
    if (!hk_waiting_ || requestId != pending_hk_req_id_) {
        return;
    }
    if (accept && saveToVault && vault_) {
        vault_->trustHostKey(pending_hk_host_, pending_hk_port_, pending_hk_alg_,
                             pending_hk_fp_, pending_hk_pk_);
    }
    hk_accepted_ = accept;
    hk_resolved_ = true;
    hk_cv_.notify_all();
}

}  // namespace krysh::win
