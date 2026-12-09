#include "controller/remote_ops_controller.hpp"

#include "krysh/ssh/known_hosts_verifier.hpp"
#include "krysh/ssh/ssh_key_utils.hpp"

#include <QMetaObject>
#include <QStringDecoder>
#include <algorithm>
#include <chrono>
#include <sodium.h>
#include <unordered_set>

namespace krysh::win {
namespace {

constexpr qsizetype kMaxUiLogChars = 256 * 1024;

void wipe_string_secret(std::string& s) {
    if (!s.empty()) {
        sodium_memzero(s.data(), s.size());
        s.clear();
    }
}

void wipe_ssh_config(ssh::SshConnectConfig& cfg) {
    wipe_string_secret(cfg.password);
    wipe_string_secret(cfg.private_key_pem);
    wipe_string_secret(cfg.passphrase);
    for (auto& hop : cfg.jump_hosts) {
        wipe_string_secret(hop.password);
        wipe_string_secret(hop.private_key_pem);
        wipe_string_secret(hop.passphrase);
    }
}

bool populate_host_auth(storage::VaultStore* store,
                        const model::HostEntity& ent,
                        auto& out,
                        const QString& overridePassword,
                        QString& errOut) {
    out.host = ent.hostname;
    out.port = ent.port;
    out.username = ent.username;
    out.auth_method = ent.auth_method;
    if (!overridePassword.isEmpty()) {
        out.auth_method = model::AuthMethod::Password;
        out.password = overridePassword.toStdString();
        return true;
    }
    if (ent.auth_method == model::AuthMethod::Password) {
        if (ent.password.has_value()) {
            out.password = *ent.password;
        }
        return true;
    }
    if (ent.auth_method == model::AuthMethod::PublicKey) {
        if (!ent.ssh_key_id.has_value()) {
            errOut = QStringLiteral("主机 %1 未绑定 SSH 私钥")
                         .arg(QString::fromStdString(ent.label));
            return false;
        }
        auto key_res = store->get_ssh_key(*ent.ssh_key_id);
        if (!key_res) {
            errOut = QStringLiteral("找不到主机 %1 关联的 SSH 私钥")
                         .arg(QString::fromStdString(ent.label));
            return false;
        }
        out.private_key_pem = key_res->data.private_key_pem;
        if (key_res->data.passphrase.has_value()) {
            out.passphrase = *key_res->data.passphrase;
        }
        return true;
    }
    errOut = QStringLiteral("暂不支持该主机的认证方式");
    return false;
}

bool build_connect_config(storage::VaultStore* store,
                          const QString& hostId,
                          const QString& overridePassword,
                          ssh::SshConnectConfig& outCfg,
                          QString& outLabel,
                          QString& errOut) {
    auto host_res = store->get_host(hostId.toStdString());
    if (!host_res) {
        errOut = QString::fromStdString(host_res.error().message);
        return false;
    }
    const auto& h = host_res->data;
    outLabel = QString::fromStdString(h.label);

    if (!populate_host_auth(store, h, outCfg, overridePassword, errOut)) {
        wipe_ssh_config(outCfg);
        return false;
    }

    std::unordered_set<std::string> visited;
    visited.insert(host_res->meta.id);
    std::optional<std::string> next_jump = h.jump_host_id;
    while (next_jump && !next_jump->empty()) {
        if (!visited.insert(*next_jump).second) {
            errOut = QStringLiteral("检测到跳板机循环引用");
            wipe_ssh_config(outCfg);
            return false;
        }
        auto jh_res = store->get_host(*next_jump);
        if (!jh_res) {
            errOut = QStringLiteral("找不到跳板机配置");
            wipe_ssh_config(outCfg);
            return false;
        }
        ssh::SshHopConfig hop;
        if (!populate_host_auth(store, jh_res->data, hop, {}, errOut)) {
            wipe_ssh_config(outCfg);
            return false;
        }
        outCfg.jump_hosts.push_back(std::move(hop));
        next_jump = jh_res->data.jump_host_id;
    }
    std::reverse(outCfg.jump_hosts.begin(), outCfg.jump_hosts.end());
    return true;
}

std::vector<model::KnownHostEntity> snapshot_known_hosts(storage::VaultStore* store) {
    std::vector<model::KnownHostEntity> out;
    if (!store) return out;
    if (auto kh_res = store->list_known_hosts(false); kh_res) {
        out.reserve(kh_res->size());
        for (const auto& item : *kh_res) {
            out.push_back(item.data);
        }
    }
    return out;
}

QString build_script_exec_command(const std::string& interpreter) {
    if (interpreter == "/bin/sh") {
        return QStringLiteral("sh -s");
    }
    if (interpreter == "/usr/bin/env python3" || interpreter == "python3") {
        return QStringLiteral("python3 -");
    }
    if (interpreter == "powershell") {
        return QStringLiteral("powershell -NoProfile -Command -");
    }
    if (interpreter == "auto") {
        return QStringLiteral(
            "sh -c 'tmp=$(mktemp) && trap \"rm -f \\\"$tmp\\\"\" EXIT HUP INT TERM && "
            "cat > \"$tmp\" && chmod 700 \"$tmp\" && "
            "(\"$tmp\" 2>/dev/null || { interp=$(head -n 1 \"$tmp\" | sed -n \"s/^#![[:space:]]*//p\"); "
            "if [ -n \"$interp\" ]; then $interp \"$tmp\"; else sh \"$tmp\"; fi; })'");
    }
    return QStringLiteral("bash -s");
}

}  // namespace

RemoteOpsController::RemoteOpsController(VaultController* vault, QObject* parent)
    : QObject(parent), vault_(vault) {}

RemoteOpsController::~RemoteOpsController() {
    shutting_down_.store(true, std::memory_order_release);
    cancelAll();
    if (deploy_thread_.joinable()) {
        deploy_thread_.join();
    }
    if (script_thread_.joinable()) {
        script_thread_.join();
    }
}

void RemoteOpsController::cancelAll() {
    deploy_cancel_.store(true, std::memory_order_release);
    script_cancel_.store(true, std::memory_order_release);
    quint64 cancelledReqId = 0;
    {
        std::lock_guard lock(hk_mutex_);
        if (hk_waiting_ && active_hk_req_id_ != 0) {
            cancelledReqId = active_hk_req_id_;
        }
        hk_cv_.notify_all();
    }
    if (cancelledReqId != 0) {
        emit hostKeyVerificationCancelled(cancelledReqId);
    }
}

void RemoteOpsController::cancelDeploy() {
    deploy_cancel_.store(true, std::memory_order_release);
    quint64 cancelledReqId = 0;
    {
        std::lock_guard lock(hk_mutex_);
        if (hk_waiting_ && hk_owner_ == HkOwner::Deploy && active_hk_req_id_ != 0) {
            cancelledReqId = active_hk_req_id_;
        }
        hk_cv_.notify_all();
    }
    if (cancelledReqId != 0) {
        QMetaObject::invokeMethod(
            this,
            [this, cancelledReqId]() { emit hostKeyVerificationCancelled(cancelledReqId); },
            Qt::QueuedConnection);
    }
}

void RemoteOpsController::cancelScriptRun() {
    script_cancel_.store(true, std::memory_order_release);
    quint64 cancelledReqId = 0;
    {
        std::lock_guard lock(hk_mutex_);
        if (hk_waiting_ && hk_owner_ == HkOwner::Script && active_hk_req_id_ != 0) {
            cancelledReqId = active_hk_req_id_;
        }
        hk_cv_.notify_all();
    }
    if (cancelledReqId != 0) {
        QMetaObject::invokeMethod(
            this,
            [this, cancelledReqId]() { emit hostKeyVerificationCancelled(cancelledReqId); },
            Qt::QueuedConnection);
    }
}

void RemoteOpsController::clearScriptResults() {
    if (script_running_) return;
    script_results_.clear();
    emit scriptResultsChanged();
}

QString RemoteOpsController::scriptResultOutput(const QString& hostId) const {
    for (const QVariant& item : script_results_) {
        const QVariantMap m = item.toMap();
        if (m.value(QStringLiteral("hostId")).toString() == hostId) {
            return m.value(QStringLiteral("output")).toString();
        }
    }
    return {};
}

bool RemoteOpsController::verifyHostKeyInteractive(
    const ssh::HostKeyInfo& info,
    const std::shared_ptr<SharedKnownHosts>& knownHosts,
    const std::atomic<bool>& cancelFlag,
    HkOwner owner) {
    if (shutting_down_.load(std::memory_order_acquire) ||
        cancelFlag.load(std::memory_order_acquire)) {
        return false;
    }

    {
        std::lock_guard kh_lock(knownHosts->mutex);
        const auto vr = ssh::verify_host_key(knownHosts->items, info);
        if (vr.status == ssh::HostKeyStatus::Trusted) {
            return true;
        }
    }

    std::lock_guard prompt_lock(hk_prompt_mutex_);
    if (shutting_down_.load(std::memory_order_acquire) ||
        cancelFlag.load(std::memory_order_acquire)) {
        return false;
    }

    ssh::HostKeyVerifyResult vr;
    {
        std::lock_guard kh_lock(knownHosts->mutex);
        vr = ssh::verify_host_key(knownHosts->items, info);
        if (vr.status == ssh::HostKeyStatus::Trusted) {
            return true;
        }
    }

    const quint64 reqId = next_hk_req_id_.fetch_add(1, std::memory_order_relaxed);
    {
        std::lock_guard lock(hk_mutex_);
        hk_waiting_ = true;
        hk_resolved_ = false;
        hk_accepted_ = false;
        hk_save_ = false;
        active_hk_req_id_ = reqId;
        hk_owner_ = owner;
        hk_pending_ = info;
        active_hk_known_hosts_ = knownHosts;
    }

    QMetaObject::invokeMethod(
        this,
        [this, reqId, vr, info]() {
            emit hostKeyVerificationNeeded(
                reqId, static_cast<int>(vr.status), QString::fromStdString(info.host),
                static_cast<int>(info.port), QString::fromStdString(info.algorithm),
                QString::fromStdString(info.fingerprint_sha256),
                QString::fromStdString(info.public_key_base64),
                vr.expected_fingerprint_sha256
                    ? QString::fromStdString(*vr.expected_fingerprint_sha256)
                    : QString());
        },
        Qt::QueuedConnection);

    std::unique_lock lock(hk_mutex_);
    hk_cv_.wait(lock, [this, &cancelFlag]() {
        return hk_resolved_ || shutting_down_.load(std::memory_order_acquire) ||
               cancelFlag.load(std::memory_order_acquire);
    });
    const bool accepted = !shutting_down_.load(std::memory_order_acquire) &&
                          !cancelFlag.load(std::memory_order_acquire) && hk_accepted_;
    hk_waiting_ = false;
    active_hk_req_id_ = 0;
    hk_owner_ = HkOwner::None;
    active_hk_known_hosts_.reset();
    return accepted;
}

void RemoteOpsController::resolveHostKeyVerification(quint64 requestId,
                                                     bool accept,
                                                     bool saveToVault) {
    ssh::HostKeyInfo info;
    std::shared_ptr<SharedKnownHosts> sharedKh;
    {
        std::lock_guard lock(hk_mutex_);
        if (!hk_waiting_ || requestId != active_hk_req_id_) {
            return;
        }
        hk_accepted_ = accept;
        hk_save_ = saveToVault;
        hk_resolved_ = true;
        info = hk_pending_;
        sharedKh = active_hk_known_hosts_;
        hk_cv_.notify_all();
    }
    if (accept && saveToVault && sharedKh) {
        model::KnownHostEntity kh;
        kh.host_pattern = info.host;
        kh.port = info.port;
        kh.algorithm = info.algorithm;
        kh.fingerprint_sha256 = info.fingerprint_sha256;
        kh.public_key_base64 = info.public_key_base64;
        std::lock_guard kh_lock(sharedKh->mutex);
        sharedKh->items.push_back(std::move(kh));
    }
    if (accept && saveToVault && vault_) {
        vault_->trustHostKey(QString::fromStdString(info.host), static_cast<int>(info.port),
                             QString::fromStdString(info.algorithm),
                             QString::fromStdString(info.fingerprint_sha256),
                             QString::fromStdString(info.public_key_base64));
    }
}

QVariantMap RemoteOpsController::previewSshKeyPublic(const QString& keyId) const {
    QVariantMap out;
    out.insert(QStringLiteral("ok"), false);
    if (!vault_ || !vault_->store()) {
        out.insert(QStringLiteral("error"), QStringLiteral("Vault 未解锁"));
        return out;
    }
    auto key_res = vault_->store()->get_ssh_key(keyId.toStdString());
    if (!key_res) {
        out.insert(QStringLiteral("error"), QString::fromStdString(key_res.error().message));
        return out;
    }
    const auto& k = key_res->data;
    if (k.public_key_openssh.has_value() && !k.public_key_openssh->empty()) {
        auto parsed = ssh::validate_openssh_public_key(*k.public_key_openssh, k.label);
        if (parsed) {
            out.insert(QStringLiteral("ok"), true);
            out.insert(QStringLiteral("keyType"), QString::fromStdString(parsed->key_type));
            out.insert(QStringLiteral("publicKey"),
                       QString::fromStdString(parsed->authorized_key_line));
            out.insert(QStringLiteral("fingerprint"),
                       QString::fromStdString(parsed->fingerprint_sha256));
            return out;
        }
    }

    auto derived = ssh::derive_openssh_public_key(
        k.private_key_pem, k.passphrase.value_or(std::string{}), k.label);
    if (!derived) {
        out.insert(QStringLiteral("error"), QString::fromStdString(derived.error().message));
        return out;
    }
    out.insert(QStringLiteral("ok"), true);
    out.insert(QStringLiteral("keyType"), QString::fromStdString(derived->key_type));
    out.insert(QStringLiteral("publicKey"), QString::fromStdString(derived->authorized_key_line));
    out.insert(QStringLiteral("fingerprint"),
               QString::fromStdString(derived->fingerprint_sha256));
    return out;
}

void RemoteOpsController::deployKeyToHost(const QString& keyId,
                                          const QString& hostId,
                                          const QString& overridePassword,
                                          bool switchHostToPublicKey) {
    if (deploying_) {
        emit errorOccurred(QStringLiteral("已有公钥上传任务正在进行中"));
        return;
    }
    if (!vault_ || !vault_->store()) {
        emit errorOccurred(QStringLiteral("Vault 未解锁"));
        return;
    }

    const QVariantMap preview = previewSshKeyPublic(keyId);
    if (!preview.value(QStringLiteral("ok")).toBool()) {
        const QString err = preview.value(QStringLiteral("error")).toString();
        deploy_success_ = false;
        deploy_error_ = err;
        deploy_status_ = err;
        emit deployStateChanged();
        emit deployFinished(false, err);
        return;
    }

    ssh::SshConnectConfig cfg;
    QString hostLabel;
    QString err;
    if (!build_connect_config(vault_->store(), hostId, overridePassword, cfg, hostLabel, err)) {
        deploy_success_ = false;
        deploy_error_ = err;
        deploy_status_ = err;
        emit deployStateChanged();
        emit deployFinished(false, err);
        return;
    }

    startDeployWorker(std::move(cfg), preview.value(QStringLiteral("publicKey")).toString().toStdString(),
                      keyId, hostId, switchHostToPublicKey);
}

void RemoteOpsController::deployKeyDirect(const QString& keyId,
                                          const QString& host,
                                          int port,
                                          const QString& username,
                                          const QString& authMethod,
                                          const QString& password,
                                          const QString& authKeyId) {
    if (deploying_) {
        emit errorOccurred(QStringLiteral("已有公钥上传任务正在进行中"));
        return;
    }
    if (!vault_ || !vault_->store()) {
        emit errorOccurred(QStringLiteral("Vault 未解锁"));
        return;
    }

    const QString trimmedHost = host.trimmed();
    const QString trimmedUser = username.trimmed();
    if (trimmedHost.isEmpty() || trimmedUser.isEmpty() || port < 1 || port > 65535) {
        const QString err = QStringLiteral("请填写合法的 VPS 地址、端口和用户名");
        deploy_success_ = false;
        deploy_error_ = err;
        deploy_status_ = err;
        emit deployStateChanged();
        emit deployFinished(false, err);
        return;
    }

    const QVariantMap preview = previewSshKeyPublic(keyId);
    if (!preview.value(QStringLiteral("ok")).toBool()) {
        const QString err = preview.value(QStringLiteral("error")).toString();
        deploy_success_ = false;
        deploy_error_ = err;
        deploy_status_ = err;
        emit deployStateChanged();
        emit deployFinished(false, err);
        return;
    }

    ssh::SshConnectConfig cfg;
    cfg.host = trimmedHost.toStdString();
    cfg.port = static_cast<std::uint16_t>(port);
    cfg.username = trimmedUser.toStdString();
    if (authMethod == QStringLiteral("public_key")) {
        auto key_res = vault_->store()->get_ssh_key(authKeyId.trimmed().toStdString());
        if (!key_res) {
            const QString err = QStringLiteral("找不到用于登录的认证私钥");
            deploy_success_ = false;
            deploy_error_ = err;
            deploy_status_ = err;
            emit deployStateChanged();
            emit deployFinished(false, err);
            return;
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

    startDeployWorker(std::move(cfg), preview.value(QStringLiteral("publicKey")).toString().toStdString(),
                      keyId, {}, false);
}

void RemoteOpsController::startDeployWorker(ssh::SshConnectConfig cfg,
                                            std::string publicKeyLine,
                                            QString keyId,
                                            QString hostId,
                                            bool switchHostToPublicKey) {
    if (deploy_thread_.joinable()) {
        deploy_thread_.join();
    }

    auto knownHosts = std::make_shared<SharedKnownHosts>();
    knownHosts->items = snapshot_known_hosts(vault_->store());
    deploy_cancel_.store(false, std::memory_order_release);
    deploying_ = true;
    deploy_success_ = false;
    deploy_error_.clear();
    deploy_status_ = QStringLiteral("正在连接并写入 ~/.ssh/authorized_keys ...");
    emit deployStateChanged();

    deploy_thread_ = std::thread(
        [this, cfg = std::move(cfg), publicKeyLine = std::move(publicKeyLine), knownHosts, keyId,
         hostId, switchHostToPublicKey]() mutable {
            auto verify_cb = [this, knownHosts](const ssh::HostKeyInfo& info) -> bool {
                return verifyHostKeyInteractive(info, knownHosts, deploy_cancel_, HkOwner::Deploy);
            };

            auto res = ssh::deploy_authorized_key(std::move(cfg), publicKeyLine,
                                                  std::move(verify_cb), &deploy_cancel_);

            QMetaObject::invokeMethod(
                this,
                [this, res, keyId, hostId, switchHostToPublicKey]() {
                    deploying_ = false;
                    if (!res) {
                        deploy_success_ = false;
                        deploy_error_ = QString::fromStdString(res.error().message);
                        deploy_status_ = QStringLiteral("上传失败：") + deploy_error_;
                        emit deployStateChanged();
                        emit deployFinished(false, deploy_status_);
                        return;
                    }

                    deploy_success_ = true;
                    deploy_error_.clear();
                    QString msg = (*res == ssh::DeployKeyStatus::AlreadyExists)
                                      ? QStringLiteral("公钥已存在于远端 authorized_keys")
                                      : QStringLiteral("公钥已成功上传到远端 authorized_keys");
                    if (switchHostToPublicKey && !hostId.isEmpty() && vault_) {
                        if (vault_->bindHostToSshKey(hostId, keyId)) {
                            msg += QStringLiteral("，并已切换主机为公钥认证");
                        }
                    }
                    deploy_status_ = msg;
                    emit deployStateChanged();
                    emit deployFinished(true, msg);
                },
                Qt::QueuedConnection);
        });
}

void RemoteOpsController::runScriptOnHosts(const QString& scriptId, const QStringList& hostIds) {
    if (script_running_) {
        emit errorOccurred(QStringLiteral("已有脚本任务正在执行中"));
        return;
    }
    if (!vault_ || !vault_->store()) {
        emit errorOccurred(QStringLiteral("Vault 未解锁"));
        return;
    }
    if (hostIds.isEmpty()) {
        emit errorOccurred(QStringLiteral("请至少选择一台目标主机"));
        return;
    }

    auto script_res = vault_->store()->get_script(scriptId.toStdString());
    if (!script_res) {
        emit errorOccurred(QString::fromStdString(script_res.error().message));
        return;
    }

    struct HostTask {
        QString hostId;
        QString hostLabel;
        ssh::SshConnectConfig cfg;
    };

    std::vector<HostTask> tasks;
    tasks.reserve(static_cast<std::size_t>(hostIds.size()));
    script_results_.clear();

    for (const QString& hid : hostIds) {
        ssh::SshConnectConfig cfg;
        QString hlabel;
        QString err;
        if (!build_connect_config(vault_->store(), hid, {}, cfg, hlabel, err)) {
            QVariantMap m;
            m.insert(QStringLiteral("hostId"), hid);
            m.insert(QStringLiteral("hostLabel"), hlabel.isEmpty() ? hid : hlabel);
            m.insert(QStringLiteral("status"), QStringLiteral("failed"));
            m.insert(QStringLiteral("exitCode"), -1);
            m.insert(QStringLiteral("output"), err + QStringLiteral("\n"));
            m.insert(QStringLiteral("durationMs"), 0);
            script_results_.append(m);
            continue;
        }
        QVariantMap m;
        m.insert(QStringLiteral("hostId"), hid);
        m.insert(QStringLiteral("hostLabel"), hlabel);
        m.insert(QStringLiteral("status"), QStringLiteral("pending"));
        m.insert(QStringLiteral("exitCode"), -1);
        m.insert(QStringLiteral("output"), QString());
        m.insert(QStringLiteral("durationMs"), 0);
        script_results_.append(m);
        tasks.push_back(HostTask{hid, hlabel, std::move(cfg)});
    }

    if (tasks.empty()) {
        emit scriptResultsChanged();
        emit errorOccurred(QStringLiteral("选中的主机配置无效，无法执行脚本"));
        return;
    }

    if (script_thread_.joinable()) {
        script_thread_.join();
    }

    QString content = QString::fromStdString(script_res->data.content);
    content.replace(QStringLiteral("\r\n"), QStringLiteral("\n"));
    if (!content.endsWith(QLatin1Char('\n'))) {
        content.append(QLatin1Char('\n'));
    }
    const std::string stdin_payload = content.toUtf8().toStdString();
    const std::string exec_cmd = build_script_exec_command(script_res->data.interpreter).toStdString();
    auto knownHosts = std::make_shared<SharedKnownHosts>();
    knownHosts->items = snapshot_known_hosts(vault_->store());

    script_cancel_.store(false, std::memory_order_release);
    script_running_ = true;
    current_script_title_ = QString::fromStdString(script_res->data.label);
    emit scriptStateChanged();
    emit scriptResultsChanged();

    script_thread_ = std::thread(
        [this, tasks = std::move(tasks), stdin_payload, exec_cmd, knownHosts]() mutable {
            for (auto& task : tasks) {
                const QString hid = task.hostId;
                if (script_cancel_.load(std::memory_order_acquire) ||
                    shutting_down_.load(std::memory_order_acquire)) {
                    wipe_ssh_config(task.cfg);
                    QMetaObject::invokeMethod(
                        this,
                        [this, hid]() {
                            for (qsizetype i = 0; i < script_results_.size(); ++i) {
                                QVariantMap m = script_results_[i].toMap();
                                if (m.value(QStringLiteral("hostId")).toString() == hid) {
                                    m.insert(QStringLiteral("status"), QStringLiteral("cancelled"));
                                    script_results_[i] = m;
                                    break;
                                }
                            }
                            emit scriptResultsChanged();
                        },
                        Qt::QueuedConnection);
                    continue;
                }

                QMetaObject::invokeMethod(
                    this,
                    [this, hid]() {
                        for (qsizetype i = 0; i < script_results_.size(); ++i) {
                            QVariantMap m = script_results_[i].toMap();
                            if (m.value(QStringLiteral("hostId")).toString() == hid) {
                                m.insert(QStringLiteral("status"), QStringLiteral("running"));
                                script_results_[i] = m;
                                break;
                            }
                        }
                        emit scriptResultsChanged();
                    },
                    Qt::QueuedConnection);

                const auto t0 = std::chrono::steady_clock::now();
                ssh::SshExecRequest req;
                req.ssh_config = std::move(task.cfg);
                req.command = exec_cmd;
                req.stdin_data = stdin_payload;
                req.command_timeout_ms = 0;

                auto out_decoder = std::make_shared<QStringDecoder>(QStringDecoder::Utf8);
                auto err_decoder = std::make_shared<QStringDecoder>(QStringDecoder::Utf8);
                auto truncated = std::make_shared<std::atomic<bool>>(false);

                auto dispatch_text = [this, hid, truncated](const QString& chunk) {
                    if (chunk.isEmpty() || truncated->load(std::memory_order_acquire)) return;
                    QMetaObject::invokeMethod(
                        this,
                        [this, hid, chunk, truncated]() {
                            for (qsizetype i = 0; i < script_results_.size(); ++i) {
                                QVariantMap m = script_results_[i].toMap();
                                if (m.value(QStringLiteral("hostId")).toString() == hid) {
                                    QString cur = m.value(QStringLiteral("output")).toString();
                                    if (cur.size() >= kMaxUiLogChars) {
                                        truncated->store(true, std::memory_order_release);
                                        return;
                                    }
                                    if (cur.size() + chunk.size() >= kMaxUiLogChars) {
                                        cur.append(chunk.left(kMaxUiLogChars - cur.size()));
                                        cur.append(QStringLiteral("\n[Krysh] 输出已达上限，后续已截断\n"));
                                        truncated->store(true, std::memory_order_release);
                                    } else {
                                        cur.append(chunk);
                                    }
                                    m.insert(QStringLiteral("output"), cur);
                                    script_results_[i] = m;
                                    break;
                                }
                            }
                            emit scriptOutputUpdated(hid);
                        },
                        Qt::QueuedConnection);
                };

                ssh::SshExecCallbacks cbs;
                cbs.on_verify_host_key = [this, knownHosts](const ssh::HostKeyInfo& info) -> bool {
                    return verifyHostKeyInteractive(info, knownHosts, script_cancel_, HkOwner::Script);
                };
                cbs.on_stdout = [out_decoder, dispatch_text](std::string_view sv) {
                    const QString chunk = out_decoder->decode(
                        QByteArrayView(sv.data(), static_cast<qsizetype>(sv.size())));
                    dispatch_text(chunk);
                };
                cbs.on_stderr = [err_decoder, dispatch_text](std::string_view sv) {
                    const QString chunk = err_decoder->decode(
                        QByteArrayView(sv.data(), static_cast<qsizetype>(sv.size())));
                    dispatch_text(chunk);
                };

                auto res = ssh::execute_ssh_command(std::move(req), std::move(cbs), &script_cancel_);
                const qint64 elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                                              std::chrono::steady_clock::now() - t0)
                                              .count();

                QMetaObject::invokeMethod(
                    this,
                    [this, hid, res, elapsed_ms]() {
                        for (qsizetype i = 0; i < script_results_.size(); ++i) {
                            QVariantMap m = script_results_[i].toMap();
                            if (m.value(QStringLiteral("hostId")).toString() == hid) {
                                m.insert(QStringLiteral("durationMs"), elapsed_ms);
                                if (!res) {
                                    const QString errMsg = QString::fromStdString(res.error().message);
                                    const bool cancelled = script_cancel_.load(std::memory_order_acquire);
                                    m.insert(QStringLiteral("status"),
                                             cancelled ? QStringLiteral("cancelled")
                                                       : QStringLiteral("failed"));
                                    m.insert(QStringLiteral("exitCode"), -1);
                                    QString cur = m.value(QStringLiteral("output")).toString();
                                    if (!cur.isEmpty() && !cur.endsWith(QLatin1Char('\n'))) {
                                        cur.append(QLatin1Char('\n'));
                                    }
                                    cur.append(QStringLiteral("[Krysh] ") + errMsg + QStringLiteral("\n"));
                                    m.insert(QStringLiteral("output"), cur);
                                } else if (!res->exit_signal.empty()) {
                                    m.insert(QStringLiteral("exitCode"), -1);
                                    m.insert(QStringLiteral("status"), QStringLiteral("failed"));
                                    QString cur = m.value(QStringLiteral("output")).toString();
                                    if (!cur.isEmpty() && !cur.endsWith(QLatin1Char('\n'))) {
                                        cur.append(QLatin1Char('\n'));
                                    }
                                    cur.append(QStringLiteral("[Krysh] 进程被信号终止: SIG") +
                                               QString::fromStdString(res->exit_signal) +
                                               QStringLiteral("\n"));
                                    m.insert(QStringLiteral("output"), cur);
                                } else {
                                    m.insert(QStringLiteral("exitCode"), res->exit_status);
                                    m.insert(QStringLiteral("status"),
                                             res->exit_status == 0 ? QStringLiteral("success")
                                                                   : QStringLiteral("failed"));
                                }
                                script_results_[i] = m;
                                break;
                            }
                        }
                        emit scriptResultsChanged();
                        emit scriptOutputUpdated(hid);
                    },
                    Qt::QueuedConnection);
            }

            QMetaObject::invokeMethod(
                this,
                [this]() {
                    script_running_ = false;
                    emit scriptStateChanged();
                },
                Qt::QueuedConnection);
        });
}

}  // namespace krysh::win
