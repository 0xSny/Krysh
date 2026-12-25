#include "controller/cloud_sync_controller.hpp"

#include "krysh/core/uuid.hpp"
#include "krysh/crypto/crypto_engine.hpp"

#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QNetworkRequest>
#include <QSettings>
#include <QUrl>
#include <QUrlQuery>
#include <algorithm>
#include <memory>
#include <sodium.h>

namespace krysh::win {
namespace {

constexpr qsizetype kMaxSseBufferBytes = 1024 * 1024;
// Pull page size requested from the server (it pages by count and by payload size).
constexpr int kPullPageLimit = 500;
// Push batches stay well below the server's 16 MiB request body limit.
constexpr std::size_t kPushBatchMaxRecords = 200;
constexpr std::size_t kPushBatchMaxBytes = 4U * 1024U * 1024U;

QString normalize_base_url(QString url) {
    url = url.trimmed();
    while (url.endsWith(QLatin1Char('/'))) {
        url.chop(1);
    }
    return url;
}

bool is_secure_or_local_url(const QString& urlStr) {
    const QUrl u(urlStr);
    if (!u.isValid() || u.host().isEmpty()) return false;
    const QString scheme = u.scheme().toLower();
    if (scheme == QLatin1String("https")) return true;
    if (scheme == QLatin1String("http")) {
        const QString h = u.host().toLower();
        return h == QLatin1String("localhost") || h == QLatin1String("127.0.0.1") ||
               h == QLatin1String("::1");
    }
    return false;
}

QString extract_reply_error(QNetworkReply* reply, const QByteArray& raw) {
    const QJsonObject obj = QJsonDocument::fromJson(raw).object();
    const QString serverErr = obj.value(QStringLiteral("error")).toString().trimmed();
    return serverErr.isEmpty() ? reply->errorString() : serverErr;
}

bool parse_sync_record_json(const QJsonObject& item, sync::SyncRecord& out) {
    out.id = item.value(QStringLiteral("id")).toString().toStdString();
    out.vault_id = item.value(QStringLiteral("vault_id")).toString().toStdString();
    auto et = model::entity_type_from_string(
        item.value(QStringLiteral("entity_type")).toString().toStdString());
    if (out.id.empty() || out.vault_id.empty() || !et) {
        return false;
    }
    out.entity_type = *et;
    out.schema_version =
        static_cast<std::uint32_t>(item.value(QStringLiteral("schema_version")).toInt(1));
    out.version = static_cast<std::uint64_t>(item.value(QStringLiteral("version")).toInteger(1));
    out.base_version =
        static_cast<std::uint64_t>(item.value(QStringLiteral("base_version")).toInteger(0));
    out.updated_at_ms = item.value(QStringLiteral("updated_at_ms")).toInteger(0);
    if (!item.value(QStringLiteral("deleted_at_ms")).isNull() &&
        !item.value(QStringLiteral("deleted_at_ms")).isUndefined()) {
        out.deleted_at_ms = item.value(QStringLiteral("deleted_at_ms")).toInteger();
    }
    out.key_version =
        static_cast<std::uint32_t>(item.value(QStringLiteral("key_version")).toInt(1));
    auto nv = crypto::from_base64(item.value(QStringLiteral("nonce_b64")).toString().toStdString());
    auto cv =
        crypto::from_base64(item.value(QStringLiteral("ciphertext_b64")).toString().toStdString());
    if (!nv || nv->size() != crypto::kXChaChaNonceBytes || !cv) {
        return false;
    }
    std::copy(nv->begin(), nv->end(), out.payload.nonce.begin());
    out.payload.ciphertext = std::move(*cv);
    return true;
}

}  // namespace

CloudSyncController::CloudSyncController(VaultController* vault, QObject* parent)
    : QObject(parent), vault_(vault) {
    loadConfig();
    if (vault_) {
        connect(vault_, &VaultController::stateChanged, this, &CloudSyncController::onVaultStateChanged);
        connect(vault_, &VaultController::vaultDataMutated, this, &CloudSyncController::scheduleAutoSync);
    }
    sse_reconnect_timer_.setSingleShot(true);
    connect(&sse_reconnect_timer_, &QTimer::timeout, this, [this]() {
        if (loggedIn()) {
            startSseStream();
        }
    });
    auto_sync_debounce_timer_.setSingleShot(true);
    auto_sync_debounce_timer_.setInterval(800);
    connect(&auto_sync_debounce_timer_, &QTimer::timeout, this, &CloudSyncController::triggerAutoSyncNow);
    auto_login_retry_timer_.setSingleShot(true);
    connect(&auto_login_retry_timer_, &QTimer::timeout, this, &CloudSyncController::triggerAutoSyncNow);
    periodic_sync_timer_.setInterval(5 * 60 * 1000);
    connect(&periodic_sync_timer_, &QTimer::timeout, this, [this]() {
        if (loggedIn() && !syncing_ && !changing_password_ && vault_ && vault_->store()) {
            syncNow();
        }
    });
}

CloudSyncController::~CloudSyncController() {
    ++auth_gen_;
    abortInflightReplies();
    stopSseStream();
}

void CloudSyncController::trackReply(QNetworkReply* reply) {
    if (!reply) return;
    inflight_replies_.append(reply);
    connect(reply, &QObject::destroyed, this, [this]() {
        inflight_replies_.removeAll(nullptr);
    });
}

void CloudSyncController::abortInflightReplies() {
    const auto copy = inflight_replies_;
    inflight_replies_.clear();
    for (const auto& p : copy) {
        if (p && p->isRunning()) {
            p->abort();
        }
    }
}

void CloudSyncController::handleUnauthorized() {
    ++auth_gen_;
    abortInflightReplies();
    sse_reconnect_timer_.stop();
    stopSseStream();
    token_.clear();
    syncing_ = false;
    conflict_retry_count_ = 0;

    QString linkedUrl;
    QString linkedUser;
    if (!reauth_attempted_ && vault_ && vault_->store() &&
        !vault_->store()->sync_auth_hash().empty() && !remote_password_changed_ &&
        linkedAccount(&linkedUrl, &linkedUser) && !linkedUser.isEmpty() &&
        is_secure_or_local_url(linkedUrl)) {
        reauth_attempted_ = true;
        pending_resync_ = false;
        last_error_.clear();
        status_text_ = QStringLiteral("正在重新连接云端...");
        emit stateChanged();
        authenticate(false, linkedUrl, linkedUser);
        return;
    }

    periodic_sync_timer_.stop();
    pending_resync_ = false;
    last_error_ = QStringLiteral("云端登录已过期，请重新登录");
    status_text_ = QStringLiteral("登录已过期");
    emit stateChanged();
}

void CloudSyncController::finishSyncCycle(const QString& /*summary*/) {
    syncing_ = false;
    conflict_retry_count_ = 0;
    reauth_attempted_ = false;
    auto_login_backoff_ms_ = 5000;
    last_error_.clear();
    status_text_ = QStringLiteral("云端已自动同步");
    if (loggedIn() && !periodic_sync_timer_.isActive()) {
        periodic_sync_timer_.start();
    }
    emit stateChanged();
    if (pending_resync_ && loggedIn() && vault_ && vault_->store()) {
        pending_resync_ = false;
        syncNow();
    }
}

void CloudSyncController::onVaultStateChanged() {
    emit configChanged();
    if (!vault_ || !vault_->store()) {
        auto_sync_debounce_timer_.stop();
        auto_login_retry_timer_.stop();
        periodic_sync_timer_.stop();
        return;
    }
    if (cloudLinked() && !loggedIn() && !syncing_ && !changing_password_ &&
        !remote_password_changed_ && !vault_->store()->sync_auth_hash().empty()) {
        QString linkedUrl;
        QString linkedUser;
        if (linkedAccount(&linkedUrl, &linkedUser) && !linkedUser.isEmpty() &&
            is_secure_or_local_url(linkedUrl)) {
            if (server_url_ != normalize_base_url(linkedUrl)) {
                setServerUrl(linkedUrl);
            }
            if (username_ != linkedUser.trimmed()) {
                setUsername(linkedUser);
            }
            authenticate(false, linkedUrl, linkedUser);
        }
    }
}

void CloudSyncController::scheduleAutoSync() {
    if (!vault_ || !vault_->store() || changing_password_ || remote_password_changed_) {
        return;
    }
    if (!loggedIn() && !cloudLinked()) {
        return;
    }
    if (syncing_) {
        pending_resync_ = true;
        return;
    }
    auto_sync_debounce_timer_.start();
}

void CloudSyncController::triggerAutoSyncNow() {
    if (!vault_ || !vault_->store() || changing_password_ || remote_password_changed_) {
        return;
    }
    if (syncing_) {
        pending_resync_ = true;
        return;
    }
    if (loggedIn()) {
        syncNow();
        return;
    }
    QString linkedUrl;
    QString linkedUser;
    if (linkedAccount(&linkedUrl, &linkedUser) && !vault_->store()->sync_auth_hash().empty() &&
        !linkedUser.isEmpty() && is_secure_or_local_url(linkedUrl)) {
        authenticate(false, linkedUrl, linkedUser);
    }
}

void CloudSyncController::scheduleAutoLoginRetry() {
    auto_login_retry_timer_.start(auto_login_backoff_ms_);
    if (auto_login_backoff_ms_ < 15000) {
        auto_login_backoff_ms_ = 15000;
    } else if (auto_login_backoff_ms_ < 30000) {
        auto_login_backoff_ms_ = 30000;
    } else {
        auto_login_backoff_ms_ = 60000;
    }
}

void CloudSyncController::loadConfig() {
    QSettings settings(QStringLiteral("Krysh"), QStringLiteral("Krysh"));
    server_url_ = settings.value(QStringLiteral("sync/serverUrl"), QStringLiteral("http://127.0.0.1:8080")).toString();
    username_ = settings.value(QStringLiteral("sync/username")).toString();
    device_id_ = settings.value(QStringLiteral("sync/deviceId")).toString();
    if (device_id_.isEmpty()) {
        device_id_ = QString::fromStdString(krysh::generate_uuid_v7());
        settings.setValue(QStringLiteral("sync/deviceId"), device_id_);
    }
}

void CloudSyncController::saveConfig() {
    QSettings settings(QStringLiteral("Krysh"), QStringLiteral("Krysh"));
    settings.setValue(QStringLiteral("sync/serverUrl"), server_url_);
    settings.setValue(QStringLiteral("sync/username"), username_);
}

void CloudSyncController::setServerUrl(const QString& url) {
    const QString norm = normalize_base_url(url);
    if (server_url_ != norm) {
        server_url_ = norm;
        saveConfig();
        emit configChanged();
    }
}

void CloudSyncController::setUsername(const QString& user) {
    const QString trimmed = user.trimmed();
    if (username_ != trimmed) {
        username_ = trimmed;
        saveConfig();
        emit configChanged();
    }
}

void CloudSyncController::registerAndLogin(const QString& serverUrl, const QString& username) {
    authenticate(true, serverUrl, username);
}

void CloudSyncController::login(const QString& serverUrl, const QString& username) {
    authenticate(false, serverUrl, username);
}

void CloudSyncController::failSync(const QString& status, const QString& error) {
    syncing_ = false;
    last_error_ = error;
    status_text_ = status;
    emit stateChanged();
}

bool CloudSyncController::linkedAccount(QString* url, QString* user) const {
    if (!vault_ || !vault_->store()) return false;
    QSettings settings(QStringLiteral("Krysh"), QStringLiteral("Krysh"));
    const QString linkedVault = settings.value(QStringLiteral("sync/linkedVaultId")).toString();
    if (!linkedVault.isEmpty()) {
        if (linkedVault != vault_->vaultId()) return false;
        if (url) *url = settings.value(QStringLiteral("sync/linkedServerUrl")).toString();
        if (user) *user = settings.value(QStringLiteral("sync/linkedUsername")).toString();
        return true;
    }
    // Installs that synced before the link was recorded: a stored pull cursor proves this
    // vault has talked to the configured account.
    auto cursor = vault_->store()->sync_cursor();
    if (username_.isEmpty() || !cursor || cursor->empty()) return false;
    if (url) *url = server_url_;
    if (user) *user = username_;
    return true;
}

bool CloudSyncController::cloudLinked() const {
    return linkedAccount(nullptr, nullptr);
}

void CloudSyncController::markLinked() {
    if (!vault_ || !vault_->store()) return;
    QSettings settings(QStringLiteral("Krysh"), QStringLiteral("Krysh"));
    settings.setValue(QStringLiteral("sync/linkedVaultId"), vault_->vaultId());
    settings.setValue(QStringLiteral("sync/linkedServerUrl"), server_url_);
    settings.setValue(QStringLiteral("sync/linkedUsername"), username_);
    emit configChanged();
}

void CloudSyncController::markRemotePasswordChanged() {
    ++auth_gen_;
    abortInflightReplies();
    sse_reconnect_timer_.stop();
    auto_sync_debounce_timer_.stop();
    auto_login_retry_timer_.stop();
    periodic_sync_timer_.stop();
    stopSseStream();
    token_.clear();
    pending_resync_ = false;
    conflict_retry_count_ = 0;
    remote_password_changed_ = true;
    failSync(QStringLiteral("需要更新主密码"),
             QStringLiteral("主密码已在其他设备修改。请在下方输入新主密码以更新本机，"
                            "更新前本机不会上传或下载任何数据。"));
}

void CloudSyncController::probeRemotePasswordChange(std::uint64_t gen) {
    if (!vault_ || !vault_->store() || username_.isEmpty()) return;
    QNetworkRequest req(QUrl(server_url_ + QStringLiteral("/v1/auth/prelogin")));
    req.setHeader(QNetworkRequest::ContentTypeHeader, QStringLiteral("application/json"));
    QJsonObject body;
    body.insert(QStringLiteral("username"), username_);
    QNetworkReply* reply = nam_.post(req, QJsonDocument(body).toJson(QJsonDocument::Compact));
    trackReply(reply);
    connect(reply, &QNetworkReply::finished, this, [this, reply, gen]() {
        reply->deleteLater();
        if (gen != auth_gen_ || reply->error() != QNetworkReply::NoError) return;
        if (!vault_ || !vault_->store()) return;
        const QByteArray raw = reply->readAll();
        auto params = crypto::deserialize_prelogin_params(
            std::string_view(raw.constData(), static_cast<std::size_t>(raw.size())));
        // Same vault but a different salt: the header was re-keyed under a new password.
        if (params && params->vault_id == vault_->store()->vault_id() &&
            params->salt != vault_->store()->header().salt) {
            markRemotePasswordChanged();
        }
    });
}

void CloudSyncController::passwordLoginFetchHeader(const QString& masterPassword,
                                                   const QString& expectedVaultId,
                                                   HeaderHandler onHeader) {
    const std::uint64_t gen = auth_gen_;
    QNetworkRequest preReq(QUrl(server_url_ + QStringLiteral("/v1/auth/prelogin")));
    preReq.setHeader(QNetworkRequest::ContentTypeHeader, QStringLiteral("application/json"));
    QJsonObject preBody;
    preBody.insert(QStringLiteral("username"), username_);

    QNetworkReply* preReply = nam_.post(preReq, QJsonDocument(preBody).toJson(QJsonDocument::Compact));
    trackReply(preReply);
    connect(preReply, &QNetworkReply::finished, this,
            [this, preReply, gen, masterPassword, expectedVaultId, onHeader]() {
        preReply->deleteLater();
        if (gen != auth_gen_) return;
        const QByteArray raw = preReply->readAll();
        if (preReply->error() != QNetworkReply::NoError) {
            failSync(QStringLiteral("获取云端参数失败"), extract_reply_error(preReply, raw));
            return;
        }
        auto paramsRes = crypto::deserialize_prelogin_params(
            std::string_view(raw.constData(), static_cast<std::size_t>(raw.size())));
        if (!paramsRes) {
            failSync(QStringLiteral("解析云端参数失败"),
                     QString::fromStdString(paramsRes.error().message));
            return;
        }
        const QString vaultId = QString::fromStdString(paramsRes->vault_id);
        if (!expectedVaultId.isEmpty() && vaultId != expectedVaultId) {
            failSync(QStringLiteral("云端账号不匹配"),
                     QStringLiteral("该云端账号对应的 Vault 与本机 Vault 不是同一个"));
            return;
        }

        QByteArray pwU8 = masterPassword.toUtf8();
        auto authHashRes = crypto::derive_sync_auth_hash_from_prelogin(
            std::string_view(pwU8.constData(), static_cast<std::size_t>(pwU8.size())), *paramsRes);
        if (!pwU8.isEmpty()) {
            sodium_memzero(pwU8.data(), static_cast<std::size_t>(pwU8.size()));
            pwU8.clear();
        }
        if (!authHashRes) {
            failSync(QStringLiteral("派生认证密钥失败"),
                     QString::fromStdString(authHashRes.error().message));
            return;
        }

        status_text_ = QStringLiteral("正在验证云端账号...");
        emit stateChanged();

        QNetworkRequest loginReq(QUrl(server_url_ + QStringLiteral("/v1/auth/login")));
        loginReq.setHeader(QNetworkRequest::ContentTypeHeader, QStringLiteral("application/json"));
        QJsonObject loginBody;
        loginBody.insert(QStringLiteral("username"), username_);
        loginBody.insert(QStringLiteral("auth_hash_hex"), QString::fromStdString(*authHashRes));
        loginBody.insert(QStringLiteral("device_id"), device_id_);

        QNetworkReply* loginReply =
            nam_.post(loginReq, QJsonDocument(loginBody).toJson(QJsonDocument::Compact));
        trackReply(loginReply);
        connect(loginReply, &QNetworkReply::finished, this,
                [this, loginReply, gen, vaultId, onHeader]() {
            loginReply->deleteLater();
            if (gen != auth_gen_) return;
            const QByteArray lRaw = loginReply->readAll();
            if (loginReply->error() != QNetworkReply::NoError) {
                failSync(QStringLiteral("云端认证失败"), extract_reply_error(loginReply, lRaw));
                return;
            }
            const QString tok =
                QJsonDocument::fromJson(lRaw).object().value(QStringLiteral("token")).toString();
            if (tok.isEmpty()) {
                failSync(QStringLiteral("云端认证失败"), QStringLiteral("服务端未返回有效令牌"));
                return;
            }

            status_text_ = QStringLiteral("正在下载云端密钥头...");
            emit stateChanged();

            QUrl hdrUrl(server_url_ + QStringLiteral("/v1/vault/header"));
            QUrlQuery query;
            query.addQueryItem(QStringLiteral("vault_id"), vaultId);
            hdrUrl.setQuery(query);
            QNetworkRequest hdrReq(hdrUrl);
            hdrReq.setRawHeader("Authorization", "Bearer " + tok.toUtf8());

            QNetworkReply* hdrReply = nam_.get(hdrReq);
            trackReply(hdrReply);
            connect(hdrReply, &QNetworkReply::finished, this,
                    [this, hdrReply, gen, tok, onHeader]() {
                hdrReply->deleteLater();
                if (gen != auth_gen_) return;
                const QByteArray hRaw = hdrReply->readAll();
                if (hdrReply->error() != QNetworkReply::NoError) {
                    failSync(QStringLiteral("下载云端密钥头失败"),
                             extract_reply_error(hdrReply, hRaw));
                    return;
                }
                onHeader(tok, hRaw);
            });
        });
    });
}

void CloudSyncController::restoreFromCloud(const QString& serverUrl,
                                           const QString& username,
                                           const QString& masterPassword,
                                           bool rememberWithDpapi) {
    if (syncing_) return;
    setServerUrl(serverUrl);
    setUsername(username);
    last_error_.clear();

    if (!vault_) {
        last_error_ = QStringLiteral("Vault 控制器未就绪");
        emit stateChanged();
        return;
    }
    if (!is_secure_or_local_url(server_url_)) {
        last_error_ = QStringLiteral("安全策略拦截：非本机同步服务端必须使用 https://");
        emit stateChanged();
        return;
    }
    if (username_.isEmpty() || masterPassword.isEmpty()) {
        last_error_ = QStringLiteral("请填写服务端地址、用户名与主密码");
        emit stateChanged();
        return;
    }

    ++auth_gen_;
    abortInflightReplies();
    syncing_ = true;
    status_text_ = QStringLiteral("正在获取云端 KDF 参数...");
    emit stateChanged();

    passwordLoginFetchHeader(masterPassword, QString(),
                             [this, masterPassword, rememberWithDpapi](const QString& tok,
                                                                       const QByteArray& hRaw) {
        if (!vault_ ||
            !vault_->restoreFromRemoteHeader(QString::fromUtf8(hRaw), masterPassword,
                                             rememberWithDpapi)) {
            failSync(QStringLiteral("解密云端 Vault 失败"),
                     vault_ ? vault_->lastError() : QStringLiteral("Vault 未就绪"));
            return;
        }
        token_ = tok;
        remote_password_changed_ = false;
        reauth_attempted_ = false;
        auto_login_backoff_ms_ = 5000;
        auto_login_retry_timer_.stop();
        periodic_sync_timer_.start();
        markLinked();
        status_text_ = QStringLiteral("已恢复，正在拉取同步数据...");
        emit stateChanged();
        pullFromServer(true);
        startSseStream();
    });
}

void CloudSyncController::adoptRemotePassword(const QString& serverUrl,
                                              const QString& username,
                                              const QString& newPassword) {
    if (syncing_ || changing_password_) return;
    setServerUrl(serverUrl);
    setUsername(username);
    last_error_.clear();
    if (!vault_ || !vault_->store()) {
        last_error_ = QStringLiteral("请先解锁本地 Vault");
        emit stateChanged();
        return;
    }
    if (!is_secure_or_local_url(server_url_)) {
        last_error_ = QStringLiteral("安全策略拦截：非本机同步服务端必须使用 https://");
        emit stateChanged();
        return;
    }
    if (username_.isEmpty() || newPassword.isEmpty()) {
        last_error_ = QStringLiteral("请填写用户名与新主密码");
        emit stateChanged();
        return;
    }

    ++auth_gen_;
    abortInflightReplies();
    syncing_ = true;
    status_text_ = QStringLiteral("正在用新主密码验证云端账号...");
    emit stateChanged();

    passwordLoginFetchHeader(newPassword, vault_->vaultId(),
                             [this, newPassword](const QString& tok, const QByteArray& hRaw) {
        if (!vault_ || !vault_->adoptRemoteHeader(QString::fromUtf8(hRaw), newPassword)) {
            failSync(QStringLiteral("更新本机主密码失败"),
                     vault_ ? vault_->lastError() : QStringLiteral("Vault 未就绪"));
            return;
        }
        token_ = tok;
        remote_password_changed_ = false;
        reauth_attempted_ = false;
        auto_login_backoff_ms_ = 5000;
        auto_login_retry_timer_.stop();
        periodic_sync_timer_.start();
        markLinked();
        status_text_ = QStringLiteral("本机主密码已更新，正在同步...");
        emit stateChanged();
        emit passwordChangeFinished(true, QStringLiteral("本机已切换为新主密码，下次解锁请使用新主密码"));
        uploadHeaderThenSync();
    });
}

void CloudSyncController::finishPasswordChange(bool ok, const QString& message) {
    changing_password_ = false;
    emit stateChanged();
    emit passwordChangeFinished(ok, message);
}

void CloudSyncController::changeMasterPassword(const QString& currentPassword,
                                               const QString& newPassword) {
    if (changing_password_) return;
    if (!vault_ || !vault_->store()) {
        emit passwordChangeFinished(false, QStringLiteral("请先解锁本地 Vault"));
        return;
    }
    if (newPassword.size() < 4) {
        emit passwordChangeFinished(false, QStringLiteral("新主密码至少需要 4 个字符"));
        return;
    }
    if (newPassword == currentPassword) {
        emit passwordChangeFinished(false, QStringLiteral("新主密码不能与当前主密码相同"));
        return;
    }
    if (syncing_) {
        emit passwordChangeFinished(false, QStringLiteral("正在同步，请稍后再试"));
        return;
    }
    if (remote_password_changed_) {
        emit passwordChangeFinished(
            false, QStringLiteral("主密码已在其他设备修改，请先在云同步窗口用新主密码更新本机"));
        return;
    }
    changing_password_ = true;
    emit stateChanged();

    QByteArray curU8 = currentPassword.toUtf8();
    QByteArray newU8 = newPassword.toUtf8();
    auto prepared = vault_->store()->prepare_master_password_change(
        std::string_view(curU8.constData(), static_cast<std::size_t>(curU8.size())),
        std::string_view(newU8.constData(), static_cast<std::size_t>(newU8.size())),
        crypto::KdfParams::interactive());
    for (QByteArray* b : {&curU8, &newU8}) {
        if (!b->isEmpty()) {
            sodium_memzero(b->data(), static_cast<std::size_t>(b->size()));
            b->clear();
        }
    }
    if (!prepared) {
        finishPasswordChange(false, prepared.error().code == ErrorCode::CryptoAuthFailed
                                        ? QStringLiteral("当前主密码不正确")
                                        : QString::fromStdString(prepared.error().message));
        return;
    }
    auto change = std::make_shared<storage::VaultStore::PreparedPasswordChange>(std::move(*prepared));

    if (!cloudLinked()) {
        if (!vault_->commitMasterPasswordChange(*change, newPassword)) {
            finishPasswordChange(false, vault_->lastError());
            return;
        }
        finishPasswordChange(true, QStringLiteral("主密码已修改"));
        return;
    }

    // Linked to a cloud account: the server must accept the new credential first, otherwise
    // this device (and every other one) would lose access to the account.
    QString linkedUrl;
    QString linkedUser;
    linkedAccount(&linkedUrl, &linkedUser);
    if (linkedUser.isEmpty() || !is_secure_or_local_url(linkedUrl)) {
        finishPasswordChange(false, QStringLiteral("关联的同步服务端地址无效，主密码未修改"));
        return;
    }
    const QJsonDocument hdrDoc = QJsonDocument::fromJson(QByteArray::fromStdString(change->header_json));

    ++auth_gen_;
    abortInflightReplies();
    sse_reconnect_timer_.stop();
    stopSseStream();
    syncing_ = true;
    last_error_.clear();
    status_text_ = QStringLiteral("正在更新云端主密码...");
    emit stateChanged();

    QNetworkRequest req(QUrl(linkedUrl + QStringLiteral("/v1/auth/change-password")));
    req.setHeader(QNetworkRequest::ContentTypeHeader, QStringLiteral("application/json"));
    QJsonObject body;
    body.insert(QStringLiteral("username"), linkedUser);
    body.insert(QStringLiteral("old_auth_hash_hex"), QString::fromStdString(change->old_sync_auth_hash));
    body.insert(QStringLiteral("new_auth_hash_hex"), QString::fromStdString(change->new_sync_auth_hash));
    body.insert(QStringLiteral("device_id"), device_id_);
    body.insert(QStringLiteral("vault_id"), QString::fromStdString(change->header.vault_id));
    body.insert(QStringLiteral("header_json"), hdrDoc.object());

    const std::uint64_t gen = auth_gen_;
    QNetworkReply* reply = nam_.post(req, QJsonDocument(body).toJson(QJsonDocument::Compact));
    trackReply(reply);
    connect(reply, &QNetworkReply::finished, this, [this, reply, gen, change, newPassword]() {
        reply->deleteLater();
        const int httpCode = reply->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt();
        const QByteArray raw = reply->readAll();
        if (gen != auth_gen_) {
            finishPasswordChange(false, QStringLiteral("操作已被取消。若云端已经更新，请在云同步窗口输入新主密码更新本机"));
            return;
        }
        syncing_ = false;
        if (httpCode == 401) {
            status_text_ = QStringLiteral("主密码未修改");
            finishPasswordChange(false, QStringLiteral("云端拒绝了当前主密码：云端账号的主密码可能已在其他设备修改。本机主密码未改动"));
            return;
        }
        if (httpCode == 409) {
            status_text_ = QStringLiteral("主密码未修改");
            finishPasswordChange(false, QStringLiteral("云端凭据刚被其他设备修改，请稍后重试"));
            return;
        }
        const QString tok =
            QJsonDocument::fromJson(raw).object().value(QStringLiteral("token")).toString();
        if (reply->error() != QNetworkReply::NoError || tok.isEmpty()) {
            status_text_ = QStringLiteral("主密码未修改");
            finishPasswordChange(false, QStringLiteral("无法更新云端，主密码未修改：") +
                                            extract_reply_error(reply, raw));
            return;
        }
        if (!vault_ || !vault_->store() || !vault_->commitMasterPasswordChange(*change, newPassword)) {
            // The server already switched: let the user finish locally with the new password.
            const QString why = vault_ ? vault_->lastError() : QStringLiteral("Vault 未就绪");
            markRemotePasswordChanged();
            finishPasswordChange(false, QStringLiteral("云端已更新为新主密码，但本机保存失败（") + why +
                                            QStringLiteral("）。请在云同步窗口输入新主密码完成本机更新"));
            return;
        }
        token_ = tok;
        remote_password_changed_ = false;
        reauth_attempted_ = false;
        auto_login_backoff_ms_ = 5000;
        auto_login_retry_timer_.stop();
        periodic_sync_timer_.start();
        markLinked();
        finishPasswordChange(true, QStringLiteral("主密码已修改，云端凭据已同步更新；其他设备需输入新主密码后才能继续同步"));
        syncNow();
    });
}

void CloudSyncController::logout() {
    ++auth_gen_;
    abortInflightReplies();
    sse_reconnect_timer_.stop();
    auto_sync_debounce_timer_.stop();
    auto_login_retry_timer_.stop();
    periodic_sync_timer_.stop();
    stopSseStream();
    token_.clear();
    syncing_ = false;
    pending_resync_ = false;
    conflict_retry_count_ = 0;
    reauth_attempted_ = false;
    remote_password_changed_ = false;
    status_text_ = QStringLiteral("已断开云端会话");
    last_error_.clear();
    emit stateChanged();
}

void CloudSyncController::disconnectAccount() {
    logout();
    QSettings settings(QStringLiteral("Krysh"), QStringLiteral("Krysh"));
    settings.remove(QStringLiteral("sync/linkedVaultId"));
    settings.remove(QStringLiteral("sync/linkedServerUrl"));
    settings.remove(QStringLiteral("sync/linkedUsername"));
    status_text_ = QStringLiteral("未开启云同步");
    last_error_.clear();
    emit configChanged();
    emit stateChanged();
}

void CloudSyncController::authenticate(bool isRegister, const QString& url, const QString& user) {
    if (syncing_) return;
    setServerUrl(url);
    setUsername(user);
    last_error_.clear();

    if (!vault_ || !vault_->store()) {
        last_error_ = QStringLiteral("请先用主密码解锁本地 Vault");
        emit stateChanged();
        return;
    }
    const std::string& auth_hash = vault_->store()->sync_auth_hash();
    if (auth_hash.empty()) {
        last_error_ = QStringLiteral("当前解锁方式未派生同步鉴权密钥，请用主密码重新解锁");
        emit stateChanged();
        return;
    }
    if (server_url_.isEmpty() || username_.isEmpty()) {
        last_error_ = QStringLiteral("请填写服务端地址与用户名");
        emit stateChanged();
        return;
    }
    if (!is_secure_or_local_url(server_url_)) {
        last_error_ = QStringLiteral("安全策略拦截：非本机同步服务端必须使用 https://");
        emit stateChanged();
        return;
    }

    const std::uint64_t gen = ++auth_gen_;
    abortInflightReplies();
    syncing_ = true;
    status_text_ = isRegister ? QStringLiteral("正在注册...") : QStringLiteral("正在登录...");
    emit stateChanged();

    const QUrl endpoint(server_url_ + (isRegister ? QStringLiteral("/v1/auth/register")
                                                 : QStringLiteral("/v1/auth/login")));
    QNetworkRequest req(endpoint);
    req.setHeader(QNetworkRequest::ContentTypeHeader, QStringLiteral("application/json"));

    QJsonObject body;
    body.insert(QStringLiteral("username"), username_);
    body.insert(QStringLiteral("auth_hash_hex"), QString::fromStdString(auth_hash));
    body.insert(QStringLiteral("device_id"), device_id_);

    QNetworkReply* reply = nam_.post(req, QJsonDocument(body).toJson(QJsonDocument::Compact));
    trackReply(reply);
    connect(reply, &QNetworkReply::finished, this, [this, reply, gen, isRegister]() {
        reply->deleteLater();
        if (gen != auth_gen_) return;
        const int httpCode = reply->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt();
        const QByteArray raw = reply->readAll();
        const QJsonObject obj = QJsonDocument::fromJson(raw).object();
        if (reply->error() != QNetworkReply::NoError) {
            failSync(QStringLiteral("认证失败"), extract_reply_error(reply, raw));
            // A rejected login may mean the master password was changed on another device.
            if (!isRegister && httpCode == 401) {
                auto_login_retry_timer_.stop();
                periodic_sync_timer_.stop();
                probeRemotePasswordChange(gen);
            } else if (!isRegister && (httpCode == 0 || httpCode >= 500) &&
                       cloudLinked() && !remote_password_changed_) {
                scheduleAutoLoginRetry();
            }
            return;
        }
        token_ = obj.value(QStringLiteral("token")).toString();
        if (token_.isEmpty()) {
            syncing_ = false;
            last_error_ = QStringLiteral("服务端未返回有效令牌");
            status_text_ = QStringLiteral("认证失败");
            emit stateChanged();
            return;
        }
        remote_password_changed_ = false;
        reauth_attempted_ = false;
        auto_login_backoff_ms_ = 5000;
        auto_login_retry_timer_.stop();
        if (!periodic_sync_timer_.isActive()) {
            periodic_sync_timer_.start();
        }
        markLinked();
        status_text_ = QStringLiteral("已连接，正在同步...");
        emit stateChanged();
        uploadHeaderThenSync();
    });
}

void CloudSyncController::syncNow() {
    if (!loggedIn()) {
        last_error_ = QStringLiteral("请先登录云端同步服务端");
        emit stateChanged();
        return;
    }
    if (!vault_ || !vault_->store() || syncing_) {
        return;
    }
    syncing_ = true;
    conflict_retry_count_ = 0;
    last_error_.clear();
    status_text_ = QStringLiteral("正在同步...");
    emit stateChanged();
    uploadHeaderThenSync();
}

void CloudSyncController::uploadHeaderThenSync() {
    if (!vault_ || !vault_->store()) {
        syncing_ = false;
        emit stateChanged();
        return;
    }
    auto hdr_res = crypto::serialize_vault_header(vault_->store()->header());
    if (!hdr_res) {
        syncing_ = false;
        last_error_ = QString::fromStdString(hdr_res.error().message);
        emit stateChanged();
        return;
    }

    QNetworkRequest req(QUrl(server_url_ + QStringLiteral("/v1/vault/header")));
    req.setHeader(QNetworkRequest::ContentTypeHeader, QStringLiteral("application/json"));
    req.setRawHeader("Authorization", "Bearer " + token_.toUtf8());

    QJsonObject body;
    body.insert(QStringLiteral("vault_id"), QString::fromStdString(vault_->store()->vault_id()));
    body.insert(QStringLiteral("header_json"),
                QJsonDocument::fromJson(QByteArray::fromStdString(*hdr_res)).object());

    const std::uint64_t gen = auth_gen_;
    QNetworkReply* reply = nam_.put(req, QJsonDocument(body).toJson(QJsonDocument::Compact));
    trackReply(reply);
    connect(reply, &QNetworkReply::finished, this, [this, reply, gen]() {
        reply->deleteLater();
        if (gen != auth_gen_) return;
        const int httpCode = reply->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt();
        const QByteArray raw = reply->readAll();
        if (httpCode == 401) {
            handleUnauthorized();
            return;
        }
        if (httpCode == 409) {
            markRemotePasswordChanged();
            return;
        }
        if (reply->error() != QNetworkReply::NoError) {
            syncing_ = false;
            pending_resync_ = false;
            last_error_ = extract_reply_error(reply, raw);
            status_text_ = QStringLiteral("同步头部失败");
            emit stateChanged();
            return;
        }
        if (!sse_reply_) {
            startSseStream();
        }
        pullFromServer();
    });
}

void CloudSyncController::pullFromServer(bool pushAfter) {
    if (!vault_ || !vault_->store()) {
        syncing_ = false;
        emit stateChanged();
        return;
    }
    auto cursor_res = vault_->store()->sync_cursor();
    const QString cursor = cursor_res ? QString::fromStdString(*cursor_res) : QStringLiteral("0");

    QNetworkRequest req(QUrl(server_url_ + QStringLiteral("/v1/sync/pull")));
    req.setHeader(QNetworkRequest::ContentTypeHeader, QStringLiteral("application/json"));
    req.setRawHeader("Authorization", "Bearer " + token_.toUtf8());

    QJsonObject body;
    body.insert(QStringLiteral("vault_id"), QString::fromStdString(vault_->store()->vault_id()));
    body.insert(QStringLiteral("cursor"), cursor);
    body.insert(QStringLiteral("limit"), kPullPageLimit);

    const std::uint64_t gen = auth_gen_;
    QNetworkReply* reply = nam_.post(req, QJsonDocument(body).toJson(QJsonDocument::Compact));
    trackReply(reply);
    connect(reply, &QNetworkReply::finished, this, [this, reply, gen, pushAfter, cursor]() {
        reply->deleteLater();
        if (gen != auth_gen_) return;
        const int httpCode = reply->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt();
        const QByteArray raw = reply->readAll();
        if (httpCode == 401) {
            handleUnauthorized();
            return;
        }
        if (reply->error() != QNetworkReply::NoError) {
            syncing_ = false;
            pending_resync_ = false;
            last_error_ = extract_reply_error(reply, raw);
            status_text_ = QStringLiteral("拉取失败");
            emit stateChanged();
            return;
        }

        const QJsonObject obj = QJsonDocument::fromJson(raw).object();
        const QString nextCursor = obj.value(QStringLiteral("next_cursor")).toString();
        const QJsonArray arr = obj.value(QStringLiteral("records")).toArray();
        // Older servers return everything at once and omit has_more.
        const bool hasMore = obj.value(QStringLiteral("has_more")).toBool(false);

        if (!arr.isEmpty() && vault_ && vault_->store()) {
            std::vector<sync::SyncRecord> records;
            records.reserve(static_cast<std::size_t>(arr.size()));
            for (const QJsonValue& v : arr) {
                sync::SyncRecord rec;
                if (!parse_sync_record_json(v.toObject(), rec)) {
                    syncing_ = false;
                    last_error_ = QStringLiteral("远端存在格式异常的密文记录，已中止推进同步游标");
                    status_text_ = QStringLiteral("拉取数据异常");
                    emit stateChanged();
                    return;
                }
                records.push_back(std::move(rec));
            }
            auto apply_res = vault_->store()->apply_remote_records(records);
            if (!apply_res) {
                syncing_ = false;
                last_error_ = QString::fromStdString(apply_res.error().message);
                status_text_ = QStringLiteral("密文验证失败");
                emit stateChanged();
                return;
            }
            if (auto mark_res = vault_->store()->mark_records_synced(
                    std::span<const std::string>{}, nextCursor.toStdString());
                !mark_res) {
                syncing_ = false;
                last_error_ = QString::fromStdString(mark_res.error().message);
                status_text_ = QStringLiteral("更新同步游标失败");
                emit stateChanged();
                return;
            }
            vault_->refreshAll();
        } else if (!nextCursor.isEmpty() && vault_ && vault_->store()) {
            if (auto mark_res = vault_->store()->mark_records_synced(
                    std::span<const std::string>{}, nextCursor.toStdString());
                !mark_res) {
                syncing_ = false;
                last_error_ = QString::fromStdString(mark_res.error().message);
                status_text_ = QStringLiteral("更新同步游标失败");
                emit stateChanged();
                return;
            }
        }

        if (!nextCursor.isEmpty()) {
            last_pulled_cursor_ = nextCursor;
        }
        if (hasMore && !nextCursor.isEmpty() && nextCursor != cursor) {
            status_text_ = QStringLiteral("正在拉取云端数据...");
            emit stateChanged();
            pullFromServer(pushAfter);
            return;
        }
        if (pushAfter) {
            pushDirtyToServer();
        } else {
            finishSyncCycle(QStringLiteral("云端已同步"));
        }
    });
}

void CloudSyncController::pushDirtyToServer() {
    if (!vault_ || !vault_->store()) {
        syncing_ = false;
        emit stateChanged();
        return;
    }
    auto dirty_res = vault_->store()->list_dirty_sync_records();
    if (!dirty_res) {
        syncing_ = false;
        last_error_ = QString::fromStdString(dirty_res.error().message);
        emit stateChanged();
        return;
    }

    if (dirty_res->empty()) {
        finishSyncCycle(QStringLiteral("云端已是最新状态"));
        return;
    }

    std::vector<std::pair<std::string, std::uint64_t>> pushedVersions;
    pushedVersions.reserve(std::min(dirty_res->size(), kPushBatchMaxRecords));
    QJsonArray arr;
    std::size_t batchBytes = 0;
    for (const auto& rec : *dirty_res) {
        // Base64 grows payloads by 4/3; leave room for the JSON envelope of each record.
        const std::size_t recBytes = rec.payload.ciphertext.size() * 4 / 3 + 512;
        if (!pushedVersions.empty() && (pushedVersions.size() >= kPushBatchMaxRecords ||
                                        batchBytes + recBytes > kPushBatchMaxBytes)) {
            break;
        }
        batchBytes += recBytes;
        pushedVersions.emplace_back(rec.id, rec.version);
        QJsonObject item;
        item.insert(QStringLiteral("id"), QString::fromStdString(rec.id));
        item.insert(QStringLiteral("vault_id"), QString::fromStdString(rec.vault_id));
        item.insert(QStringLiteral("entity_type"),
                    QString::fromUtf8(model::to_string(rec.entity_type).data(),
                                      static_cast<qsizetype>(model::to_string(rec.entity_type).size())));
        item.insert(QStringLiteral("schema_version"), static_cast<int>(rec.schema_version));
        item.insert(QStringLiteral("version"), static_cast<qint64>(rec.version));
        item.insert(QStringLiteral("base_version"), static_cast<qint64>(rec.base_version));
        item.insert(QStringLiteral("updated_at_ms"), static_cast<qint64>(rec.updated_at_ms));
        if (rec.deleted_at_ms.has_value()) {
            item.insert(QStringLiteral("deleted_at_ms"), static_cast<qint64>(*rec.deleted_at_ms));
        } else {
            item.insert(QStringLiteral("deleted_at_ms"), QJsonValue::Null);
        }
        item.insert(QStringLiteral("key_version"), static_cast<int>(rec.key_version));
        item.insert(QStringLiteral("nonce_b64"),
                    QString::fromStdString(crypto::to_base64(rec.payload.nonce)));
        item.insert(QStringLiteral("ciphertext_b64"),
                    QString::fromStdString(crypto::to_base64(rec.payload.ciphertext)));
        arr.append(item);
    }

    QNetworkRequest req(QUrl(server_url_ + QStringLiteral("/v1/sync/push")));
    req.setHeader(QNetworkRequest::ContentTypeHeader, QStringLiteral("application/json"));
    req.setRawHeader("Authorization", "Bearer " + token_.toUtf8());

    QJsonObject body;
    body.insert(QStringLiteral("vault_id"), QString::fromStdString(vault_->store()->vault_id()));
    body.insert(QStringLiteral("records"), arr);

    const bool truncated = pushedVersions.size() < dirty_res->size();
    const std::uint64_t gen = auth_gen_;
    QNetworkReply* reply = nam_.post(req, QJsonDocument(body).toJson(QJsonDocument::Compact));
    trackReply(reply);
    connect(reply, &QNetworkReply::finished, this,
            [this, reply, gen, truncated, pushedVersions = std::move(pushedVersions)]() {
        reply->deleteLater();
        if (gen != auth_gen_) return;
        const int httpCode =
            reply->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt();
        const QByteArray raw = reply->readAll();
        if (httpCode == 401) {
            handleUnauthorized();
            return;
        }
        const QJsonObject obj = QJsonDocument::fromJson(raw).object();
        if ((reply->error() != QNetworkReply::NoError && httpCode != 409) ||
            (httpCode != 200 && httpCode != 409)) {
            syncing_ = false;
            pending_resync_ = false;
            last_error_ = extract_reply_error(reply, raw);
            status_text_ = QStringLiteral("上传失败");
            emit stateChanged();
            return;
        }

        const QJsonArray accepted = obj.value(QStringLiteral("accepted_ids")).toArray();
        const QJsonArray conflicts = obj.value(QStringLiteral("conflicts")).toArray();
        const QString newCursor = obj.value(QStringLiteral("new_cursor")).toString();

        if (!accepted.isEmpty() && vault_ && vault_->store()) {
            std::vector<std::pair<std::string, std::uint64_t>> idVers;
            for (const QJsonValue& v : accepted) {
                const std::string aid = v.toString().toStdString();
                for (const auto& pv : pushedVersions) {
                    if (pv.first == aid) {
                        idVers.push_back(pv);
                        break;
                    }
                }
            }
            // Never advance pull sync_cursor using push's new_cursor, otherwise records
            // pushed by other devices between our pull and push would be permanently skipped.
            if (auto mark_res = vault_->store()->mark_records_synced(idVers, ""); !mark_res) {
                syncing_ = false;
                last_error_ = QString::fromStdString(mark_res.error().message);
                status_text_ = QStringLiteral("更新本地同步状态失败");
                emit stateChanged();
                return;
            }
        }

        if (!conflicts.isEmpty() && vault_ && vault_->store()) {
            std::vector<sync::SyncRecord> srvRecords;
            for (const QJsonValue& cv : conflicts) {
                sync::SyncRecord rec;
                if (parse_sync_record_json(
                        cv.toObject().value(QStringLiteral("server_record")).toObject(), rec)) {
                    srvRecords.push_back(std::move(rec));
                }
            }
            if (!srvRecords.empty()) {
                auto apply_res = vault_->store()->apply_remote_records(srvRecords);
                if (!apply_res) {
                    syncing_ = false;
                    last_error_ = QString::fromStdString(apply_res.error().message);
                    status_text_ = QStringLiteral("冲突密文应用失败");
                    emit stateChanged();
                    return;
                }
                vault_->refreshAll();
                if (conflict_retry_count_ < 2) {
                    auto remaining = vault_->store()->list_dirty_sync_records();
                    if (remaining && !remaining->empty()) {
                        ++conflict_retry_count_;
                        pushDirtyToServer();
                        return;
                    }
                }
            }
        }

        // More dirty records than fit in one batch: keep going while batches make progress.
        if (truncated && !accepted.isEmpty()) {
            pushDirtyToServer();
            return;
        }

        if (!newCursor.isEmpty() && newCursor != last_pulled_cursor_) {
            pullFromServer(false);
            return;
        }

        finishSyncCycle(QStringLiteral("上传 %1 条密文，冲突 %2 条")
                            .arg(accepted.size())
                            .arg(conflicts.size()));
    });
}

void CloudSyncController::startSseStream() {
    stopSseStream();
    sse_reconnect_timer_.stop();
    if (!loggedIn() || !vault_ || !vault_->store()) {
        return;
    }

    const QString vid = QString::fromStdString(vault_->store()->vault_id());
    QNetworkRequest req(
        QUrl(server_url_ + QStringLiteral("/v1/sync/events?vault_id=") + vid));
    req.setRawHeader("Authorization", "Bearer " + token_.toUtf8());
    req.setRawHeader("Accept", "text/event-stream");

    const std::uint64_t gen = auth_gen_;
    sse_buffer_.clear();
    sse_reply_ = nam_.get(req);
    QNetworkReply* activeReply = sse_reply_;
    connect(activeReply, &QNetworkReply::readyRead, this, [this, activeReply, gen]() {
        if (!activeReply || gen != auth_gen_) return;
        sse_backoff_ms_ = 2000;
        sse_buffer_.append(activeReply->readAll());
        if (sse_buffer_.size() > kMaxSseBufferBytes) {
            sse_buffer_.clear();
            activeReply->abort();
            return;
        }
        while (true) {
            int sep = sse_buffer_.indexOf("\n\n");
            int sepLen = 2;
            const int crlfSep = sse_buffer_.indexOf("\r\n\r\n");
            if (crlfSep >= 0 && (sep < 0 || crlfSep < sep)) {
                sep = crlfSep;
                sepLen = 4;
            }
            if (sep < 0) break;
            const QByteArray frame = sse_buffer_.left(sep);
            sse_buffer_.remove(0, sep + sepLen);
            if (frame.contains("event: sync")) {
                if (syncing_) {
                    pending_resync_ = true;
                } else {
                    syncNow();
                }
            }
        }
    });
    connect(activeReply, &QNetworkReply::finished, this, [this, activeReply, gen]() {
        if (sse_reply_ == activeReply) {
            sse_reply_ = nullptr;
        }
        const int httpCode =
            activeReply->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt();
        activeReply->deleteLater();
        if (gen != auth_gen_) return;
        if (httpCode == 401) {
            handleUnauthorized();
            return;
        }
        if (loggedIn()) {
            sse_reconnect_timer_.start(sse_backoff_ms_);
            sse_backoff_ms_ = std::min(60000, sse_backoff_ms_ * 2);
        }
    });
}

void CloudSyncController::stopSseStream() {
    sse_buffer_.clear();
    if (sse_reply_) {
        QNetworkReply* old = sse_reply_;
        sse_reply_ = nullptr;
        old->abort();
        old->deleteLater();
    }
}

}  // namespace krysh::win
