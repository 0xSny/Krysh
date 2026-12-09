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
#include <sodium.h>

namespace krysh::win {
namespace {

constexpr qsizetype kMaxSseBufferBytes = 1024 * 1024;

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
    sse_reconnect_timer_.setSingleShot(true);
    connect(&sse_reconnect_timer_, &QTimer::timeout, this, [this]() {
        if (loggedIn()) {
            startSseStream();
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
    pending_resync_ = false;
    conflict_retry_count_ = 0;
    last_error_ = QStringLiteral("云端登录已过期，请重新登录");
    status_text_ = QStringLiteral("登录已过期");
    emit stateChanged();
}

void CloudSyncController::finishSyncCycle(const QString& summary) {
    syncing_ = false;
    conflict_retry_count_ = 0;
    status_text_ = QStringLiteral("云端已同步");
    emit stateChanged();
    emit syncCompleted(summary);
    if (pending_resync_ && loggedIn() && vault_ && vault_->store()) {
        pending_resync_ = false;
        syncNow();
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

    const std::uint64_t gen = ++auth_gen_;
    abortInflightReplies();
    syncing_ = true;
    status_text_ = QStringLiteral("正在获取云端 KDF 参数...");
    emit stateChanged();

    QNetworkRequest preReq(QUrl(server_url_ + QStringLiteral("/v1/auth/prelogin")));
    preReq.setHeader(QNetworkRequest::ContentTypeHeader, QStringLiteral("application/json"));
    QJsonObject preBody;
    preBody.insert(QStringLiteral("username"), username_);

    QNetworkReply* preReply = nam_.post(preReq, QJsonDocument(preBody).toJson(QJsonDocument::Compact));
    trackReply(preReply);
    connect(preReply, &QNetworkReply::finished, this,
            [this, preReply, gen, masterPassword, rememberWithDpapi]() {
                preReply->deleteLater();
                if (gen != auth_gen_) return;
                const QByteArray raw = preReply->readAll();
                if (preReply->error() != QNetworkReply::NoError) {
                    syncing_ = false;
                    last_error_ = extract_reply_error(preReply, raw);
                    status_text_ = QStringLiteral("获取云端参数失败");
                    emit stateChanged();
                    return;
                }

                auto paramsRes = crypto::deserialize_prelogin_params(
                    std::string_view(raw.constData(), static_cast<std::size_t>(raw.size())));
                if (!paramsRes) {
                    syncing_ = false;
                    last_error_ = QString::fromStdString(paramsRes.error().message);
                    status_text_ = QStringLiteral("解析云端参数失败");
                    emit stateChanged();
                    return;
                }

                QByteArray pwU8 = masterPassword.toUtf8();
                auto authHashRes = crypto::derive_sync_auth_hash_from_prelogin(
                    std::string_view(pwU8.constData(), static_cast<std::size_t>(pwU8.size())),
                    *paramsRes);
                if (!pwU8.isEmpty()) {
                    sodium_memzero(pwU8.data(), static_cast<std::size_t>(pwU8.size()));
                    pwU8.clear();
                }
                if (!authHashRes) {
                    syncing_ = false;
                    last_error_ = QString::fromStdString(authHashRes.error().message);
                    status_text_ = QStringLiteral("派生认证密钥失败");
                    emit stateChanged();
                    return;
                }

                const QString vaultId = QString::fromStdString(paramsRes->vault_id);
                status_text_ = QStringLiteral("正在验证云端账号...");
                emit stateChanged();

                QNetworkRequest loginReq(QUrl(server_url_ + QStringLiteral("/v1/auth/login")));
                loginReq.setHeader(QNetworkRequest::ContentTypeHeader, QStringLiteral("application/json"));
                QJsonObject loginBody;
                loginBody.insert(QStringLiteral("username"), username_);
                loginBody.insert(QStringLiteral("auth_hash_hex"),
                                 QString::fromStdString(*authHashRes));
                loginBody.insert(QStringLiteral("device_id"), device_id_);

                QNetworkReply* loginReply =
                    nam_.post(loginReq, QJsonDocument(loginBody).toJson(QJsonDocument::Compact));
                trackReply(loginReply);
                connect(loginReply, &QNetworkReply::finished, this,
                        [this, loginReply, gen, vaultId, masterPassword, rememberWithDpapi]() {
                            loginReply->deleteLater();
                            if (gen != auth_gen_) return;
                            const QByteArray lRaw = loginReply->readAll();
                            const QJsonObject lObj = QJsonDocument::fromJson(lRaw).object();
                            if (loginReply->error() != QNetworkReply::NoError) {
                                syncing_ = false;
                                last_error_ = extract_reply_error(loginReply, lRaw);
                                status_text_ = QStringLiteral("云端认证失败");
                                emit stateChanged();
                                return;
                            }
                            const QString tok = lObj.value(QStringLiteral("token")).toString();
                            if (tok.isEmpty()) {
                                syncing_ = false;
                                last_error_ = QStringLiteral("服务端未返回有效令牌");
                                status_text_ = QStringLiteral("云端认证失败");
                                emit stateChanged();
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
                                    [this, hdrReply, gen, tok, masterPassword, rememberWithDpapi]() {
                                        hdrReply->deleteLater();
                                        if (gen != auth_gen_) return;
                                        const QByteArray hRaw = hdrReply->readAll();
                                        if (hdrReply->error() != QNetworkReply::NoError) {
                                            syncing_ = false;
                                            last_error_ = extract_reply_error(hdrReply, hRaw);
                                            status_text_ = QStringLiteral("下载云端密钥头失败");
                                            emit stateChanged();
                                            return;
                                        }
                                        if (!vault_ ||
                                            !vault_->restoreFromRemoteHeader(
                                                QString::fromUtf8(hRaw), masterPassword,
                                                rememberWithDpapi)) {
                                            syncing_ = false;
                                            last_error_ = vault_ ? vault_->lastError()
                                                                 : QStringLiteral("Vault 未就绪");
                                            status_text_ = QStringLiteral("解密云端 Vault 失败");
                                            emit stateChanged();
                                            return;
                                        }
                                        token_ = tok;
                                        status_text_ = QStringLiteral("已恢复，正在拉取同步数据...");
                                        emit stateChanged();
                                        pullFromServer(true);
                                        startSseStream();
                                    });
                        });
            });
}

void CloudSyncController::logout() {
    ++auth_gen_;
    abortInflightReplies();
    sse_reconnect_timer_.stop();
    stopSseStream();
    token_.clear();
    syncing_ = false;
    pending_resync_ = false;
    conflict_retry_count_ = 0;
    status_text_ = QStringLiteral("已退出云端会话");
    last_error_.clear();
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
    connect(reply, &QNetworkReply::finished, this, [this, reply, gen]() {
        reply->deleteLater();
        if (gen != auth_gen_) return;
        const QByteArray raw = reply->readAll();
        const QJsonObject obj = QJsonDocument::fromJson(raw).object();
        if (reply->error() != QNetworkReply::NoError) {
            syncing_ = false;
            last_error_ = extract_reply_error(reply, raw);
            status_text_ = QStringLiteral("认证失败");
            emit stateChanged();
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
        status_text_ = QStringLiteral("已登录，正在同步...");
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
        if (reply->error() != QNetworkReply::NoError) {
            syncing_ = false;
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

    const std::uint64_t gen = auth_gen_;
    QNetworkReply* reply = nam_.post(req, QJsonDocument(body).toJson(QJsonDocument::Compact));
    trackReply(reply);
    connect(reply, &QNetworkReply::finished, this, [this, reply, gen, pushAfter]() {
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
            last_error_ = extract_reply_error(reply, raw);
            status_text_ = QStringLiteral("拉取失败");
            emit stateChanged();
            return;
        }

        const QJsonObject obj = QJsonDocument::fromJson(raw).object();
        const QString nextCursor = obj.value(QStringLiteral("next_cursor")).toString();
        const QJsonArray arr = obj.value(QStringLiteral("records")).toArray();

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
    pushedVersions.reserve(dirty_res->size());
    QJsonArray arr;
    for (const auto& rec : *dirty_res) {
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

    const std::uint64_t gen = auth_gen_;
    QNetworkReply* reply = nam_.post(req, QJsonDocument(body).toJson(QJsonDocument::Compact));
    trackReply(reply);
    connect(reply, &QNetworkReply::finished, this,
            [this, reply, gen, pushedVersions = std::move(pushedVersions)]() {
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
