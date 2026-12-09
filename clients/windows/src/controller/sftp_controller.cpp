#include "controller/sftp_controller.hpp"

#include "krysh/core/utf8_path.hpp"
#include "krysh/ssh/known_hosts_verifier.hpp"

#include <QDir>
#include <QFileInfo>
#include <QMetaObject>
#include <QStandardPaths>
#include <QVariantMap>
#include <chrono>
#include <unordered_set>

namespace krysh::win {
namespace {

QString format_bytes(std::uint64_t bytes) {
    if (bytes < 1024ULL) return QStringLiteral("%1 B").arg(bytes);
    if (bytes < 1024ULL * 1024ULL) return QStringLiteral("%1 KB").arg(bytes / 1024.0, 0, 'f', 1);
    if (bytes < 1024ULL * 1024ULL * 1024ULL)
        return QStringLiteral("%1 MB").arg(bytes / (1024.0 * 1024.0), 0, 'f', 1);
    return QStringLiteral("%1 GB").arg(bytes / (1024.0 * 1024.0 * 1024.0), 0, 'f', 2);
}

QString join_remote(const QString& dir, const QString& name) {
    if (dir.isEmpty() || dir == QLatin1String("/")) {
        return QLatin1Char('/') + name;
    }
    if (dir.endsWith(QLatin1Char('/'))) {
        return dir + name;
    }
    return dir + QLatin1Char('/') + name;
}

QString parent_remote(const QString& path) {
    if (path.isEmpty() || path == QLatin1String("/")) {
        return QStringLiteral("/");
    }
    QString p = path;
    while (p.size() > 1 && p.endsWith(QLatin1Char('/'))) {
        p.chop(1);
    }
    const qsizetype slash = p.lastIndexOf(QLatin1Char('/'));
    if (slash <= 0) {
        return QStringLiteral("/");
    }
    return p.left(slash);
}

std::filesystem::path to_fs_path(const QString& p) {
    const QByteArray u8 = p.toUtf8();
    return krysh::utf8_to_path(
        std::string_view(u8.constData(), static_cast<std::size_t>(u8.size())));
}

bool is_safe_windows_filename(const QString& name) {
    if (name.isEmpty() || name == QLatin1String(".") || name == QLatin1String("..")) {
        return false;
    }
    if (name.endsWith(QLatin1Char(' ')) || name.endsWith(QLatin1Char('.'))) {
        return false;
    }
    for (QChar ch : name) {
        const ushort u = ch.unicode();
        if (u < 32 || ch == QLatin1Char('/') || ch == QLatin1Char('\\') || ch == QLatin1Char(':') ||
            ch == QLatin1Char('<') || ch == QLatin1Char('>') || ch == QLatin1Char('"') ||
            ch == QLatin1Char('|') || ch == QLatin1Char('?') || ch == QLatin1Char('*')) {
            return false;
        }
    }
    const qsizetype dot = name.indexOf(QLatin1Char('.'));
    const QString stem = (dot >= 0 ? name.left(dot) : name).toUpper();
    if (stem == QLatin1String("CON") || stem == QLatin1String("PRN") ||
        stem == QLatin1String("AUX") || stem == QLatin1String("NUL")) {
        return false;
    }
    if ((stem.startsWith(QLatin1String("COM")) || stem.startsWith(QLatin1String("LPT"))) &&
        stem.size() == 4 && stem[3] >= QLatin1Char('1') && stem[3] <= QLatin1Char('9')) {
        return false;
    }
    return true;
}

QVariantList to_entry_variant_list(const std::vector<ssh::SftpEntry>& items) {
    QVariantList entries;
    entries.reserve(static_cast<qsizetype>(items.size()));
    for (const auto& e : items) {
        QVariantMap m;
        m.insert(QStringLiteral("name"), QString::fromStdString(e.name));
        m.insert(QStringLiteral("fullPath"), QString::fromStdString(e.full_path));
        m.insert(QStringLiteral("isDir"), e.is_dir);
        m.insert(QStringLiteral("isSymlink"), e.is_symlink);
        m.insert(QStringLiteral("size"), static_cast<qint64>(e.size));
        m.insert(QStringLiteral("sizeText"),
                 e.is_dir ? QStringLiteral("目录") : format_bytes(e.size));
        entries.append(m);
    }
    return entries;
}

}  // namespace

SftpController::SftpController(VaultController* vault, QObject* parent)
    : QObject(parent), vault_(vault) {
    local_path_ = QStandardPaths::writableLocation(QStandardPaths::HomeLocation);
    if (local_path_.isEmpty()) {
        local_path_ = QDir::homePath();
    }
    refreshLocal();
    worker_thread_ = std::thread(&SftpController::workerLoop, this);
}

SftpController::~SftpController() {
    if (active_cancel_) {
        active_cancel_->store(true, std::memory_order_release);
    }
    stop_worker_.store(true, std::memory_order_release);
    {
        std::lock_guard lock(queue_mutex_);
        task_queue_.clear();
    }
    {
        std::lock_guard lock(hk_mutex_);
        hk_cancelled_ = true;
        hk_accepted_ = false;
        hk_resolved_ = true;
        hk_cv_.notify_all();
    }
    queue_cv_.notify_all();
    if (worker_thread_.joinable()) {
        worker_thread_.join();
    }
}

void SftpController::enqueueTask(std::function<void()> task) {
    {
        std::lock_guard lock(queue_mutex_);
        task_queue_.push_back(std::move(task));
    }
    queue_cv_.notify_one();
}

void SftpController::workerLoop() {
    while (true) {
        std::function<void()> task;
        {
            std::unique_lock lock(queue_mutex_);
            queue_cv_.wait(lock, [this]() {
                return stop_worker_.load(std::memory_order_acquire) || !task_queue_.empty();
            });
            if (stop_worker_.load(std::memory_order_acquire)) {
                break;
            }
            task = std::move(task_queue_.front());
            task_queue_.pop_front();
        }
        if (task) {
            task();
        }
    }
    client_.disconnect();
}

void SftpController::setBusy(bool b, const QString& status) {
    QMetaObject::invokeMethod(
        this,
        [this, b, status]() {
            busy_ = b;
            if (!status.isEmpty()) {
                status_text_ = status;
            }
            emit stateChanged();
        },
        Qt::QueuedConnection);
}

void SftpController::postProgress(double ratio, const QString& text) {
    QMetaObject::invokeMethod(
        this,
        [this, ratio, text]() {
            transfer_progress_ = ratio;
            transfer_text_ = text;
            emit progressChanged();
        },
        Qt::QueuedConnection);
}

void SftpController::setLocalPath(const QString& path) {
    QDir dir(path);
    if (!dir.exists()) {
        emit errorOccurred(QStringLiteral("本地目录不存在"));
        return;
    }
    local_path_ = QDir::cleanPath(dir.absolutePath());
    refreshLocal();
}

void SftpController::localGoUp() {
    QDir dir(local_path_);
    if (dir.cdUp()) {
        local_path_ = QDir::cleanPath(dir.absolutePath());
        refreshLocal();
    }
}

void SftpController::refreshLocal() {
    local_entries_.clear();
    QDir dir(local_path_);
    const QFileInfoList list = dir.entryInfoList(
        QDir::AllEntries | QDir::NoDotAndDotDot, QDir::DirsFirst | QDir::Name | QDir::IgnoreCase);
    for (const QFileInfo& fi : list) {
        QVariantMap m;
        m.insert(QStringLiteral("name"), fi.fileName());
        m.insert(QStringLiteral("fullPath"), fi.absoluteFilePath());
        m.insert(QStringLiteral("isDir"), fi.isDir());
        m.insert(QStringLiteral("size"), static_cast<qint64>(fi.size()));
        m.insert(QStringLiteral("sizeText"), fi.isDir() ? QStringLiteral("目录")
                                                        : format_bytes(static_cast<std::uint64_t>(fi.size())));
        local_entries_.append(m);
    }
    emit localChanged();
}

void SftpController::connectHost(const QString& hostId) {
    if (!vault_ || !vault_->store()) {
        emit errorOccurred(QStringLiteral("请先解锁加密库"));
        return;
    }

    auto host_res = vault_->store()->get_host(hostId.toStdString());
    if (!host_res) {
        emit errorOccurred(QString::fromStdString(host_res.error().message));
        return;
    }
    const auto& h = host_res->data;

    auto populate_auth = [&](const model::HostEntity& ent, auto& out) -> bool {
        out.host = ent.hostname;
        out.port = ent.port;
        out.username = ent.username;
        out.auth_method = ent.auth_method;
        if (ent.auth_method == model::AuthMethod::Password) {
            if (ent.password.has_value()) out.password = *ent.password;
            return true;
        }
        if (ent.auth_method == model::AuthMethod::PublicKey) {
            if (!ent.ssh_key_id.has_value()) {
                emit errorOccurred(QStringLiteral("主机 %1 未绑定 SSH 私钥")
                                       .arg(QString::fromStdString(ent.label)));
                return false;
            }
            auto key_res = vault_->store()->get_ssh_key(*ent.ssh_key_id);
            if (!key_res) {
                emit errorOccurred(QStringLiteral("找不到主机 %1 关联的 SSH 私钥")
                                       .arg(QString::fromStdString(ent.label)));
                return false;
            }
            out.private_key_pem = key_res->data.private_key_pem;
            if (key_res->data.passphrase.has_value()) {
                out.passphrase = *key_res->data.passphrase;
            }
            return true;
        }
        return false;
    };

    ssh::SshConnectConfig cfg;
    if (!populate_auth(h, cfg)) {
        return;
    }

    std::unordered_set<std::string> visited;
    visited.insert(host_res->meta.id);
    std::optional<std::string> next_jump = h.jump_host_id;
    while (next_jump && !next_jump->empty()) {
        if (!visited.insert(*next_jump).second) {
            emit errorOccurred(QStringLiteral("检测到跳板机循环引用"));
            return;
        }
        auto jh_res = vault_->store()->get_host(*next_jump);
        if (!jh_res) {
            emit errorOccurred(QStringLiteral("找不到跳板机配置"));
            return;
        }
        ssh::SshHopConfig hop;
        if (!populate_auth(jh_res->data, hop)) {
            return;
        }
        cfg.jump_hosts.push_back(std::move(hop));
        next_jump = jh_res->data.jump_host_id;
    }
    std::reverse(cfg.jump_hosts.begin(), cfg.jump_hosts.end());

    std::vector<model::KnownHostEntity> kh_snapshot;
    if (auto kh_res = vault_->store()->list_known_hosts(false); kh_res) {
        for (const auto& item : *kh_res) {
            kh_snapshot.push_back(item.data);
        }
    }

    {
        std::lock_guard lock(hk_mutex_);
        hk_cancelled_ = false;
        hk_waiting_ = false;
        hk_resolved_ = false;
        hk_accepted_ = false;
    }

    if (busy_) {
        return;
    }
    busy_ = true;
    status_text_ = QStringLiteral("正在连接 SFTP...");
    emit stateChanged();

    const QString label = QString::fromStdString(h.label);
    enqueueTask([this, cfg = std::move(cfg), kh_snapshot = std::move(kh_snapshot), label]() mutable {

        auto verify_cb = [this, &kh_snapshot](const ssh::HostKeyInfo& info) -> bool {
            const auto check = ssh::verify_host_key(kh_snapshot, info);
            if (check.status == ssh::HostKeyStatus::Trusted) {
                return true;
            }
            std::unique_lock lock(hk_mutex_);
            if (stop_worker_.load(std::memory_order_acquire) || hk_cancelled_) {
                return false;
            }
            hk_waiting_ = true;
            hk_resolved_ = false;
            hk_accepted_ = false;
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

            const QString expFp = check.expected_fingerprint_sha256
                                      ? QString::fromStdString(*check.expected_fingerprint_sha256)
                                      : QString();
            const int statusInt = static_cast<int>(check.status);
            QMetaObject::invokeMethod(
                this,
                [this, statusInt, hkHost, hkPort, hkAlg, hkFp, hkPk, expFp]() {
                    emit hostKeyVerificationNeeded(statusInt, hkHost, hkPort, hkAlg, hkFp, hkPk,
                                                   expFp);
                },
                Qt::QueuedConnection);

            hk_cv_.wait(lock, [this]() {
                return hk_resolved_ || hk_cancelled_ || stop_worker_.load(std::memory_order_acquire);
            });
            hk_waiting_ = false;
            return !hk_cancelled_ && !stop_worker_.load(std::memory_order_acquire) && hk_accepted_;
        };

        auto conn_res = client_.connect(std::move(cfg), verify_cb);
        if (!conn_res) {
            const QString err = QString::fromStdString(conn_res.error().message);
            QMetaObject::invokeMethod(
                this,
                [this, err]() {
                    connected_ = false;
                    busy_ = false;
                    status_text_ = QStringLiteral("连接失败");
                    current_host_label_.clear();
                    emit stateChanged();
                    emit errorOccurred(err);
                },
                Qt::QueuedConnection);
            return;
        }

        auto home_res = client_.real_path(".");
        const std::string start_dir = home_res ? *home_res : "/";
        auto list_res = client_.list_dir(start_dir);

        QVariantList entries;
        QString listErr;
        if (list_res) {
            entries = to_entry_variant_list(*list_res);
        } else {
            listErr = QString::fromStdString(list_res.error().message);
        }

        const QString qdir = QString::fromStdString(start_dir);
        QMetaObject::invokeMethod(
            this,
            [this, label, qdir, entries, listErr]() {
                connected_ = true;
                busy_ = false;
                current_host_label_ = label;
                status_text_ = QStringLiteral("已连接");
                remote_path_ = qdir;
                remote_entries_ = entries;
                emit stateChanged();
                emit remoteChanged();
                if (!listErr.isEmpty()) {
                    emit errorOccurred(listErr);
                }
            },
            Qt::QueuedConnection);
    });
}

void SftpController::disconnect() {
    {
        std::lock_guard lock(hk_mutex_);
        hk_cancelled_ = true;
        hk_accepted_ = false;
        hk_resolved_ = true;
        hk_cv_.notify_all();
    }
    if (active_cancel_) {
        active_cancel_->store(true, std::memory_order_release);
    }
    enqueueTask([this]() {
        client_.disconnect();
        QMetaObject::invokeMethod(
            this,
            [this]() {
                connected_ = false;
                busy_ = false;
                current_host_label_.clear();
                status_text_ = QStringLiteral("未连接");
                remote_entries_.clear();
                transfer_progress_ = 0.0;
                transfer_text_.clear();
                emit stateChanged();
                emit remoteChanged();
                emit progressChanged();
            },
            Qt::QueuedConnection);
    });
}

void SftpController::setRemotePath(const QString& path) {
    if (!connected_ || busy_) return;
    busy_ = true;
    status_text_ = QStringLiteral("读取目录中...");
    emit stateChanged();
    const QString target = path.trimmed().isEmpty() ? QStringLiteral("/") : path.trimmed();
    enqueueTask([this, target]() {
        auto list_res = client_.list_dir(target.toStdString());
        if (!list_res) {
            const QString err = QString::fromStdString(list_res.error().message);
            const bool stillConn = client_.is_connected();
            QMetaObject::invokeMethod(
                this,
                [this, err, stillConn]() {
                    busy_ = false;
                    connected_ = stillConn;
                    status_text_ = stillConn ? QStringLiteral("已连接") : QStringLiteral("连接已断开");
                    emit stateChanged();
                    emit errorOccurred(err);
                },
                Qt::QueuedConnection);
            return;
        }
        const QVariantList entries = to_entry_variant_list(*list_res);
        QMetaObject::invokeMethod(
            this,
            [this, target, entries]() {
                remote_path_ = target;
                remote_entries_ = entries;
                busy_ = false;
                status_text_ = QStringLiteral("已连接");
                emit remoteChanged();
                emit stateChanged();
            },
            Qt::QueuedConnection);
    });
}

void SftpController::remoteGoUp() {
    setRemotePath(parent_remote(remote_path_));
}

void SftpController::refreshRemote() {
    setRemotePath(remote_path_);
}

void SftpController::uploadLocalFile(const QString& localFullPath, const QString& fileName) {
    if (!connected_ || busy_) return;
    busy_ = true;
    status_text_ = QStringLiteral("正在上传 %1...").arg(fileName);
    emit stateChanged();
    const QString remoteTarget = join_remote(remote_path_, fileName);
    auto token = std::make_shared<std::atomic<bool>>(false);
    active_cancel_ = token;
    enqueueTask([this, localFullPath, remoteTarget, fileName, token]() {
        postProgress(0.0, QStringLiteral("上传: %1").arg(fileName));

        auto lastEmit = std::chrono::steady_clock::now() - std::chrono::milliseconds(100);
        auto res = client_.upload_file(
            to_fs_path(localFullPath), remoteTarget.toStdString(),
            [this, fileName, &lastEmit](std::uint64_t done, std::uint64_t total) {
                const auto now = std::chrono::steady_clock::now();
                if (done < total &&
                    now - lastEmit < std::chrono::milliseconds(60)) {
                    return;
                }
                lastEmit = now;
                const double ratio =
                    (total > 0) ? static_cast<double>(done) / static_cast<double>(total) : 0.0;
                postProgress(ratio, QStringLiteral("上传 %1 (%2 / %3)")
                                        .arg(fileName, format_bytes(done), format_bytes(total)));
            },
            token.get());

        if (!res) {
            const QString err = QString::fromStdString(res.error().message);
            const bool stillConn = client_.is_connected();
            postProgress(0.0, {});
            QMetaObject::invokeMethod(
                this,
                [this, err, stillConn]() {
                    busy_ = false;
                    connected_ = stillConn;
                    status_text_ = stillConn ? QStringLiteral("已连接") : QStringLiteral("连接已断开");
                    emit stateChanged();
                    emit errorOccurred(err);
                },
                Qt::QueuedConnection);
            return;
        }
        postProgress(1.0, QStringLiteral("上传完成: %1").arg(fileName));
        setBusy(false, QStringLiteral("已连接"));
        QMetaObject::invokeMethod(this, &SftpController::refreshRemote, Qt::QueuedConnection);
    });
}

void SftpController::downloadRemoteFile(const QString& remoteFullPath, const QString& fileName) {
    if (!connected_ || busy_) return;
    if (!is_safe_windows_filename(fileName)) {
        emit errorOccurred(QStringLiteral("拒绝危险或不合法的远端文件名：%1").arg(fileName));
        return;
    }
    const QString baseDir = QDir::cleanPath(QDir(local_path_).absolutePath());
    const QString localTarget = QDir::cleanPath(QDir(baseDir).filePath(fileName));
    const QString prefix = baseDir.endsWith(QLatin1Char('/')) ? baseDir : (baseDir + QLatin1Char('/'));
    if (!localTarget.startsWith(prefix)) {
        emit errorOccurred(QStringLiteral("拒绝越界写入本地目录之外的路径"));
        return;
    }
    busy_ = true;
    status_text_ = QStringLiteral("正在下载 %1...").arg(fileName);
    emit stateChanged();
    auto token = std::make_shared<std::atomic<bool>>(false);
    active_cancel_ = token;
    enqueueTask([this, remoteFullPath, localTarget, fileName, token]() {
        postProgress(0.0, QStringLiteral("下载: %1").arg(fileName));

        auto lastEmit = std::chrono::steady_clock::now() - std::chrono::milliseconds(100);
        auto res = client_.download_file(
            remoteFullPath.toStdString(), to_fs_path(localTarget),
            [this, fileName, &lastEmit](std::uint64_t done, std::uint64_t total) {
                const auto now = std::chrono::steady_clock::now();
                if (done < total &&
                    now - lastEmit < std::chrono::milliseconds(60)) {
                    return;
                }
                lastEmit = now;
                const double ratio =
                    (total > 0) ? static_cast<double>(done) / static_cast<double>(total) : 0.0;
                postProgress(ratio, QStringLiteral("下载 %1 (%2 / %3)")
                                        .arg(fileName, format_bytes(done), format_bytes(total)));
            },
            token.get());

        if (!res) {
            const QString err = QString::fromStdString(res.error().message);
            const bool stillConn = client_.is_connected();
            postProgress(0.0, {});
            QMetaObject::invokeMethod(
                this,
                [this, err, stillConn]() {
                    busy_ = false;
                    connected_ = stillConn;
                    status_text_ = stillConn ? QStringLiteral("已连接") : QStringLiteral("连接已断开");
                    emit stateChanged();
                    emit errorOccurred(err);
                },
                Qt::QueuedConnection);
            return;
        }
        postProgress(1.0, QStringLiteral("下载完成: %1").arg(fileName));
        setBusy(false, QStringLiteral("已连接"));
        QMetaObject::invokeMethod(this, &SftpController::refreshLocal, Qt::QueuedConnection);
    });
}

void SftpController::makeRemoteDir(const QString& dirName) {
    if (!connected_ || busy_ || dirName.trimmed().isEmpty()) return;
    busy_ = true;
    status_text_ = QStringLiteral("创建目录中...");
    emit stateChanged();
    const QString target = join_remote(remote_path_, dirName.trimmed());
    enqueueTask([this, target]() {
        auto res = client_.mkdir(target.toStdString());
        if (!res) {
            const QString err = QString::fromStdString(res.error().message);
            const bool stillConn = client_.is_connected();
            QMetaObject::invokeMethod(
                this,
                [this, err, stillConn]() {
                    busy_ = false;
                    connected_ = stillConn;
                    status_text_ = stillConn ? QStringLiteral("已连接") : QStringLiteral("连接已断开");
                    emit stateChanged();
                    emit errorOccurred(err);
                },
                Qt::QueuedConnection);
            return;
        }
        setBusy(false, QStringLiteral("已连接"));
        QMetaObject::invokeMethod(this, &SftpController::refreshRemote, Qt::QueuedConnection);
    });
}

void SftpController::deleteRemoteEntry(const QString& remoteFullPath, bool isDir) {
    if (!connected_ || busy_) return;
    busy_ = true;
    status_text_ = QStringLiteral("正在删除...");
    emit stateChanged();
    enqueueTask([this, remoteFullPath, isDir]() {
        auto res = isDir ? client_.remove_dir(remoteFullPath.toStdString())
                         : client_.remove_file(remoteFullPath.toStdString());
        if (!res) {
            const QString err = QString::fromStdString(res.error().message);
            const bool stillConn = client_.is_connected();
            QMetaObject::invokeMethod(
                this,
                [this, err, stillConn]() {
                    busy_ = false;
                    connected_ = stillConn;
                    status_text_ = stillConn ? QStringLiteral("已连接") : QStringLiteral("连接已断开");
                    emit stateChanged();
                    emit errorOccurred(err);
                },
                Qt::QueuedConnection);
            return;
        }
        setBusy(false, QStringLiteral("已连接"));
        QMetaObject::invokeMethod(this, &SftpController::refreshRemote, Qt::QueuedConnection);
    });
}

void SftpController::resolveHostKeyVerification(bool accept, bool saveToVault) {
    std::lock_guard lock(hk_mutex_);
    if (!hk_waiting_ && hk_resolved_) {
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
