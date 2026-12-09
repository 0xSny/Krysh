#include "controller/sftp_controller.hpp"

#include "krysh/core/utf8_path.hpp"
#include "krysh/ssh/known_hosts_verifier.hpp"

#include <QDateTime>
#include <QDesktopServices>
#include <QDir>
#include <QDirIterator>
#include <QFile>
#include <QFileInfo>
#include <QMetaObject>
#include <QProcess>
#include <QRandomGenerator>
#include <QStandardPaths>
#include <QTimer>
#include <QUrl>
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

QString format_mtime(qint64 secs) {
    if (secs <= 0) return {};
    return QDateTime::fromSecsSinceEpoch(secs).toString(QStringLiteral("yyyy-MM-dd HH:mm"));
}

QString format_permissions(std::uint32_t mode, bool is_dir, bool is_link) {
    QString out(10, QLatin1Char('-'));
    out[0] = is_link ? QLatin1Char('l') : (is_dir ? QLatin1Char('d') : QLatin1Char('-'));
    static const char kRwx[] = "rwxrwxrwx";
    for (int i = 0; i < 9; ++i) {
        if (mode & (1u << (8 - i))) out[i + 1] = QLatin1Char(kRwx[i]);
    }
    return out;
}

/// Extensions that run code when "opened". Opening these from a remote server would execute
/// attacker-controlled content, so open / double-click reveals them instead.
bool is_executable_type(const QString& name) {
    static const QStringList kBlocked = {
        QStringLiteral("exe"), QStringLiteral("com"), QStringLiteral("bat"), QStringLiteral("cmd"),
        QStringLiteral("ps1"), QStringLiteral("psm1"), QStringLiteral("vbs"), QStringLiteral("vbe"),
        QStringLiteral("js"), QStringLiteral("jse"), QStringLiteral("wsf"), QStringLiteral("wsh"),
        QStringLiteral("msi"), QStringLiteral("msp"), QStringLiteral("scr"), QStringLiteral("pif"),
        QStringLiteral("lnk"), QStringLiteral("reg"), QStringLiteral("hta"), QStringLiteral("cpl"),
        QStringLiteral("jar"), QStringLiteral("msc"), QStringLiteral("appref-ms"), QStringLiteral("url"),
        QStringLiteral("scf"), QStringLiteral("dll"), QStringLiteral("sys"), QStringLiteral("inf"),
        QStringLiteral("application"), QStringLiteral("gadget"), QStringLiteral("library-ms"),
        QStringLiteral("settingcontent-ms"), QStringLiteral("iso"), QStringLiteral("img"),
        QStringLiteral("vhd"), QStringLiteral("vhdx"), QStringLiteral("chm"), QStringLiteral("xll"),
    };
    const QString suffix = QFileInfo(name).suffix().toLower();
    return !suffix.isEmpty() && kBlocked.contains(suffix);
}

bool is_valid_remote_name(const QString& name) {
    return !name.isEmpty() && name != QLatin1String(".") && name != QLatin1String("..") &&
           !name.contains(QLatin1Char('/')) && !name.contains(QChar(0));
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
                 e.is_dir ? QString() : format_bytes(e.size));
        m.insert(QStringLiteral("mtimeText"), format_mtime(static_cast<qint64>(e.mtime)));
        m.insert(QStringLiteral("permText"), format_permissions(e.permissions, e.is_dir, e.is_symlink));
        m.insert(QStringLiteral("hidden"), !e.name.empty() && e.name.front() == '.');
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
    // Temp copies made by "open remote file" are kept a few days (the user may still have them
    // open in an editor), then swept on startup.
    const QDir tmpRoot(QDir(QStandardPaths::writableLocation(QStandardPaths::TempLocation))
                           .filePath(QStringLiteral("Krysh-sftp")));
    const QDateTime cutoff = QDateTime::currentDateTime().addDays(-3);
    for (const QFileInfo& fi : tmpRoot.entryInfoList(QDir::Dirs | QDir::NoDotAndDotDot)) {
        if (fi.lastModified() < cutoff) {
            QDir(fi.absoluteFilePath()).removeRecursively();
        }
    }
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
        priority_queue_.clear();
    }
    {
        std::lock_guard lock(batch_tokens_mutex_);
        for (auto& t : batch_tokens_) t->store(true, std::memory_order_release);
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

void SftpController::enqueueTask(std::function<void()> task, bool priority) {
    {
        std::lock_guard lock(queue_mutex_);
        (priority ? priority_queue_ : task_queue_).push_back(std::move(task));
    }
    queue_cv_.notify_one();
}

void SftpController::runPriorityTasks() {
    while (!stop_worker_.load(std::memory_order_acquire)) {
        std::function<void()> task;
        {
            std::lock_guard lock(queue_mutex_);
            if (priority_queue_.empty()) return;
            task = std::move(priority_queue_.front());
            priority_queue_.pop_front();
        }
        if (task) task();
    }
}

void SftpController::workerLoop() {
    while (true) {
        std::function<void()> task;
        {
            std::unique_lock lock(queue_mutex_);
            queue_cv_.wait(lock, [this]() {
                return stop_worker_.load(std::memory_order_acquire) || !task_queue_.empty() ||
                       !priority_queue_.empty();
            });
            if (stop_worker_.load(std::memory_order_acquire)) {
                break;
            }
            auto& q = priority_queue_.empty() ? task_queue_ : priority_queue_;
            task = std::move(q.front());
            q.pop_front();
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
        QDir::AllEntries | QDir::NoDotAndDotDot | QDir::Hidden | QDir::System,
        QDir::DirsFirst | QDir::Name | QDir::IgnoreCase);
    for (const QFileInfo& fi : list) {
        QVariantMap m;
        m.insert(QStringLiteral("name"), fi.fileName());
        m.insert(QStringLiteral("fullPath"), fi.absoluteFilePath());
        m.insert(QStringLiteral("isDir"), fi.isDir());
        m.insert(QStringLiteral("size"), static_cast<qint64>(fi.size()));
        m.insert(QStringLiteral("isSymlink"), fi.isSymLink());
        m.insert(QStringLiteral("sizeText"), fi.isDir() ? QString()
                                                        : format_bytes(static_cast<std::uint64_t>(fi.size())));
        m.insert(QStringLiteral("mtimeText"), fi.lastModified().toString(QStringLiteral("yyyy-MM-dd HH:mm")));
        m.insert(QStringLiteral("permText"), QString());
        m.insert(QStringLiteral("hidden"), fi.isHidden());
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
    vault_->markHostUsed(hostId);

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
    cancelTransfers();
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
    }, true);
}

void SftpController::remoteGoUp() {
    setRemotePath(parent_remote(remote_path_));
}

void SftpController::refreshRemote() {
    setRemotePath(remote_path_);
}

void SftpController::uploadLocalFile(const QString& localFullPath, const QString& /*fileName*/) {
    uploadPaths(QStringList{localFullPath});
}

void SftpController::downloadRemoteFile(const QString& remoteFullPath, const QString& fileName) {
    QVariantMap item;
    item.insert(QStringLiteral("fullPath"), remoteFullPath);
    item.insert(QStringLiteral("name"), fileName);
    item.insert(QStringLiteral("isDir"), false);
    downloadItems(QVariantList{item});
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
    }, true);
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
    }, true);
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

// ---------------------------------------------------------------------------------------------
// Batch transfers
// ---------------------------------------------------------------------------------------------

void SftpController::finishWorkerOp(const QString& error, bool refreshRemoteAfter, bool refreshLocalAfter) {
    const bool stillConn = client_.is_connected();
    QMetaObject::invokeMethod(
        this,
        [this, error, stillConn, refreshRemoteAfter, refreshLocalAfter]() {
            busy_ = false;
            connected_ = stillConn;
            status_text_ = stillConn ? QStringLiteral("已连接") : QStringLiteral("连接已断开");
            emit stateChanged();
            if (!error.isEmpty()) emit errorOccurred(error);
            if (stillConn && refreshRemoteAfter) refreshRemote();
            if (refreshLocalAfter) refreshLocal();
        },
        Qt::QueuedConnection);
}

void SftpController::enqueueBatch(bool upload,
                                  std::function<std::vector<TransferJob>(QStringList&)> expand,
                                  QString refreshAfter,
                                  std::function<void()> onSuccess) {
    auto token = std::make_shared<std::atomic<bool>>(false);
    {
        std::lock_guard lock(batch_tokens_mutex_);
        batch_tokens_.push_back(token);
    }
    ++batches_pending_;
    if (transfer_text_.isEmpty()) {
        transfer_progress_ = 0.0;
        transfer_text_ = upload ? QStringLiteral("准备上传…") : QStringLiteral("准备下载…");
    }
    emit progressChanged();

    enqueueTask([this, upload, expand = std::move(expand), refreshAfter, onSuccess = std::move(onSuccess),
                 token]() {
        QStringList warnings;
        std::vector<TransferJob> jobs;
        if (!token->load(std::memory_order_acquire)) {
            jobs = expand(warnings);
        }
        int fileCount = 0;
        std::uint64_t totalBytes = 0;
        for (const auto& j : jobs) {
            if (!j.is_dir) {
                ++fileCount;
                totalBytes += j.size;
            }
        }
        QMetaObject::invokeMethod(
            this,
            [this, fileCount]() {
                files_remaining_ += fileCount;
                emit progressChanged();
            },
            Qt::QueuedConnection);

        const QString verb = upload ? QStringLiteral("上传") : QStringLiteral("下载");
        std::uint64_t bytesBefore = 0;
        int filesDone = 0;
        int failures = 0;
        QString firstError;
        bool cancelled = false;
        bool lostConnection = false;
        auto lastEmit = std::chrono::steady_clock::now() - std::chrono::seconds(1);

        for (const auto& job : jobs) {
            if (token->load(std::memory_order_acquire) || stop_worker_.load(std::memory_order_acquire)) {
                cancelled = true;
                break;
            }
            runPriorityTasks();
            if (!client_.is_connected()) {
                lostConnection = true;
                break;
            }
            if (job.is_dir) {
                if (upload) {
                    (void)client_.mkdir(job.dst.toStdString());  // "already exists" is fine
                } else if (!QDir().mkpath(job.dst)) {
                    ++failures;
                    if (firstError.isEmpty()) firstError = QStringLiteral("无法创建本地目录 %1").arg(job.dst);
                }
                continue;
            }

            const int index = filesDone + 1;
            auto progress = [&, index](std::uint64_t done, std::uint64_t /*total*/) {
                const auto now = std::chrono::steady_clock::now();
                if (now - lastEmit < std::chrono::milliseconds(80)) return;
                lastEmit = now;
                const std::uint64_t overall = bytesBefore + done;
                const double ratio =
                    totalBytes > 0 ? static_cast<double>(overall) / static_cast<double>(totalBytes) : 0.0;
                postProgress(ratio, QStringLiteral("%1 %2/%3 · %4 · %5 / %6")
                                        .arg(verb)
                                        .arg(index)
                                        .arg(fileCount)
                                        .arg(job.display, format_bytes(overall), format_bytes(totalBytes)));
            };
            progress(0, job.size);

            const auto res = upload ? client_.upload_file(to_fs_path(job.src), job.dst.toStdString(),
                                                          progress, token.get())
                                    : client_.download_file(job.src.toStdString(), to_fs_path(job.dst),
                                                            progress, token.get());
            bytesBefore += job.size;
            ++filesDone;
            QMetaObject::invokeMethod(
                this,
                [this]() {
                    files_remaining_ = std::max(0, files_remaining_ - 1);
                    emit progressChanged();
                },
                Qt::QueuedConnection);
            if (!res) {
                if (token->load(std::memory_order_acquire)) {
                    cancelled = true;
                    if (!upload) QFile::remove(job.dst);  // drop the partial file
                    break;
                }
                ++failures;
                if (firstError.isEmpty()) {
                    firstError = job.display + QStringLiteral("：") + QString::fromStdString(res.error().message);
                }
                if (!client_.is_connected()) {
                    lostConnection = true;
                    break;
                }
            }
        }

        const int notDone = fileCount - filesDone;
        const bool ok = !cancelled && !lostConnection && failures == 0;
        QString summary;
        if (cancelled) {
            summary = QStringLiteral("已取消%1").arg(verb);
        } else if (lostConnection) {
            summary = QStringLiteral("%1中断：连接已断开").arg(verb);
        } else if (failures > 0) {
            summary = QStringLiteral("%1完成，%2 个失败").arg(verb).arg(failures);
        } else {
            summary = QStringLiteral("%1完成：%2 个文件，%3").arg(verb).arg(fileCount).arg(format_bytes(totalBytes));
        }
        const bool stillConn = client_.is_connected();
        QMetaObject::invokeMethod(
            this,
            [this, token, notDone, ok, summary, failures, firstError, warnings, upload, refreshAfter,
             onSuccess, stillConn]() {
                {
                    std::lock_guard lock(batch_tokens_mutex_);
                    std::erase(batch_tokens_, token);
                }
                batches_pending_ = std::max(0, batches_pending_ - 1);
                files_remaining_ = std::max(0, files_remaining_ - notDone);
                if (batches_pending_ == 0) {
                    transfer_progress_ = ok ? 1.0 : transfer_progress_;
                    transfer_text_ = summary;
                    // Let the summary linger briefly, then hide the bar.
                    QTimer::singleShot(4000, this, [this, summary]() {
                        if (batches_pending_ == 0 && transfer_text_ == summary) {
                            transfer_text_.clear();
                            transfer_progress_ = 0.0;
                            emit progressChanged();
                        }
                    });
                }
                emit progressChanged();
                if (!stillConn && connected_) {
                    connected_ = false;
                    status_text_ = QStringLiteral("连接已断开");
                    emit stateChanged();
                }
                if (failures > 0) {
                    emit errorOccurred(QStringLiteral("%1 个项目失败，例如 %2").arg(failures).arg(firstError));
                }
                if (!warnings.isEmpty()) {
                    emit notice(warnings.join(QStringLiteral("；")));
                }
                if (upload && stillConn && remote_path_ == refreshAfter) refreshRemote();
                if (!upload && !refreshAfter.isEmpty() && local_path_ == refreshAfter) refreshLocal();
                if (ok && onSuccess) onSuccess();
            },
            Qt::QueuedConnection);
    });
}

void SftpController::uploadPaths(const QStringList& localPathsOrUrls) {
    if (!connected_) return;
    QStringList paths;
    for (const QString& raw : localPathsOrUrls) {
        const QString p = raw.startsWith(QLatin1String("file:")) ? QUrl(raw).toLocalFile() : raw;
        if (!p.isEmpty()) paths << QDir::cleanPath(p);
    }
    if (paths.isEmpty()) return;
    const QString destDir = remote_path_;
    enqueueBatch(
        true,
        [paths, destDir](QStringList& warnings) {
            std::vector<TransferJob> jobs;
            int skippedLinks = 0;
            for (const QString& path : paths) {
                const QFileInfo fi(path);
                if (!fi.exists()) {
                    warnings << QStringLiteral("找不到 %1").arg(QDir::toNativeSeparators(path));
                    continue;
                }
                if (fi.isSymLink() || fi.isJunction()) {
                    ++skippedLinks;
                    continue;
                }
                const QString root = join_remote(destDir, fi.fileName());
                if (!fi.isDir()) {
                    jobs.push_back({true, path, root, false, static_cast<std::uint64_t>(fi.size()), fi.fileName()});
                    continue;
                }
                jobs.push_back({true, path, root, true, 0, fi.fileName()});
                const QDir base(path);
                QDirIterator it(path, QDir::AllEntries | QDir::NoDotAndDotDot | QDir::Hidden | QDir::System,
                                QDirIterator::Subdirectories);
                while (it.hasNext()) {
                    it.next();
                    const QFileInfo child = it.fileInfo();
                    if (child.isSymLink() || child.isJunction()) {
                        ++skippedLinks;
                        continue;
                    }
                    const QString rel = base.relativeFilePath(child.absoluteFilePath());
                    const QString remote = root + QLatin1Char('/') + rel;
                    jobs.push_back({true, child.absoluteFilePath(), remote, child.isDir(),
                                    child.isDir() ? 0 : static_cast<std::uint64_t>(child.size()),
                                    fi.fileName() + QLatin1Char('/') + rel});
                }
            }
            if (skippedLinks > 0) warnings << QStringLiteral("跳过了 %1 个符号链接").arg(skippedLinks);
            return jobs;
        },
        destDir);
}

void SftpController::downloadItems(const QVariantList& remoteItems) {
    if (!connected_ || remoteItems.isEmpty()) return;
    const QString baseDir = QDir::cleanPath(QDir(local_path_).absolutePath());
    struct Root {
        QString fullPath;
        QString name;
        bool isDir;
        bool isLink;
        std::uint64_t size;
    };
    std::vector<Root> roots;
    for (const QVariant& v : remoteItems) {
        const QVariantMap m = v.toMap();
        roots.push_back({m.value(QStringLiteral("fullPath")).toString(), m.value(QStringLiteral("name")).toString(),
                         m.value(QStringLiteral("isDir")).toBool(), m.value(QStringLiteral("isSymlink")).toBool(),
                         static_cast<std::uint64_t>(m.value(QStringLiteral("size")).toLongLong())});
    }
    enqueueBatch(
        false,
        [this, roots, baseDir](QStringList& warnings) {
            std::vector<TransferJob> jobs;
            int unsafe = 0;
            int skippedLinks = 0;
            std::function<void(const QString&, const QString&, const QString&, int)> walk =
                [&](const QString& remoteDir, const QString& localDir, const QString& display, int depth) {
                    if (depth > 32) return;
                    auto list = client_.list_dir(remoteDir.toStdString());
                    if (!list) {
                        warnings << QStringLiteral("无法读取 %1").arg(remoteDir);
                        return;
                    }
                    for (const auto& e : *list) {
                        const QString name = QString::fromStdString(e.name);
                        if (!is_safe_windows_filename(name)) {
                            ++unsafe;
                            continue;
                        }
                        if (e.is_symlink && e.is_dir) {
                            ++skippedLinks;
                            continue;
                        }
                        const QString local = localDir + QLatin1Char('/') + name;
                        const QString disp = display + QLatin1Char('/') + name;
                        const QString remote = QString::fromStdString(e.full_path);
                        if (e.is_dir) {
                            jobs.push_back({false, remote, local, true, 0, disp});
                            walk(remote, local, disp, depth + 1);
                        } else {
                            jobs.push_back({false, remote, local, false, e.size, disp});
                        }
                    }
                };
            for (const auto& r : roots) {
                if (!is_safe_windows_filename(r.name)) {
                    ++unsafe;
                    continue;
                }
                const QString local = baseDir + QLatin1Char('/') + r.name;
                if (r.isDir && r.isLink) {
                    ++skippedLinks;
                } else if (r.isDir) {
                    jobs.push_back({false, r.fullPath, local, true, 0, r.name});
                    walk(r.fullPath, local, r.name, 1);
                } else {
                    jobs.push_back({false, r.fullPath, local, false, r.size, r.name});
                }
            }
            if (unsafe > 0) warnings << QStringLiteral("跳过了 %1 个 Windows 不允许的文件名").arg(unsafe);
            if (skippedLinks > 0) warnings << QStringLiteral("跳过了 %1 个目录符号链接").arg(skippedLinks);
            return jobs;
        },
        baseDir);
}

void SftpController::cancelTransfers() {
    std::lock_guard lock(batch_tokens_mutex_);
    for (auto& t : batch_tokens_) t->store(true, std::memory_order_release);
}

void SftpController::openRemoteFile(const QVariantMap& remoteItem) {
    if (!connected_) return;
    const QString name = remoteItem.value(QStringLiteral("name")).toString();
    if (remoteItem.value(QStringLiteral("isDir")).toBool()) {
        setRemotePath(remoteItem.value(QStringLiteral("fullPath")).toString());
        return;
    }
    if (!is_safe_windows_filename(name)) {
        emit errorOccurred(QStringLiteral("拒绝危险或不合法的远端文件名：%1").arg(name));
        return;
    }
    if (is_executable_type(name)) {
        emit errorOccurred(QStringLiteral("出于安全考虑不会直接打开可执行类型文件（%1），请下载后自行检查").arg(name));
        return;
    }
    const QString tmpDir = QDir(QStandardPaths::writableLocation(QStandardPaths::TempLocation))
                               .filePath(QStringLiteral("Krysh-sftp/%1")
                                             .arg(QRandomGenerator::global()->generate64(), 16, 16, QLatin1Char('0')));
    if (!QDir().mkpath(tmpDir)) {
        emit errorOccurred(QStringLiteral("无法创建临时目录"));
        return;
    }
    const QString local = QDir(tmpDir).filePath(name);
    const QString remote = remoteItem.value(QStringLiteral("fullPath")).toString();
    const auto size = static_cast<std::uint64_t>(remoteItem.value(QStringLiteral("size")).toLongLong());
    enqueueBatch(
        false,
        [remote, local, size, name](QStringList&) {
            return std::vector<TransferJob>{{false, remote, local, false, size, name}};
        },
        QString(),
        [local]() { QDesktopServices::openUrl(QUrl::fromLocalFile(local)); });
}

void SftpController::renameRemote(const QString& remoteFullPath, const QString& newName) {
    const QString name = newName.trimmed();
    if (!connected_ || busy_) return;
    if (!is_valid_remote_name(name)) {
        emit errorOccurred(QStringLiteral("名称不合法"));
        return;
    }
    const QString target = join_remote(parent_remote(remoteFullPath), name);
    if (target == remoteFullPath) return;
    busy_ = true;
    status_text_ = QStringLiteral("正在重命名...");
    emit stateChanged();
    enqueueTask(
        [this, remoteFullPath, target]() {
            auto res = client_.rename_path(remoteFullPath.toStdString(), target.toStdString());
            finishWorkerOp(res ? QString() : QString::fromStdString(res.error().message), true, false);
        },
        true);
}

void SftpController::deleteRemoteItems(const QVariantList& remoteItems) {
    if (!connected_ || busy_ || remoteItems.isEmpty()) return;
    struct Item {
        QString path;
        bool isDir;
        bool isLink;
    };
    std::vector<Item> items;
    for (const QVariant& v : remoteItems) {
        const QVariantMap m = v.toMap();
        items.push_back({m.value(QStringLiteral("fullPath")).toString(), m.value(QStringLiteral("isDir")).toBool(),
                         m.value(QStringLiteral("isSymlink")).toBool()});
    }
    busy_ = true;
    status_text_ = QStringLiteral("正在删除...");
    emit stateChanged();
    enqueueTask(
        [this, items]() {
            QString firstError;
            int failures = 0;
            // Depth-first; symlinks are unlinked, never descended into.
            std::function<bool(const std::string&, int)> removeTree = [&](const std::string& dir, int depth) {
                if (depth > 64) return false;
                auto list = client_.list_dir(dir);
                if (!list) {
                    if (firstError.isEmpty()) firstError = QString::fromStdString(list.error().message);
                    return false;
                }
                bool ok = true;
                for (const auto& e : *list) {
                    if (e.is_dir && !e.is_symlink) {
                        ok = removeTree(e.full_path, depth + 1) && ok;
                    } else if (auto r = client_.remove_file(e.full_path); !r) {
                        ok = false;
                        if (firstError.isEmpty()) firstError = QString::fromStdString(r.error().message);
                    }
                }
                if (auto r = client_.remove_dir(dir); !r) {
                    if (firstError.isEmpty()) firstError = QString::fromStdString(r.error().message);
                    return false;
                }
                return ok;
            };
            for (const auto& it : items) {
                bool ok;
                if (it.isDir && !it.isLink) {
                    ok = removeTree(it.path.toStdString(), 0);
                } else {
                    auto r = client_.remove_file(it.path.toStdString());
                    ok = r.has_value();
                    if (!ok && firstError.isEmpty()) firstError = QString::fromStdString(r.error().message);
                }
                if (!ok) ++failures;
                if (!client_.is_connected()) break;
            }
            finishWorkerOp(failures > 0 ? QStringLiteral("%1 项删除失败：%2").arg(failures).arg(firstError) : QString(),
                           true, false);
        },
        true);
}

// ---------------------------------------------------------------------------------------------
// Local file operations (GUI thread, fast)
// ---------------------------------------------------------------------------------------------

void SftpController::makeLocalDir(const QString& dirName) {
    const QString name = dirName.trimmed();
    if (!is_safe_windows_filename(name)) {
        emit errorOccurred(QStringLiteral("目录名不合法"));
        return;
    }
    if (!QDir(local_path_).mkdir(name)) {
        emit errorOccurred(QStringLiteral("无法创建目录 %1").arg(name));
        return;
    }
    refreshLocal();
}

bool SftpController::renameLocal(const QString& fullPath, const QString& newName) {
    const QString name = newName.trimmed();
    if (!is_safe_windows_filename(name)) {
        emit errorOccurred(QStringLiteral("名称不合法"));
        return false;
    }
    const QFileInfo fi(fullPath);
    const QString target = fi.dir().filePath(name);
    if (target == fi.absoluteFilePath()) return true;
    if (QFileInfo::exists(target) && target.compare(fi.absoluteFilePath(), Qt::CaseInsensitive) != 0) {
        emit errorOccurred(QStringLiteral("已存在同名项目：%1").arg(name));
        return false;
    }
    if (!QDir().rename(fi.absoluteFilePath(), target)) {
        emit errorOccurred(QStringLiteral("重命名失败（文件可能正被占用）"));
        return false;
    }
    refreshLocal();
    return true;
}

void SftpController::trashLocalItems(const QStringList& fullPaths) {
    int moved = 0;
    QStringList failed;
    for (const QString& p : fullPaths) {
        if (QFile::moveToTrash(p)) {
            ++moved;
        } else {
            failed << QFileInfo(p).fileName();
        }
    }
    refreshLocal();
    if (!failed.isEmpty()) {
        emit errorOccurred(QStringLiteral("无法移到回收站：%1").arg(failed.join(QStringLiteral("、"))));
    }
    if (moved > 0) {
        emit notice(QStringLiteral("已将 %1 项移到回收站").arg(moved));
    }
}

void SftpController::openLocal(const QString& fullPath) {
    const QFileInfo fi(fullPath);
    if (fi.isDir()) {
        setLocalPath(fullPath);
        return;
    }
    if (is_executable_type(fi.fileName())) {
        revealLocal(fullPath);  // never launch programs from a file browser double-click
        return;
    }
    QDesktopServices::openUrl(QUrl::fromLocalFile(fullPath));
}

void SftpController::revealLocal(const QString& fullPath) {
    QProcess::startDetached(QStringLiteral("explorer.exe"),
                            {QStringLiteral("/select,"), QDir::toNativeSeparators(fullPath)});
}

}  // namespace krysh::win
