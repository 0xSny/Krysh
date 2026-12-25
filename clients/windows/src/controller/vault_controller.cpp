#include "controller/vault_controller.hpp"

#include "krysh/core/utf8_path.hpp"
#include "krysh/ssh/ssh_key_utils.hpp"
#include "krysh/sync/offline_bundle.hpp"
#include "platform/dpapi_helper.hpp"

#include <QDateTime>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QSaveFile>
#include <QSettings>
#include <QStandardPaths>
#include <sodium.h>

namespace krysh::win {
namespace {

std::filesystem::path to_fs_path(const QString& p) {
    const QByteArray u8 = p.toUtf8();
    return krysh::utf8_to_path(std::string_view(u8.constData(), static_cast<std::size_t>(u8.size())));
}

}  // namespace

VaultController::VaultController(QObject* parent) : QObject(parent) {
    data_dir_ = QStandardPaths::writableLocation(QStandardPaths::AppDataLocation);
    if (data_dir_.isEmpty()) {
        data_dir_ = QDir::homePath() + "/.krysh";
    }
    vault_dir_ = data_dir_ + "/vault";
    dpapi_path_ = data_dir_ + "/dpapi.bin";
    QDir().mkpath(data_dir_);
}

VaultController::~VaultController() = default;

bool VaultController::vaultExists() const {
    return QFileInfo::exists(vault_dir_ + "/vault.header.json") &&
           QFileInfo::exists(vault_dir_ + "/vault.db");
}

bool VaultController::hasDpapiCredential() const {
    return DpapiHelper::hasSecret(dpapi_path_);
}

QString VaultController::vaultId() const {
    if (!store_) {
        return {};
    }
    return QString::fromStdString(store_->vault_id());
}

void VaultController::setLastError(const QString& msg) {
    if (last_error_ != msg) {
        last_error_ = msg;
        emit lastErrorChanged();
    }
}

QString VaultController::createVault(const QString& masterPassword, bool rememberWithDpapi) {
    setLastError({});
    if (masterPassword.size() < 4) {
        setLastError(QStringLiteral("主密码至少需要 4 个字符"));
        return {};
    }

    QByteArray pw_u8 = masterPassword.toUtf8();
    auto created = storage::VaultStore::create(
        to_fs_path(vault_dir_),
        std::string_view(pw_u8.constData(), static_cast<std::size_t>(pw_u8.size())),
        crypto::KdfParams::interactive());
    if (!pw_u8.isEmpty()) {
        sodium_memzero(pw_u8.data(), static_cast<std::size_t>(pw_u8.size()));
        pw_u8.clear();
    }
    if (!created) {
        setLastError(QString::fromStdString(created.error().message));
        return {};
    }

    store_ = std::move(created->store);
    pending_recovery_key_ = QString::fromStdString(created->recovery_key);
    if (rememberWithDpapi) {
        DpapiHelper::saveSecret(dpapi_path_, masterPassword);
    } else {
        DpapiHelper::clearSecret(dpapi_path_);
    }

    refreshAll();
    emit stateChanged();
    return pending_recovery_key_;
}

void VaultController::acknowledgeRecoveryKey() {
    if (!pending_recovery_key_.isEmpty()) {
        pending_recovery_key_.clear();
        emit stateChanged();
    }
}

bool VaultController::restoreFromRemoteHeader(const QString& headerJson,
                                              const QString& masterPassword,
                                              bool rememberWithDpapi) {
    setLastError({});
    const QByteArray hdr_u8 = headerJson.toUtf8();
    QByteArray pw_u8 = masterPassword.toUtf8();
    auto restored = storage::VaultStore::create_from_remote_header(
        to_fs_path(vault_dir_),
        std::string_view(hdr_u8.constData(), static_cast<std::size_t>(hdr_u8.size())),
        std::string_view(pw_u8.constData(), static_cast<std::size_t>(pw_u8.size())));
    if (!pw_u8.isEmpty()) {
        sodium_memzero(pw_u8.data(), static_cast<std::size_t>(pw_u8.size()));
        pw_u8.clear();
    }
    if (!restored) {
        setLastError(QStringLiteral("无法使用该主密码解密云端 Vault Header：") +
                     QString::fromStdString(restored.error().message));
        return false;
    }

    store_ = std::move(*restored);
    pending_recovery_key_.clear();
    if (rememberWithDpapi) {
        DpapiHelper::saveSecret(dpapi_path_, masterPassword);
    } else {
        DpapiHelper::clearSecret(dpapi_path_);
    }
    refreshAll();
    emit stateChanged();
    return true;
}

bool VaultController::commitMasterPasswordChange(
    const storage::VaultStore::PreparedPasswordChange& prepared, const QString& newPassword) {
    setLastError({});
    if (!store_) {
        setLastError(QStringLiteral("Vault 未解锁"));
        return false;
    }
    if (auto res = store_->commit_master_password_change(prepared); !res) {
        setLastError(QString::fromStdString(res.error().message));
        return false;
    }
    // A remembered credential holding the old password would fail (and be discarded) on the
    // next start; replace it so auto-unlock keeps working.
    if (DpapiHelper::hasSecret(dpapi_path_)) {
        DpapiHelper::saveSecret(dpapi_path_, newPassword);
    }
    emit stateChanged();
    return true;
}

bool VaultController::adoptRemoteHeader(const QString& headerJson, const QString& newPassword) {
    setLastError({});
    if (!store_) {
        setLastError(QStringLiteral("Vault 未解锁"));
        return false;
    }
    const QByteArray hdr_u8 = headerJson.toUtf8();
    QByteArray pw_u8 = newPassword.toUtf8();
    auto res = store_->adopt_remote_header(
        std::string_view(hdr_u8.constData(), static_cast<std::size_t>(hdr_u8.size())),
        std::string_view(pw_u8.constData(), static_cast<std::size_t>(pw_u8.size())));
    if (!pw_u8.isEmpty()) {
        sodium_memzero(pw_u8.data(), static_cast<std::size_t>(pw_u8.size()));
        pw_u8.clear();
    }
    if (!res) {
        setLastError(QStringLiteral("新主密码无法解开云端 Vault，或云端数据不属于本机 Vault"));
        return false;
    }
    if (DpapiHelper::hasSecret(dpapi_path_)) {
        DpapiHelper::saveSecret(dpapi_path_, newPassword);
    }
    emit stateChanged();
    return true;
}

bool VaultController::unlockWithPassword(const QString& masterPassword, bool rememberWithDpapi) {
    setLastError({});
    QByteArray pw_u8 = masterPassword.toUtf8();
    auto opened = storage::VaultStore::open(
        to_fs_path(vault_dir_),
        std::string_view(pw_u8.constData(), static_cast<std::size_t>(pw_u8.size())));
    if (!pw_u8.isEmpty()) {
        sodium_memzero(pw_u8.data(), static_cast<std::size_t>(pw_u8.size()));
        pw_u8.clear();
    }
    if (!opened) {
        setLastError(QStringLiteral("主密码错误或加密库已损坏"));
        return false;
    }

    store_ = std::move(*opened);
    if (rememberWithDpapi) {
        DpapiHelper::saveSecret(dpapi_path_, masterPassword);
    }
    refreshAll();
    emit stateChanged();
    return true;
}

bool VaultController::unlockWithDpapi() {
    setLastError({});
    auto secret = DpapiHelper::loadSecret(dpapi_path_);
    if (!secret.has_value()) {
        setLastError(QStringLiteral("未找到有效的本机 DPAPI 自动解锁凭据"));
        return false;
    }
    if (!unlockWithPassword(*secret, false)) {
        DpapiHelper::clearSecret(dpapi_path_);
        emit stateChanged();
        return false;
    }
    return true;
}

bool VaultController::unlockWithRecoveryKey(const QString& recoveryKey) {
    setLastError({});
    QByteArray rk_u8 = recoveryKey.toUtf8();
    auto opened = storage::VaultStore::open_with_recovery_key(
        to_fs_path(vault_dir_),
        std::string_view(rk_u8.constData(), static_cast<std::size_t>(rk_u8.size())));
    if (!rk_u8.isEmpty()) {
        sodium_memzero(rk_u8.data(), static_cast<std::size_t>(rk_u8.size()));
        rk_u8.clear();
    }
    if (!opened) {
        setLastError(QStringLiteral("恢复密钥无效"));
        return false;
    }

    store_ = std::move(*opened);
    refreshAll();
    emit stateChanged();
    return true;
}

void VaultController::lockVault() {
    pending_recovery_key_.clear();
    store_.reset();
    hosts_.clear();
    groups_.clear();
    group_names_.clear();
    ssh_keys_.clear();
    known_hosts_.clear();
    snippets_.clear();
    scripts_.clear();
    port_forwards_.clear();
    emit hostsChanged();
    emit groupsChanged();
    emit sshKeysChanged();
    emit knownHostsChanged();
    emit snippetsChanged();
    emit scriptsChanged();
    emit portForwardsChanged();
    emit stateChanged();
}

void VaultController::clearDpapiCredential() {
    DpapiHelper::clearSecret(dpapi_path_);
    emit stateChanged();
}

bool VaultController::saveHost(const QVariantMap& hostMap) {
    if (!store_) {
        setLastError(QStringLiteral("Vault 未解锁"));
        return false;
    }
    setLastError({});

    const QString existingId = hostMap.value(QStringLiteral("id")).toString().trimmed();
    std::optional<std::string> existing_opt;
    model::HostEntity host;
    if (!existingId.isEmpty()) {
        existing_opt = existingId.toStdString();
        if (auto old_host = store_->get_host(*existing_opt); old_host) {
            host = old_host->data;
        }
    }

    const int rawPort = hostMap.value(QStringLiteral("port"), 22).toInt();
    if (rawPort < 1 || rawPort > 65535) {
        setLastError(QStringLiteral("端口号必须在 1 到 65535 之间"));
        return false;
    }

    const QString hostname = hostMap.value(QStringLiteral("hostname")).toString().trimmed();
    if (hostname.isEmpty()) {
        setLastError(QStringLiteral("请填写主机地址"));
        return false;
    }
    QString label = hostMap.value(QStringLiteral("label")).toString().trimmed();
    if (label.isEmpty()) {
        label = hostname;  // An unnamed host would show up as a blank card in the sidebar.
    }
    host.label = label.toStdString();
    host.hostname = hostname.toStdString();
    host.port = static_cast<std::uint16_t>(rawPort);
    host.username = hostMap.value(QStringLiteral("username")).toString().trimmed().toStdString();

    const QString authStr = hostMap.value(QStringLiteral("authMethod"), QStringLiteral("public_key")).toString();
    auto authRes = model::auth_method_from_string(authStr.toStdString());
    host.auth_method = authRes ? *authRes : model::AuthMethod::PublicKey;

    const QString keyId = hostMap.value(QStringLiteral("sshKeyId")).toString().trimmed();
    if (!keyId.isEmpty()) {
        host.ssh_key_id = keyId.toStdString();
    } else if (hostMap.contains(QStringLiteral("sshKeyId"))) {
        host.ssh_key_id.reset();
    }
    const QString jumpHostId = hostMap.value(QStringLiteral("jumpHostId")).toString().trimmed();
    if (!jumpHostId.isEmpty() && (!existing_opt || jumpHostId.toStdString() != *existing_opt)) {
        host.jump_host_id = jumpHostId.toStdString();
    } else if (hostMap.contains(QStringLiteral("jumpHostId"))) {
        host.jump_host_id.reset();
    }
    const QString password = hostMap.value(QStringLiteral("password")).toString();
    if (!password.isEmpty()) {
        host.password = password.toStdString();
    }
    const QString notes = hostMap.value(QStringLiteral("notes")).toString().trimmed();
    if (!notes.isEmpty()) {
        host.notes = notes.toStdString();
    } else if (hostMap.contains(QStringLiteral("notes"))) {
        host.notes.reset();
    }
    if (hostMap.contains(QStringLiteral("pinned"))) {
        host.pinned = hostMap.value(QStringLiteral("pinned")).toBool();
    }
    bool groupsTouched = false;
    if (hostMap.contains(QStringLiteral("groupName"))) {
        const QString groupName = hostMap.value(QStringLiteral("groupName")).toString().trimmed();
        if (groupName.isEmpty()) {
            host.group_id.reset();
        } else {
            const auto before = groups_.size();
            auto gid = ensureGroupId(groupName);
            if (!gid) {
                return false;
            }
            host.group_id = *gid;
            groupsTouched = groups_.size() != before;
        }
    }

    auto res = store_->put_host(
        host, existing_opt ? std::optional<std::string_view>(*existing_opt) : std::nullopt);
    if (!res) {
        setLastError(QString::fromStdString(res.error().message));
        return false;
    }
    if (groupsTouched) {
        refreshGroups();
    }
    refreshHosts();
    emit vaultDataMutated();
    return true;
}

std::optional<std::string> VaultController::ensureGroupId(const QString& name) {
    auto list_res = store_->list_groups(false);
    if (!list_res) {
        setLastError(QString::fromStdString(list_res.error().message));
        return std::nullopt;
    }
    for (const auto& g : *list_res) {
        if (QString::fromStdString(g.data.name).compare(name, Qt::CaseInsensitive) == 0) {
            return g.meta.id;
        }
    }
    model::GroupEntity group;
    group.name = name.toStdString();
    auto put_res = store_->put_group(group);
    if (!put_res) {
        setLastError(QString::fromStdString(put_res.error().message));
        return std::nullopt;
    }
    refreshGroups();
    return put_res->meta.id;
}

bool VaultController::setHostPinned(const QString& hostId, bool pinned) {
    if (!store_) {
        return false;
    }
    auto host_res = store_->get_host(hostId.toStdString());
    if (!host_res) {
        setLastError(QString::fromStdString(host_res.error().message));
        return false;
    }
    if (host_res->data.pinned == pinned) {
        return true;
    }
    model::HostEntity host = host_res->data;
    host.pinned = pinned;
    auto res = store_->put_host(host, std::string_view(host_res->meta.id));
    if (!res) {
        setLastError(QString::fromStdString(res.error().message));
        return false;
    }
    refreshHosts();
    emit vaultDataMutated();
    return true;
}

void VaultController::markHostUsed(const QString& hostId) {
    if (hostId.isEmpty()) {
        return;
    }
    const qint64 now = QDateTime::currentMSecsSinceEpoch();
    QSettings(QStringLiteral("Krysh"), QStringLiteral("Krysh"))
        .setValue(QStringLiteral("hostLastUsed/") + hostId, now);
    for (auto& v : hosts_) {
        QVariantMap m = v.toMap();
        if (m.value(QStringLiteral("id")).toString() == hostId) {
            m.insert(QStringLiteral("lastUsedMs"), now);
            v = m;
            emit hostsChanged();
            return;
        }
    }
}

void VaultController::refreshGroups() {
    groups_.clear();
    group_names_.clear();
    if (store_) {
        if (auto list_res = store_->list_groups(false); list_res) {
            for (const auto& g : *list_res) {
                const QString id = QString::fromStdString(g.meta.id);
                const QString name = QString::fromStdString(g.data.name);
                group_names_.insert(id, name);
                QVariantMap m;
                m.insert(QStringLiteral("id"), id);
                m.insert(QStringLiteral("name"), name);
                m.insert(QStringLiteral("sortOrder"), static_cast<int>(g.data.sort_order));
                groups_.append(m);
            }
        }
    }
    emit groupsChanged();
}

bool VaultController::deleteHost(const QString& hostId) {
    if (!store_) return false;
    auto res = store_->soft_delete(hostId.toStdString());
    if (!res) {
        setLastError(QString::fromStdString(res.error().message));
        return false;
    }
    refreshHosts();
    emit vaultDataMutated();
    return true;
}

bool VaultController::bindHostToSshKey(const QString& hostId, const QString& sshKeyId) {
    if (!store_) {
        setLastError(QStringLiteral("Vault 未解锁"));
        return false;
    }
    setLastError({});
    const std::string hid = hostId.trimmed().toStdString();
    const std::string kid = sshKeyId.trimmed().toStdString();
    if (hid.empty() || kid.empty()) {
        setLastError(QStringLiteral("主机或密钥 ID 不能为空"));
        return false;
    }
    auto old_host = store_->get_host(hid);
    if (!old_host) {
        setLastError(QString::fromStdString(old_host.error().message));
        return false;
    }
    auto key_res = store_->get_ssh_key(kid);
    if (!key_res) {
        setLastError(QString::fromStdString(key_res.error().message));
        return false;
    }
    model::HostEntity host = old_host->data;
    host.auth_method = model::AuthMethod::PublicKey;
    host.ssh_key_id = kid;
    auto res = store_->put_host(host, hid);
    if (!res) {
        setLastError(QString::fromStdString(res.error().message));
        return false;
    }
    refreshHosts();
    emit vaultDataMutated();
    return true;
}

bool VaultController::saveSshKey(const QVariantMap& keyMap) {
    if (!store_) {
        setLastError(QStringLiteral("Vault 未解锁"));
        return false;
    }
    setLastError({});

    const QString existingId = keyMap.value(QStringLiteral("id")).toString().trimmed();
    std::optional<std::string> existing_opt;
    model::SshKeyEntity key;
    bool private_key_changed = true;
    if (!existingId.isEmpty()) {
        existing_opt = existingId.toStdString();
        if (auto old_key = store_->get_ssh_key(*existing_opt); old_key) {
            key = old_key->data;
            private_key_changed = false;
        }
    }

    key.label = keyMap.value(QStringLiteral("label")).toString().trimmed().toStdString();
    const QString typeStr = keyMap.value(QStringLiteral("keyType"), QStringLiteral("ed25519")).toString();
    auto typeRes = model::ssh_key_type_from_string(typeStr.toStdString());
    key.key_type = typeRes ? *typeRes : model::SshKeyType::Ed25519;

    const QString newPem = keyMap.value(QStringLiteral("privateKeyPem")).toString();
    if (!newPem.trimmed().isEmpty()) {
        key.private_key_pem = newPem.toStdString();
        private_key_changed = true;
    }
    const bool clearPassphrase = keyMap.value(QStringLiteral("clearPassphrase")).toBool();
    const QString passphrase = keyMap.value(QStringLiteral("passphrase")).toString();
    if (clearPassphrase) {
        key.passphrase.reset();
    } else if (!passphrase.isEmpty()) {
        key.passphrase = passphrase.toStdString();
    } else if (!existing_opt || private_key_changed) {
        key.passphrase.reset();
    }

    auto derived = ssh::derive_openssh_public_key(
        key.private_key_pem, key.passphrase.value_or(std::string{}), key.label);
    const QString pub = keyMap.value(QStringLiteral("publicKeyOpenssh")).toString().trimmed();
    if (!pub.isEmpty()) {
        auto parsed = ssh::validate_openssh_public_key(pub.toStdString(), key.label);
        if (!parsed) {
            setLastError(QStringLiteral("OpenSSH 公钥格式无效：") +
                         QString::fromStdString(parsed.error().message));
            return false;
        }
        if (derived && derived->fingerprint_sha256 != parsed->fingerprint_sha256) {
            setLastError(QStringLiteral("提供的公钥与私钥不匹配"));
            return false;
        }
        key.public_key_openssh = parsed->authorized_key_line;
        key.fingerprint_sha256 = parsed->fingerprint_sha256;
    } else if (derived) {
        key.public_key_openssh = derived->authorized_key_line;
        key.fingerprint_sha256 = derived->fingerprint_sha256;
    } else if (private_key_changed) {
        key.public_key_openssh.reset();
        key.fingerprint_sha256.reset();
    }

    auto res = store_->put_ssh_key(
        key, existing_opt ? std::optional<std::string_view>(*existing_opt) : std::nullopt);
    if (!res) {
        setLastError(QString::fromStdString(res.error().message));
        return false;
    }
    refreshSshKeys();
    emit vaultDataMutated();
    return true;
}

bool VaultController::deleteSshKey(const QString& keyId) {
    if (!store_) return false;
    auto res = store_->soft_delete(keyId.toStdString());
    if (!res) {
        setLastError(QString::fromStdString(res.error().message));
        return false;
    }
    refreshSshKeys();
    emit vaultDataMutated();
    return true;
}

QVariantMap VaultController::generateSshKeypair(const QString& keyType,
                                                const QString& passphrase,
                                                const QString& label) {
    QVariantMap out;
    out.insert(QStringLiteral("ok"), false);
    setLastError({});

    auto typeRes = model::ssh_key_type_from_string(keyType.trimmed().toLower().toStdString());
    const model::SshKeyType kt = typeRes ? *typeRes : model::SshKeyType::Ed25519;

    const std::string pass = passphrase.toStdString();
    const std::string comment = label.trimmed().isEmpty() ? std::string("krysh")
                                                          : label.trimmed().toStdString();
    auto genRes = ssh::generate_ssh_keypair(kt, pass, comment, 2048);
    if (!genRes) {
        const QString err = QString::fromStdString(genRes.error().message);
        setLastError(err);
        out.insert(QStringLiteral("error"), err);
        return out;
    }

    out.insert(QStringLiteral("ok"), true);
    out.insert(QStringLiteral("privateKeyPem"), QString::fromStdString(genRes->private_key_pem));
    out.insert(QStringLiteral("publicKeyOpenssh"),
               QString::fromStdString(genRes->public_key_openssh));
    out.insert(QStringLiteral("fingerprint"), QString::fromStdString(genRes->fingerprint_sha256));
    sodium_memzero(genRes->private_key_pem.data(), genRes->private_key_pem.size());
    return out;
}

QString VaultController::readKeyFileUtf8(const QUrl& fileUrl) {
    return readTextFileUtf8(fileUrl);
}

QString VaultController::readTextFileUtf8(const QUrl& fileUrl) {
    setLastError({});
    const QString path = fileUrl.isLocalFile() ? fileUrl.toLocalFile() : fileUrl.toString();
    QFile file(path);
    if (!file.open(QIODevice::ReadOnly)) {
        setLastError(QStringLiteral("无法读取文件"));
        return {};
    }
    constexpr qint64 kMaxFileBytes = 2LL * 1024LL * 1024LL;
    if (file.size() > kMaxFileBytes) {
        setLastError(QStringLiteral("文件大小超过 2 MB 限制"));
        return {};
    }
    return QString::fromUtf8(file.readAll());
}

bool VaultController::deleteKnownHost(const QString& knownHostId) {
    if (!store_) return false;
    auto res = store_->soft_delete(knownHostId.toStdString());
    if (!res) {
        setLastError(QString::fromStdString(res.error().message));
        return false;
    }
    refreshKnownHosts();
    emit vaultDataMutated();
    return true;
}

bool VaultController::trustHostKey(const QString& host,
                                   int port,
                                   const QString& algorithm,
                                   const QString& fingerprintSha256,
                                   const QString& publicKeyBase64) {
    if (!store_) return false;
    model::KnownHostEntity kh;
    kh.host_pattern = host.toStdString();
    kh.port = static_cast<std::uint16_t>(port);
    kh.algorithm = algorithm.toStdString();
    kh.fingerprint_sha256 = fingerprintSha256.toStdString();
    kh.public_key_base64 = publicKeyBase64.toStdString();
    kh.trusted_at_ms = QDateTime::currentMSecsSinceEpoch();

    auto res = store_->trust_known_host(kh);
    if (!res) {
        setLastError(QString::fromStdString(res.error().message));
        return false;
    }
    refreshKnownHosts();
    emit vaultDataMutated();
    return true;
}

void VaultController::refreshAll() {
    refreshGroups();
    refreshHosts();
    refreshSshKeys();
    refreshKnownHosts();
    refreshSnippets();
    refreshScripts();
    refreshPortForwards();
}

bool VaultController::saveSnippet(const QVariantMap& snippetMap) {
    if (!store_) {
        setLastError(QStringLiteral("Vault 未解锁"));
        return false;
    }
    setLastError({});

    const QString existingId = snippetMap.value(QStringLiteral("id")).toString().trimmed();
    std::optional<std::string> existing_opt;
    model::SnippetEntity snip;
    if (!existingId.isEmpty()) {
        existing_opt = existingId.toStdString();
        if (auto all_snips = store_->list_snippets(false); all_snips) {
            for (const auto& item : *all_snips) {
                if (item.meta.id == *existing_opt) {
                    snip = item.data;
                    break;
                }
            }
        }
    }

    snip.label = snippetMap.value(QStringLiteral("label")).toString().trimmed().toStdString();
    snip.category =
        snippetMap.value(QStringLiteral("category"), QStringLiteral("General")).toString().trimmed().toStdString();
    if (snip.category.empty()) {
        snip.category = "General";
    }
    snip.command = snippetMap.value(QStringLiteral("command")).toString().toStdString();

    auto res = store_->put_snippet(
        snip, existing_opt ? std::optional<std::string_view>(*existing_opt) : std::nullopt);
    if (!res) {
        setLastError(QString::fromStdString(res.error().message));
        return false;
    }
    refreshSnippets();
    emit vaultDataMutated();
    return true;
}

bool VaultController::deleteSnippet(const QString& snippetId) {
    if (!store_) return false;
    auto res = store_->soft_delete(snippetId.toStdString());
    if (!res) {
        setLastError(QString::fromStdString(res.error().message));
        return false;
    }
    refreshSnippets();
    emit vaultDataMutated();
    return true;
}

bool VaultController::saveScript(const QVariantMap& scriptMap) {
    if (!store_) {
        setLastError(QStringLiteral("Vault 未解锁"));
        return false;
    }
    setLastError({});

    const QString existingId = scriptMap.value(QStringLiteral("id")).toString().trimmed();
    std::optional<std::string> existing_opt;
    model::ScriptEntity script;
    if (!existingId.isEmpty()) {
        existing_opt = existingId.toStdString();
        if (auto old_script = store_->get_script(*existing_opt); old_script) {
            script = old_script->data;
        }
    }

    script.label = scriptMap.value(QStringLiteral("label")).toString().trimmed().toStdString();
    script.category =
        scriptMap.value(QStringLiteral("category"), QStringLiteral("General")).toString().trimmed().toStdString();
    if (script.category.empty()) {
        script.category = "General";
    }
    script.interpreter =
        scriptMap.value(QStringLiteral("interpreter"), QStringLiteral("/bin/bash")).toString().trimmed().toStdString();
    if (script.interpreter.empty()) {
        script.interpreter = "/bin/bash";
    }
    script.content = scriptMap.value(QStringLiteral("content")).toString().toStdString();
    const QString desc = scriptMap.value(QStringLiteral("description")).toString().trimmed();
    if (!desc.isEmpty()) {
        script.description = desc.toStdString();
    } else if (scriptMap.contains(QStringLiteral("description"))) {
        script.description.reset();
    }

    auto res = store_->put_script(
        script, existing_opt ? std::optional<std::string_view>(*existing_opt) : std::nullopt);
    if (!res) {
        setLastError(QString::fromStdString(res.error().message));
        return false;
    }
    refreshScripts();
    emit vaultDataMutated();
    return true;
}

bool VaultController::deleteScript(const QString& scriptId) {
    if (!store_) return false;
    auto res = store_->soft_delete(scriptId.toStdString());
    if (!res) {
        setLastError(QString::fromStdString(res.error().message));
        return false;
    }
    refreshScripts();
    emit vaultDataMutated();
    return true;
}

QVariantMap VaultController::exportVaultBundleToFile(const QUrl& fileUrl) {
    QVariantMap out;
    out.insert(QStringLiteral("ok"), false);
    if (!store_) {
        out.insert(QStringLiteral("error"), QStringLiteral("Vault 未解锁"));
        return out;
    }

    auto bundle = sync::export_offline_bundle(*store_);
    if (!bundle) {
        out.insert(QStringLiteral("error"), QString::fromStdString(bundle.error().message));
        return out;
    }

    const QString path = fileUrl.isLocalFile() ? fileUrl.toLocalFile() : fileUrl.toString();
    QSaveFile file(path);
    if (!file.open(QIODevice::WriteOnly)) {
        out.insert(QStringLiteral("error"), QStringLiteral("无法写入目标文件"));
        return out;
    }
    file.write(bundle->data(), static_cast<qint64>(bundle->size()));
    if (!file.commit()) {
        out.insert(QStringLiteral("error"), QStringLiteral("提交加密同步包失败"));
        return out;
    }

    out.insert(QStringLiteral("ok"), true);
    out.insert(QStringLiteral("path"), path);
    return out;
}

QVariantMap VaultController::importVaultBundleFromFile(const QUrl& fileUrl) {
    QVariantMap out;
    out.insert(QStringLiteral("ok"), false);
    if (!store_) {
        out.insert(QStringLiteral("error"), QStringLiteral("Vault 未解锁"));
        return out;
    }

    const QString path = fileUrl.isLocalFile() ? fileUrl.toLocalFile() : fileUrl.toString();
    QFile file(path);
    if (!file.open(QIODevice::ReadOnly)) {
        out.insert(QStringLiteral("error"), QStringLiteral("无法读取加密同步包"));
        return out;
    }
    const QByteArray bytes = file.readAll();
    auto stats = sync::import_offline_bundle(
        *store_, std::string_view(bytes.constData(), static_cast<std::size_t>(bytes.size())));
    if (!stats) {
        out.insert(QStringLiteral("error"), QString::fromStdString(stats.error().message));
        return out;
    }

    refreshAll();
    if (stats->inserted + stats->updated + stats->conflicts > 0) {
        emit vaultDataMutated();
    }
    out.insert(QStringLiteral("ok"), true);
    out.insert(QStringLiteral("inserted"), static_cast<qint64>(stats->inserted));
    out.insert(QStringLiteral("updated"), static_cast<qint64>(stats->updated));
    out.insert(QStringLiteral("skipped"), static_cast<qint64>(stats->skipped));
    out.insert(QStringLiteral("conflicts"), static_cast<qint64>(stats->conflicts));
    return out;
}

void VaultController::refreshHosts() {
    hosts_.clear();
    if (!store_) {
        emit hostsChanged();
        return;
    }
    auto list_res = store_->list_hosts(false);
    if (!list_res) {
        setLastError(QString::fromStdString(list_res.error().message));
        emit hostsChanged();
        return;
    }
    QSettings usage(QStringLiteral("Krysh"), QStringLiteral("Krysh"));
    usage.beginGroup(QStringLiteral("hostLastUsed"));
    for (const auto& item : *list_res) {
        QVariantMap m;
        m.insert(QStringLiteral("id"), QString::fromStdString(item.meta.id));
        m.insert(QStringLiteral("label"), QString::fromStdString(item.data.label));
        m.insert(QStringLiteral("hostname"), QString::fromStdString(item.data.hostname));
        m.insert(QStringLiteral("port"), static_cast<int>(item.data.port));
        m.insert(QStringLiteral("username"), QString::fromStdString(item.data.username));
        m.insert(QStringLiteral("authMethod"),
                 QString::fromUtf8(model::to_string(item.data.auth_method).data(),
                                   static_cast<qsizetype>(model::to_string(item.data.auth_method).size())));
        m.insert(QStringLiteral("sshKeyId"),
                 item.data.ssh_key_id ? QString::fromStdString(*item.data.ssh_key_id) : QString());
        m.insert(QStringLiteral("jumpHostId"),
                 item.data.jump_host_id ? QString::fromStdString(*item.data.jump_host_id)
                                        : QString());
        m.insert(QStringLiteral("hasPassword"), item.data.password.has_value() && !item.data.password->empty());
        m.insert(QStringLiteral("notes"),
                 item.data.notes ? QString::fromStdString(*item.data.notes) : QString());
        m.insert(QStringLiteral("pinned"), item.data.pinned);
        const QString groupId =
            item.data.group_id ? QString::fromStdString(*item.data.group_id) : QString();
        // A host whose group was deleted on another device simply shows up as ungrouped.
        const bool groupKnown = !groupId.isEmpty() && group_names_.contains(groupId);
        m.insert(QStringLiteral("groupId"), groupKnown ? groupId : QString());
        m.insert(QStringLiteral("groupName"), groupKnown ? group_names_.value(groupId) : QString());
        m.insert(QStringLiteral("lastUsedMs"),
                 usage.value(QString::fromStdString(item.meta.id), 0).toLongLong());
        hosts_.append(m);
    }
    emit hostsChanged();
}

void VaultController::refreshSshKeys() {
    ssh_keys_.clear();
    if (!store_) {
        emit sshKeysChanged();
        return;
    }
    auto list_res = store_->list_ssh_keys(false);
    if (!list_res) {
        setLastError(QString::fromStdString(list_res.error().message));
        emit sshKeysChanged();
        return;
    }
    for (const auto& item : *list_res) {
        QVariantMap m;
        m.insert(QStringLiteral("id"), QString::fromStdString(item.meta.id));
        m.insert(QStringLiteral("label"), QString::fromStdString(item.data.label));
        m.insert(QStringLiteral("keyType"),
                 QString::fromUtf8(model::to_string(item.data.key_type).data(),
                                   static_cast<qsizetype>(model::to_string(item.data.key_type).size())));
        m.insert(QStringLiteral("hasPassphrase"),
                 item.data.passphrase.has_value() && !item.data.passphrase->empty());
        m.insert(QStringLiteral("publicKeyOpenssh"),
                 item.data.public_key_openssh ? QString::fromStdString(*item.data.public_key_openssh)
                                              : QString());
        m.insert(QStringLiteral("fingerprint"),
                 item.data.fingerprint_sha256 ? QString::fromStdString(*item.data.fingerprint_sha256)
                                              : QString());
        ssh_keys_.append(m);
    }
    emit sshKeysChanged();
}

void VaultController::refreshKnownHosts() {
    known_hosts_.clear();
    if (!store_) {
        emit knownHostsChanged();
        return;
    }
    auto list_res = store_->list_known_hosts(false);
    if (!list_res) {
        setLastError(QString::fromStdString(list_res.error().message));
        emit knownHostsChanged();
        return;
    }
    for (const auto& item : *list_res) {
        QVariantMap m;
        m.insert(QStringLiteral("id"), QString::fromStdString(item.meta.id));
        m.insert(QStringLiteral("hostPattern"), QString::fromStdString(item.data.host_pattern));
        m.insert(QStringLiteral("port"), static_cast<int>(item.data.port));
        m.insert(QStringLiteral("algorithm"), QString::fromStdString(item.data.algorithm));
        m.insert(QStringLiteral("fingerprint"), QString::fromStdString(item.data.fingerprint_sha256));
        m.insert(QStringLiteral("trustedAtMs"), static_cast<qint64>(item.data.trusted_at_ms));
        known_hosts_.append(m);
    }
    emit knownHostsChanged();
}

void VaultController::refreshSnippets() {
    snippets_.clear();
    if (!store_) {
        emit snippetsChanged();
        return;
    }
    auto list_res = store_->list_snippets(false);
    if (!list_res) {
        setLastError(QString::fromStdString(list_res.error().message));
        emit snippetsChanged();
        return;
    }
    for (const auto& item : *list_res) {
        QVariantMap m;
        m.insert(QStringLiteral("id"), QString::fromStdString(item.meta.id));
        m.insert(QStringLiteral("label"), QString::fromStdString(item.data.label));
        m.insert(QStringLiteral("category"), QString::fromStdString(item.data.category));
        m.insert(QStringLiteral("command"), QString::fromStdString(item.data.command));
        snippets_.append(m);
    }
    emit snippetsChanged();
}

void VaultController::refreshScripts() {
    scripts_.clear();
    if (!store_) {
        emit scriptsChanged();
        return;
    }
    auto list_res = store_->list_scripts(false);
    if (!list_res) {
        setLastError(QString::fromStdString(list_res.error().message));
        emit scriptsChanged();
        return;
    }
    for (const auto& item : *list_res) {
        QVariantMap m;
        m.insert(QStringLiteral("id"), QString::fromStdString(item.meta.id));
        m.insert(QStringLiteral("label"), QString::fromStdString(item.data.label));
        m.insert(QStringLiteral("category"), QString::fromStdString(item.data.category));
        m.insert(QStringLiteral("interpreter"), QString::fromStdString(item.data.interpreter));
        m.insert(QStringLiteral("content"), QString::fromStdString(item.data.content));
        m.insert(QStringLiteral("description"),
                 item.data.description ? QString::fromStdString(*item.data.description) : QString());
        scripts_.append(m);
    }
    emit scriptsChanged();
}

bool VaultController::savePortForward(const QVariantMap& pfMap) {
    if (!store_) {
        setLastError(QStringLiteral("Vault 未解锁"));
        return false;
    }
    setLastError({});

    model::PortForwardEntity pf;
    pf.label = pfMap.value(QStringLiteral("label")).toString().trimmed().toStdString();
    const QString dirStr =
        pfMap.value(QStringLiteral("direction"), QStringLiteral("local")).toString();
    auto dirRes = model::port_forward_direction_from_string(dirStr.toStdString());
    pf.direction = dirRes ? *dirRes : model::PortForwardDirection::Local;

    const QString hostId = pfMap.value(QStringLiteral("hostId")).toString().trimmed();
    if (!hostId.isEmpty()) {
        pf.host_id = hostId.toStdString();
    }
    pf.bind_address =
        pfMap.value(QStringLiteral("bindAddress"), QStringLiteral("127.0.0.1")).toString().trimmed().toStdString();
    if (pf.bind_address.empty()) {
        pf.bind_address = "127.0.0.1";
    }
    const int rawBindPort = pfMap.value(QStringLiteral("bindPort"), 8080).toInt();
    if (rawBindPort < 1 || rawBindPort > 65535) {
        setLastError(QStringLiteral("监听端口必须在 1 到 65535 之间"));
        return false;
    }
    pf.bind_port = static_cast<std::uint16_t>(rawBindPort);
    pf.target_host =
        pfMap.value(QStringLiteral("targetHost"), QStringLiteral("127.0.0.1")).toString().trimmed().toStdString();
    if (pf.target_host.empty()) {
        pf.target_host = "127.0.0.1";
    }
    const int rawTargetPort = pfMap.value(QStringLiteral("targetPort"), 80).toInt();
    const int minTargetPort = (pf.direction == model::PortForwardDirection::Dynamic) ? 0 : 1;
    if (rawTargetPort < minTargetPort || rawTargetPort > 65535) {
        setLastError(QStringLiteral("目标端口必须在合法范围内"));
        return false;
    }
    pf.target_port = static_cast<std::uint16_t>(rawTargetPort);

    const QString existingId = pfMap.value(QStringLiteral("id")).toString().trimmed();
    std::optional<std::string> existing_opt;
    if (!existingId.isEmpty()) {
        existing_opt = existingId.toStdString();
    }

    auto res = store_->put_port_forward(
        pf, existing_opt ? std::optional<std::string_view>(*existing_opt) : std::nullopt);
    if (!res) {
        setLastError(QString::fromStdString(res.error().message));
        return false;
    }
    refreshPortForwards();
    emit vaultDataMutated();
    return true;
}

bool VaultController::deletePortForward(const QString& pfId) {
    if (!store_) return false;
    auto res = store_->soft_delete(pfId.toStdString());
    if (!res) {
        setLastError(QString::fromStdString(res.error().message));
        return false;
    }
    refreshPortForwards();
    emit vaultDataMutated();
    return true;
}

void VaultController::refreshPortForwards() {
    port_forwards_.clear();
    if (!store_) {
        emit portForwardsChanged();
        return;
    }
    auto list_res = store_->list_port_forwards(false);
    if (!list_res) {
        setLastError(QString::fromStdString(list_res.error().message));
        emit portForwardsChanged();
        return;
    }
    for (const auto& item : *list_res) {
        QVariantMap m;
        m.insert(QStringLiteral("id"), QString::fromStdString(item.meta.id));
        m.insert(QStringLiteral("label"), QString::fromStdString(item.data.label));
        m.insert(QStringLiteral("direction"),
                 QString::fromUtf8(model::to_string(item.data.direction).data(),
                                   static_cast<qsizetype>(model::to_string(item.data.direction).size())));
        m.insert(QStringLiteral("hostId"),
                 item.data.host_id ? QString::fromStdString(*item.data.host_id) : QString());
        m.insert(QStringLiteral("bindAddress"), QString::fromStdString(item.data.bind_address));
        m.insert(QStringLiteral("bindPort"), static_cast<int>(item.data.bind_port));
        m.insert(QStringLiteral("targetHost"), QString::fromStdString(item.data.target_host));
        m.insert(QStringLiteral("targetPort"), static_cast<int>(item.data.target_port));
        port_forwards_.append(m);
    }
    emit portForwardsChanged();
}

}  // namespace krysh::win
