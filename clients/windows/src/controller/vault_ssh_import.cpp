// VaultController::importFromSshDirectory - one-click onboarding from an existing OpenSSH setup
// (~/.ssh/config, private keys, known_hosts). Parsing lives in core (krysh/ssh/ssh_config_import);
// this file only does file I/O, de-duplication against the vault and the writes.

#include "controller/vault_controller.hpp"

#include "krysh/ssh/ssh_config_import.hpp"
#include "krysh/ssh/ssh_key_utils.hpp"

#include <QDateTime>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QHash>
#include <QSet>
#include <QStringList>
#include <QUrl>

#include <sodium.h>

namespace krysh::win {
namespace {

constexpr qint64 kMaxImportFileBytes = 1024 * 1024;

QByteArray read_small_file(const QString& path) {
    QFile f(path);
    if (!f.open(QIODevice::ReadOnly) || f.size() > kMaxImportFileBytes) {
        return {};
    }
    return f.readAll();
}

QString expand_identity_path(const QString& raw, const QString& sshDir) {
    QString p = raw;
    const QString home = QDir::homePath();
    if (p.startsWith(QLatin1String("~/")) || p.startsWith(QLatin1String("~\\"))) {
        p = home + p.mid(1);
    } else if (p == QLatin1String("~")) {
        p = home;
    }
    p.replace(QLatin1String("%d"), home);
    if (QDir::isRelativePath(p)) {
        p = QDir(sshDir).filePath(p);
    }
    return QDir::cleanPath(p);
}

/// True when the key needs a passphrase: OpenSSH container with a cipher other than "none",
/// or a legacy / PKCS#8 encrypted PEM.
bool private_key_is_encrypted(const QByteArray& pem) {
    if (pem.contains("ENCRYPTED")) {
        return true;
    }
    const QByteArray begin = "-----BEGIN OPENSSH PRIVATE KEY-----";
    const QByteArray end = "-----END OPENSSH PRIVATE KEY-----";
    const qsizetype b = pem.indexOf(begin);
    const qsizetype e = pem.indexOf(end);
    if (b < 0 || e < 0 || e <= b) {
        return false;
    }
    QByteArray body = pem.mid(b + begin.size(), e - b - begin.size());
    body = body.simplified().replace(' ', "");
    const QByteArray blob = QByteArray::fromBase64(body);
    const QByteArray magic("openssh-key-v1\0", 15);
    if (!blob.startsWith(magic) || blob.size() < magic.size() + 4) {
        return false;
    }
    const auto* p = reinterpret_cast<const unsigned char*>(blob.constData()) + magic.size();
    const quint32 len = (quint32(p[0]) << 24) | (quint32(p[1]) << 16) | (quint32(p[2]) << 8) | p[3];
    if (len > 64 || magic.size() + 4 + qsizetype(len) > blob.size()) {
        return false;
    }
    return blob.mid(magic.size() + 4, len) != "none";
}

model::SshKeyType key_type_from_openssh(const std::string& t) {
    if (t == "ssh-ed25519") return model::SshKeyType::Ed25519;
    if (t.rfind("ecdsa-", 0) == 0) return model::SshKeyType::Ecdsa;
    if (t == "ssh-rsa") return model::SshKeyType::Rsa;
    return model::SshKeyType::Unknown;
}

QString jump_alias(const std::string& proxyJump) {
    // "user@bastion:2222" -> "bastion"
    QString s = QString::fromStdString(proxyJump);
    const qsizetype at = s.lastIndexOf(QLatin1Char('@'));
    if (at >= 0) s = s.mid(at + 1);
    if (s.startsWith(QLatin1Char('['))) {
        const qsizetype close = s.indexOf(QLatin1Char(']'));
        return close > 0 ? s.mid(1, close - 1) : s;
    }
    const qsizetype colon = s.indexOf(QLatin1Char(':'));
    return colon >= 0 ? s.left(colon) : s;
}

}  // namespace

QVariantMap VaultController::importFromSshDirectory(const QString& dirPath) {
    QVariantMap out;
    out.insert(QStringLiteral("ok"), false);
    if (!store_) {
        out.insert(QStringLiteral("error"), QStringLiteral("Vault 未解锁"));
        return out;
    }
    QString dir = dirPath.trimmed();
    if (dir.startsWith(QLatin1String("file:"))) {
        dir = QUrl(dir).toLocalFile();
    }
    if (dir.isEmpty()) {
        dir = QDir::home().filePath(QStringLiteral(".ssh"));
    }
    if (!QFileInfo(dir).isDir()) {
        out.insert(QStringLiteral("error"), QStringLiteral("找不到目录：") + QDir::toNativeSeparators(dir));
        return out;
    }

    const QString configPath = QDir(dir).filePath(QStringLiteral("config"));
    const QByteArray configText = read_small_file(configPath);
    const auto config = ssh::parse_ssh_config(
        std::string_view(configText.constData(), static_cast<std::size_t>(configText.size())));

    int keysAdded = 0;
    int hostsAdded = 0;
    int hostsSkipped = 0;
    int knownAdded = 0;
    int knownConflicts = 0;
    QStringList encryptedKeys;
    QStringList notes;

    // ---------------- Private keys ----------------
    QHash<QString, QString> fingerprintToKeyId;
    if (auto keys = store_->list_ssh_keys(false); keys) {
        for (const auto& k : *keys) {
            if (k.data.fingerprint_sha256) {
                fingerprintToKeyId.insert(QString::fromStdString(*k.data.fingerprint_sha256),
                                          QString::fromStdString(k.meta.id));
            }
        }
    }
    QHash<QString, QString> pathToKeyId;  // cleaned absolute path -> vault key id

    auto importKeyFile = [&](const QString& path) -> QString {
        if (pathToKeyId.contains(path)) {
            return pathToKeyId.value(path);
        }
        pathToKeyId.insert(path, QString());
        QByteArray pem = read_small_file(path);
        if (pem.isEmpty() || !pem.contains("PRIVATE KEY")) {
            return {};
        }
        const std::string_view pemView(pem.constData(), static_cast<std::size_t>(pem.size()));
        const QString fileName = QFileInfo(path).fileName();
        auto derived = ssh::derive_openssh_public_key(pemView, {}, fileName.toStdString());
        if (derived) {
            const QString fp = QString::fromStdString(derived->fingerprint_sha256);
            if (const QString existing = fingerprintToKeyId.value(fp); !existing.isEmpty()) {
                pathToKeyId.insert(path, existing);
                sodium_memzero(pem.data(), static_cast<std::size_t>(pem.size()));
                return existing;
            }
        }
        model::SshKeyEntity key;
        key.label = fileName.toStdString();
        key.private_key_pem.assign(pem.constData(), static_cast<std::size_t>(pem.size()));
        sodium_memzero(pem.data(), static_cast<std::size_t>(pem.size()));
        key.key_type = derived ? key_type_from_openssh(derived->key_type) : model::SshKeyType::Unknown;
        if (derived) {
            key.public_key_openssh = derived->authorized_key_line;
            key.fingerprint_sha256 = derived->fingerprint_sha256;
        }
        const bool encrypted = private_key_is_encrypted(
            QByteArray::fromRawData(key.private_key_pem.data(),
                                    static_cast<qsizetype>(key.private_key_pem.size())));
        auto res = store_->put_ssh_key(key);
        sodium_memzero(key.private_key_pem.data(), key.private_key_pem.size());
        if (!res) {
            notes << QStringLiteral("密钥 %1 导入失败：%2")
                         .arg(fileName, QString::fromStdString(res.error().message));
            return {};
        }
        const QString id = QString::fromStdString(res->meta.id);
        ++keysAdded;
        if (encrypted) {
            encryptedKeys << fileName;
        }
        if (derived) {
            fingerprintToKeyId.insert(QString::fromStdString(derived->fingerprint_sha256), id);
        }
        pathToKeyId.insert(path, id);
        return id;
    };

    // Default identities ssh itself would try, in its order.
    QString defaultKeyId;
    for (const char* name : {"id_ed25519", "id_ecdsa", "id_rsa"}) {
        const QString path = QDir::cleanPath(QDir(dir).filePath(QString::fromLatin1(name)));
        if (QFileInfo::exists(path)) {
            const QString id = importKeyFile(path);
            if (defaultKeyId.isEmpty()) defaultKeyId = id;
        }
    }

    // ---------------- Hosts ----------------
    QSet<QString> existingHostKeys;  // "user@host:port", lower-case
    QHash<QString, QString> aliasToHostId;
    if (auto hosts = store_->list_hosts(false); hosts) {
        for (const auto& h : *hosts) {
            existingHostKeys.insert(QStringLiteral("%1@%2:%3")
                                        .arg(QString::fromStdString(h.data.username),
                                             QString::fromStdString(h.data.hostname))
                                        .arg(h.data.port)
                                        .toLower());
            aliasToHostId.insert(QString::fromStdString(h.data.label).toLower(),
                                 QString::fromStdString(h.meta.id));
        }
    }
    const QString localUser = qEnvironmentVariable("USERNAME");
    std::optional<std::string> groupId;  // created on first imported host only

    struct PendingJump {
        QString hostId;
        QString alias;
    };
    std::vector<PendingJump> pendingJumps;
    bool anyWithoutKey = false;

    for (const auto& ch : config.hosts) {
        const QString alias = QString::fromStdString(ch.alias);
        const QString user = ch.user.empty() ? localUser : QString::fromStdString(ch.user);
        const QString dedupeKey = QStringLiteral("%1@%2:%3")
                                      .arg(user, QString::fromStdString(ch.hostname))
                                      .arg(ch.port)
                                      .toLower();
        if (existingHostKeys.contains(dedupeKey)) {
            ++hostsSkipped;
            continue;
        }

        QString keyId;
        for (const auto& idf : ch.identity_files) {
            keyId = importKeyFile(expand_identity_path(QString::fromStdString(idf), dir));
            if (!keyId.isEmpty()) break;
        }
        if (keyId.isEmpty()) keyId = defaultKeyId;

        model::HostEntity host;
        host.label = ch.alias;
        host.hostname = ch.hostname;
        host.port = ch.port;
        host.username = user.toStdString();
        if (!keyId.isEmpty()) {
            host.auth_method = model::AuthMethod::PublicKey;
            host.ssh_key_id = keyId.toStdString();
        } else {
            host.auth_method = model::AuthMethod::Password;
            anyWithoutKey = true;
        }
        if (!groupId) {
            groupId = ensureGroupId(QStringLiteral("SSH Config"));
        }
        host.group_id = groupId;
        auto res = store_->put_host(host);
        if (!res) {
            notes << QStringLiteral("主机 %1 导入失败：%2")
                         .arg(alias, QString::fromStdString(res.error().message));
            continue;
        }
        const QString hostId = QString::fromStdString(res->meta.id);
        ++hostsAdded;
        existingHostKeys.insert(dedupeKey);
        aliasToHostId.insert(alias.toLower(), hostId);
        if (!ch.proxy_jump.empty()) {
            pendingJumps.push_back(PendingJump{hostId, jump_alias(ch.proxy_jump)});
        }
    }

    int unresolvedJumps = 0;
    for (const auto& pj : pendingJumps) {
        const QString jumpId = aliasToHostId.value(pj.alias.toLower());
        auto host_res = store_->get_host(pj.hostId.toStdString());
        if (jumpId.isEmpty() || jumpId == pj.hostId || !host_res) {
            ++unresolvedJumps;
            continue;
        }
        model::HostEntity updated = host_res->data;
        updated.jump_host_id = jumpId.toStdString();
        if (!store_->put_host(updated, std::string_view(host_res->meta.id))) {
            ++unresolvedJumps;
        }
    }

    // ---------------- known_hosts ----------------
    const QByteArray khText = read_small_file(QDir(dir).filePath(QStringLiteral("known_hosts")));
    const auto known = ssh::parse_known_hosts(
        std::string_view(khText.constData(), static_cast<std::size_t>(khText.size())));
    if (!known.entries.empty()) {
        std::vector<model::KnownHostEntity> existing;
        if (auto list = store_->list_known_hosts(false); list) {
            for (const auto& k : *list) existing.push_back(k.data);
        }
        const qint64 now = QDateTime::currentMSecsSinceEpoch();
        for (auto entry : known.entries) {
            bool identical = false;
            bool conflicting = false;
            for (const auto& e : existing) {
                if (e.host_pattern == entry.host_pattern && e.port == entry.port &&
                    e.algorithm == entry.algorithm) {
                    (e.fingerprint_sha256 == entry.fingerprint_sha256 ? identical : conflicting) = true;
                }
            }
            if (identical) continue;
            if (conflicting) {
                // Never let a file silently replace a key the user already confirmed in Krysh.
                ++knownConflicts;
                continue;
            }
            entry.trusted_at_ms = now;
            if (store_->trust_known_host(entry)) {
                ++knownAdded;
                existing.push_back(entry);
            }
        }
    }

    refreshAll();
    if (hostsAdded + keysAdded + knownAdded > 0) {
        emit vaultDataMutated();
    }

    if (config.had_include) notes << QStringLiteral("config 中的 Include 未展开导入");
    if (config.had_match) notes << QStringLiteral("Match 块已跳过");
    if (unresolvedJumps > 0) notes << QStringLiteral("%1 个 ProxyJump 未能对应到已导入主机").arg(unresolvedJumps);
    if (anyWithoutKey) notes << QStringLiteral("部分主机未找到私钥，已设为密码登录，请编辑补充");
    if (!encryptedKeys.isEmpty()) {
        notes << QStringLiteral("以下私钥有口令，请在密钥页编辑填写：") + encryptedKeys.join(QStringLiteral("、"));
    }
    if (known.skipped_hashed > 0) {
        notes << QStringLiteral("%1 条哈希化 known_hosts 记录无法还原主机名，已跳过").arg(known.skipped_hashed);
    }
    if (knownConflicts > 0) {
        notes << QStringLiteral("%1 条指纹与 Krysh 已信任的不一致，保留了 Krysh 中的记录").arg(knownConflicts);
    }

    QString summary = QStringLiteral("已导入 %1 台主机、%2 个密钥、%3 条主机指纹").arg(hostsAdded).arg(keysAdded).arg(knownAdded);
    if (hostsSkipped > 0) summary += QStringLiteral("（%1 台已存在，已跳过）").arg(hostsSkipped);
    if (hostsAdded == 0 && keysAdded == 0 && knownAdded == 0 && hostsSkipped == 0 && configText.isEmpty() &&
        khText.isEmpty() && defaultKeyId.isEmpty()) {
        summary = QStringLiteral("在 %1 中没有找到 config、私钥或 known_hosts").arg(QDir::toNativeSeparators(dir));
    }

    out.insert(QStringLiteral("ok"), true);
    out.insert(QStringLiteral("hosts"), hostsAdded);
    out.insert(QStringLiteral("keys"), keysAdded);
    out.insert(QStringLiteral("knownHosts"), knownAdded);
    out.insert(QStringLiteral("skippedHosts"), hostsSkipped);
    out.insert(QStringLiteral("summary"), summary);
    out.insert(QStringLiteral("notes"), notes);
    return out;
}

}  // namespace krysh::win
