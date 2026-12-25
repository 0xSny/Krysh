#pragma once

#include "krysh/storage/vault_store.hpp"

#include <QHash>
#include <QObject>
#include <QString>
#include <QUrl>
#include <QVariantList>
#include <QVariantMap>
#include <memory>

namespace krysh::win {

class VaultController final : public QObject {
    Q_OBJECT
    Q_PROPERTY(bool vaultExists READ vaultExists NOTIFY stateChanged)
    Q_PROPERTY(bool unlocked READ unlocked NOTIFY stateChanged)
    Q_PROPERTY(bool hasDpapiCredential READ hasDpapiCredential NOTIFY stateChanged)
    Q_PROPERTY(QString vaultId READ vaultId NOTIFY stateChanged)
    Q_PROPERTY(QString pendingRecoveryKey READ pendingRecoveryKey NOTIFY stateChanged)
    Q_PROPERTY(QString lastError READ lastError NOTIFY lastErrorChanged)
    Q_PROPERTY(QVariantList hosts READ hosts NOTIFY hostsChanged)
    Q_PROPERTY(QVariantList groups READ groups NOTIFY groupsChanged)
    Q_PROPERTY(QVariantList sshKeys READ sshKeys NOTIFY sshKeysChanged)
    Q_PROPERTY(QVariantList knownHosts READ knownHosts NOTIFY knownHostsChanged)
    Q_PROPERTY(QVariantList snippets READ snippets NOTIFY snippetsChanged)
    Q_PROPERTY(QVariantList scripts READ scripts NOTIFY scriptsChanged)
    Q_PROPERTY(QVariantList portForwards READ portForwards NOTIFY portForwardsChanged)

public:
    explicit VaultController(QObject* parent = nullptr);
    ~VaultController() override;

    [[nodiscard]] bool vaultExists() const;
    [[nodiscard]] bool unlocked() const noexcept { return store_ != nullptr; }
    [[nodiscard]] bool hasDpapiCredential() const;
    [[nodiscard]] QString vaultId() const;
    [[nodiscard]] QString pendingRecoveryKey() const { return pending_recovery_key_; }
    [[nodiscard]] QString lastError() const { return last_error_; }

    [[nodiscard]] QVariantList hosts() const { return hosts_; }
    [[nodiscard]] QVariantList groups() const { return groups_; }
    [[nodiscard]] QVariantList sshKeys() const { return ssh_keys_; }
    [[nodiscard]] QVariantList knownHosts() const { return known_hosts_; }
    [[nodiscard]] QVariantList snippets() const { return snippets_; }
    [[nodiscard]] QVariantList scripts() const { return scripts_; }
    [[nodiscard]] QVariantList portForwards() const { return port_forwards_; }

    [[nodiscard]] storage::VaultStore* store() const noexcept { return store_.get(); }

    /// Applies a prepared master password change and keeps a remembered DPAPI credential in
    /// step with it. Sets lastError and returns false on failure.
    bool commitMasterPasswordChange(const storage::VaultStore::PreparedPasswordChange& prepared,
                                    const QString& newPassword);
    /// Adopts a header re-wrapped under a new master password on another device.
    bool adoptRemoteHeader(const QString& headerJson, const QString& newPassword);

    Q_INVOKABLE QString createVault(const QString& masterPassword, bool rememberWithDpapi);
    Q_INVOKABLE void acknowledgeRecoveryKey();
    Q_INVOKABLE bool restoreFromRemoteHeader(const QString& headerJson,
                                               const QString& masterPassword,
                                               bool rememberWithDpapi);
    Q_INVOKABLE bool unlockWithPassword(const QString& masterPassword, bool rememberWithDpapi);
    Q_INVOKABLE bool unlockWithDpapi();
    Q_INVOKABLE bool unlockWithRecoveryKey(const QString& recoveryKey);
    Q_INVOKABLE void lockVault();
    Q_INVOKABLE void clearDpapiCredential();

    Q_INVOKABLE bool saveHost(const QVariantMap& hostMap);
    Q_INVOKABLE bool deleteHost(const QString& hostId);
    Q_INVOKABLE bool bindHostToSshKey(const QString& hostId, const QString& sshKeyId);
    Q_INVOKABLE bool setHostPinned(const QString& hostId, bool pinned);
    /// Records a connection for the "recent" list. Stored per device (QSettings), never synced.
    Q_INVOKABLE void markHostUsed(const QString& hostId);

    Q_INVOKABLE bool saveSshKey(const QVariantMap& keyMap);
    Q_INVOKABLE bool deleteSshKey(const QString& keyId);
    Q_INVOKABLE QVariantMap generateSshKeypair(const QString& keyType,
                                               const QString& passphrase,
                                               const QString& label);
    Q_INVOKABLE QString readKeyFileUtf8(const QUrl& fileUrl);
    Q_INVOKABLE QString readTextFileUtf8(const QUrl& fileUrl);

    Q_INVOKABLE bool deleteKnownHost(const QString& knownHostId);
    Q_INVOKABLE bool trustHostKey(const QString& host,
                                    int port,
                                    const QString& algorithm,
                                    const QString& fingerprintSha256,
                                    const QString& publicKeyBase64);

    Q_INVOKABLE bool saveSnippet(const QVariantMap& snippetMap);
    Q_INVOKABLE bool deleteSnippet(const QString& snippetId);

    Q_INVOKABLE bool saveScript(const QVariantMap& scriptMap);
    Q_INVOKABLE bool deleteScript(const QString& scriptId);

    Q_INVOKABLE bool savePortForward(const QVariantMap& pfMap);
    Q_INVOKABLE bool deletePortForward(const QString& pfId);

    Q_INVOKABLE QVariantMap exportVaultBundleToFile(const QUrl& fileUrl);
    Q_INVOKABLE QVariantMap importVaultBundleFromFile(const QUrl& fileUrl);
    /// Imports ~/.ssh (or `dirPath`): config hosts, referenced/default private keys, known_hosts.
    Q_INVOKABLE QVariantMap importFromSshDirectory(const QString& dirPath = {});

    Q_INVOKABLE void refreshAll();

signals:
    void stateChanged();
    void lastErrorChanged();
    void vaultDataMutated();
    void hostsChanged();
    void groupsChanged();
    void sshKeysChanged();
    void knownHostsChanged();
    void snippetsChanged();
    void scriptsChanged();
    void portForwardsChanged();

private:
    void setLastError(const QString& msg);
    void refreshHosts();
    void refreshGroups();
    /// Resolves a group by (case-insensitive) name, creating it when missing.
    [[nodiscard]] std::optional<std::string> ensureGroupId(const QString& name);
    void refreshSshKeys();
    void refreshKnownHosts();
    void refreshSnippets();
    void refreshScripts();
    void refreshPortForwards();

    QString data_dir_;
    QString vault_dir_;
    QString dpapi_path_;
    QString pending_recovery_key_;
    QString last_error_;
    std::unique_ptr<storage::VaultStore> store_;

    QVariantList hosts_;
    QVariantList groups_;
    QHash<QString, QString> group_names_;
    QVariantList ssh_keys_;
    QVariantList known_hosts_;
    QVariantList snippets_;
    QVariantList scripts_;
    QVariantList port_forwards_;
};

}  // namespace krysh::win
