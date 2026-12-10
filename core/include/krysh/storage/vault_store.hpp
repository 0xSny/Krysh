#pragma once

#include "krysh/core/error.hpp"
#include "krysh/core/secure_buffer.hpp"
#include "krysh/crypto/crypto_engine.hpp"
#include "krysh/model/entities.hpp"
#include "krysh/sync/sync_transport.hpp"

#include <filesystem>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

struct sqlite3;

namespace krysh::storage {

struct ImportStats {
    std::size_t inserted = 0;
    std::size_t updated = 0;
    std::size_t skipped = 0;
    std::size_t conflicts = 0;
};

/// Where records handed to VaultStore::apply_remote_records come from.
enum class RemoteSource {
    /// The sync server's current state (pull or push-conflict response): records adopted from
    /// it are already on the server, so they become `clean`.
    Server,
    /// An offline backup bundle: the server may not have these records, so anything adopted
    /// from it stays `dirty` and is uploaded by the next cloud sync.
    OfflineBundle,
};

class VaultStore {
public:
    struct CreateResult {
        std::unique_ptr<VaultStore> store;
        std::string recovery_key;
    };

    ~VaultStore();

    VaultStore(const VaultStore&) = delete;
    VaultStore& operator=(const VaultStore&) = delete;
    VaultStore(VaultStore&&) = delete;
    VaultStore& operator=(VaultStore&&) = delete;

    [[nodiscard]] static Result<CreateResult> create(
        const std::filesystem::path& vault_dir,
        std::string_view master_password,
        const crypto::KdfParams& kdf_params = crypto::KdfParams::moderate());

    [[nodiscard]] static Result<std::unique_ptr<VaultStore>> open(
        const std::filesystem::path& vault_dir,
        std::string_view master_password);

    [[nodiscard]] static Result<std::unique_ptr<VaultStore>> open_with_recovery_key(
        const std::filesystem::path& vault_dir,
        std::string_view recovery_key);

    /// Initializes a local encrypted SQLCipher vault from a remote VaultHeader JSON
    /// (used when restoring a synced vault onto a new device such as iOS/Windows).
    [[nodiscard]] static Result<std::unique_ptr<VaultStore>> create_from_remote_header(
        const std::filesystem::path& vault_dir,
        std::string_view header_json,
        std::string_view master_password);

    [[nodiscard]] const crypto::VaultHeader& header() const noexcept { return header_; }
    [[nodiscard]] const std::filesystem::path& vault_dir() const noexcept { return vault_dir_; }
    [[nodiscard]] const std::string& vault_id() const noexcept { return header_.vault_id; }
    [[nodiscard]] const std::string& sync_auth_hash() const noexcept { return sync_auth_hash_; }
    [[nodiscard]] Result<std::string> sync_cursor() const;

    [[nodiscard]] Result<void> change_master_password(
        std::string_view new_password,
        const crypto::KdfParams& new_params = crypto::KdfParams::moderate());

    /// A master password change computed but not yet applied. Lets a client publish the new
    /// header/credential to the sync server first and only then commit it locally, so a
    /// failed upload never leaves the local vault on a password the server does not know.
    struct PreparedPasswordChange {
        crypto::VaultHeader header;
        std::string header_json;
        std::string old_sync_auth_hash;  ///< Proves the old credential to the server.
        std::string new_sync_auth_hash;

        PreparedPasswordChange() = default;
        PreparedPasswordChange(PreparedPasswordChange&&) noexcept = default;
        PreparedPasswordChange& operator=(PreparedPasswordChange&&) noexcept = default;
        PreparedPasswordChange(const PreparedPasswordChange&) = delete;
        PreparedPasswordChange& operator=(const PreparedPasswordChange&) = delete;
        ~PreparedPasswordChange();
    };

    /// Verifies `current_password` against this vault and re-wraps the (unchanged) VDK under
    /// `new_password` with a fresh salt. Nothing is written.
    [[nodiscard]] Result<PreparedPasswordChange> prepare_master_password_change(
        std::string_view current_password,
        std::string_view new_password,
        const crypto::KdfParams& new_params = crypto::KdfParams::moderate()) const;

    /// Persists a change produced by prepare_master_password_change on this store.
    [[nodiscard]] Result<void> commit_master_password_change(
        const PreparedPasswordChange& prepared);

    /// Adopts a vault header whose master password was changed on another device: it must be
    /// for this vault and `master_password` must unwrap the same VDK this store holds. Updates
    /// the local header and sync auth hash; entity data is untouched.
    [[nodiscard]] Result<void> adopt_remote_header(std::string_view header_json,
                                                   std::string_view master_password);

    // Host CRUD
    [[nodiscard]] Result<model::StoredEntity<model::HostEntity>> put_host(
        const model::HostEntity& host,
        std::optional<std::string_view> existing_id = std::nullopt);
    [[nodiscard]] Result<model::StoredEntity<model::HostEntity>> get_host(std::string_view id) const;
    [[nodiscard]] Result<std::vector<model::StoredEntity<model::HostEntity>>> list_hosts(
        bool include_deleted = false) const;

    // Group CRUD
    [[nodiscard]] Result<model::StoredEntity<model::GroupEntity>> put_group(
        const model::GroupEntity& group,
        std::optional<std::string_view> existing_id = std::nullopt);
    [[nodiscard]] Result<std::vector<model::StoredEntity<model::GroupEntity>>> list_groups(
        bool include_deleted = false) const;

    // SSH Key CRUD
    [[nodiscard]] Result<model::StoredEntity<model::SshKeyEntity>> put_ssh_key(
        const model::SshKeyEntity& key,
        std::optional<std::string_view> existing_id = std::nullopt);
    [[nodiscard]] Result<model::StoredEntity<model::SshKeyEntity>> get_ssh_key(
        std::string_view id) const;
    [[nodiscard]] Result<std::vector<model::StoredEntity<model::SshKeyEntity>>> list_ssh_keys(
        bool include_deleted = false) const;

    // KnownHost CRUD
    [[nodiscard]] Result<model::StoredEntity<model::KnownHostEntity>> put_known_host(
        const model::KnownHostEntity& known_host,
        std::optional<std::string_view> existing_id = std::nullopt);
    [[nodiscard]] Result<model::StoredEntity<model::KnownHostEntity>> trust_known_host(
        const model::KnownHostEntity& known_host);
    [[nodiscard]] Result<std::vector<model::StoredEntity<model::KnownHostEntity>>> list_known_hosts(
        bool include_deleted = false) const;

    // Snippet CRUD
    [[nodiscard]] Result<model::StoredEntity<model::SnippetEntity>> put_snippet(
        const model::SnippetEntity& snippet,
        std::optional<std::string_view> existing_id = std::nullopt);
    [[nodiscard]] Result<std::vector<model::StoredEntity<model::SnippetEntity>>> list_snippets(
        bool include_deleted = false) const;

    // Script CRUD
    [[nodiscard]] Result<model::StoredEntity<model::ScriptEntity>> put_script(
        const model::ScriptEntity& script,
        std::optional<std::string_view> existing_id = std::nullopt);
    [[nodiscard]] Result<model::StoredEntity<model::ScriptEntity>> get_script(
        std::string_view id) const;
    [[nodiscard]] Result<std::vector<model::StoredEntity<model::ScriptEntity>>> list_scripts(
        bool include_deleted = false) const;

    // PortForward CRUD
    [[nodiscard]] Result<model::StoredEntity<model::PortForwardEntity>> put_port_forward(
        const model::PortForwardEntity& pf,
        std::optional<std::string_view> existing_id = std::nullopt);
    [[nodiscard]] Result<std::vector<model::StoredEntity<model::PortForwardEntity>>>
    list_port_forwards(bool include_deleted = false) const;

    // Tombstone soft delete (never physically deletes sync entities)
    [[nodiscard]] Result<void> soft_delete(std::string_view entity_id);

    // Sync support
    [[nodiscard]] Result<std::vector<sync::SyncRecord>> list_all_sync_records() const;
    [[nodiscard]] Result<std::vector<sync::SyncRecord>> list_dirty_sync_records() const;
    [[nodiscard]] Result<void> mark_records_synced(
        std::span<const std::string> ids,
        std::string_view new_cursor = {});
    [[nodiscard]] Result<void> mark_records_synced(
        std::span<const std::pair<std::string, std::uint64_t>> id_versions,
        std::string_view new_cursor = {});
    [[nodiscard]] Result<ImportStats> apply_remote_records(
        std::span<const sync::SyncRecord> records,
        RemoteSource source = RemoteSource::Server);

private:
    VaultStore(std::filesystem::path vault_dir,
               crypto::VaultHeader header,
               SecureBuffer vdk,
               std::string sync_auth_hash,
               sqlite3* db);

    [[nodiscard]] Result<void> init_schema();
    [[nodiscard]] Result<model::SyncMeta> put_serialized_entity(
        model::EntityType type,
        std::uint32_t schema_version,
        std::string_view plaintext_json,
        std::optional<std::string_view> existing_id);
    [[nodiscard]] Result<std::pair<model::SyncMeta, std::string>> get_serialized_entity(
        std::string_view id,
        model::EntityType expected_type) const;
    [[nodiscard]] Result<std::vector<std::pair<model::SyncMeta, std::string>>>
    list_serialized_entities(model::EntityType type, bool include_deleted) const;

    [[nodiscard]] Result<std::string> decrypt_record_plaintext(
        const sync::SyncRecord& record) const;

    std::filesystem::path vault_dir_;
    crypto::VaultHeader header_;
    SecureBuffer vdk_;
    std::string sync_auth_hash_;
    sqlite3* db_ = nullptr;
};

}  // namespace krysh::storage
