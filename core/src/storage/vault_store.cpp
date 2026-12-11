#include "krysh/storage/vault_store.hpp"

#include "krysh/core/utf8_path.hpp"
#include "krysh/core/uuid.hpp"

#include <chrono>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <sqlcipher/sqlite3.h>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#endif

namespace krysh::storage {
namespace {

constexpr std::string_view kHeaderFileName = "vault.header.json";
constexpr std::string_view kDbFileName = "vault.db";

std::int64_t current_utc_ms() {
    const auto now = std::chrono::system_clock::now().time_since_epoch();
    return std::chrono::duration_cast<std::chrono::milliseconds>(now).count();
}

std::string make_entity_aad(std::string_view vault_id,
                            model::EntityType type,
                            std::string_view id,
                            std::uint32_t schema_version,
                            std::uint64_t version,
                            std::int64_t updated_at_ms,
                            std::optional<std::int64_t> deleted_at_ms,
                            std::uint32_t key_version) {
    const std::string del_str =
        deleted_at_ms.has_value() ? std::to_string(*deleted_at_ms) : std::string("null");
    return "krysh:entity:v2:" + std::string(vault_id) + ":" +
           std::string(model::to_string(type)) + ":" + std::string(id) + ":" +
           std::to_string(schema_version) + ":" + std::to_string(version) + ":" +
           std::to_string(updated_at_ms) + ":" + del_str + ":" + std::to_string(key_version);
}

class StmtGuard {
public:
    explicit StmtGuard(sqlite3_stmt* stmt = nullptr) noexcept : stmt_(stmt) {}
    ~StmtGuard() {
        if (stmt_) {
            sqlite3_finalize(stmt_);
        }
    }
    StmtGuard(const StmtGuard&) = delete;
    StmtGuard& operator=(const StmtGuard&) = delete;

    [[nodiscard]] sqlite3_stmt* get() const noexcept { return stmt_; }
    [[nodiscard]] sqlite3_stmt** out() noexcept { return &stmt_; }

private:
    sqlite3_stmt* stmt_ = nullptr;
};

class TransactionGuard {
public:
    explicit TransactionGuard(sqlite3* db) : db_(db) {}
    ~TransactionGuard() {
        if (active_ && db_) {
            sqlite3_exec(db_, "ROLLBACK;", nullptr, nullptr, nullptr);
        }
    }

    Result<void> begin() {
        char* err = nullptr;
        const int rc = sqlite3_exec(db_, "BEGIN IMMEDIATE;", nullptr, nullptr, &err);
        if (rc != SQLITE_OK) {
            std::string msg = err ? err : sqlite3_errmsg(db_);
            sqlite3_free(err);
            return std::unexpected(Error::make(ErrorCode::StorageIoFailed, std::move(msg)));
        }
        active_ = true;
        return {};
    }

    Result<void> commit() {
        char* err = nullptr;
        const int rc = sqlite3_exec(db_, "COMMIT;", nullptr, nullptr, &err);
        if (rc != SQLITE_OK) {
            std::string msg = err ? err : sqlite3_errmsg(db_);
            sqlite3_free(err);
            return std::unexpected(Error::make(ErrorCode::StorageIoFailed, std::move(msg)));
        }
        active_ = false;
        return {};
    }

private:
    sqlite3* db_ = nullptr;
    bool active_ = false;
};

Result<void> exec_sql(sqlite3* db, const char* sql) {
    char* err = nullptr;
    const int rc = sqlite3_exec(db, sql, nullptr, nullptr, &err);
    if (rc != SQLITE_OK) {
        std::string msg = err ? err : sqlite3_errmsg(db);
        sqlite3_free(err);
        return std::unexpected(Error::make(ErrorCode::StorageIoFailed, std::move(msg)));
    }
    return {};
}

Result<void> write_file_atomic(const std::filesystem::path& target, std::string_view content) {
    std::filesystem::path tmp_path = target;
    tmp_path += ".tmp";
    {
        std::ofstream ofs(tmp_path, std::ios::binary | std::ios::trunc);
        if (!ofs.is_open()) {
            return std::unexpected(
                Error::make(ErrorCode::StorageIoFailed, "Failed to open temporary header file"));
        }
        ofs.write(content.data(), static_cast<std::streamsize>(content.size()));
        ofs.flush();
        if (!ofs.good()) {
            return std::unexpected(
                Error::make(ErrorCode::StorageIoFailed, "Failed to write temporary header file"));
        }
    }

#ifdef _WIN32
    const std::wstring wtmp = tmp_path.wstring();
    const std::wstring wtarget = target.wstring();
    if (!MoveFileExW(wtmp.c_str(), wtarget.c_str(),
                     MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        std::error_code ec;
        std::filesystem::remove(tmp_path, ec);
        return std::unexpected(
            Error::make(ErrorCode::StorageIoFailed, "Failed to atomically replace header file"));
    }
#else
    const std::string stmp = path_to_utf8(tmp_path);
    const std::string starget = path_to_utf8(target);
    if (std::rename(stmp.c_str(), starget.c_str()) != 0) {
        std::error_code ec;
        std::filesystem::remove(tmp_path, ec);
        return std::unexpected(
            Error::make(ErrorCode::StorageIoFailed, "Failed to atomically replace header file"));
    }
#endif
    return {};
}

Result<std::string> read_file_text(const std::filesystem::path& path) {
    std::ifstream ifs(path, std::ios::binary);
    if (!ifs.is_open()) {
        return std::unexpected(Error::make(ErrorCode::NotFound, "Vault header file not found"));
    }
    std::string content((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
    if (ifs.bad()) {
        return std::unexpected(Error::make(ErrorCode::StorageIoFailed, "Failed to read vault header"));
    }
    return content;
}

Result<sqlite3*> open_encrypted_sqlite(const std::filesystem::path& db_path,
                                       std::string_view vault_id,
                                       std::span<const std::uint8_t> vdk,
                                       bool create_if_missing) {
    if (!create_if_missing) {
        std::error_code ec;
        if (!std::filesystem::exists(db_path, ec)) {
            return std::unexpected(
                Error::make(ErrorCode::NotFound, "Vault database file not found"));
        }
    }

    const std::string domain_tag = "krysh:sqlcipher:v1:" + std::string(vault_id);
    auto db_key = crypto::derive_subkey(vdk, domain_tag);
    if (!db_key) {
        return std::unexpected(db_key.error());
    }

    sqlite3* db = nullptr;
    const std::string db_utf8 = path_to_utf8(db_path);
    const int flags = create_if_missing ? (SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE)
                                        : SQLITE_OPEN_READWRITE;
    const int open_rc = sqlite3_open_v2(db_utf8.c_str(), &db, flags, nullptr);
    if (open_rc != SQLITE_OK) {
        std::string msg = db ? sqlite3_errmsg(db) : "sqlite3_open_v2 failed";
        if (db) {
            sqlite3_close_v2(db);
        }
        return std::unexpected(Error::make(ErrorCode::StorageIoFailed, std::move(msg)));
    }

    std::string hex_key = crypto::to_hex(db_key->span());
    std::string pragma_key = "PRAGMA key = \"x'" + hex_key + "'\";";
    sodium_memzero(hex_key.data(), hex_key.size());

    auto key_res = exec_sql(db, pragma_key.c_str());
    sodium_memzero(pragma_key.data(), pragma_key.size());
    if (!key_res) {
        sqlite3_close_v2(db);
        return std::unexpected(key_res.error());
    }

    // Verify the database key is valid by reading sqlite_master.
    // Scope StmtGuard so sqlite3_finalize releases the read lock before switching to WAL mode.
    {
        StmtGuard verify_stmt;
        if (sqlite3_prepare_v2(db, "SELECT count(*) FROM sqlite_master;", -1, verify_stmt.out(),
                               nullptr) != SQLITE_OK ||
            sqlite3_step(verify_stmt.get()) != SQLITE_ROW) {
            sqlite3_close_v2(db);
            return std::unexpected(
                Error::make(ErrorCode::CryptoAuthFailed, "Failed to unlock SQLCipher database"));
        }
    }

    if (auto wal = exec_sql(
            db, "PRAGMA journal_mode = WAL; PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 5000;");
        !wal) {
        sqlite3_close_v2(db);
        return std::unexpected(wal.error());
    }

    return db;
}

Result<sync::SyncRecord> read_sync_record_row(sqlite3_stmt* stmt) {
    sync::SyncRecord rec;
    const auto* id_ptr = reinterpret_cast<const char*>(sqlite3_column_text(stmt, 0));
    const auto* vid_ptr = reinterpret_cast<const char*>(sqlite3_column_text(stmt, 1));
    const auto* type_ptr = reinterpret_cast<const char*>(sqlite3_column_text(stmt, 2));
    if (!id_ptr || !vid_ptr || !type_ptr) {
        return std::unexpected(Error::make(ErrorCode::StorageCorrupted, "Null metadata in row"));
    }
    rec.id = id_ptr;
    rec.vault_id = vid_ptr;
    auto et = model::entity_type_from_string(type_ptr);
    if (!et) {
        return std::unexpected(et.error());
    }
    rec.entity_type = *et;
    rec.schema_version = static_cast<std::uint32_t>(sqlite3_column_int(stmt, 3));
    rec.version = static_cast<std::uint64_t>(sqlite3_column_int64(stmt, 4));
    rec.base_version = static_cast<std::uint64_t>(sqlite3_column_int64(stmt, 5));
    rec.updated_at_ms = sqlite3_column_int64(stmt, 6);
    if (sqlite3_column_type(stmt, 7) != SQLITE_NULL) {
        rec.deleted_at_ms = sqlite3_column_int64(stmt, 7);
    }
    rec.key_version = static_cast<std::uint32_t>(sqlite3_column_int(stmt, 9));

    const void* nonce_ptr = sqlite3_column_blob(stmt, 10);
    const int nonce_len = sqlite3_column_bytes(stmt, 10);
    if (!nonce_ptr || nonce_len != static_cast<int>(crypto::kXChaChaNonceBytes)) {
        return std::unexpected(Error::make(ErrorCode::StorageCorrupted, "Invalid nonce blob"));
    }
    const auto* nonce_bytes = static_cast<const std::uint8_t*>(nonce_ptr);
    std::copy_n(nonce_bytes, crypto::kXChaChaNonceBytes, rec.payload.nonce.begin());

    const void* ct_ptr = sqlite3_column_blob(stmt, 11);
    const int ct_len = sqlite3_column_bytes(stmt, 11);
    if (!ct_ptr || ct_len <= 0) {
        return std::unexpected(Error::make(ErrorCode::StorageCorrupted, "Invalid ciphertext blob"));
    }
    const auto* ct_bytes = static_cast<const std::uint8_t*>(ct_ptr);
    rec.payload.ciphertext.assign(ct_bytes, ct_bytes + ct_len);

    return rec;
}

}  // namespace

VaultStore::VaultStore(std::filesystem::path vault_dir,
                       crypto::VaultHeader header,
                       SecureBuffer vdk,
                       std::string sync_auth_hash,
                       sqlite3* db)
    : vault_dir_(std::move(vault_dir)),
      header_(std::move(header)),
      vdk_(std::move(vdk)),
      sync_auth_hash_(std::move(sync_auth_hash)),
      db_(db) {}

VaultStore::~VaultStore() {
    vdk_.wipe();
    if (!sync_auth_hash_.empty()) {
        sodium_memzero(sync_auth_hash_.data(), sync_auth_hash_.size());
        sync_auth_hash_.clear();
    }
    if (db_) {
        sqlite3_close_v2(db_);
        db_ = nullptr;
    }
}

Result<VaultStore::CreateResult> VaultStore::create(const std::filesystem::path& vault_dir,
                                                    std::string_view master_password,
                                                    const crypto::KdfParams& kdf_params) {
    if (auto init_res = crypto::initialize_crypto(); !init_res) {
        return std::unexpected(init_res.error());
    }

    std::error_code ec;
    std::filesystem::create_directories(vault_dir, ec);
    if (ec) {
        return std::unexpected(
            Error::make(ErrorCode::StorageIoFailed, "Failed to create vault directory: " + ec.message()));
    }

    const auto header_path = vault_dir / kHeaderFileName;
    const auto db_path = vault_dir / kDbFileName;
    if (std::filesystem::exists(header_path, ec) || std::filesystem::exists(db_path, ec)) {
        return std::unexpected(
            Error::make(ErrorCode::AlreadyExists, "Vault already exists in target directory"));
    }

    const std::string vault_id = generate_uuid_v7();
    auto keys = crypto::create_vault_keys(vault_id, master_password, kdf_params);
    if (!keys) {
        return std::unexpected(keys.error());
    }

    auto header_json = crypto::serialize_vault_header(keys->header);
    if (!header_json) {
        return std::unexpected(header_json.error());
    }

    if (auto write_res = write_file_atomic(header_path, *header_json); !write_res) {
        return std::unexpected(write_res.error());
    }

    auto db_res = open_encrypted_sqlite(db_path, keys->header.vault_id, keys->vdk.span(), true);
    if (!db_res) {
        std::filesystem::remove(header_path, ec);
        return std::unexpected(db_res.error());
    }

    auto store = std::unique_ptr<VaultStore>(
        new VaultStore(vault_dir, std::move(keys->header), std::move(keys->vdk),
                       std::move(keys->sync_auth_hash), *db_res));
    if (auto schema_res = store->init_schema(); !schema_res) {
        store.reset();
        std::filesystem::remove(header_path, ec);
        std::filesystem::remove(db_path, ec);
        return std::unexpected(schema_res.error());
    }

    return CreateResult{
        .store = std::move(store),
        .recovery_key = std::move(keys->recovery_key),
    };
}

Result<std::unique_ptr<VaultStore>> VaultStore::open(const std::filesystem::path& vault_dir,
                                                     std::string_view master_password) {
    auto header_text = read_file_text(vault_dir / kHeaderFileName);
    if (!header_text) {
        return std::unexpected(header_text.error());
    }
    auto header = crypto::deserialize_vault_header(*header_text);
    if (!header) {
        return std::unexpected(header.error());
    }
    auto unlocked = crypto::unlock_with_password_ext(*header, master_password);
    if (!unlocked) {
        return std::unexpected(unlocked.error());
    }
    auto db =
        open_encrypted_sqlite(vault_dir / kDbFileName, header->vault_id, unlocked->vdk.span(), false);
    if (!db) {
        return std::unexpected(db.error());
    }
    return std::unique_ptr<VaultStore>(
        new VaultStore(vault_dir, std::move(*header), std::move(unlocked->vdk),
                       std::move(unlocked->sync_auth_hash), *db));
}

Result<std::unique_ptr<VaultStore>> VaultStore::open_with_recovery_key(
    const std::filesystem::path& vault_dir,
    std::string_view recovery_key) {
    auto header_text = read_file_text(vault_dir / kHeaderFileName);
    if (!header_text) {
        return std::unexpected(header_text.error());
    }
    auto header = crypto::deserialize_vault_header(*header_text);
    if (!header) {
        return std::unexpected(header.error());
    }
    auto vdk = crypto::unlock_with_recovery_key(*header, recovery_key);
    if (!vdk) {
        return std::unexpected(vdk.error());
    }
    auto db = open_encrypted_sqlite(vault_dir / kDbFileName, header->vault_id, vdk->span(), false);
    if (!db) {
        return std::unexpected(db.error());
    }
    return std::unique_ptr<VaultStore>(
        new VaultStore(vault_dir, std::move(*header), std::move(*vdk), std::string{}, *db));
}

Result<std::unique_ptr<VaultStore>> VaultStore::create_from_remote_header(
    const std::filesystem::path& vault_dir,
    std::string_view header_json,
    std::string_view master_password) {
    auto header = crypto::deserialize_vault_header(header_json);
    if (!header) {
        return std::unexpected(header.error());
    }
    auto unlocked = crypto::unlock_with_password_ext(*header, master_password);
    if (!unlocked) {
        return std::unexpected(unlocked.error());
    }

    std::error_code ec;
    std::filesystem::create_directories(vault_dir, ec);
    if (ec) {
        return std::unexpected(
            Error::make(ErrorCode::StorageIoFailed, "Failed to create vault directory: " + ec.message()));
    }
    const auto header_path = vault_dir / kHeaderFileName;
    const auto db_path = vault_dir / kDbFileName;
    if (std::filesystem::exists(header_path, ec) || std::filesystem::exists(db_path, ec)) {
        return std::unexpected(
            Error::make(ErrorCode::AlreadyExists, "Vault already exists in target directory"));
    }

    auto serialized = crypto::serialize_vault_header(*header);
    if (!serialized) {
        return std::unexpected(serialized.error());
    }
    if (auto w = write_file_atomic(header_path, *serialized); !w) {
        return std::unexpected(w.error());
    }
    auto db_res = open_encrypted_sqlite(db_path, header->vault_id, unlocked->vdk.span(), true);
    if (!db_res) {
        std::filesystem::remove(header_path, ec);
        return std::unexpected(db_res.error());
    }
    auto store = std::unique_ptr<VaultStore>(
        new VaultStore(vault_dir, std::move(*header), std::move(unlocked->vdk),
                       std::move(unlocked->sync_auth_hash), *db_res));
    if (auto schema_res = store->init_schema(); !schema_res) {
        store.reset();
        std::filesystem::remove(header_path, ec);
        std::filesystem::remove(db_path, ec);
        return std::unexpected(schema_res.error());
    }
    return store;
}

Result<std::string> VaultStore::sync_cursor() const {
    StmtGuard stmt;
    if (sqlite3_prepare_v2(db_, "SELECT sync_cursor FROM vault_state WHERE vault_id = ?;", -1,
                           stmt.out(), nullptr) != SQLITE_OK) {
        return std::unexpected(Error::make(ErrorCode::StorageIoFailed, sqlite3_errmsg(db_)));
    }
    sqlite3_bind_text(stmt.get(), 1, header_.vault_id.c_str(), -1, SQLITE_TRANSIENT);
    const int rc = sqlite3_step(stmt.get());
    if (rc == SQLITE_ROW) {
        const auto* ptr = reinterpret_cast<const char*>(sqlite3_column_text(stmt.get(), 0));
        return ptr ? std::string(ptr) : std::string{};
    }
    return std::string{};
}

Result<void> VaultStore::init_schema() {
    static constexpr const char* kSchemaSql = R"SQL(
        CREATE TABLE IF NOT EXISTS schema_migrations (
            version INTEGER PRIMARY KEY,
            applied_at_ms INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS vault_state (
            vault_id TEXT PRIMARY KEY,
            device_id TEXT NOT NULL,
            sync_cursor TEXT NOT NULL DEFAULT ''
        );

        CREATE TABLE IF NOT EXISTS sync_entities (
            id TEXT PRIMARY KEY,
            vault_id TEXT NOT NULL,
            entity_type TEXT NOT NULL,
            schema_version INTEGER NOT NULL,
            version INTEGER NOT NULL,
            base_version INTEGER NOT NULL,
            updated_at_ms INTEGER NOT NULL,
            deleted_at_ms INTEGER NULL,
            sync_state TEXT NOT NULL,
            key_version INTEGER NOT NULL,
            nonce BLOB NOT NULL,
            ciphertext BLOB NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_sync_entities_type_deleted
            ON sync_entities(entity_type, deleted_at_ms);

        CREATE INDEX IF NOT EXISTS idx_sync_entities_sync_state
            ON sync_entities(sync_state);
    )SQL";

    if (auto res = exec_sql(db_, kSchemaSql); !res) {
        return res;
    }

    const std::string device_id = generate_uuid_v7();
    const std::int64_t now_ms = current_utc_ms();

    {
        StmtGuard stmt;
        if (sqlite3_prepare_v2(
                db_, "INSERT OR IGNORE INTO schema_migrations(version, applied_at_ms) VALUES(1, ?);",
                -1, stmt.out(), nullptr) != SQLITE_OK) {
            return std::unexpected(
                Error::make(ErrorCode::StorageIoFailed, sqlite3_errmsg(db_)));
        }
        sqlite3_bind_int64(stmt.get(), 1, now_ms);
        if (sqlite3_step(stmt.get()) != SQLITE_DONE) {
            return std::unexpected(
                Error::make(ErrorCode::StorageIoFailed, sqlite3_errmsg(db_)));
        }
    }

    {
        StmtGuard stmt;
        if (sqlite3_prepare_v2(
                db_,
                "INSERT OR IGNORE INTO vault_state(vault_id, device_id, sync_cursor) VALUES(?, ?, '');",
                -1, stmt.out(), nullptr) != SQLITE_OK) {
            return std::unexpected(
                Error::make(ErrorCode::StorageIoFailed, sqlite3_errmsg(db_)));
        }
        sqlite3_bind_text(stmt.get(), 1, header_.vault_id.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt.get(), 2, device_id.c_str(), -1, SQLITE_TRANSIENT);
        if (sqlite3_step(stmt.get()) != SQLITE_DONE) {
            return std::unexpected(
                Error::make(ErrorCode::StorageIoFailed, sqlite3_errmsg(db_)));
        }
    }

    return {};
}

Result<void> VaultStore::change_master_password(std::string_view new_password,
                                                const crypto::KdfParams& new_params) {
    auto changed =
        crypto::change_master_password_ext(header_, vdk_.span(), new_password, new_params);
    if (!changed) {
        return std::unexpected(changed.error());
    }
    auto serialized = crypto::serialize_vault_header(changed->header);
    if (!serialized) {
        return std::unexpected(serialized.error());
    }
    if (auto write_res = write_file_atomic(vault_dir_ / kHeaderFileName, *serialized); !write_res) {
        return std::unexpected(write_res.error());
    }
    header_ = std::move(changed->header);
    sync_auth_hash_ = std::move(changed->sync_auth_hash);
    return {};
}

VaultStore::PreparedPasswordChange::~PreparedPasswordChange() {
    for (std::string* s : {&old_sync_auth_hash, &new_sync_auth_hash}) {
        if (!s->empty()) {
            sodium_memzero(s->data(), s->size());
            s->clear();
        }
    }
}

Result<VaultStore::PreparedPasswordChange> VaultStore::prepare_master_password_change(
    std::string_view current_password,
    std::string_view new_password,
    const crypto::KdfParams& new_params) const {
    auto current = crypto::unlock_with_password_ext(header_, current_password);
    if (!current || !constant_time_equals(current->vdk.span(), vdk_.span())) {
        return std::unexpected(
            Error::make(ErrorCode::CryptoAuthFailed, "Current master password is incorrect"));
    }
    auto changed = crypto::change_master_password_ext(header_, vdk_.span(), new_password, new_params);
    if (!changed) {
        return std::unexpected(changed.error());
    }
    auto serialized = crypto::serialize_vault_header(changed->header);
    if (!serialized) {
        return std::unexpected(serialized.error());
    }
    PreparedPasswordChange out;
    out.header = std::move(changed->header);
    out.header_json = std::move(*serialized);
    out.old_sync_auth_hash = std::move(current->sync_auth_hash);
    out.new_sync_auth_hash = std::move(changed->sync_auth_hash);
    return out;
}

Result<void> VaultStore::commit_master_password_change(const PreparedPasswordChange& prepared) {
    if (prepared.header.vault_id != header_.vault_id ||
        prepared.header.key_version != header_.key_version || prepared.header_json.empty() ||
        prepared.new_sync_auth_hash.empty()) {
        return std::unexpected(Error::make(ErrorCode::InvalidArgument,
                                           "Prepared password change does not match this vault"));
    }
    if (auto write_res = write_file_atomic(vault_dir_ / kHeaderFileName, prepared.header_json);
        !write_res) {
        return std::unexpected(write_res.error());
    }
    header_ = prepared.header;
    if (!sync_auth_hash_.empty()) {
        sodium_memzero(sync_auth_hash_.data(), sync_auth_hash_.size());
    }
    sync_auth_hash_ = prepared.new_sync_auth_hash;
    return {};
}

Result<void> VaultStore::adopt_remote_header(std::string_view header_json,
                                             std::string_view master_password) {
    auto remote = crypto::deserialize_vault_header(header_json);
    if (!remote) {
        return std::unexpected(remote.error());
    }
    if (remote->vault_id != header_.vault_id) {
        return std::unexpected(
            Error::make(ErrorCode::InvalidArgument, "Remote header belongs to a different vault"));
    }
    auto unlocked = crypto::unlock_with_password_ext(*remote, master_password);
    if (!unlocked) {
        return std::unexpected(unlocked.error());
    }
    if (!constant_time_equals(unlocked->vdk.span(), vdk_.span())) {
        return std::unexpected(Error::make(ErrorCode::CryptoAuthFailed,
                                           "Remote header does not unwrap this vault's key"));
    }
    auto serialized = crypto::serialize_vault_header(*remote);
    if (!serialized) {
        return std::unexpected(serialized.error());
    }
    if (auto write_res = write_file_atomic(vault_dir_ / kHeaderFileName, *serialized); !write_res) {
        return std::unexpected(write_res.error());
    }
    header_ = std::move(*remote);
    if (!sync_auth_hash_.empty()) {
        sodium_memzero(sync_auth_hash_.data(), sync_auth_hash_.size());
    }
    sync_auth_hash_ = std::move(unlocked->sync_auth_hash);
    return {};
}

Result<model::SyncMeta> VaultStore::put_serialized_entity(
    model::EntityType type,
    std::uint32_t schema_version,
    std::string_view plaintext_json,
    std::optional<std::string_view> existing_id) {
    std::string entity_id;
    std::uint64_t next_version = 1;
    std::uint64_t base_version = 0;

    if (existing_id.has_value()) {
        if (!is_valid_uuid(*existing_id)) {
            return std::unexpected(
                Error::make(ErrorCode::InvalidArgument, "existing_id must be a valid UUID"));
        }
        entity_id = std::string(*existing_id);

        StmtGuard query;
        if (sqlite3_prepare_v2(
                db_, "SELECT entity_type, version, base_version FROM sync_entities WHERE id = ?;",
                -1, query.out(), nullptr) != SQLITE_OK) {
            return std::unexpected(Error::make(ErrorCode::StorageIoFailed, sqlite3_errmsg(db_)));
        }
        sqlite3_bind_text(query.get(), 1, entity_id.c_str(), -1, SQLITE_TRANSIENT);
        const int step_rc = sqlite3_step(query.get());
        if (step_rc == SQLITE_ROW) {
            const auto* existing_type_ptr =
                reinterpret_cast<const char*>(sqlite3_column_text(query.get(), 0));
            const std::string_view expected_type = model::to_string(type);
            if (!existing_type_ptr || std::string_view(existing_type_ptr) != expected_type) {
                return std::unexpected(Error::make(
                    ErrorCode::InvalidArgument, "existing_id belongs to a different entity_type"));
            }
            next_version = static_cast<std::uint64_t>(sqlite3_column_int64(query.get(), 1)) + 1;
            base_version = static_cast<std::uint64_t>(sqlite3_column_int64(query.get(), 2));
        } else if (step_rc != SQLITE_DONE) {
            return std::unexpected(Error::make(ErrorCode::StorageIoFailed, sqlite3_errmsg(db_)));
        }
    } else {
        entity_id = generate_uuid_v7();
    }

    const std::int64_t now_ms = current_utc_ms();
    const std::string aad =
        make_entity_aad(header_.vault_id, type, entity_id, schema_version, next_version, now_ms,
                        std::nullopt, header_.key_version);
    const auto pt_span = std::span<const std::uint8_t>(
        reinterpret_cast<const std::uint8_t*>(plaintext_json.data()), plaintext_json.size());
    auto encrypted = crypto::aead_encrypt(vdk_.span(), pt_span, aad);
    if (!encrypted) {
        return std::unexpected(encrypted.error());
    }

    const std::string_view type_str = model::to_string(type);
    const std::string_view state_str = model::to_string(model::SyncState::Dirty);

    StmtGuard upsert;
    static constexpr const char* kUpsertSql = R"SQL(
        INSERT INTO sync_entities(
            id, vault_id, entity_type, schema_version, version, base_version,
            updated_at_ms, deleted_at_ms, sync_state, key_version, nonce, ciphertext
        ) VALUES(?, ?, ?, ?, ?, ?, ?, NULL, ?, ?, ?, ?)
        ON CONFLICT(id) DO UPDATE SET
            schema_version = excluded.schema_version,
            version = excluded.version,
            base_version = excluded.base_version,
            updated_at_ms = excluded.updated_at_ms,
            deleted_at_ms = NULL,
            sync_state = excluded.sync_state,
            key_version = excluded.key_version,
            nonce = excluded.nonce,
            ciphertext = excluded.ciphertext;
    )SQL";

    if (sqlite3_prepare_v2(db_, kUpsertSql, -1, upsert.out(), nullptr) != SQLITE_OK) {
        return std::unexpected(Error::make(ErrorCode::StorageIoFailed, sqlite3_errmsg(db_)));
    }
    sqlite3_bind_text(upsert.get(), 1, entity_id.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(upsert.get(), 2, header_.vault_id.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(upsert.get(), 3, type_str.data(), static_cast<int>(type_str.size()),
                      SQLITE_STATIC);
    sqlite3_bind_int(upsert.get(), 4, static_cast<int>(schema_version));
    sqlite3_bind_int64(upsert.get(), 5, static_cast<sqlite3_int64>(next_version));
    sqlite3_bind_int64(upsert.get(), 6, static_cast<sqlite3_int64>(base_version));
    sqlite3_bind_int64(upsert.get(), 7, now_ms);
    sqlite3_bind_text(upsert.get(), 8, state_str.data(), static_cast<int>(state_str.size()),
                      SQLITE_STATIC);
    sqlite3_bind_int(upsert.get(), 9, static_cast<int>(header_.key_version));
    sqlite3_bind_blob(upsert.get(), 10, encrypted->nonce.data(),
                      static_cast<int>(encrypted->nonce.size()), SQLITE_TRANSIENT);
    sqlite3_bind_blob(upsert.get(), 11, encrypted->ciphertext.data(),
                      static_cast<int>(encrypted->ciphertext.size()), SQLITE_TRANSIENT);

    if (sqlite3_step(upsert.get()) != SQLITE_DONE) {
        return std::unexpected(Error::make(ErrorCode::StorageIoFailed, sqlite3_errmsg(db_)));
    }

    return model::SyncMeta{
        .id = std::move(entity_id),
        .vault_id = header_.vault_id,
        .entity_type = type,
        .schema_version = schema_version,
        .version = next_version,
        .base_version = base_version,
        .updated_at_ms = now_ms,
        .deleted_at_ms = std::nullopt,
        .sync_state = model::SyncState::Dirty,
    };
}

Result<std::string> VaultStore::decrypt_record_plaintext(const sync::SyncRecord& record) const {
    const std::string aad =
        make_entity_aad(record.vault_id, record.entity_type, record.id, record.schema_version,
                        record.version, record.updated_at_ms, record.deleted_at_ms,
                        record.key_version);
    auto pt = crypto::aead_decrypt(vdk_.span(), record.payload, aad);
    if (!pt) {
        return std::unexpected(pt.error());
    }
    return std::string(reinterpret_cast<const char*>(pt->data()), pt->size());
}

Result<std::pair<model::SyncMeta, std::string>> VaultStore::get_serialized_entity(
    std::string_view id,
    model::EntityType expected_type) const {
    StmtGuard stmt;
    static constexpr const char* kSelectSql = R"SQL(
        SELECT id, vault_id, entity_type, schema_version, version, base_version,
               updated_at_ms, deleted_at_ms, sync_state, key_version, nonce, ciphertext
        FROM sync_entities
        WHERE id = ? AND entity_type = ? AND deleted_at_ms IS NULL;
    )SQL";
    if (sqlite3_prepare_v2(db_, kSelectSql, -1, stmt.out(), nullptr) != SQLITE_OK) {
        return std::unexpected(Error::make(ErrorCode::StorageIoFailed, sqlite3_errmsg(db_)));
    }
    const std::string_view type_str = model::to_string(expected_type);
    sqlite3_bind_text(stmt.get(), 1, id.data(), static_cast<int>(id.size()), SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt.get(), 2, type_str.data(), static_cast<int>(type_str.size()),
                      SQLITE_STATIC);

    const int rc = sqlite3_step(stmt.get());
    if (rc == SQLITE_DONE) {
        return std::unexpected(Error::make(ErrorCode::NotFound, "Entity not found"));
    }
    if (rc != SQLITE_ROW) {
        return std::unexpected(Error::make(ErrorCode::StorageIoFailed, sqlite3_errmsg(db_)));
    }

    auto rec = read_sync_record_row(stmt.get());
    if (!rec) {
        return std::unexpected(rec.error());
    }
    const auto* state_ptr = reinterpret_cast<const char*>(sqlite3_column_text(stmt.get(), 8));
    auto sync_state = model::sync_state_from_string(state_ptr ? state_ptr : "dirty");
    if (!sync_state) {
        return std::unexpected(sync_state.error());
    }

    auto pt = decrypt_record_plaintext(*rec);
    if (!pt) {
        return std::unexpected(pt.error());
    }

    model::SyncMeta meta{
        .id = std::move(rec->id),
        .vault_id = std::move(rec->vault_id),
        .entity_type = rec->entity_type,
        .schema_version = rec->schema_version,
        .version = rec->version,
        .base_version = rec->base_version,
        .updated_at_ms = rec->updated_at_ms,
        .deleted_at_ms = rec->deleted_at_ms,
        .sync_state = *sync_state,
    };
    return std::make_pair(std::move(meta), std::move(*pt));
}

Result<std::vector<std::pair<model::SyncMeta, std::string>>> VaultStore::list_serialized_entities(
    model::EntityType type,
    bool include_deleted) const {
    const char* sql = include_deleted
                          ? R"SQL(
        SELECT id, vault_id, entity_type, schema_version, version, base_version,
               updated_at_ms, deleted_at_ms, sync_state, key_version, nonce, ciphertext
        FROM sync_entities
        WHERE entity_type = ?
        ORDER BY updated_at_ms DESC, id ASC;
    )SQL"
                          : R"SQL(
        SELECT id, vault_id, entity_type, schema_version, version, base_version,
               updated_at_ms, deleted_at_ms, sync_state, key_version, nonce, ciphertext
        FROM sync_entities
        WHERE entity_type = ? AND deleted_at_ms IS NULL
        ORDER BY updated_at_ms DESC, id ASC;
    )SQL";

    StmtGuard stmt;
    if (sqlite3_prepare_v2(db_, sql, -1, stmt.out(), nullptr) != SQLITE_OK) {
        return std::unexpected(Error::make(ErrorCode::StorageIoFailed, sqlite3_errmsg(db_)));
    }
    const std::string_view type_str = model::to_string(type);
    sqlite3_bind_text(stmt.get(), 1, type_str.data(), static_cast<int>(type_str.size()),
                      SQLITE_STATIC);

    std::vector<std::pair<model::SyncMeta, std::string>> results;
    while (true) {
        const int rc = sqlite3_step(stmt.get());
        if (rc == SQLITE_DONE) {
            break;
        }
        if (rc != SQLITE_ROW) {
            return std::unexpected(Error::make(ErrorCode::StorageIoFailed, sqlite3_errmsg(db_)));
        }
        auto rec = read_sync_record_row(stmt.get());
        if (!rec) {
            return std::unexpected(rec.error());
        }
        const auto* state_ptr = reinterpret_cast<const char*>(sqlite3_column_text(stmt.get(), 8));
        auto sync_state = model::sync_state_from_string(state_ptr ? state_ptr : "dirty");
        if (!sync_state) {
            return std::unexpected(sync_state.error());
        }
        auto pt = decrypt_record_plaintext(*rec);
        if (!pt) {
            return std::unexpected(pt.error());
        }
        model::SyncMeta meta{
            .id = std::move(rec->id),
            .vault_id = std::move(rec->vault_id),
            .entity_type = rec->entity_type,
            .schema_version = rec->schema_version,
            .version = rec->version,
            .base_version = rec->base_version,
            .updated_at_ms = rec->updated_at_ms,
            .deleted_at_ms = rec->deleted_at_ms,
            .sync_state = *sync_state,
        };
        results.emplace_back(std::move(meta), std::move(*pt));
    }
    return results;
}

Result<model::StoredEntity<model::HostEntity>> VaultStore::put_host(
    const model::HostEntity& host,
    std::optional<std::string_view> existing_id) {
    auto json = model::to_json(host);
    if (!json) return std::unexpected(json.error());
    auto meta = put_serialized_entity(model::EntityType::Host, host.schema_version, *json, existing_id);
    if (!meta) return std::unexpected(meta.error());
    return model::StoredEntity<model::HostEntity>{std::move(*meta), host};
}

Result<model::StoredEntity<model::HostEntity>> VaultStore::get_host(std::string_view id) const {
    auto raw = get_serialized_entity(id, model::EntityType::Host);
    if (!raw) return std::unexpected(raw.error());
    auto parsed = model::host_from_json(raw->second);
    if (!parsed) return std::unexpected(parsed.error());
    return model::StoredEntity<model::HostEntity>{std::move(raw->first), std::move(*parsed)};
}

Result<std::vector<model::StoredEntity<model::HostEntity>>> VaultStore::list_hosts(
    bool include_deleted) const {
    auto rows = list_serialized_entities(model::EntityType::Host, include_deleted);
    if (!rows) return std::unexpected(rows.error());
    std::vector<model::StoredEntity<model::HostEntity>> out;
    out.reserve(rows->size());
    for (auto& [meta, json] : *rows) {
        auto parsed = model::host_from_json(json);
        if (!parsed) return std::unexpected(parsed.error());
        out.push_back(model::StoredEntity<model::HostEntity>{std::move(meta), std::move(*parsed)});
    }
    return out;
}

Result<model::StoredEntity<model::GroupEntity>> VaultStore::put_group(
    const model::GroupEntity& group,
    std::optional<std::string_view> existing_id) {
    auto json = model::to_json(group);
    if (!json) return std::unexpected(json.error());
    auto meta =
        put_serialized_entity(model::EntityType::Group, group.schema_version, *json, existing_id);
    if (!meta) return std::unexpected(meta.error());
    return model::StoredEntity<model::GroupEntity>{std::move(*meta), group};
}

Result<std::vector<model::StoredEntity<model::GroupEntity>>> VaultStore::list_groups(
    bool include_deleted) const {
    auto rows = list_serialized_entities(model::EntityType::Group, include_deleted);
    if (!rows) return std::unexpected(rows.error());
    std::vector<model::StoredEntity<model::GroupEntity>> out;
    out.reserve(rows->size());
    for (auto& [meta, json] : *rows) {
        auto parsed = model::group_from_json(json);
        if (!parsed) return std::unexpected(parsed.error());
        out.push_back(model::StoredEntity<model::GroupEntity>{std::move(meta), std::move(*parsed)});
    }
    return out;
}

Result<model::StoredEntity<model::SshKeyEntity>> VaultStore::put_ssh_key(
    const model::SshKeyEntity& key,
    std::optional<std::string_view> existing_id) {
    auto json = model::to_json(key);
    if (!json) return std::unexpected(json.error());
    auto meta =
        put_serialized_entity(model::EntityType::SshKey, key.schema_version, *json, existing_id);
    if (!meta) return std::unexpected(meta.error());
    return model::StoredEntity<model::SshKeyEntity>{std::move(*meta), key};
}

Result<model::StoredEntity<model::SshKeyEntity>> VaultStore::get_ssh_key(std::string_view id) const {
    auto raw = get_serialized_entity(id, model::EntityType::SshKey);
    if (!raw) return std::unexpected(raw.error());
    auto parsed = model::ssh_key_from_json(raw->second);
    if (!parsed) return std::unexpected(parsed.error());
    return model::StoredEntity<model::SshKeyEntity>{std::move(raw->first), std::move(*parsed)};
}

Result<std::vector<model::StoredEntity<model::SshKeyEntity>>> VaultStore::list_ssh_keys(
    bool include_deleted) const {
    auto rows = list_serialized_entities(model::EntityType::SshKey, include_deleted);
    if (!rows) return std::unexpected(rows.error());
    std::vector<model::StoredEntity<model::SshKeyEntity>> out;
    out.reserve(rows->size());
    for (auto& [meta, json] : *rows) {
        auto parsed = model::ssh_key_from_json(json);
        if (!parsed) return std::unexpected(parsed.error());
        out.push_back(model::StoredEntity<model::SshKeyEntity>{std::move(meta), std::move(*parsed)});
    }
    return out;
}

Result<model::StoredEntity<model::KnownHostEntity>> VaultStore::put_known_host(
    const model::KnownHostEntity& known_host,
    std::optional<std::string_view> existing_id) {
    auto json = model::to_json(known_host);
    if (!json) return std::unexpected(json.error());
    auto meta = put_serialized_entity(model::EntityType::KnownHost, known_host.schema_version,
                                      *json, existing_id);
    if (!meta) return std::unexpected(meta.error());
    return model::StoredEntity<model::KnownHostEntity>{std::move(*meta), known_host};
}

Result<model::StoredEntity<model::KnownHostEntity>> VaultStore::trust_known_host(
    const model::KnownHostEntity& known_host) {
    auto existing_list = list_known_hosts(false);
    if (!existing_list) {
        return std::unexpected(existing_list.error());
    }
    std::optional<std::string> matched_id;
    for (const auto& item : *existing_list) {
        if (item.data.host_pattern == known_host.host_pattern &&
            item.data.port == known_host.port &&
            item.data.algorithm == known_host.algorithm) {
            matched_id = item.meta.id;
            break;
        }
    }
    return put_known_host(known_host, matched_id);
}

Result<std::vector<model::StoredEntity<model::KnownHostEntity>>> VaultStore::list_known_hosts(
    bool include_deleted) const {
    auto rows = list_serialized_entities(model::EntityType::KnownHost, include_deleted);
    if (!rows) return std::unexpected(rows.error());
    std::vector<model::StoredEntity<model::KnownHostEntity>> out;
    out.reserve(rows->size());
    for (auto& [meta, json] : *rows) {
        auto parsed = model::known_host_from_json(json);
        if (!parsed) return std::unexpected(parsed.error());
        out.push_back(
            model::StoredEntity<model::KnownHostEntity>{std::move(meta), std::move(*parsed)});
    }
    return out;
}

Result<model::StoredEntity<model::SnippetEntity>> VaultStore::put_snippet(
    const model::SnippetEntity& snippet,
    std::optional<std::string_view> existing_id) {
    auto json = model::to_json(snippet);
    if (!json) return std::unexpected(json.error());
    auto meta = put_serialized_entity(model::EntityType::Snippet, snippet.schema_version, *json,
                                      existing_id);
    if (!meta) return std::unexpected(meta.error());
    return model::StoredEntity<model::SnippetEntity>{std::move(*meta), snippet};
}

Result<std::vector<model::StoredEntity<model::SnippetEntity>>> VaultStore::list_snippets(
    bool include_deleted) const {
    auto rows = list_serialized_entities(model::EntityType::Snippet, include_deleted);
    if (!rows) return std::unexpected(rows.error());
    std::vector<model::StoredEntity<model::SnippetEntity>> out;
    out.reserve(rows->size());
    for (auto& [meta, json] : *rows) {
        auto parsed = model::snippet_from_json(json);
        if (!parsed) return std::unexpected(parsed.error());
        out.push_back(
            model::StoredEntity<model::SnippetEntity>{std::move(meta), std::move(*parsed)});
    }
    return out;
}

Result<model::StoredEntity<model::ScriptEntity>> VaultStore::put_script(
    const model::ScriptEntity& script,
    std::optional<std::string_view> existing_id) {
    auto json = model::to_json(script);
    if (!json) return std::unexpected(json.error());
    auto meta = put_serialized_entity(model::EntityType::Script, script.schema_version, *json,
                                      existing_id);
    if (!meta) return std::unexpected(meta.error());
    return model::StoredEntity<model::ScriptEntity>{std::move(*meta), script};
}

Result<model::StoredEntity<model::ScriptEntity>> VaultStore::get_script(
    std::string_view id) const {
    auto raw = get_serialized_entity(id, model::EntityType::Script);
    if (!raw) return std::unexpected(raw.error());
    auto parsed = model::script_from_json(raw->second);
    if (!parsed) return std::unexpected(parsed.error());
    return model::StoredEntity<model::ScriptEntity>{std::move(raw->first), std::move(*parsed)};
}

Result<std::vector<model::StoredEntity<model::ScriptEntity>>> VaultStore::list_scripts(
    bool include_deleted) const {
    auto rows = list_serialized_entities(model::EntityType::Script, include_deleted);
    if (!rows) return std::unexpected(rows.error());
    std::vector<model::StoredEntity<model::ScriptEntity>> out;
    out.reserve(rows->size());
    for (auto& [meta, json] : *rows) {
        auto parsed = model::script_from_json(json);
        if (!parsed) return std::unexpected(parsed.error());
        out.push_back(
            model::StoredEntity<model::ScriptEntity>{std::move(meta), std::move(*parsed)});
    }
    return out;
}

Result<model::StoredEntity<model::PortForwardEntity>> VaultStore::put_port_forward(
    const model::PortForwardEntity& pf,
    std::optional<std::string_view> existing_id) {
    auto json = model::to_json(pf);
    if (!json) return std::unexpected(json.error());
    auto meta = put_serialized_entity(model::EntityType::PortForward, pf.schema_version, *json,
                                      existing_id);
    if (!meta) return std::unexpected(meta.error());
    return model::StoredEntity<model::PortForwardEntity>{std::move(*meta), pf};
}

Result<std::vector<model::StoredEntity<model::PortForwardEntity>>> VaultStore::list_port_forwards(
    bool include_deleted) const {
    auto rows = list_serialized_entities(model::EntityType::PortForward, include_deleted);
    if (!rows) return std::unexpected(rows.error());
    std::vector<model::StoredEntity<model::PortForwardEntity>> out;
    out.reserve(rows->size());
    for (auto& [meta, json] : *rows) {
        auto parsed = model::port_forward_from_json(json);
        if (!parsed) return std::unexpected(parsed.error());
        out.push_back(
            model::StoredEntity<model::PortForwardEntity>{std::move(meta), std::move(*parsed)});
    }
    return out;
}

Result<void> VaultStore::soft_delete(std::string_view entity_id) {
    TransactionGuard tx(db_);
    if (auto b = tx.begin(); !b) return b;

    sync::SyncRecord rec;
    {
        StmtGuard sel;
        static constexpr const char* kSelectSql = R"SQL(
            SELECT id, vault_id, entity_type, schema_version, version, base_version,
                   updated_at_ms, deleted_at_ms, sync_state, key_version, nonce, ciphertext
            FROM sync_entities
            WHERE id = ? AND deleted_at_ms IS NULL;
        )SQL";
        if (sqlite3_prepare_v2(db_, kSelectSql, -1, sel.out(), nullptr) != SQLITE_OK) {
            return std::unexpected(Error::make(ErrorCode::StorageIoFailed, sqlite3_errmsg(db_)));
        }
        sqlite3_bind_text(sel.get(), 1, entity_id.data(), static_cast<int>(entity_id.size()),
                          SQLITE_TRANSIENT);
        const int rc = sqlite3_step(sel.get());
        if (rc == SQLITE_DONE) {
            return std::unexpected(
                Error::make(ErrorCode::NotFound, "Entity not found or already deleted"));
        }
        if (rc != SQLITE_ROW) {
            return std::unexpected(Error::make(ErrorCode::StorageIoFailed, sqlite3_errmsg(db_)));
        }
        auto row = read_sync_record_row(sel.get());
        if (!row) {
            return std::unexpected(row.error());
        }
        rec = std::move(*row);
    }

    auto pt = decrypt_record_plaintext(rec);
    if (!pt) {
        return std::unexpected(pt.error());
    }

    const std::int64_t now_ms = current_utc_ms();
    const std::uint64_t new_version = rec.version + 1;
    const std::optional<std::int64_t> new_deleted(now_ms);
    const std::uint32_t new_key_ver = header_.key_version;
    const std::string new_aad =
        make_entity_aad(rec.vault_id, rec.entity_type, rec.id, rec.schema_version, new_version,
                        now_ms, new_deleted, new_key_ver);
    const auto pt_span = std::span<const std::uint8_t>(
        reinterpret_cast<const std::uint8_t*>(pt->data()), pt->size());
    auto encrypted = crypto::aead_encrypt(vdk_.span(), pt_span, new_aad);
    if (!pt->empty()) {
        sodium_memzero(pt->data(), pt->size());
        pt->clear();
    }
    if (!encrypted) {
        return std::unexpected(encrypted.error());
    }

    {
        StmtGuard stmt;
        static constexpr const char* kDeleteSql = R"SQL(
            UPDATE sync_entities
            SET deleted_at_ms = ?,
                updated_at_ms = ?,
                version = ?,
                sync_state = 'dirty',
                key_version = ?,
                nonce = ?,
                ciphertext = ?
            WHERE id = ? AND deleted_at_ms IS NULL;
        )SQL";
        if (sqlite3_prepare_v2(db_, kDeleteSql, -1, stmt.out(), nullptr) != SQLITE_OK) {
            return std::unexpected(Error::make(ErrorCode::StorageIoFailed, sqlite3_errmsg(db_)));
        }
        sqlite3_bind_int64(stmt.get(), 1, now_ms);
        sqlite3_bind_int64(stmt.get(), 2, now_ms);
        sqlite3_bind_int64(stmt.get(), 3, static_cast<sqlite3_int64>(new_version));
        sqlite3_bind_int(stmt.get(), 4, static_cast<int>(new_key_ver));
        sqlite3_bind_blob(stmt.get(), 5, encrypted->nonce.data(),
                          static_cast<int>(encrypted->nonce.size()), SQLITE_TRANSIENT);
        sqlite3_bind_blob(stmt.get(), 6, encrypted->ciphertext.data(),
                          static_cast<int>(encrypted->ciphertext.size()), SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt.get(), 7, entity_id.data(), static_cast<int>(entity_id.size()),
                          SQLITE_TRANSIENT);
        if (sqlite3_step(stmt.get()) != SQLITE_DONE) {
            return std::unexpected(Error::make(ErrorCode::StorageIoFailed, sqlite3_errmsg(db_)));
        }
        if (sqlite3_changes(db_) == 0) {
            return std::unexpected(
                Error::make(ErrorCode::NotFound, "Entity not found or already deleted"));
        }
    }

    return tx.commit();
}

Result<std::vector<sync::SyncRecord>> VaultStore::list_all_sync_records() const {
    StmtGuard stmt;
    static constexpr const char* kSql = R"SQL(
        SELECT id, vault_id, entity_type, schema_version, version, base_version,
               updated_at_ms, deleted_at_ms, sync_state, key_version, nonce, ciphertext
        FROM sync_entities
        ORDER BY updated_at_ms ASC, id ASC;
    )SQL";
    if (sqlite3_prepare_v2(db_, kSql, -1, stmt.out(), nullptr) != SQLITE_OK) {
        return std::unexpected(Error::make(ErrorCode::StorageIoFailed, sqlite3_errmsg(db_)));
    }
    std::vector<sync::SyncRecord> out;
    while (true) {
        const int rc = sqlite3_step(stmt.get());
        if (rc == SQLITE_DONE) break;
        if (rc != SQLITE_ROW) {
            return std::unexpected(Error::make(ErrorCode::StorageIoFailed, sqlite3_errmsg(db_)));
        }
        auto rec = read_sync_record_row(stmt.get());
        if (!rec) return std::unexpected(rec.error());
        out.push_back(std::move(*rec));
    }
    return out;
}

Result<std::vector<sync::SyncRecord>> VaultStore::list_dirty_sync_records() const {
    StmtGuard stmt;
    static constexpr const char* kSql = R"SQL(
        SELECT id, vault_id, entity_type, schema_version, version, base_version,
               updated_at_ms, deleted_at_ms, sync_state, key_version, nonce, ciphertext
        FROM sync_entities
        WHERE sync_state = 'dirty'
        ORDER BY updated_at_ms ASC, id ASC;
    )SQL";
    if (sqlite3_prepare_v2(db_, kSql, -1, stmt.out(), nullptr) != SQLITE_OK) {
        return std::unexpected(Error::make(ErrorCode::StorageIoFailed, sqlite3_errmsg(db_)));
    }
    std::vector<sync::SyncRecord> out;
    while (true) {
        const int rc = sqlite3_step(stmt.get());
        if (rc == SQLITE_DONE) break;
        if (rc != SQLITE_ROW) {
            return std::unexpected(Error::make(ErrorCode::StorageIoFailed, sqlite3_errmsg(db_)));
        }
        auto rec = read_sync_record_row(stmt.get());
        if (!rec) return std::unexpected(rec.error());
        out.push_back(std::move(*rec));
    }
    return out;
}

Result<void> VaultStore::mark_records_synced(std::span<const std::string> ids,
                                             std::string_view new_cursor) {
    TransactionGuard tx(db_);
    if (auto b = tx.begin(); !b) return b;

    for (const auto& id : ids) {
        StmtGuard stmt;
        if (sqlite3_prepare_v2(db_,
                               "UPDATE sync_entities SET sync_state = 'clean', base_version = version WHERE id = ?;",
                               -1, stmt.out(), nullptr) != SQLITE_OK) {
            return std::unexpected(Error::make(ErrorCode::StorageIoFailed, sqlite3_errmsg(db_)));
        }
        sqlite3_bind_text(stmt.get(), 1, id.c_str(), -1, SQLITE_TRANSIENT);
        if (sqlite3_step(stmt.get()) != SQLITE_DONE) {
            return std::unexpected(Error::make(ErrorCode::StorageIoFailed, sqlite3_errmsg(db_)));
        }
    }

    if (!new_cursor.empty()) {
        StmtGuard stmt;
        if (sqlite3_prepare_v2(db_, "UPDATE vault_state SET sync_cursor = ? WHERE vault_id = ?;",
                               -1, stmt.out(), nullptr) != SQLITE_OK) {
            return std::unexpected(Error::make(ErrorCode::StorageIoFailed, sqlite3_errmsg(db_)));
        }
        sqlite3_bind_text(stmt.get(), 1, new_cursor.data(), static_cast<int>(new_cursor.size()),
                          SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt.get(), 2, header_.vault_id.c_str(), -1, SQLITE_TRANSIENT);
        if (sqlite3_step(stmt.get()) != SQLITE_DONE) {
            return std::unexpected(Error::make(ErrorCode::StorageIoFailed, sqlite3_errmsg(db_)));
        }
    }

    return tx.commit();
}

Result<void> VaultStore::mark_records_synced(
    std::span<const std::pair<std::string, std::uint64_t>> id_versions,
    std::string_view new_cursor) {
    TransactionGuard tx(db_);
    if (auto b = tx.begin(); !b) return b;

    for (const auto& [id, ver] : id_versions) {
        StmtGuard stmt;
        if (sqlite3_prepare_v2(
                db_,
                "UPDATE sync_entities SET sync_state = 'clean', base_version = version "
                "WHERE id = ? AND version = ?;",
                -1, stmt.out(), nullptr) != SQLITE_OK) {
            return std::unexpected(Error::make(ErrorCode::StorageIoFailed, sqlite3_errmsg(db_)));
        }
        sqlite3_bind_text(stmt.get(), 1, id.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_int64(stmt.get(), 2, static_cast<sqlite3_int64>(ver));
        if (sqlite3_step(stmt.get()) != SQLITE_DONE) {
            return std::unexpected(Error::make(ErrorCode::StorageIoFailed, sqlite3_errmsg(db_)));
        }
    }

    if (!new_cursor.empty()) {
        StmtGuard stmt;
        if (sqlite3_prepare_v2(db_, "UPDATE vault_state SET sync_cursor = ? WHERE vault_id = ?;",
                               -1, stmt.out(), nullptr) != SQLITE_OK) {
            return std::unexpected(Error::make(ErrorCode::StorageIoFailed, sqlite3_errmsg(db_)));
        }
        sqlite3_bind_text(stmt.get(), 1, new_cursor.data(), static_cast<int>(new_cursor.size()),
                          SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt.get(), 2, header_.vault_id.c_str(), -1, SQLITE_TRANSIENT);
        if (sqlite3_step(stmt.get()) != SQLITE_DONE) {
            return std::unexpected(Error::make(ErrorCode::StorageIoFailed, sqlite3_errmsg(db_)));
        }
    }

    return tx.commit();
}

Result<ImportStats> VaultStore::apply_remote_records(std::span<const sync::SyncRecord> records,
                                                    RemoteSource source) {
    TransactionGuard tx(db_);
    if (auto b = tx.begin(); !b) return std::unexpected(b.error());

    const bool from_bundle = source == RemoteSource::OfflineBundle;
    // Records adopted from the server are already uploaded; records adopted from a backup may
    // not be, so they stay dirty and the next cloud sync pushes them.
    const std::string_view adopted_state = from_bundle ? "dirty" : "clean";

    auto rebase_local_dirty_record = [&](std::string_view id, std::uint64_t new_base_version,
                                         std::uint64_t rebased_version) -> Result<void> {
        sync::SyncRecord local_rec;
        {
            StmtGuard sel;
            static constexpr const char* kSelSql = R"SQL(
                SELECT id, vault_id, entity_type, schema_version, version, base_version,
                       updated_at_ms, deleted_at_ms, sync_state, key_version, nonce, ciphertext
                FROM sync_entities WHERE id = ?;
            )SQL";
            if (sqlite3_prepare_v2(db_, kSelSql, -1, sel.out(), nullptr) != SQLITE_OK) {
                return std::unexpected(
                    Error::make(ErrorCode::StorageIoFailed, sqlite3_errmsg(db_)));
            }
            sqlite3_bind_text(sel.get(), 1, id.data(), static_cast<int>(id.size()),
                              SQLITE_TRANSIENT);
            if (sqlite3_step(sel.get()) != SQLITE_ROW) {
                return std::unexpected(
                    Error::make(ErrorCode::NotFound, "Local record disappeared during rebase"));
            }
            auto row = read_sync_record_row(sel.get());
            if (!row) return std::unexpected(row.error());
            local_rec = std::move(*row);
        }

        auto local_pt = decrypt_record_plaintext(local_rec);
        if (!local_pt) return std::unexpected(local_pt.error());

        const std::uint32_t new_key_ver = header_.key_version;
        const std::string new_aad = make_entity_aad(
            local_rec.vault_id, local_rec.entity_type, local_rec.id, local_rec.schema_version,
            rebased_version, local_rec.updated_at_ms, local_rec.deleted_at_ms, new_key_ver);
        const auto pt_span = std::span<const std::uint8_t>(
            reinterpret_cast<const std::uint8_t*>(local_pt->data()), local_pt->size());
        auto encrypted = crypto::aead_encrypt(vdk_.span(), pt_span, new_aad);
        if (!local_pt->empty()) {
            sodium_memzero(local_pt->data(), local_pt->size());
            local_pt->clear();
        }
        if (!encrypted) return std::unexpected(encrypted.error());

        StmtGuard rebase_stmt;
        static constexpr const char* kRebaseSql = R"SQL(
            UPDATE sync_entities
            SET base_version = ?, version = ?, sync_state = 'dirty',
                key_version = ?, nonce = ?, ciphertext = ?
            WHERE id = ?;
        )SQL";
        if (sqlite3_prepare_v2(db_, kRebaseSql, -1, rebase_stmt.out(), nullptr) != SQLITE_OK) {
            return std::unexpected(Error::make(ErrorCode::StorageIoFailed, sqlite3_errmsg(db_)));
        }
        sqlite3_bind_int64(rebase_stmt.get(), 1, static_cast<sqlite3_int64>(new_base_version));
        sqlite3_bind_int64(rebase_stmt.get(), 2, static_cast<sqlite3_int64>(rebased_version));
        sqlite3_bind_int(rebase_stmt.get(), 3, static_cast<int>(new_key_ver));
        sqlite3_bind_blob(rebase_stmt.get(), 4, encrypted->nonce.data(),
                          static_cast<int>(encrypted->nonce.size()), SQLITE_TRANSIENT);
        sqlite3_bind_blob(rebase_stmt.get(), 5, encrypted->ciphertext.data(),
                          static_cast<int>(encrypted->ciphertext.size()), SQLITE_TRANSIENT);
        sqlite3_bind_text(rebase_stmt.get(), 6, id.data(), static_cast<int>(id.size()),
                          SQLITE_TRANSIENT);
        if (sqlite3_step(rebase_stmt.get()) != SQLITE_DONE) {
            return std::unexpected(Error::make(ErrorCode::StorageIoFailed, sqlite3_errmsg(db_)));
        }
        return {};
    };

    // Replace the local row with the incoming record as-is (ciphertext stays bound to its own
    // version/metadata through the AAD).
    auto adopt_remote_record = [&](const sync::SyncRecord& rec) -> Result<void> {
        StmtGuard upd;
        static constexpr const char* kUpdSql = R"SQL(
            UPDATE sync_entities
            SET schema_version = ?, version = ?, base_version = ?, updated_at_ms = ?,
                deleted_at_ms = ?, sync_state = ?, key_version = ?, nonce = ?, ciphertext = ?
            WHERE id = ?;
        )SQL";
        if (sqlite3_prepare_v2(db_, kUpdSql, -1, upd.out(), nullptr) != SQLITE_OK) {
            return std::unexpected(Error::make(ErrorCode::StorageIoFailed, sqlite3_errmsg(db_)));
        }
        sqlite3_bind_int(upd.get(), 1, static_cast<int>(rec.schema_version));
        sqlite3_bind_int64(upd.get(), 2, static_cast<sqlite3_int64>(rec.version));
        sqlite3_bind_int64(upd.get(), 3, static_cast<sqlite3_int64>(rec.version));
        sqlite3_bind_int64(upd.get(), 4, rec.updated_at_ms);
        if (rec.deleted_at_ms.has_value()) {
            sqlite3_bind_int64(upd.get(), 5, *rec.deleted_at_ms);
        } else {
            sqlite3_bind_null(upd.get(), 5);
        }
        sqlite3_bind_text(upd.get(), 6, adopted_state.data(),
                          static_cast<int>(adopted_state.size()), SQLITE_STATIC);
        sqlite3_bind_int(upd.get(), 7, static_cast<int>(rec.key_version));
        sqlite3_bind_blob(upd.get(), 8, rec.payload.nonce.data(),
                          static_cast<int>(rec.payload.nonce.size()), SQLITE_TRANSIENT);
        sqlite3_bind_blob(upd.get(), 9, rec.payload.ciphertext.data(),
                          static_cast<int>(rec.payload.ciphertext.size()), SQLITE_TRANSIENT);
        sqlite3_bind_text(upd.get(), 10, rec.id.c_str(), -1, SQLITE_TRANSIENT);
        if (sqlite3_step(upd.get()) != SQLITE_DONE) {
            return std::unexpected(Error::make(ErrorCode::StorageIoFailed, sqlite3_errmsg(db_)));
        }
        return {};
    };

    // Metadata-only update (base_version / sync_state are not part of the AEAD AAD).
    auto set_sync_meta = [&](const std::string& id, std::uint64_t base_version,
                             std::string_view state) -> Result<void> {
        StmtGuard stmt;
        if (sqlite3_prepare_v2(
                db_, "UPDATE sync_entities SET base_version = ?, sync_state = ? WHERE id = ?;", -1,
                stmt.out(), nullptr) != SQLITE_OK) {
            return std::unexpected(Error::make(ErrorCode::StorageIoFailed, sqlite3_errmsg(db_)));
        }
        sqlite3_bind_int64(stmt.get(), 1, static_cast<sqlite3_int64>(base_version));
        sqlite3_bind_text(stmt.get(), 2, state.data(), static_cast<int>(state.size()),
                          SQLITE_STATIC);
        sqlite3_bind_text(stmt.get(), 3, id.c_str(), -1, SQLITE_TRANSIENT);
        if (sqlite3_step(stmt.get()) != SQLITE_DONE) {
            return std::unexpected(Error::make(ErrorCode::StorageIoFailed, sqlite3_errmsg(db_)));
        }
        return {};
    };

    ImportStats stats;
    for (const auto& rec : records) {
        if (rec.vault_id != header_.vault_id) {
            return std::unexpected(
                Error::make(ErrorCode::InvalidArgument, "Remote record vault_id mismatch"));
        }
        // Verify AEAD integrity & AAD binding before touching local database state.
        auto plaintext = decrypt_record_plaintext(rec);
        if (!plaintext) {
            return std::unexpected(plaintext.error());
        }

        auto apply_one = [&]() -> Result<void> {
            bool exists = false;
            model::EntityType local_type = rec.entity_type;
            std::uint64_t local_version = 0;
            std::uint64_t local_base = 0;
            std::int64_t local_updated_at_ms = 0;
            std::optional<std::int64_t> local_deleted_at_ms;
            std::string local_state;
            bool identical = false;
            {
                StmtGuard check;
                if (sqlite3_prepare_v2(
                        db_,
                        "SELECT entity_type, version, base_version, updated_at_ms, deleted_at_ms, "
                        "sync_state, nonce, ciphertext FROM sync_entities WHERE id = ?;",
                        -1, check.out(), nullptr) != SQLITE_OK) {
                    return std::unexpected(
                        Error::make(ErrorCode::StorageIoFailed, sqlite3_errmsg(db_)));
                }
                sqlite3_bind_text(check.get(), 1, rec.id.c_str(), -1, SQLITE_TRANSIENT);
                const int rc = sqlite3_step(check.get());
                if (rc == SQLITE_ROW) {
                    exists = true;
                    const auto* type_ptr =
                        reinterpret_cast<const char*>(sqlite3_column_text(check.get(), 0));
                    auto parsed_type = model::entity_type_from_string(type_ptr ? type_ptr : "");
                    if (!parsed_type) {
                        return std::unexpected(parsed_type.error());
                    }
                    local_type = *parsed_type;
                    local_version =
                        static_cast<std::uint64_t>(sqlite3_column_int64(check.get(), 1));
                    local_base =
                        static_cast<std::uint64_t>(sqlite3_column_int64(check.get(), 2));
                    local_updated_at_ms = sqlite3_column_int64(check.get(), 3);
                    if (sqlite3_column_type(check.get(), 4) != SQLITE_NULL) {
                        local_deleted_at_ms = sqlite3_column_int64(check.get(), 4);
                    }
                    const auto* state_ptr =
                        reinterpret_cast<const char*>(sqlite3_column_text(check.get(), 5));
                    local_state = state_ptr ? state_ptr : "dirty";

                    const void* nonce_ptr = sqlite3_column_blob(check.get(), 6);
                    const int nonce_len = sqlite3_column_bytes(check.get(), 6);
                    const void* ct_ptr = sqlite3_column_blob(check.get(), 7);
                    const int ct_len = sqlite3_column_bytes(check.get(), 7);
                    identical =
                        rec.version == local_version && nonce_ptr && ct_ptr &&
                        nonce_len == static_cast<int>(rec.payload.nonce.size()) &&
                        ct_len == static_cast<int>(rec.payload.ciphertext.size()) &&
                        std::memcmp(nonce_ptr, rec.payload.nonce.data(),
                                    rec.payload.nonce.size()) == 0 &&
                        std::memcmp(ct_ptr, rec.payload.ciphertext.data(),
                                    rec.payload.ciphertext.size()) == 0;
                } else if (rc != SQLITE_DONE) {
                    return std::unexpected(
                        Error::make(ErrorCode::StorageIoFailed, sqlite3_errmsg(db_)));
                }
            }

            if (exists && local_type != rec.entity_type) {
                return std::unexpected(Error::make(
                    ErrorCode::StorageCorrupted, "Remote record entity_type mismatches existing row"));
            }

            if (!exists) {
                StmtGuard ins;
                static constexpr const char* kInsSql = R"SQL(
                    INSERT INTO sync_entities(
                        id, vault_id, entity_type, schema_version, version, base_version,
                        updated_at_ms, deleted_at_ms, sync_state, key_version, nonce, ciphertext
                    ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                )SQL";
                if (sqlite3_prepare_v2(db_, kInsSql, -1, ins.out(), nullptr) != SQLITE_OK) {
                    return std::unexpected(
                        Error::make(ErrorCode::StorageIoFailed, sqlite3_errmsg(db_)));
                }
                const std::string_view type_str = model::to_string(rec.entity_type);
                sqlite3_bind_text(ins.get(), 1, rec.id.c_str(), -1, SQLITE_TRANSIENT);
                sqlite3_bind_text(ins.get(), 2, rec.vault_id.c_str(), -1, SQLITE_TRANSIENT);
                sqlite3_bind_text(ins.get(), 3, type_str.data(), static_cast<int>(type_str.size()),
                                  SQLITE_STATIC);
                sqlite3_bind_int(ins.get(), 4, static_cast<int>(rec.schema_version));
                sqlite3_bind_int64(ins.get(), 5, static_cast<sqlite3_int64>(rec.version));
                sqlite3_bind_int64(ins.get(), 6, static_cast<sqlite3_int64>(rec.version));
                sqlite3_bind_int64(ins.get(), 7, rec.updated_at_ms);
                if (rec.deleted_at_ms.has_value()) {
                    sqlite3_bind_int64(ins.get(), 8, *rec.deleted_at_ms);
                } else {
                    sqlite3_bind_null(ins.get(), 8);
                }
                sqlite3_bind_text(ins.get(), 9, adopted_state.data(),
                                  static_cast<int>(adopted_state.size()), SQLITE_STATIC);
                sqlite3_bind_int(ins.get(), 10, static_cast<int>(rec.key_version));
                sqlite3_bind_blob(ins.get(), 11, rec.payload.nonce.data(),
                                  static_cast<int>(rec.payload.nonce.size()), SQLITE_TRANSIENT);
                sqlite3_bind_blob(ins.get(), 12, rec.payload.ciphertext.data(),
                                  static_cast<int>(rec.payload.ciphertext.size()),
                                  SQLITE_TRANSIENT);
                if (sqlite3_step(ins.get()) != SQLITE_DONE) {
                    return std::unexpected(
                        Error::make(ErrorCode::StorageIoFailed, sqlite3_errmsg(db_)));
                }
                ++stats.inserted;
                return {};
            }

            // Local edits not yet merged anywhere have version > base_version; a record that is
            // clean, or only waiting to be uploaded after a backup import, has version == base.
            const bool has_local_edits = local_version > local_base;

            if (identical) {
                // Same encrypted record we already hold. From the server this also confirms an
                // upload whose response was lost, so it is no longer pending.
                if (!from_bundle && local_state != "clean") {
                    if (auto r = set_sync_meta(rec.id, rec.version, "clean"); !r) return r;
                }
                ++stats.skipped;
                return {};
            }

            if (!has_local_edits && rec.version > local_version) {
                if (auto r = adopt_remote_record(rec); !r) return r;
                ++stats.updated;
                return {};
            }

            const bool diverged = has_local_edits ? rec.version > local_base
                                                  : rec.version == local_version;
            if (diverged) {
                const std::uint64_t rebased_ver = (std::max)(local_version, rec.version) + 1;
                if (rec.entity_type == model::EntityType::SshKey && !rec.deleted_at_ms.has_value()) {
                    // Never silently overwrite SSH keys: keep the remote copy under a new
                    // UUIDv7 and rebase the local record onto the remote version.
                    auto remote_key = model::ssh_key_from_json(*plaintext);
                    if (!remote_key) return std::unexpected(remote_key.error());
                    remote_key->label += " (conflict copy)";
                    if (auto copy_res = put_ssh_key(*remote_key, std::nullopt); !copy_res) {
                        return std::unexpected(copy_res.error());
                    }
                    if (auto rb = rebase_local_dirty_record(rec.id, rec.version, rebased_ver); !rb) {
                        return rb;
                    }
                } else if (rec.entity_type == model::EntityType::SshKey &&
                           rec.deleted_at_ms.has_value() && !local_deleted_at_ms.has_value()) {
                    // Do not let a remote tombstone delete a locally modified active SSH key.
                    if (auto rb = rebase_local_dirty_record(rec.id, rec.version, rebased_ver); !rb) {
                        return rb;
                    }
                } else if (rec.updated_at_ms >= local_updated_at_ms) {
                    // Remote is newer or tied: adopt it so state converges.
                    if (auto r = adopt_remote_record(rec); !r) return r;
                } else {
                    // Local edit is newer: rebase & re-encrypt it onto the remote version.
                    if (auto rb = rebase_local_dirty_record(rec.id, rec.version, rebased_ver); !rb) {
                        return rb;
                    }
                }
                ++stats.conflicts;
                return {};
            }

            // The incoming record is older than what we hold.
            if (!from_bundle && rec.version < local_version &&
                (local_base != rec.version || local_state != "dirty")) {
                // The server is behind us (e.g. data merged from a backup that was never
                // uploaded). Point base_version at the server's actual version so the next push
                // is accepted instead of conflicting forever.
                if (auto r = set_sync_meta(rec.id, rec.version, "dirty"); !r) return r;
            }
            ++stats.skipped;
            return {};
        };

        auto applied = apply_one();
        if (!plaintext->empty()) {
            sodium_memzero(plaintext->data(), plaintext->size());
        }
        if (!applied) {
            return std::unexpected(applied.error());
        }
    }

    if (auto c = tx.commit(); !c) return std::unexpected(c.error());
    return stats;
}

}  // namespace krysh::storage
