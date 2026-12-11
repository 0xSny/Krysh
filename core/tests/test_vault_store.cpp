#include <catch2/catch_test_macros.hpp>

#include "krysh/core/uuid.hpp"
#include "krysh/model/entities.hpp"
#include "krysh/storage/vault_store.hpp"

#include <filesystem>
#include <string>

namespace {

struct TempDirGuard {
    std::filesystem::path path;
    explicit TempDirGuard(std::string_view name) {
        path = std::filesystem::temp_directory_path() /
               (std::string(name) + "_" + krysh::generate_uuid_v7());
        std::filesystem::create_directories(path);
    }
    ~TempDirGuard() {
        std::error_code ec;
        std::filesystem::remove_all(path, ec);
    }
};

}  // namespace

TEST_CASE("SQLCipher VaultStore create, reopen, CRUD, tombstone, and password change",
          "[storage]") {
    TempDirGuard dir("krysh_vault_test");
    std::string recovery_key;
    std::string host_id;
    std::string key_id;

    {
        auto created = krysh::storage::VaultStore::create(dir.path, "VaultPass#1",
                                                          krysh::crypto::KdfParams::testing());
        REQUIRE(created.has_value());
        recovery_key = created->recovery_key;
        auto& store = *created->store;

        krysh::model::GroupEntity grp;
        grp.name = "Production";
        grp.default_username = "ubuntu";
        auto stored_grp = store.put_group(grp);
        REQUIRE(stored_grp.has_value());

        krysh::model::SshKeyEntity ssh_key;
        ssh_key.label = "prod-ed25519";
        ssh_key.key_type = krysh::model::SshKeyType::Ed25519;
        ssh_key.private_key_pem = "-----BEGIN OPENSSH PRIVATE KEY-----\nTEST\n-----END OPENSSH PRIVATE KEY-----";
        auto stored_key = store.put_ssh_key(ssh_key);
        REQUIRE(stored_key.has_value());
        key_id = stored_key->meta.id;

        krysh::model::HostEntity host;
        host.label = "中文网关-01";
        host.hostname = "10.0.0.10";
        host.port = 2222;
        host.username = "ops";
        host.auth_method = krysh::model::AuthMethod::PublicKey;
        host.ssh_key_id = key_id;
        host.group_id = stored_grp->meta.id;
        host.tags = {"prod", "tokyo"};
        host.pinned = true;

        auto stored_host = store.put_host(host);
        REQUIRE(stored_host.has_value());
        host_id = stored_host->meta.id;
        REQUIRE(stored_host->meta.version == 1);
        REQUIRE(stored_host->meta.sync_state == krysh::model::SyncState::Dirty);

        // Update existing host increments version
        host.port = 22;
        auto updated_host = store.put_host(host, host_id);
        REQUIRE(updated_host.has_value());
        REQUIRE(updated_host->meta.version == 2);

        krysh::model::KnownHostEntity kh;
        kh.host_pattern = "10.0.0.10";
        kh.port = 22;
        kh.algorithm = "ssh-ed25519";
        kh.fingerprint_sha256 = "SHA256:abcdef123456";
        kh.public_key_base64 = "AAAAC3NzaC1lZDI1NTE5AAAA";
        REQUIRE(store.put_known_host(kh).has_value());

        krysh::model::SnippetEntity snip;
        snip.label = "Disk Usage";
        snip.category = "Diagnostics";
        snip.command = "df -hT";
        auto stored_snip = store.put_snippet(snip);
        REQUIRE(stored_snip.has_value());

        krysh::model::PortForwardEntity pf;
        pf.label = "Redis Tunnel";
        pf.direction = krysh::model::PortForwardDirection::Local;
        pf.host_id = host_id;
        pf.bind_port = 16379;
        pf.target_port = 6379;
        REQUIRE(store.put_port_forward(pf).has_value());
    }

    // Wrong password must fail
    REQUIRE_FALSE(krysh::storage::VaultStore::open(dir.path, "WrongPass").has_value());

    // Reopen with correct password and verify persisted encrypted data
    {
        auto opened = krysh::storage::VaultStore::open(dir.path, "VaultPass#1");
        REQUIRE(opened.has_value());
        auto& store = **opened;

        auto host = store.get_host(host_id);
        REQUIRE(host.has_value());
        REQUIRE(host->data.label == "中文网关-01");
        REQUIRE(host->data.port == 22);
        REQUIRE(host->meta.version == 2);

        auto keys = store.list_ssh_keys();
        REQUIRE(keys.has_value());
        REQUIRE(keys->size() == 1);
        REQUIRE(keys->front().data.label == "prod-ed25519");

        // Tombstone soft delete hides from active list but preserves sync record
        REQUIRE(store.soft_delete(host_id).has_value());
        auto active_hosts = store.list_hosts(false);
        REQUIRE(active_hosts.has_value());
        REQUIRE(active_hosts->empty());

        auto with_deleted = store.list_hosts(true);
        REQUIRE(with_deleted.has_value());
        REQUIRE(with_deleted->size() == 1);
        REQUIRE(with_deleted->front().meta.deleted_at_ms.has_value());
        REQUIRE(with_deleted->front().meta.version == 3);

        // Rotate master password
        REQUIRE(store.change_master_password("VaultPass#2", krysh::crypto::KdfParams::testing())
                    .has_value());
    }

    // Old password rejected, new password and recovery key succeed
    REQUIRE_FALSE(krysh::storage::VaultStore::open(dir.path, "VaultPass#1").has_value());
    {
        auto reopened = krysh::storage::VaultStore::open(dir.path, "VaultPass#2");
        REQUIRE(reopened.has_value());
        REQUIRE((*reopened)->list_ssh_keys()->size() == 1);
    }
    {
        auto recovered = krysh::storage::VaultStore::open_with_recovery_key(dir.path, recovery_key);
        REQUIRE(recovered.has_value());
        REQUIRE((*recovered)->list_known_hosts()->size() == 1);
        REQUIRE((*recovered)->list_snippets()->size() == 1);
        REQUIRE((*recovered)->list_port_forwards()->size() == 1);
    }
}

TEST_CASE("Schema version forward-compatibility guard rejects future versions", "[model]") {
    const std::string future_json = R"({
        "schema_version": 99,
        "label": "future",
        "hostname": "example.com",
        "port": 22,
        "username": "root",
        "auth_method": "public_key"
    })";
    auto res = krysh::model::host_from_json(future_json);
    REQUIRE_FALSE(res.has_value());
    REQUIRE(res.error().code == krysh::ErrorCode::UnsupportedSchemaVersion);
}

TEST_CASE("VaultStore version-checked mark_records_synced prevents lost concurrent updates and updates auth hash on password change", "[storage][sync]") {
    const auto dir = std::filesystem::temp_directory_path() / ("krysh_sync_ver_" + krysh::generate_uuid_v7());
    std::filesystem::remove_all(dir);

    auto created = krysh::storage::VaultStore::create(dir, "OldPass!123",
                                                      krysh::crypto::KdfParams::testing());
    REQUIRE(created.has_value());
    auto& store = *created->store;
    const std::string old_hash = store.sync_auth_hash();
    REQUIRE_FALSE(old_hash.empty());

    krysh::model::HostEntity host;
    host.label = "node-1";
    host.hostname = "10.0.0.1";
    host.port = 22;
    host.username = "root";
    auto put1 = store.put_host(host);
    REQUIRE(put1.has_value());
    const std::uint64_t pushed_ver = put1->meta.version;

    // Concurrent local edit bumps version before mark_records_synced runs
    host.label = "node-1-edited";
    auto put2 = store.put_host(host, put1->meta.id);
    REQUIRE(put2.has_value());
    REQUIRE(put2->meta.version > pushed_ver);

    std::vector<std::pair<std::string, std::uint64_t>> acks = {{put1->meta.id, pushed_ver}};
    REQUIRE(store.mark_records_synced(acks, "1").has_value());

    // Record must STILL be dirty because version changed during push
    auto dirty = store.list_dirty_sync_records();
    REQUIRE(dirty.has_value());
    REQUIRE(dirty->size() == 1);
    REQUIRE(dirty->front().version == put2->meta.version);

    // Changing master password refreshes sync_auth_hash_
    REQUIRE(store.change_master_password("NewPass!456", krysh::crypto::KdfParams::testing()).has_value());
    REQUIRE(store.sync_auth_hash() != old_hash);

    created->store.reset();
    std::filesystem::remove_all(dir);
}

TEST_CASE("VaultStore::open rejects missing vault.db and symmetric entity validation rejects invalid inputs",
          "[storage][model]") {
    TempDirGuard dir("krysh_missing_db");
    {
        auto created = krysh::storage::VaultStore::create(dir.path, "DbPass!1",
                                                          krysh::crypto::KdfParams::testing());
        REQUIRE(created.has_value());

        // Writing invalid entity (empty label or port 0) must fail before polluting DB
        krysh::model::HostEntity bad_host;
        bad_host.label = "";
        bad_host.hostname = "10.0.0.1";
        bad_host.port = 22;
        REQUIRE_FALSE(created->store->put_host(bad_host).has_value());

        bad_host.label = "valid";
        bad_host.port = 0;
        REQUIRE_FALSE(created->store->put_host(bad_host).has_value());

        // DB remains readable
        REQUIRE(created->store->list_hosts()->empty());
    }

    // Remove vault.db while leaving vault.header.json intact
    std::error_code ec;
    std::filesystem::remove(dir.path / "vault.db", ec);
    REQUIRE_FALSE(std::filesystem::exists(dir.path / "vault.db", ec));

    // open() must fail with NotFound instead of silently creating an empty schema-less database
    auto reopened = krysh::storage::VaultStore::open(dir.path, "DbPass!1");
    REQUIRE_FALSE(reopened.has_value());
    REQUIRE(reopened.error().code == krysh::ErrorCode::NotFound);
    REQUIRE_FALSE(std::filesystem::exists(dir.path / "vault.db", ec));

    // Port wrap-around / negative values must be rejected in host_from_json
    const std::string neg_port_json = R"({
        "schema_version": 1,
        "label": "bad-port",
        "hostname": "example.com",
        "port": -1,
        "username": "root",
        "auth_method": "password"
    })";
    REQUIRE_FALSE(krysh::model::host_from_json(neg_port_json).has_value());

    const std::string big_port_json = R"({
        "schema_version": 1,
        "label": "bad-port",
        "hostname": "example.com",
        "port": 70000,
        "username": "root",
        "auth_method": "password"
    })";
    REQUIRE_FALSE(krysh::model::host_from_json(big_port_json).has_value());
}

TEST_CASE("Two-phase master password change and adopting a remote password change",
          "[storage]") {
    TempDirGuard dir_a("krysh_pwchange_a");
    TempDirGuard dir_b("krysh_pwchange_b");
    const auto kdf = krysh::crypto::KdfParams::testing();

    auto created = krysh::storage::VaultStore::create(dir_a.path, "OldPass#1", kdf);
    REQUIRE(created.has_value());
    auto& a = *created->store;
    const std::string old_auth = a.sync_auth_hash();
    auto a_header_json = krysh::crypto::serialize_vault_header(a.header());
    REQUIRE(a_header_json.has_value());

    // Device B restored from the same cloud header.
    auto b_res =
        krysh::storage::VaultStore::create_from_remote_header(dir_b.path, *a_header_json, "OldPass#1");
    REQUIRE(b_res.has_value());
    auto& b = **b_res;

    // Wrong current password is rejected.
    REQUIRE_FALSE(a.prepare_master_password_change("nope", "NewPass#2", kdf).has_value());

    auto prepared = a.prepare_master_password_change("OldPass#1", "NewPass#2", kdf);
    REQUIRE(prepared.has_value());
    REQUIRE(prepared->old_sync_auth_hash == old_auth);
    REQUIRE(prepared->new_sync_auth_hash != old_auth);
    REQUIRE(prepared->header.salt != a.header().salt);
    // Preparing writes nothing: the vault still opens with the old password only.
    REQUIRE(a.sync_auth_hash() == old_auth);
    REQUIRE(krysh::storage::VaultStore::open(dir_a.path, "OldPass#1").has_value());

    REQUIRE(a.commit_master_password_change(*prepared).has_value());
    REQUIRE(a.sync_auth_hash() == prepared->new_sync_auth_hash);
    REQUIRE_FALSE(krysh::storage::VaultStore::open(dir_a.path, "OldPass#1").has_value());
    REQUIRE(krysh::storage::VaultStore::open(dir_a.path, "NewPass#2").has_value());

    // A prepared change cannot be committed onto a different vault.
    auto other = krysh::storage::VaultStore::create(
        std::filesystem::path(dir_b.path) / "other", "Other#1", kdf);
    REQUIRE(other.has_value());
    REQUIRE_FALSE(other->store->commit_master_password_change(*prepared).has_value());

    // Device B adopts the new header with the new password.
    REQUIRE_FALSE(b.adopt_remote_header(prepared->header_json, "OldPass#1").has_value());
    auto other_header = krysh::crypto::serialize_vault_header(other->store->header());
    REQUIRE(other_header.has_value());
    REQUIRE_FALSE(b.adopt_remote_header(*other_header, "Other#1").has_value());
    REQUIRE(b.adopt_remote_header(prepared->header_json, "NewPass#2").has_value());
    REQUIRE(b.sync_auth_hash() == prepared->new_sync_auth_hash);
    REQUIRE(krysh::storage::VaultStore::open(dir_b.path, "NewPass#2").has_value());
    REQUIRE_FALSE(krysh::storage::VaultStore::open(dir_b.path, "OldPass#1").has_value());
}
