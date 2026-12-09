#include <catch2/catch_test_macros.hpp>

#include "krysh/core/uuid.hpp"
#include "krysh/storage/vault_store.hpp"
#include "krysh/sync/offline_bundle.hpp"

#include <algorithm>
#include <filesystem>
#include <span>
#include <nlohmann/json.hpp>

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

void clone_vault_files(const std::filesystem::path& src, const std::filesystem::path& dst) {
    std::filesystem::copy_file(src / "vault.header.json", dst / "vault.header.json",
                               std::filesystem::copy_options::overwrite_existing);
    std::filesystem::copy_file(src / "vault.db", dst / "vault.db",
                               std::filesystem::copy_options::overwrite_existing);
}

}  // namespace

TEST_CASE("Offline bundle sync propagates new records, tombstones, and rejects tampering",
          "[sync]") {
    TempDirGuard dir_a("krysh_sync_a");
    TempDirGuard dir_b("krysh_sync_b");

    {
        auto created = krysh::storage::VaultStore::create(dir_a.path, "SyncPass!1",
                                                          krysh::crypto::KdfParams::testing());
        REQUIRE(created.has_value());
    }
    // Simulate device B initialized from the same vault
    clone_vault_files(dir_a.path, dir_b.path);

    auto store_a = krysh::storage::VaultStore::open(dir_a.path, "SyncPass!1");
    auto store_b = krysh::storage::VaultStore::open(dir_b.path, "SyncPass!1");
    REQUIRE(store_a.has_value());
    REQUIRE(store_b.has_value());

    krysh::model::HostEntity h1;
    h1.label = "web-01";
    h1.hostname = "192.168.1.10";
    h1.username = "deploy";
    auto stored_h1 = (*store_a)->put_host(h1);
    REQUIRE(stored_h1.has_value());

    // Export from A -> Import to B
    auto bundle1 = krysh::sync::export_offline_bundle(**store_a);
    REQUIRE(bundle1.has_value());

    // Tampered bundle must be rejected
    auto tampered_json = nlohmann::json::parse(*bundle1);
    tampered_json["records"][0]["id"] = krysh::generate_uuid_v7();
    auto tampered_res = krysh::sync::import_offline_bundle(**store_b, tampered_json.dump());
    REQUIRE_FALSE(tampered_res.has_value());
    REQUIRE(tampered_res.error().code == krysh::ErrorCode::CryptoAuthFailed);

    // Valid import succeeds
    auto stats1 = krysh::sync::import_offline_bundle(**store_b, *bundle1);
    REQUIRE(stats1.has_value());
    REQUIRE(stats1->inserted == 1);
    REQUIRE((*store_b)->list_hosts()->size() == 1);

    // Tombstone deletion on A propagates to clean record on B
    REQUIRE((*store_a)->soft_delete(stored_h1->meta.id).has_value());
    auto bundle2 = krysh::sync::export_offline_bundle(**store_a);
    REQUIRE(bundle2.has_value());

    auto stats2 = krysh::sync::import_offline_bundle(**store_b, *bundle2);
    REQUIRE(stats2.has_value());
    REQUIRE(stats2->updated == 1);
    REQUIRE((*store_b)->list_hosts(false)->empty());
}

TEST_CASE("Concurrent SSH key conflict preserves both keys instead of silent overwrite", "[sync]") {
    TempDirGuard dir_a("krysh_conflict_a");
    TempDirGuard dir_b("krysh_conflict_b");

    std::string key_id;
    {
        auto created = krysh::storage::VaultStore::create(dir_a.path, "SyncPass!2",
                                                          krysh::crypto::KdfParams::testing());
        REQUIRE(created.has_value());
        auto& store = *created->store;

        krysh::model::SshKeyEntity k;
        k.label = "shared-key";
        k.key_type = krysh::model::SshKeyType::Ed25519;
        k.private_key_pem = "KEY-V1";
        auto stored = store.put_ssh_key(k);
        REQUIRE(stored.has_value());
        key_id = stored->meta.id;
        REQUIRE(store.mark_records_synced(std::array<std::string, 1>{key_id}).has_value());
    }
    clone_vault_files(dir_a.path, dir_b.path);

    auto store_a = krysh::storage::VaultStore::open(dir_a.path, "SyncPass!2");
    auto store_b = krysh::storage::VaultStore::open(dir_b.path, "SyncPass!2");
    REQUIRE(store_a.has_value());
    REQUIRE(store_b.has_value());

    // Both A and B modify the same SSH key offline
    krysh::model::SshKeyEntity k_a;
    k_a.label = "shared-key";
    k_a.key_type = krysh::model::SshKeyType::Ed25519;
    k_a.private_key_pem = "KEY-A-MODIFIED";
    REQUIRE((*store_a)->put_ssh_key(k_a, key_id).has_value());

    krysh::model::SshKeyEntity k_b;
    k_b.label = "shared-key";
    k_b.key_type = krysh::model::SshKeyType::Ed25519;
    k_b.private_key_pem = "KEY-B-MODIFIED";
    REQUIRE((*store_b)->put_ssh_key(k_b, key_id).has_value());

    auto bundle_a = krysh::sync::export_offline_bundle(**store_a);
    REQUIRE(bundle_a.has_value());

    auto stats = krysh::sync::import_offline_bundle(**store_b, *bundle_a);
    REQUIRE(stats.has_value());
    REQUIRE(stats->conflicts == 1);

    auto all_keys = (*store_b)->list_ssh_keys();
    REQUIRE(all_keys.has_value());
    REQUIRE(all_keys->size() == 2);

    // Re-importing the exact same bundle must NOT create another conflict copy (local record was rebased)
    auto stats_repeat = krysh::sync::import_offline_bundle(**store_b, *bundle_a);
    REQUIRE(stats_repeat.has_value());
    REQUIRE(stats_repeat->conflicts == 0);
    REQUIRE(stats_repeat->skipped == 1);
    REQUIRE((*store_b)->list_ssh_keys()->size() == 2);

    // Exporting back from B -> A: A was still dirty on key_id so A also preserves a copy without infinite loop
    auto bundle_b = krysh::sync::export_offline_bundle(**store_b);
    REQUIRE(bundle_b.has_value());
    auto stats_back = krysh::sync::import_offline_bundle(**store_a, *bundle_b);
    REQUIRE(stats_back.has_value());
    REQUIRE(stats_back->conflicts == 1);
    const auto a_count = (*store_a)->list_ssh_keys()->size();
    REQUIRE(a_count == 3);

    // Re-importing bundle_b into A must NOT create additional conflict copies
    auto stats_back_repeat = krysh::sync::import_offline_bundle(**store_a, *bundle_b);
    REQUIRE(stats_back_repeat.has_value());
    REQUIRE(stats_back_repeat->conflicts == 0);
    REQUIRE((*store_a)->list_ssh_keys()->size() == a_count);
}

namespace {

bool is_dirty(const krysh::storage::VaultStore& store, const std::string& id) {
    auto dirty = store.list_dirty_sync_records();
    REQUIRE(dirty.has_value());
    return std::any_of(dirty->begin(), dirty->end(), [&](const auto& r) { return r.id == id; });
}

krysh::sync::SyncRecord find_record(const krysh::storage::VaultStore& store, const std::string& id) {
    auto all = store.list_all_sync_records();
    REQUIRE(all.has_value());
    for (const auto& r : *all) {
        if (r.id == id) return r;
    }
    FAIL("record not found");
    return {};
}

}  // namespace

TEST_CASE("Records adopted from an offline bundle stay pending for cloud upload", "[sync]") {
    TempDirGuard dir_a("krysh_bundle_dirty_a");
    TempDirGuard dir_b("krysh_bundle_dirty_b");
    {
        auto created = krysh::storage::VaultStore::create(dir_a.path, "SyncPass!3",
                                                          krysh::crypto::KdfParams::testing());
        REQUIRE(created.has_value());
    }
    clone_vault_files(dir_a.path, dir_b.path);
    auto store_a = krysh::storage::VaultStore::open(dir_a.path, "SyncPass!3");
    auto store_b = krysh::storage::VaultStore::open(dir_b.path, "SyncPass!3");
    REQUIRE(store_a.has_value());
    REQUIRE(store_b.has_value());

    krysh::model::HostEntity h;
    h.label = "bastion";
    h.hostname = "10.1.1.1";
    h.username = "ops";
    auto stored = (*store_a)->put_host(h);
    REQUIRE(stored.has_value());
    const std::string id = stored->meta.id;

    auto bundle = krysh::sync::export_offline_bundle(**store_a);
    REQUIRE(bundle.has_value());
    REQUIRE(krysh::sync::import_offline_bundle(**store_b, *bundle).has_value());
    // B's cloud sync must upload the imported host: it is dirty, and pushable as a new record.
    REQUIRE(is_dirty(**store_b, id));
    const auto imported = find_record(**store_b, id);
    REQUIRE(imported.version == 1);

    // Edit on A, re-export: B adopts the update and still has it pending for upload.
    h.username = "ops2";
    REQUIRE((*store_a)->put_host(h, id).has_value());
    auto bundle2 = krysh::sync::export_offline_bundle(**store_a);
    REQUIRE(bundle2.has_value());
    auto stats = krysh::sync::import_offline_bundle(**store_b, *bundle2);
    REQUIRE(stats.has_value());
    REQUIRE(stats->updated == 1);
    REQUIRE(stats->conflicts == 0);
    REQUIRE(is_dirty(**store_b, id));
    REQUIRE((*store_b)->get_host(id)->data.username == "ops2");

    // The server already holds that exact record (A pushed it): B treats it as uploaded.
    const auto server_copy = find_record(**store_a, id);
    auto confirm = (*store_b)->apply_remote_records(std::span(&server_copy, 1));
    REQUIRE(confirm.has_value());
    REQUIRE(confirm->skipped == 1);
    REQUIRE_FALSE(is_dirty(**store_b, id));
}

TEST_CASE("Server behind an imported record gets base_version realigned for push", "[sync]") {
    TempDirGuard dir_a("krysh_behind_a");
    TempDirGuard dir_b("krysh_behind_b");
    {
        auto created = krysh::storage::VaultStore::create(dir_a.path, "SyncPass!4",
                                                          krysh::crypto::KdfParams::testing());
        REQUIRE(created.has_value());
    }
    clone_vault_files(dir_a.path, dir_b.path);
    auto store_a = krysh::storage::VaultStore::open(dir_a.path, "SyncPass!4");
    auto store_b = krysh::storage::VaultStore::open(dir_b.path, "SyncPass!4");
    REQUIRE(store_a.has_value());
    REQUIRE(store_b.has_value());

    krysh::model::SnippetEntity s;
    s.label = "uptime";
    s.command = "uptime";
    auto v1 = (*store_a)->put_snippet(s);
    REQUIRE(v1.has_value());
    const std::string id = v1->meta.id;
    const auto server_v1 = find_record(**store_a, id);  // what the server holds

    s.command = "uptime -p";
    REQUIRE((*store_a)->put_snippet(s, id).has_value());  // v2, only in the backup
    auto bundle = krysh::sync::export_offline_bundle(**store_a);
    REQUIRE(bundle.has_value());
    REQUIRE(krysh::sync::import_offline_bundle(**store_b, *bundle).has_value());
    REQUIRE(find_record(**store_b, id).base_version == 2);

    // Push conflict returns the server's v1: B must keep v2 and rebase onto v1 so the server
    // accepts it (BaseVersion == server Version), instead of conflicting forever.
    auto res = (*store_b)->apply_remote_records(std::span(&server_v1, 1));
    REQUIRE(res.has_value());
    const auto after = find_record(**store_b, id);
    REQUIRE(after.version == 2);
    REQUIRE(after.base_version == 1);
    REQUIRE(is_dirty(**store_b, id));
    REQUIRE((*store_b)->list_snippets()->front().data.command == "uptime -p");
}

TEST_CASE("Lost push response does not create an SSH key conflict copy", "[sync]") {
    TempDirGuard dir("krysh_lost_push");
    auto created = krysh::storage::VaultStore::create(dir.path, "SyncPass!5",
                                                      krysh::crypto::KdfParams::testing());
    REQUIRE(created.has_value());
    auto& store = *created->store;

    krysh::model::SshKeyEntity k;
    k.label = "deploy";
    k.key_type = krysh::model::SshKeyType::Ed25519;
    k.private_key_pem = "KEY-V1";
    auto stored = store.put_ssh_key(k);
    REQUIRE(stored.has_value());
    const std::string id = stored->meta.id;

    // The push reached the server but its response was lost: the next pull returns our own
    // record while it is still dirty locally.
    const auto echoed = find_record(store, id);
    auto res = store.apply_remote_records(std::span(&echoed, 1));
    REQUIRE(res.has_value());
    REQUIRE(res->conflicts == 0);
    REQUIRE(store.list_ssh_keys()->size() == 1);
    REQUIRE_FALSE(is_dirty(store, id));
}

TEST_CASE("AEAD AAD v2 rejects metadata tampering (deleted_at_ms, version, updated_at_ms, key_version)",
          "[sync][crypto]") {
    TempDirGuard dir_a("krysh_aad_a");
    TempDirGuard dir_b("krysh_aad_b");

    {
        auto created = krysh::storage::VaultStore::create(dir_a.path, "AadPass!1",
                                                          krysh::crypto::KdfParams::testing());
        REQUIRE(created.has_value());
    }
    clone_vault_files(dir_a.path, dir_b.path);

    auto store_a = krysh::storage::VaultStore::open(dir_a.path, "AadPass!1");
    auto store_b = krysh::storage::VaultStore::open(dir_b.path, "AadPass!1");
    REQUIRE(store_a.has_value());
    REQUIRE(store_b.has_value());

    krysh::model::HostEntity h;
    h.label = "prod-db";
    h.hostname = "10.0.0.5";
    h.username = "admin";
    auto stored = (*store_a)->put_host(h);
    REQUIRE(stored.has_value());

    auto bundle = krysh::sync::export_offline_bundle(**store_a);
    REQUIRE(bundle.has_value());

    auto check_tamper = [&](auto mutator) {
        auto j = nlohmann::json::parse(*bundle);
        mutator(j["records"][0]);
        auto res = krysh::sync::import_offline_bundle(**store_b, j.dump());
        REQUIRE_FALSE(res.has_value());
        REQUIRE(res.error().code == krysh::ErrorCode::CryptoAuthFailed);
    };

    // 1. Forge deleted_at_ms on an active record
    check_tamper([](nlohmann::json& rec) { rec["deleted_at_ms"] = 1733730999999LL; });
    // 2. Bump version
    check_tamper([](nlohmann::json& rec) { rec["version"] = 99; });
    // 3. Alter updated_at_ms
    check_tamper([](nlohmann::json& rec) { rec["updated_at_ms"] = 1733730999999LL; });
    // 4. Alter key_version
    check_tamper([](nlohmann::json& rec) { rec["key_version"] = 2; });

    // Soft-deleted tombstone re-encrypts with deleted_at_ms in AAD; stripping deleted_at_ms must fail
    REQUIRE((*store_a)->soft_delete(stored->meta.id).has_value());
    auto del_bundle = krysh::sync::export_offline_bundle(**store_a);
    REQUIRE(del_bundle.has_value());
    auto resurrect_json = nlohmann::json::parse(*del_bundle);
    resurrect_json["records"][0]["deleted_at_ms"] = nullptr;
    auto resurrect_res = krysh::sync::import_offline_bundle(**store_b, resurrect_json.dump());
    REQUIRE_FALSE(resurrect_res.has_value());
    REQUIRE(resurrect_res.error().code == krysh::ErrorCode::CryptoAuthFailed);
}
