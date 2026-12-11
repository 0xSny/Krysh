#include <catch2/catch_test_macros.hpp>

#include "krysh/c_api.h"
#include "krysh/core/utf8_path.hpp"
#include "krysh/core/uuid.hpp"

#include <filesystem>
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

}  // namespace

TEST_CASE("C ABI end-to-end vault lifecycle", "[c_api]") {
    REQUIRE(krysh_init() == KRYSH_OK);

    TempDirGuard dir("krysh_c_api_test");
    const std::string dir_utf8 = krysh::path_to_utf8(dir.path);

    krysh_vault_t* vault = nullptr;
    char* recovery = nullptr;
    char* err = nullptr;

    const krysh_status_t create_rc =
        // Real (interactive) KDF costs: the prelogin path below rejects weaker parameters.
        krysh_vault_create(dir_utf8.c_str(), "CApiPass#1", 0, &vault, &recovery, &err);
    INFO("krysh_vault_create error: " << (err ? err : "<null>"));
    REQUIRE(create_rc == KRYSH_OK);
    REQUIRE(vault != nullptr);
    REQUIRE(recovery != nullptr);
    REQUIRE(err == nullptr);
    REQUIRE(krysh::is_valid_uuid(krysh_vault_id(vault)));

    const char* host_json = R"({
        "schema_version": 1,
        "label": "c-api-host",
        "hostname": "127.0.0.1",
        "port": 22,
        "username": "root",
        "auth_method": "password"
    })";
    char* host_id = nullptr;
    REQUIRE(krysh_vault_put_host_json(vault, host_json, nullptr, &host_id, &err) == KRYSH_OK);
    REQUIRE(host_id != nullptr);

    char* hosts_list = nullptr;
    REQUIRE(krysh_vault_list_hosts_json(vault, 0, &hosts_list, &err) == KRYSH_OK);
    REQUIRE(hosts_list != nullptr);
    auto parsed = nlohmann::json::parse(hosts_list);
    REQUIRE(parsed.size() == 1);
    REQUIRE(parsed[0]["data"]["label"] == "c-api-host");

    char* bundle_json = nullptr;
    REQUIRE(krysh_vault_export_bundle_json(vault, &bundle_json, &err) == KRYSH_OK);
    REQUIRE(bundle_json != nullptr);

    REQUIRE(krysh_vault_delete_entity(vault, host_id, &err) == KRYSH_OK);
    krysh_string_free(hosts_list);
    hosts_list = nullptr;
    REQUIRE(krysh_vault_list_hosts_json(vault, 0, &hosts_list, &err) == KRYSH_OK);
    REQUIRE(nlohmann::json::parse(hosts_list).empty());

    krysh_string_free(bundle_json);
    krysh_string_free(hosts_list);
    krysh_string_free(host_id);
    krysh_string_free(recovery);

    // Sync auth hash & prelogin derivation & header restore
    const char* auth_hex = krysh_vault_auth_hash_hex(vault);
    REQUIRE(auth_hex != nullptr);
    REQUIRE(std::strlen(auth_hex) == 64);

    char* hdr_json = nullptr;
    REQUIRE(krysh_vault_header_json(vault, &hdr_json, &err) == KRYSH_OK);
    REQUIRE(hdr_json != nullptr);

    auto hdr_obj = nlohmann::json::parse(hdr_json);
    const std::string prelogin_json = nlohmann::json{
        {"vault_id", hdr_obj.at("vault_id")},
        {"salt_b64", hdr_obj.at("salt_b64")},
        {"kdf", hdr_obj.at("kdf")},
    }.dump();
    char* pre_auth_hex = nullptr;
    char* pre_vid = nullptr;
    REQUIRE(krysh_derive_sync_auth_hash_from_prelogin_json(
                prelogin_json.c_str(), "CApiPass#1", &pre_auth_hex, &pre_vid, &err) == KRYSH_OK);
    REQUIRE(pre_auth_hex != nullptr);
    REQUIRE(pre_vid != nullptr);
    REQUIRE(std::string(pre_auth_hex) == std::string(auth_hex));
    REQUIRE(std::string(pre_vid) == std::string(krysh_vault_id(vault)));
    krysh_string_free(pre_auth_hex);
    krysh_string_free(pre_vid);

    char* dirty_json = nullptr;
    REQUIRE(krysh_vault_list_dirty_records_json(vault, &dirty_json, &err) == KRYSH_OK);
    REQUIRE(nlohmann::json::parse(dirty_json).size() == 1);
    krysh_string_free(dirty_json);

    // Restore on a second device directory using only header_json + password
    TempDirGuard dir2("krysh_c_api_restore");
    krysh_vault_t* restored = nullptr;
    REQUIRE(krysh_vault_restore_from_header_json(
                krysh::path_to_utf8(dir2.path).c_str(), hdr_json, "CApiPass#1", &restored, &err) ==
            KRYSH_OK);
    REQUIRE(restored != nullptr);
    REQUIRE(std::string(krysh_vault_id(restored)) == std::string(krysh_vault_id(vault)));
    REQUIRE(std::string(krysh_vault_auth_hash_hex(restored)) == std::string(auth_hex));
    krysh_vault_close(restored);
    krysh_string_free(hdr_json);

    // Terminal C ABI smoke & exception-safe null/error handling
    krysh_terminal_disconnect(nullptr);
    krysh_terminal_send_utf8(nullptr, "abc", 3);
    krysh_terminal_send_key(nullptr, 1, 0);
    krysh_terminal_resize(nullptr, 80, 24);

    krysh_terminal_t* term = krysh_terminal_create(40, 10);
    REQUIRE(term != nullptr);
    krysh_terminal_resize(term, 40, 10);
    krysh_terminal_send_utf8(term, "hi", 2);
    krysh_terminal_send_key(term, 1, 0);

    // Connect with non-existent host_id fails cleanly without crashing or leaving dangling callbacks
    int error_state_calls = 0;
    krysh_terminal_callbacks_t cbs{};
    cbs.user_data = &error_state_calls;
    cbs.on_state = [](void* ud, int st, const char*) {
        if (st == 7) {
            ++(*static_cast<int*>(ud));
        }
    };
    REQUIRE(krysh_terminal_connect_json(term, vault, R"({"host_id":"0193f1a2-0000-7000-8000-000000000999"})",
                                        cbs, &err) == KRYSH_ERR_NOT_FOUND);
    REQUIRE(err != nullptr);
    krysh_string_free(err);
    err = nullptr;
    REQUIRE(error_state_calls == 0);

    char* snap_json = nullptr;
    REQUIRE(krysh_terminal_snapshot_json(term, 0, &snap_json, &err) == KRYSH_OK);
    auto snap = nlohmann::json::parse(snap_json);
    REQUIRE(snap["cols"] == 40);
    REQUIRE(snap["rows"] == 10);
    krysh_string_free(snap_json);
    krysh_terminal_disconnect(term);
    krysh_terminal_destroy(term);

    krysh_vault_close(vault);

    // Reopen via C ABI with wrong password returns KRYSH_ERR_CRYPTO_AUTH
    krysh_vault_t* bad_vault = nullptr;
    REQUIRE(krysh_vault_open(dir_utf8.c_str(), "BadPass", &bad_vault, &err) ==
            KRYSH_ERR_CRYPTO_AUTH);
    REQUIRE(bad_vault == nullptr);
    REQUIRE(err != nullptr);
    krysh_string_free(err);
}
