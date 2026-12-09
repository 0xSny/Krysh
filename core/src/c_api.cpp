#include "krysh/c_api.h"

#include "krysh/core/utf8_path.hpp"
#include "krysh/crypto/crypto_engine.hpp"
#include "krysh/model/entities.hpp"
#include "krysh/ssh/known_hosts_verifier.hpp"
#include "krysh/ssh/ssh_session.hpp"
#include "krysh/storage/vault_store.hpp"
#include "krysh/sync/offline_bundle.hpp"
#include "krysh/terminal/terminal_renderer.hpp"
#include "krysh/terminal/terminal_screen.hpp"

#include <algorithm>
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <nlohmann/json.hpp>
#include <sodium.h>
#include <string>
#include <unordered_set>
#include <vector>

struct krysh_vault {
    std::unique_ptr<krysh::storage::VaultStore> store;
};

namespace {

class CAbiTerminalRenderer final : public krysh::terminal::ITerminalRenderer {
public:
    krysh_terminal_callbacks_t callbacks{};

    void on_screen_damaged(std::span<const int> /*dirty_rows*/) override {
        if (callbacks.on_damage) {
            callbacks.on_damage(callbacks.user_data);
        }
    }
    void on_scrollback_changed(int /*total_scrollback_lines*/) override {}
    void on_cursor_changed(const krysh::terminal::CursorState& /*cursor*/) override {
        if (callbacks.on_damage) {
            callbacks.on_damage(callbacks.user_data);
        }
    }
    void on_title_changed(std::string_view /*title*/) override {}
    void on_bell() override {}
    void request_full_repaint() override {
        if (callbacks.on_damage) {
            callbacks.on_damage(callbacks.user_data);
        }
    }
};

}  // namespace

struct krysh_terminal {
    krysh::terminal::TerminalScreen screen;
    krysh::ssh::SshSession session;
    CAbiTerminalRenderer renderer;

    krysh_terminal(int cols, int rows) : screen(cols, rows, 5000) {
        screen.set_renderer(&renderer);
        screen.set_output_callback(
            [this](std::span<const std::uint8_t> bytes) { session.write(bytes); });
    }

    ~krysh_terminal() {
        session.disconnect();
        screen.set_renderer(nullptr);
    }
};

namespace {

char* dup_c_string(std::string_view sv) {
    char* ptr = static_cast<char*>(std::malloc(sv.size() + 1));
    if (!ptr) {
        return nullptr;
    }
    if (!sv.empty()) {
        std::memcpy(ptr, sv.data(), sv.size());
    }
    ptr[sv.size()] = '\0';
    return ptr;
}

void set_out_string(char** out, std::string_view sv) {
    if (out) {
        *out = dup_c_string(sv);
    }
}

void clear_out_string(char** out) {
    if (out) {
        *out = nullptr;
    }
}

krysh_status_t map_error(krysh::ErrorCode code) noexcept {
    switch (code) {
        case krysh::ErrorCode::Ok: return KRYSH_OK;
        case krysh::ErrorCode::InvalidArgument: return KRYSH_ERR_INVALID_ARGUMENT;
        case krysh::ErrorCode::CryptoInitFailed: return KRYSH_ERR_CRYPTO_INIT;
        case krysh::ErrorCode::CryptoAuthFailed: return KRYSH_ERR_CRYPTO_AUTH;
        case krysh::ErrorCode::CryptoKdfFailed: return KRYSH_ERR_CRYPTO_KDF;
        case krysh::ErrorCode::StorageIoFailed: return KRYSH_ERR_STORAGE_IO;
        case krysh::ErrorCode::StorageCorrupted: return KRYSH_ERR_STORAGE_CORRUPTED;
        case krysh::ErrorCode::NotFound: return KRYSH_ERR_NOT_FOUND;
        case krysh::ErrorCode::AlreadyExists: return KRYSH_ERR_ALREADY_EXISTS;
        case krysh::ErrorCode::UnsupportedSchemaVersion: return KRYSH_ERR_UNSUPPORTED_SCHEMA;
        case krysh::ErrorCode::SyncConflict: return KRYSH_ERR_SYNC_CONFLICT;
        case krysh::ErrorCode::SerializationError: return KRYSH_ERR_SERIALIZATION;
        case krysh::ErrorCode::NetworkFailed: return KRYSH_ERR_NETWORK_FAILED;
        case krysh::ErrorCode::SshHandshakeFailed: return KRYSH_ERR_SSH_HANDSHAKE;
        case krysh::ErrorCode::SshAuthFailed: return KRYSH_ERR_SSH_AUTH;
        case krysh::ErrorCode::HostKeyRejected: return KRYSH_ERR_HOST_KEY_REJECTED;
        case krysh::ErrorCode::SshChannelFailed: return KRYSH_ERR_SSH_CHANNEL;
    }
    return KRYSH_ERR_INTERNAL;
}

krysh_status_t fail_with(const krysh::Error& err, char** out_error) {
    set_out_string(out_error, err.message);
    return map_error(err.code);
}

nlohmann::json sync_record_to_json(const krysh::sync::SyncRecord& rec) {
    nlohmann::json item{
        {"id", rec.id},
        {"vault_id", rec.vault_id},
        {"entity_type", krysh::model::to_string(rec.entity_type)},
        {"schema_version", rec.schema_version},
        {"version", rec.version},
        {"base_version", rec.base_version},
        {"updated_at_ms", rec.updated_at_ms},
        {"key_version", rec.key_version},
        {"nonce_b64", krysh::crypto::to_base64(rec.payload.nonce)},
        {"ciphertext_b64", krysh::crypto::to_base64(rec.payload.ciphertext)},
    };
    if (rec.deleted_at_ms.has_value()) {
        item["deleted_at_ms"] = *rec.deleted_at_ms;
    } else {
        item["deleted_at_ms"] = nullptr;
    }
    return item;
}

nlohmann::json color_to_json(const krysh::terminal::TerminalColor& col) {
    switch (col.kind) {
        case krysh::terminal::TerminalColor::Kind::DefaultFg:
            return nlohmann::json{{"k", "fg"}};
        case krysh::terminal::TerminalColor::Kind::DefaultBg:
            return nlohmann::json{{"k", "bg"}};
        case krysh::terminal::TerminalColor::Kind::Indexed:
            return nlohmann::json{{"k", "idx"}, {"i", col.index}};
        case krysh::terminal::TerminalColor::Kind::Rgb:
            return nlohmann::json{{"k", "rgb"}, {"r", col.r}, {"g", col.g}, {"b", col.b}};
    }
    return nlohmann::json{{"k", "fg"}};
}

}  // namespace

extern "C" {

krysh_status_t krysh_init(void) {
    try {
        auto res = krysh::crypto::initialize_crypto();
        return res ? KRYSH_OK : map_error(res.error().code);
    } catch (...) {
        return KRYSH_ERR_INTERNAL;
    }
}

const char* krysh_version(void) {
    return "0.1.0";
}

void krysh_string_free(char* str) {
    std::free(str);
}

krysh_status_t krysh_vault_create(const char* dir_utf8,
                                  const char* password_utf8,
                                  int use_fast_test_kdf,
                                  krysh_vault_t** out_vault,
                                  char** out_recovery_key,
                                  char** out_error) {
    clear_out_string(out_recovery_key);
    clear_out_string(out_error);
    if (out_vault) *out_vault = nullptr;
    if (!dir_utf8 || !password_utf8 || !out_vault) {
        set_out_string(out_error, "Null argument passed to krysh_vault_create");
        return KRYSH_ERR_INVALID_ARGUMENT;
    }

    try {
        const auto kdf = use_fast_test_kdf ? krysh::crypto::KdfParams::testing()
                                           : krysh::crypto::KdfParams::interactive();
        auto res =
            krysh::storage::VaultStore::create(krysh::utf8_to_path(dir_utf8), password_utf8, kdf);
        if (!res) return fail_with(res.error(), out_error);
        *out_vault = new krysh_vault{std::move(res->store)};
        set_out_string(out_recovery_key, res->recovery_key);
        return KRYSH_OK;
    } catch (const std::exception& ex) {
        set_out_string(out_error, ex.what());
        return KRYSH_ERR_INTERNAL;
    } catch (...) {
        set_out_string(out_error, "Unknown internal error");
        return KRYSH_ERR_INTERNAL;
    }
}

krysh_status_t krysh_vault_open(const char* dir_utf8,
                                const char* password_utf8,
                                krysh_vault_t** out_vault,
                                char** out_error) {
    clear_out_string(out_error);
    if (out_vault) *out_vault = nullptr;
    if (!dir_utf8 || !password_utf8 || !out_vault) {
        set_out_string(out_error, "Null argument passed to krysh_vault_open");
        return KRYSH_ERR_INVALID_ARGUMENT;
    }

    try {
        auto res =
            krysh::storage::VaultStore::open(krysh::utf8_to_path(dir_utf8), password_utf8);
        if (!res) return fail_with(res.error(), out_error);
        *out_vault = new krysh_vault{std::move(*res)};
        return KRYSH_OK;
    } catch (const std::exception& ex) {
        set_out_string(out_error, ex.what());
        return KRYSH_ERR_INTERNAL;
    } catch (...) {
        set_out_string(out_error, "Unknown internal error");
        return KRYSH_ERR_INTERNAL;
    }
}

krysh_status_t krysh_vault_open_with_recovery(const char* dir_utf8,
                                              const char* recovery_key_utf8,
                                              krysh_vault_t** out_vault,
                                              char** out_error) {
    clear_out_string(out_error);
    if (out_vault) *out_vault = nullptr;
    if (!dir_utf8 || !recovery_key_utf8 || !out_vault) {
        set_out_string(out_error, "Null argument passed to krysh_vault_open_with_recovery");
        return KRYSH_ERR_INVALID_ARGUMENT;
    }

    try {
        auto res = krysh::storage::VaultStore::open_with_recovery_key(
            krysh::utf8_to_path(dir_utf8), recovery_key_utf8);
        if (!res) return fail_with(res.error(), out_error);
        *out_vault = new krysh_vault{std::move(*res)};
        return KRYSH_OK;
    } catch (const std::exception& ex) {
        set_out_string(out_error, ex.what());
        return KRYSH_ERR_INTERNAL;
    } catch (...) {
        set_out_string(out_error, "Unknown internal error");
        return KRYSH_ERR_INTERNAL;
    }
}

krysh_status_t krysh_vault_restore_from_header_json(const char* dir_utf8,
                                                    const char* header_json_utf8,
                                                    const char* password_utf8,
                                                    krysh_vault_t** out_vault,
                                                    char** out_error) {
    clear_out_string(out_error);
    if (out_vault) *out_vault = nullptr;
    if (!dir_utf8 || !header_json_utf8 || !password_utf8 || !out_vault) {
        set_out_string(out_error, "Null argument in krysh_vault_restore_from_header_json");
        return KRYSH_ERR_INVALID_ARGUMENT;
    }

    try {
        auto res = krysh::storage::VaultStore::create_from_remote_header(
            krysh::utf8_to_path(dir_utf8), header_json_utf8, password_utf8);
        if (!res) return fail_with(res.error(), out_error);
        *out_vault = new krysh_vault{std::move(*res)};
        return KRYSH_OK;
    } catch (const std::exception& ex) {
        set_out_string(out_error, ex.what());
        return KRYSH_ERR_INTERNAL;
    } catch (...) {
        set_out_string(out_error, "Unknown internal error");
        return KRYSH_ERR_INTERNAL;
    }
}

krysh_status_t krysh_derive_sync_auth_hash_from_prelogin_json(
    const char* prelogin_json_utf8,
    const char* password_utf8,
    char** out_auth_hash_hex,
    char** out_vault_id,
    char** out_error) {
    clear_out_string(out_auth_hash_hex);
    clear_out_string(out_vault_id);
    clear_out_string(out_error);
    if (!prelogin_json_utf8 || !password_utf8 || !out_auth_hash_hex) {
        set_out_string(out_error, "Null argument in krysh_derive_sync_auth_hash_from_prelogin_json");
        return KRYSH_ERR_INVALID_ARGUMENT;
    }

    try {
        auto params = krysh::crypto::deserialize_prelogin_params(prelogin_json_utf8);
        if (!params) {
            return fail_with(params.error(), out_error);
        }
        auto auth_hash =
            krysh::crypto::derive_sync_auth_hash_from_prelogin(password_utf8, *params);
        if (!auth_hash) {
            return fail_with(auth_hash.error(), out_error);
        }
        set_out_string(out_auth_hash_hex, *auth_hash);
        if (out_vault_id) {
            set_out_string(out_vault_id, params->vault_id);
        }
        return KRYSH_OK;
    } catch (const std::exception& ex) {
        set_out_string(out_error, ex.what());
        return KRYSH_ERR_INTERNAL;
    } catch (...) {
        set_out_string(out_error, "Unknown internal error");
        return KRYSH_ERR_INTERNAL;
    }
}

void krysh_vault_close(krysh_vault_t* vault) {
    delete vault;
}

const char* krysh_vault_id(const krysh_vault_t* vault) {
    if (!vault || !vault->store) return "";
    return vault->store->vault_id().c_str();
}

const char* krysh_vault_auth_hash_hex(const krysh_vault_t* vault) {
    if (!vault || !vault->store) return "";
    return vault->store->sync_auth_hash().c_str();
}

krysh_status_t krysh_vault_header_json(const krysh_vault_t* vault,
                                       char** out_json,
                                       char** out_error) {
    clear_out_string(out_json);
    clear_out_string(out_error);
    if (!vault || !vault->store || !out_json) {
        set_out_string(out_error, "Invalid argument in krysh_vault_header_json");
        return KRYSH_ERR_INVALID_ARGUMENT;
    }
    try {
        auto res = krysh::crypto::serialize_vault_header(vault->store->header());
        if (!res) return fail_with(res.error(), out_error);
        set_out_string(out_json, *res);
        return KRYSH_OK;
    } catch (const std::exception& ex) {
        set_out_string(out_error, ex.what());
        return KRYSH_ERR_INTERNAL;
    } catch (...) {
        return KRYSH_ERR_INTERNAL;
    }
}

krysh_status_t krysh_vault_sync_cursor(const krysh_vault_t* vault,
                                       char** out_cursor,
                                       char** out_error) {
    clear_out_string(out_cursor);
    clear_out_string(out_error);
    if (!vault || !vault->store || !out_cursor) {
        set_out_string(out_error, "Invalid argument in krysh_vault_sync_cursor");
        return KRYSH_ERR_INVALID_ARGUMENT;
    }
    try {
        auto res = vault->store->sync_cursor();
        if (!res) return fail_with(res.error(), out_error);
        set_out_string(out_cursor, *res);
        return KRYSH_OK;
    } catch (const std::exception& ex) {
        set_out_string(out_error, ex.what());
        return KRYSH_ERR_INTERNAL;
    } catch (...) {
        return KRYSH_ERR_INTERNAL;
    }
}

krysh_status_t krysh_vault_put_host_json(krysh_vault_t* vault,
                                         const char* host_json_utf8,
                                         const char* existing_id_or_null,
                                         char** out_id,
                                         char** out_error) {
    clear_out_string(out_id);
    clear_out_string(out_error);
    if (!vault || !vault->store || !host_json_utf8) {
        set_out_string(out_error, "Invalid argument in krysh_vault_put_host_json");
        return KRYSH_ERR_INVALID_ARGUMENT;
    }
    try {
        auto host = krysh::model::host_from_json(host_json_utf8);
        if (!host) return fail_with(host.error(), out_error);
        std::optional<std::string_view> existing;
        if (existing_id_or_null && existing_id_or_null[0] != '\0') {
            existing = std::string_view(existing_id_or_null);
        }
        auto stored = vault->store->put_host(*host, existing);
        if (!stored) return fail_with(stored.error(), out_error);
        set_out_string(out_id, stored->meta.id);
        return KRYSH_OK;
    } catch (const std::exception& ex) {
        set_out_string(out_error, ex.what());
        return KRYSH_ERR_INTERNAL;
    } catch (...) {
        return KRYSH_ERR_INTERNAL;
    }
}

krysh_status_t krysh_vault_list_hosts_json(const krysh_vault_t* vault,
                                           int include_deleted,
                                           char** out_json,
                                           char** out_error) {
    clear_out_string(out_json);
    clear_out_string(out_error);
    if (!vault || !vault->store || !out_json) {
        set_out_string(out_error, "Invalid argument in krysh_vault_list_hosts_json");
        return KRYSH_ERR_INVALID_ARGUMENT;
    }
    try {
        auto hosts = vault->store->list_hosts(include_deleted != 0);
        if (!hosts) return fail_with(hosts.error(), out_error);
        nlohmann::json arr = nlohmann::json::array();
        for (const auto& item : *hosts) {
            auto host_json = krysh::model::to_json(item.data);
            if (!host_json) return fail_with(host_json.error(), out_error);
            nlohmann::json entry{
                {"id", item.meta.id},
                {"version", item.meta.version},
                {"updated_at_ms", item.meta.updated_at_ms},
                {"sync_state", krysh::model::to_string(item.meta.sync_state)},
                {"data", nlohmann::json::parse(*host_json)},
            };
            entry["deleted_at_ms"] = item.meta.deleted_at_ms.has_value()
                                         ? nlohmann::json(*item.meta.deleted_at_ms)
                                         : nlohmann::json(nullptr);
            arr.push_back(std::move(entry));
        }
        set_out_string(out_json, arr.dump());
        return KRYSH_OK;
    } catch (const std::exception& ex) {
        set_out_string(out_error, ex.what());
        return KRYSH_ERR_INTERNAL;
    } catch (...) {
        return KRYSH_ERR_INTERNAL;
    }
}

krysh_status_t krysh_vault_put_ssh_key_json(krysh_vault_t* vault,
                                            const char* key_json_utf8,
                                            const char* existing_id_or_null,
                                            char** out_id,
                                            char** out_error) {
    clear_out_string(out_id);
    clear_out_string(out_error);
    if (!vault || !vault->store || !key_json_utf8) {
        set_out_string(out_error, "Invalid argument in krysh_vault_put_ssh_key_json");
        return KRYSH_ERR_INVALID_ARGUMENT;
    }
    try {
        auto key = krysh::model::ssh_key_from_json(key_json_utf8);
        if (!key) return fail_with(key.error(), out_error);
        std::optional<std::string_view> existing;
        if (existing_id_or_null && existing_id_or_null[0] != '\0') {
            existing = std::string_view(existing_id_or_null);
        }
        auto stored = vault->store->put_ssh_key(*key, existing);
        if (!stored) return fail_with(stored.error(), out_error);
        set_out_string(out_id, stored->meta.id);
        return KRYSH_OK;
    } catch (const std::exception& ex) {
        set_out_string(out_error, ex.what());
        return KRYSH_ERR_INTERNAL;
    } catch (...) {
        return KRYSH_ERR_INTERNAL;
    }
}

krysh_status_t krysh_vault_list_ssh_keys_json(const krysh_vault_t* vault,
                                              int include_deleted,
                                              char** out_json,
                                              char** out_error) {
    clear_out_string(out_json);
    clear_out_string(out_error);
    if (!vault || !vault->store || !out_json) {
        set_out_string(out_error, "Invalid argument in krysh_vault_list_ssh_keys_json");
        return KRYSH_ERR_INVALID_ARGUMENT;
    }
    try {
        auto keys = vault->store->list_ssh_keys(include_deleted != 0);
        if (!keys) return fail_with(keys.error(), out_error);
        nlohmann::json arr = nlohmann::json::array();
        for (const auto& item : *keys) {
            nlohmann::json entry{
                {"id", item.meta.id},
                {"version", item.meta.version},
                {"updated_at_ms", item.meta.updated_at_ms},
                {"label", item.data.label},
                {"key_type", krysh::model::to_string(item.data.key_type)},
                {"has_passphrase", item.data.passphrase.has_value() && !item.data.passphrase->empty()},
            };
            entry["deleted_at_ms"] = item.meta.deleted_at_ms.has_value()
                                         ? nlohmann::json(*item.meta.deleted_at_ms)
                                         : nlohmann::json(nullptr);
            arr.push_back(std::move(entry));
        }
        set_out_string(out_json, arr.dump());
        return KRYSH_OK;
    } catch (const std::exception& ex) {
        set_out_string(out_error, ex.what());
        return KRYSH_ERR_INTERNAL;
    } catch (...) {
        return KRYSH_ERR_INTERNAL;
    }
}

krysh_status_t krysh_vault_put_snippet_json(krysh_vault_t* vault,
                                            const char* snippet_json_utf8,
                                            const char* existing_id_or_null,
                                            char** out_id,
                                            char** out_error) {
    clear_out_string(out_id);
    clear_out_string(out_error);
    if (!vault || !vault->store || !snippet_json_utf8) {
        set_out_string(out_error, "Invalid argument in krysh_vault_put_snippet_json");
        return KRYSH_ERR_INVALID_ARGUMENT;
    }
    try {
        auto snip = krysh::model::snippet_from_json(snippet_json_utf8);
        if (!snip) return fail_with(snip.error(), out_error);
        std::optional<std::string_view> existing;
        if (existing_id_or_null && existing_id_or_null[0] != '\0') {
            existing = std::string_view(existing_id_or_null);
        }
        auto stored = vault->store->put_snippet(*snip, existing);
        if (!stored) return fail_with(stored.error(), out_error);
        set_out_string(out_id, stored->meta.id);
        return KRYSH_OK;
    } catch (const std::exception& ex) {
        set_out_string(out_error, ex.what());
        return KRYSH_ERR_INTERNAL;
    } catch (...) {
        return KRYSH_ERR_INTERNAL;
    }
}

krysh_status_t krysh_vault_list_snippets_json(const krysh_vault_t* vault,
                                              int include_deleted,
                                              char** out_json,
                                              char** out_error) {
    clear_out_string(out_json);
    clear_out_string(out_error);
    if (!vault || !vault->store || !out_json) {
        set_out_string(out_error, "Invalid argument in krysh_vault_list_snippets_json");
        return KRYSH_ERR_INVALID_ARGUMENT;
    }
    try {
        auto list = vault->store->list_snippets(include_deleted != 0);
        if (!list) return fail_with(list.error(), out_error);
        nlohmann::json arr = nlohmann::json::array();
        for (const auto& item : *list) {
            auto sj = krysh::model::to_json(item.data);
            if (!sj) return fail_with(sj.error(), out_error);
            nlohmann::json entry{
                {"id", item.meta.id},
                {"version", item.meta.version},
                {"updated_at_ms", item.meta.updated_at_ms},
                {"data", nlohmann::json::parse(*sj)},
            };
            entry["deleted_at_ms"] = item.meta.deleted_at_ms.has_value()
                                         ? nlohmann::json(*item.meta.deleted_at_ms)
                                         : nlohmann::json(nullptr);
            arr.push_back(std::move(entry));
        }
        set_out_string(out_json, arr.dump());
        return KRYSH_OK;
    } catch (const std::exception& ex) {
        set_out_string(out_error, ex.what());
        return KRYSH_ERR_INTERNAL;
    } catch (...) {
        return KRYSH_ERR_INTERNAL;
    }
}

krysh_status_t krysh_vault_put_script_json(krysh_vault_t* vault,
                                           const char* script_json_utf8,
                                           const char* existing_id_or_null,
                                           char** out_id,
                                           char** out_error) {
    clear_out_string(out_id);
    clear_out_string(out_error);
    if (!vault || !vault->store || !script_json_utf8) {
        set_out_string(out_error, "Invalid argument in krysh_vault_put_script_json");
        return KRYSH_ERR_INVALID_ARGUMENT;
    }
    try {
        auto script = krysh::model::script_from_json(script_json_utf8);
        if (!script) return fail_with(script.error(), out_error);
        std::optional<std::string_view> existing;
        if (existing_id_or_null && existing_id_or_null[0] != '\0') {
            existing = std::string_view(existing_id_or_null);
        }
        auto stored = vault->store->put_script(*script, existing);
        if (!stored) return fail_with(stored.error(), out_error);
        set_out_string(out_id, stored->meta.id);
        return KRYSH_OK;
    } catch (const std::exception& ex) {
        set_out_string(out_error, ex.what());
        return KRYSH_ERR_INTERNAL;
    } catch (...) {
        return KRYSH_ERR_INTERNAL;
    }
}

krysh_status_t krysh_vault_list_scripts_json(const krysh_vault_t* vault,
                                             int include_deleted,
                                             char** out_json,
                                             char** out_error) {
    clear_out_string(out_json);
    clear_out_string(out_error);
    if (!vault || !vault->store || !out_json) {
        set_out_string(out_error, "Invalid argument in krysh_vault_list_scripts_json");
        return KRYSH_ERR_INVALID_ARGUMENT;
    }
    try {
        auto list = vault->store->list_scripts(include_deleted != 0);
        if (!list) return fail_with(list.error(), out_error);
        nlohmann::json arr = nlohmann::json::array();
        for (const auto& item : *list) {
            auto sj = krysh::model::to_json(item.data);
            if (!sj) return fail_with(sj.error(), out_error);
            nlohmann::json entry{
                {"id", item.meta.id},
                {"version", item.meta.version},
                {"updated_at_ms", item.meta.updated_at_ms},
                {"data", nlohmann::json::parse(*sj)},
            };
            entry["deleted_at_ms"] = item.meta.deleted_at_ms.has_value()
                                         ? nlohmann::json(*item.meta.deleted_at_ms)
                                         : nlohmann::json(nullptr);
            arr.push_back(std::move(entry));
        }
        set_out_string(out_json, arr.dump());
        return KRYSH_OK;
    } catch (const std::exception& ex) {
        set_out_string(out_error, ex.what());
        return KRYSH_ERR_INTERNAL;
    } catch (...) {
        return KRYSH_ERR_INTERNAL;
    }
}

krysh_status_t krysh_vault_list_known_hosts_json(const krysh_vault_t* vault,
                                                 int include_deleted,
                                                 char** out_json,
                                                 char** out_error) {
    clear_out_string(out_json);
    clear_out_string(out_error);
    if (!vault || !vault->store || !out_json) {
        set_out_string(out_error, "Invalid argument in krysh_vault_list_known_hosts_json");
        return KRYSH_ERR_INVALID_ARGUMENT;
    }
    try {
        auto list = vault->store->list_known_hosts(include_deleted != 0);
        if (!list) return fail_with(list.error(), out_error);
        nlohmann::json arr = nlohmann::json::array();
        for (const auto& item : *list) {
            auto kj = krysh::model::to_json(item.data);
            if (!kj) return fail_with(kj.error(), out_error);
            nlohmann::json entry{
                {"id", item.meta.id},
                {"version", item.meta.version},
                {"updated_at_ms", item.meta.updated_at_ms},
                {"data", nlohmann::json::parse(*kj)},
            };
            entry["deleted_at_ms"] = item.meta.deleted_at_ms.has_value()
                                         ? nlohmann::json(*item.meta.deleted_at_ms)
                                         : nlohmann::json(nullptr);
            arr.push_back(std::move(entry));
        }
        set_out_string(out_json, arr.dump());
        return KRYSH_OK;
    } catch (const std::exception& ex) {
        set_out_string(out_error, ex.what());
        return KRYSH_ERR_INTERNAL;
    } catch (...) {
        return KRYSH_ERR_INTERNAL;
    }
}

krysh_status_t krysh_vault_trust_host_key(krysh_vault_t* vault,
                                          const char* host_utf8,
                                          int port,
                                          const char* algorithm_utf8,
                                          const char* fingerprint_utf8,
                                          const char* public_key_b64,
                                          char** out_error) {
    clear_out_string(out_error);
    if (!vault || !vault->store || !host_utf8 || !algorithm_utf8 || !fingerprint_utf8 ||
        !public_key_b64 || port < 1 || port > 65535) {
        set_out_string(out_error, "Invalid argument in krysh_vault_trust_host_key");
        return KRYSH_ERR_INVALID_ARGUMENT;
    }
    try {
        krysh::model::KnownHostEntity kh;
        kh.host_pattern = host_utf8;
        kh.port = static_cast<std::uint16_t>(port);
        kh.algorithm = algorithm_utf8;
        kh.fingerprint_sha256 = fingerprint_utf8;
        kh.public_key_base64 = public_key_b64;
        kh.trusted_at_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                               std::chrono::system_clock::now().time_since_epoch())
                               .count();
        auto res = vault->store->trust_known_host(kh);
        if (!res) return fail_with(res.error(), out_error);
        return KRYSH_OK;
    } catch (const std::exception& ex) {
        set_out_string(out_error, ex.what());
        return KRYSH_ERR_INTERNAL;
    } catch (...) {
        return KRYSH_ERR_INTERNAL;
    }
}

krysh_status_t krysh_vault_delete_entity(krysh_vault_t* vault,
                                         const char* entity_id_utf8,
                                         char** out_error) {
    clear_out_string(out_error);
    if (!vault || !vault->store || !entity_id_utf8) {
        set_out_string(out_error, "Invalid argument in krysh_vault_delete_entity");
        return KRYSH_ERR_INVALID_ARGUMENT;
    }
    try {
        auto res = vault->store->soft_delete(entity_id_utf8);
        if (!res) return fail_with(res.error(), out_error);
        return KRYSH_OK;
    } catch (const std::exception& ex) {
        set_out_string(out_error, ex.what());
        return KRYSH_ERR_INTERNAL;
    } catch (...) {
        return KRYSH_ERR_INTERNAL;
    }
}

krysh_status_t krysh_vault_export_bundle_json(const krysh_vault_t* vault,
                                              char** out_bundle_json,
                                              char** out_error) {
    clear_out_string(out_bundle_json);
    clear_out_string(out_error);
    if (!vault || !vault->store || !out_bundle_json) {
        set_out_string(out_error, "Invalid argument in krysh_vault_export_bundle_json");
        return KRYSH_ERR_INVALID_ARGUMENT;
    }
    try {
        auto res = krysh::sync::export_offline_bundle(*vault->store);
        if (!res) return fail_with(res.error(), out_error);
        set_out_string(out_bundle_json, *res);
        return KRYSH_OK;
    } catch (const std::exception& ex) {
        set_out_string(out_error, ex.what());
        return KRYSH_ERR_INTERNAL;
    } catch (...) {
        return KRYSH_ERR_INTERNAL;
    }
}

krysh_status_t krysh_vault_import_bundle_json(krysh_vault_t* vault,
                                              const char* bundle_json_utf8,
                                              krysh_import_stats_t* out_stats,
                                              char** out_error) {
    clear_out_string(out_error);
    if (!vault || !vault->store || !bundle_json_utf8) {
        set_out_string(out_error, "Invalid argument in krysh_vault_import_bundle_json");
        return KRYSH_ERR_INVALID_ARGUMENT;
    }
    try {
        auto res = krysh::sync::import_offline_bundle(*vault->store, bundle_json_utf8);
        if (!res) return fail_with(res.error(), out_error);
        if (out_stats) {
            out_stats->inserted = res->inserted;
            out_stats->updated = res->updated;
            out_stats->skipped = res->skipped;
            out_stats->conflicts = res->conflicts;
        }
        return KRYSH_OK;
    } catch (const std::exception& ex) {
        set_out_string(out_error, ex.what());
        return KRYSH_ERR_INTERNAL;
    } catch (...) {
        return KRYSH_ERR_INTERNAL;
    }
}

krysh_status_t krysh_vault_list_dirty_records_json(const krysh_vault_t* vault,
                                                   char** out_json,
                                                   char** out_error) {
    clear_out_string(out_json);
    clear_out_string(out_error);
    if (!vault || !vault->store || !out_json) {
        set_out_string(out_error, "Invalid argument in krysh_vault_list_dirty_records_json");
        return KRYSH_ERR_INVALID_ARGUMENT;
    }
    try {
        auto dirty = vault->store->list_dirty_sync_records();
        if (!dirty) return fail_with(dirty.error(), out_error);
        nlohmann::json arr = nlohmann::json::array();
        for (const auto& rec : *dirty) {
            arr.push_back(sync_record_to_json(rec));
        }
        set_out_string(out_json, arr.dump());
        return KRYSH_OK;
    } catch (const std::exception& ex) {
        set_out_string(out_error, ex.what());
        return KRYSH_ERR_INTERNAL;
    } catch (...) {
        return KRYSH_ERR_INTERNAL;
    }
}

krysh_status_t krysh_vault_apply_remote_records_json(krysh_vault_t* vault,
                                                     const char* records_json_utf8,
                                                     krysh_import_stats_t* out_stats,
                                                     char** out_error) {
    clear_out_string(out_error);
    if (!vault || !vault->store || !records_json_utf8) {
        set_out_string(out_error, "Invalid argument in krysh_vault_apply_remote_records_json");
        return KRYSH_ERR_INVALID_ARGUMENT;
    }
    try {
        const nlohmann::json arr = nlohmann::json::parse(records_json_utf8);
        if (!arr.is_array()) {
            set_out_string(out_error, "records_json must be a JSON array");
            return KRYSH_ERR_SERIALIZATION;
        }
        std::vector<krysh::sync::SyncRecord> records;
        records.reserve(arr.size());
        for (const auto& item : arr) {
            krysh::sync::SyncRecord rec;
            rec.id = item.at("id").get<std::string>();
            rec.vault_id = item.at("vault_id").get<std::string>();
            auto et = krysh::model::entity_type_from_string(
                item.at("entity_type").get<std::string>());
            if (!et) return fail_with(et.error(), out_error);
            rec.entity_type = *et;
            rec.schema_version = item.at("schema_version").get<std::uint32_t>();
            rec.version = item.at("version").get<std::uint64_t>();
            rec.base_version = item.value("base_version", rec.version);
            rec.updated_at_ms = item.at("updated_at_ms").get<std::int64_t>();
            if (item.contains("deleted_at_ms") && !item.at("deleted_at_ms").is_null()) {
                rec.deleted_at_ms = item.at("deleted_at_ms").get<std::int64_t>();
            }
            rec.key_version = item.at("key_version").get<std::uint32_t>();
            auto nonce_vec = krysh::crypto::from_base64(item.at("nonce_b64").get<std::string>());
            if (!nonce_vec || nonce_vec->size() != krysh::crypto::kXChaChaNonceBytes) {
                set_out_string(out_error, "Invalid nonce_b64 in remote record");
                return KRYSH_ERR_STORAGE_CORRUPTED;
            }
            std::copy(nonce_vec->begin(), nonce_vec->end(), rec.payload.nonce.begin());
            auto ct_vec = krysh::crypto::from_base64(item.at("ciphertext_b64").get<std::string>());
            if (!ct_vec) return fail_with(ct_vec.error(), out_error);
            rec.payload.ciphertext = std::move(*ct_vec);
            records.push_back(std::move(rec));
        }

        auto res = vault->store->apply_remote_records(records);
        if (!res) return fail_with(res.error(), out_error);
        if (out_stats) {
            out_stats->inserted = res->inserted;
            out_stats->updated = res->updated;
            out_stats->skipped = res->skipped;
            out_stats->conflicts = res->conflicts;
        }
        return KRYSH_OK;
    } catch (const std::exception& ex) {
        set_out_string(out_error, ex.what());
        return KRYSH_ERR_INTERNAL;
    } catch (...) {
        return KRYSH_ERR_INTERNAL;
    }
}

krysh_status_t krysh_vault_mark_records_synced(krysh_vault_t* vault,
                                               const char* ids_json_utf8,
                                               const char* new_cursor_utf8,
                                               char** out_error) {
    clear_out_string(out_error);
    if (!vault || !vault->store || !ids_json_utf8) {
        set_out_string(out_error, "Invalid argument in krysh_vault_mark_records_synced");
        return KRYSH_ERR_INVALID_ARGUMENT;
    }
    try {
        const auto parsed = nlohmann::json::parse(ids_json_utf8);
        if (!parsed.is_array()) {
            set_out_string(out_error, "ids_json must be a JSON array");
            return KRYSH_ERR_SERIALIZATION;
        }
        const std::string_view cursor =
            new_cursor_utf8 ? std::string_view(new_cursor_utf8) : std::string_view{};

        if (!parsed.empty() && parsed.front().is_object()) {
            std::vector<std::pair<std::string, std::uint64_t>> id_vers;
            id_vers.reserve(parsed.size());
            for (const auto& item : parsed) {
                id_vers.emplace_back(item.at("id").get<std::string>(),
                                     item.at("version").get<std::uint64_t>());
            }
            auto res = vault->store->mark_records_synced(id_vers, cursor);
            if (!res) return fail_with(res.error(), out_error);
        } else {
            const auto ids = parsed.get<std::vector<std::string>>();
            auto res = vault->store->mark_records_synced(ids, cursor);
            if (!res) return fail_with(res.error(), out_error);
        }
        return KRYSH_OK;
    } catch (const std::exception& ex) {
        set_out_string(out_error, ex.what());
        return KRYSH_ERR_INTERNAL;
    } catch (...) {
        return KRYSH_ERR_INTERNAL;
    }
}

krysh_terminal_t* krysh_terminal_create(int cols, int rows) {
    try {
        return new krysh_terminal(cols, rows);
    } catch (...) {
        return nullptr;
    }
}

void krysh_terminal_destroy(krysh_terminal_t* term) {
    delete term;
}

krysh_status_t krysh_terminal_connect_json(krysh_terminal_t* term,
                                           krysh_vault_t* vault_or_null,
                                           const char* connect_json_utf8,
                                           krysh_terminal_callbacks_t callbacks,
                                           char** out_error) {
    clear_out_string(out_error);
    if (!term || !connect_json_utf8) {
        set_out_string(out_error, "Invalid argument in krysh_terminal_connect_json");
        return KRYSH_ERR_INVALID_ARGUMENT;
    }
    try {
        // Disconnect any active worker and detach old callbacks upfront so early errors
        // never leave dangling user_data pointers registered on the renderer.
        term->session.disconnect();
        term->screen.set_renderer(nullptr);
        term->renderer.callbacks = {};

        const nlohmann::json j = nlohmann::json::parse(connect_json_utf8);
        krysh::ssh::SshConnectConfig cfg;
        struct CfgWipeGuard {
            krysh::ssh::SshConnectConfig& cfg;
            bool armed = true;
            ~CfgWipeGuard() {
                if (!armed) return;
                auto wipe = [](std::string& s) {
                    if (!s.empty()) {
                        sodium_memzero(s.data(), s.size());
                        s.clear();
                    }
                };
                wipe(cfg.password);
                wipe(cfg.private_key_pem);
                wipe(cfg.passphrase);
                for (auto& hop : cfg.jump_hosts) {
                    wipe(hop.password);
                    wipe(hop.private_key_pem);
                    wipe(hop.passphrase);
                }
            }
        } cfg_guard{cfg};
        std::vector<krysh::model::KnownHostEntity> kh_snapshot;

        if (vault_or_null && vault_or_null->store && j.contains("host_id") &&
            !j.at("host_id").is_null()) {
            const std::string host_id = j.at("host_id").get<std::string>();
            auto host_res = vault_or_null->store->get_host(host_id);
            if (!host_res) return fail_with(host_res.error(), out_error);

            auto fill_cfg = [&](const krysh::model::HostEntity& ent, auto& out_cfg) -> krysh_status_t {
                out_cfg.host = ent.hostname;
                out_cfg.port = ent.port;
                out_cfg.username = ent.username;
                out_cfg.auth_method = ent.auth_method;
                if (ent.password) out_cfg.password = *ent.password;
                if (ent.ssh_key_id && !ent.ssh_key_id->empty()) {
                    auto key_res = vault_or_null->store->get_ssh_key(*ent.ssh_key_id);
                    if (!key_res) return fail_with(key_res.error(), out_error);
                    out_cfg.private_key_pem = key_res->data.private_key_pem;
                    if (key_res->data.passphrase) out_cfg.passphrase = *key_res->data.passphrase;
                }
                return KRYSH_OK;
            };

            const krysh_status_t rc_main = fill_cfg(host_res->data, cfg);
            if (rc_main != KRYSH_OK) return rc_main;
            if (host_res->data.startup_command) {
                cfg.startup_command = *host_res->data.startup_command;
            }

            std::unordered_set<std::string> visited;
            visited.insert(host_res->meta.id);
            std::optional<std::string> next_jump = host_res->data.jump_host_id;
            while (next_jump && !next_jump->empty()) {
                if (!visited.insert(*next_jump).second) {
                    set_out_string(out_error, "Jump host cycle detected");
                    return KRYSH_ERR_INVALID_ARGUMENT;
                }
                auto jh_res = vault_or_null->store->get_host(*next_jump);
                if (!jh_res) return fail_with(jh_res.error(), out_error);
                krysh::ssh::SshHopConfig hop;
                const krysh_status_t rc_hop = fill_cfg(jh_res->data, hop);
                if (rc_hop != KRYSH_OK) return rc_hop;
                cfg.jump_hosts.push_back(std::move(hop));
                next_jump = jh_res->data.jump_host_id;
            }
            std::reverse(cfg.jump_hosts.begin(), cfg.jump_hosts.end());
        } else {
            cfg.host = j.at("host").get<std::string>();
            const std::int64_t raw_port = j.value("port", static_cast<std::int64_t>(22));
            if (raw_port < 1 || raw_port > 65535) {
                set_out_string(out_error, "Port out of range (1-65535)");
                return KRYSH_ERR_INVALID_ARGUMENT;
            }
            cfg.port = static_cast<std::uint16_t>(raw_port);
            cfg.username = j.at("username").get<std::string>();
            auto am = krysh::model::auth_method_from_string(
                j.value("auth_method", std::string{"password"}));
            if (!am) return fail_with(am.error(), out_error);
            cfg.auth_method = *am;
            cfg.password = j.value("password", std::string{});
            cfg.private_key_pem = j.value("private_key_pem", std::string{});
            cfg.passphrase = j.value("passphrase", std::string{});
        }
        if (vault_or_null && vault_or_null->store) {
            auto kh = vault_or_null->store->list_known_hosts(false);
            if (!kh) {
                return fail_with(kh.error(), out_error);
            }
            for (const auto& item : *kh) {
                kh_snapshot.push_back(item.data);
            }
        }
        cfg.initial_cols = term->screen.cols();
        cfg.initial_rows = term->screen.rows();

        term->renderer.callbacks = callbacks;
        term->screen.set_renderer(&term->renderer);

        krysh::ssh::SshCallbacks cbs;
        cbs.on_state_changed = [callbacks](krysh::ssh::SshState st) {
            // SshState::Error is emitted once with the detailed message by on_error.
            if (st == krysh::ssh::SshState::Error) {
                return;
            }
            if (callbacks.on_state) {
                callbacks.on_state(callbacks.user_data, static_cast<int>(st), nullptr);
            }
        };
        cbs.on_data = [term](std::span<const std::uint8_t> bytes) { term->screen.feed(bytes); };
        cbs.on_error = [callbacks](const krysh::Error& err) {
            if (callbacks.on_state) {
                callbacks.on_state(callbacks.user_data,
                                   static_cast<int>(krysh::ssh::SshState::Error),
                                   err.message.c_str());
            }
        };
        cbs.on_verify_host_key =
            [callbacks, kh_snapshot = std::move(kh_snapshot)](
                const krysh::ssh::HostKeyInfo& info) -> bool {
            const auto check = krysh::ssh::verify_host_key(kh_snapshot, info);
            if (check.status == krysh::ssh::HostKeyStatus::Trusted) {
                return true;
            }
            if (!callbacks.on_verify_host_key) {
                return false;
            }
            const std::string exp = check.expected_fingerprint_sha256.value_or("");
            return callbacks.on_verify_host_key(
                       callbacks.user_data, static_cast<int>(check.status), info.host.c_str(),
                       static_cast<int>(info.port), info.algorithm.c_str(),
                       info.fingerprint_sha256.c_str(), info.public_key_base64.c_str(),
                       exp.c_str()) != 0;
        };

        cfg_guard.armed = false;
        auto res = term->session.connect(std::move(cfg), std::move(cbs));
        if (!res) {
            term->screen.set_renderer(nullptr);
            term->renderer.callbacks = {};
            return fail_with(res.error(), out_error);
        }
        return KRYSH_OK;
    } catch (const std::exception& ex) {
        set_out_string(out_error, ex.what());
        return KRYSH_ERR_INTERNAL;
    } catch (...) {
        return KRYSH_ERR_INTERNAL;
    }
}

void krysh_terminal_disconnect(krysh_terminal_t* term) {
    if (!term) return;
    try {
        term->session.disconnect();
    } catch (...) {
    }
}

void krysh_terminal_send_utf8(krysh_terminal_t* term, const char* utf8_data, size_t len) {
    if (!term || !utf8_data || len == 0) return;
    try {
        term->session.write(std::span<const std::uint8_t>(
            reinterpret_cast<const std::uint8_t*>(utf8_data), len));
    } catch (...) {
    }
}

void krysh_terminal_send_key(krysh_terminal_t* term, int key_code, int modifiers) {
    if (!term) return;
    try {
        const krysh::terminal::KeyModifiers mods{
            .shift = (modifiers & 1) != 0,
            .alt = (modifiers & 2) != 0,
            .ctrl = (modifiers & 4) != 0,
        };
        auto bytes = term->screen.encode_key(static_cast<krysh::terminal::KeyCode>(key_code), mods);
        if (!bytes.empty()) {
            term->session.write(bytes);
        }
    } catch (...) {
    }
}

void krysh_terminal_resize(krysh_terminal_t* term, int cols, int rows) {
    if (!term) return;
    try {
        term->screen.resize(cols, rows);
        term->session.resize(cols, rows);
    } catch (...) {
    }
}

krysh_status_t krysh_terminal_snapshot_json(const krysh_terminal_t* term,
                                            int scroll_offset,
                                            char** out_json,
                                            char** out_error) {
    clear_out_string(out_json);
    clear_out_string(out_error);
    if (!term || !out_json) {
        set_out_string(out_error, "Invalid argument in krysh_terminal_snapshot_json");
        return KRYSH_ERR_INVALID_ARGUMENT;
    }
    try {
        const auto s = term->screen.snapshot(scroll_offset);
        nlohmann::json lines_arr = nlohmann::json::array();
        for (const auto& line : s.lines) {
            nlohmann::json cells_arr = nlohmann::json::array();
            for (const auto& cell : line.cells) {
                cells_arr.push_back(nlohmann::json{
                    {"t", cell.utf8},
                    {"w", cell.width},
                    {"fg", color_to_json(cell.fg)},
                    {"bg", color_to_json(cell.bg)},
                    {"b", cell.attrs.bold},
                    {"i", cell.attrs.italic},
                    {"u", cell.attrs.underline},
                    {"r", cell.attrs.reverse},
                    {"s", cell.attrs.strike},
                });
            }
            lines_arr.push_back(std::move(cells_arr));
        }

        nlohmann::json snap{
            {"cols", s.cols},
            {"rows", s.rows},
            {"scrollback", s.scrollback},
            {"bracketed_paste", s.bracketed_paste},
            {"title", s.title},
            {"cursor",
             {
                 {"row", s.cursor.row},
                 {"col", s.cursor.col},
                 {"visible", s.cursor.visible},
             }},
            {"lines", std::move(lines_arr)},
        };
        set_out_string(out_json, snap.dump());
        return KRYSH_OK;
    } catch (const std::exception& ex) {
        set_out_string(out_error, ex.what());
        return KRYSH_ERR_INTERNAL;
    } catch (...) {
        return KRYSH_ERR_INTERNAL;
    }
}

}  // extern "C"
