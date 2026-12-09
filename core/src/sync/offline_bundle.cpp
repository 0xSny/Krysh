#include "krysh/sync/offline_bundle.hpp"

#include "krysh/crypto/crypto_engine.hpp"
#include "krysh/model/entities.hpp"

#include <chrono>
#include <nlohmann/json.hpp>

namespace krysh::sync {
namespace {

std::int64_t now_utc_ms() {
    const auto now = std::chrono::system_clock::now().time_since_epoch();
    return std::chrono::duration_cast<std::chrono::milliseconds>(now).count();
}

}  // namespace

Result<std::string> export_offline_bundle(const storage::VaultStore& store) {
    auto header_json_str = crypto::serialize_vault_header(store.header());
    if (!header_json_str) {
        return std::unexpected(header_json_str.error());
    }
    auto records = store.list_all_sync_records();
    if (!records) {
        return std::unexpected(records.error());
    }

    try {
        nlohmann::json records_arr = nlohmann::json::array();
        for (const auto& rec : *records) {
            nlohmann::json item{
                {"id", rec.id},
                {"vault_id", rec.vault_id},
                {"entity_type", model::to_string(rec.entity_type)},
                {"schema_version", rec.schema_version},
                {"version", rec.version},
                {"updated_at_ms", rec.updated_at_ms},
                {"key_version", rec.key_version},
                {"nonce_b64", crypto::to_base64(rec.payload.nonce)},
                {"ciphertext_b64", crypto::to_base64(rec.payload.ciphertext)},
            };
            if (rec.deleted_at_ms.has_value()) {
                item["deleted_at_ms"] = *rec.deleted_at_ms;
            } else {
                item["deleted_at_ms"] = nullptr;
            }
            records_arr.push_back(std::move(item));
        }

        nlohmann::json bundle{
            {"bundle_version", kOfflineBundleVersion},
            {"exported_at_ms", now_utc_ms()},
            {"vault_header", nlohmann::json::parse(*header_json_str)},
            {"records", std::move(records_arr)},
        };
        return bundle.dump(2);
    } catch (const std::exception& ex) {
        return std::unexpected(Error::make(ErrorCode::SerializationError, ex.what()));
    }
}

Result<storage::ImportStats> import_offline_bundle(storage::VaultStore& store,
                                                   std::string_view bundle_json) {
    try {
        const nlohmann::json bundle = nlohmann::json::parse(bundle_json);
        if (!bundle.is_object() || !bundle.contains("bundle_version")) {
            return std::unexpected(
                Error::make(ErrorCode::SerializationError, "Invalid offline bundle JSON"));
        }
        const auto bundle_ver = bundle.at("bundle_version").get<std::uint32_t>();
        if (bundle_ver != kOfflineBundleVersion) {
            return std::unexpected(Error::make(ErrorCode::UnsupportedSchemaVersion,
                                               "Unsupported offline bundle_version"));
        }

        auto remote_header = crypto::deserialize_vault_header(bundle.at("vault_header").dump());
        if (!remote_header) {
            return std::unexpected(remote_header.error());
        }
        if (remote_header->vault_id != store.vault_id()) {
            return std::unexpected(Error::make(ErrorCode::InvalidArgument,
                                               "Offline bundle belongs to a different vault_id"));
        }

        const auto& arr = bundle.at("records");
        if (!arr.is_array()) {
            return std::unexpected(
                Error::make(ErrorCode::SerializationError, "Bundle records must be an array"));
        }

        std::vector<SyncRecord> records;
        records.reserve(arr.size());
        for (const auto& item : arr) {
            SyncRecord rec;
            rec.id = item.at("id").get<std::string>();
            rec.vault_id = item.at("vault_id").get<std::string>();
            auto et = model::entity_type_from_string(item.at("entity_type").get<std::string>());
            if (!et) {
                return std::unexpected(et.error());
            }
            rec.entity_type = *et;
            rec.schema_version = item.at("schema_version").get<std::uint32_t>();
            rec.version = item.at("version").get<std::uint64_t>();
            rec.updated_at_ms = item.at("updated_at_ms").get<std::int64_t>();
            if (item.contains("deleted_at_ms") && !item.at("deleted_at_ms").is_null()) {
                rec.deleted_at_ms = item.at("deleted_at_ms").get<std::int64_t>();
            }
            rec.key_version = item.at("key_version").get<std::uint32_t>();

            auto nonce_vec = crypto::from_base64(item.at("nonce_b64").get<std::string>());
            if (!nonce_vec) return std::unexpected(nonce_vec.error());
            if (nonce_vec->size() != crypto::kXChaChaNonceBytes) {
                return std::unexpected(
                    Error::make(ErrorCode::StorageCorrupted, "Invalid record nonce length"));
            }
            std::copy(nonce_vec->begin(), nonce_vec->end(), rec.payload.nonce.begin());

            auto ct_vec = crypto::from_base64(item.at("ciphertext_b64").get<std::string>());
            if (!ct_vec) return std::unexpected(ct_vec.error());
            rec.payload.ciphertext = std::move(*ct_vec);

            records.push_back(std::move(rec));
        }

        return store.apply_remote_records(records, storage::RemoteSource::OfflineBundle);
    } catch (const std::exception& ex) {
        return std::unexpected(Error::make(ErrorCode::SerializationError, ex.what()));
    }
}

}  // namespace krysh::sync
