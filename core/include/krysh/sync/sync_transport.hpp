#pragma once

#include "krysh/core/error.hpp"
#include "krysh/crypto/crypto_engine.hpp"
#include "krysh/model/entities.hpp"

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace krysh::sync {

struct SyncRecord {
    std::string id;
    std::string vault_id;
    model::EntityType entity_type = model::EntityType::Host;
    std::uint32_t schema_version = 1;
    std::uint64_t version = 1;
    std::uint64_t base_version = 0;
    std::int64_t updated_at_ms = 0;
    std::optional<std::int64_t> deleted_at_ms;
    std::uint32_t key_version = 1;
    crypto::EncryptedBlob payload;
};

struct PullResponse {
    std::string next_cursor;
    std::vector<SyncRecord> records;
};

struct PushResult {
    std::vector<std::string> accepted_ids;
    std::vector<std::string> conflict_ids;
};

/// Abstract transport boundary for future Go cloud sync (M4) and offline bundles (M0-M3).
class ISyncTransport {
public:
    virtual ~ISyncTransport() = default;

    [[nodiscard]] virtual Result<PullResponse> pull(const std::string& cursor) = 0;
    [[nodiscard]] virtual Result<PushResult> push(const std::vector<SyncRecord>& dirty_records) = 0;
};

}  // namespace krysh::sync
