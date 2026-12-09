#pragma once

#include "krysh/core/error.hpp"
#include "krysh/storage/vault_store.hpp"

#include <string>
#include <string_view>

namespace krysh::sync {

inline constexpr std::uint32_t kOfflineBundleVersion = 1;

/// Exports all encrypted sync records (including tombstones) and vault header into
/// a zero-knowledge `.kryshvault` JSON bundle.
[[nodiscard]] Result<std::string> export_offline_bundle(const storage::VaultStore& store);

/// Verifies vault_id and AEAD integrity of every record in the bundle against the
/// open VaultStore's VDK, then merges records according to version & conflict rules.
[[nodiscard]] Result<storage::ImportStats> import_offline_bundle(
    storage::VaultStore& store,
    std::string_view bundle_json);

}  // namespace krysh::sync
