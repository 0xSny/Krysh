#pragma once

#include "krysh/model/entities.hpp"
#include "krysh/ssh/ssh_types.hpp"

#include <span>
#include <string>

namespace krysh::ssh {

/// Computes OpenSSH-compatible "SHA256:<unpadded-base64>" fingerprint from raw host key blob.
[[nodiscard]] std::string compute_sha256_fingerprint(std::span<const std::uint8_t> hostkey_blob);

/// Encodes raw bytes to standard Base64.
[[nodiscard]] std::string encode_base64_raw(std::span<const std::uint8_t> bytes);

/// Verifies a remote server host key against stored KnownHost records.
[[nodiscard]] HostKeyVerifyResult verify_host_key(
    std::span<const model::KnownHostEntity> known_hosts,
    const HostKeyInfo& remote_key);

}  // namespace krysh::ssh
