#pragma once

#include "krysh/core/error.hpp"
#include "krysh/core/secure_buffer.hpp"

#include <array>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace krysh::crypto {

inline constexpr std::size_t kKeyBytes = 32;
inline constexpr std::size_t kSaltBytes = 16;
inline constexpr std::size_t kXChaChaNonceBytes = 24;

/// Thread-safe, idempotent libsodium initialization.
[[nodiscard]] Result<void> initialize_crypto();

struct KdfParams {
    std::uint64_t opslimit = 3;
    std::size_t memlimit = 256ULL * 1024ULL * 1024ULL;

    [[nodiscard]] static KdfParams moderate();
    [[nodiscard]] static KdfParams interactive();
    /// Low-cost parameters strictly for unit tests. Never use in production.
    [[nodiscard]] static KdfParams testing();
};

struct EncryptedBlob {
    std::array<std::uint8_t, kXChaChaNonceBytes> nonce{};
    std::vector<std::uint8_t> ciphertext;
};

struct VaultHeader {
    std::uint32_t header_version = 1;
    std::string vault_id;
    std::uint32_t key_version = 1;
    std::array<std::uint8_t, kSaltBytes> salt{};
    KdfParams kdf_params = KdfParams::moderate();
    EncryptedBlob wrapped_vdk_mk;
    EncryptedBlob wrapped_vdk_recovery;
};

struct PreloginParams {
    std::string vault_id;
    std::array<std::uint8_t, kSaltBytes> salt{};
    KdfParams kdf_params = KdfParams::interactive();
};

struct CreatedVaultKeys {
    VaultHeader header;
    SecureBuffer vdk;
    std::string recovery_key;
    std::string sync_auth_hash;
};

struct UnlockPasswordResult {
    SecureBuffer vdk;
    std::string sync_auth_hash;
};

struct ChangePasswordResult {
    VaultHeader header;
    std::string sync_auth_hash;
};

[[nodiscard]] std::string to_base64(std::span<const std::uint8_t> bytes);
[[nodiscard]] Result<std::vector<std::uint8_t>> from_base64(std::string_view b64);
[[nodiscard]] std::string to_hex(std::span<const std::uint8_t> bytes);

[[nodiscard]] Result<std::string> serialize_vault_header(const VaultHeader& header);
[[nodiscard]] Result<VaultHeader> deserialize_vault_header(std::string_view json_text);
[[nodiscard]] Result<PreloginParams> deserialize_prelogin_params(std::string_view json_text);

[[nodiscard]] Result<SecureBuffer> derive_master_key(std::string_view password,
                                                     std::span<const std::uint8_t, kSaltBytes> salt,
                                                     const KdfParams& params);

/// Domain-separated 32-byte subkey derivation using keyed BLAKE2b-256.
[[nodiscard]] Result<SecureBuffer> derive_subkey(std::span<const std::uint8_t> root_key,
                                                 std::string_view domain_tag);

[[nodiscard]] Result<EncryptedBlob> aead_encrypt(std::span<const std::uint8_t> key,
                                                 std::span<const std::uint8_t> plaintext,
                                                 std::string_view aad);

[[nodiscard]] Result<SecureBuffer> aead_decrypt(std::span<const std::uint8_t> key,
                                                const EncryptedBlob& blob,
                                                std::string_view aad);

[[nodiscard]] Result<CreatedVaultKeys> create_vault_keys(std::string_view vault_id,
                                                         std::string_view master_password,
                                                         const KdfParams& params);

[[nodiscard]] Result<SecureBuffer> unlock_with_password(const VaultHeader& header,
                                                        std::string_view master_password);

[[nodiscard]] Result<UnlockPasswordResult> unlock_with_password_ext(
    const VaultHeader& header,
    std::string_view master_password);

[[nodiscard]] Result<SecureBuffer> unlock_with_recovery_key(const VaultHeader& header,
                                                            std::string_view recovery_key);

[[nodiscard]] Result<VaultHeader> change_master_password(const VaultHeader& current_header,
                                                         std::span<const std::uint8_t> vdk,
                                                         std::string_view new_password,
                                                         const KdfParams& new_params);

[[nodiscard]] Result<ChangePasswordResult> change_master_password_ext(
    const VaultHeader& current_header,
    std::span<const std::uint8_t> vdk,
    std::string_view new_password,
    const KdfParams& new_params);

/// Derives a 64-char hex zero-knowledge sync auth hash from the Master Key.
[[nodiscard]] Result<std::string> derive_sync_auth_hash_from_mk(
    std::span<const std::uint8_t> master_key,
    std::string_view vault_id);

/// Derives the zero-knowledge sync auth hash from master_password + VaultHeader.
[[nodiscard]] Result<std::string> derive_sync_auth_hash(
    std::string_view master_password,
    const VaultHeader& header);

/// Derives the zero-knowledge sync auth hash from master_password + PreloginParams.
[[nodiscard]] Result<std::string> derive_sync_auth_hash_from_prelogin(
    std::string_view master_password,
    const PreloginParams& params);

}  // namespace krysh::crypto
