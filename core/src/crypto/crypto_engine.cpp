#include "krysh/crypto/crypto_engine.hpp"

#include "krysh/core/uuid.hpp"

#include <algorithm>
#include <cctype>
#include <mutex>
#include <nlohmann/json.hpp>
#include <sodium.h>

namespace krysh::crypto {
namespace {

std::once_flag g_sodium_init_once;
int g_sodium_init_rc = -1;

constexpr char kBase32Alphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

std::string make_mk_wrap_aad(std::string_view vault_id, std::uint32_t key_version) {
    return "krysh:vdk-wrap:mk:v1:" + std::string(vault_id) + ":" + std::to_string(key_version);
}

std::string make_recovery_wrap_aad(std::string_view vault_id, std::uint32_t key_version) {
    return "krysh:vdk-wrap:recovery:v1:" + std::string(vault_id) + ":" +
           std::to_string(key_version);
}

std::string encode_base32_grouped(std::span<const std::uint8_t> bytes) {
    std::string raw;
    raw.reserve((bytes.size() * 8 + 4) / 5);
    std::uint32_t buffer = 0;
    int bits_left = 0;
    for (std::uint8_t b : bytes) {
        buffer = (buffer << 8) | b;
        bits_left += 8;
        while (bits_left >= 5) {
            const int index = static_cast<int>((buffer >> (bits_left - 5)) & 0x1FU);
            raw.push_back(kBase32Alphabet[index]);
            bits_left -= 5;
        }
    }
    if (bits_left > 0) {
        const int index = static_cast<int>((buffer << (5 - bits_left)) & 0x1FU);
        raw.push_back(kBase32Alphabet[index]);
    }

    std::string grouped;
    grouped.reserve(raw.size() + raw.size() / 4);
    for (std::size_t i = 0; i < raw.size(); ++i) {
        if (i > 0 && (i % 4) == 0) {
            grouped.push_back('-');
        }
        grouped.push_back(raw[i]);
    }
    return grouped;
}

Result<SecureBuffer> decode_base32_grouped(std::string_view text) {
    std::vector<std::uint8_t> out;
    out.reserve(kKeyBytes);

    std::uint32_t buffer = 0;
    int bits_left = 0;
    for (char ch : text) {
        if (ch == '-' || ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n') {
            continue;
        }
        const char upper = static_cast<char>(std::toupper(static_cast<unsigned char>(ch)));
        int val = -1;
        if (upper >= 'A' && upper <= 'Z') {
            val = upper - 'A';
        } else if (upper >= '2' && upper <= '7') {
            val = 26 + (upper - '2');
        } else {
            return std::unexpected(
                Error::make(ErrorCode::InvalidArgument, "Invalid character in recovery key"));
        }
        buffer = (buffer << 5) | static_cast<std::uint32_t>(val);
        bits_left += 5;
        if (bits_left >= 8) {
            out.push_back(static_cast<std::uint8_t>((buffer >> (bits_left - 8)) & 0xFFU));
            bits_left -= 8;
        }
    }

    if (out.size() != kKeyBytes) {
        sodium_memzero(out.data(), out.size());
        return std::unexpected(
            Error::make(ErrorCode::InvalidArgument, "Recovery key has invalid length"));
    }

    SecureBuffer result(std::span<const std::uint8_t>(out.data(), out.size()));
    sodium_memzero(out.data(), out.size());
    return result;
}

nlohmann::json blob_to_json(const EncryptedBlob& blob) {
    return nlohmann::json{
        {"nonce_b64", to_base64(blob.nonce)},
        {"ciphertext_b64", to_base64(blob.ciphertext)},
    };
}

Result<EncryptedBlob> blob_from_json(const nlohmann::json& j) {
    if (!j.is_object() || !j.contains("nonce_b64") || !j.contains("ciphertext_b64")) {
        return std::unexpected(
            Error::make(ErrorCode::SerializationError, "Missing nonce_b64 or ciphertext_b64"));
    }
    auto nonce_vec = from_base64(j.at("nonce_b64").get<std::string>());
    if (!nonce_vec) {
        return std::unexpected(nonce_vec.error());
    }
    if (nonce_vec->size() != kXChaChaNonceBytes) {
        return std::unexpected(
            Error::make(ErrorCode::StorageCorrupted, "Invalid AEAD nonce length"));
    }
    auto ct_vec = from_base64(j.at("ciphertext_b64").get<std::string>());
    if (!ct_vec) {
        return std::unexpected(ct_vec.error());
    }

    EncryptedBlob blob;
    std::copy(nonce_vec->begin(), nonce_vec->end(), blob.nonce.begin());
    blob.ciphertext = std::move(*ct_vec);
    return blob;
}

Result<KdfParams> parse_kdf_params(const nlohmann::json& kdf) {
    if (!kdf.is_object()) {
        return std::unexpected(
            Error::make(ErrorCode::SerializationError, "kdf must be a JSON object"));
    }
    if (kdf.at("algorithm").get<std::string>() != "argon2id13") {
        return std::unexpected(
            Error::make(ErrorCode::UnsupportedSchemaVersion, "Unsupported KDF algorithm"));
    }
    KdfParams params;
    params.opslimit = kdf.at("opslimit").get<std::uint64_t>();
    params.memlimit = kdf.at("memlimit").get<std::size_t>();
    constexpr std::uint64_t kMaxOpsLimit = 10;
    constexpr std::size_t kMaxMemLimit = 512ULL * 1024ULL * 1024ULL;
    if (params.opslimit < crypto_pwhash_OPSLIMIT_MIN ||
        params.opslimit > kMaxOpsLimit ||
        params.memlimit < crypto_pwhash_MEMLIMIT_MIN ||
        params.memlimit > kMaxMemLimit) {
        return std::unexpected(Error::make(ErrorCode::StorageCorrupted,
                                           "Vault header KDF parameters out of safe bounds"));
    }
    return params;
}

}  // namespace

Result<void> initialize_crypto() {
    std::call_once(g_sodium_init_once, []() { g_sodium_init_rc = sodium_init(); });
    if (g_sodium_init_rc < 0) {
        return std::unexpected(
            Error::make(ErrorCode::CryptoInitFailed, "Failed to initialize libsodium"));
    }
    return {};
}

KdfParams KdfParams::moderate() {
    return KdfParams{
        .opslimit = crypto_pwhash_OPSLIMIT_MODERATE,
        .memlimit = crypto_pwhash_MEMLIMIT_MODERATE,
    };
}

KdfParams KdfParams::interactive() {
    return KdfParams{
        .opslimit = crypto_pwhash_OPSLIMIT_INTERACTIVE,
        .memlimit = crypto_pwhash_MEMLIMIT_INTERACTIVE,
    };
}

KdfParams KdfParams::testing() {
    return KdfParams{
        .opslimit = crypto_pwhash_OPSLIMIT_MIN,
        .memlimit = crypto_pwhash_MEMLIMIT_MIN,
    };
}

std::string to_base64(std::span<const std::uint8_t> bytes) {
    if (bytes.empty()) {
        return {};
    }
    const std::size_t max_len =
        sodium_base64_encoded_len(bytes.size(), sodium_base64_VARIANT_ORIGINAL);
    std::string out(max_len, '\0');
    sodium_bin2base64(out.data(), out.size(), bytes.data(), bytes.size(),
                      sodium_base64_VARIANT_ORIGINAL);
    const std::size_t nul_pos = out.find('\0');
    if (nul_pos != std::string::npos) {
        out.resize(nul_pos);
    }
    return out;
}

Result<std::vector<std::uint8_t>> from_base64(std::string_view b64) {
    if (b64.empty()) {
        return std::vector<std::uint8_t>{};
    }
    std::vector<std::uint8_t> out(b64.size(), 0);
    std::size_t bin_len = 0;
    if (sodium_base642bin(out.data(), out.size(), b64.data(), b64.size(), nullptr, &bin_len,
                          nullptr, sodium_base64_VARIANT_ORIGINAL) != 0) {
        return std::unexpected(Error::make(ErrorCode::SerializationError, "Invalid Base64 data"));
    }
    out.resize(bin_len);
    return out;
}

std::string to_hex(std::span<const std::uint8_t> bytes) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(bytes.size() * 2);
    for (std::uint8_t b : bytes) {
        out.push_back(kHex[(b >> 4) & 0x0FU]);
        out.push_back(kHex[b & 0x0FU]);
    }
    return out;
}

Result<std::string> serialize_vault_header(const VaultHeader& header) {
    try {
        nlohmann::json j{
            {"header_version", header.header_version},
            {"vault_id", header.vault_id},
            {"key_version", header.key_version},
            {"salt_b64", to_base64(header.salt)},
            {"kdf",
             {
                 {"algorithm", "argon2id13"},
                 {"opslimit", header.kdf_params.opslimit},
                 {"memlimit", header.kdf_params.memlimit},
             }},
            {"wrapped_vdk_mk", blob_to_json(header.wrapped_vdk_mk)},
            {"wrapped_vdk_recovery", blob_to_json(header.wrapped_vdk_recovery)},
        };
        return j.dump(2);
    } catch (const std::exception& ex) {
        return std::unexpected(Error::make(ErrorCode::SerializationError, ex.what()));
    }
}

Result<VaultHeader> deserialize_vault_header(std::string_view json_text) {
    try {
        const nlohmann::json j = nlohmann::json::parse(json_text);
        if (!j.is_object()) {
            return std::unexpected(
                Error::make(ErrorCode::SerializationError, "Vault header must be JSON object"));
        }
        const auto header_version = j.at("header_version").get<std::uint32_t>();
        if (header_version != 1) {
            return std::unexpected(Error::make(ErrorCode::UnsupportedSchemaVersion,
                                               "Unsupported vault header_version"));
        }

        VaultHeader header;
        header.header_version = header_version;
        header.vault_id = j.at("vault_id").get<std::string>();
        if (!is_valid_uuid(header.vault_id)) {
            return std::unexpected(
                Error::make(ErrorCode::StorageCorrupted, "Invalid vault_id UUID in header"));
        }
        header.key_version = j.at("key_version").get<std::uint32_t>();

        auto salt_vec = from_base64(j.at("salt_b64").get<std::string>());
        if (!salt_vec) {
            return std::unexpected(salt_vec.error());
        }
        if (salt_vec->size() != kSaltBytes) {
            return std::unexpected(
                Error::make(ErrorCode::StorageCorrupted, "Invalid salt length in header"));
        }
        std::copy(salt_vec->begin(), salt_vec->end(), header.salt.begin());

        auto kdf_res = parse_kdf_params(j.at("kdf"));
        if (!kdf_res) {
            return std::unexpected(kdf_res.error());
        }
        header.kdf_params = *kdf_res;

        auto mk_blob = blob_from_json(j.at("wrapped_vdk_mk"));
        if (!mk_blob) {
            return std::unexpected(mk_blob.error());
        }
        header.wrapped_vdk_mk = std::move(*mk_blob);

        auto rec_blob = blob_from_json(j.at("wrapped_vdk_recovery"));
        if (!rec_blob) {
            return std::unexpected(rec_blob.error());
        }
        header.wrapped_vdk_recovery = std::move(*rec_blob);

        return header;
    } catch (const std::exception& ex) {
        return std::unexpected(Error::make(ErrorCode::SerializationError, ex.what()));
    }
}

Result<PreloginParams> deserialize_prelogin_params(std::string_view json_text) {
    try {
        const nlohmann::json j = nlohmann::json::parse(json_text);
        if (!j.is_object()) {
            return std::unexpected(
                Error::make(ErrorCode::SerializationError, "Prelogin payload must be JSON object"));
        }
        PreloginParams params;
        params.vault_id = j.at("vault_id").get<std::string>();
        if (!is_valid_uuid(params.vault_id)) {
            return std::unexpected(
                Error::make(ErrorCode::StorageCorrupted, "Invalid vault_id UUID in prelogin"));
        }
        auto salt_vec = from_base64(j.at("salt_b64").get<std::string>());
        if (!salt_vec) {
            return std::unexpected(salt_vec.error());
        }
        if (salt_vec->size() != kSaltBytes) {
            return std::unexpected(
                Error::make(ErrorCode::StorageCorrupted, "Invalid salt length in prelogin"));
        }
        std::copy(salt_vec->begin(), salt_vec->end(), params.salt.begin());

        auto kdf_res = parse_kdf_params(j.at("kdf"));
        if (!kdf_res) {
            return std::unexpected(kdf_res.error());
        }
        // Prelogin parameters come from the (untrusted) sync server and the resulting auth hash
        // is sent back to it. Accepting weak Argon2id costs would let a malicious server make
        // the auth hash cheap to brute-force offline and recover the master password, so enforce
        // the same floor clients use when creating vaults.
        if (kdf_res->opslimit < crypto_pwhash_OPSLIMIT_INTERACTIVE ||
            kdf_res->memlimit < crypto_pwhash_MEMLIMIT_INTERACTIVE) {
            return std::unexpected(Error::make(
                ErrorCode::StorageCorrupted,
                "Server-supplied KDF parameters are below the minimum security floor"));
        }
        params.kdf_params = *kdf_res;
        return params;
    } catch (const std::exception& ex) {
        return std::unexpected(Error::make(ErrorCode::SerializationError, ex.what()));
    }
}

Result<SecureBuffer> derive_master_key(std::string_view password,
                                       std::span<const std::uint8_t, kSaltBytes> salt,
                                       const KdfParams& params) {
    if (auto init_res = initialize_crypto(); !init_res) {
        return std::unexpected(init_res.error());
    }
    if (password.empty()) {
        return std::unexpected(
            Error::make(ErrorCode::InvalidArgument, "Master password must not be empty"));
    }

    SecureBuffer mk(kKeyBytes);
    const int rc = crypto_pwhash(mk.data(), mk.size(), password.data(), password.size(),
                                 salt.data(), static_cast<unsigned long long>(params.opslimit),
                                 params.memlimit, crypto_pwhash_ALG_ARGON2ID13);
    if (rc != 0) {
        return std::unexpected(
            Error::make(ErrorCode::CryptoKdfFailed, "Argon2id key derivation failed"));
    }
    return mk;
}

Result<SecureBuffer> derive_subkey(std::span<const std::uint8_t> root_key,
                                   std::string_view domain_tag) {
    if (auto init_res = initialize_crypto(); !init_res) {
        return std::unexpected(init_res.error());
    }
    if (root_key.size() != kKeyBytes) {
        return std::unexpected(
            Error::make(ErrorCode::InvalidArgument, "Root key must be 32 bytes"));
    }

    SecureBuffer subkey(kKeyBytes);
    const int rc = crypto_generichash(
        subkey.data(), subkey.size(), reinterpret_cast<const unsigned char*>(domain_tag.data()),
        domain_tag.size(), root_key.data(), root_key.size());
    if (rc != 0) {
        return std::unexpected(
            Error::make(ErrorCode::CryptoKdfFailed, "Subkey derivation failed"));
    }
    return subkey;
}

Result<EncryptedBlob> aead_encrypt(std::span<const std::uint8_t> key,
                                   std::span<const std::uint8_t> plaintext,
                                   std::string_view aad) {
    if (auto init_res = initialize_crypto(); !init_res) {
        return std::unexpected(init_res.error());
    }
    if (key.size() != crypto_aead_xchacha20poly1305_ietf_KEYBYTES) {
        return std::unexpected(
            Error::make(ErrorCode::InvalidArgument, "AEAD key must be 32 bytes"));
    }

    EncryptedBlob blob;
    randombytes_buf(blob.nonce.data(), blob.nonce.size());
    blob.ciphertext.resize(plaintext.size() + crypto_aead_xchacha20poly1305_ietf_ABYTES);

    unsigned long long ct_len = 0;
    const int rc = crypto_aead_xchacha20poly1305_ietf_encrypt(
        blob.ciphertext.data(), &ct_len, plaintext.data(), plaintext.size(),
        reinterpret_cast<const unsigned char*>(aad.data()), aad.size(), nullptr, blob.nonce.data(),
        key.data());
    if (rc != 0) {
        return std::unexpected(Error::make(ErrorCode::CryptoAuthFailed, "AEAD encryption failed"));
    }
    blob.ciphertext.resize(static_cast<std::size_t>(ct_len));
    return blob;
}

Result<SecureBuffer> aead_decrypt(std::span<const std::uint8_t> key,
                                  const EncryptedBlob& blob,
                                  std::string_view aad) {
    if (auto init_res = initialize_crypto(); !init_res) {
        return std::unexpected(init_res.error());
    }
    if (key.size() != crypto_aead_xchacha20poly1305_ietf_KEYBYTES) {
        return std::unexpected(
            Error::make(ErrorCode::InvalidArgument, "AEAD key must be 32 bytes"));
    }
    if (blob.ciphertext.size() < crypto_aead_xchacha20poly1305_ietf_ABYTES) {
        return std::unexpected(
            Error::make(ErrorCode::CryptoAuthFailed, "Ciphertext shorter than auth tag"));
    }

    SecureBuffer plaintext(blob.ciphertext.size() - crypto_aead_xchacha20poly1305_ietf_ABYTES);
    unsigned long long pt_len = 0;
    const int rc = crypto_aead_xchacha20poly1305_ietf_decrypt(
        plaintext.data(), &pt_len, nullptr, blob.ciphertext.data(), blob.ciphertext.size(),
        reinterpret_cast<const unsigned char*>(aad.data()), aad.size(), blob.nonce.data(),
        key.data());
    if (rc != 0) {
        return std::unexpected(
            Error::make(ErrorCode::CryptoAuthFailed, "AEAD authentication failed"));
    }
    if (pt_len != plaintext.size()) {
        SecureBuffer trimmed(std::span<const std::uint8_t>(plaintext.data(), pt_len));
        return trimmed;
    }
    return plaintext;
}

Result<CreatedVaultKeys> create_vault_keys(std::string_view vault_id,
                                           std::string_view master_password,
                                           const KdfParams& params) {
    if (auto init_res = initialize_crypto(); !init_res) {
        return std::unexpected(init_res.error());
    }
    if (!is_valid_uuid(vault_id)) {
        return std::unexpected(
            Error::make(ErrorCode::InvalidArgument, "vault_id must be a valid UUID"));
    }

    VaultHeader header;
    header.header_version = 1;
    header.vault_id = std::string(vault_id);
    header.key_version = 1;
    header.kdf_params = params;
    randombytes_buf(header.salt.data(), header.salt.size());

    auto mk = derive_master_key(master_password, header.salt, params);
    if (!mk) {
        return std::unexpected(mk.error());
    }

    SecureBuffer vdk(kKeyBytes);
    randombytes_buf(vdk.data(), vdk.size());

    SecureBuffer recovery_raw(kKeyBytes);
    randombytes_buf(recovery_raw.data(), recovery_raw.size());

    auto wrapped_mk =
        aead_encrypt(mk->span(), vdk.span(), make_mk_wrap_aad(header.vault_id, header.key_version));
    if (!wrapped_mk) {
        return std::unexpected(wrapped_mk.error());
    }
    header.wrapped_vdk_mk = std::move(*wrapped_mk);

    auto wrapped_recovery = aead_encrypt(
        recovery_raw.span(), vdk.span(),
        make_recovery_wrap_aad(header.vault_id, header.key_version));
    if (!wrapped_recovery) {
        return std::unexpected(wrapped_recovery.error());
    }
    header.wrapped_vdk_recovery = std::move(*wrapped_recovery);

    auto auth_hash = derive_sync_auth_hash_from_mk(mk->span(), header.vault_id);
    if (!auth_hash) {
        return std::unexpected(auth_hash.error());
    }

    CreatedVaultKeys out;
    out.header = std::move(header);
    out.vdk = std::move(vdk);
    out.recovery_key = encode_base32_grouped(recovery_raw.span());
    out.sync_auth_hash = std::move(*auth_hash);
    return out;
}

Result<UnlockPasswordResult> unlock_with_password_ext(const VaultHeader& header,
                                                      std::string_view master_password) {
    auto mk = derive_master_key(master_password, header.salt, header.kdf_params);
    if (!mk) {
        return std::unexpected(mk.error());
    }
    auto vdk = aead_decrypt(mk->span(), header.wrapped_vdk_mk,
                            make_mk_wrap_aad(header.vault_id, header.key_version));
    if (!vdk) {
        return std::unexpected(
            Error::make(ErrorCode::CryptoAuthFailed, "Incorrect master password or corrupted vault"));
    }
    auto auth_hash = derive_sync_auth_hash_from_mk(mk->span(), header.vault_id);
    if (!auth_hash) {
        return std::unexpected(auth_hash.error());
    }
    return UnlockPasswordResult{
        .vdk = std::move(*vdk),
        .sync_auth_hash = std::move(*auth_hash),
    };
}

Result<SecureBuffer> unlock_with_password(const VaultHeader& header,
                                          std::string_view master_password) {
    auto res = unlock_with_password_ext(header, master_password);
    if (!res) {
        return std::unexpected(res.error());
    }
    return std::move(res->vdk);
}

Result<SecureBuffer> unlock_with_recovery_key(const VaultHeader& header,
                                              std::string_view recovery_key) {
    auto rec_raw = decode_base32_grouped(recovery_key);
    if (!rec_raw) {
        return std::unexpected(rec_raw.error());
    }
    auto vdk = aead_decrypt(rec_raw->span(), header.wrapped_vdk_recovery,
                            make_recovery_wrap_aad(header.vault_id, header.key_version));
    if (!vdk) {
        return std::unexpected(
            Error::make(ErrorCode::CryptoAuthFailed, "Incorrect recovery key or corrupted vault"));
    }
    return vdk;
}

Result<ChangePasswordResult> change_master_password_ext(const VaultHeader& current_header,
                                                        std::span<const std::uint8_t> vdk,
                                                        std::string_view new_password,
                                                        const KdfParams& new_params) {
    if (vdk.size() != kKeyBytes) {
        return std::unexpected(Error::make(ErrorCode::InvalidArgument, "Invalid VDK size"));
    }
    VaultHeader updated = current_header;
    updated.kdf_params = new_params;
    randombytes_buf(updated.salt.data(), updated.salt.size());

    auto new_mk = derive_master_key(new_password, updated.salt, new_params);
    if (!new_mk) {
        return std::unexpected(new_mk.error());
    }
    auto wrapped = aead_encrypt(new_mk->span(), vdk,
                                make_mk_wrap_aad(updated.vault_id, updated.key_version));
    if (!wrapped) {
        return std::unexpected(wrapped.error());
    }
    updated.wrapped_vdk_mk = std::move(*wrapped);
    auto auth_hash = derive_sync_auth_hash_from_mk(new_mk->span(), updated.vault_id);
    if (!auth_hash) {
        return std::unexpected(auth_hash.error());
    }
    return ChangePasswordResult{
        .header = std::move(updated),
        .sync_auth_hash = std::move(*auth_hash),
    };
}

Result<VaultHeader> change_master_password(const VaultHeader& current_header,
                                           std::span<const std::uint8_t> vdk,
                                           std::string_view new_password,
                                           const KdfParams& new_params) {
    auto res = change_master_password_ext(current_header, vdk, new_password, new_params);
    if (!res) {
        return std::unexpected(res.error());
    }
    return std::move(res->header);
}

Result<std::string> derive_sync_auth_hash_from_mk(std::span<const std::uint8_t> master_key,
                                                  std::string_view vault_id) {
    const std::string tag = "krysh:sync-auth:v1:" + std::string(vault_id);
    auto sub = derive_subkey(master_key, tag);
    if (!sub) {
        return std::unexpected(sub.error());
    }
    return to_hex(sub->span());
}

Result<std::string> derive_sync_auth_hash(std::string_view master_password,
                                          const VaultHeader& header) {
    auto mk = derive_master_key(master_password, header.salt, header.kdf_params);
    if (!mk) {
        return std::unexpected(mk.error());
    }
    return derive_sync_auth_hash_from_mk(mk->span(), header.vault_id);
}

Result<std::string> derive_sync_auth_hash_from_prelogin(std::string_view master_password,
                                                        const PreloginParams& params) {
    auto mk = derive_master_key(master_password, params.salt, params.kdf_params);
    if (!mk) {
        return std::unexpected(mk.error());
    }
    return derive_sync_auth_hash_from_mk(mk->span(), params.vault_id);
}

}  // namespace krysh::crypto
