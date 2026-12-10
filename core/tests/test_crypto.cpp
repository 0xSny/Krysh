#include <catch2/catch_test_macros.hpp>

#include "krysh/core/uuid.hpp"
#include "krysh/crypto/crypto_engine.hpp"

#include <algorithm>
#include <cctype>
#include <string>

TEST_CASE("AEAD encrypt/decrypt and tamper rejection", "[crypto]") {
    REQUIRE(krysh::crypto::initialize_crypto().has_value());

    krysh::SecureBuffer key(krysh::crypto::kKeyBytes);
    for (std::size_t i = 0; i < key.size(); ++i) {
        key.data()[i] = static_cast<std::uint8_t>(i + 1);
    }

    const std::string msg = "ssh-ed25519 private key secret payload";
    const std::string aad = "krysh:entity:v1:test:host:1";
    const auto pt = std::span<const std::uint8_t>(
        reinterpret_cast<const std::uint8_t*>(msg.data()), msg.size());

    auto blob = krysh::crypto::aead_encrypt(key.span(), pt, aad);
    REQUIRE(blob.has_value());

    auto decrypted = krysh::crypto::aead_decrypt(key.span(), *blob, aad);
    REQUIRE(decrypted.has_value());
    REQUIRE(std::string(reinterpret_cast<const char*>(decrypted->data()), decrypted->size()) == msg);

    // Wrong AAD must fail
    auto bad_aad = krysh::crypto::aead_decrypt(key.span(), *blob, "krysh:entity:v1:test:host:2");
    REQUIRE_FALSE(bad_aad.has_value());
    REQUIRE(bad_aad.error().code == krysh::ErrorCode::CryptoAuthFailed);

    // Tampered ciphertext must fail
    auto tampered = *blob;
    tampered.ciphertext[0] ^= 0xFFU;
    auto bad_ct = krysh::crypto::aead_decrypt(key.span(), tampered, aad);
    REQUIRE_FALSE(bad_ct.has_value());
    REQUIRE(bad_ct.error().code == krysh::ErrorCode::CryptoAuthFailed);

    // Tampered nonce must fail
    auto tampered_nonce = *blob;
    tampered_nonce.nonce[0] ^= 0x01U;
    auto bad_nonce = krysh::crypto::aead_decrypt(key.span(), tampered_nonce, aad);
    REQUIRE_FALSE(bad_nonce.has_value());
}

TEST_CASE("Vault key lifecycle: password unlock, recovery unlock, and password rotation", "[crypto]") {
    const std::string vault_id = krysh::generate_uuid_v7();
    auto created = krysh::crypto::create_vault_keys(vault_id, "StrongPass!123",
                                                    krysh::crypto::KdfParams::testing());
    REQUIRE(created.has_value());

    // Header JSON round-trip
    auto header_json = krysh::crypto::serialize_vault_header(created->header);
    REQUIRE(header_json.has_value());
    auto parsed_header = krysh::crypto::deserialize_vault_header(*header_json);
    REQUIRE(parsed_header.has_value());

    // Unlock with correct password
    auto vdk_pw = krysh::crypto::unlock_with_password(*parsed_header, "StrongPass!123");
    REQUIRE(vdk_pw.has_value());
    REQUIRE(krysh::constant_time_equals(vdk_pw->span(), created->vdk.span()));

    // Wrong password rejected
    auto vdk_bad = krysh::crypto::unlock_with_password(*parsed_header, "WrongPass");
    REQUIRE_FALSE(vdk_bad.has_value());
    REQUIRE(vdk_bad.error().code == krysh::ErrorCode::CryptoAuthFailed);

    // Recovery key unlock (case-insensitive, with or without dashes)
    std::string recovery_lower = created->recovery_key;
    std::transform(recovery_lower.begin(), recovery_lower.end(), recovery_lower.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    auto vdk_rec = krysh::crypto::unlock_with_recovery_key(*parsed_header, recovery_lower);
    REQUIRE(vdk_rec.has_value());
    REQUIRE(krysh::constant_time_equals(vdk_rec->span(), created->vdk.span()));

    // Rotate master password while preserving the same VDK
    auto rotated = krysh::crypto::change_master_password(
        *parsed_header, created->vdk.span(), "NewMasterPass!456",
        krysh::crypto::KdfParams::testing());
    REQUIRE(rotated.has_value());

    REQUIRE_FALSE(krysh::crypto::unlock_with_password(*rotated, "StrongPass!123").has_value());
    auto vdk_new = krysh::crypto::unlock_with_password(*rotated, "NewMasterPass!456");
    REQUIRE(vdk_new.has_value());
    REQUIRE(krysh::constant_time_equals(vdk_new->span(), created->vdk.span()));

    // Recovery key still works after password change
    auto vdk_rec_after = krysh::crypto::unlock_with_recovery_key(*rotated, created->recovery_key);
    REQUIRE(vdk_rec_after.has_value());
    REQUIRE(krysh::constant_time_equals(vdk_rec_after->span(), created->vdk.span()));
}

TEST_CASE("deserialize_vault_header rejects out-of-bounds KDF parameters", "[crypto]") {
    const std::string vault_id = krysh::generate_uuid_v7();
    auto created = krysh::crypto::create_vault_keys(vault_id, "Pass!1234",
                                                    krysh::crypto::KdfParams::testing());
    REQUIRE(created.has_value());
    created->header.kdf_params.memlimit = 1024ULL * 1024ULL * 1024ULL;  // 1 GiB > 512 MiB cap
    auto bad_json = krysh::crypto::serialize_vault_header(created->header);
    REQUIRE(bad_json.has_value());

    auto parsed_bad = krysh::crypto::deserialize_vault_header(*bad_json);
    REQUIRE_FALSE(parsed_bad.has_value());
    REQUIRE(parsed_bad.error().code == krysh::ErrorCode::StorageCorrupted);

    created->header.kdf_params.memlimit = krysh::crypto::KdfParams::testing().memlimit;
    created->header.kdf_params.opslimit = 100;  // > 10 cap
    auto bad_ops_json = krysh::crypto::serialize_vault_header(created->header);
    REQUIRE(bad_ops_json.has_value());
    REQUIRE_FALSE(krysh::crypto::deserialize_vault_header(*bad_ops_json).has_value());
}

TEST_CASE("deserialize_prelogin_params derives identical sync auth hash as full header", "[crypto]") {
    const std::string vault_id = krysh::generate_uuid_v7();
    auto created = krysh::crypto::create_vault_keys(vault_id, "PreloginPass!1",
                                                    krysh::crypto::KdfParams::interactive());
    REQUIRE(created.has_value());

    const std::string prelogin_json =
        "{\"vault_id\":\"" + vault_id +
        "\",\"salt_b64\":\"" + krysh::crypto::to_base64(created->header.salt) +
        "\",\"kdf\":{\"algorithm\":\"argon2id13\",\"opslimit\":" +
        std::to_string(created->header.kdf_params.opslimit) +
        ",\"memlimit\":" + std::to_string(created->header.kdf_params.memlimit) + "}}";

    auto params = krysh::crypto::deserialize_prelogin_params(prelogin_json);
    REQUIRE(params.has_value());
    auto derived = krysh::crypto::derive_sync_auth_hash_from_prelogin("PreloginPass!1", *params);
    REQUIRE(derived.has_value());
    REQUIRE(*derived == created->sync_auth_hash);

    // Reject invalid UUID and out-of-bounds KDF
    REQUIRE_FALSE(krysh::crypto::deserialize_prelogin_params(
                      R"({"vault_id":"not-a-uuid","salt_b64":"AQIDBAUGBwgJCgsMDQ4PEA==","kdf":{"algorithm":"argon2id13","opslimit":2,"memlimit":67108864}})")
                      .has_value());
    REQUIRE_FALSE(krysh::crypto::deserialize_prelogin_params(
                      "{\"vault_id\":\"" + vault_id +
                      "\",\"salt_b64\":\"AQIDBAUGBwgJCgsMDQ4PEA==\",\"kdf\":{\"algorithm\":\"argon2id13\",\"opslimit\":99,\"memlimit\":67108864}}")
                      .has_value());

    // Reject KDF downgrade from a malicious server (weak params would make the auth hash
    // that is sent back cheap to brute-force offline).
    const auto weak = krysh::crypto::KdfParams::testing();
    for (const auto& [ops, mem] :
         {std::pair<std::uint64_t, std::size_t>{weak.opslimit, weak.memlimit},
          std::pair<std::uint64_t, std::size_t>{2, weak.memlimit},
          std::pair<std::uint64_t, std::size_t>{1, 67108864}}) {
        const std::string weak_json =
            "{\"vault_id\":\"" + vault_id +
            "\",\"salt_b64\":\"AQIDBAUGBwgJCgsMDQ4PEA==\",\"kdf\":{\"algorithm\":\"argon2id13\","
            "\"opslimit\":" + std::to_string(ops) + ",\"memlimit\":" + std::to_string(mem) + "}}";
        auto weak_res = krysh::crypto::deserialize_prelogin_params(weak_json);
        REQUIRE_FALSE(weak_res.has_value());
        REQUIRE(weak_res.error().code == krysh::ErrorCode::StorageCorrupted);
    }
}
