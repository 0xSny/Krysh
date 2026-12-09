#include "krysh/ssh/known_hosts_verifier.hpp"

#include <array>
#include <openssl/evp.h>
#include <openssl/sha.h>

namespace krysh::ssh {

std::string encode_base64_raw(std::span<const std::uint8_t> bytes) {
    if (bytes.empty()) {
        return {};
    }
    const int out_cap = 4 * static_cast<int>((bytes.size() + 2) / 3) + 1;
    std::string out(static_cast<std::size_t>(out_cap), '\0');
    const int written = EVP_EncodeBlock(reinterpret_cast<unsigned char*>(out.data()),
                                        bytes.data(), static_cast<int>(bytes.size()));
    if (written < 0) {
        return {};
    }
    out.resize(static_cast<std::size_t>(written));
    return out;
}

std::string compute_sha256_fingerprint(std::span<const std::uint8_t> hostkey_blob) {
    std::array<std::uint8_t, SHA256_DIGEST_LENGTH> digest{};
    SHA256(hostkey_blob.data(), hostkey_blob.size(), digest.data());

    std::string b64 = encode_base64_raw(digest);
    while (!b64.empty() && b64.back() == '=') {
        b64.pop_back();
    }
    return "SHA256:" + b64;
}

HostKeyVerifyResult verify_host_key(std::span<const model::KnownHostEntity> known_hosts,
                                    const HostKeyInfo& remote_key) {
    for (const auto& entry : known_hosts) {
        if (entry.host_pattern == remote_key.host && entry.port == remote_key.port &&
            entry.fingerprint_sha256 == remote_key.fingerprint_sha256 &&
            entry.public_key_base64 == remote_key.public_key_base64) {
            return HostKeyVerifyResult{
                .status = HostKeyStatus::Trusted,
                .expected_fingerprint_sha256 = entry.fingerprint_sha256,
            };
        }
    }

    for (const auto& entry : known_hosts) {
        if (entry.host_pattern == remote_key.host && entry.port == remote_key.port &&
            (entry.algorithm.empty() || entry.algorithm == remote_key.algorithm)) {
            return HostKeyVerifyResult{
                .status = HostKeyStatus::MismatchDanger,
                .expected_fingerprint_sha256 = entry.fingerprint_sha256,
            };
        }
    }

    return HostKeyVerifyResult{
        .status = HostKeyStatus::UnknownFirstTime,
        .expected_fingerprint_sha256 = std::nullopt,
    };
}

}  // namespace krysh::ssh
