#pragma once

#include "krysh/core/error.hpp"
#include "krysh/model/entities.hpp"

#include <string>
#include <string_view>

namespace krysh::ssh {

struct ParsedPublicKey {
    std::string key_type;
    std::string key_base64;
    std::string authorized_key_line;
    std::string fingerprint_sha256;
};

/// Validates and normalizes an OpenSSH single-line public key (e.g. "ssh-ed25519 AAAA... comment").
/// Rejects multi-line strings, control characters, unknown algorithms, or malformed blobs.
[[nodiscard]] Result<ParsedPublicKey> validate_openssh_public_key(
    std::string_view pub_line,
    std::string_view fallback_comment = {});

/// Derives the OpenSSH public key and SHA256 fingerprint from an OpenSSH or PEM private key.
/// Supports:
/// - "-----BEGIN OPENSSH PRIVATE KEY-----" (even when passphrase-encrypted, as the pubkey section is unencrypted)
/// - OpenSSL PKCS#8 / legacy PEM ("PRIVATE KEY", "ENCRYPTED PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY")
[[nodiscard]] Result<ParsedPublicKey> derive_openssh_public_key(
    std::string_view private_key_pem,
    std::string_view passphrase = {},
    std::string_view comment = {});

struct GeneratedKeypair {
    std::string private_key_pem;
    std::string public_key_openssh;
    std::string fingerprint_sha256;
};

/// Generates a new SSH keypair (PKCS#8 PEM private key, optional AES-256-CBC passphrase,
/// and derived OpenSSH single-line public key + SHA256 fingerprint).
[[nodiscard]] Result<GeneratedKeypair> generate_ssh_keypair(
    model::SshKeyType key_type,
    std::string_view passphrase = {},
    std::string_view comment = {},
    int rsa_bits = 4096);

}  // namespace krysh::ssh
