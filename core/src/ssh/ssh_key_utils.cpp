#include "krysh/ssh/ssh_key_utils.hpp"

#include "krysh/ssh/known_hosts_verifier.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <cstdint>
#include <cstring>
#include <memory>
#include <openssl/bio.h>
#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <sodium.h>
#include <span>
#include <vector>

namespace krysh::ssh {
namespace {

bool is_allowed_openssh_type(std::string_view t) {
    return t == "ssh-ed25519" ||
           t == "ssh-rsa" ||
           t == "ecdsa-sha2-nistp256" ||
           t == "ecdsa-sha2-nistp384" ||
           t == "ecdsa-sha2-nistp521" ||
           t == "sk-ssh-ed25519@openssh.com" ||
           t == "sk-ecdsa-sha2-nistp256@openssh.com";
}

std::string sanitize_comment(std::string_view comment) {
    std::string out;
    out.reserve(comment.size());
    for (unsigned char ch : comment) {
        if (ch < 0x20 || ch == 0x7F || ch == '\'' || ch == '"') {
            continue;
        }
        out.push_back(static_cast<char>(ch));
    }
    while (!out.empty() && std::isspace(static_cast<unsigned char>(out.front()))) {
        out.erase(out.begin());
    }
    while (!out.empty() && std::isspace(static_cast<unsigned char>(out.back()))) {
        out.pop_back();
    }
    return out;
}

bool read_u32_be(std::span<const std::uint8_t> data, std::size_t& offset, std::uint32_t& out) {
    if (offset + 4 > data.size()) {
        return false;
    }
    out = (static_cast<std::uint32_t>(data[offset]) << 24) |
          (static_cast<std::uint32_t>(data[offset + 1]) << 16) |
          (static_cast<std::uint32_t>(data[offset + 2]) << 8) |
          static_cast<std::uint32_t>(data[offset + 3]);
    offset += 4;
    return true;
}

bool read_ssh_string(std::span<const std::uint8_t> data,
                     std::size_t& offset,
                     std::span<const std::uint8_t>& out) {
    std::uint32_t len = 0;
    if (!read_u32_be(data, offset, len)) {
        return false;
    }
    if (len > data.size() - offset) {
        return false;
    }
    out = data.subspan(offset, len);
    offset += len;
    return true;
}

void append_u32_be(std::vector<std::uint8_t>& buf, std::uint32_t v) {
    buf.push_back(static_cast<std::uint8_t>((v >> 24) & 0xFF));
    buf.push_back(static_cast<std::uint8_t>((v >> 16) & 0xFF));
    buf.push_back(static_cast<std::uint8_t>((v >> 8) & 0xFF));
    buf.push_back(static_cast<std::uint8_t>(v & 0xFF));
}

void append_ssh_bytes(std::vector<std::uint8_t>& buf, std::span<const std::uint8_t> bytes) {
    append_u32_be(buf, static_cast<std::uint32_t>(bytes.size()));
    buf.insert(buf.end(), bytes.begin(), bytes.end());
}

void append_ssh_str(std::vector<std::uint8_t>& buf, std::string_view s) {
    append_ssh_bytes(buf, std::span<const std::uint8_t>(
                              reinterpret_cast<const std::uint8_t*>(s.data()), s.size()));
}

bool append_ssh_mpint(std::vector<std::uint8_t>& buf, const BIGNUM* bn) {
    if (!bn) {
        return false;
    }
    if (BN_is_zero(bn)) {
        append_u32_be(buf, 0);
        return true;
    }
    const int nbytes = BN_num_bytes(bn);
    if (nbytes <= 0) {
        return false;
    }
    std::vector<std::uint8_t> tmp(static_cast<std::size_t>(nbytes));
    if (BN_bn2bin(bn, tmp.data()) != nbytes) {
        return false;
    }
    const bool needs_zero = (tmp[0] & 0x80U) != 0;
    append_u32_be(buf, static_cast<std::uint32_t>(tmp.size() + (needs_zero ? 1U : 0U)));
    if (needs_zero) {
        buf.push_back(0x00);
    }
    buf.insert(buf.end(), tmp.begin(), tmp.end());
    return true;
}

Result<std::vector<std::uint8_t>> decode_base64_raw(std::string_view b64, const char* ignore_chars) {
    if (b64.empty()) {
        return std::unexpected(Error::make(ErrorCode::InvalidArgument, "Empty base64 input"));
    }
    std::vector<std::uint8_t> out(b64.size(), 0);
    std::size_t bin_len = 0;
    if (sodium_base642bin(out.data(), out.size(), b64.data(), b64.size(), ignore_chars, &bin_len,
                          nullptr, sodium_base64_VARIANT_ORIGINAL) != 0) {
        return std::unexpected(Error::make(ErrorCode::InvalidArgument, "Invalid base64 encoding"));
    }
    out.resize(bin_len);
    return out;
}

Result<ParsedPublicKey> build_parsed_from_blob(std::span<const std::uint8_t> blob,
                                               std::string_view comment) {
    std::size_t off = 0;
    std::span<const std::uint8_t> alg_span;
    if (!read_ssh_string(blob, off, alg_span) || alg_span.empty()) {
        return std::unexpected(
            Error::make(ErrorCode::InvalidArgument, "Malformed OpenSSH public key blob"));
    }
    std::string alg(reinterpret_cast<const char*>(alg_span.data()), alg_span.size());
    if (!is_allowed_openssh_type(alg)) {
        return std::unexpected(
            Error::make(ErrorCode::InvalidArgument, "Unsupported OpenSSH public key type: " + alg));
    }

    ParsedPublicKey out;
    out.key_type = std::move(alg);
    out.key_base64 = encode_base64_raw(blob);
    out.fingerprint_sha256 = compute_sha256_fingerprint(blob);
    const std::string clean_comment = sanitize_comment(comment);
    out.authorized_key_line = out.key_type + " " + out.key_base64;
    if (!clean_comment.empty()) {
        out.authorized_key_line += " " + clean_comment;
    }
    return out;
}

int non_interactive_pem_password_cb(char* buf, int size, int /*rwflag*/, void* userdata) {
    if (!buf || size <= 0 || !userdata) {
        return 0;
    }
    const auto* pass = static_cast<const std::string_view*>(userdata);
    if (pass->empty()) {
        return 0;
    }
    const int copy_len = static_cast<int>((std::min)(pass->size(), static_cast<std::size_t>(size - 1)));
    std::memcpy(buf, pass->data(), static_cast<std::size_t>(copy_len));
    buf[copy_len] = '\0';
    return copy_len;
}

struct BioDeleter {
    void operator()(BIO* b) const { BIO_free(b); }
};
struct EvpPkeyDeleter {
    void operator()(EVP_PKEY* p) const { EVP_PKEY_free(p); }
};
struct BnDeleter {
    void operator()(BIGNUM* b) const { BN_free(b); }
};

Result<ParsedPublicKey> derive_from_openssh_private_key(std::string_view pem,
                                                        std::string_view comment) {
    constexpr std::string_view kBegin = "-----BEGIN OPENSSH PRIVATE KEY-----";
    constexpr std::string_view kEnd = "-----END OPENSSH PRIVATE KEY-----";
    const std::size_t bpos = pem.find(kBegin);
    const std::size_t epos = pem.find(kEnd);
    if (bpos == std::string_view::npos || epos == std::string_view::npos || epos <= bpos) {
        return std::unexpected(
            Error::make(ErrorCode::InvalidArgument, "Invalid OPENSSH PRIVATE KEY markers"));
    }
    const std::string_view b64_body = pem.substr(bpos + kBegin.size(), epos - (bpos + kBegin.size()));
    auto decoded = decode_base64_raw(b64_body, " \t\r\n");
    if (!decoded) {
        return std::unexpected(decoded.error());
    }
    struct MemZeroGuard {
        std::vector<std::uint8_t>& buf;
        ~MemZeroGuard() {
            if (!buf.empty()) {
                sodium_memzero(buf.data(), buf.size());
                buf.clear();
            }
        }
    } wipe_guard{*decoded};
    const std::span<const std::uint8_t> bytes(*decoded);
    constexpr std::string_view kMagic("openssh-key-v1\0", 15);
    if (bytes.size() < kMagic.size() ||
        std::memcmp(bytes.data(), kMagic.data(), kMagic.size()) != 0) {
        return std::unexpected(
            Error::make(ErrorCode::InvalidArgument, "Invalid openssh-key-v1 magic header"));
    }

    std::size_t off = kMagic.size();
    std::span<const std::uint8_t> dummy;
    // Skip ciphername, kdfname, kdfoptions
    if (!read_ssh_string(bytes, off, dummy) ||
        !read_ssh_string(bytes, off, dummy) ||
        !read_ssh_string(bytes, off, dummy)) {
        return std::unexpected(
            Error::make(ErrorCode::InvalidArgument, "Truncated openssh-key-v1 header"));
    }
    std::uint32_t nkeys = 0;
    if (!read_u32_be(bytes, off, nkeys) || nkeys == 0) {
        return std::unexpected(
            Error::make(ErrorCode::InvalidArgument, "No public key found in openssh-key-v1 key"));
    }
    std::span<const std::uint8_t> pub_blob;
    if (!read_ssh_string(bytes, off, pub_blob) || pub_blob.empty()) {
        return std::unexpected(
            Error::make(ErrorCode::InvalidArgument, "Malformed public key blob in openssh-key-v1"));
    }
    return build_parsed_from_blob(pub_blob, comment);
}

Result<ParsedPublicKey> derive_from_openssl_pem(std::string_view pem,
                                                std::string_view passphrase,
                                                std::string_view comment) {
    if (pem.empty()) {
        return std::unexpected(Error::make(ErrorCode::InvalidArgument, "Private key PEM is empty"));
    }
    std::unique_ptr<BIO, BioDeleter> bio(
        BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size())));
    if (!bio) {
        return std::unexpected(Error::make(ErrorCode::CryptoInitFailed, "BIO_new_mem_buf failed"));
    }

    std::string_view pass_copy = passphrase;
    std::unique_ptr<EVP_PKEY, EvpPkeyDeleter> pkey(PEM_read_bio_PrivateKey(
        bio.get(), nullptr, non_interactive_pem_password_cb, &pass_copy));
    if (!pkey) {
        return std::unexpected(Error::make(
            ErrorCode::InvalidArgument,
            "Failed to parse private key PEM (check format or passphrase)"));
    }

    std::vector<std::uint8_t> blob;
    const int base_id = EVP_PKEY_get_base_id(pkey.get());
    if (base_id == EVP_PKEY_ED25519) {
        std::array<std::uint8_t, 32> raw{};
        std::size_t raw_len = raw.size();
        if (EVP_PKEY_get_raw_public_key(pkey.get(), raw.data(), &raw_len) != 1 || raw_len != 32) {
            return std::unexpected(
                Error::make(ErrorCode::CryptoInitFailed, "Failed to extract Ed25519 public key"));
        }
        append_ssh_str(blob, "ssh-ed25519");
        append_ssh_bytes(blob, raw);
    } else if (base_id == EVP_PKEY_RSA) {
        BIGNUM* raw_e = nullptr;
        BIGNUM* raw_n = nullptr;
        if (EVP_PKEY_get_bn_param(pkey.get(), OSSL_PKEY_PARAM_RSA_E, &raw_e) != 1 ||
            EVP_PKEY_get_bn_param(pkey.get(), OSSL_PKEY_PARAM_RSA_N, &raw_n) != 1) {
            BN_free(raw_e);
            BN_free(raw_n);
            return std::unexpected(
                Error::make(ErrorCode::CryptoInitFailed, "Failed to extract RSA public parameters"));
        }
        std::unique_ptr<BIGNUM, BnDeleter> e(raw_e);
        std::unique_ptr<BIGNUM, BnDeleter> n(raw_n);
        append_ssh_str(blob, "ssh-rsa");
        if (!append_ssh_mpint(blob, e.get()) || !append_ssh_mpint(blob, n.get())) {
            return std::unexpected(
                Error::make(ErrorCode::CryptoInitFailed, "Failed to encode RSA mpint parameters"));
        }
    } else if (base_id == EVP_PKEY_EC) {
        std::array<char, 64> group_name{};
        std::size_t group_len = 0;
        if (EVP_PKEY_get_utf8_string_param(pkey.get(), OSSL_PKEY_PARAM_GROUP_NAME,
                                           group_name.data(), group_name.size(),
                                           &group_len) != 1) {
            return std::unexpected(
                Error::make(ErrorCode::CryptoInitFailed, "Failed to extract EC group name"));
        }
        const std::string_view g(group_name.data(), group_len);
        std::string_view ssh_alg;
        std::string_view curve_id;
        if (g == "prime256v1" || g == "secp256r1" || g == "P-256") {
            ssh_alg = "ecdsa-sha2-nistp256";
            curve_id = "nistp256";
        } else if (g == "secp384r1" || g == "P-384") {
            ssh_alg = "ecdsa-sha2-nistp384";
            curve_id = "nistp384";
        } else if (g == "secp521r1" || g == "P-521") {
            ssh_alg = "ecdsa-sha2-nistp521";
            curve_id = "nistp521";
        } else {
            return std::unexpected(Error::make(
                ErrorCode::InvalidArgument, "Unsupported EC curve for OpenSSH: " + std::string(g)));
        }

        EVP_PKEY_set_utf8_string_param(
            pkey.get(), OSSL_PKEY_PARAM_EC_POINT_CONVERSION_FORMAT, "uncompressed");
        std::array<std::uint8_t, 256> pub_pt{};
        std::size_t pub_len = 0;
        if (EVP_PKEY_get_octet_string_param(pkey.get(), OSSL_PKEY_PARAM_PUB_KEY, pub_pt.data(),
                                            pub_pt.size(), &pub_len) != 1 ||
            pub_len == 0 || pub_pt[0] != 0x04) {
            return std::unexpected(
                Error::make(ErrorCode::CryptoInitFailed, "Failed to extract uncompressed EC public point"));
        }
        append_ssh_str(blob, ssh_alg);
        append_ssh_str(blob, curve_id);
        append_ssh_bytes(blob, std::span<const std::uint8_t>(pub_pt.data(), pub_len));
    } else {
        return std::unexpected(
            Error::make(ErrorCode::InvalidArgument, "Unsupported private key algorithm"));
    }

    return build_parsed_from_blob(blob, comment);
}

}  // namespace

Result<ParsedPublicKey> validate_openssh_public_key(std::string_view pub_line,
                                                    std::string_view fallback_comment) {
    for (unsigned char ch : pub_line) {
        if (ch == '\r' || ch == '\n' || ch == '\0') {
            return std::unexpected(Error::make(
                ErrorCode::InvalidArgument, "OpenSSH public key must be a single line"));
        }
    }
    while (!pub_line.empty() && std::isspace(static_cast<unsigned char>(pub_line.front()))) {
        pub_line.remove_prefix(1);
    }
    while (!pub_line.empty() && std::isspace(static_cast<unsigned char>(pub_line.back()))) {
        pub_line.remove_suffix(1);
    }
    if (pub_line.empty()) {
        return std::unexpected(Error::make(ErrorCode::InvalidArgument, "OpenSSH public key is empty"));
    }

    const std::size_t sp1 = pub_line.find_first_of(" \t");
    if (sp1 == std::string_view::npos) {
        return std::unexpected(
            Error::make(ErrorCode::InvalidArgument, "OpenSSH public key missing base64 payload"));
    }
    const std::string_view key_type = pub_line.substr(0, sp1);
    if (!is_allowed_openssh_type(key_type)) {
        return std::unexpected(Error::make(
            ErrorCode::InvalidArgument, "Unsupported OpenSSH public key type: " + std::string(key_type)));
    }

    std::string_view rest = pub_line.substr(sp1 + 1);
    while (!rest.empty() && std::isspace(static_cast<unsigned char>(rest.front()))) {
        rest.remove_prefix(1);
    }
    const std::size_t sp2 = rest.find_first_of(" \t");
    const std::string_view b64_part = (sp2 == std::string_view::npos) ? rest : rest.substr(0, sp2);
    const std::string_view comment_part =
        (sp2 == std::string_view::npos) ? fallback_comment : rest.substr(sp2 + 1);

    auto blob = decode_base64_raw(b64_part, nullptr);
    if (!blob) {
        return std::unexpected(blob.error());
    }
    auto parsed = build_parsed_from_blob(*blob, comment_part.empty() ? fallback_comment : comment_part);
    if (!parsed) {
        return std::unexpected(parsed.error());
    }
    if (parsed->key_type != key_type) {
        return std::unexpected(Error::make(
            ErrorCode::InvalidArgument, "OpenSSH public key prefix does not match encoded blob type"));
    }
    return parsed;
}

Result<ParsedPublicKey> derive_openssh_public_key(std::string_view private_key_pem,
                                                  std::string_view passphrase,
                                                  std::string_view comment) {
    if (private_key_pem.find("-----BEGIN OPENSSH PRIVATE KEY-----") != std::string_view::npos) {
        return derive_from_openssh_private_key(private_key_pem, comment);
    }
    return derive_from_openssl_pem(private_key_pem, passphrase, comment);
}

Result<GeneratedKeypair> generate_ssh_keypair(model::SshKeyType key_type,
                                              std::string_view passphrase,
                                              std::string_view comment,
                                              int rsa_bits) {
    EVP_PKEY* raw_pkey = nullptr;
    switch (key_type) {
        case model::SshKeyType::Ed25519:
            raw_pkey = EVP_PKEY_Q_keygen(nullptr, nullptr, "ED25519");
            break;
        case model::SshKeyType::Ecdsa:
            raw_pkey = EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", "P-256");
            break;
        case model::SshKeyType::Rsa:
            raw_pkey = EVP_PKEY_Q_keygen(nullptr, nullptr, "RSA", std::clamp(rsa_bits, 2048, 4096));
            break;
        case model::SshKeyType::Unknown:
            return std::unexpected(
                Error::make(ErrorCode::InvalidArgument, "Unsupported SSH key type for generation"));
    }
    if (!raw_pkey) {
        return std::unexpected(
            Error::make(ErrorCode::CryptoInitFailed, "OpenSSL key generation failed"));
    }
    std::unique_ptr<EVP_PKEY, EvpPkeyDeleter> pkey(raw_pkey);

    std::unique_ptr<BIO, BioDeleter> bio(BIO_new(BIO_s_mem()));
    if (!bio) {
        return std::unexpected(Error::make(ErrorCode::CryptoInitFailed, "BIO_new failed"));
    }

    int write_ok = 0;
    if (!passphrase.empty()) {
        write_ok = PEM_write_bio_PrivateKey(
            bio.get(), pkey.get(), EVP_aes_256_cbc(),
            reinterpret_cast<const unsigned char*>(passphrase.data()),
            static_cast<int>(passphrase.size()), nullptr, nullptr);
    } else {
        write_ok = PEM_write_bio_PrivateKey(bio.get(), pkey.get(), nullptr, nullptr, 0, nullptr, nullptr);
    }
    if (write_ok != 1) {
        return std::unexpected(
            Error::make(ErrorCode::CryptoInitFailed, "Failed to serialize generated private key"));
    }

    BUF_MEM* mem = nullptr;
    BIO_get_mem_ptr(bio.get(), &mem);
    if (!mem || !mem->data || mem->length == 0) {
        return std::unexpected(Error::make(ErrorCode::CryptoInitFailed, "Empty PEM BIO buffer"));
    }

    GeneratedKeypair out;
    out.private_key_pem.assign(mem->data, mem->length);
    auto pub = derive_openssh_public_key(out.private_key_pem, passphrase, comment);
    if (!pub) {
        sodium_memzero(out.private_key_pem.data(), out.private_key_pem.size());
        out.private_key_pem.clear();
        return std::unexpected(pub.error());
    }
    out.public_key_openssh = std::move(pub->authorized_key_line);
    out.fingerprint_sha256 = std::move(pub->fingerprint_sha256);
    return out;
}

}  // namespace krysh::ssh
