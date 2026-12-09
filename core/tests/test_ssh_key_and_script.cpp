#include <catch2/catch_test_macros.hpp>

#include "krysh/c_api.h"
#include "krysh/crypto/crypto_engine.hpp"
#include "krysh/model/entities.hpp"
#include "krysh/ssh/known_hosts_verifier.hpp"
#include "krysh/ssh/ssh_key_utils.hpp"
#include "krysh/storage/vault_store.hpp"
#include "krysh/sync/offline_bundle.hpp"

#include <array>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <memory>
#include <nlohmann/json.hpp>
#include <openssl/bio.h>
#include <openssl/core_names.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <string>
#include <vector>

namespace {

struct TempDir {
    std::filesystem::path path;
    explicit TempDir(const std::string& name) {
        path = std::filesystem::temp_directory_path() / ("krysh_test_" + name);
        std::filesystem::remove_all(path);
        std::filesystem::create_directories(path);
    }
    ~TempDir() {
        std::error_code ec;
        std::filesystem::remove_all(path, ec);
    }
};

std::string evp_to_pem(EVP_PKEY* pkey, const char* passphrase = nullptr) {
    BIO* bio = BIO_new(BIO_s_mem());
    REQUIRE(bio != nullptr);
    int ok = 0;
    if (passphrase) {
        ok = PEM_write_bio_PrivateKey(
            bio, pkey, EVP_aes_256_cbc(),
            reinterpret_cast<const unsigned char*>(passphrase),
            static_cast<int>(std::char_traits<char>::length(passphrase)), nullptr, nullptr);
    } else {
        ok = PEM_write_bio_PrivateKey(bio, pkey, nullptr, nullptr, 0, nullptr, nullptr);
    }
    REQUIRE(ok == 1);
    BUF_MEM* mem = nullptr;
    BIO_get_mem_ptr(bio, &mem);
    std::string out(mem->data, mem->length);
    BIO_free(bio);
    return out;
}

void append_u32_be(std::vector<std::uint8_t>& buf, std::uint32_t v) {
    buf.push_back(static_cast<std::uint8_t>((v >> 24) & 0xFF));
    buf.push_back(static_cast<std::uint8_t>((v >> 16) & 0xFF));
    buf.push_back(static_cast<std::uint8_t>((v >> 8) & 0xFF));
    buf.push_back(static_cast<std::uint8_t>(v & 0xFF));
}

void append_ssh_str(std::vector<std::uint8_t>& buf, std::string_view s) {
    append_u32_be(buf, static_cast<std::uint32_t>(s.size()));
    buf.insert(buf.end(), s.begin(), s.end());
}

void append_ssh_bytes(std::vector<std::uint8_t>& buf, std::span<const std::uint8_t> bytes) {
    append_u32_be(buf, static_cast<std::uint32_t>(bytes.size()));
    buf.insert(buf.end(), bytes.begin(), bytes.end());
}

}  // namespace

TEST_CASE("ScriptEntity CRUD and offline sync roundtrip", "[script][vault]") {
    TempDir dir_a("script_a");
    TempDir dir_b("script_b");

    auto created_a = krysh::storage::VaultStore::create(
        dir_a.path, "StrongPass!123", krysh::crypto::KdfParams::testing());
    REQUIRE(created_a.has_value());
    auto& store_a = *created_a->store;

    krysh::model::ScriptEntity invalid;
    invalid.label = "";
    invalid.content = "echo hi";
    REQUIRE_FALSE(krysh::model::to_json(invalid).has_value());

    krysh::model::ScriptEntity s1;
    s1.label = "Docker Cleanup";
    s1.category = "Docker";
    s1.interpreter = "/bin/bash";
    s1.content = "#!/usr/bin/env bash\ndocker system prune -f\n";
    s1.description = "Clean unused docker resources";

    auto put_res = store_a.put_script(s1);
    REQUIRE(put_res.has_value());
    const std::string sid = put_res->meta.id;

    auto fetched = store_a.get_script(sid);
    REQUIRE(fetched.has_value());
    REQUIRE(fetched->data.label == "Docker Cleanup");
    REQUIRE(fetched->data.interpreter == "/bin/bash");
    REQUIRE(fetched->data.description == "Clean unused docker resources");

    auto listed = store_a.list_scripts(false);
    REQUIRE(listed.has_value());
    REQUIRE(listed->size() == 1);

    auto bundle = krysh::sync::export_offline_bundle(store_a);
    REQUIRE(bundle.has_value());

    std::ifstream hf(dir_a.path / "vault.header.json", std::ios::binary);
    REQUIRE(hf.good());
    const std::string header_json((std::istreambuf_iterator<char>(hf)),
                                  std::istreambuf_iterator<char>());
    auto created_b = krysh::storage::VaultStore::create_from_remote_header(
        dir_b.path, header_json, "StrongPass!123");
    REQUIRE(created_b.has_value());
    auto stats = krysh::sync::import_offline_bundle(**created_b, *bundle);
    REQUIRE(stats.has_value());
    REQUIRE(stats->inserted == 1);

    auto listed_b = (*created_b)->list_scripts(false);
    REQUIRE(listed_b.has_value());
    REQUIRE(listed_b->size() == 1);
    REQUIRE((*listed_b)[0].data.content == s1.content);
}

TEST_CASE("validate_openssh_public_key validates single-line keys and rejects injection", "[ssh][key]") {
    std::vector<std::uint8_t> blob;
    append_ssh_str(blob, "ssh-ed25519");
    std::array<std::uint8_t, 32> raw{};
    raw.fill(0x42);
    append_ssh_bytes(blob, raw);

    const std::string b64 = krysh::ssh::encode_base64_raw(blob);
    const std::string line = "ssh-ed25519 " + b64 + " user@vps\n";
    REQUIRE_FALSE(krysh::ssh::validate_openssh_public_key(line).has_value());

    const std::string clean_line = "ssh-ed25519 " + b64 + " user@vps";
    auto parsed = krysh::ssh::validate_openssh_public_key(clean_line);
    REQUIRE(parsed.has_value());
    REQUIRE(parsed->key_type == "ssh-ed25519");
    REQUIRE(parsed->key_base64 == b64);
    REQUIRE(parsed->authorized_key_line == clean_line);
    REQUIRE(parsed->fingerprint_sha256.rfind("SHA256:", 0) == 0);

    REQUIRE_FALSE(krysh::ssh::validate_openssh_public_key("ssh-rsa " + b64).has_value());
    REQUIRE_FALSE(krysh::ssh::validate_openssh_public_key("unknown-algo " + b64).has_value());
}

TEST_CASE("derive_openssh_public_key derives Ed25519, ECDSA P-256, RSA, and openssh-key-v1", "[ssh][key]") {
    // 1. Ed25519 (unencrypted & encrypted PKCS#8 PEM)
    {
        EVP_PKEY* pkey = EVP_PKEY_Q_keygen(nullptr, nullptr, "ED25519");
        REQUIRE(pkey != nullptr);
        const std::string pem = evp_to_pem(pkey);
        const std::string enc_pem = evp_to_pem(pkey, "secret-pass");
        EVP_PKEY_free(pkey);

        auto d1 = krysh::ssh::derive_openssh_public_key(pem, {}, "krysh-ed25519");
        REQUIRE(d1.has_value());
        REQUIRE(d1->key_type == "ssh-ed25519");
        REQUIRE(d1->fingerprint_sha256.rfind("SHA256:", 0) == 0);

        auto d2 = krysh::ssh::derive_openssh_public_key(enc_pem, "secret-pass", "krysh-ed25519");
        REQUIRE(d2.has_value());
        REQUIRE(d2->key_base64 == d1->key_base64);
        REQUIRE(d2->fingerprint_sha256 == d1->fingerprint_sha256);

        REQUIRE_FALSE(krysh::ssh::derive_openssh_public_key(enc_pem, "wrong-pass").has_value());
    }

    // 2. ECDSA P-256
    {
        EVP_PKEY* pkey = EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", "P-256");
        REQUIRE(pkey != nullptr);
        const std::string pem = evp_to_pem(pkey);
        EVP_PKEY_free(pkey);

        auto d = krysh::ssh::derive_openssh_public_key(pem, {}, "ecdsa-key");
        REQUIRE(d.has_value());
        REQUIRE(d->key_type == "ecdsa-sha2-nistp256");
        REQUIRE(krysh::ssh::validate_openssh_public_key(d->authorized_key_line).has_value());
    }

    // 3. RSA 2048
    {
        EVP_PKEY* pkey = EVP_PKEY_Q_keygen(nullptr, nullptr, "RSA", 2048);
        REQUIRE(pkey != nullptr);
        const std::string pem = evp_to_pem(pkey);
        EVP_PKEY_free(pkey);

        auto d = krysh::ssh::derive_openssh_public_key(pem, {}, "rsa-key");
        REQUIRE(d.has_value());
        REQUIRE(d->key_type == "ssh-rsa");
        REQUIRE(krysh::ssh::validate_openssh_public_key(d->authorized_key_line).has_value());
    }

    // 4. openssh-key-v1 container (encrypted header with unencrypted public key section)
    {
        std::vector<std::uint8_t> pub_blob;
        append_ssh_str(pub_blob, "ssh-ed25519");
        std::array<std::uint8_t, 32> raw{};
        raw.fill(0x7A);
        append_ssh_bytes(pub_blob, raw);

        std::vector<std::uint8_t> container;
        const std::string magic = "openssh-key-v1";
        container.insert(container.end(), magic.begin(), magic.end());
        container.push_back(0x00);
        append_ssh_str(container, "aes256-ctr");
        append_ssh_str(container, "bcrypt");
        append_ssh_str(container, "");
        append_u32_be(container, 1);
        append_ssh_bytes(container, pub_blob);
        append_ssh_str(container, "encrypted-private-section-placeholder");

        const std::string pem =
            "-----BEGIN OPENSSH PRIVATE KEY-----\n" +
            krysh::ssh::encode_base64_raw(container) +
            "\n-----END OPENSSH PRIVATE KEY-----\n";

        auto d = krysh::ssh::derive_openssh_public_key(pem, {}, "openssh-v1");
        REQUIRE(d.has_value());
        REQUIRE(d->key_type == "ssh-ed25519");
        REQUIRE(d->key_base64 == krysh::ssh::encode_base64_raw(pub_blob));
        REQUIRE(d->fingerprint_sha256 == krysh::ssh::compute_sha256_fingerprint(pub_blob));
    }
}

TEST_CASE("VaultStore rejects cross-type UUID overwrite and PortForward to_json validates target_port",
          "[vault][entities]") {
    TempDir dir("cross_type");
    auto created = krysh::storage::VaultStore::create(
        dir.path, "CrossPass!1", krysh::crypto::KdfParams::testing());
    REQUIRE(created.has_value());
    auto& store = *created->store;

    krysh::model::SnippetEntity snip;
    snip.label = "uptime";
    snip.command = "uptime";
    auto sres = store.put_snippet(snip);
    REQUIRE(sres.has_value());

    krysh::model::ScriptEntity scr;
    scr.label = "overwrite attempt";
    scr.content = "echo oops";
    auto bad = store.put_script(scr, sres->meta.id);
    REQUIRE_FALSE(bad.has_value());
    REQUIRE(bad.error().code == krysh::ErrorCode::InvalidArgument);

    krysh::model::PortForwardEntity pf;
    pf.label = "bad-local";
    pf.direction = krysh::model::PortForwardDirection::Local;
    pf.bind_port = 8080;
    pf.target_port = 0;
    REQUIRE_FALSE(krysh::model::to_json(pf).has_value());

    pf.direction = krysh::model::PortForwardDirection::Dynamic;
    REQUIRE(krysh::model::to_json(pf).has_value());
}

TEST_CASE("Compressed EC PEM exports uncompressed OpenSSH point and C API includes deleted_at_ms",
          "[ssh][c_api]") {
    EVP_PKEY* pkey = EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", "P-256");
    REQUIRE(pkey != nullptr);
    REQUIRE(EVP_PKEY_set_utf8_string_param(
                pkey, OSSL_PKEY_PARAM_EC_POINT_CONVERSION_FORMAT, "compressed") == 1);
    const std::string comp_pem = evp_to_pem(pkey);
    EVP_PKEY_free(pkey);

    auto derived = krysh::ssh::derive_openssh_public_key(comp_pem, {}, "comp-ec");
    REQUIRE(derived.has_value());
    REQUIRE(derived->key_type == "ecdsa-sha2-nistp256");
    REQUIRE(krysh::ssh::validate_openssh_public_key(derived->authorized_key_line).has_value());

    TempDir dir("capi_scripts");
    {
        auto created = krysh::storage::VaultStore::create(
            dir.path, "CapiPass!1", krysh::crypto::KdfParams::testing());
        REQUIRE(created.has_value());
    }
    krysh_vault_t* vault = nullptr;
    char* err = nullptr;
    REQUIRE(krysh_vault_open(dir.path.string().c_str(), "CapiPass!1", &vault, &err) == KRYSH_OK);
    REQUIRE(vault != nullptr);

    char* sid = nullptr;
    REQUIRE(krysh_vault_put_script_json(
                vault, R"({"schema_version":1,"label":"s1","content":"echo 1"})", nullptr, &sid,
                &err) == KRYSH_OK);
    REQUIRE(sid != nullptr);
    REQUIRE(krysh_vault_delete_entity(vault, sid, &err) == KRYSH_OK);

    char* list_json = nullptr;
    REQUIRE(krysh_vault_list_scripts_json(vault, 1, &list_json, &err) == KRYSH_OK);
    REQUIRE(list_json != nullptr);
    auto arr = nlohmann::json::parse(list_json);
    REQUIRE(arr.is_array());
    REQUIRE(arr.size() == 1);
    REQUIRE(arr[0].contains("deleted_at_ms"));
    REQUIRE(arr[0]["deleted_at_ms"].is_number_integer());

    krysh_string_free(list_json);
    krysh_string_free(sid);
    krysh_vault_close(vault);
}

TEST_CASE("generate_ssh_keypair creates valid Ed25519, ECDSA, and RSA keypairs", "[ssh][keygen]") {
    for (auto type : {krysh::model::SshKeyType::Ed25519,
                      krysh::model::SshKeyType::Ecdsa,
                      krysh::model::SshKeyType::Rsa}) {
        auto kp = krysh::ssh::generate_ssh_keypair(type, {}, "unit-test", 2048);
        REQUIRE(kp.has_value());
        REQUIRE(kp->private_key_pem.find("BEGIN PRIVATE KEY") != std::string::npos);
        REQUIRE(krysh::ssh::validate_openssh_public_key(kp->public_key_openssh).has_value());

        auto re_derived = krysh::ssh::derive_openssh_public_key(kp->private_key_pem, {}, "unit-test");
        REQUIRE(re_derived.has_value());
        REQUIRE(re_derived->fingerprint_sha256 == kp->fingerprint_sha256);
    }

    auto enc = krysh::ssh::generate_ssh_keypair(
        krysh::model::SshKeyType::Ed25519, "SecretPass!9", "enc-test", 2048);
    REQUIRE(enc.has_value());
    REQUIRE(enc->private_key_pem.find("BEGIN ENCRYPTED PRIVATE KEY") != std::string::npos);
    REQUIRE(krysh::ssh::validate_openssh_public_key(enc->public_key_openssh).has_value());

    auto dec_ok = krysh::ssh::derive_openssh_public_key(
        enc->private_key_pem, "SecretPass!9", "enc-test");
    REQUIRE(dec_ok.has_value());
    REQUIRE(dec_ok->fingerprint_sha256 == enc->fingerprint_sha256);
}
