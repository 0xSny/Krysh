#include <catch2/catch_test_macros.hpp>

#include "krysh/ssh/known_hosts_verifier.hpp"
#include "krysh/ssh/sftp_client.hpp"
#include "krysh/ssh/ssh_session.hpp"

#include <chrono>
#include <condition_variable>
#include <mutex>
#include <vector>

TEST_CASE("compute_sha256_fingerprint matches standard OpenSSH SHA256 format", "[ssh]") {
    const std::vector<std::uint8_t> empty_blob;
    // SHA-256("") = 47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU (without '=')
    REQUIRE(krysh::ssh::compute_sha256_fingerprint(empty_blob) ==
            "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU");
}

TEST_CASE("verify_host_key detects first-time, trusted, and MITM mismatch", "[ssh]") {
    const std::vector<std::uint8_t> key_blob_1 = {0x01, 0x02, 0x03, 0x04};
    const std::vector<std::uint8_t> key_blob_2 = {0x09, 0x08, 0x07, 0x06};

    krysh::ssh::HostKeyInfo remote{
        .host = "10.0.0.5",
        .port = 22,
        .algorithm = "ssh-ed25519",
        .fingerprint_sha256 = krysh::ssh::compute_sha256_fingerprint(key_blob_1),
        .public_key_base64 = krysh::ssh::encode_base64_raw(key_blob_1),
    };

    // Empty known hosts -> UnknownFirstTime
    std::vector<krysh::model::KnownHostEntity> known;
    auto res1 = krysh::ssh::verify_host_key(known, remote);
    REQUIRE(res1.status == krysh::ssh::HostKeyStatus::UnknownFirstTime);

    // Matching host + port + key -> Trusted
    krysh::model::KnownHostEntity saved;
    saved.host_pattern = "10.0.0.5";
    saved.port = 22;
    saved.algorithm = "ssh-ed25519";
    saved.fingerprint_sha256 = remote.fingerprint_sha256;
    saved.public_key_base64 = remote.public_key_base64;
    known.push_back(saved);

    auto res2 = krysh::ssh::verify_host_key(known, remote);
    REQUIRE(res2.status == krysh::ssh::HostKeyStatus::Trusted);

    // Changed key on same host+port -> MismatchDanger
    krysh::ssh::HostKeyInfo mitm = remote;
    mitm.fingerprint_sha256 = krysh::ssh::compute_sha256_fingerprint(key_blob_2);
    mitm.public_key_base64 = krysh::ssh::encode_base64_raw(key_blob_2);
    auto res3 = krysh::ssh::verify_host_key(known, mitm);
    REQUIRE(res3.status == krysh::ssh::HostKeyStatus::MismatchDanger);
    REQUIRE(res3.expected_fingerprint_sha256 == saved.fingerprint_sha256);

    // Different algorithm on same host+port (e.g. ecdsa when only ed25519 is saved) -> UnknownFirstTime
    krysh::ssh::HostKeyInfo other_alg = mitm;
    other_alg.algorithm = "ecdsa-sha2-nistp256";
    auto res4 = krysh::ssh::verify_host_key(known, other_alg);
    REQUIRE(res4.status == krysh::ssh::HostKeyStatus::UnknownFirstTime);
}

TEST_CASE("SshSession handles unreachable port cleanly and joins worker thread", "[ssh]") {
    std::mutex mtx;
    std::condition_variable cv;
    bool finished = false;
    krysh::ErrorCode captured_code = krysh::ErrorCode::Ok;

    {
        krysh::ssh::SshSession session;
        krysh::ssh::SshConnectConfig cfg;
        cfg.host = "127.0.0.1";
        cfg.port = 1;  // Closed/unreachable port on loopback
        cfg.username = "nobody";
        cfg.auth_method = krysh::model::AuthMethod::Password;
        cfg.password = "test";
        cfg.connect_timeout_ms = 1000;

        krysh::ssh::SshCallbacks cbs;
        cbs.on_error = [&](const krysh::Error& err) {
            std::lock_guard lock(mtx);
            captured_code = err.code;
            finished = true;
            cv.notify_all();
        };

        REQUIRE(session.connect(std::move(cfg), std::move(cbs)).has_value());

        std::unique_lock lock(mtx);
        REQUIRE(cv.wait_for(lock, std::chrono::seconds(5), [&]() { return finished; }));
        REQUIRE(captured_code == krysh::ErrorCode::NetworkFailed);
        REQUIRE(session.state() == krysh::ssh::SshState::Error);
    }
}

TEST_CASE("SftpClient handles unreachable port cleanly", "[ssh][sftp]") {
    krysh::ssh::SftpClient sftp;
    krysh::ssh::SshConnectConfig cfg;
    cfg.host = "127.0.0.1";
    cfg.port = 1;
    cfg.username = "nobody";
    cfg.auth_method = krysh::model::AuthMethod::Password;
    cfg.password = "test";
    cfg.connect_timeout_ms = 800;

    auto res = sftp.connect(std::move(cfg));
    REQUIRE_FALSE(res.has_value());
    REQUIRE(res.error().code == krysh::ErrorCode::NetworkFailed);
    REQUIRE_FALSE(sftp.is_connected());
}
