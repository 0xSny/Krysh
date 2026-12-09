#pragma once

#include "krysh/core/error.hpp"
#include "krysh/model/entities.hpp"

#include <cstdint>
#include <functional>
#include <optional>
#include <span>
#include <string>
#include <vector>

namespace krysh::ssh {

enum class SshState {
    Disconnected = 0,
    Connecting,
    Handshaking,
    VerifyingHostKey,
    Authenticating,
    Connected,
    Disconnecting,
    Error,
};

enum class HostKeyStatus {
    Trusted = 0,
    UnknownFirstTime,
    MismatchDanger,
};

struct HostKeyInfo {
    std::string host;
    std::uint16_t port = 22;
    std::string algorithm;
    std::string fingerprint_sha256;
    std::string public_key_base64;
};

struct HostKeyVerifyResult {
    HostKeyStatus status = HostKeyStatus::UnknownFirstTime;
    std::optional<std::string> expected_fingerprint_sha256;
};

struct SshHopConfig {
    std::string host;
    std::uint16_t port = 22;
    std::string username;
    model::AuthMethod auth_method = model::AuthMethod::PublicKey;
    std::string password;
    std::string private_key_pem;
    std::string passphrase;
    int connect_timeout_ms = 10000;
};

struct SshConnectConfig {
    std::string host;
    std::uint16_t port = 22;
    std::string username;
    model::AuthMethod auth_method = model::AuthMethod::PublicKey;
    std::string password;
    std::string private_key_pem;
    std::string passphrase;
    std::string term_type = "xterm-256color";
    int initial_cols = 80;
    int initial_rows = 24;
    int connect_timeout_ms = 10000;
    int keepalive_interval_sec = 15;
    std::vector<SshHopConfig> jump_hosts;
    std::string connect_host_override;
    std::uint16_t connect_port_override = 0;
    std::string startup_command;
};

struct SshCallbacks {
    std::function<void(SshState)> on_state_changed;
    std::function<void(std::span<const std::uint8_t>)> on_data;
    std::function<void(const Error&)> on_error;
    /// Synchronous verification callback invoked on the SSH worker thread.
    /// Return true to trust and continue; false aborts handshake with HostKeyRejected.
    std::function<bool(const HostKeyInfo&)> on_verify_host_key;
};

}  // namespace krysh::ssh
