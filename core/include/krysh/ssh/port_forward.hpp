#pragma once

#include "krysh/core/error.hpp"
#include "krysh/model/entities.hpp"
#include "krysh/ssh/ssh_types.hpp"

#include <atomic>
#include <cstdint>
#include <functional>
#include <mutex>
#include <span>
#include <string>
#include <thread>

namespace krysh::ssh {

struct Socks5Target {
    std::string host;
    std::uint16_t port = 0;
};

/// Parses an RFC 1928 SOCKS5 CONNECT request packet (VER=5, CMD=1, ATYP=1/3/4).
[[nodiscard]] Result<Socks5Target> parse_socks5_connect_request(
    std::span<const std::uint8_t> req);

struct PortForwardConfig {
    SshConnectConfig ssh_config;
    model::PortForwardDirection direction = model::PortForwardDirection::Local;
    std::string bind_address = "127.0.0.1";
    std::uint16_t bind_port = 0;
    std::string target_host = "127.0.0.1";
    std::uint16_t target_port = 80;
};

struct TunnelStats {
    bool running = false;
    std::uint32_t active_connections = 0;
    std::uint64_t bytes_tx = 0;
    std::uint64_t bytes_rx = 0;
    std::uint16_t bound_port = 0;
};

/// Local (-L) and Dynamic SOCKS5 (-D) port-forwarding tunnel over libssh2.
class PortForwardTunnel {
public:
    using HostKeyVerifyCallback = std::function<bool(const HostKeyInfo&)>;
    using ErrorCallback = std::function<void(const Error&)>;

    PortForwardTunnel() = default;
    ~PortForwardTunnel();

    PortForwardTunnel(const PortForwardTunnel&) = delete;
    PortForwardTunnel& operator=(const PortForwardTunnel&) = delete;
    PortForwardTunnel(PortForwardTunnel&&) = delete;
    PortForwardTunnel& operator=(PortForwardTunnel&&) = delete;

    /// Connects SSH, binds local listener (supports bind_port=0 for ephemeral),
    /// and starts the non-blocking multiplex forwarding loop. Returns actual bound port.
    [[nodiscard]] Result<std::uint16_t> start(PortForwardConfig config,
                                              HostKeyVerifyCallback verify_cb = {},
                                              ErrorCallback error_cb = {});

    void stop();
    [[nodiscard]] TunnelStats stats() const noexcept;

private:
    struct Impl;
    void forward_loop(Impl* impl, PortForwardConfig config, ErrorCallback error_cb);

    mutable std::mutex lifecycle_mutex_;
    Impl* impl_ = nullptr;
    std::atomic<bool> stop_requested_{false};
    std::atomic<bool> running_{false};
    std::atomic<std::uint32_t> active_connections_{0};
    std::atomic<std::uint64_t> bytes_tx_{0};
    std::atomic<std::uint64_t> bytes_rx_{0};
    std::atomic<std::uint16_t> bound_port_{0};
    std::thread worker_thread_;
};

}  // namespace krysh::ssh
