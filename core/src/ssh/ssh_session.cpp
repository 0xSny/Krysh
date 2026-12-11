#include "krysh/ssh/ssh_session.hpp"

#include "krysh/ssh/known_hosts_verifier.hpp"
#include "krysh/ssh/port_forward.hpp"
#include "ssh_common.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstring>
#include <libssh2.h>
#include <memory>
#include <sodium.h>

namespace krysh::ssh {
namespace {

using detail::SocketHandle;
using detail::kInvalidSocket;
using detail::close_socket;
using detail::hostkey_type_name;

void wipe_config_secrets(SshConnectConfig& cfg) {
    detail::wipe_connect_config_secrets(cfg);
}

Result<SocketHandle> connect_tcp_interruptible(const std::string& host,
                                               std::uint16_t port,
                                               int timeout_ms,
                                               const std::atomic<bool>& stop_requested) {
    return detail::connect_tcp_interruptible(host, port, timeout_ms, &stop_requested);
}

}  // namespace

SshSession::SshSession() {
    if (detail::ensure_libssh2_initialized()) {  // also starts Winsock for the waker socket
        waker_ = std::make_unique<detail::SocketWaker>();
    }
}

SshSession::~SshSession() {
    disconnect();
}

SshState SshSession::state() const noexcept {
    return state_.load(std::memory_order_acquire);
}

void SshSession::set_state(SshState next, const SshCallbacks& callbacks) {
    state_.store(next, std::memory_order_release);
    if (callbacks.on_state_changed) {
        callbacks.on_state_changed(next);
    }
}

Result<void> SshSession::connect(SshConnectConfig config, SshCallbacks callbacks) {
    if (config.host.empty() || config.port == 0 || config.username.empty()) {
        wipe_config_secrets(config);
        return std::unexpected(Error::make(
            ErrorCode::InvalidArgument, "SSH host, port, and username must not be empty"));
    }
    if (!detail::ensure_libssh2_initialized()) {
        wipe_config_secrets(config);
        return std::unexpected(
            Error::make(ErrorCode::CryptoInitFailed, "Failed to initialize libssh2"));
    }

    {
        std::lock_guard thread_lock(thread_mutex_);
        if (worker_thread_.joinable() && worker_thread_.get_id() == std::this_thread::get_id()) {
            wipe_config_secrets(config);
            return std::unexpected(Error::make(
                ErrorCode::InvalidArgument, "Cannot reconnect SshSession from worker thread"));
        }
    }

    disconnect();

    {
        std::lock_guard tx_lock(tx_mutex_);
        tx_queue_.clear();
        pending_resize_.reset();
    }

    stop_requested_.store(false, std::memory_order_release);
    state_.store(SshState::Connecting, std::memory_order_release);

    std::lock_guard thread_lock(thread_mutex_);
    worker_thread_ =
        std::thread(&SshSession::worker_main, this, std::move(config), std::move(callbacks));
    return {};
}

void SshSession::write(std::span<const std::uint8_t> bytes) {
    if (bytes.empty() || stop_requested_.load(std::memory_order_acquire)) {
        return;
    }
    {
        std::lock_guard lock(tx_mutex_);
        tx_queue_.emplace_back(bytes.begin(), bytes.end());
    }
    if (waker_) {
        waker_->wake();
    }
}

void SshSession::write(std::string_view text) {
    write(std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(text.data()),
                                        text.size()));
}

void SshSession::resize(int cols, int rows) {
    if (cols <= 0 || rows <= 0) {
        return;
    }
    {
        std::lock_guard lock(tx_mutex_);
        pending_resize_ = std::make_pair(cols, rows);
    }
    if (waker_) {
        waker_->wake();
    }
}

void SshSession::disconnect() {
    stop_requested_.store(true, std::memory_order_release);
    if (waker_) {
        waker_->wake();
    }
    std::thread to_join;
    {
        std::lock_guard lock(thread_mutex_);
        if (worker_thread_.joinable() &&
            worker_thread_.get_id() != std::this_thread::get_id()) {
            to_join = std::move(worker_thread_);
        }
    }
    if (to_join.joinable()) {
        to_join.join();
    }
}

void SshSession::worker_main(SshConnectConfig config, SshCallbacks callbacks) {
    SocketHandle sock = kInvalidSocket;
    LIBSSH2_SESSION* session = nullptr;
    LIBSSH2_CHANNEL* channel = nullptr;
    std::vector<std::unique_ptr<PortForwardTunnel>> jump_tunnels;

    auto cleanup = [&]() {
        wipe_config_secrets(config);
        for (auto& hop : config.jump_hosts) {
            if (!hop.password.empty()) {
                sodium_memzero(hop.password.data(), hop.password.size());
                hop.password.clear();
            }
            if (!hop.private_key_pem.empty()) {
                sodium_memzero(hop.private_key_pem.data(), hop.private_key_pem.size());
                hop.private_key_pem.clear();
            }
            if (!hop.passphrase.empty()) {
                sodium_memzero(hop.passphrase.data(), hop.passphrase.size());
                hop.passphrase.clear();
            }
        }
        if (channel) {
            libssh2_session_set_blocking(session, 1);
            libssh2_session_set_timeout(session, 500);
            libssh2_channel_send_eof(channel);
            libssh2_channel_close(channel);
            libssh2_channel_free(channel);
            channel = nullptr;
        }
        if (session) {
            libssh2_session_set_blocking(session, 1);
            libssh2_session_set_timeout(session, 500);
            libssh2_session_disconnect(session, "Normal Shutdown");
            libssh2_session_free(session);
            session = nullptr;
        }
        if (sock != kInvalidSocket) {
            close_socket(sock);
            sock = kInvalidSocket;
        }
        while (!jump_tunnels.empty()) {
            jump_tunnels.back()->stop();
            jump_tunnels.pop_back();
        }
    };

    auto fail_with = [&](Error err) {
        set_state(SshState::Error, callbacks);
        if (callbacks.on_error) {
            callbacks.on_error(err);
        }
        cleanup();
    };

    set_state(SshState::Connecting, callbacks);

    // Establish chained Jump Host tunnels if configured
    if (!config.jump_hosts.empty()) {
        std::string prev_override_host;
        std::uint16_t prev_override_port = 0;

        for (std::size_t idx = 0; idx < config.jump_hosts.size(); ++idx) {
            if (stop_requested_.load(std::memory_order_acquire)) {
                set_state(SshState::Disconnected, callbacks);
                cleanup();
                return;
            }
            const auto& hop = config.jump_hosts[idx];
            const std::string& next_host = (idx + 1 < config.jump_hosts.size())
                                               ? config.jump_hosts[idx + 1].host
                                               : config.host;
            const std::uint16_t next_port = (idx + 1 < config.jump_hosts.size())
                                                ? config.jump_hosts[idx + 1].port
                                                : config.port;

            PortForwardConfig pf_cfg;
            pf_cfg.ssh_config.host = hop.host;
            pf_cfg.ssh_config.port = hop.port;
            pf_cfg.ssh_config.username = hop.username;
            pf_cfg.ssh_config.auth_method = hop.auth_method;
            pf_cfg.ssh_config.password = hop.password;
            pf_cfg.ssh_config.private_key_pem = hop.private_key_pem;
            pf_cfg.ssh_config.passphrase = hop.passphrase;
            pf_cfg.ssh_config.connect_timeout_ms = hop.connect_timeout_ms;
            pf_cfg.ssh_config.connect_host_override = prev_override_host;
            pf_cfg.ssh_config.connect_port_override = prev_override_port;
            pf_cfg.direction = model::PortForwardDirection::Local;
            pf_cfg.bind_address = "127.0.0.1";
            pf_cfg.bind_port = 0;
            pf_cfg.target_host = next_host;
            pf_cfg.target_port = next_port;

            auto tunnel = std::make_unique<PortForwardTunnel>();
            auto bound_res = tunnel->start(std::move(pf_cfg), callbacks.on_verify_host_key);
            if (!bound_res) {
                fail_with(bound_res.error());
                return;
            }
            prev_override_host = "127.0.0.1";
            prev_override_port = *bound_res;
            jump_tunnels.push_back(std::move(tunnel));
        }

        config.connect_host_override = prev_override_host;
        config.connect_port_override = prev_override_port;
    }

    const std::string& tcp_host =
        config.connect_host_override.empty() ? config.host : config.connect_host_override;
    const std::uint16_t tcp_port =
        config.connect_port_override != 0 ? config.connect_port_override : config.port;

    auto sock_res = connect_tcp_interruptible(tcp_host, tcp_port, config.connect_timeout_ms,
                                              stop_requested_);
    if (!sock_res) {
        if (stop_requested_.load()) {
            set_state(SshState::Disconnected, callbacks);
            cleanup();
            return;
        }
        fail_with(sock_res.error());
        return;
    }
    sock = *sock_res;

    set_state(SshState::Handshaking, callbacks);
    session = libssh2_session_init();
    if (!session) {
        fail_with(Error::make(ErrorCode::SshHandshakeFailed, "libssh2_session_init failed"));
        return;
    }
    libssh2_session_set_blocking(session, 1);
    libssh2_session_set_timeout(session, (std::max)(1000, config.connect_timeout_ms));

    if (libssh2_session_handshake(session, static_cast<libssh2_socket_t>(sock)) != 0) {
        char* errmsg = nullptr;
        libssh2_session_last_error(session, &errmsg, nullptr, 0);
        fail_with(Error::make(ErrorCode::SshHandshakeFailed,
                              errmsg ? errmsg : "SSH handshake failed"));
        return;
    }

    set_state(SshState::VerifyingHostKey, callbacks);
    std::size_t hk_len = 0;
    int hk_type = LIBSSH2_HOSTKEY_TYPE_UNKNOWN;
    const char* hk_ptr = libssh2_session_hostkey(session, &hk_len, &hk_type);
    if (!hk_ptr || hk_len == 0) {
        fail_with(Error::make(ErrorCode::SshHandshakeFailed, "Server presented empty host key"));
        return;
    }
    const std::span<const std::uint8_t> hk_span(
        reinterpret_cast<const std::uint8_t*>(hk_ptr), hk_len);
    HostKeyInfo hk_info{
        .host = config.host,
        .port = config.port,
        .algorithm = hostkey_type_name(hk_type),
        .fingerprint_sha256 = compute_sha256_fingerprint(hk_span),
        .public_key_base64 = encode_base64_raw(hk_span),
    };
    if (!callbacks.on_verify_host_key || !callbacks.on_verify_host_key(hk_info)) {
        fail_with(Error::make(ErrorCode::HostKeyRejected, "Host key verification rejected"));
        return;
    }

    set_state(SshState::Authenticating, callbacks);
    int auth_rc = LIBSSH2_ERROR_AUTHENTICATION_FAILED;
    if (config.auth_method == model::AuthMethod::Password) {
        auth_rc = libssh2_userauth_password_ex(
            session, config.username.data(), static_cast<unsigned int>(config.username.size()),
            config.password.data(), static_cast<unsigned int>(config.password.size()), nullptr);
    } else if (config.auth_method == model::AuthMethod::PublicKey) {
        const char* pass_ptr = config.passphrase.empty() ? nullptr : config.passphrase.c_str();
        auth_rc = libssh2_userauth_publickey_frommemory(
            session, config.username.data(), static_cast<unsigned int>(config.username.size()),
            nullptr, 0, config.private_key_pem.data(), config.private_key_pem.size(), pass_ptr);
    } else {
        fail_with(Error::make(ErrorCode::InvalidArgument, "Unsupported auth_method in M1"));
        return;
    }

    wipe_config_secrets(config);
    if (auth_rc != 0) {
        char* errmsg = nullptr;
        libssh2_session_last_error(session, &errmsg, nullptr, 0);
        fail_with(Error::make(ErrorCode::SshAuthFailed,
                              errmsg ? errmsg : "SSH authentication failed"));
        return;
    }

    channel = libssh2_channel_open_session(session);
    if (!channel) {
        fail_with(Error::make(ErrorCode::SshChannelFailed, "Failed to open SSH session channel"));
        return;
    }

    if (libssh2_channel_request_pty_ex(
            channel, config.term_type.data(), static_cast<unsigned int>(config.term_type.size()),
            nullptr, 0, config.initial_cols, config.initial_rows, 0, 0) != 0) {
        fail_with(Error::make(ErrorCode::SshChannelFailed, "Failed to request PTY"));
        return;
    }

    if (libssh2_channel_shell(channel) != 0) {
        fail_with(Error::make(ErrorCode::SshChannelFailed, "Failed to start remote shell"));
        return;
    }

    if (config.keepalive_interval_sec > 0) {
        libssh2_keepalive_config(session, 1,
                                 static_cast<unsigned int>(config.keepalive_interval_sec));
    }

    libssh2_session_set_blocking(session, 0);
    set_state(SshState::Connected, callbacks);

    if (!config.startup_command.empty()) {
        std::string cmd = config.startup_command;
        if (cmd.back() != '\n' && cmd.back() != '\r') {
            cmd.push_back('\n');
        }
        std::lock_guard lock(tx_mutex_);
        tx_queue_.emplace_back(cmd.begin(), cmd.end());
    }

    std::array<char, 16384> rx_buf{};
    auto last_keepalive = std::chrono::steady_clock::now();
    // libssh2 keeps at most one half-sent packet per session and answers every *other* outbound
    // call with EAGAIN until the call that produced it is repeated. So a write or PTY resize that
    // hit EAGAIN must be resumed before anything else is sent; starting a different one first
    // wedges the session (input and resizes stuck forever) while the socket stays healthy.
    std::vector<std::uint8_t> out_chunk;
    std::size_t out_sent = 0;
    std::optional<std::pair<int, int>> in_flight_resize;

    while (!stop_requested_.load(std::memory_order_acquire)) {
        bool did_work = false;

        // 1. Outbound: finish what is in flight, then take the next resize or stdin chunk.
        bool outbound_blocked = false;
        while (!outbound_blocked && !stop_requested_.load(std::memory_order_acquire)) {
            if (out_chunk.empty() && !in_flight_resize.has_value()) {
                std::lock_guard lock(tx_mutex_);
                if (pending_resize_.has_value()) {
                    in_flight_resize = pending_resize_;
                    pending_resize_.reset();
                } else if (!tx_queue_.empty()) {
                    out_chunk = std::move(tx_queue_.front());
                    tx_queue_.pop_front();
                    out_sent = 0;
                } else {
                    break;
                }
            }

            if (in_flight_resize.has_value()) {
                const int rrc = libssh2_channel_request_pty_size(
                    channel, in_flight_resize->first, in_flight_resize->second);
                if (rrc == LIBSSH2_ERROR_EAGAIN) {
                    outbound_blocked = true;
                } else {
                    // A refused resize is cosmetic; never worth dropping the session over.
                    in_flight_resize.reset();
                    did_work = true;
                }
                continue;
            }

            const ssize_t wrc = libssh2_channel_write(
                channel, reinterpret_cast<const char*>(out_chunk.data() + out_sent),
                out_chunk.size() - out_sent);
            if (wrc > 0) {
                out_sent += static_cast<std::size_t>(wrc);
                did_work = true;
                if (out_sent >= out_chunk.size()) {
                    out_chunk.clear();
                    out_sent = 0;
                }
            } else if (wrc == LIBSSH2_ERROR_EAGAIN || wrc == 0) {
                // 0 means the server's receive window is full (remote program not reading
                // stdin yet, e.g. a big paste): wait for a window adjust, it is not an error.
                outbound_blocked = true;
            } else {
                fail_with(Error::make(ErrorCode::SshChannelFailed, "SSH channel write failed"));
                return;
            }
        }

        // 2. Read stdout and stderr
        for (int stream_id : {0, SSH_EXTENDED_DATA_STDERR}) {
            while (!stop_requested_.load(std::memory_order_acquire)) {
                const ssize_t rrc =
                    libssh2_channel_read_ex(channel, stream_id, rx_buf.data(), rx_buf.size());
                if (rrc > 0) {
                    did_work = true;
                    if (callbacks.on_data) {
                        callbacks.on_data(std::span<const std::uint8_t>(
                            reinterpret_cast<const std::uint8_t*>(rx_buf.data()),
                            static_cast<std::size_t>(rrc)));
                    }
                } else if (rrc == LIBSSH2_ERROR_EAGAIN || rrc == 0) {
                    break;
                } else {
                    fail_with(Error::make(ErrorCode::SshChannelFailed, "SSH channel read failed"));
                    return;
                }
            }
        }

        if (libssh2_channel_eof(channel)) {
            break;
        }

        // 3. Periodic keepalive. Only with nothing in flight and room in the socket buffer: a
        // keepalive that got stuck half-sent would itself block all input until the next one.
        if (config.keepalive_interval_sec > 0 && out_chunk.empty() &&
            !in_flight_resize.has_value()) {
            const auto now = std::chrono::steady_clock::now();
            if (now - last_keepalive >= std::chrono::seconds(config.keepalive_interval_sec) &&
                detail::poll_socket_writable(sock, 0) > 0) {
                int seconds_to_next = 0;
                const int ka_rc = libssh2_keepalive_send(session, &seconds_to_next);
                if (ka_rc < 0 && ka_rc != LIBSSH2_ERROR_EAGAIN) {
                    fail_with(Error::make(ErrorCode::NetworkFailed, "SSH keepalive failed"));
                    return;
                }
                last_keepalive = now;
            }
        }

        if (!did_work) {
            const bool want_write =
                (libssh2_session_block_directions(session) & LIBSSH2_SESSION_BLOCK_OUTBOUND) != 0;
            // Socket activity or a wake (input / resize / stop queued) ends the wait at once;
            // the timeout only paces keepalive checks.
            detail::wait_socket_or_wake(sock, want_write, 50, waker_.get());
        }
    }

    set_state(SshState::Disconnecting, callbacks);
    cleanup();
    set_state(SshState::Disconnected, callbacks);
}

}  // namespace krysh::ssh
