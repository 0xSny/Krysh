#include "krysh/ssh/port_forward.hpp"

#include "krysh/ssh/known_hosts_verifier.hpp"
#include "ssh_common.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstring>
#include <libssh2.h>
#include <memory>
#include <sodium.h>
#include <vector>

namespace krysh::ssh {
namespace {

using detail::SocketHandle;
using detail::kInvalidSocket;
using detail::close_socket;
using detail::set_nonblocking;
using detail::is_would_block;
using detail::hostkey_type_name;

void wipe_ssh_secrets(SshConnectConfig& cfg) {
    detail::wipe_connect_config_secrets(cfg);
}

Result<std::pair<SocketHandle, std::uint16_t>> bind_local_listener(const std::string& bind_addr,
                                                                   std::uint16_t bind_port) {
    const std::string addr_str = bind_addr.empty() ? "127.0.0.1" : bind_addr;
    struct addrinfo hints{};
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;
    hints.ai_flags = AI_PASSIVE;

    const std::string port_str = std::to_string(bind_port);
    struct addrinfo* res = nullptr;
    if (getaddrinfo(addr_str.c_str(), port_str.c_str(), &hints, &res) != 0 || !res) {
        return std::unexpected(
            Error::make(ErrorCode::NetworkFailed, "Invalid bind address: " + addr_str));
    }

    SocketHandle listener = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
    if (listener == kInvalidSocket) {
        freeaddrinfo(res);
        return std::unexpected(
            Error::make(ErrorCode::NetworkFailed, "Failed to create listener socket"));
    }

#ifdef _WIN32
    int exclusive = 1;
    setsockopt(listener, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, reinterpret_cast<const char*>(&exclusive),
               sizeof(exclusive));
#else
    int reuse = 1;
    setsockopt(listener, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char*>(&reuse),
               sizeof(reuse));
#endif

    if (::bind(listener, res->ai_addr, static_cast<int>(res->ai_addrlen)) != 0 ||
        ::listen(listener, 64) != 0) {
        freeaddrinfo(res);
        close_socket(listener);
        return std::unexpected(Error::make(
            ErrorCode::NetworkFailed,
            "Failed to bind/listen on " + addr_str + ":" + port_str));
    }
    freeaddrinfo(res);

    sockaddr_in sin{};
    socklen_t sin_len = sizeof(sin);
    if (getsockname(listener, reinterpret_cast<sockaddr*>(&sin), &sin_len) != 0) {
        close_socket(listener);
        return std::unexpected(Error::make(ErrorCode::NetworkFailed, "getsockname failed"));
    }
    const std::uint16_t actual_port = ntohs(sin.sin_port);
    set_nonblocking(listener, true);
    return std::make_pair(listener, actual_port);
}

SocketHandle start_nonblocking_tcp_connect(const std::string& host,
                                           std::uint16_t port,
                                           bool& out_connected_immediately) {
    out_connected_immediately = false;
    struct addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;

    const std::string port_str = std::to_string(port);
    struct addrinfo* res = nullptr;
    if (getaddrinfo(host.c_str(), port_str.c_str(), &hints, &res) != 0 || !res) {
        return kInvalidSocket;
    }

    SocketHandle sock = kInvalidSocket;
    for (struct addrinfo* p = res; p != nullptr; p = p->ai_next) {
        SocketHandle c = socket(p->ai_family, p->ai_socktype, p->ai_protocol);
        if (c == kInvalidSocket) continue;
        int nodelay = 1;
        setsockopt(c, IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<const char*>(&nodelay),
                   sizeof(nodelay));
        set_nonblocking(c, true);
        const int rc = ::connect(c, p->ai_addr, static_cast<int>(p->ai_addrlen));
        if (rc == 0) {
            out_connected_immediately = true;
            sock = c;
            break;
        }
        if (is_would_block()) {
            sock = c;
            break;
        }
        close_socket(c);
    }
    freeaddrinfo(res);
    return sock;
}

}  // namespace

Result<Socks5Target> parse_socks5_connect_request(std::span<const std::uint8_t> req) {
    if (req.size() < 7) {
        return std::unexpected(
            Error::make(ErrorCode::InvalidArgument, "SOCKS5 request too short"));
    }
    if (req[0] != 0x05) {
        return std::unexpected(
            Error::make(ErrorCode::InvalidArgument, "Unsupported SOCKS version"));
    }
    if (req[1] != 0x01) {
        return std::unexpected(
            Error::make(ErrorCode::InvalidArgument, "Only SOCKS5 CONNECT command is supported"));
    }

    const std::uint8_t atyp = req[3];
    std::string host;
    std::size_t port_off = 0;

    if (atyp == 0x01) {
        if (req.size() != 10) {
            return std::unexpected(
                Error::make(ErrorCode::InvalidArgument, "Invalid IPv4 SOCKS5 request length"));
        }
        char buf[INET_ADDRSTRLEN]{};
        if (!inet_ntop(AF_INET, req.data() + 4, buf, sizeof(buf))) {
            return std::unexpected(Error::make(ErrorCode::InvalidArgument, "Invalid IPv4 bytes"));
        }
        host = buf;
        port_off = 8;
    } else if (atyp == 0x03) {
        const std::size_t dom_len = req[4];
        if (dom_len == 0 || req.size() != 4 + 1 + dom_len + 2) {
            return std::unexpected(
                Error::make(ErrorCode::InvalidArgument, "Invalid domain SOCKS5 request length"));
        }
        host.assign(reinterpret_cast<const char*>(req.data() + 5), dom_len);
        port_off = 5 + dom_len;
    } else if (atyp == 0x04) {
        if (req.size() != 22) {
            return std::unexpected(
                Error::make(ErrorCode::InvalidArgument, "Invalid IPv6 SOCKS5 request length"));
        }
        char buf[INET6_ADDRSTRLEN]{};
        if (!inet_ntop(AF_INET6, req.data() + 4, buf, sizeof(buf))) {
            return std::unexpected(Error::make(ErrorCode::InvalidArgument, "Invalid IPv6 bytes"));
        }
        host = buf;
        port_off = 20;
    } else {
        return std::unexpected(
            Error::make(ErrorCode::InvalidArgument, "Unsupported SOCKS5 address type"));
    }

    const std::uint16_t port =
        static_cast<std::uint16_t>((static_cast<std::uint16_t>(req[port_off]) << 8) |
                                   static_cast<std::uint16_t>(req[port_off + 1]));
    if (port == 0) {
        return std::unexpected(
            Error::make(ErrorCode::InvalidArgument, "SOCKS5 target port must not be 0"));
    }
    return Socks5Target{std::move(host), port};
}

struct PortForwardTunnel::Impl {
    SocketHandle ssh_sock = kInvalidSocket;
    SocketHandle listen_sock = kInvalidSocket;
    LIBSSH2_SESSION* session = nullptr;
    LIBSSH2_LISTENER* remote_listener = nullptr;

    ~Impl() {
        if (listen_sock != kInvalidSocket) {
            close_socket(listen_sock);
            listen_sock = kInvalidSocket;
        }
        if (remote_listener) {
            if (session) {
                libssh2_session_set_blocking(session, 1);
                libssh2_session_set_timeout(session, 500);
            }
            libssh2_channel_forward_cancel(remote_listener);
            remote_listener = nullptr;
        }
        if (session) {
            libssh2_session_set_blocking(session, 1);
            libssh2_session_set_timeout(session, 500);
            libssh2_session_disconnect(session, "Tunnel closed");
            libssh2_session_free(session);
            session = nullptr;
        }
        if (ssh_sock != kInvalidSocket) {
            close_socket(ssh_sock);
            ssh_sock = kInvalidSocket;
        }
    }
};

PortForwardTunnel::~PortForwardTunnel() {
    stop();
}

TunnelStats PortForwardTunnel::stats() const noexcept {
    return TunnelStats{
        .running = running_.load(std::memory_order_acquire),
        .active_connections = active_connections_.load(std::memory_order_acquire),
        .bytes_tx = bytes_tx_.load(std::memory_order_acquire),
        .bytes_rx = bytes_rx_.load(std::memory_order_acquire),
        .bound_port = bound_port_.load(std::memory_order_acquire),
    };
}

Result<std::uint16_t> PortForwardTunnel::start(PortForwardConfig config,
                                               HostKeyVerifyCallback verify_cb,
                                               ErrorCallback error_cb) {
    stop();
    if (!detail::ensure_libssh2_initialized()) {
        wipe_ssh_secrets(config.ssh_config);
        return std::unexpected(
            Error::make(ErrorCode::CryptoInitFailed, "Failed to initialize libssh2"));
    }

    const std::string& tcp_host = config.ssh_config.connect_host_override.empty()
                                      ? config.ssh_config.host
                                      : config.ssh_config.connect_host_override;
    const std::uint16_t tcp_port = config.ssh_config.connect_port_override != 0
                                       ? config.ssh_config.connect_port_override
                                       : config.ssh_config.port;

    auto sock_res = detail::connect_tcp_interruptible(
        tcp_host, tcp_port, config.ssh_config.connect_timeout_ms, nullptr);
    if (!sock_res) {
        wipe_ssh_secrets(config.ssh_config);
        return std::unexpected(sock_res.error());
    }

    auto impl = std::make_unique<Impl>();
    impl->ssh_sock = *sock_res;
    impl->session = libssh2_session_init();
    if (!impl->session) {
        wipe_ssh_secrets(config.ssh_config);
        return std::unexpected(
            Error::make(ErrorCode::SshHandshakeFailed, "libssh2_session_init failed"));
    }
    libssh2_session_set_blocking(impl->session, 1);
    libssh2_session_set_timeout(impl->session,
                                (std::max)(1000, config.ssh_config.connect_timeout_ms));

    if (libssh2_session_handshake(impl->session, static_cast<libssh2_socket_t>(impl->ssh_sock)) !=
        0) {
        char* errmsg = nullptr;
        libssh2_session_last_error(impl->session, &errmsg, nullptr, 0);
        wipe_ssh_secrets(config.ssh_config);
        return std::unexpected(Error::make(ErrorCode::SshHandshakeFailed,
                                           errmsg ? errmsg : "SSH handshake failed"));
    }

    std::size_t hk_len = 0;
    int hk_type = LIBSSH2_HOSTKEY_TYPE_UNKNOWN;
    const char* hk_ptr = libssh2_session_hostkey(impl->session, &hk_len, &hk_type);
    if (!hk_ptr || hk_len == 0) {
        wipe_ssh_secrets(config.ssh_config);
        return std::unexpected(
            Error::make(ErrorCode::SshHandshakeFailed, "Server presented empty host key"));
    }
    const std::span<const std::uint8_t> hk_span(
        reinterpret_cast<const std::uint8_t*>(hk_ptr), hk_len);
    HostKeyInfo hk_info{
        .host = config.ssh_config.host,
        .port = config.ssh_config.port,
        .algorithm = hostkey_type_name(hk_type),
        .fingerprint_sha256 = compute_sha256_fingerprint(hk_span),
        .public_key_base64 = encode_base64_raw(hk_span),
    };
    if (!verify_cb || !verify_cb(hk_info)) {
        wipe_ssh_secrets(config.ssh_config);
        return std::unexpected(
            Error::make(ErrorCode::HostKeyRejected, "Host key verification rejected"));
    }

    int auth_rc = LIBSSH2_ERROR_AUTHENTICATION_FAILED;
    if (config.ssh_config.auth_method == model::AuthMethod::Password) {
        auth_rc = libssh2_userauth_password_ex(
            impl->session, config.ssh_config.username.data(),
            static_cast<unsigned int>(config.ssh_config.username.size()),
            config.ssh_config.password.data(),
            static_cast<unsigned int>(config.ssh_config.password.size()), nullptr);
    } else if (config.ssh_config.auth_method == model::AuthMethod::PublicKey) {
        const char* pass_ptr =
            config.ssh_config.passphrase.empty() ? nullptr : config.ssh_config.passphrase.c_str();
        auth_rc = libssh2_userauth_publickey_frommemory(
            impl->session, config.ssh_config.username.data(),
            static_cast<unsigned int>(config.ssh_config.username.size()), nullptr, 0,
            config.ssh_config.private_key_pem.data(), config.ssh_config.private_key_pem.size(),
            pass_ptr);
    }
    wipe_ssh_secrets(config.ssh_config);

    if (auth_rc != 0) {
        char* errmsg = nullptr;
        libssh2_session_last_error(impl->session, &errmsg, nullptr, 0);
        return std::unexpected(
            Error::make(ErrorCode::SshAuthFailed, errmsg ? errmsg : "Tunnel auth failed"));
    }

    std::uint16_t actual_bound_port = 0;
    if (config.direction == model::PortForwardDirection::Remote) {
        int actual_remote_port = static_cast<int>(config.bind_port);
        const char* bind_host =
            config.bind_address.empty() ? "127.0.0.1" : config.bind_address.c_str();
        impl->remote_listener = libssh2_channel_forward_listen_ex(
            impl->session, bind_host, static_cast<int>(config.bind_port), &actual_remote_port, 16);
        if (!impl->remote_listener) {
            char* errmsg = nullptr;
            libssh2_session_last_error(impl->session, &errmsg, nullptr, 0);
            return std::unexpected(Error::make(
                ErrorCode::SshChannelFailed,
                errmsg ? errmsg : "Remote port forward listen failed"));
        }
        actual_bound_port = static_cast<std::uint16_t>(
            actual_remote_port > 0 ? actual_remote_port : config.bind_port);
    } else {
        auto listen_res = bind_local_listener(config.bind_address, config.bind_port);
        if (!listen_res) {
            return std::unexpected(listen_res.error());
        }
        impl->listen_sock = listen_res->first;
        actual_bound_port = listen_res->second;
    }

    libssh2_keepalive_config(
        impl->session, (config.direction == model::PortForwardDirection::Remote) ? 1 : 0, 15);
    libssh2_session_set_blocking(impl->session, 0);

    {
        std::lock_guard lock(lifecycle_mutex_);
        if (worker_thread_.joinable() && worker_thread_.get_id() == std::this_thread::get_id()) {
            return std::unexpected(
                Error::make(ErrorCode::InvalidArgument, "Cannot restart tunnel from worker thread"));
        }
        bound_port_.store(actual_bound_port, std::memory_order_release);
        stop_requested_.store(false, std::memory_order_release);
        running_.store(true, std::memory_order_release);
        active_connections_.store(0, std::memory_order_release);
        bytes_tx_.store(0, std::memory_order_release);
        bytes_rx_.store(0, std::memory_order_release);

        impl_ = impl.release();
        worker_thread_ = std::thread(&PortForwardTunnel::forward_loop, this, impl_,
                                     std::move(config), std::move(error_cb));
    }
    return actual_bound_port;
}

void PortForwardTunnel::stop() {
    stop_requested_.store(true, std::memory_order_release);
    std::thread to_join;
    Impl* old_impl = nullptr;
    {
        std::lock_guard lock(lifecycle_mutex_);
        if (worker_thread_.joinable()) {
            if (worker_thread_.get_id() == std::this_thread::get_id()) {
                return;
            }
            to_join = std::move(worker_thread_);
        }
        old_impl = impl_;
        impl_ = nullptr;
    }
    if (to_join.joinable()) {
        to_join.join();
    }
    if (old_impl) {
        delete old_impl;
    }
    running_.store(false, std::memory_order_release);
    active_connections_.store(0, std::memory_order_release);
}

void PortForwardTunnel::forward_loop(Impl* impl,
                                     PortForwardConfig config,
                                     ErrorCallback error_cb) {
    enum class ConnStage {
        SocksGreeting,
        SocksRequest,
        OpeningChannel,
        ConnectingTarget,
        Active,
    };
    struct ActiveConn {
        std::uint64_t id = 0;
        SocketHandle sock = kInvalidSocket;
        LIBSSH2_CHANNEL* channel = nullptr;
        ConnStage stage = ConnStage::Active;
        std::string dst_host;
        std::uint16_t dst_port = 0;
        std::vector<std::uint8_t> handshake_buf;
        std::vector<std::uint8_t> pending_to_chan;
        std::vector<std::uint8_t> pending_to_sock;
        std::chrono::steady_clock::time_point stage_deadline{};
        bool sock_eof = false;
        bool chan_eof_sent = false;
        bool chan_eof = false;
        bool sock_shutdown_sent = false;
    };

    std::vector<ActiveConn> conns;
    std::array<char, 16384> buf{};
    std::uint64_t next_conn_id = 1;
    std::uint64_t opening_conn_id = 0;
    bool ssh_idle_unread = false;
    std::string ssh_fatal_error;
    auto last_keepalive = std::chrono::steady_clock::now();

    while (!stop_requested_.load(std::memory_order_acquire) && ssh_fatal_error.empty()) {
        bool did_work = false;
        bool has_pending_handshake = false;

        // 1. Accept new connections (Local/Dynamic from listen_sock, Remote from SSH listener)
        if (config.direction == model::PortForwardDirection::Remote) {
            while (!stop_requested_.load(std::memory_order_acquire) && impl->remote_listener) {
                LIBSSH2_CHANNEL* rch = libssh2_channel_forward_accept(impl->remote_listener);
                if (!rch) {
                    const int rc = libssh2_session_last_errno(impl->session);
                    if (rc != 0 && rc != LIBSSH2_ERROR_EAGAIN) {
                        char* errmsg = nullptr;
                        libssh2_session_last_error(impl->session, &errmsg, nullptr, 0);
                        ssh_fatal_error = errmsg ? errmsg : "SSH remote forward session closed";
                    }
                    break;
                }
                did_work = true;
                bool immediate = false;
                SocketHandle target_sock =
                    start_nonblocking_tcp_connect(config.target_host, config.target_port, immediate);
                if (target_sock == kInvalidSocket) {
                    detail::close_channel_nonblocking(impl->session, rch);
                    continue;
                }
                ActiveConn conn;
                conn.id = next_conn_id++;
                conn.sock = target_sock;
                conn.channel = rch;
                conn.stage = immediate ? ConnStage::Active : ConnStage::ConnectingTarget;
                conn.stage_deadline =
                    std::chrono::steady_clock::now() + std::chrono::seconds(8);
                conns.push_back(std::move(conn));
            }
        } else {
            while (!stop_requested_.load(std::memory_order_acquire) &&
                   impl->listen_sock != kInvalidSocket) {
                SocketHandle accepted = ::accept(impl->listen_sock, nullptr, nullptr);
                if (accepted == kInvalidSocket) {
                    break;
                }
                did_work = true;
                set_nonblocking(accepted, true);

                ActiveConn conn;
                conn.id = next_conn_id++;
                conn.sock = accepted;
                conn.dst_host = config.target_host;
                conn.dst_port = config.target_port;
                conn.stage = (config.direction == model::PortForwardDirection::Dynamic)
                                 ? ConnStage::SocksGreeting
                                 : ConnStage::OpeningChannel;
                conn.stage_deadline =
                    std::chrono::steady_clock::now() + std::chrono::seconds(15);
                conns.push_back(std::move(conn));
            }
        }

        // 2. Advance connection state machines & pump active connections
        const auto now = std::chrono::steady_clock::now();
        for (std::size_t i = 0; i < conns.size();) {
            auto& c = conns[i];
            bool dead = false;

            if (c.stage == ConnStage::SocksGreeting) {
                has_pending_handshake = true;
                if (now >= c.stage_deadline) {
                    dead = true;
                } else {
                    const int r = ::recv(c.sock, buf.data(), 260, 0);
                    if (r > 0) {
                        c.handshake_buf.insert(c.handshake_buf.end(),
                                               reinterpret_cast<const std::uint8_t*>(buf.data()),
                                               reinterpret_cast<const std::uint8_t*>(buf.data() + r));
                        did_work = true;
                    } else if (r == 0 || (r < 0 && !is_would_block())) {
                        dead = true;
                    }
                    if (!dead && c.handshake_buf.size() >= 2) {
                        if (c.handshake_buf[0] != 0x05 || c.handshake_buf[1] == 0) {
                            dead = true;
                        } else {
                            const std::size_t need = 2 + static_cast<std::size_t>(c.handshake_buf[1]);
                            if (c.handshake_buf.size() >= need) {
                                const std::array<std::uint8_t, 2> no_auth{0x05, 0x00};
                                c.pending_to_sock.insert(c.pending_to_sock.end(), no_auth.begin(),
                                                         no_auth.end());
                                c.handshake_buf.erase(c.handshake_buf.begin(),
                                                      c.handshake_buf.begin() +
                                                          static_cast<std::ptrdiff_t>(need));
                                c.stage = ConnStage::SocksRequest;
                            }
                        }
                    }
                }
            }

            if (!dead && !c.pending_to_sock.empty() && c.stage != ConnStage::ConnectingTarget) {
                const int sw = ::send(c.sock, reinterpret_cast<const char*>(c.pending_to_sock.data()),
                                      static_cast<int>(c.pending_to_sock.size()), 0);
                if (sw > 0) {
                    if (c.stage == ConnStage::Active) {
                        bytes_rx_.fetch_add(static_cast<std::uint64_t>(sw), std::memory_order_relaxed);
                    }
                    c.pending_to_sock.erase(c.pending_to_sock.begin(),
                                            c.pending_to_sock.begin() + sw);
                    did_work = true;
                } else if (sw < 0 && !is_would_block()) {
                    dead = true;
                }
            }

            if (!dead && c.stage == ConnStage::SocksRequest) {
                has_pending_handshake = true;
                if (now >= c.stage_deadline) {
                    dead = true;
                } else {
                    const int r = ::recv(c.sock, buf.data(), 512, 0);
                    if (r > 0) {
                        c.handshake_buf.insert(c.handshake_buf.end(),
                                               reinterpret_cast<const std::uint8_t*>(buf.data()),
                                               reinterpret_cast<const std::uint8_t*>(buf.data() + r));
                        did_work = true;
                    } else if (r == 0 || (r < 0 && !is_would_block())) {
                        dead = true;
                    }
                    if (!dead && c.handshake_buf.size() >= 5) {
                        const std::uint8_t atyp = c.handshake_buf[3];
                        std::size_t expected = 0;
                        if (atyp == 0x01) {
                            expected = 10;
                        } else if (atyp == 0x03) {
                            expected = 5 + static_cast<std::size_t>(c.handshake_buf[4]) + 2;
                        } else if (atyp == 0x04) {
                            expected = 22;
                        } else {
                            dead = true;
                        }
                        if (!dead && expected > 0 && c.handshake_buf.size() >= expected) {
                            const auto target_res = parse_socks5_connect_request(
                                std::span<const std::uint8_t>(c.handshake_buf.data(), expected));
                            if (!target_res) {
                                dead = true;
                            } else {
                                c.dst_host = target_res->host;
                                c.dst_port = target_res->port;
                                c.handshake_buf.erase(c.handshake_buf.begin(),
                                                      c.handshake_buf.begin() +
                                                          static_cast<std::ptrdiff_t>(expected));
                                if (!c.handshake_buf.empty()) {
                                    c.pending_to_chan.swap(c.handshake_buf);
                                }
                                c.stage = ConnStage::OpeningChannel;
                                c.stage_deadline = now + std::chrono::seconds(15);
                            }
                        }
                    }
                }
            }

            if (!dead && c.stage == ConnStage::OpeningChannel) {
                has_pending_handshake = true;
                if (now >= c.stage_deadline) {
                    if (opening_conn_id == c.id) {
                        // Timed out mid-EAGAIN leaves libssh2's single direct_state half-open;
                        // abort the tunnel rather than risk cross-routing the next connection.
                        ssh_fatal_error = "SSH channel open timed out";
                    }
                    dead = true;
                } else if (opening_conn_id == 0 || opening_conn_id == c.id) {
                    // libssh2 tracks a single in-flight direct_tcpip_ex state per LIBSSH2_SESSION.
                    opening_conn_id = c.id;
                    ssh_idle_unread = false;
                    LIBSSH2_CHANNEL* ch = libssh2_channel_direct_tcpip_ex(
                        impl->session, c.dst_host.c_str(), static_cast<int>(c.dst_port),
                        "127.0.0.1", 0);
                    if (ch != nullptr) {
                        opening_conn_id = 0;
                        c.channel = ch;
                        c.stage = ConnStage::Active;
                        did_work = true;
                        if (config.direction == model::PortForwardDirection::Dynamic) {
                            const std::array<std::uint8_t, 10> ok_rep{
                                0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0};
                            c.pending_to_sock.insert(c.pending_to_sock.end(), ok_rep.begin(),
                                                     ok_rep.end());
                        }
                    } else if (libssh2_session_last_errno(impl->session) != LIBSSH2_ERROR_EAGAIN) {
                        opening_conn_id = 0;
                        dead = true;
                    }
                }
            }

            if (!dead && c.stage == ConnStage::ConnectingTarget) {
                has_pending_handshake = true;
                if (now >= c.stage_deadline) {
                    dead = true;
                } else if (detail::poll_socket_writable(c.sock, 0) > 0) {
                    int so_err = 0;
                    socklen_t len = sizeof(so_err);
                    getsockopt(c.sock, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&so_err), &len);
                    if (so_err == 0) {
                        c.stage = ConnStage::Active;
                        did_work = true;
                    } else {
                        dead = true;
                    }
                }
            }

            if (!dead && c.stage == ConnStage::Active) {
                ssh_idle_unread = false;
                // Socket -> SSH channel
                if (!c.sock_eof && c.pending_to_chan.empty()) {
                    const int sr = ::recv(c.sock, buf.data(), static_cast<int>(buf.size()), 0);
                    if (sr > 0) {
                        c.pending_to_chan.assign(
                            reinterpret_cast<const std::uint8_t*>(buf.data()),
                            reinterpret_cast<const std::uint8_t*>(buf.data() + sr));
                        did_work = true;
                    } else if (sr == 0) {
                        c.sock_eof = true;
                        did_work = true;
                    } else if (!is_would_block()) {
                        dead = true;
                    }
                }
                if (!dead && !c.pending_to_chan.empty()) {
                    const ssize_t cw = libssh2_channel_write(
                        c.channel, reinterpret_cast<const char*>(c.pending_to_chan.data()),
                        c.pending_to_chan.size());
                    if (cw > 0) {
                        bytes_tx_.fetch_add(static_cast<std::uint64_t>(cw),
                                            std::memory_order_relaxed);
                        c.pending_to_chan.erase(c.pending_to_chan.begin(),
                                                c.pending_to_chan.begin() + cw);
                        did_work = true;
                    } else if (cw != LIBSSH2_ERROR_EAGAIN && cw < 0) {
                        dead = true;
                    }
                }
                if (!dead && c.sock_eof && c.pending_to_chan.empty() && !c.chan_eof_sent) {
                    const int eof_rc = libssh2_channel_send_eof(c.channel);
                    if (eof_rc == 0) {
                        c.chan_eof_sent = true;
                        did_work = true;
                    } else if (eof_rc != LIBSSH2_ERROR_EAGAIN) {
                        c.chan_eof_sent = true;
                    }
                }

                // SSH channel -> Socket
                if (!dead && !c.chan_eof && c.pending_to_sock.empty()) {
                    const ssize_t cr = libssh2_channel_read(c.channel, buf.data(), buf.size());
                    if (cr > 0) {
                        c.pending_to_sock.assign(
                            reinterpret_cast<const std::uint8_t*>(buf.data()),
                            reinterpret_cast<const std::uint8_t*>(buf.data() + cr));
                        did_work = true;
                    } else if (cr == 0 && libssh2_channel_eof(c.channel)) {
                        c.chan_eof = true;
                        did_work = true;
                    } else if (cr < 0 && cr != LIBSSH2_ERROR_EAGAIN) {
                        dead = true;
                    }
                }
                if (!dead && !c.pending_to_sock.empty()) {
                    const int sw =
                        ::send(c.sock, reinterpret_cast<const char*>(c.pending_to_sock.data()),
                               static_cast<int>(c.pending_to_sock.size()), 0);
                    if (sw > 0) {
                        bytes_rx_.fetch_add(static_cast<std::uint64_t>(sw),
                                            std::memory_order_relaxed);
                        c.pending_to_sock.erase(c.pending_to_sock.begin(),
                                                c.pending_to_sock.begin() + sw);
                        did_work = true;
                    } else if (sw < 0 && !is_would_block()) {
                        dead = true;
                    }
                }
                if (!dead && c.chan_eof && c.pending_to_sock.empty() && !c.sock_shutdown_sent) {
#ifdef _WIN32
                    ::shutdown(c.sock, SD_SEND);
#else
                    ::shutdown(c.sock, SHUT_WR);
#endif
                    c.sock_shutdown_sent = true;
                }
                if (!dead && c.sock_eof && c.pending_to_chan.empty() &&
                    c.chan_eof && c.pending_to_sock.empty()) {
                    dead = true;
                }
            }

            if (dead) {
                if (opening_conn_id == c.id) {
                    opening_conn_id = 0;
                }
                if (c.channel) {
                    detail::close_channel_nonblocking(impl->session, c.channel);
                    c.channel = nullptr;
                }
                close_socket(c.sock);
                conns.erase(conns.begin() + static_cast<std::ptrdiff_t>(i));
            } else {
                ++i;
            }
        }

        active_connections_.store(static_cast<std::uint32_t>(conns.size()),
                                  std::memory_order_release);

        // Only when the socket has room: a keepalive stuck half-sent would make libssh2 refuse
        // every channel write (EAGAIN) until the next keepalive, stalling all tunneled traffic.
        if (now - last_keepalive >= std::chrono::seconds(15) &&
            (impl->ssh_sock == kInvalidSocket ||
             detail::poll_socket_writable(impl->ssh_sock, 0) > 0)) {
            int seconds_to_next = 0;
            const int ka_rc = libssh2_keepalive_send(impl->session, &seconds_to_next);
            if (ka_rc < 0 && ka_rc != LIBSSH2_ERROR_EAGAIN) {
                ssh_fatal_error = "SSH tunnel keepalive failed";
                break;
            }
            last_keepalive = now;
        }

        if (!did_work && ssh_fatal_error.empty()) {
            const int wait_ms = has_pending_handshake ? 10 : 50;
            if (conns.empty() && ssh_idle_unread && impl->ssh_sock != kInvalidSocket) {
                char peek = 0;
                const int pr = static_cast<int>(::recv(impl->ssh_sock, &peek, 1, MSG_PEEK));
                if (pr == 0 || (pr < 0 && !is_would_block())) {
                    ssh_fatal_error = "SSH tunnel peer closed connection";
                }
            }
            if (ssh_fatal_error.empty()) {
#ifdef _WIN32
                std::vector<WSAPOLLFD> pfds;
                if (impl->listen_sock != kInvalidSocket) {
                    pfds.push_back(WSAPOLLFD{impl->listen_sock, POLLRDNORM, 0});
                }
                std::size_t ssh_pfd_idx = static_cast<std::size_t>(-1);
                if (impl->ssh_sock != kInvalidSocket && !(conns.empty() && ssh_idle_unread)) {
                    ssh_pfd_idx = pfds.size();
                    pfds.push_back(WSAPOLLFD{impl->ssh_sock, POLLRDNORM, 0});
                }
                for (const auto& c : conns) {
                    if (c.sock != kInvalidSocket) {
                        short ev = c.sock_eof ? 0 : POLLRDNORM;
                        if (c.stage == ConnStage::ConnectingTarget || !c.pending_to_sock.empty()) {
                            ev |= POLLWRNORM;
                        }
                        if (ev != 0) {
                            pfds.push_back(WSAPOLLFD{c.sock, ev, 0});
                        }
                    }
                }
                if (!pfds.empty()) {
                    WSAPoll(pfds.data(), static_cast<ULONG>(pfds.size()), wait_ms);
                    if (ssh_pfd_idx < pfds.size()) {
                        const short rev = pfds[ssh_pfd_idx].revents;
                        if (rev & (POLLERR | POLLHUP | POLLNVAL)) {
                            ssh_fatal_error = "SSH tunnel socket disconnected";
                        } else if ((rev & POLLRDNORM) && conns.empty()) {
                            char peek = 0;
                            const int pr = ::recv(impl->ssh_sock, &peek, 1, MSG_PEEK);
                            if (pr == 0 || (pr < 0 && !is_would_block())) {
                                ssh_fatal_error = "SSH tunnel peer closed connection";
                            } else if (pr > 0) {
                                ssh_idle_unread = true;
                            }
                        }
                    }
                } else {
                    std::this_thread::sleep_for(std::chrono::milliseconds(wait_ms));
                }
#else
                std::vector<struct pollfd> pfds;
                if (impl->listen_sock != kInvalidSocket) {
                    pfds.push_back(struct pollfd{impl->listen_sock, POLLIN, 0});
                }
                std::size_t ssh_pfd_idx = static_cast<std::size_t>(-1);
                if (impl->ssh_sock != kInvalidSocket && !(conns.empty() && ssh_idle_unread)) {
                    ssh_pfd_idx = pfds.size();
                    pfds.push_back(struct pollfd{impl->ssh_sock, POLLIN, 0});
                }
                for (const auto& c : conns) {
                    if (c.sock != kInvalidSocket) {
                        short ev = c.sock_eof ? 0 : POLLIN;
                        if (c.stage == ConnStage::ConnectingTarget || !c.pending_to_sock.empty()) {
                            ev |= POLLOUT;
                        }
                        if (ev != 0) {
                            pfds.push_back(struct pollfd{c.sock, ev, 0});
                        }
                    }
                }
                if (!pfds.empty()) {
                    ::poll(pfds.data(), static_cast<nfds_t>(pfds.size()), wait_ms);
                    if (ssh_pfd_idx < pfds.size()) {
                        const short rev = pfds[ssh_pfd_idx].revents;
                        if (rev & (POLLERR | POLLHUP | POLLNVAL)) {
                            ssh_fatal_error = "SSH tunnel socket disconnected";
                        } else if ((rev & POLLIN) && conns.empty()) {
                            char peek = 0;
                            const int pr = static_cast<int>(::recv(impl->ssh_sock, &peek, 1, MSG_PEEK));
                            if (pr == 0 || (pr < 0 && !is_would_block())) {
                                ssh_fatal_error = "SSH tunnel peer closed connection";
                            } else if (pr > 0) {
                                ssh_idle_unread = true;
                            }
                        }
                    }
                } else {
                    std::this_thread::sleep_for(std::chrono::milliseconds(wait_ms));
                }
#endif
            }
        }
    }

    for (auto& c : conns) {
        if (c.channel) {
            detail::close_channel_nonblocking(impl->session, c.channel);
            c.channel = nullptr;
        }
        close_socket(c.sock);
    }
    conns.clear();
    running_.store(false, std::memory_order_release);
    active_connections_.store(0, std::memory_order_release);
    if (!ssh_fatal_error.empty() && !stop_requested_.load(std::memory_order_acquire) && error_cb) {
        error_cb(Error::make(ErrorCode::NetworkFailed, ssh_fatal_error));
    }
}

}  // namespace krysh::ssh
