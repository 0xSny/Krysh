#pragma once

#include "krysh/core/error.hpp"
#include "krysh/ssh/ssh_session.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <libssh2.h>
#include <mutex>
#include <sodium.h>
#include <string>
#include <thread>
#include <vector>

#ifdef _WIN32
  #ifndef WIN32_LEAN_AND_MEAN
    #define WIN32_LEAN_AND_MEAN
  #endif
  #ifndef NOMINMAX
    #define NOMINMAX
  #endif
  #include <winsock2.h>
  #include <ws2tcpip.h>
#else
  #include <arpa/inet.h>
  #include <cerrno>
  #include <fcntl.h>
  #include <netdb.h>
  #include <netinet/in.h>
  #include <netinet/tcp.h>
  #include <poll.h>
  #include <sys/socket.h>
  #include <unistd.h>
#endif

namespace krysh::ssh::detail {

#ifdef _WIN32
using SocketHandle = SOCKET;
inline constexpr SocketHandle kInvalidSocket = INVALID_SOCKET;
inline void close_socket(SocketHandle s) {
    if (s != kInvalidSocket) {
        closesocket(s);
    }
}
inline bool set_nonblocking(SocketHandle s, bool nonblock) {
    u_long mode = nonblock ? 1UL : 0UL;
    return ioctlsocket(s, FIONBIO, &mode) == 0;
}
inline bool is_would_block() {
    const int err = WSAGetLastError();
    return err == WSAEWOULDBLOCK || err == WSAEINPROGRESS;
}
inline int poll_socket_writable(SocketHandle s, int timeout_ms) {
    WSAPOLLFD pfd{};
    pfd.fd = s;
    pfd.events = POLLWRNORM;
    const int rc = WSAPoll(&pfd, 1, timeout_ms);
    if (rc <= 0) return rc;
    return (pfd.revents & (POLLWRNORM | POLLERR | POLLHUP)) ? 1 : 0;
}
inline void poll_socket_readable(SocketHandle s, int timeout_ms) {
    WSAPOLLFD pfd{};
    pfd.fd = s;
    pfd.events = POLLRDNORM;
    WSAPoll(&pfd, 1, timeout_ms);
}
/// Sleeps until the socket is readable (or also writable when want_write), or timeout_ms passes.
inline void wait_socket(SocketHandle s, bool want_write, int timeout_ms) {
    WSAPOLLFD pfd{};
    pfd.fd = s;
    pfd.events = static_cast<SHORT>(POLLRDNORM | (want_write ? POLLWRNORM : 0));
    WSAPoll(&pfd, 1, timeout_ms);
}
#else
using SocketHandle = int;
inline constexpr SocketHandle kInvalidSocket = -1;
inline void close_socket(SocketHandle s) {
    if (s != kInvalidSocket) {
        ::close(s);
    }
}
inline bool set_nonblocking(SocketHandle s, bool nonblock) {
    const int flags = fcntl(s, F_GETFL, 0);
    if (flags < 0) return false;
    return fcntl(s, F_SETFL, nonblock ? (flags | O_NONBLOCK) : (flags & ~O_NONBLOCK)) == 0;
}
inline bool is_would_block() {
    return errno == EINPROGRESS || errno == EWOULDBLOCK || errno == EAGAIN;
}
inline int poll_socket_writable(SocketHandle s, int timeout_ms) {
    struct pollfd pfd{};
    pfd.fd = s;
    pfd.events = POLLOUT;
    const int rc = ::poll(&pfd, 1, timeout_ms);
    if (rc <= 0) return rc;
    return (pfd.revents & (POLLOUT | POLLERR | POLLHUP | POLLNVAL)) ? 1 : 0;
}
inline void poll_socket_readable(SocketHandle s, int timeout_ms) {
    struct pollfd pfd{};
    pfd.fd = s;
    pfd.events = POLLIN;
    ::poll(&pfd, 1, timeout_ms);
}
inline void wait_socket(SocketHandle s, bool want_write, int timeout_ms) {
    struct pollfd pfd{};
    pfd.fd = s;
    pfd.events = static_cast<short>(POLLIN | (want_write ? POLLOUT : 0));
    ::poll(&pfd, 1, timeout_ms);
}
#endif

/// Lets other threads cut a worker's socket wait short (e.g. a keystroke was queued) instead
/// of the worker noticing on its next poll timeout. It is a loopback UDP socket connected to
/// itself: WSAPoll cannot wait on pipes, but it can wait on a second socket.
class SocketWaker {
public:
    SocketWaker() {
        SocketHandle s = ::socket(AF_INET, SOCK_DGRAM, 0);
        if (s == kInvalidSocket) {
            return;
        }
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = 0;
        socklen_t len = sizeof(addr);
        if (::bind(s, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) != 0 ||
            ::getsockname(s, reinterpret_cast<sockaddr*>(&addr), &len) != 0 ||
            ::connect(s, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) != 0 ||
            !set_nonblocking(s, true)) {
            close_socket(s);
            return;
        }
        sock_ = s;
    }
    ~SocketWaker() { close_socket(sock_); }
    SocketWaker(const SocketWaker&) = delete;
    SocketWaker& operator=(const SocketWaker&) = delete;

    [[nodiscard]] SocketHandle handle() const noexcept { return sock_; }

    /// Any thread. At most one wake-up datagram is in flight at a time.
    void wake() noexcept {
        if (sock_ == kInvalidSocket || pending_.exchange(true, std::memory_order_acq_rel)) {
            return;
        }
        const char b = 1;
        (void)::send(sock_, &b, 1, 0);
    }

    /// Worker thread, after waking and before it looks at the work queues: anything queued
    /// before a wake() it misses here is still picked up by that queue check.
    void drain() noexcept {
        if (sock_ == kInvalidSocket) {
            return;
        }
        pending_.store(false, std::memory_order_release);
        char buf[64];
        while (::recv(sock_, buf, sizeof(buf), 0) > 0) {
        }
    }

private:
    SocketHandle sock_ = kInvalidSocket;
    std::atomic<bool> pending_{false};
};

/// Like wait_socket, but also returns as soon as `waker` is woken.
inline void wait_socket_or_wake(SocketHandle s, bool want_write, int timeout_ms, SocketWaker* waker) {
    if (!waker || waker->handle() == kInvalidSocket) {
        wait_socket(s, want_write, timeout_ms);
        return;
    }
#ifdef _WIN32
    WSAPOLLFD pfd[2]{};
    pfd[0].fd = s;
    pfd[0].events = static_cast<SHORT>(POLLRDNORM | (want_write ? POLLWRNORM : 0));
    pfd[1].fd = waker->handle();
    pfd[1].events = POLLRDNORM;
    WSAPoll(pfd, 2, timeout_ms);
#else
    struct pollfd pfd[2]{};
    pfd[0].fd = s;
    pfd[0].events = static_cast<short>(POLLIN | (want_write ? POLLOUT : 0));
    pfd[1].fd = waker->handle();
    pfd[1].events = POLLIN;
    ::poll(pfd, 2, timeout_ms);
#endif
    waker->drain();
}

inline bool ensure_libssh2_initialized() {
    static std::once_flag init_once;
    static bool init_ok = false;
    std::call_once(init_once, []() {
#ifdef _WIN32
        WSADATA wsa{};
        if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
            init_ok = false;
            return;
        }
#endif
        init_ok = (libssh2_init(0) == 0);
    });
    return init_ok;
}

inline std::string hostkey_type_name(int type) {
    switch (type) {
        case LIBSSH2_HOSTKEY_TYPE_ED25519: return "ssh-ed25519";
        case LIBSSH2_HOSTKEY_TYPE_ECDSA_256: return "ecdsa-sha2-nistp256";
        case LIBSSH2_HOSTKEY_TYPE_ECDSA_384: return "ecdsa-sha2-nistp384";
        case LIBSSH2_HOSTKEY_TYPE_ECDSA_521: return "ecdsa-sha2-nistp521";
        case LIBSSH2_HOSTKEY_TYPE_RSA: return "ssh-rsa";
        case LIBSSH2_HOSTKEY_TYPE_DSS: return "ssh-dss";
        default: return "unknown";
    }
}

inline void wipe_secret_string(std::string& s) {
    if (!s.empty()) {
        sodium_memzero(s.data(), s.size());
        s.clear();
    }
}

inline void wipe_connect_config_secrets(SshConnectConfig& cfg) {
    wipe_secret_string(cfg.password);
    wipe_secret_string(cfg.private_key_pem);
    wipe_secret_string(cfg.passphrase);
    for (auto& hop : cfg.jump_hosts) {
        wipe_secret_string(hop.password);
        wipe_secret_string(hop.private_key_pem);
        wipe_secret_string(hop.passphrase);
    }
}

/// How long the peer may stay unreachable before the socket errors out. A truly dead peer (Wi-Fi
/// switch, sleep, NAT drop) surfaces within this instead of the OS default of many minutes, while
/// ordinary blips (Wi-Fi roaming, VPN re-handshake, a burst of loss on a long-haul link) are
/// ridden out. 30 s proved too tight: with SSH keepalives always unacknowledged during an outage,
/// five lost retransmissions on a lossy link were enough to kill a healthy session.
inline constexpr int kDeadPeerTimeoutSec = 60;

/// TCP keepalive probes while idle, and a cap on retransmission time while SSH keepalives / user
/// input are unacknowledged; both bounded by kDeadPeerTimeoutSec.
inline void apply_dead_peer_detection(SocketHandle s) {
    int on = 1;
    setsockopt(s, SOL_SOCKET, SO_KEEPALIVE, reinterpret_cast<const char*>(&on), sizeof(on));
    // idle 30 s, then 3 probes 10 s apart = 60 s. Probes also keep NAT mappings warm.
#if defined(TCP_KEEPIDLE)
    int idle = 30;
    setsockopt(s, IPPROTO_TCP, TCP_KEEPIDLE, reinterpret_cast<const char*>(&idle), sizeof(idle));
#elif defined(TCP_KEEPALIVE)
    int idle = 30;
    setsockopt(s, IPPROTO_TCP, TCP_KEEPALIVE, reinterpret_cast<const char*>(&idle), sizeof(idle));
#endif
#if defined(TCP_KEEPINTVL)
    int intvl = 10;
    setsockopt(s, IPPROTO_TCP, TCP_KEEPINTVL, reinterpret_cast<const char*>(&intvl), sizeof(intvl));
#endif
#if defined(TCP_KEEPCNT)
    int cnt = 3;
    setsockopt(s, IPPROTO_TCP, TCP_KEEPCNT, reinterpret_cast<const char*>(&cnt), sizeof(cnt));
#endif
#if defined(_WIN32) && defined(TCP_MAXRT)
    int maxrt = kDeadPeerTimeoutSec;  // seconds
    setsockopt(s, IPPROTO_TCP, TCP_MAXRT, reinterpret_cast<const char*>(&maxrt), sizeof(maxrt));
#elif defined(TCP_USER_TIMEOUT)
    unsigned int user_timeout_ms = kDeadPeerTimeoutSec * 1000;
    setsockopt(s, IPPROTO_TCP, TCP_USER_TIMEOUT, reinterpret_cast<const char*>(&user_timeout_ms),
               sizeof(user_timeout_ms));
#endif
}

inline Result<SocketHandle> connect_tcp_interruptible(const std::string& host,
                                                      std::uint16_t port,
                                                      int timeout_ms,
                                                      const std::atomic<bool>* stop_requested) {
    struct addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;

    const std::string port_str = std::to_string(port);
    struct addrinfo* res = nullptr;
    if (getaddrinfo(host.c_str(), port_str.c_str(), &hints, &res) != 0 || !res) {
        return std::unexpected(
            Error::make(ErrorCode::NetworkFailed, "Failed to resolve host: " + host));
    }

    SocketHandle sock = kInvalidSocket;
    std::string last_err = "Unable to connect to " + host + ":" + port_str;
    const auto deadline =
        std::chrono::steady_clock::now() + std::chrono::milliseconds((std::max)(500, timeout_ms));

    for (struct addrinfo* p = res; p != nullptr && !(stop_requested && stop_requested->load());
         p = p->ai_next) {
        SocketHandle candidate = socket(p->ai_family, p->ai_socktype, p->ai_protocol);
        if (candidate == kInvalidSocket) continue;
        int nodelay = 1;
        setsockopt(candidate, IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<const char*>(&nodelay),
                   sizeof(nodelay));
        apply_dead_peer_detection(candidate);

        if (!set_nonblocking(candidate, true)) {
            close_socket(candidate);
            continue;
        }

        const int rc = ::connect(candidate, p->ai_addr, static_cast<int>(p->ai_addrlen));
        if (rc == 0) {
            set_nonblocking(candidate, false);
            sock = candidate;
            break;
        }
        if (!is_would_block()) {
            close_socket(candidate);
            continue;
        }

        while (!(stop_requested && stop_requested->load())) {
            const auto now = std::chrono::steady_clock::now();
            if (now >= deadline) {
                last_err = "Connection timed out";
                break;
            }
            const auto rem =
                std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count();
            const int slice_ms = static_cast<int>(std::min<long long>(rem, 50));
            const int pr = poll_socket_writable(candidate, slice_ms);
            if (pr > 0) {
                int so_err = 0;
                socklen_t len = sizeof(so_err);
                getsockopt(candidate, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&so_err), &len);
                if (so_err == 0) {
                    set_nonblocking(candidate, false);
                    sock = candidate;
                }
                break;
            }
            if (pr < 0) {
                break;
            }
        }
        if (sock != kInvalidSocket) break;
        close_socket(candidate);
    }

    freeaddrinfo(res);
    if (sock == kInvalidSocket) {
        return std::unexpected(Error::make(ErrorCode::NetworkFailed, std::move(last_err)));
    }
    return sock;
}

inline void close_channel_nonblocking(LIBSSH2_SESSION* session, LIBSSH2_CHANNEL* ch) {
    if (!ch) return;
    if (session) {
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(150);
        while (libssh2_channel_send_eof(ch) == LIBSSH2_ERROR_EAGAIN &&
               std::chrono::steady_clock::now() < deadline) {
            std::this_thread::sleep_for(std::chrono::milliseconds(2));
        }
        while (libssh2_channel_close(ch) == LIBSSH2_ERROR_EAGAIN &&
               std::chrono::steady_clock::now() < deadline) {
            std::this_thread::sleep_for(std::chrono::milliseconds(2));
        }
    }
    libssh2_channel_free(ch);
}

}  // namespace krysh::ssh::detail
