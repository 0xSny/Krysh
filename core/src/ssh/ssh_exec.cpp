#include "krysh/ssh/ssh_exec.hpp"

#include "krysh/ssh/known_hosts_verifier.hpp"
#include "krysh/ssh/port_forward.hpp"
#include "krysh/ssh/ssh_key_utils.hpp"
#include "ssh_common.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <libssh2.h>
#include <memory>
#include <thread>

namespace krysh::ssh {
namespace {

constexpr std::size_t kMaxBufferedOutputBytes = 2U * 1024U * 1024U;

void append_capped(std::string& target, std::string_view chunk) {
    if (target.size() >= kMaxBufferedOutputBytes || chunk.empty()) {
        return;
    }
    const std::size_t rem = kMaxBufferedOutputBytes - target.size();
    target.append(chunk.substr(0, (std::min)(rem, chunk.size())));
}

}  // namespace

Result<SshExecResult> execute_ssh_command(SshExecRequest request,
                                          SshExecCallbacks callbacks,
                                          const std::atomic<bool>* cancel_flag) {
    auto cleanup_secrets = [&]() { detail::wipe_connect_config_secrets(request.ssh_config); };

    if (request.ssh_config.host.empty() || request.ssh_config.port == 0 ||
        request.ssh_config.username.empty() || request.command.empty()) {
        cleanup_secrets();
        return std::unexpected(Error::make(
            ErrorCode::InvalidArgument, "SSH host, port, username, and command are required"));
    }
    if (!detail::ensure_libssh2_initialized()) {
        cleanup_secrets();
        return std::unexpected(
            Error::make(ErrorCode::CryptoInitFailed, "Failed to initialize libssh2"));
    }

    detail::SocketHandle sock = detail::kInvalidSocket;
    LIBSSH2_SESSION* session = nullptr;
    LIBSSH2_CHANNEL* channel = nullptr;
    std::vector<std::unique_ptr<PortForwardTunnel>> jump_tunnels;

    auto cleanup = [&]() {
        cleanup_secrets();
        if (channel) {
            if (session) {
                libssh2_session_set_blocking(session, 0);
                libssh2_session_set_timeout(session, 500);
            }
            detail::close_channel_nonblocking(session, channel);
            channel = nullptr;
        }
        if (session) {
            libssh2_session_set_blocking(session, 1);
            libssh2_session_set_timeout(session, 500);
            libssh2_session_disconnect(session, "Normal Shutdown");
            libssh2_session_free(session);
            session = nullptr;
        }
        if (sock != detail::kInvalidSocket) {
            detail::close_socket(sock);
            sock = detail::kInvalidSocket;
        }
        while (!jump_tunnels.empty()) {
            jump_tunnels.back()->stop();
            jump_tunnels.pop_back();
        }
    };

    if (!request.ssh_config.jump_hosts.empty()) {
        std::string prev_override_host;
        std::uint16_t prev_override_port = 0;

        for (std::size_t idx = 0; idx < request.ssh_config.jump_hosts.size(); ++idx) {
            if (cancel_flag && cancel_flag->load(std::memory_order_acquire)) {
                cleanup();
                return std::unexpected(Error::make(ErrorCode::NetworkFailed, "Operation cancelled"));
            }
            const auto& hop = request.ssh_config.jump_hosts[idx];
            const std::string& next_host = (idx + 1 < request.ssh_config.jump_hosts.size())
                                               ? request.ssh_config.jump_hosts[idx + 1].host
                                               : request.ssh_config.host;
            const std::uint16_t next_port = (idx + 1 < request.ssh_config.jump_hosts.size())
                                                ? request.ssh_config.jump_hosts[idx + 1].port
                                                : request.ssh_config.port;

            PortForwardConfig pf_cfg;
            pf_cfg.ssh_config.host = hop.host;
            pf_cfg.ssh_config.port = hop.port;
            pf_cfg.ssh_config.username = hop.username;
            pf_cfg.ssh_config.auth_method = hop.auth_method;
            pf_cfg.ssh_config.password = hop.password;
            pf_cfg.ssh_config.private_key_pem = hop.private_key_pem;
            pf_cfg.ssh_config.passphrase = hop.passphrase;
            pf_cfg.ssh_config.connect_timeout_ms = request.ssh_config.connect_timeout_ms;
            pf_cfg.ssh_config.connect_host_override = prev_override_host;
            pf_cfg.ssh_config.connect_port_override = prev_override_port;
            pf_cfg.direction = model::PortForwardDirection::Local;
            pf_cfg.bind_address = "127.0.0.1";
            pf_cfg.bind_port = 0;
            pf_cfg.target_host = next_host;
            pf_cfg.target_port = next_port;

            auto tunnel = std::make_unique<PortForwardTunnel>();
            auto tres = tunnel->start(std::move(pf_cfg), callbacks.on_verify_host_key);
            if (!tres) {
                cleanup();
                return std::unexpected(tres.error());
            }
            prev_override_host = "127.0.0.1";
            prev_override_port = *tres;
            jump_tunnels.push_back(std::move(tunnel));
        }
        request.ssh_config.connect_host_override = prev_override_host;
        request.ssh_config.connect_port_override = prev_override_port;
    }

    const std::string& tcp_host = request.ssh_config.connect_host_override.empty()
                                      ? request.ssh_config.host
                                      : request.ssh_config.connect_host_override;
    const std::uint16_t tcp_port = request.ssh_config.connect_port_override != 0
                                       ? request.ssh_config.connect_port_override
                                       : request.ssh_config.port;

    auto sock_res = detail::connect_tcp_interruptible(
        tcp_host, tcp_port, request.ssh_config.connect_timeout_ms, cancel_flag);
    if (!sock_res) {
        cleanup();
        if (cancel_flag && cancel_flag->load(std::memory_order_acquire)) {
            return std::unexpected(Error::make(ErrorCode::NetworkFailed, "Operation cancelled"));
        }
        return std::unexpected(sock_res.error());
    }
    sock = *sock_res;

    session = libssh2_session_init();
    if (!session) {
        cleanup();
        return std::unexpected(
            Error::make(ErrorCode::SshHandshakeFailed, "libssh2_session_init failed"));
    }

    libssh2_session_set_blocking(session, 1);
    libssh2_session_set_timeout(session, (std::max)(1000, request.ssh_config.connect_timeout_ms));

    if (libssh2_session_handshake(session, static_cast<libssh2_socket_t>(sock)) != 0) {
        char* errmsg = nullptr;
        libssh2_session_last_error(session, &errmsg, nullptr, 0);
        std::string msg = errmsg ? errmsg : "SSH handshake failed";
        cleanup();
        return std::unexpected(Error::make(ErrorCode::SshHandshakeFailed, std::move(msg)));
    }

    std::size_t hk_len = 0;
    int hk_type = LIBSSH2_HOSTKEY_TYPE_UNKNOWN;
    const char* hk_ptr = libssh2_session_hostkey(session, &hk_len, &hk_type);
    if (!hk_ptr || hk_len == 0) {
        cleanup();
        return std::unexpected(
            Error::make(ErrorCode::SshHandshakeFailed, "Empty host key from server"));
    }
    const std::span<const std::uint8_t> hk_span(
        reinterpret_cast<const std::uint8_t*>(hk_ptr), hk_len);
    HostKeyInfo hk_info{
        .host = request.ssh_config.host,
        .port = request.ssh_config.port,
        .algorithm = detail::hostkey_type_name(hk_type),
        .fingerprint_sha256 = compute_sha256_fingerprint(hk_span),
        .public_key_base64 = encode_base64_raw(hk_span),
    };
    if (!callbacks.on_verify_host_key || !callbacks.on_verify_host_key(hk_info)) {
        cleanup();
        return std::unexpected(
            Error::make(ErrorCode::HostKeyRejected, "Host key verification rejected"));
    }

    int auth_rc = LIBSSH2_ERROR_AUTHENTICATION_FAILED;
    if (request.ssh_config.auth_method == model::AuthMethod::Password) {
        auth_rc = libssh2_userauth_password_ex(
            session, request.ssh_config.username.data(),
            static_cast<unsigned int>(request.ssh_config.username.size()),
            request.ssh_config.password.data(),
            static_cast<unsigned int>(request.ssh_config.password.size()), nullptr);
    } else if (request.ssh_config.auth_method == model::AuthMethod::PublicKey) {
        const char* pass_ptr =
            request.ssh_config.passphrase.empty() ? nullptr : request.ssh_config.passphrase.c_str();
        auth_rc = libssh2_userauth_publickey_frommemory(
            session, request.ssh_config.username.data(),
            static_cast<unsigned int>(request.ssh_config.username.size()), nullptr, 0,
            request.ssh_config.private_key_pem.data(), request.ssh_config.private_key_pem.size(),
            pass_ptr);
    }
    cleanup_secrets();

    if (auth_rc != 0) {
        char* errmsg = nullptr;
        libssh2_session_last_error(session, &errmsg, nullptr, 0);
        std::string msg = errmsg ? errmsg : "SSH authentication failed";
        cleanup();
        return std::unexpected(Error::make(ErrorCode::SshAuthFailed, std::move(msg)));
    }

    channel = libssh2_channel_open_session(session);
    if (!channel) {
        char* errmsg = nullptr;
        libssh2_session_last_error(session, &errmsg, nullptr, 0);
        std::string msg = errmsg ? errmsg : "Failed to open SSH exec channel";
        cleanup();
        return std::unexpected(Error::make(ErrorCode::NetworkFailed, std::move(msg)));
    }

    if (libssh2_channel_exec(channel, request.command.c_str()) != 0) {
        char* errmsg = nullptr;
        libssh2_session_last_error(session, &errmsg, nullptr, 0);
        std::string msg = errmsg ? errmsg : "Failed to execute remote command";
        cleanup();
        return std::unexpected(Error::make(ErrorCode::NetworkFailed, std::move(msg)));
    }

    libssh2_session_set_blocking(session, 0);

    SshExecResult result;
    std::size_t stdin_offset = 0;
    bool eof_sent = false;
    std::array<char, 16384> buf{};

    const auto start_tp = std::chrono::steady_clock::now();
    const bool has_timeout = request.command_timeout_ms > 0;
    const auto deadline =
        start_tp + std::chrono::milliseconds((std::max)(100, request.command_timeout_ms));

    while (true) {
        if (cancel_flag && cancel_flag->load(std::memory_order_acquire)) {
            cleanup();
            return std::unexpected(Error::make(ErrorCode::NetworkFailed, "Operation cancelled"));
        }
        if (has_timeout && std::chrono::steady_clock::now() >= deadline) {
            cleanup();
            return std::unexpected(Error::make(ErrorCode::NetworkFailed, "Remote command timed out"));
        }

        bool made_progress = false;

        // Write stdin payload if any remains
        if (!eof_sent && stdin_offset < request.stdin_data.size()) {
            const ssize_t wr = libssh2_channel_write(
                channel, request.stdin_data.data() + stdin_offset,
                request.stdin_data.size() - stdin_offset);
            if (wr > 0) {
                stdin_offset += static_cast<std::size_t>(wr);
                made_progress = true;
            } else if (wr == LIBSSH2_ERROR_CHANNEL_CLOSED || wr == LIBSSH2_ERROR_CHANNEL_EOF_SENT) {
                // Remote exited early before consuming all stdin; finish draining stdout/stderr & exit code.
                stdin_offset = request.stdin_data.size();
                eof_sent = true;
            } else if (wr != LIBSSH2_ERROR_EAGAIN && wr < 0) {
                char* errmsg = nullptr;
                libssh2_session_last_error(session, &errmsg, nullptr, 0);
                std::string msg = errmsg ? errmsg : "Failed writing stdin to SSH channel";
                cleanup();
                return std::unexpected(Error::make(ErrorCode::NetworkFailed, std::move(msg)));
            }
        }
        if (!eof_sent && stdin_offset >= request.stdin_data.size()) {
            const int rc = libssh2_channel_send_eof(channel);
            if (rc == 0) {
                eof_sent = true;
                made_progress = true;
            } else if (rc != LIBSSH2_ERROR_EAGAIN) {
                eof_sent = true;
            }
        }

        // Drain stdout
        while (true) {
            const ssize_t rd = libssh2_channel_read(channel, buf.data(), buf.size());
            if (rd > 0) {
                made_progress = true;
                const std::string_view sv(buf.data(), static_cast<std::size_t>(rd));
                append_capped(result.stdout_data, sv);
                if (callbacks.on_stdout) {
                    callbacks.on_stdout(sv);
                }
            } else if (rd == LIBSSH2_ERROR_EAGAIN || rd == 0) {
                break;
            } else {
                char* errmsg = nullptr;
                libssh2_session_last_error(session, &errmsg, nullptr, 0);
                std::string msg = errmsg ? errmsg : "SSH stdout read failed";
                cleanup();
                return std::unexpected(Error::make(ErrorCode::NetworkFailed, std::move(msg)));
            }
        }

        // Drain stderr
        while (true) {
            const ssize_t rd = libssh2_channel_read_stderr(channel, buf.data(), buf.size());
            if (rd > 0) {
                made_progress = true;
                const std::string_view sv(buf.data(), static_cast<std::size_t>(rd));
                append_capped(result.stderr_data, sv);
                if (callbacks.on_stderr) {
                    callbacks.on_stderr(sv);
                }
            } else if (rd == LIBSSH2_ERROR_EAGAIN || rd == 0) {
                break;
            } else {
                char* errmsg = nullptr;
                libssh2_session_last_error(session, &errmsg, nullptr, 0);
                std::string msg = errmsg ? errmsg : "SSH stderr read failed";
                cleanup();
                return std::unexpected(Error::make(ErrorCode::NetworkFailed, std::move(msg)));
            }
        }

        if (libssh2_channel_eof(channel) == 1) {
            int wait_rc = libssh2_channel_wait_closed(channel);
            if (wait_rc == LIBSSH2_ERROR_EAGAIN) {
                detail::poll_socket_readable(sock, 20);
                continue;
            }
            if (wait_rc < 0) {
                char* errmsg = nullptr;
                libssh2_session_last_error(session, &errmsg, nullptr, 0);
                std::string msg = errmsg ? errmsg : "SSH channel close failed";
                cleanup();
                return std::unexpected(Error::make(ErrorCode::NetworkFailed, std::move(msg)));
            }
            break;
        }

        if (!made_progress) {
            detail::poll_socket_readable(sock, 25);
        }
    }

    result.exit_status = libssh2_channel_get_exit_status(channel);
    char* sig = nullptr;
    std::size_t sig_len = 0;
    if (libssh2_channel_get_exit_signal(channel, &sig, &sig_len, nullptr, nullptr, nullptr,
                                        nullptr) == 0 &&
        sig && sig_len > 0) {
        result.exit_signal.assign(sig, sig_len);
        libssh2_free(session, sig);
    }

    cleanup();
    return result;
}

Result<DeployKeyStatus> deploy_authorized_key(SshConnectConfig config,
                                                std::string_view public_key_line,
                                                HostKeyVerifyCallback verify_cb,
                                                const std::atomic<bool>* cancel_flag) {
    auto parsed = validate_openssh_public_key(public_key_line);
    if (!parsed) {
        detail::wipe_connect_config_secrets(config);
        return std::unexpected(parsed.error());
    }

    // Pass validated single-line public key via stdin so no user input is ever interpolated into sh.
    SshExecRequest req;
    req.ssh_config = std::move(config);
    req.command =
        "sh -c 'umask 077 && [ -n \"$HOME\" ] || HOME=$(cd ~ && pwd) && "
        "mkdir -p \"$HOME/.ssh\" && chmod 700 \"$HOME/.ssh\" && "
        "KEY=$(cat) && [ -n \"$KEY\" ] && set -f && set -- $KEY && set +f && "
        "KTYPE=\"$1\" && KDATA=\"$2\" && [ -n \"$KTYPE\" ] && [ -n \"$KDATA\" ] && "
        "AK=\"$HOME/.ssh/authorized_keys\" && touch \"$AK\" && chmod 600 \"$AK\" && "
        "if awk -v kt=\"$KTYPE\" -v kd=\"$KDATA\" "
        "'\"'\"'/^[[:space:]]*(#|$)/{next} {for(i=1;i<NF;i++) if($i==kt && $(i+1)==kd){found=1; exit 0}} END{exit found?0:1}'\"'\"' \"$AK\"; "
        "then echo KRYSH_KEY_ALREADY_EXISTS; else "
        "( [ ! -s \"$AK\" ] || [ -z \"$(tail -c 1 \"$AK\")\" ] || printf \"\\n\" >> \"$AK\" ) && "
        "printf \"%s\\n\" \"$KEY\" >> \"$AK\" && echo KRYSH_KEY_ADDED; fi'";
    req.stdin_data = parsed->authorized_key_line + "\n";
    req.command_timeout_ms = 20000;

    SshExecCallbacks cbs;
    cbs.on_verify_host_key = std::move(verify_cb);

    auto res = execute_ssh_command(std::move(req), std::move(cbs), cancel_flag);
    if (!res) {
        return std::unexpected(res.error());
    }
    if (res->exit_status != 0) {
        std::string detail_msg = res->stderr_data.empty() ? res->stdout_data : res->stderr_data;
        if (detail_msg.empty()) {
            detail_msg = "Remote command exited with status " + std::to_string(res->exit_status);
        }
        return std::unexpected(Error::make(ErrorCode::NetworkFailed, std::move(detail_msg)));
    }
    if (res->stdout_data.find("KRYSH_KEY_ALREADY_EXISTS") != std::string::npos) {
        return DeployKeyStatus::AlreadyExists;
    }
    if (res->stdout_data.find("KRYSH_KEY_ADDED") != std::string::npos) {
        return DeployKeyStatus::Added;
    }
    return std::unexpected(Error::make(
        ErrorCode::NetworkFailed, "Unexpected response while installing authorized_keys"));
}

}  // namespace krysh::ssh
