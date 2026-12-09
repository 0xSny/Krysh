#include "krysh/ssh/sftp_client.hpp"

#include "krysh/ssh/known_hosts_verifier.hpp"
#include "krysh/ssh/port_forward.hpp"
#include "ssh_common.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <fstream>
#include <libssh2.h>
#include <libssh2_sftp.h>
#include <memory>
#include <sodium.h>

namespace krysh::ssh {
namespace {

using detail::SocketHandle;
using detail::kInvalidSocket;
using detail::close_socket;
using detail::hostkey_type_name;

void wipe_secrets(SshConnectConfig& cfg) {
    detail::wipe_connect_config_secrets(cfg);
}

std::string join_remote_path(std::string_view dir, std::string_view name) {
    if (dir.empty() || dir == "/") {
        return "/" + std::string(name);
    }
    if (dir.back() == '/') {
        return std::string(dir) + std::string(name);
    }
    return std::string(dir) + "/" + std::string(name);
}

}  // namespace

struct SftpClient::Impl {
    SocketHandle sock = kInvalidSocket;
    LIBSSH2_SESSION* session = nullptr;
    LIBSSH2_SFTP* sftp = nullptr;
    std::vector<std::unique_ptr<PortForwardTunnel>> jump_tunnels;
};

SftpClient::~SftpClient() {
    disconnect();
}

bool SftpClient::is_connected() const noexcept {
    return impl_ != nullptr && impl_->sftp != nullptr;
}

void SftpClient::disconnect() {
    if (!impl_) return;
    if (impl_->session) {
        libssh2_session_set_blocking(impl_->session, 1);
        libssh2_session_set_timeout(impl_->session, 500);
    }
    if (impl_->sftp) {
        libssh2_sftp_shutdown(impl_->sftp);
        impl_->sftp = nullptr;
    }
    if (impl_->session) {
        libssh2_session_disconnect(impl_->session, "Normal Shutdown");
        libssh2_session_free(impl_->session);
        impl_->session = nullptr;
    }
    if (impl_->sock != kInvalidSocket) {
        close_socket(impl_->sock);
        impl_->sock = kInvalidSocket;
    }
    while (!impl_->jump_tunnels.empty()) {
        impl_->jump_tunnels.back()->stop();
        impl_->jump_tunnels.pop_back();
    }
    delete impl_;
    impl_ = nullptr;
}

Result<void> SftpClient::connect(SshConnectConfig config, HostKeyVerifyCallback verify_cb) {
    if (config.host.empty() || config.port == 0 || config.username.empty()) {
        wipe_secrets(config);
        return std::unexpected(
            Error::make(ErrorCode::InvalidArgument, "SFTP host, port, and username are required"));
    }
    if (!detail::ensure_libssh2_initialized()) {
        wipe_secrets(config);
        return std::unexpected(
            Error::make(ErrorCode::CryptoInitFailed, "Failed to initialize libssh2"));
    }

    disconnect();
    auto* impl = new Impl();

    if (!config.jump_hosts.empty()) {
        std::string prev_override_host;
        std::uint16_t prev_override_port = 0;

        for (std::size_t idx = 0; idx < config.jump_hosts.size(); ++idx) {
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
            pf_cfg.ssh_config.connect_timeout_ms = config.connect_timeout_ms;
            pf_cfg.ssh_config.connect_host_override = prev_override_host;
            pf_cfg.ssh_config.connect_port_override = prev_override_port;
            pf_cfg.direction = model::PortForwardDirection::Local;
            pf_cfg.bind_address = "127.0.0.1";
            pf_cfg.bind_port = 0;
            pf_cfg.target_host = next_host;
            pf_cfg.target_port = next_port;

            auto tunnel = std::make_unique<PortForwardTunnel>();
            auto tres = tunnel->start(std::move(pf_cfg), verify_cb);
            if (!tres) {
                impl_ = impl;
                disconnect();
                wipe_secrets(config);
                return std::unexpected(tres.error());
            }
            prev_override_host = "127.0.0.1";
            prev_override_port = *tres;
            impl->jump_tunnels.push_back(std::move(tunnel));
        }
        config.connect_host_override = prev_override_host;
        config.connect_port_override = prev_override_port;
    }

    const std::string& tcp_host =
        config.connect_host_override.empty() ? config.host : config.connect_host_override;
    const std::uint16_t tcp_port =
        config.connect_port_override != 0 ? config.connect_port_override : config.port;

    auto sock_res = detail::connect_tcp_interruptible(tcp_host, tcp_port,
                                                      config.connect_timeout_ms, nullptr);
    if (!sock_res) {
        impl_ = impl;
        disconnect();
        wipe_secrets(config);
        return std::unexpected(sock_res.error());
    }

    impl->sock = *sock_res;
    impl->session = libssh2_session_init();
    if (!impl->session) {
        impl_ = impl;
        disconnect();
        wipe_secrets(config);
        return std::unexpected(
            Error::make(ErrorCode::SshHandshakeFailed, "libssh2_session_init failed"));
    }

    libssh2_session_set_blocking(impl->session, 1);
    libssh2_session_set_timeout(impl->session, (std::max)(1000, config.connect_timeout_ms));

    if (libssh2_session_handshake(impl->session, static_cast<libssh2_socket_t>(impl->sock)) != 0) {
        char* errmsg = nullptr;
        libssh2_session_last_error(impl->session, &errmsg, nullptr, 0);
        std::string msg = errmsg ? errmsg : "SSH handshake failed";
        impl_ = impl;
        disconnect();
        wipe_secrets(config);
        return std::unexpected(Error::make(ErrorCode::SshHandshakeFailed, std::move(msg)));
    }

    std::size_t hk_len = 0;
    int hk_type = LIBSSH2_HOSTKEY_TYPE_UNKNOWN;
    const char* hk_ptr = libssh2_session_hostkey(impl->session, &hk_len, &hk_type);
    if (!hk_ptr || hk_len == 0) {
        impl_ = impl;
        disconnect();
        wipe_secrets(config);
        return std::unexpected(
            Error::make(ErrorCode::SshHandshakeFailed, "Empty host key from server"));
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
    if (!verify_cb || !verify_cb(hk_info)) {
        impl_ = impl;
        disconnect();
        wipe_secrets(config);
        return std::unexpected(
            Error::make(ErrorCode::HostKeyRejected, "Host key verification rejected"));
    }

    int auth_rc = LIBSSH2_ERROR_AUTHENTICATION_FAILED;
    if (config.auth_method == model::AuthMethod::Password) {
        auth_rc = libssh2_userauth_password_ex(
            impl->session, config.username.data(), static_cast<unsigned int>(config.username.size()),
            config.password.data(), static_cast<unsigned int>(config.password.size()), nullptr);
    } else if (config.auth_method == model::AuthMethod::PublicKey) {
        const char* pass_ptr = config.passphrase.empty() ? nullptr : config.passphrase.c_str();
        auth_rc = libssh2_userauth_publickey_frommemory(
            impl->session, config.username.data(), static_cast<unsigned int>(config.username.size()),
            nullptr, 0, config.private_key_pem.data(), config.private_key_pem.size(), pass_ptr);
    }
    wipe_secrets(config);

    if (auth_rc != 0) {
        char* errmsg = nullptr;
        libssh2_session_last_error(impl->session, &errmsg, nullptr, 0);
        std::string msg = errmsg ? errmsg : "SFTP authentication failed";
        impl_ = impl;
        disconnect();
        return std::unexpected(Error::make(ErrorCode::SshAuthFailed, std::move(msg)));
    }

    impl->sftp = libssh2_sftp_init(impl->session);
    if (!impl->sftp) {
        impl_ = impl;
        disconnect();
        return std::unexpected(
            Error::make(ErrorCode::SshChannelFailed, "Failed to initialize SFTP subsystem"));
    }

    impl_ = impl;
    return {};
}

Result<std::string> SftpClient::real_path(std::string_view remote_path) {
    if (!is_connected()) {
        return std::unexpected(Error::make(ErrorCode::NetworkFailed, "SFTP is not connected"));
    }
    std::array<char, 4096> target{};
    const int rc = libssh2_sftp_realpath(
        impl_->sftp, std::string(remote_path).c_str(), target.data(),
        static_cast<unsigned int>(target.size()));
    if (rc < 0) {
        return std::unexpected(
            Error::make(ErrorCode::StorageIoFailed, "libssh2_sftp_realpath failed"));
    }
    return std::string(target.data(), static_cast<std::size_t>(rc));
}

Result<std::vector<SftpEntry>> SftpClient::list_dir(std::string_view remote_dir) {
    if (!is_connected()) {
        return std::unexpected(Error::make(ErrorCode::NetworkFailed, "SFTP is not connected"));
    }
    const std::string dir_str(remote_dir);
    LIBSSH2_SFTP_HANDLE* handle = libssh2_sftp_opendir(impl_->sftp, dir_str.c_str());
    if (!handle) {
        return std::unexpected(
            Error::make(ErrorCode::StorageIoFailed, "Failed to open remote directory: " + dir_str));
    }

    std::vector<SftpEntry> entries;
    std::array<char, 1024> name_buf{};
    std::array<char, 2048> long_buf{};
    LIBSSH2_SFTP_ATTRIBUTES attrs{};

    while (true) {
        const int rc = libssh2_sftp_readdir_ex(
            handle, name_buf.data(), static_cast<int>(name_buf.size()), long_buf.data(),
            static_cast<int>(long_buf.size()), &attrs);
        if (rc == 0) {
            break;
        }
        if (rc < 0) {
            libssh2_sftp_closedir(handle);
            return std::unexpected(
                Error::make(ErrorCode::StorageIoFailed, "Failed while reading remote directory"));
        }
        std::string name(name_buf.data(), static_cast<std::size_t>(rc));
        if (name == "." || name == "..") {
            continue;
        }

        SftpEntry e;
        e.name = std::move(name);
        e.full_path = join_remote_path(dir_str, e.name);
        if (attrs.flags & LIBSSH2_SFTP_ATTR_PERMISSIONS) {
            e.is_dir = LIBSSH2_SFTP_S_ISDIR(attrs.permissions);
            e.is_symlink = LIBSSH2_SFTP_S_ISLNK(attrs.permissions);
            e.permissions = attrs.permissions;
        }
        if (e.is_symlink) {
            LIBSSH2_SFTP_ATTRIBUTES target_attrs{};
            if (libssh2_sftp_stat(impl_->sftp, e.full_path.c_str(), &target_attrs) == 0) {
                if ((target_attrs.flags & LIBSSH2_SFTP_ATTR_PERMISSIONS) &&
                    LIBSSH2_SFTP_S_ISDIR(target_attrs.permissions)) {
                    e.is_dir = true;
                }
                if (target_attrs.flags & LIBSSH2_SFTP_ATTR_SIZE) {
                    attrs.filesize = target_attrs.filesize;
                    attrs.flags |= LIBSSH2_SFTP_ATTR_SIZE;
                }
            }
        }
        if (attrs.flags & LIBSSH2_SFTP_ATTR_SIZE) {
            e.size = attrs.filesize;
        }
        if (attrs.flags & LIBSSH2_SFTP_ATTR_ACMODTIME) {
            e.mtime = attrs.mtime;
        }
        entries.push_back(std::move(e));
    }

    libssh2_sftp_closedir(handle);

    std::sort(entries.begin(), entries.end(), [](const SftpEntry& a, const SftpEntry& b) {
        if (a.is_dir != b.is_dir) {
            return a.is_dir > b.is_dir;
        }
        return a.name < b.name;
    });
    return entries;
}

Result<void> SftpClient::upload_file(const std::filesystem::path& local_path,
                                     std::string_view remote_path,
                                     ProgressCallback progress_cb,
                                     const std::atomic<bool>* cancel_flag) {
    if (!is_connected()) {
        return std::unexpected(Error::make(ErrorCode::NetworkFailed, "SFTP is not connected"));
    }

    std::error_code ec;
    const auto file_size = std::filesystem::file_size(local_path, ec);
    const std::uint64_t total = ec ? 0ULL : static_cast<std::uint64_t>(file_size);

    std::ifstream ifs(local_path, std::ios::binary);
    if (!ifs.is_open()) {
        return std::unexpected(
            Error::make(ErrorCode::StorageIoFailed, "Failed to open local file for upload"));
    }

    const std::string remote_str(remote_path);
    LIBSSH2_SFTP_HANDLE* handle = libssh2_sftp_open(
        impl_->sftp, remote_str.c_str(),
        LIBSSH2_FXF_WRITE | LIBSSH2_FXF_CREAT | LIBSSH2_FXF_TRUNC,
        LIBSSH2_SFTP_S_IRUSR | LIBSSH2_SFTP_S_IWUSR | LIBSSH2_SFTP_S_IRGRP | LIBSSH2_SFTP_S_IROTH);
    if (!handle) {
        return std::unexpected(
            Error::make(ErrorCode::StorageIoFailed, "Failed to open remote file for write"));
    }

    std::vector<char> buf(65536);
    std::uint64_t done = 0;
    while (ifs.good()) {
        if (cancel_flag && cancel_flag->load(std::memory_order_acquire)) {
            libssh2_sftp_close(handle);
            return std::unexpected(Error::make(ErrorCode::InvalidArgument, "Upload cancelled"));
        }
        ifs.read(buf.data(), static_cast<std::streamsize>(buf.size()));
        const std::streamsize n = ifs.gcount();
        if (n <= 0) break;

        std::size_t off = 0;
        const std::size_t to_write = static_cast<std::size_t>(n);
        while (off < to_write) {
            if (cancel_flag && cancel_flag->load(std::memory_order_acquire)) {
                libssh2_sftp_close(handle);
                return std::unexpected(Error::make(ErrorCode::InvalidArgument, "Upload cancelled"));
            }
            const ssize_t w = libssh2_sftp_write(handle, buf.data() + off, to_write - off);
            if (w <= 0) {
                libssh2_sftp_close(handle);
                return std::unexpected(
                    Error::make(ErrorCode::StorageIoFailed, "libssh2_sftp_write failed"));
            }
            off += static_cast<std::size_t>(w);
        }
        done += to_write;
        if (progress_cb) {
            progress_cb(done, total);
        }
    }

    if (ifs.bad()) {
        libssh2_sftp_close(handle);
        return std::unexpected(
            Error::make(ErrorCode::StorageIoFailed, "Failed reading local file during upload"));
    }

    if (libssh2_sftp_close(handle) != 0) {
        return std::unexpected(
            Error::make(ErrorCode::StorageIoFailed, "Failed finalizing remote file write"));
    }
    return {};
}

Result<void> SftpClient::download_file(std::string_view remote_path,
                                       const std::filesystem::path& local_path,
                                       ProgressCallback progress_cb,
                                       const std::atomic<bool>* cancel_flag) {
    if (!is_connected()) {
        return std::unexpected(Error::make(ErrorCode::NetworkFailed, "SFTP is not connected"));
    }

    const std::string remote_str(remote_path);
    LIBSSH2_SFTP_ATTRIBUTES attrs{};
    std::uint64_t total = 0;
    if (libssh2_sftp_stat(impl_->sftp, remote_str.c_str(), &attrs) == 0 &&
        (attrs.flags & LIBSSH2_SFTP_ATTR_SIZE)) {
        total = attrs.filesize;
    }

    LIBSSH2_SFTP_HANDLE* handle =
        libssh2_sftp_open(impl_->sftp, remote_str.c_str(), LIBSSH2_FXF_READ, 0);
    if (!handle) {
        return std::unexpected(
            Error::make(ErrorCode::StorageIoFailed, "Failed to open remote file for read"));
    }

    std::filesystem::path part_path = local_path;
    part_path += ".kryshpart";
    std::ofstream ofs(part_path, std::ios::binary | std::ios::trunc);
    if (!ofs.is_open()) {
        libssh2_sftp_close(handle);
        return std::unexpected(
            Error::make(ErrorCode::StorageIoFailed, "Failed to open local file for download"));
    }

    auto cleanup_part = [&]() {
        if (ofs.is_open()) {
            ofs.close();
        }
        std::error_code ec;
        std::filesystem::remove(part_path, ec);
    };

    std::vector<char> buf(65536);
    std::uint64_t done = 0;
    while (true) {
        if (cancel_flag && cancel_flag->load(std::memory_order_acquire)) {
            libssh2_sftp_close(handle);
            cleanup_part();
            return std::unexpected(Error::make(ErrorCode::InvalidArgument, "Download cancelled"));
        }
        const ssize_t r = libssh2_sftp_read(handle, buf.data(), buf.size());
        if (r == 0) {
            break;
        }
        if (r < 0) {
            libssh2_sftp_close(handle);
            cleanup_part();
            return std::unexpected(
                Error::make(ErrorCode::StorageIoFailed, "libssh2_sftp_read failed"));
        }
        ofs.write(buf.data(), r);
        if (!ofs.good()) {
            libssh2_sftp_close(handle);
            cleanup_part();
            return std::unexpected(
                Error::make(ErrorCode::StorageIoFailed, "Failed to write local downloaded file"));
        }
        done += static_cast<std::uint64_t>(r);
        if (progress_cb) {
            progress_cb(done, total);
        }
    }

    ofs.flush();
    const bool write_ok = ofs.good();
    ofs.close();
    const int close_rc = libssh2_sftp_close(handle);
    if (!write_ok || close_rc != 0) {
        cleanup_part();
        return std::unexpected(
            Error::make(ErrorCode::StorageIoFailed, "Failed finalizing downloaded file"));
    }

    std::error_code rename_ec;
    std::filesystem::rename(part_path, local_path, rename_ec);
    if (rename_ec) {
        cleanup_part();
        return std::unexpected(
            Error::make(ErrorCode::StorageIoFailed, "Failed moving downloaded file into place"));
    }
    return {};
}

Result<void> SftpClient::mkdir(std::string_view remote_dir) {
    if (!is_connected()) {
        return std::unexpected(Error::make(ErrorCode::NetworkFailed, "SFTP is not connected"));
    }
    const int rc = libssh2_sftp_mkdir(
        impl_->sftp, std::string(remote_dir).c_str(),
        LIBSSH2_SFTP_S_IRWXU | LIBSSH2_SFTP_S_IRGRP | LIBSSH2_SFTP_S_IXGRP |
            LIBSSH2_SFTP_S_IROTH | LIBSSH2_SFTP_S_IXOTH);
    if (rc != 0) {
        return std::unexpected(
            Error::make(ErrorCode::StorageIoFailed, "Failed to create remote directory"));
    }
    return {};
}

Result<void> SftpClient::remove_file(std::string_view remote_file) {
    if (!is_connected()) {
        return std::unexpected(Error::make(ErrorCode::NetworkFailed, "SFTP is not connected"));
    }
    if (libssh2_sftp_unlink(impl_->sftp, std::string(remote_file).c_str()) != 0) {
        return std::unexpected(
            Error::make(ErrorCode::StorageIoFailed, "Failed to remove remote file"));
    }
    return {};
}

Result<void> SftpClient::remove_dir(std::string_view remote_dir) {
    if (!is_connected()) {
        return std::unexpected(Error::make(ErrorCode::NetworkFailed, "SFTP is not connected"));
    }
    if (libssh2_sftp_rmdir(impl_->sftp, std::string(remote_dir).c_str()) != 0) {
        return std::unexpected(
            Error::make(ErrorCode::StorageIoFailed, "Failed to remove remote directory"));
    }
    return {};
}

Result<void> SftpClient::rename_path(std::string_view old_path, std::string_view new_path) {
    if (!is_connected()) {
        return std::unexpected(Error::make(ErrorCode::NetworkFailed, "SFTP is not connected"));
    }
    if (libssh2_sftp_rename(impl_->sftp, std::string(old_path).c_str(),
                            std::string(new_path).c_str()) != 0) {
        return std::unexpected(
            Error::make(ErrorCode::StorageIoFailed, "Failed to rename remote path"));
    }
    return {};
}

}  // namespace krysh::ssh
