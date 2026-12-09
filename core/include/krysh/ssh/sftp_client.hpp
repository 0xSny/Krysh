#pragma once

#include "krysh/core/error.hpp"
#include "krysh/ssh/ssh_types.hpp"

#include <atomic>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <string>
#include <string_view>
#include <vector>

namespace krysh::ssh {

struct SftpEntry {
    std::string name;
    std::string full_path;
    bool is_dir = false;
    bool is_symlink = false;
    std::uint64_t size = 0;
    std::uint64_t mtime = 0;
    std::uint32_t permissions = 0;
};

/// Synchronous SFTP client (must be driven from a single dedicated worker thread).
class SftpClient {
public:
    using HostKeyVerifyCallback = std::function<bool(const HostKeyInfo&)>;
    using ProgressCallback = std::function<void(std::uint64_t bytes_done, std::uint64_t bytes_total)>;

    SftpClient() = default;
    ~SftpClient();

    SftpClient(const SftpClient&) = delete;
    SftpClient& operator=(const SftpClient&) = delete;
    SftpClient(SftpClient&&) = delete;
    SftpClient& operator=(SftpClient&&) = delete;

    [[nodiscard]] Result<void> connect(SshConnectConfig config,
                                       HostKeyVerifyCallback verify_cb = {});
    void disconnect();
    [[nodiscard]] bool is_connected() const noexcept;

    [[nodiscard]] Result<std::string> real_path(std::string_view remote_path);
    [[nodiscard]] Result<std::vector<SftpEntry>> list_dir(std::string_view remote_dir);

    [[nodiscard]] Result<void> upload_file(const std::filesystem::path& local_path,
                                           std::string_view remote_path,
                                           ProgressCallback progress_cb = {},
                                           const std::atomic<bool>* cancel_flag = nullptr);

    [[nodiscard]] Result<void> download_file(std::string_view remote_path,
                                             const std::filesystem::path& local_path,
                                             ProgressCallback progress_cb = {},
                                             const std::atomic<bool>* cancel_flag = nullptr);

    [[nodiscard]] Result<void> mkdir(std::string_view remote_dir);
    [[nodiscard]] Result<void> remove_file(std::string_view remote_file);
    [[nodiscard]] Result<void> remove_dir(std::string_view remote_dir);
    [[nodiscard]] Result<void> rename_path(std::string_view old_path, std::string_view new_path);

private:
    struct Impl;
    Impl* impl_ = nullptr;
};

}  // namespace krysh::ssh
