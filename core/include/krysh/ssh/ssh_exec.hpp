#pragma once

#include "krysh/core/error.hpp"
#include "krysh/ssh/ssh_types.hpp"

#include <atomic>
#include <functional>
#include <string>
#include <string_view>

namespace krysh::ssh {

using HostKeyVerifyCallback = std::function<bool(const HostKeyInfo&)>;

struct SshExecRequest {
    SshConnectConfig ssh_config;
    std::string command;
    std::string stdin_data;
    int command_timeout_ms = 0;  // 0 = no execution timeout (cancel_flag still applies)
};

struct SshExecResult {
    int exit_status = -1;
    std::string exit_signal;
    std::string stdout_data;
    std::string stderr_data;
};

struct SshExecCallbacks {
    HostKeyVerifyCallback on_verify_host_key;
    std::function<void(std::string_view)> on_stdout;
    std::function<void(std::string_view)> on_stderr;
};

enum class DeployKeyStatus {
    Added = 0,
    AlreadyExists,
};

/// Executes a remote command over SSH (supports jump hosts, host-key verification, stdin streaming,
/// real-time stdout/stderr callbacks, and cooperative cancellation via cancel_flag).
[[nodiscard]] Result<SshExecResult> execute_ssh_command(
    SshExecRequest request,
    SshExecCallbacks callbacks,
    const std::atomic<bool>* cancel_flag = nullptr);

/// Safely installs a single-line OpenSSH public key into the remote user's ~/.ssh/authorized_keys
/// by passing the validated key via stdin rather than interpolating it into the shell command.
[[nodiscard]] Result<DeployKeyStatus> deploy_authorized_key(
    SshConnectConfig config,
    std::string_view public_key_line,
    HostKeyVerifyCallback verify_cb,
    const std::atomic<bool>* cancel_flag = nullptr);

}  // namespace krysh::ssh
