#pragma once

#include "krysh/core/error.hpp"
#include "krysh/ssh/ssh_types.hpp"

#include <atomic>
#include <cstdint>
#include <deque>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

namespace krysh::ssh {

namespace detail {
class SocketWaker;
}

class SshSession {
public:
    SshSession();
    ~SshSession();

    SshSession(const SshSession&) = delete;
    SshSession& operator=(const SshSession&) = delete;
    SshSession(SshSession&&) = delete;
    SshSession& operator=(SshSession&&) = delete;

    [[nodiscard]] Result<void> connect(SshConnectConfig config, SshCallbacks callbacks);
    void write(std::span<const std::uint8_t> bytes);
    void write(std::string_view text);
    void resize(int cols, int rows);
    void disconnect();

    [[nodiscard]] SshState state() const noexcept;

private:
    void worker_main(SshConnectConfig config, SshCallbacks callbacks);
    void set_state(SshState next, const SshCallbacks& callbacks);

    std::atomic<SshState> state_{SshState::Disconnected};
    std::atomic<bool> stop_requested_{false};

    std::mutex tx_mutex_;
    std::deque<std::vector<std::uint8_t>> tx_queue_;
    std::optional<std::pair<int, int>> pending_resize_;

    std::mutex thread_mutex_;
    std::thread worker_thread_;

    /// Wakes the worker's idle socket wait when input, a resize or a stop is queued, so
    /// keystrokes go out immediately instead of on the next poll timeout.
    std::unique_ptr<detail::SocketWaker> waker_;
};

}  // namespace krysh::ssh
