#pragma once

#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <functional>
#include <mutex>
#include <span>
#include <string>
#include <thread>
#include <vector>

namespace krysh::win {

enum class LocalShellKind {
    PowerShell = 0,
    Cmd,
    Wsl,
};

class ConPtySession {
public:
    using DataCallback = std::function<void(std::span<const std::uint8_t>)>;
    using ExitCallback = std::function<void(int exit_code)>;

    ConPtySession() = default;
    ~ConPtySession();

    ConPtySession(const ConPtySession&) = delete;
    ConPtySession& operator=(const ConPtySession&) = delete;
    ConPtySession(ConPtySession&&) = delete;
    ConPtySession& operator=(ConPtySession&&) = delete;

    bool start(LocalShellKind kind,
               int cols,
               int rows,
               DataCallback on_data,
               ExitCallback on_exit,
               std::string* out_error = nullptr);

    void write(std::span<const std::uint8_t> bytes);
    void resize(int cols, int rows);
    void stop();

    [[nodiscard]] bool is_running() const noexcept {
        return running_.load(std::memory_order_acquire);
    }

private:
    struct Handles;
    Handles* handles_ = nullptr;
    std::atomic<bool> running_{false};
    std::atomic<bool> stopping_{false};
    std::mutex io_mutex_;
    std::mutex tx_mutex_;
    std::condition_variable tx_cv_;
    std::deque<std::vector<std::uint8_t>> tx_queue_;
    std::thread read_thread_;
    std::thread write_thread_;
};

}  // namespace krysh::win
