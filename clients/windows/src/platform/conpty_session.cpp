#include "platform/conpty_session.hpp"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <algorithm>
#include <array>
#include <vector>

namespace krysh::win {

struct ConPtySession::Handles {
    HPCON hpc = nullptr;
    HANDLE pipe_in_write = INVALID_HANDLE_VALUE;
    HANDLE pipe_out_read = INVALID_HANDLE_VALUE;
    PROCESS_INFORMATION proc_info{};
};

namespace {

std::wstring shell_command_line(LocalShellKind kind) {
    switch (kind) {
        case LocalShellKind::PowerShell:
            return L"powershell.exe -NoLogo";
        case LocalShellKind::Cmd:
            return L"cmd.exe";
        case LocalShellKind::Wsl:
            return L"wsl.exe";
    }
    return L"powershell.exe -NoLogo";
}

void close_handle_safe(HANDLE& h) {
    if (h != nullptr && h != INVALID_HANDLE_VALUE) {
        CloseHandle(h);
        h = INVALID_HANDLE_VALUE;
    }
}

}  // namespace

ConPtySession::~ConPtySession() {
    stop();
}

bool ConPtySession::start(LocalShellKind kind,
                          int cols,
                          int rows,
                          DataCallback on_data,
                          ExitCallback on_exit,
                          std::string* out_error) {
    stop();

    HANDLE pipe_in_read = INVALID_HANDLE_VALUE;
    HANDLE pipe_in_write = INVALID_HANDLE_VALUE;
    HANDLE pipe_out_read = INVALID_HANDLE_VALUE;
    HANDLE pipe_out_write = INVALID_HANDLE_VALUE;

    if (!CreatePipe(&pipe_in_read, &pipe_in_write, nullptr, 0) ||
        !CreatePipe(&pipe_out_read, &pipe_out_write, nullptr, 0)) {
        close_handle_safe(pipe_in_read);
        close_handle_safe(pipe_in_write);
        close_handle_safe(pipe_out_read);
        close_handle_safe(pipe_out_write);
        if (out_error) *out_error = "CreatePipe failed";
        return false;
    }

    COORD size{};
    size.X = static_cast<SHORT>(std::clamp(cols, 10, 500));
    size.Y = static_cast<SHORT>(std::clamp(rows, 4, 300));

    HPCON hpc = nullptr;
    const HRESULT hr = CreatePseudoConsole(size, pipe_in_read, pipe_out_write, 0, &hpc);
    // Close the child-side pipe ends immediately after CreatePseudoConsole duplicates them.
    close_handle_safe(pipe_in_read);
    close_handle_safe(pipe_out_write);

    if (FAILED(hr) || !hpc) {
        close_handle_safe(pipe_in_write);
        close_handle_safe(pipe_out_read);
        if (out_error) *out_error = "CreatePseudoConsole failed";
        return false;
    }

    SIZE_T attr_size = 0;
    InitializeProcThreadAttributeList(nullptr, 1, 0, &attr_size);
    std::vector<std::uint8_t> attr_buf(attr_size);
    auto* attr_list = reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(attr_buf.data());
    if (!InitializeProcThreadAttributeList(attr_list, 1, 0, &attr_size)) {
        ClosePseudoConsole(hpc);
        close_handle_safe(pipe_in_write);
        close_handle_safe(pipe_out_read);
        if (out_error) *out_error = "InitializeProcThreadAttributeList failed";
        return false;
    }
    if (!UpdateProcThreadAttribute(attr_list, 0, PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE, hpc,
                                   sizeof(HPCON), nullptr, nullptr)) {
        DeleteProcThreadAttributeList(attr_list);
        ClosePseudoConsole(hpc);
        close_handle_safe(pipe_in_write);
        close_handle_safe(pipe_out_read);
        if (out_error) *out_error = "UpdateProcThreadAttribute failed";
        return false;
    }

    STARTUPINFOEXW si{};
    si.StartupInfo.cb = sizeof(STARTUPINFOEXW);
    si.lpAttributeList = attr_list;

    PROCESS_INFORMATION pi{};
    std::wstring cmd = shell_command_line(kind);
    const BOOL created = CreateProcessW(
        nullptr, cmd.data(), nullptr, nullptr, FALSE, EXTENDED_STARTUPINFO_PRESENT, nullptr, nullptr,
        &si.StartupInfo, &pi);

    DeleteProcThreadAttributeList(attr_list);

    if (!created) {
        ClosePseudoConsole(hpc);
        close_handle_safe(pipe_in_write);
        close_handle_safe(pipe_out_read);
        if (out_error) *out_error = "Failed to launch local shell process";
        return false;
    }

    handles_ = new Handles{hpc, pipe_in_write, pipe_out_read, pi};
    stopping_.store(false, std::memory_order_release);
    running_.store(true, std::memory_order_release);
    {
        std::lock_guard tx_lock(tx_mutex_);
        tx_queue_.clear();
    }

    Handles* reader_handles = handles_;
    write_thread_ = std::thread([this, reader_handles]() {
        while (true) {
            std::vector<std::uint8_t> chunk;
            {
                std::unique_lock lock(tx_mutex_);
                tx_cv_.wait(lock, [this]() {
                    return stopping_.load(std::memory_order_acquire) || !tx_queue_.empty();
                });
                if (stopping_.load(std::memory_order_acquire)) {
                    break;
                }
                chunk = std::move(tx_queue_.front());
                tx_queue_.pop_front();
            }
            std::size_t off = 0;
            while (off < chunk.size() && !stopping_.load(std::memory_order_acquire)) {
                DWORD written = 0;
                const DWORD to_write = static_cast<DWORD>(chunk.size() - off);
                if (!WriteFile(reader_handles->pipe_in_write, chunk.data() + off, to_write, &written,
                               nullptr) ||
                    written == 0) {
                    return;
                }
                off += written;
            }
        }
    });

    read_thread_ = std::thread([this, reader_handles, on_data = std::move(on_data),
                                on_exit = std::move(on_exit)]() {
        // Keep draining pipe_out_read until EOF even when stopping_ is set, because
        // Windows ClosePseudoConsole blocks until all pending ConPTY output is read.
        std::array<std::uint8_t, 16384> buf{};
        while (true) {
            DWORD bytes_read = 0;
            const BOOL ok = ReadFile(reader_handles->pipe_out_read, buf.data(),
                                     static_cast<DWORD>(buf.size()), &bytes_read, nullptr);
            if (!ok || bytes_read == 0) {
                break;
            }
            if (on_data && !stopping_.load(std::memory_order_acquire)) {
                on_data(std::span<const std::uint8_t>(buf.data(), bytes_read));
            }
        }

        DWORD exit_code = 0;
        if (!stopping_.load(std::memory_order_acquire) && reader_handles->proc_info.hProcess) {
            WaitForSingleObject(reader_handles->proc_info.hProcess, 200);
            GetExitCodeProcess(reader_handles->proc_info.hProcess, &exit_code);
        }
        running_.store(false, std::memory_order_release);
        if (on_exit && !stopping_.load(std::memory_order_acquire)) {
            on_exit(static_cast<int>(exit_code));
        }
    });

    return true;
}

void ConPtySession::write(std::span<const std::uint8_t> bytes) {
    if (bytes.empty() || !running_.load(std::memory_order_acquire) ||
        stopping_.load(std::memory_order_acquire)) {
        return;
    }
    {
        std::lock_guard lock(tx_mutex_);
        tx_queue_.emplace_back(bytes.begin(), bytes.end());
    }
    tx_cv_.notify_one();
}

void ConPtySession::resize(int cols, int rows) {
    if (!running_.load(std::memory_order_acquire)) {
        return;
    }
    std::lock_guard lock(io_mutex_);
    if (!handles_ || !handles_->hpc || stopping_.load(std::memory_order_acquire)) {
        return;
    }
    COORD size{};
    size.X = static_cast<SHORT>(std::clamp(cols, 10, 500));
    size.Y = static_cast<SHORT>(std::clamp(rows, 4, 300));
    ResizePseudoConsole(handles_->hpc, size);
}

void ConPtySession::stop() {
    Handles* old_handles = nullptr;
    {
        std::lock_guard lock(io_mutex_);
        if (!handles_) {
            return;
        }
        stopping_.store(true, std::memory_order_release);
        old_handles = handles_;
        handles_ = nullptr;
    }

    // Call ClosePseudoConsole outside io_mutex_ so any concurrent output callback
    // cannot AB-BA deadlock with write() while read_thread_ drains the output pipe.
    if (old_handles->hpc) {
        ClosePseudoConsole(old_handles->hpc);
        old_handles->hpc = nullptr;
    }

    {
        std::lock_guard tx_lock(tx_mutex_);
        tx_queue_.clear();
    }
    tx_cv_.notify_all();
    close_handle_safe(old_handles->pipe_in_write);

    if (write_thread_.joinable() && write_thread_.get_id() != std::this_thread::get_id()) {
        write_thread_.join();
    }
    if (read_thread_.joinable() && read_thread_.get_id() != std::this_thread::get_id()) {
        read_thread_.join();
    }

    if (old_handles->proc_info.hProcess) {
        if (WaitForSingleObject(old_handles->proc_info.hProcess, 200) == WAIT_TIMEOUT) {
            TerminateProcess(old_handles->proc_info.hProcess, 0);
        }
        CloseHandle(old_handles->proc_info.hProcess);
        old_handles->proc_info.hProcess = nullptr;
    }
    if (old_handles->proc_info.hThread) {
        CloseHandle(old_handles->proc_info.hThread);
        old_handles->proc_info.hThread = nullptr;
    }
    close_handle_safe(old_handles->pipe_out_read);

    delete old_handles;
    running_.store(false, std::memory_order_release);
}

}  // namespace krysh::win
