#pragma once

#include <cstddef>
#include <cstdint>
#include <sodium.h>
#include <span>
#include <utility>
#include <vector>

namespace krysh {

/// RAII byte buffer that wipes its memory with sodium_memzero on destruction,
/// reset, or move-assignment.
class SecureBuffer {
public:
    SecureBuffer() = default;

    explicit SecureBuffer(std::size_t size) : data_(size, 0) {}

    SecureBuffer(std::span<const std::uint8_t> bytes) : data_(bytes.begin(), bytes.end()) {}

    ~SecureBuffer() { wipe(); }

    SecureBuffer(const SecureBuffer&) = delete;
    SecureBuffer& operator=(const SecureBuffer&) = delete;

    SecureBuffer(SecureBuffer&& other) noexcept : data_(std::move(other.data_)) {
        other.data_.clear();
    }

    SecureBuffer& operator=(SecureBuffer&& other) noexcept {
        if (this != &other) {
            wipe();
            data_ = std::move(other.data_);
            other.data_.clear();
        }
        return *this;
    }

    void wipe() noexcept {
        if (!data_.empty()) {
            sodium_memzero(data_.data(), data_.size());
            data_.clear();
        }
    }

    void resize(std::size_t new_size) {
        wipe();
        data_.assign(new_size, 0);
    }

    [[nodiscard]] SecureBuffer clone() const {
        return SecureBuffer(std::span<const std::uint8_t>(data_.data(), data_.size()));
    }

    [[nodiscard]] std::uint8_t* data() noexcept { return data_.data(); }
    [[nodiscard]] const std::uint8_t* data() const noexcept { return data_.data(); }
    [[nodiscard]] std::size_t size() const noexcept { return data_.size(); }
    [[nodiscard]] bool empty() const noexcept { return data_.empty(); }

    [[nodiscard]] std::span<std::uint8_t> span() noexcept { return data_; }
    [[nodiscard]] std::span<const std::uint8_t> span() const noexcept { return data_; }

private:
    std::vector<std::uint8_t> data_;
};

[[nodiscard]] inline bool constant_time_equals(std::span<const std::uint8_t> a,
                                               std::span<const std::uint8_t> b) noexcept {
    if (a.size() != b.size()) {
        return false;
    }
    if (a.empty()) {
        return true;
    }
    return sodium_memcmp(a.data(), b.data(), a.size()) == 0;
}

}  // namespace krysh
