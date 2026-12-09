#include "krysh/core/uuid.hpp"

#include <array>
#include <cctype>
#include <chrono>
#include <cstdint>
#include <mutex>
#include <sodium.h>

namespace krysh {
namespace {

std::mutex g_uuid_mutex;
std::uint64_t g_last_ms = 0;
std::uint16_t g_last_seq = 0;

bool is_hex_char(char c) noexcept {
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}

}  // namespace

std::string generate_uuid_v7() {
    // Ensure sodium RNG is initialized even if called before explicit init.
    (void)sodium_init();

    std::uint64_t now_ms = 0;
    std::uint16_t seq = 0;
    {
        std::lock_guard lock(g_uuid_mutex);
        const auto now = std::chrono::system_clock::now().time_since_epoch();
        now_ms = static_cast<std::uint64_t>(
            std::chrono::duration_cast<std::chrono::milliseconds>(now).count());

        if (now_ms <= g_last_ms) {
            now_ms = g_last_ms;
            g_last_seq = static_cast<std::uint16_t>((g_last_seq + 1U) & 0x0FFFU);
            if (g_last_seq == 0U) {
                // Sequence wrapped within the same millisecond; advance timestamp by 1ms
                // to preserve strict monotonicity.
                ++now_ms;
                g_last_ms = now_ms;
            }
        } else {
            g_last_ms = now_ms;
            std::uint16_t rand_seed = 0;
            randombytes_buf(&rand_seed, sizeof(rand_seed));
            // Keep top bit of 12-bit sequence clear so there is ample headroom before wrap.
            g_last_seq = static_cast<std::uint16_t>(rand_seed & 0x07FFU);
        }
        seq = g_last_seq;
    }

    std::array<std::uint8_t, 16> bytes{};
    // 48-bit big-endian Unix epoch milliseconds
    bytes[0] = static_cast<std::uint8_t>((now_ms >> 40) & 0xFFU);
    bytes[1] = static_cast<std::uint8_t>((now_ms >> 32) & 0xFFU);
    bytes[2] = static_cast<std::uint8_t>((now_ms >> 24) & 0xFFU);
    bytes[3] = static_cast<std::uint8_t>((now_ms >> 16) & 0xFFU);
    bytes[4] = static_cast<std::uint8_t>((now_ms >> 8) & 0xFFU);
    bytes[5] = static_cast<std::uint8_t>(now_ms & 0xFFU);

    // Version 7 (0b0111) + 12-bit monotonic sequence (rand_a)
    bytes[6] = static_cast<std::uint8_t>(0x70U | ((seq >> 8) & 0x0FU));
    bytes[7] = static_cast<std::uint8_t>(seq & 0xFFU);

    // 62-bit random tail + RFC 4122/9562 variant (0b10)
    randombytes_buf(bytes.data() + 8, 8);
    bytes[8] = static_cast<std::uint8_t>((bytes[8] & 0x3FU) | 0x80U);

    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(36);
    for (std::size_t i = 0; i < bytes.size(); ++i) {
        if (i == 4 || i == 6 || i == 8 || i == 10) {
            out.push_back('-');
        }
        out.push_back(kHex[(bytes[i] >> 4) & 0x0FU]);
        out.push_back(kHex[bytes[i] & 0x0FU]);
    }
    return out;
}

bool is_valid_uuid(std::string_view uuid) noexcept {
    if (uuid.size() != 36) {
        return false;
    }
    for (std::size_t i = 0; i < uuid.size(); ++i) {
        if (i == 8 || i == 13 || i == 18 || i == 23) {
            if (uuid[i] != '-') {
                return false;
            }
        } else if (!is_hex_char(uuid[i])) {
            return false;
        }
    }
    return true;
}

}  // namespace krysh
