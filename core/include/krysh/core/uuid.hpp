#pragma once

#include <string>
#include <string_view>

namespace krysh {

/// Generates an RFC 9562 UUIDv7 string (lowercase canonical 8-4-4-4-12 format),
/// monotonic within the same millisecond.
[[nodiscard]] std::string generate_uuid_v7();

/// Checks whether a string is a valid canonical UUID (8-4-4-4-12 hex).
[[nodiscard]] bool is_valid_uuid(std::string_view uuid) noexcept;

}  // namespace krysh
