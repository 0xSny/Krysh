#pragma once

#include <expected>
#include <string>
#include <string_view>
#include <utility>

namespace krysh {

enum class ErrorCode {
    Ok = 0,
    InvalidArgument,
    CryptoInitFailed,
    CryptoAuthFailed,
    CryptoKdfFailed,
    StorageIoFailed,
    StorageCorrupted,
    NotFound,
    AlreadyExists,
    UnsupportedSchemaVersion,
    SyncConflict,
    SerializationError,
    NetworkFailed,
    SshHandshakeFailed,
    SshAuthFailed,
    HostKeyRejected,
    SshChannelFailed,
};

struct Error {
    ErrorCode code = ErrorCode::Ok;
    std::string message;

    [[nodiscard]] static Error make(ErrorCode code, std::string message) {
        return Error{code, std::move(message)};
    }
};

template <typename T>
using Result = std::expected<T, Error>;

[[nodiscard]] constexpr std::string_view error_code_name(ErrorCode code) noexcept {
    switch (code) {
        case ErrorCode::Ok: return "Ok";
        case ErrorCode::InvalidArgument: return "InvalidArgument";
        case ErrorCode::CryptoInitFailed: return "CryptoInitFailed";
        case ErrorCode::CryptoAuthFailed: return "CryptoAuthFailed";
        case ErrorCode::CryptoKdfFailed: return "CryptoKdfFailed";
        case ErrorCode::StorageIoFailed: return "StorageIoFailed";
        case ErrorCode::StorageCorrupted: return "StorageCorrupted";
        case ErrorCode::NotFound: return "NotFound";
        case ErrorCode::AlreadyExists: return "AlreadyExists";
        case ErrorCode::UnsupportedSchemaVersion: return "UnsupportedSchemaVersion";
        case ErrorCode::SyncConflict: return "SyncConflict";
        case ErrorCode::SerializationError: return "SerializationError";
        case ErrorCode::NetworkFailed: return "NetworkFailed";
        case ErrorCode::SshHandshakeFailed: return "SshHandshakeFailed";
        case ErrorCode::SshAuthFailed: return "SshAuthFailed";
        case ErrorCode::HostKeyRejected: return "HostKeyRejected";
        case ErrorCode::SshChannelFailed: return "SshChannelFailed";
    }
    return "Unknown";
}

}  // namespace krysh
