#pragma once

#include "krysh/core/error.hpp"

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace krysh::model {

enum class EntityType {
    Host,
    Group,
    SshKey,
    Identity,
    KnownHost,
    Snippet,
    PortForward,
    Script,
};

enum class SyncState {
    Clean,
    Dirty,
    Conflict,
};

enum class AuthMethod {
    Password,
    PublicKey,
    KeyboardInteractive,
    Agent,
};

enum class SshKeyType {
    Ed25519,
    Ecdsa,
    Rsa,
    Unknown,
};

enum class PortForwardDirection {
    Local,
    Remote,
    Dynamic,
};

struct SyncMeta {
    std::string id;
    std::string vault_id;
    EntityType entity_type = EntityType::Host;
    std::uint32_t schema_version = 1;
    std::uint64_t version = 1;
    std::uint64_t base_version = 0;
    std::int64_t updated_at_ms = 0;
    std::optional<std::int64_t> deleted_at_ms;
    SyncState sync_state = SyncState::Dirty;
};

struct HostEntity {
    static constexpr std::uint32_t kSchemaVersion = 1;

    std::uint32_t schema_version = kSchemaVersion;
    std::string label;
    std::string hostname;
    std::uint16_t port = 22;
    std::string username;
    AuthMethod auth_method = AuthMethod::PublicKey;
    std::optional<std::string> ssh_key_id;
    std::optional<std::string> password;
    std::optional<std::string> group_id;
    std::optional<std::string> jump_host_id;
    std::vector<std::string> tags;
    std::optional<std::string> startup_command;
    std::optional<std::string> notes;
    bool pinned = false;
};

struct GroupEntity {
    static constexpr std::uint32_t kSchemaVersion = 1;

    std::uint32_t schema_version = kSchemaVersion;
    std::string name;
    std::optional<std::string> parent_group_id;
    std::optional<std::string> default_username;
    std::optional<std::uint16_t> default_port;
    std::optional<std::string> default_ssh_key_id;
    std::int32_t sort_order = 0;
};

struct SshKeyEntity {
    static constexpr std::uint32_t kSchemaVersion = 1;

    std::uint32_t schema_version = kSchemaVersion;
    std::string label;
    SshKeyType key_type = SshKeyType::Ed25519;
    std::string private_key_pem;
    std::optional<std::string> public_key_openssh;
    std::optional<std::string> passphrase;
    std::optional<std::string> fingerprint_sha256;
};

struct KnownHostEntity {
    static constexpr std::uint32_t kSchemaVersion = 1;

    std::uint32_t schema_version = kSchemaVersion;
    std::string host_pattern;
    std::uint16_t port = 22;
    std::string algorithm;
    std::string fingerprint_sha256;
    std::string public_key_base64;
    std::int64_t trusted_at_ms = 0;
};

struct SnippetEntity {
    static constexpr std::uint32_t kSchemaVersion = 1;

    std::uint32_t schema_version = kSchemaVersion;
    std::string label;
    std::string category = "General";
    std::string command;
    std::vector<std::string> tags;
};

struct ScriptEntity {
    static constexpr std::uint32_t kSchemaVersion = 1;

    std::uint32_t schema_version = kSchemaVersion;
    std::string label;
    std::string category = "General";
    std::string interpreter = "/bin/bash";
    std::string content;
    std::optional<std::string> description;
    std::vector<std::string> tags;
};

struct PortForwardEntity {
    static constexpr std::uint32_t kSchemaVersion = 1;

    std::uint32_t schema_version = kSchemaVersion;
    std::string label;
    PortForwardDirection direction = PortForwardDirection::Local;
    std::optional<std::string> host_id;
    std::string bind_address = "127.0.0.1";
    std::uint16_t bind_port = 8080;
    std::string target_host = "127.0.0.1";
    std::uint16_t target_port = 80;
};

template <typename T>
struct StoredEntity {
    SyncMeta meta;
    T data;
};

[[nodiscard]] std::string_view to_string(EntityType type) noexcept;
[[nodiscard]] Result<EntityType> entity_type_from_string(std::string_view s);

[[nodiscard]] std::string_view to_string(SyncState state) noexcept;
[[nodiscard]] Result<SyncState> sync_state_from_string(std::string_view s);

[[nodiscard]] std::string_view to_string(AuthMethod method) noexcept;
[[nodiscard]] Result<AuthMethod> auth_method_from_string(std::string_view s);

[[nodiscard]] std::string_view to_string(SshKeyType type) noexcept;
[[nodiscard]] Result<SshKeyType> ssh_key_type_from_string(std::string_view s);

[[nodiscard]] std::string_view to_string(PortForwardDirection dir) noexcept;
[[nodiscard]] Result<PortForwardDirection> port_forward_direction_from_string(std::string_view s);

[[nodiscard]] Result<std::string> to_json(const HostEntity& entity);
[[nodiscard]] Result<HostEntity> host_from_json(std::string_view json_text);

[[nodiscard]] Result<std::string> to_json(const GroupEntity& entity);
[[nodiscard]] Result<GroupEntity> group_from_json(std::string_view json_text);

[[nodiscard]] Result<std::string> to_json(const SshKeyEntity& entity);
[[nodiscard]] Result<SshKeyEntity> ssh_key_from_json(std::string_view json_text);

[[nodiscard]] Result<std::string> to_json(const KnownHostEntity& entity);
[[nodiscard]] Result<KnownHostEntity> known_host_from_json(std::string_view json_text);

[[nodiscard]] Result<std::string> to_json(const SnippetEntity& entity);
[[nodiscard]] Result<SnippetEntity> snippet_from_json(std::string_view json_text);

[[nodiscard]] Result<std::string> to_json(const ScriptEntity& entity);
[[nodiscard]] Result<ScriptEntity> script_from_json(std::string_view json_text);

[[nodiscard]] Result<std::string> to_json(const PortForwardEntity& entity);
[[nodiscard]] Result<PortForwardEntity> port_forward_from_json(std::string_view json_text);

}  // namespace krysh::model
