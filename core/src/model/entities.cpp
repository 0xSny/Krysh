#include "krysh/model/entities.hpp"

#include <nlohmann/json.hpp>

namespace krysh::model {
namespace {

template <typename T>
void set_optional(nlohmann::json& j, const char* key, const std::optional<T>& opt) {
    if (opt.has_value()) {
        j[key] = *opt;
    } else {
        j[key] = nullptr;
    }
}

template <typename T>
std::optional<T> get_optional(const nlohmann::json& j, const char* key) {
    if (!j.contains(key) || j.at(key).is_null()) {
        return std::nullopt;
    }
    return j.at(key).get<T>();
}

Result<std::uint32_t> check_schema_version(const nlohmann::json& j, std::uint32_t max_supported) {
    if (!j.is_object() || !j.contains("schema_version") || !j.at("schema_version").is_number_unsigned()) {
        return std::unexpected(
            Error::make(ErrorCode::SerializationError, "Missing or invalid schema_version"));
    }
    const auto version = j.at("schema_version").get<std::uint32_t>();
    if (version == 0 || version > max_supported) {
        return std::unexpected(Error::make(
            ErrorCode::UnsupportedSchemaVersion,
            "Unsupported entity schema_version: " + std::to_string(version)));
    }
    return version;
}

}  // namespace

std::string_view to_string(EntityType type) noexcept {
    switch (type) {
        case EntityType::Host: return "host";
        case EntityType::Group: return "group";
        case EntityType::SshKey: return "ssh_key";
        case EntityType::Identity: return "identity";
        case EntityType::KnownHost: return "known_host";
        case EntityType::Snippet: return "snippet";
        case EntityType::PortForward: return "port_forward";
        case EntityType::Script: return "script";
    }
    return "host";
}

Result<EntityType> entity_type_from_string(std::string_view s) {
    if (s == "host") return EntityType::Host;
    if (s == "group") return EntityType::Group;
    if (s == "ssh_key") return EntityType::SshKey;
    if (s == "identity") return EntityType::Identity;
    if (s == "known_host") return EntityType::KnownHost;
    if (s == "snippet") return EntityType::Snippet;
    if (s == "port_forward") return EntityType::PortForward;
    if (s == "script") return EntityType::Script;
    return std::unexpected(Error::make(ErrorCode::SerializationError, "Unknown entity_type"));
}

std::string_view to_string(SyncState state) noexcept {
    switch (state) {
        case SyncState::Clean: return "clean";
        case SyncState::Dirty: return "dirty";
        case SyncState::Conflict: return "conflict";
    }
    return "dirty";
}

Result<SyncState> sync_state_from_string(std::string_view s) {
    if (s == "clean") return SyncState::Clean;
    if (s == "dirty") return SyncState::Dirty;
    if (s == "conflict") return SyncState::Conflict;
    return std::unexpected(Error::make(ErrorCode::SerializationError, "Unknown sync_state"));
}

std::string_view to_string(AuthMethod method) noexcept {
    switch (method) {
        case AuthMethod::Password: return "password";
        case AuthMethod::PublicKey: return "public_key";
        case AuthMethod::KeyboardInteractive: return "keyboard_interactive";
        case AuthMethod::Agent: return "agent";
    }
    return "public_key";
}

Result<AuthMethod> auth_method_from_string(std::string_view s) {
    if (s == "password") return AuthMethod::Password;
    if (s == "public_key") return AuthMethod::PublicKey;
    if (s == "keyboard_interactive") return AuthMethod::KeyboardInteractive;
    if (s == "agent") return AuthMethod::Agent;
    return std::unexpected(Error::make(ErrorCode::SerializationError, "Unknown auth_method"));
}

std::string_view to_string(SshKeyType type) noexcept {
    switch (type) {
        case SshKeyType::Ed25519: return "ed25519";
        case SshKeyType::Ecdsa: return "ecdsa";
        case SshKeyType::Rsa: return "rsa";
        case SshKeyType::Unknown: return "unknown";
    }
    return "unknown";
}

Result<SshKeyType> ssh_key_type_from_string(std::string_view s) {
    if (s == "ed25519") return SshKeyType::Ed25519;
    if (s == "ecdsa") return SshKeyType::Ecdsa;
    if (s == "rsa") return SshKeyType::Rsa;
    if (s == "unknown") return SshKeyType::Unknown;
    return std::unexpected(Error::make(ErrorCode::SerializationError, "Unknown ssh key_type"));
}

std::string_view to_string(PortForwardDirection dir) noexcept {
    switch (dir) {
        case PortForwardDirection::Local: return "local";
        case PortForwardDirection::Remote: return "remote";
        case PortForwardDirection::Dynamic: return "dynamic";
    }
    return "local";
}

Result<PortForwardDirection> port_forward_direction_from_string(std::string_view s) {
    if (s == "local") return PortForwardDirection::Local;
    if (s == "remote") return PortForwardDirection::Remote;
    if (s == "dynamic") return PortForwardDirection::Dynamic;
    return std::unexpected(
        Error::make(ErrorCode::SerializationError, "Unknown port_forward direction"));
}

Result<std::uint16_t> parse_port_checked(const nlohmann::json& j,
                                         const char* key,
                                         std::uint16_t default_val,
                                         bool allow_zero = false) {
    if (!j.contains(key) || j.at(key).is_null()) {
        return default_val;
    }
    const auto& val = j.at(key);
    if (!val.is_number_integer()) {
        return std::unexpected(
            Error::make(ErrorCode::InvalidArgument, std::string(key) + " must be an integer"));
    }
    const std::int64_t num = val.get<std::int64_t>();
    const std::int64_t min_port = allow_zero ? 0 : 1;
    if (num < min_port || num > 65535) {
        return std::unexpected(
            Error::make(ErrorCode::InvalidArgument,
                        std::string(key) + " out of valid port range"));
    }
    return static_cast<std::uint16_t>(num);
}

Result<std::string> to_json(const HostEntity& entity) {
    if (entity.label.empty() || entity.hostname.empty() || entity.port == 0) {
        return std::unexpected(
            Error::make(ErrorCode::InvalidArgument, "Host label, hostname, and port are required"));
    }
    try {
        nlohmann::json j{
            {"schema_version", entity.schema_version},
            {"label", entity.label},
            {"hostname", entity.hostname},
            {"port", entity.port},
            {"username", entity.username},
            {"auth_method", to_string(entity.auth_method)},
            {"tags", entity.tags},
            {"pinned", entity.pinned},
        };
        set_optional(j, "ssh_key_id", entity.ssh_key_id);
        set_optional(j, "password", entity.password);
        set_optional(j, "group_id", entity.group_id);
        set_optional(j, "jump_host_id", entity.jump_host_id);
        set_optional(j, "startup_command", entity.startup_command);
        set_optional(j, "notes", entity.notes);
        return j.dump();
    } catch (const std::exception& ex) {
        return std::unexpected(Error::make(ErrorCode::SerializationError, ex.what()));
    }
}

Result<HostEntity> host_from_json(std::string_view json_text) {
    try {
        const nlohmann::json j = nlohmann::json::parse(json_text);
        auto ver = check_schema_version(j, HostEntity::kSchemaVersion);
        if (!ver) return std::unexpected(ver.error());

        HostEntity e;
        e.schema_version = *ver;
        e.label = j.at("label").get<std::string>();
        e.hostname = j.at("hostname").get<std::string>();
        auto port_res = parse_port_checked(j, "port", 22, false);
        if (!port_res) return std::unexpected(port_res.error());
        e.port = *port_res;
        e.username = j.value("username", std::string{});

        auto auth = auth_method_from_string(j.value("auth_method", std::string{"public_key"}));
        if (!auth) return std::unexpected(auth.error());
        e.auth_method = *auth;

        e.ssh_key_id = get_optional<std::string>(j, "ssh_key_id");
        e.password = get_optional<std::string>(j, "password");
        e.group_id = get_optional<std::string>(j, "group_id");
        e.jump_host_id = get_optional<std::string>(j, "jump_host_id");
        if (j.contains("tags") && j.at("tags").is_array()) {
            e.tags = j.at("tags").get<std::vector<std::string>>();
        }
        e.startup_command = get_optional<std::string>(j, "startup_command");
        e.notes = get_optional<std::string>(j, "notes");
        e.pinned = j.value("pinned", false);

        if (e.label.empty() || e.hostname.empty() || e.port == 0) {
            return std::unexpected(
                Error::make(ErrorCode::InvalidArgument, "Host label, hostname, and port are required"));
        }
        return e;
    } catch (const std::exception& ex) {
        return std::unexpected(Error::make(ErrorCode::SerializationError, ex.what()));
    }
}

Result<std::string> to_json(const GroupEntity& entity) {
    if (entity.name.empty()) {
        return std::unexpected(Error::make(ErrorCode::InvalidArgument, "Group name is required"));
    }
    try {
        nlohmann::json j{
            {"schema_version", entity.schema_version},
            {"name", entity.name},
            {"sort_order", entity.sort_order},
        };
        set_optional(j, "parent_group_id", entity.parent_group_id);
        set_optional(j, "default_username", entity.default_username);
        set_optional(j, "default_port", entity.default_port);
        set_optional(j, "default_ssh_key_id", entity.default_ssh_key_id);
        return j.dump();
    } catch (const std::exception& ex) {
        return std::unexpected(Error::make(ErrorCode::SerializationError, ex.what()));
    }
}

Result<GroupEntity> group_from_json(std::string_view json_text) {
    try {
        const nlohmann::json j = nlohmann::json::parse(json_text);
        auto ver = check_schema_version(j, GroupEntity::kSchemaVersion);
        if (!ver) return std::unexpected(ver.error());

        GroupEntity e;
        e.schema_version = *ver;
        e.name = j.at("name").get<std::string>();
        e.parent_group_id = get_optional<std::string>(j, "parent_group_id");
        e.default_username = get_optional<std::string>(j, "default_username");
        if (j.contains("default_port") && !j.at("default_port").is_null()) {
            auto dp = parse_port_checked(j, "default_port", 22, false);
            if (!dp) return std::unexpected(dp.error());
            e.default_port = *dp;
        }
        e.default_ssh_key_id = get_optional<std::string>(j, "default_ssh_key_id");
        e.sort_order = j.value("sort_order", 0);

        if (e.name.empty()) {
            return std::unexpected(Error::make(ErrorCode::InvalidArgument, "Group name is required"));
        }
        return e;
    } catch (const std::exception& ex) {
        return std::unexpected(Error::make(ErrorCode::SerializationError, ex.what()));
    }
}

Result<std::string> to_json(const SshKeyEntity& entity) {
    if (entity.label.empty() || entity.private_key_pem.empty()) {
        return std::unexpected(Error::make(ErrorCode::InvalidArgument,
                                           "SSH key label and private_key_pem are required"));
    }
    try {
        nlohmann::json j{
            {"schema_version", entity.schema_version},
            {"label", entity.label},
            {"key_type", to_string(entity.key_type)},
            {"private_key_pem", entity.private_key_pem},
        };
        set_optional(j, "public_key_openssh", entity.public_key_openssh);
        set_optional(j, "passphrase", entity.passphrase);
        set_optional(j, "fingerprint_sha256", entity.fingerprint_sha256);
        return j.dump();
    } catch (const std::exception& ex) {
        return std::unexpected(Error::make(ErrorCode::SerializationError, ex.what()));
    }
}

Result<SshKeyEntity> ssh_key_from_json(std::string_view json_text) {
    try {
        const nlohmann::json j = nlohmann::json::parse(json_text);
        auto ver = check_schema_version(j, SshKeyEntity::kSchemaVersion);
        if (!ver) return std::unexpected(ver.error());

        SshKeyEntity e;
        e.schema_version = *ver;
        e.label = j.at("label").get<std::string>();
        auto kt = ssh_key_type_from_string(j.at("key_type").get<std::string>());
        if (!kt) return std::unexpected(kt.error());
        e.key_type = *kt;
        e.private_key_pem = j.at("private_key_pem").get<std::string>();
        e.public_key_openssh = get_optional<std::string>(j, "public_key_openssh");
        e.passphrase = get_optional<std::string>(j, "passphrase");
        e.fingerprint_sha256 = get_optional<std::string>(j, "fingerprint_sha256");

        if (e.label.empty() || e.private_key_pem.empty()) {
            return std::unexpected(
                Error::make(ErrorCode::InvalidArgument, "SSH key label and private_key_pem are required"));
        }
        return e;
    } catch (const std::exception& ex) {
        return std::unexpected(Error::make(ErrorCode::SerializationError, ex.what()));
    }
}

Result<std::string> to_json(const KnownHostEntity& entity) {
    if (entity.host_pattern.empty() || entity.port == 0 || entity.algorithm.empty() ||
        entity.fingerprint_sha256.empty() || entity.public_key_base64.empty()) {
        return std::unexpected(
            Error::make(ErrorCode::InvalidArgument, "KnownHost fields are required"));
    }
    try {
        nlohmann::json j{
            {"schema_version", entity.schema_version},
            {"host_pattern", entity.host_pattern},
            {"port", entity.port},
            {"algorithm", entity.algorithm},
            {"fingerprint_sha256", entity.fingerprint_sha256},
            {"public_key_base64", entity.public_key_base64},
            {"trusted_at_ms", entity.trusted_at_ms},
        };
        return j.dump();
    } catch (const std::exception& ex) {
        return std::unexpected(Error::make(ErrorCode::SerializationError, ex.what()));
    }
}

Result<KnownHostEntity> known_host_from_json(std::string_view json_text) {
    try {
        const nlohmann::json j = nlohmann::json::parse(json_text);
        auto ver = check_schema_version(j, KnownHostEntity::kSchemaVersion);
        if (!ver) return std::unexpected(ver.error());

        KnownHostEntity e;
        e.schema_version = *ver;
        e.host_pattern = j.at("host_pattern").get<std::string>();
        auto port_res = parse_port_checked(j, "port", 22, false);
        if (!port_res) return std::unexpected(port_res.error());
        e.port = *port_res;
        e.algorithm = j.at("algorithm").get<std::string>();
        e.fingerprint_sha256 = j.at("fingerprint_sha256").get<std::string>();
        e.public_key_base64 = j.at("public_key_base64").get<std::string>();
        e.trusted_at_ms = j.value("trusted_at_ms", static_cast<std::int64_t>(0));

        if (e.host_pattern.empty() || e.algorithm.empty() || e.fingerprint_sha256.empty() ||
            e.public_key_base64.empty()) {
            return std::unexpected(
                Error::make(ErrorCode::InvalidArgument, "KnownHost fields are required"));
        }
        return e;
    } catch (const std::exception& ex) {
        return std::unexpected(Error::make(ErrorCode::SerializationError, ex.what()));
    }
}

Result<std::string> to_json(const SnippetEntity& entity) {
    if (entity.label.empty() || entity.command.empty()) {
        return std::unexpected(
            Error::make(ErrorCode::InvalidArgument, "Snippet label and command are required"));
    }
    try {
        nlohmann::json j{
            {"schema_version", entity.schema_version},
            {"label", entity.label},
            {"category", entity.category},
            {"command", entity.command},
            {"tags", entity.tags},
        };
        return j.dump();
    } catch (const std::exception& ex) {
        return std::unexpected(Error::make(ErrorCode::SerializationError, ex.what()));
    }
}

Result<SnippetEntity> snippet_from_json(std::string_view json_text) {
    try {
        const nlohmann::json j = nlohmann::json::parse(json_text);
        auto ver = check_schema_version(j, SnippetEntity::kSchemaVersion);
        if (!ver) return std::unexpected(ver.error());

        SnippetEntity e;
        e.schema_version = *ver;
        e.label = j.at("label").get<std::string>();
        e.category = j.value("category", std::string{"General"});
        e.command = j.at("command").get<std::string>();
        if (j.contains("tags") && j.at("tags").is_array()) {
            e.tags = j.at("tags").get<std::vector<std::string>>();
        }
        if (e.label.empty() || e.command.empty()) {
            return std::unexpected(
                Error::make(ErrorCode::InvalidArgument, "Snippet label and command are required"));
        }
        return e;
    } catch (const std::exception& ex) {
        return std::unexpected(Error::make(ErrorCode::SerializationError, ex.what()));
    }
}

Result<std::string> to_json(const ScriptEntity& entity) {
    if (entity.label.empty() || entity.content.empty()) {
        return std::unexpected(
            Error::make(ErrorCode::InvalidArgument, "Script label and content are required"));
    }
    try {
        nlohmann::json j{
            {"schema_version", entity.schema_version},
            {"label", entity.label},
            {"category", entity.category},
            {"interpreter", entity.interpreter.empty() ? std::string{"/bin/bash"} : entity.interpreter},
            {"content", entity.content},
            {"tags", entity.tags},
        };
        if (entity.description.has_value() && !entity.description->empty()) {
            j["description"] = *entity.description;
        }
        return j.dump();
    } catch (const std::exception& ex) {
        return std::unexpected(Error::make(ErrorCode::SerializationError, ex.what()));
    }
}

Result<ScriptEntity> script_from_json(std::string_view json_text) {
    try {
        const nlohmann::json j = nlohmann::json::parse(json_text);
        auto ver = check_schema_version(j, ScriptEntity::kSchemaVersion);
        if (!ver) return std::unexpected(ver.error());

        ScriptEntity e;
        e.schema_version = *ver;
        e.label = j.at("label").get<std::string>();
        e.category = j.value("category", std::string{"General"});
        e.interpreter = j.value("interpreter", std::string{"/bin/bash"});
        if (e.interpreter.empty()) {
            e.interpreter = "/bin/bash";
        }
        e.content = j.at("content").get<std::string>();
        if (j.contains("description") && !j.at("description").is_null()) {
            e.description = j.at("description").get<std::string>();
        }
        if (j.contains("tags") && j.at("tags").is_array()) {
            e.tags = j.at("tags").get<std::vector<std::string>>();
        }
        if (e.label.empty() || e.content.empty()) {
            return std::unexpected(
                Error::make(ErrorCode::InvalidArgument, "Script label and content are required"));
        }
        return e;
    } catch (const std::exception& ex) {
        return std::unexpected(Error::make(ErrorCode::SerializationError, ex.what()));
    }
}

Result<std::string> to_json(const PortForwardEntity& entity) {
    if (entity.label.empty() || entity.bind_port == 0 ||
        (entity.direction != PortForwardDirection::Dynamic && entity.target_port == 0)) {
        return std::unexpected(Error::make(
            ErrorCode::InvalidArgument,
            "PortForward label, bind_port, and non-Dynamic target_port are required"));
    }
    try {
        nlohmann::json j{
            {"schema_version", entity.schema_version},
            {"label", entity.label},
            {"direction", to_string(entity.direction)},
            {"bind_address", entity.bind_address},
            {"bind_port", entity.bind_port},
            {"target_host", entity.target_host},
            {"target_port", entity.target_port},
        };
        set_optional(j, "host_id", entity.host_id);
        return j.dump();
    } catch (const std::exception& ex) {
        return std::unexpected(Error::make(ErrorCode::SerializationError, ex.what()));
    }
}

Result<PortForwardEntity> port_forward_from_json(std::string_view json_text) {
    try {
        const nlohmann::json j = nlohmann::json::parse(json_text);
        auto ver = check_schema_version(j, PortForwardEntity::kSchemaVersion);
        if (!ver) return std::unexpected(ver.error());

        PortForwardEntity e;
        e.schema_version = *ver;
        e.label = j.at("label").get<std::string>();
        auto dir = port_forward_direction_from_string(
            j.value("direction", std::string{"local"}));
        if (!dir) return std::unexpected(dir.error());
        e.direction = *dir;
        e.host_id = get_optional<std::string>(j, "host_id");
        e.bind_address = j.value("bind_address", std::string{"127.0.0.1"});
        auto bp_res = parse_port_checked(j, "bind_port", 8080, false);
        if (!bp_res) return std::unexpected(bp_res.error());
        e.bind_port = *bp_res;
        e.target_host = j.value("target_host", std::string{"127.0.0.1"});
        auto tp_res = parse_port_checked(
            j, "target_port", 80, e.direction == PortForwardDirection::Dynamic);
        if (!tp_res) return std::unexpected(tp_res.error());
        e.target_port = *tp_res;

        if (e.label.empty() || e.bind_port == 0) {
            return std::unexpected(
                Error::make(ErrorCode::InvalidArgument, "PortForward label and bind_port are required"));
        }
        return e;
    } catch (const std::exception& ex) {
        return std::unexpected(Error::make(ErrorCode::SerializationError, ex.what()));
    }
}

}  // namespace krysh::model
