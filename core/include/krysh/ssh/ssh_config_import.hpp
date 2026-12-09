#pragma once

#include "krysh/model/entities.hpp"

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace krysh::ssh {

/// One concrete `Host` alias from an OpenSSH client config, with options resolved the way
/// `ssh` does it: for every keyword the first value obtained (in file order, across all
/// matching `Host` blocks, wildcard blocks included) wins.
struct SshConfigHost {
    std::string alias;
    std::string hostname;  // HostName (with %h expanded), or the alias when absent
    std::uint16_t port = 22;
    std::string user;      // empty when the config does not set one
    std::vector<std::string> identity_files;  // as written; "~" is NOT expanded here
    std::string proxy_jump;                   // first hop as written ("none" -> empty)
};

struct SshConfigParseResult {
    std::vector<SshConfigHost> hosts;
    bool had_include = false;  // `Include` directives are reported, not followed
    bool had_match = false;    // `Match` blocks are skipped
};

/// Parses ~/.ssh/config text. Wildcard / negated patterns never become hosts themselves,
/// but their options apply to the concrete aliases they match.
[[nodiscard]] SshConfigParseResult parse_ssh_config(std::string_view text);

struct KnownHostsParseResult {
    std::vector<model::KnownHostEntity> entries;  // trusted_at_ms left at 0
    int skipped_hashed = 0;   // "|1|..." entries cannot be mapped back to a host name
    int skipped_invalid = 0;  // markers (@revoked / @cert-authority), wildcards, bad keys
};

/// Parses ~/.ssh/known_hosts text into entities whose fingerprint / algorithm / base64 use the
/// exact format produced by live host-key verification, so imported entries match on connect.
[[nodiscard]] KnownHostsParseResult parse_known_hosts(std::string_view text);

/// Shell-style glob used by ssh_config `Host` patterns ('*' and '?'), ASCII case-insensitive.
[[nodiscard]] bool ssh_pattern_match(std::string_view pattern, std::string_view text);

}  // namespace krysh::ssh
