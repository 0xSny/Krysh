#include "krysh/ssh/ssh_config_import.hpp"

#include "krysh/ssh/ssh_key_utils.hpp"

#include <algorithm>
#include <cctype>
#include <charconv>
#include <optional>
#include <unordered_set>

namespace krysh::ssh {
namespace {

char lower_ascii(char c) {
    return (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : c;
}

std::string to_lower(std::string_view s) {
    std::string out(s);
    std::transform(out.begin(), out.end(), out.begin(), lower_ascii);
    return out;
}

std::string_view trim(std::string_view s) {
    while (!s.empty() && std::isspace(static_cast<unsigned char>(s.front()))) s.remove_prefix(1);
    while (!s.empty() && std::isspace(static_cast<unsigned char>(s.back()))) s.remove_suffix(1);
    return s;
}

/// Splits on whitespace, honouring double quotes ("C:\My Keys\id").
std::vector<std::string> split_args(std::string_view s) {
    std::vector<std::string> out;
    std::string cur;
    bool in_quotes = false;
    bool have = false;
    for (char c : s) {
        if (c == '"') {
            in_quotes = !in_quotes;
            have = true;
        } else if (!in_quotes && std::isspace(static_cast<unsigned char>(c))) {
            if (have) {
                out.push_back(cur);
                cur.clear();
                have = false;
            }
        } else {
            cur.push_back(c);
            have = true;
        }
    }
    if (have) out.push_back(cur);
    return out;
}

bool has_wildcard(std::string_view p) {
    return p.find_first_of("*?!") != std::string_view::npos;
}

std::optional<std::uint16_t> parse_port(std::string_view s) {
    int v = 0;
    const auto* first = s.data();
    const auto* last = s.data() + s.size();
    auto [ptr, ec] = std::from_chars(first, last, v);
    if (ec != std::errc{} || ptr != last || v < 1 || v > 65535) return std::nullopt;
    return static_cast<std::uint16_t>(v);
}

std::vector<std::string_view> split_on(std::string_view s, char sep) {
    std::vector<std::string_view> out;
    std::size_t start = 0;
    while (start <= s.size()) {
        const std::size_t pos = s.find(sep, start);
        const std::size_t end = pos == std::string_view::npos ? s.size() : pos;
        out.push_back(s.substr(start, end - start));
        if (pos == std::string_view::npos) break;
        start = pos + 1;
    }
    return out;
}

struct Block {
    std::vector<std::string> patterns;  // empty => global section (matches everything)
    bool never_matches = false;         // Match blocks
    std::vector<std::pair<std::string, std::string>> options;  // lower-cased keyword, raw value
};

bool block_matches(const Block& b, std::string_view alias) {
    if (b.never_matches) return false;
    if (b.patterns.empty()) return true;
    bool positive = false;
    for (const auto& p : b.patterns) {
        if (!p.empty() && p.front() == '!') {
            if (ssh_pattern_match(std::string_view(p).substr(1), alias)) return false;
        } else if (ssh_pattern_match(p, alias)) {
            positive = true;
        }
    }
    return positive;
}

std::string replace_all(std::string s, std::string_view from, std::string_view to) {
    std::size_t pos = 0;
    while ((pos = s.find(from, pos)) != std::string::npos) {
        s.replace(pos, from.size(), to);
        pos += to.size();
    }
    return s;
}

}  // namespace

bool ssh_pattern_match(std::string_view pattern, std::string_view text) {
    // Iterative glob with single-star backtracking.
    std::size_t p = 0, t = 0, star = std::string_view::npos, mark = 0;
    while (t < text.size()) {
        if (p < pattern.size() &&
            (pattern[p] == '?' || lower_ascii(pattern[p]) == lower_ascii(text[t]))) {
            ++p;
            ++t;
        } else if (p < pattern.size() && pattern[p] == '*') {
            star = p++;
            mark = t;
        } else if (star != std::string_view::npos) {
            p = star + 1;
            t = ++mark;
        } else {
            return false;
        }
    }
    while (p < pattern.size() && pattern[p] == '*') ++p;
    return p == pattern.size();
}

SshConfigParseResult parse_ssh_config(std::string_view text) {
    SshConfigParseResult result;
    std::vector<Block> blocks;
    blocks.push_back(Block{});  // options before the first Host apply to every host

    for (std::string_view raw : split_on(text, '\n')) {
        std::string_view line = trim(raw);
        if (line.empty() || line.front() == '#') continue;

        // keyword [=] value
        std::size_t key_end = 0;
        while (key_end < line.size() && !std::isspace(static_cast<unsigned char>(line[key_end])) &&
               line[key_end] != '=') {
            ++key_end;
        }
        const std::string key = to_lower(line.substr(0, key_end));
        std::string_view value = trim(line.substr(key_end));
        if (!value.empty() && value.front() == '=') value = trim(value.substr(1));

        if (key == "host") {
            Block b;
            b.patterns = split_args(value);
            blocks.push_back(std::move(b));
        } else if (key == "match") {
            Block b;
            b.never_matches = true;
            blocks.push_back(std::move(b));
            result.had_match = true;
        } else if (key == "include") {
            result.had_include = true;
        } else if (!key.empty()) {
            blocks.back().options.emplace_back(key, std::string(value));
        }
    }

    // Concrete aliases in order of first appearance.
    std::vector<std::string> aliases;
    std::unordered_set<std::string> seen;
    for (const auto& b : blocks) {
        if (b.never_matches) continue;
        for (const auto& p : b.patterns) {
            if (p.empty() || has_wildcard(p)) continue;
            if (seen.insert(to_lower(p)).second) aliases.push_back(p);
        }
    }

    for (const auto& alias : aliases) {
        SshConfigHost h;
        h.alias = alias;
        bool have_hostname = false, have_port = false, have_user = false, have_jump = false;
        for (const auto& b : blocks) {
            if (!block_matches(b, alias)) continue;
            for (const auto& [k, v] : b.options) {
                const auto args = split_args(v);
                const std::string first = args.empty() ? std::string() : args.front();
                if (k == "hostname" && !have_hostname && !first.empty()) {
                    h.hostname = replace_all(first, "%h", alias);
                    have_hostname = true;
                } else if (k == "port" && !have_port) {
                    if (auto port = parse_port(first)) {
                        h.port = *port;
                        have_port = true;
                    }
                } else if (k == "user" && !have_user && !first.empty()) {
                    h.user = first;
                    have_user = true;
                } else if (k == "identityfile" && !first.empty()) {
                    // IdentityFile accumulates, unlike most keywords.
                    if (std::find(h.identity_files.begin(), h.identity_files.end(), first) ==
                        h.identity_files.end()) {
                        h.identity_files.push_back(first);
                    }
                } else if (k == "proxyjump" && !have_jump && !first.empty()) {
                    const std::string hop(trim(split_on(first, ',').front()));
                    h.proxy_jump = to_lower(hop) == "none" ? std::string() : hop;
                    have_jump = true;
                }
            }
        }
        if (h.hostname.empty()) h.hostname = alias;
        result.hosts.push_back(std::move(h));
    }
    return result;
}

KnownHostsParseResult parse_known_hosts(std::string_view text) {
    KnownHostsParseResult result;
    for (std::string_view raw : split_on(text, '\n')) {
        std::string_view line = trim(raw);
        if (line.empty() || line.front() == '#') continue;
        if (line.front() == '@') {  // @cert-authority / @revoked
            ++result.skipped_invalid;
            continue;
        }
        const auto fields = split_args(line);
        if (fields.size() < 3) {
            ++result.skipped_invalid;
            continue;
        }
        if (fields[0].rfind("|1|", 0) == 0) {
            ++result.skipped_hashed;
            continue;
        }
        auto parsed = validate_openssh_public_key(fields[1] + " " + fields[2]);
        if (!parsed) {
            ++result.skipped_invalid;
            continue;
        }
        for (std::string_view pat : split_on(fields[0], ',')) {
            pat = trim(pat);
            if (pat.empty() || has_wildcard(pat)) {
                ++result.skipped_invalid;
                continue;
            }
            std::string host(pat);
            std::uint16_t port = 22;
            if (pat.front() == '[') {
                const auto close = pat.find("]:");
                if (close == std::string_view::npos) {
                    ++result.skipped_invalid;
                    continue;
                }
                auto p = parse_port(pat.substr(close + 2));
                if (!p) {
                    ++result.skipped_invalid;
                    continue;
                }
                host = std::string(pat.substr(1, close - 1));
                port = *p;
            }
            model::KnownHostEntity kh;
            kh.host_pattern = std::move(host);
            kh.port = port;
            kh.algorithm = parsed->key_type;
            kh.fingerprint_sha256 = parsed->fingerprint_sha256;
            kh.public_key_base64 = parsed->key_base64;
            result.entries.push_back(std::move(kh));
        }
    }
    return result;
}

}  // namespace krysh::ssh
