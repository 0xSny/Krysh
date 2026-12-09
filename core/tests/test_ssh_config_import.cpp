#include <catch2/catch_test_macros.hpp>

#include "krysh/ssh/ssh_config_import.hpp"
#include "krysh/ssh/ssh_key_utils.hpp"

#include <string>

using krysh::ssh::parse_known_hosts;
using krysh::ssh::parse_ssh_config;
using krysh::ssh::ssh_pattern_match;

TEST_CASE("ssh_pattern_match implements ssh_config globs", "[ssh][import]") {
    CHECK(ssh_pattern_match("*", "anything"));
    CHECK(ssh_pattern_match("prod-*", "PROD-web1"));
    CHECK(ssh_pattern_match("db?", "db1"));
    CHECK_FALSE(ssh_pattern_match("db?", "db12"));
    CHECK(ssh_pattern_match("*.example.com", "a.b.example.com"));
    CHECK_FALSE(ssh_pattern_match("*.example.com", "example.org"));
}

TEST_CASE("parse_ssh_config resolves first-obtained values across matching blocks", "[ssh][import]") {
    const std::string cfg =
        "# global\n"
        "User globaluser\n"
        "\n"
        "Host web1 web2\n"
        "    HostName %h.example.com\n"
        "    Port 2222\n"
        "    IdentityFile ~/.ssh/id_web\n"
        "\n"
        "Host bastion\n"
        "    HostName 203.0.113.5\n"
        "    User jump\n"
        "\n"
        "Host db\n"
        "    HostName=10.0.0.20\n"
        "    ProxyJump bastion\n"
        "    IdentityFile \"C:\\My Keys\\id db\"\n"
        "\n"
        "Host !web2 web*\n"
        "    Port 2200\n"
        "    IdentityFile ~/.ssh/id_extra\n"
        "\n"
        "Match host foo\n"
        "    User ignored\n"
        "\n"
        "Host *\n"
        "    IdentityFile ~/.ssh/id_ed25519\n"
        "    Port 22\n"
        "Include conf.d/*\n";

    const auto res = parse_ssh_config(cfg);
    CHECK(res.had_include);
    CHECK(res.had_match);
    REQUIRE(res.hosts.size() == 4);

    const auto& web1 = res.hosts[0];
    CHECK(web1.alias == "web1");
    CHECK(web1.hostname == "web1.example.com");
    CHECK(web1.port == 2222);              // first obtained wins over later "Host web*"
    CHECK(web1.user == "globaluser");      // from the global section
    REQUIRE(web1.identity_files.size() == 3);  // IdentityFile accumulates
    CHECK(web1.identity_files[0] == "~/.ssh/id_web");
    CHECK(web1.identity_files[1] == "~/.ssh/id_extra");

    const auto& web2 = res.hosts[1];
    CHECK(web2.alias == "web2");
    // "!web2" excludes it from the web* block
    CHECK(web2.identity_files.size() == 2);

    const auto& bastion = res.hosts[2];
    CHECK(bastion.hostname == "203.0.113.5");
    CHECK(bastion.user == "globaluser");  // global section precedes the Host block
    CHECK(bastion.port == 22);

    const auto& db = res.hosts[3];
    CHECK(db.hostname == "10.0.0.20");
    CHECK(db.proxy_jump == "bastion");
    REQUIRE_FALSE(db.identity_files.empty());
    CHECK(db.identity_files[0] == "C:\\My Keys\\id db");
}

TEST_CASE("parse_known_hosts produces entries matching live verification format", "[ssh][import]") {
    auto kp = krysh::ssh::generate_ssh_keypair(krysh::model::SshKeyType::Ed25519, {}, "t");
    REQUIRE(kp.has_value());
    // public_key_openssh = "ssh-ed25519 AAAA... comment"
    const std::string& pub = kp->public_key_openssh;
    const auto sp1 = pub.find(' ');
    const auto sp2 = pub.find(' ', sp1 + 1);
    const std::string type = pub.substr(0, sp1);
    const std::string b64 = pub.substr(sp1 + 1, sp2 - sp1 - 1);

    const std::string text =
        "example.com,192.0.2.10 " + type + " " + b64 + "\n" +
        "[git.example.com]:2222 " + type + " " + b64 + " comment here\n" +
        "|1|abcd=|efgh= " + type + " " + b64 + "\n" +
        "@revoked bad.example.com " + type + " " + b64 + "\n" +
        "*.wild.example.com " + type + " " + b64 + "\n" +
        "broken.example.com ssh-ed25519 not-base64!!\n";

    const auto res = parse_known_hosts(text);
    REQUIRE(res.entries.size() == 3);
    CHECK(res.skipped_hashed == 1);
    CHECK(res.skipped_invalid == 3);

    CHECK(res.entries[0].host_pattern == "example.com");
    CHECK(res.entries[0].port == 22);
    CHECK(res.entries[1].host_pattern == "192.0.2.10");
    CHECK(res.entries[2].host_pattern == "git.example.com");
    CHECK(res.entries[2].port == 2222);
    for (const auto& e : res.entries) {
        CHECK(e.algorithm == "ssh-ed25519");
        CHECK(e.fingerprint_sha256 == kp->fingerprint_sha256);
        CHECK(e.public_key_base64 == b64);
    }
}
