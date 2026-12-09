#include <catch2/catch_test_macros.hpp>

#include "krysh/ssh/port_forward.hpp"
#include "krysh/ssh/ssh_session.hpp"

#include <array>
#include <chrono>
#include <condition_variable>
#include <mutex>
#include <vector>

TEST_CASE("parse_socks5_connect_request handles IPv4, Domain, IPv6, and invalid packets",
          "[ssh][port_forward]") {
    // IPv4: 10.0.0.8:8080
    const std::array<std::uint8_t, 10> ipv4_req{
        0x05, 0x01, 0x00, 0x01, 10, 0, 0, 8, 0x1F, 0x90};
    auto r1 = krysh::ssh::parse_socks5_connect_request(ipv4_req);
    REQUIRE(r1.has_value());
    REQUIRE(r1->host == "10.0.0.8");
    REQUIRE(r1->port == 8080);

    // Domain: example.com:443
    const std::vector<std::uint8_t> dom_req{
        0x05, 0x01, 0x00, 0x03, 11,
        'e', 'x', 'a', 'm', 'p', 'l', 'e', '.', 'c', 'o', 'm',
        0x01, 0xBB};
    auto r2 = krysh::ssh::parse_socks5_connect_request(dom_req);
    REQUIRE(r2.has_value());
    REQUIRE(r2->host == "example.com");
    REQUIRE(r2->port == 443);

    // IPv6: ::1:9000
    const std::array<std::uint8_t, 22> ipv6_req{
        0x05, 0x01, 0x00, 0x04,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
        0x23, 0x28};
    auto r3 = krysh::ssh::parse_socks5_connect_request(ipv6_req);
    REQUIRE(r3.has_value());
    REQUIRE(r3->host == "::1");
    REQUIRE(r3->port == 9000);

    // Unsupported UDP ASSOCIATE (CMD=3)
    const std::array<std::uint8_t, 10> bad_cmd{
        0x05, 0x03, 0x00, 0x01, 127, 0, 0, 1, 0x00, 0x50};
    REQUIRE_FALSE(krysh::ssh::parse_socks5_connect_request(bad_cmd).has_value());

    // Wrong SOCKS version (VER=4)
    const std::array<std::uint8_t, 10> bad_ver{
        0x04, 0x01, 0x00, 0x01, 127, 0, 0, 1, 0x00, 0x50};
    REQUIRE_FALSE(krysh::ssh::parse_socks5_connect_request(bad_ver).has_value());
}

TEST_CASE("PortForwardTunnel fails cleanly on unreachable host", "[ssh][port_forward]") {
    krysh::ssh::PortForwardTunnel tunnel;
    krysh::ssh::PortForwardConfig cfg;
    cfg.ssh_config.host = "127.0.0.1";
    cfg.ssh_config.port = 1;
    cfg.ssh_config.username = "nobody";
    cfg.ssh_config.auth_method = krysh::model::AuthMethod::Password;
    cfg.ssh_config.password = "test";
    cfg.ssh_config.connect_timeout_ms = 600;
    cfg.direction = krysh::model::PortForwardDirection::Local;
    cfg.bind_port = 0;

    auto res = tunnel.start(std::move(cfg));
    REQUIRE_FALSE(res.has_value());
    REQUIRE(res.error().code == krysh::ErrorCode::NetworkFailed);
    REQUIRE_FALSE(tunnel.stats().running);
}

TEST_CASE("SshSession with unreachable jump host reports NetworkFailed cleanly", "[ssh][jump]") {
    std::mutex mtx;
    std::condition_variable cv;
    bool finished = false;
    krysh::ErrorCode code = krysh::ErrorCode::Ok;

    krysh::ssh::SshSession session;
    krysh::ssh::SshConnectConfig cfg;
    cfg.host = "10.0.0.99";
    cfg.port = 22;
    cfg.username = "target";
    cfg.auth_method = krysh::model::AuthMethod::Password;
    cfg.password = "pw";

    krysh::ssh::SshHopConfig hop;
    hop.host = "127.0.0.1";
    hop.port = 1;
    hop.username = "bastion";
    hop.auth_method = krysh::model::AuthMethod::Password;
    hop.password = "pw";
    hop.connect_timeout_ms = 600;
    cfg.jump_hosts.push_back(std::move(hop));

    krysh::ssh::SshCallbacks cbs;
    cbs.on_error = [&](const krysh::Error& err) {
        std::lock_guard lock(mtx);
        code = err.code;
        finished = true;
        cv.notify_all();
    };

    REQUIRE(session.connect(std::move(cfg), std::move(cbs)).has_value());
    std::unique_lock lock(mtx);
    REQUIRE(cv.wait_for(lock, std::chrono::seconds(5), [&]() { return finished; }));
    REQUIRE(code == krysh::ErrorCode::NetworkFailed);
}
