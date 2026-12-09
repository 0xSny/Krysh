#include <catch2/catch_test_macros.hpp>

#include "krysh/core/uuid.hpp"

#include <set>
#include <string>
#include <vector>

TEST_CASE("UUIDv7 format and version/variant bits", "[uuid]") {
    const std::string id = krysh::generate_uuid_v7();
    REQUIRE(id.size() == 36);
    REQUIRE(krysh::is_valid_uuid(id));
    // Version nibble at index 14 must be '7'
    REQUIRE(id[14] == '7');
    // Variant nibble at index 19 must be 8, 9, a, or b
    const char variant = id[19];
    REQUIRE((variant == '8' || variant == '9' || variant == 'a' || variant == 'b'));
}

TEST_CASE("UUIDv7 uniqueness and monotonic ordering", "[uuid]") {
    constexpr int kCount = 500;
    std::vector<std::string> ids;
    ids.reserve(kCount);
    std::set<std::string> unique_ids;

    for (int i = 0; i < kCount; ++i) {
        auto id = krysh::generate_uuid_v7();
        unique_ids.insert(id);
        if (!ids.empty()) {
            REQUIRE(ids.back() < id);
        }
        ids.push_back(std::move(id));
    }
    REQUIRE(unique_ids.size() == kCount);
}

TEST_CASE("is_valid_uuid rejects malformed inputs", "[uuid]") {
    REQUIRE_FALSE(krysh::is_valid_uuid(""));
    REQUIRE_FALSE(krysh::is_valid_uuid("not-a-uuid"));
    REQUIRE_FALSE(krysh::is_valid_uuid("0193f1a2-0000-7000-8000-00000000000z"));
    REQUIRE_FALSE(krysh::is_valid_uuid("0193f1a2000070008000000000000001"));
}
