#include <catch2/catch_test_macros.hpp>

#include "../src/ssh/ssh_common.hpp"

#include <chrono>
#include <thread>

namespace {

using krysh::ssh::detail::SocketWaker;
using Clock = std::chrono::steady_clock;

double ms_since(Clock::time_point t0) {
    return std::chrono::duration<double, std::milli>(Clock::now() - t0).count();
}

}  // namespace

TEST_CASE("SocketWaker ends an idle socket wait as soon as work is queued", "[ssh]") {
    REQUIRE(krysh::ssh::detail::ensure_libssh2_initialized());
    SocketWaker idle;  // stands in for a connection socket with nothing to read
    SocketWaker waker;
    REQUIRE(idle.handle() != krysh::ssh::detail::kInvalidSocket);
    REQUIRE(waker.handle() != krysh::ssh::detail::kInvalidSocket);

    // Without a wake the wait runs to its timeout.
    auto t0 = Clock::now();
    krysh::ssh::detail::wait_socket_or_wake(idle.handle(), false, 60, &waker);
    REQUIRE(ms_since(t0) >= 45.0);

    // A wake from another thread (a keystroke being queued) ends it promptly, every time.
    double worst = 0.0;
    for (int i = 0; i < 20; ++i) {
        Clock::time_point woken_at{};
        std::thread producer([&] {
            std::this_thread::sleep_for(std::chrono::milliseconds(3));
            woken_at = Clock::now();
            waker.wake();
        });
        krysh::ssh::detail::wait_socket_or_wake(idle.handle(), false, 2000, &waker);
        const auto returned_at = Clock::now();
        producer.join();
        // Measured from the wake() call, not from when the producer thread got scheduled.
        worst = (std::max)(worst, std::chrono::duration<double, std::milli>(returned_at - woken_at).count());
    }
    INFO("worst wake latency " << worst << " ms");
    WARN("worst wake latency " << worst << " ms");
    REQUIRE(worst < 50.0);

    // A wake that lands before the wait (no thread sleeping yet) is not lost.
    waker.wake();
    waker.wake();  // coalesced with the first
    t0 = Clock::now();
    krysh::ssh::detail::wait_socket_or_wake(idle.handle(), false, 2000, &waker);
    REQUIRE(ms_since(t0) < 200.0);

    // ...and it was drained: the next wait sleeps again.
    t0 = Clock::now();
    krysh::ssh::detail::wait_socket_or_wake(idle.handle(), false, 60, &waker);
    REQUIRE(ms_since(t0) >= 45.0);
}
