#include "stats_store.h"
#include "coop_yield.h"

#include <atomic>
#include <chrono>
#include <cstdio>
#include <future>
#include <thread>

int main() {
    std::promise<void> accountRequested;
    std::atomic<bool> firstRequest{true};
    std::atomic<bool> stopping{false};
    StatsStore::SetAccountIdProvider([&] {
        if (firstRequest.exchange(false))
            accountRequested.set_value();
        return 0u;
    });

    auto requested = accountRequested.get_future();
    std::thread seed([&] { StatsStore::SeedApps({}, &stopping); });
    requested.wait();

    // While SeedApps is still running, WaitForSeed on Steam's coroutine thread
    // must pump CoopYield instead of blocking BMainLoop on cv.wait_for.
    std::atomic<int> yields{0};
    CoopYield::SetCanYieldPredicate([] { return true; });
    CoopYield::SetTimedYieldHook([&](uint32_t) {
        yields.fetch_add(1, std::memory_order_relaxed);
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
        return true;
    });
    if (StatsStore::WaitForSeed(40)) {
        std::fprintf(stderr, "WaitForSeed returned true before seed completed\n");
        return 1;
    }
    if (yields.load() < 3) {
        std::fprintf(stderr, "WaitForSeed did not cooperatively yield (yields=%d)\n", yields.load());
        return 1;
    }
    CoopYield::DisableYieldHook();
    CoopYield::SetCanYieldPredicate(nullptr);
    CoopYield::SetTimedYieldHook(nullptr);

    stopping.store(true);
    seed.join();

    if (!StatsStore::WaitForSeed(0)) {
        std::fprintf(stderr, "Stopping the seed did not release waiters\n");
        return 1;
    }
    return 0;
}
