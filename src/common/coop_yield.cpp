#include "coop_yield.h"

#include <atomic>
#include <chrono>
#include <thread>

namespace CoopYield {

// Disabled via g_hookDisabled rather than clearing hooks (may be executing).
static YieldHook          g_hook;
static TimedYieldHook     g_timedHook;
static CanYieldPredicate  g_canYieldPred;
static std::atomic<bool>  g_hookSet{false};
static std::atomic<bool>  g_timedHookSet{false};
static std::atomic<bool>  g_canYieldPredSet{false};
static std::atomic<bool>  g_hookDisabled{false};

void SetYieldHook(YieldHook hook) {
    g_hook = std::move(hook);
    const bool installed = static_cast<bool>(g_hook);
    if (installed) {
        g_hookDisabled.store(false, std::memory_order_release);  // re-register re-enables
    }
    g_hookSet.store(installed, std::memory_order_release);
}

void SetTimedYieldHook(TimedYieldHook hook) {
    g_timedHook = std::move(hook);
    const bool installed = static_cast<bool>(g_timedHook);
    if (installed) {
        g_hookDisabled.store(false, std::memory_order_release);
    }
    g_timedHookSet.store(installed, std::memory_order_release);
}

void SetCanYieldPredicate(CanYieldPredicate pred) {
    g_canYieldPred = std::move(pred);
    g_canYieldPredSet.store(static_cast<bool>(g_canYieldPred), std::memory_order_release);
}

void DisableYieldHook() {
    // Suppress further invocation without touching hook objects (which may be running).
    g_hookDisabled.store(true, std::memory_order_release);
}

bool HasYieldHook() {
    if (g_hookDisabled.load(std::memory_order_acquire)) return false;
    return g_timedHookSet.load(std::memory_order_acquire) ||
           g_hookSet.load(std::memory_order_acquire);
}

bool CanYieldCurrentThread() {
    if (!HasYieldHook()) return false;
    if (g_canYieldPredSet.load(std::memory_order_acquire) && g_canYieldPred) {
        return g_canYieldPred();
    }
    return true;
}

bool YieldWait(uint32_t waitMs) {
    if (g_hookDisabled.load(std::memory_order_acquire)) return false;
    if (g_timedHookSet.load(std::memory_order_acquire) && g_timedHook) {
        return g_timedHook(waitMs);
    }
    if (g_hookSet.load(std::memory_order_acquire) && g_hook) {
        g_hook();
    }
    return false;
}

void YieldNow() {
    (void)YieldWait(5);
}

void PumpUntil(const std::function<bool()>& done) {
    // 2ms fallback cadence when no timed coroutine yield occurred; 5ms timer-wheel
    // yield when running inside a Steam coroutine (zero main-thread sleep stall).
    constexpr auto kPollInterval = std::chrono::milliseconds(2);
    constexpr uint32_t kTimedYieldMs = 5;
    while (!done()) {
        const bool yielded = YieldWait(kTimedYieldMs);
        if (!yielded) {
            std::this_thread::sleep_for(kPollInterval);
        }
    }
}

std::unique_lock<std::mutex> LockCooperatively(std::mutex& mtx) {
    constexpr auto kPollInterval = std::chrono::milliseconds(2);
    constexpr uint32_t kTimedYieldMs = 5;
    std::unique_lock<std::mutex> lock(mtx, std::defer_lock);
    while (!lock.try_lock()) {
        const bool yielded = YieldWait(kTimedYieldMs);
        if (!yielded) {
            std::this_thread::sleep_for(kPollInterval);
        }
    }
    return lock;
}

} // namespace CoopYield
