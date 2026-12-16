#pragma once
// Cooperative main-thread yield. Prevents BMainLoop starvation (>15s watchdog).
// Re-enters Steam's scheduler; MUST be called holding no CR mutex.

#include <atomic>
#include <cstdint>
#include <exception>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <thread>
#include <type_traits>
#include <utility>

namespace CoopYield {

using YieldHook = std::function<void()>;
// Timed yield hook: yields the active Steam job coroutine for up to waitMs and
// returns true if a real coroutine yield occurred (so PumpUntil skips sleep_for
// on Steam's main thread), or false if the caller is not in a yieldable coroutine.
using TimedYieldHook = std::function<bool(uint32_t waitMs)>;
using CanYieldPredicate = std::function<bool()>;

// Disabled atomically via DisableYieldHook; re-register re-enables.
void SetYieldHook(YieldHook hook);

// Register a timed cooperative yield hook (e.g. Linux CJob::BYieldingWaitTime).
// Takes precedence over SetYieldHook when installed.
void SetTimedYieldHook(TimedYieldHook hook);

// Optional predicate reporting whether the *calling* thread is currently inside
// a yieldable Steam job coroutine. Background worker threads return false so
// RunCooperatively runs inline without spawning redundant threads.
void SetCanYieldPredicate(CanYieldPredicate pred);

// Suppress the hook via an atomic flag rather than clearing it, so it is safe to call
// from inside the hook itself. YieldNow no-ops until a hook is re-registered.
void DisableYieldHook();

// True if a yield hook is installed and active, i.e. running under Steam.
bool HasYieldHook();

// True if the calling thread can currently yield a Steam job coroutine.
bool CanYieldCurrentThread();

// One cooperative yield (safe no-op without hook or outside coroutine).
void YieldNow();

// Cooperative yield with a wait hint in milliseconds. Returns true if the yield
// primitive actually yielded the coroutine (caller need not sleep_for locally).
bool YieldWait(uint32_t waitMs);

// Wait cooperatively until done() returns true. No CR mutex held.
void PumpUntil(const std::function<bool()>& done);

// Acquire mtx cooperatively (try_lock + yield loop). No CR mutex held.
std::unique_lock<std::mutex> LockCooperatively(std::mutex& mtx);

// Execute fn() off Steam's main thread while cooperatively yielding the active
// job coroutine until completion. Runs inline when the calling thread cannot
// yield (CLI, tests, or already on a background worker thread).
// MUST be called holding no CR mutex.
template <typename Fn>
auto RunCooperatively(Fn&& fn) -> decltype(fn()) {
    using Ret = decltype(fn());
    if (!CanYieldCurrentThread()) {
        return fn();
    }

    if constexpr (std::is_void_v<Ret>) {
        struct State {
            std::atomic<bool> done{false};
            std::exception_ptr ep;
        };
        auto state = std::make_shared<State>();
        // Keep the callable on the heap so coroutine stack unwinding cannot UAF it.
        auto task = std::make_shared<std::decay_t<Fn>>(std::forward<Fn>(fn));
        std::thread worker;
        try {
            worker = std::thread([state, task]() {
                try {
                    (*task)();
                } catch (...) {
                    state->ep = std::current_exception();
                }
                state->done.store(true, std::memory_order_release);
            });
        } catch (...) {
            (*task)();
            return;
        }
        PumpUntil([state]() {
            return state->done.load(std::memory_order_acquire);
        });
        if (worker.joinable()) worker.join();
        if (state->ep) std::rethrow_exception(state->ep);
    } else {
        struct State {
            std::atomic<bool> done{false};
            std::optional<Ret> value;
            std::exception_ptr ep;
        };
        auto state = std::make_shared<State>();
        auto task = std::make_shared<std::decay_t<Fn>>(std::forward<Fn>(fn));
        std::thread worker;
        try {
            worker = std::thread([state, task]() {
                try {
                    state->value.emplace((*task)());
                } catch (...) {
                    state->ep = std::current_exception();
                }
                state->done.store(true, std::memory_order_release);
            });
        } catch (...) {
            return (*task)();
        }
        PumpUntil([state]() {
            return state->done.load(std::memory_order_acquire);
        });
        if (worker.joinable()) worker.join();
        if (state->ep) std::rethrow_exception(state->ep);
        return std::move(*state->value);
    }
}

} // namespace CoopYield
