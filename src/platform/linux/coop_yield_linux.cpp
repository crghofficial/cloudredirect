#include "coop_yield_linux.h"
#include "coop_yield.h"
#include "log.h"
#include "vtable_hook.h"

#if defined(__x86_64__)
#include "coop_yield_resolver64.h"
#endif

#include <atomic>
#include <cstdio>
#include <cstring>
#include <dlfcn.h>
#include <string>
#include <vector>

namespace CoopYieldLinux {

namespace {

using CoroutineIsActiveFn = bool(*)();
using YieldWaitTimeFn = bool(*)(void* job, uint32_t cMicrosecondsToSleep, const char* pchName);
using YieldIfTimeSliceFn = bool(*)(void* job, const char* ctx, bool* outYielded);

std::atomic<CoroutineIsActiveFn> g_coroutineIsActive{nullptr};
std::atomic<uintptr_t>           g_jobCurAddr{0};
std::atomic<YieldWaitTimeFn>     g_yieldWaitTime{nullptr};
std::atomic<YieldIfTimeSliceFn>  g_yieldIfTimeSlice{nullptr};
std::atomic<uint64_t>            g_yieldCount{0};
std::atomic<bool>                g_installed{false};

// Locate libvstdlib_s.so from /proc/self/maps and resolve Coroutine_IsActive
// via RTLD_NOLOAD (works even when Steam loads libvstdlib_s.so with RTLD_LOCAL).
CoroutineIsActiveFn ResolveCoroutineIsActive() {
    if (void* sym = dlsym(RTLD_DEFAULT, "Coroutine_IsActive")) {
        return reinterpret_cast<CoroutineIsActiveFn>(sym);
    }

    FILE* f = fopen("/proc/self/maps", "r");
    if (!f) return nullptr;

    std::string libPath;
    char line[1024];
    while (fgets(line, sizeof(line), f)) {
        const char* hit = strstr(line, "libvstdlib_s.so");
        if (!hit) continue;
        // Extract the full mapped path starting at the first '/' on the line.
        const char* slash = strchr(line, '/');
        if (!slash) continue;
        libPath = slash;
        while (!libPath.empty() &&
               (libPath.back() == '\n' || libPath.back() == '\r' || libPath.back() == ' ')) {
            libPath.pop_back();
        }
        break;
    }
    fclose(f);

    if (libPath.empty()) return nullptr;
    void* handle = dlopen(libPath.c_str(), RTLD_NOLOAD | RTLD_LAZY);
    if (!handle) {
        // Fallback: try bare soname with RTLD_NOLOAD.
        handle = dlopen("libvstdlib_s.so", RTLD_NOLOAD | RTLD_LAZY);
    }
    if (!handle) return nullptr;

    void* sym = dlsym(handle, "Coroutine_IsActive");
    dlclose(handle);
    return reinterpret_cast<CoroutineIsActiveFn>(sym);
}

void* ReadCurrentJob() {
    const uintptr_t addr = g_jobCurAddr.load(std::memory_order_acquire);
    if (!addr) return nullptr;
    void* job = nullptr;
    std::memcpy(&job, reinterpret_cast<const void*>(addr), sizeof(job));
    return job;
}

bool CanYieldOnCurrentThread() {
    if (!g_installed.load(std::memory_order_acquire)) return false;
    auto isActive = g_coroutineIsActive.load(std::memory_order_acquire);
    if (!isActive) return false;
    if (!ReadCurrentJob()) return false;
    return isActive();
}

bool TimedYieldCurrentJob(uint32_t waitMs) {
    if (!g_installed.load(std::memory_order_acquire)) return false;
    auto isActive = g_coroutineIsActive.load(std::memory_order_acquire);
    if (!isActive) return false;
    void* job = ReadCurrentJob();
    if (!job) return false;
    // Never yield when outside a coroutine stack (corrupts coroutine state).
    if (!isActive()) return false;

    // Primary: CJob::BYieldingWaitTime(job, usec, nullptr) places the job on
    // CJobMgr's timer wheel and yields immediately (~0.001ms main-thread cost,
    // zero busy-spin, full BMainLoop responsiveness even with concurrent syncs).
    if (auto waitFn = g_yieldWaitTime.load(std::memory_order_acquire)) {
        // Clamp to [1ms, 50ms] (well below k_cMicroSecJobPausedTimeout = 20s).
        uint32_t clampedMs = waitMs < 1 ? 1 : (waitMs > 50 ? 50 : waitMs);
        waitFn(job, clampedMs * 1000u, nullptr);
        uint64_t n = g_yieldCount.fetch_add(1, std::memory_order_relaxed) + 1;
        if (n == 1 || (n % 500) == 0) {
            LOG("[CoopYield] Linux cooperative job yield active (count=%llu, mode=BYieldingWaitTime)",
                static_cast<unsigned long long>(n));
        }
        return true;
    }

    // Fallback: CJob::BYieldIfTimeSlice(job, nullptr, &yielded).
    if (auto sliceFn = g_yieldIfTimeSlice.load(std::memory_order_acquire)) {
        bool yielded = false;
        sliceFn(job, nullptr, &yielded);
        if (yielded) {
            uint64_t n = g_yieldCount.fetch_add(1, std::memory_order_relaxed) + 1;
            if (n == 1 || (n % 500) == 0) {
                LOG("[CoopYield] Linux cooperative job yield active (count=%llu, mode=BYieldIfTimeSlice)",
                    static_cast<unsigned long long>(n));
            }
        }
        return yielded;
    }

    return false;
}

} // namespace

bool Install(uintptr_t steamBase, size_t steamSize) {
    (void)steamBase;
    (void)steamSize;
#if !defined(__x86_64__)
    LOG("[CoopYield] Linux cooperative job yield not yet implemented on i386");
    return false;
#else
    auto isActive = ResolveCoroutineIsActive();
    if (!isActive) {
        LOG("[CoopYield] WARNING: Coroutine_IsActive not resolved from libvstdlib_s.so; "
            "cooperative yield disabled");
        return false;
    }

    uintptr_t cachedBase = 0;
    size_t cachedSize = 0;
    std::vector<VtableHook::MappedRange> mapped;
    if (!VtableHook::GetCachedSteamclient(cachedBase, cachedSize, mapped)) {
        LOG("[CoopYield] WARNING: steamclient.so mapping cache unavailable; "
            "cooperative yield disabled");
        return false;
    }

    std::vector<LinuxCoopYield64::Range> ranges;
    ranges.reserve(mapped.size());
    for (const auto& m : mapped) {
        ranges.push_back({m.start, m.end, m.executable, m.writable});
    }

    LinuxCoopYield64::Result res{};
    LinuxCoopYield64::Diagnostics diag{};
    if (!LinuxCoopYield64::Resolve(ranges, res, &diag)) {
        LOG("[CoopYield] WARNING: Linux x86-64 yield resolver failed at stage=%s "
            "(dtorXrefs=%zu thisEqXrefs=%zu waitTime=%zu timeSlice=%zu); "
            "cooperative yield disabled",
            diag.failedStage, diag.dtorXrefs, diag.thisEqJobCurXrefs,
            diag.waitTimeCandidates, diag.timeSliceCandidates);
        return false;
    }

    g_coroutineIsActive.store(isActive, std::memory_order_release);
    g_jobCurAddr.store(res.jobCurGlobal, std::memory_order_release);
    g_yieldWaitTime.store(reinterpret_cast<YieldWaitTimeFn>(res.yieldWaitTime),
                          std::memory_order_release);
    g_yieldIfTimeSlice.store(reinterpret_cast<YieldIfTimeSliceFn>(res.yieldIfTimeSlice),
                             std::memory_order_release);
    g_yieldCount.store(0, std::memory_order_relaxed);
    g_installed.store(true, std::memory_order_release);

    CoopYield::SetCanYieldPredicate(&CanYieldOnCurrentThread);
    CoopYield::SetTimedYieldHook(&TimedYieldCurrentJob);

    LOG("[CoopYield] Linux x86-64 cooperative job yield enabled: "
        "g_pJobCur=%p (sc+0x%zx) waitTime=%p (sc+0x%zx) timeSlice=%p (sc+0x%zx) "
        "Coroutine_IsActive=%p",
        reinterpret_cast<void*>(res.jobCurGlobal),
        static_cast<size_t>(res.jobCurGlobal - cachedBase),
        reinterpret_cast<void*>(res.yieldWaitTime),
        res.yieldWaitTime ? static_cast<size_t>(res.yieldWaitTime - cachedBase) : 0,
        reinterpret_cast<void*>(res.yieldIfTimeSlice),
        res.yieldIfTimeSlice ? static_cast<size_t>(res.yieldIfTimeSlice - cachedBase) : 0,
        reinterpret_cast<void*>(isActive));
    return true;
#endif
}

void Uninstall() {
    g_installed.store(false, std::memory_order_release);
    CoopYield::DisableYieldHook();
    const uint64_t total = g_yieldCount.load(std::memory_order_relaxed);
    if (total > 0) {
        LOG("[CoopYield] Linux cooperative job yield disabled (total yields=%llu)",
            static_cast<unsigned long long>(total));
    }
}

uint64_t GetYieldCount() {
    return g_yieldCount.load(std::memory_order_relaxed);
}

} // namespace CoopYieldLinux
