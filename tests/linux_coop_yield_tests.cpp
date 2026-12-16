#include "coop_yield.h"
#include "coop_yield_resolver64.h"

#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <elf.h>
#include <fstream>
#include <mutex>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

namespace {

int g_failures = 0;

void Expect(bool cond, const char* msg) {
    if (!cond) {
        std::fprintf(stderr, "FAIL: %s\n", msg);
        ++g_failures;
    }
}

void TestTimedYieldSkipsMainThreadSleepAndKeepsLoopResponsive() {
    std::atomic<int> yieldCalls{0};
    std::atomic<int> simulatedUiFrames{0};
    std::atomic<bool> inCoroutine{true};
    std::atomic<uint32_t> lastWaitMs{0};

    CoopYield::SetCanYieldPredicate([&]() { return inCoroutine.load(); });
    CoopYield::SetTimedYieldHook([&](uint32_t waitMs) -> bool {
        if (!inCoroutine.load()) return false;
        yieldCalls.fetch_add(1, std::memory_order_relaxed);
        lastWaitMs.store(waitMs, std::memory_order_relaxed);
        // Simulate Steam's BMainLoop running a UI frame while coroutine is yielded.
        simulatedUiFrames.fetch_add(1, std::memory_order_relaxed);
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
        return true;
    });

    const auto mainTid = std::this_thread::get_id();
    std::atomic<bool> workerRanOnDifferentThread{false};

    // Simulate a 60ms slow cloud sync operation via RunCooperatively.
    int result = CoopYield::RunCooperatively([&]() -> int {
        workerRanOnDifferentThread.store(std::this_thread::get_id() != mainTid);
        std::this_thread::sleep_for(std::chrono::milliseconds(60));
        return 42;
    });

    Expect(result == 42, "RunCooperatively must return worker value");
    Expect(workerRanOnDifferentThread.load(),
           "RunCooperatively must run off Steam's main thread when coroutine is active");
    Expect(yieldCalls.load() >= 10,
           "RunCooperatively must yield Steam's coroutine repeatedly during slow I/O");
    Expect(simulatedUiFrames.load() >= 10,
           "Steam BMainLoop must keep rendering UI frames while sync waits");
    Expect(lastWaitMs.load() == 5,
           "PumpUntil timed yield hint should be 5ms");

    // When NOT in a Steam coroutine (e.g. background worker thread), RunCooperatively
    // must run inline with zero extra thread spawn and zero yields.
    inCoroutine.store(false);
    const int beforeYields = yieldCalls.load();
    std::atomic<bool> ranInline{false};
    CoopYield::RunCooperatively([&]() {
        ranInline.store(std::this_thread::get_id() == mainTid);
    });
    Expect(ranInline.load(),
           "RunCooperatively must execute inline when CanYieldCurrentThread() is false");
    Expect(yieldCalls.load() == beforeYields,
           "Inline RunCooperatively must not invoke yield hook");

    // LockCooperatively must yield while mutex is contended.
    inCoroutine.store(true);
    std::mutex mtx;
    mtx.lock();
    std::thread unlocker([&]() {
        std::this_thread::sleep_for(std::chrono::milliseconds(30));
        mtx.unlock();
    });
    const int yieldsBeforeLock = yieldCalls.load();
    {
        auto lk = CoopYield::LockCooperatively(mtx);
        Expect(lk.owns_lock(), "LockCooperatively must return an owned lock");
    }
    unlocker.join();
    Expect(yieldCalls.load() > yieldsBeforeLock,
           "LockCooperatively must yield while waiting on contended mutex");

    // Exception propagation from worker thread.
    bool caught = false;
    try {
        CoopYield::RunCooperatively([]() -> int {
            throw std::runtime_error("boom");
        });
    } catch (const std::runtime_error& e) {
        caught = (std::strcmp(e.what(), "boom") == 0);
    }
    Expect(caught, "RunCooperatively must propagate exceptions cleanly");

    // DisableYieldHook must stop invoking hook immediately.
    const int beforeDisable = yieldCalls.load();
    CoopYield::DisableYieldHook();
    Expect(!CoopYield::HasYieldHook(), "HasYieldHook must be false after DisableYieldHook");
    Expect(!CoopYield::CanYieldCurrentThread(),
           "CanYieldCurrentThread must be false after DisableYieldHook");
    Expect(!CoopYield::YieldWait(5), "YieldWait must return false when disabled");
    Expect(yieldCalls.load() == beforeDisable, "Disabled hook must never be called");

    // Clean up global hook state for subsequent tests.
    CoopYield::SetCanYieldPredicate(nullptr);
    CoopYield::SetTimedYieldHook(nullptr);
    CoopYield::SetYieldHook(nullptr);
}

#if defined(__x86_64__)
struct LoadedElf {
    std::vector<uint8_t> image;
    std::vector<LinuxCoopYield64::Range> ranges;
    uintptr_t base = 0;
};

bool LoadElfForResolve(const std::string& path, LoadedElf& out) {
    std::ifstream f(path, std::ios::binary | std::ios::ate);
    if (!f) return false;
    const auto sz = f.tellg();
    if (sz <= static_cast<std::streampos>(sizeof(Elf64_Ehdr))) return false;
    std::vector<uint8_t> raw(static_cast<size_t>(sz));
    f.seekg(0);
    if (!f.read(reinterpret_cast<char*>(raw.data()), sz)) return false;

    const auto* eh = reinterpret_cast<const Elf64_Ehdr*>(raw.data());
    if (std::memcmp(eh->e_ident, ELFMAG, SELFMAG) != 0 ||
        eh->e_ident[EI_CLASS] != ELFCLASS64 ||
        eh->e_machine != EM_X86_64) {
        return false;
    }

    uintptr_t maxEnd = 0;
    const auto* ph = reinterpret_cast<const Elf64_Phdr*>(raw.data() + eh->e_phoff);
    for (uint16_t i = 0; i < eh->e_phnum; ++i) {
        if (ph[i].p_type != PT_LOAD) continue;
        if (ph[i].p_vaddr + ph[i].p_memsz > maxEnd)
            maxEnd = static_cast<uintptr_t>(ph[i].p_vaddr + ph[i].p_memsz);
    }
    if (maxEnd == 0 || maxEnd > 512ULL * 1024 * 1024) return false;

    out.image.assign(maxEnd, 0);
    out.base = reinterpret_cast<uintptr_t>(out.image.data());
    out.ranges.clear();
    for (uint16_t i = 0; i < eh->e_phnum; ++i) {
        if (ph[i].p_type != PT_LOAD) continue;
        if (ph[i].p_filesz > 0 && ph[i].p_offset + ph[i].p_filesz <= raw.size()) {
            std::memcpy(out.image.data() + ph[i].p_vaddr,
                        raw.data() + ph[i].p_offset,
                        static_cast<size_t>(ph[i].p_filesz));
        }
        out.ranges.push_back({
            out.base + static_cast<uintptr_t>(ph[i].p_vaddr),
            out.base + static_cast<uintptr_t>(ph[i].p_vaddr + ph[i].p_memsz),
            (ph[i].p_flags & PF_X) != 0,
            (ph[i].p_flags & PF_W) != 0
        });
    }
    return true;
}

void TestRealSteamclientResolverAndCorruptionRejection() {
    std::string path;
    if (const char* env = std::getenv("CLOUDREDIRECT_TEST_STEAMCLIENT_SO")) {
        path = env;
    } else if (const char* home = std::getenv("HOME")) {
        std::string candidate = std::string(home) + "/.local/share/Steam/steamrt64/steamclient.so";
        std::ifstream test(candidate, std::ios::binary);
        if (test.good()) path = candidate;
    }
    if (path.empty()) {
        std::printf("[SKIP] steamrt64/steamclient.so not present; skipping real-ELF CoopYield probe\n");
        return;
    }

    LoadedElf elf;
    Expect(LoadElfForResolve(path, elf), "Failed to load steamclient.so ELF image");
    if (g_failures) return;

    LinuxCoopYield64::Result res{};
    LinuxCoopYield64::Diagnostics diag{};
    const bool ok = LinuxCoopYield64::Resolve(elf.ranges, res, &diag);
    Expect(ok, "LinuxCoopYield64::Resolve must succeed on real steamrt64/steamclient.so");
    Expect(res.jobCurGlobal != 0, "g_pJobCur must be resolved");
    Expect(res.yieldWaitTime != 0, "CJob::BYieldingWaitTime must be resolved");
    Expect(res.yieldIfTimeSlice != 0, "CJob::BYieldIfTimeSlice must be resolved");
    Expect(res.yieldWaitTime != res.yieldIfTimeSlice,
           "BYieldingWaitTime and BYieldIfTimeSlice must be distinct functions");
    Expect(LinuxCoopYield64::Contains(elf.ranges, res.jobCurGlobal, 8, false, true),
           "g_pJobCur must reside in a writable segment");
    Expect(LinuxCoopYield64::Contains(elf.ranges, res.yieldWaitTime, 16, true, false),
           "BYieldingWaitTime must reside in an executable segment");
    Expect(LinuxCoopYield64::Contains(elf.ranges, res.yieldIfTimeSlice, 16, true, false),
           "BYieldIfTimeSlice must reside in an executable segment");

    std::printf("[INFO] Real ELF %s -> g_pJobCur=0x%zx waitTime=0x%zx timeSlice=0x%zx\n",
                path.c_str(),
                static_cast<size_t>(res.jobCurGlobal - elf.base),
                static_cast<size_t>(res.yieldWaitTime - elf.base),
                static_cast<size_t>(res.yieldIfTimeSlice - elf.base));

    // Corruption test 1: corrupting ~CJOB anchor string must fail closed.
    {
        auto copy = elf.image;
        std::vector<LinuxCoopYield64::Range> ranges;
        uintptr_t base = reinterpret_cast<uintptr_t>(copy.data());
        for (const auto& r : elf.ranges) {
            ranges.push_back({base + (r.start - elf.base), base + (r.end - elf.base), r.executable, r.writable});
        }
        uintptr_t s = LinuxCoopYield64::FindUniqueCString(
            ranges, "~CJOB: %s has an unexpected threaded work item.");
        Expect(s != 0, "Anchor string must exist before corruption");
        if (s) *reinterpret_cast<char*>(s) = 'X';
        LinuxCoopYield64::Result bad{};
        LinuxCoopYield64::Diagnostics bdiag{};
        Expect(!LinuxCoopYield64::Resolve(ranges, bad, &bdiag),
               "Corrupted ~CJOB anchor must fail closed");
    }

    // Corruption test 2: corrupting "this == g_pJobCur" must fail closed.
    {
        auto copy = elf.image;
        std::vector<LinuxCoopYield64::Range> ranges;
        uintptr_t base = reinterpret_cast<uintptr_t>(copy.data());
        for (const auto& r : elf.ranges) {
            ranges.push_back({base + (r.start - elf.base), base + (r.end - elf.base), r.executable, r.writable});
        }
        uintptr_t s = LinuxCoopYield64::FindUniqueCString(ranges, "this == g_pJobCur");
        Expect(s != 0, "this == g_pJobCur string must exist before corruption");
        if (s) *reinterpret_cast<char*>(s) = 'X';
        LinuxCoopYield64::Result bad{};
        Expect(!LinuxCoopYield64::Resolve(ranges, bad),
               "Corrupted this == g_pJobCur must fail closed");
    }

    // Corruption test 3: corrupting BYieldingWaitTime string falls back cleanly to BYieldIfTimeSlice.
    {
        auto copy = elf.image;
        std::vector<LinuxCoopYield64::Range> ranges;
        uintptr_t base = reinterpret_cast<uintptr_t>(copy.data());
        for (const auto& r : elf.ranges) {
            ranges.push_back({base + (r.start - elf.base), base + (r.end - elf.base), r.executable, r.writable});
        }
        uintptr_t s = LinuxCoopYield64::FindUniqueCString(ranges, "0 != cMicrosecondsToSleep");
        if (s) *reinterpret_cast<char*>(s) = 'X';
        LinuxCoopYield64::Result fallback{};
        Expect(LinuxCoopYield64::Resolve(ranges, fallback),
               "When BYieldingWaitTime fails verification, BYieldIfTimeSlice fallback must still resolve");
        Expect(fallback.yieldWaitTime == 0,
               "Corrupted BYieldingWaitTime must not be returned");
        Expect(fallback.yieldIfTimeSlice == base + (res.yieldIfTimeSlice - elf.base),
               "Fallback BYieldIfTimeSlice must match exact address");
    }
}
#endif

} // namespace

int main() {
    TestTimedYieldSkipsMainThreadSleepAndKeepsLoopResponsive();
#if defined(__x86_64__)
    TestRealSteamclientResolverAndCorruptionRejection();
#endif
    if (g_failures == 0) {
        std::printf("[PASS] All linux_coop_yield_tests passed!\n");
        return 0;
    }
    std::fprintf(stderr, "[FAIL] %d failure(s) in linux_coop_yield_tests\n", g_failures);
    return 1;
}
