// Exercise inline detours on synthetic RX pages (and live execution on x86-64).
#include "../src/platform/linux/gamesplayed_hook.cpp"
#include "../src/platform/linux/live_playtime.cpp"
#include <cstdio>
#include <cstdlib>
#include <string>
#include <sys/wait.h>
#include <signal.h>
#include <sys/resource.h>

#define CHECK(c)                                                                                             \
    do {                                                                                                     \
        if (!(c)) {                                                                                          \
            fprintf(stderr, "FAIL %d: %s\n", __LINE__, #c);                                                  \
            return 1;                                                                                        \
        }                                                                                                    \
    } while (false)
namespace Log {
void Write(const char*, ...) {}
} // namespace Log

#if defined(__x86_64__)
namespace VtableHook {
bool GetCachedSteamclient(uintptr_t&, size_t&, std::vector<MappedRange>&) { return false; }
void** FindVtableByRTTIName(const char*, uintptr_t, size_t) { return nullptr; }
void* FindGlobalWithVtable(void*, uintptr_t, size_t) { return nullptr; }
} // namespace VtableHook
#endif

static int g_gamesPlayedCalls = 0;
static int g_storeStatsCalls = 0;
static std::string g_lastObserved;

namespace StatsHandlers {
std::vector<uint32_t> ObserveGamesPlayed(const uint8_t* data, size_t len) {
    ++g_gamesPlayedCalls;
    g_lastObserved.assign(reinterpret_cast<const char*>(data), len);
    return {};
}
void ObserveStoreUserStats(const uint8_t* data, size_t len) {
    ++g_storeStatsCalls;
    g_lastObserved.assign(reinterpret_cast<const char*>(data), len);
}
} // namespace StatsHandlers
namespace MetadataSync {
std::atomic<bool> syncPlaytime{true};
std::atomic<bool> syncAchievements{true};
} // namespace MetadataSync
namespace StatsHandlers {
PB::Writer BuildLastPlayedNotificationBody(const std::vector<uint32_t>&) {
    return {};
}
} // namespace StatsHandlers

static bool RejectsWrite(uint8_t* code) {
    const pid_t child = fork();
    if (child < 0)
        return false;
    if (child == 0) {
        code[0] = 0;
        _exit(0);
    }
    int status = 0;
    return waitpid(child, &status, 0) == child && WIFSIGNALED(status) && WTERMSIG(status) == SIGSEGV;
}

#if defined(__x86_64__)
static const uint8_t* FakeSerializeBody(void* bodyObj, size_t* outLen) {
    const auto* s = static_cast<const std::string*>(bodyObj);
    if (outLen) *outLen = s->size();
    return reinterpret_cast<const uint8_t*>(s->data());
}

static int g_ctorCalls = 0;
static int g_initCalls = 0;
static int g_dtorCalls = 0;
static int g_parseCalls = 0;
static void* g_fakeInnerPtr = nullptr;

static void FakeMsgCtor(void* self, int, int) {
    ++g_ctorCalls;
    std::memset(self, 0, 0x50);
}
static void FakeMsgInit(void* self) {
    ++g_initCalls;
    *reinterpret_cast<void**>(static_cast<uint8_t*>(self) + 0x38) = g_fakeInnerPtr;
}
static void FakeMsgDtor(void* self) {
    ++g_dtorCalls;
    *reinterpret_cast<void**>(static_cast<uint8_t*>(self) + 0x38) = nullptr;
}
static int FakeParseFromArray(void* inner, const void* data, int size) {
    ++g_parseCalls;
    return (inner == g_fakeInnerPtr && data != nullptr && size > 0) ? 1 : 0;
}
#endif

int main() {
    const rlimit core{0, 0};
    setrlimit(RLIMIT_CORE, &core);
    const size_t page = sysconf(_SC_PAGESIZE);
    auto code = static_cast<uint8_t*>(
        mmap(nullptr, page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
    CHECK(code != MAP_FAILED);
#if !defined(__x86_64__)
    memcpy(code, GamesPlayedHook::kSigBytes, GamesPlayedHook::kSigLen);
    std::vector<uint8_t> saved(code, code + GamesPlayedHook::kSigLen);
    CHECK(mprotect(code, page, PROT_READ | PROT_EXEC) == 0);
    CHECK(GamesPlayedHook::Install(reinterpret_cast<uintptr_t>(code), page));
    CHECK(code[GamesPlayedHook::PROLOGUE_LEN] == 0xe9);
    CHECK(GamesPlayedHook::Remove());
    CHECK(!memcmp(code, saved.data(), saved.size()));
    CHECK(GamesPlayedHook::Remove());
    CHECK(RejectsWrite(code));
    CHECK(mprotect(code, page, PROT_READ | PROT_WRITE) == 0);
    memset(code, 0x90, page);
    const std::vector<uint8_t> original(code, code + page);
    LivePlaytime::g_writerStart = code;
    CHECK(mprotect(code, page, PROT_READ | PROT_EXEC) == 0);
    CHECK(LivePlaytime::InstallUserCapture());
    CHECK(code[LivePlaytime::WRITER_PROLOGUE] == 0xe9);
    CHECK(LivePlaytime::RemoveUserCapture());
    CHECK(!memcmp(code, original.data(), original.size()));
    CHECK(LivePlaytime::RemoveUserCapture());
    CHECK(RejectsWrite(code));
#else
    // Blank page must be rejected by the resolver
    CHECK(mprotect(code, page, PROT_READ | PROT_EXEC) == 0);
    CHECK(!GamesPlayedHook::Install(reinterpret_cast<uintptr_t>(code), page));
    CHECK(GamesPlayedHook::Remove());
    CHECK(!LivePlaytime::InstallUserCapture());
    CHECK(LivePlaytime::RemoveUserCapture());

    // Live x86-64 detour execution test for GamesPlayedHook:
    // Build a real SysV AMD64 function with BAsyncSend's exact 17-byte prologue that
    // returns (int)(rsi + 7) while exercising an aligned 16-byte SSE store on stack.
    CHECK(mprotect(code, page, PROT_READ | PROT_WRITE) == 0);
    const uint8_t fakeSendCode[] = {
        0x41, 0x57, 0x41, 0x56, 0x41, 0x55, 0x41, 0x54, // push r15..r12
        0x55, 0x53,                                     // push rbp; push rbx
        0x48, 0x89, 0xFB,                               // mov rbx, rdi
        0x48, 0x83, 0xEC, 0x68,                         // sub rsp, 0x68 (aligned!)
        0x0F, 0x29, 0x04, 0x24,                         // movaps [rsp], xmm0 (faults if misaligned!)
        0x8D, 0x46, 0x07,                               // lea eax, [rsi+7]
        0x48, 0x83, 0xC4, 0x68,                         // add rsp, 0x68
        0x5B, 0x5D, 0x41, 0x5C, 0x41, 0x5D, 0x41, 0x5E, 0x41, 0x5F,
        0xC3                                            // ret
    };
    std::memcpy(code, fakeSendCode, sizeof(fakeSendCode));
    const std::vector<uint8_t> savedSend(code, code + sizeof(fakeSendCode));
    CHECK(mprotect(code, page, PROT_READ | PROT_EXEC) == 0);

    GamesPlayedHook::SetSerializer(&FakeSerializeBody);
    CHECK(GamesPlayedHook::InstallAt64(code, 17, 0x28, 0x38));
    CHECK(code[0] == 0xFF && code[1] == 0x25);
    CHECK(RejectsWrite(code));

    auto sendFn = reinterpret_cast<int (*)(void*, uint32_t)>(code);
    alignas(16) uint8_t fakeMsg[0x50] = {};
    std::string payloadGames = "games-played-body";
    std::string payloadStats = "store-stats-body";
    *reinterpret_cast<uint32_t*>(fakeMsg + 0x28) = 5410u | 0x80000000u;
    *reinterpret_cast<void**>(fakeMsg + 0x38) = &payloadGames;
    CHECK(sendFn(fakeMsg, 40) == 47);
    CHECK(g_gamesPlayedCalls == 1 && g_storeStatsCalls == 0);
    CHECK(g_lastObserved == payloadGames);

    *reinterpret_cast<uint32_t*>(fakeMsg + 0x28) = 5466u | 0x80000000u;
    *reinterpret_cast<void**>(fakeMsg + 0x38) = &payloadStats;
    CHECK(sendFn(fakeMsg, 100) == 107);
    CHECK(g_gamesPlayedCalls == 1 && g_storeStatsCalls == 1);
    CHECK(g_lastObserved == payloadStats);

    *reinterpret_cast<uint32_t*>(fakeMsg + 0x28) = 123u | 0x80000000u;
    CHECK(sendFn(fakeMsg, 5) == 12);
    CHECK(g_gamesPlayedCalls == 1 && g_storeStatsCalls == 1);

    CHECK(GamesPlayedHook::Remove());
    CHECK(std::memcmp(code, savedSend.data(), savedSend.size()) == 0);
    CHECK(GamesPlayedHook::Remove());
    CHECK(RejectsWrite(code));
    // Calling after Remove must NOT invoke observer
    *reinterpret_cast<uint32_t*>(fakeMsg + 0x28) = 5410u | 0x80000000u;
    CHECK(sendFn(fakeMsg, 10) == 17);
    CHECK(g_gamesPlayedCalls == 1);

    // Live x86-64 detour execution test for LivePlaytime (PlaytimeWriter + Apply)
    CHECK(mprotect(code, page, PROT_READ | PROT_WRITE) == 0);
    const uint8_t fakeWriterCode[] = {
        0x41, 0x57, 0x41, 0x56, 0x41, 0x55, 0x41, 0x54, // push r15..r12
        0x55, 0x53,                                     // push rbp; push rbx
        0x48, 0x83, 0xEC, 0x38,                         // sub rsp, 0x38 (14 bytes, aligned!)
        0x0F, 0x29, 0x04, 0x24,                         // movaps [rsp], xmm0 (alignment check!)
        0x89, 0xD0,                                     // mov eax, edx (return count)
        0x48, 0x83, 0xC4, 0x38,                         // add rsp, 0x38
        0x5B, 0x5D, 0x41, 0x5C, 0x41, 0x5D, 0x41, 0x5E, 0x41, 0x5F,
        0xC3                                            // ret
    };
    std::memcpy(code, fakeWriterCode, sizeof(fakeWriterCode));
    const std::vector<uint8_t> savedWriter(code, code + sizeof(fakeWriterCode));
    CHECK(mprotect(code, page, PROT_READ | PROT_EXEC) == 0);

    LivePlaytime::g_writerStart = code;
    LivePlaytime::g_writerPrologueLen = 14;
    LivePlaytime::g_msgCtor = &FakeMsgCtor;
    LivePlaytime::g_msgInit = &FakeMsgInit;
    LivePlaytime::g_msgDtor = &FakeMsgDtor;
    LivePlaytime::g_parseFromArray = &FakeParseFromArray;
    LivePlaytime::g_respWrapperVt = 0x1111222233334444ull;
    LivePlaytime::g_respDescriptor = 0x5555666677778888ull;
    LivePlaytime::g_offBody = 0x38;
    LivePlaytime::g_respGamesCountOff = 0x18;
    LivePlaytime::g_respGamesArrayOff = 0x20;
    LivePlaytime::g_respGamesElemSkip = 8;
    LivePlaytime::g_pUser.store(0);

    CHECK(LivePlaytime::InstallUserCapture());
    CHECK(code[0] == 0xFF && code[1] == 0x25);
    CHECK(RejectsWrite(code));

    auto writerFn = reinterpret_cast<int (*)(void*, void*, int)>(code);
    int fakeUserObj = 0x1234;
    uint64_t fakeArrayBuf[4] = {2, 0xAAA, 0xBBB, 0};
    CHECK(writerFn(&fakeUserObj, fakeArrayBuf + 1, 2) == 2);
    CHECK(LivePlaytime::g_pUser.load() == reinterpret_cast<uintptr_t>(&fakeUserObj));
    CHECK(LivePlaytime::Ready());

    // Exercise Apply() end-to-end through the hooked writer
    alignas(16) uint8_t fakeInner[0x40] = {};
    *reinterpret_cast<int32_t*>(fakeInner + 0x18) = 2;
    *reinterpret_cast<uintptr_t*>(fakeInner + 0x20) = reinterpret_cast<uintptr_t>(fakeArrayBuf);
    g_fakeInnerPtr = fakeInner;

    LivePlaytime::Queue({0x0A, 0x02, 0x08, 0x01});
    LivePlaytime::DrainOnNetThread();
    CHECK(g_ctorCalls == 1 && g_initCalls == 1 && g_parseCalls == 1 && g_dtorCalls == 1);

    CHECK(LivePlaytime::RemoveUserCapture());
    CHECK(std::memcmp(code, savedWriter.data(), savedWriter.size()) == 0);
    CHECK(LivePlaytime::RemoveUserCapture());
    CHECK(RejectsWrite(code));
#endif
    munmap(code, page);
}
