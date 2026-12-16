#include "live_playtime.h"
#include "log.h"
#include "memory_protection.h"
#if defined(__x86_64__)
#include "stats_resolver64.h"
#include "vtable_hook.h"
#endif

#include <atomic>
#include <cstring>
#include <csetjmp>
#include <csignal>
#include <mutex>
#include <queue>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

namespace LivePlaytime {

#if defined(__x86_64__)
using WriterFn  = int (*)(void* pUser, void* games, int count);
using MsgCtorFn = void (*)(void* self, int emsg, int flags);
using MsgInitFn = void (*)(void* self);
using MsgDtorFn = void (*)(void* self);

static constexpr size_t kJumpPatchLen64 = 14; // ff 25 00 00 00 00 <u64>
static constexpr size_t kWrapQwords64   = 16; // 128 bytes (CProtoBufMsgBase is 0x50 bytes)

static ParseFromArrayFn g_parseFromArray = nullptr;
static MsgCtorFn g_msgCtor = nullptr;
static MsgInitFn g_msgInit = nullptr;
static MsgDtorFn g_msgDtor = nullptr;
static uintptr_t g_respWrapperVt = 0;
static uintptr_t g_respDescriptor = 0;
static size_t    g_offBody = 0;
static size_t    g_respGamesArrayOff = 0;
static size_t    g_respGamesCountOff = 0;
static size_t    g_respGamesElemSkip = 0;

static std::atomic<uintptr_t> g_pUser{0};
static std::atomic<bool> g_captureInstalled{false};
static std::atomic<bool> g_shuttingDown{false};
static std::atomic<int>  g_inFlight{0};

static uint8_t* g_writerStart = nullptr;
static size_t   g_writerPrologueLen = 0;
static uint8_t* g_hookPoint = nullptr;
static uint8_t  g_savedBytes[32];
static size_t   g_savedLen = 0;
static MemoryProtection g_protection;
static uint8_t* g_trampoline = nullptr;

// Thread-scoped crash guard: a layout mismatch in the parse/writer calls faults
// to SIGSEGV on the current thread; convert it to a skipped update instead of a crash
// without catching faults from unrelated Steam threads.
static sigjmp_buf g_jmp;
static std::atomic<pid_t> g_inCallTid{0};
static struct sigaction g_prevSegv{};
static struct sigaction g_prevBus{};

static pid_t CurrentTid64() {
    return static_cast<pid_t>(syscall(SYS_gettid));
}

static void CrashHandler64(int sig, siginfo_t* info, void* ctx) {
    if (g_inCallTid.load(std::memory_order_acquire) == CurrentTid64())
        siglongjmp(g_jmp, sig);

    const struct sigaction& prev = (sig == SIGBUS) ? g_prevBus : g_prevSegv;
    if ((prev.sa_flags & SA_SIGINFO) && prev.sa_sigaction) {
        prev.sa_sigaction(sig, info, ctx);
        return;
    }
    if (prev.sa_handler == SIG_IGN) return;
    if (prev.sa_handler != SIG_DFL && prev.sa_handler != nullptr) {
        prev.sa_handler(sig);
        return;
    }
    struct sigaction dfl{};
    dfl.sa_handler = SIG_DFL;
    sigemptyset(&dfl.sa_mask);
    sigaction(sig, &dfl, nullptr);
    raise(sig);
}

class CallGuard64 {
public:
    CallGuard64() {
        struct sigaction sa{};
        sa.sa_sigaction = CrashHandler64;
        sigemptyset(&sa.sa_mask);
        sa.sa_flags = SA_SIGINFO;
        sigaction(SIGSEGV, &sa, &g_prevSegv);
        sigaction(SIGBUS, &sa, &g_prevBus);
        g_inCallTid.store(CurrentTid64(), std::memory_order_release);
    }
    ~CallGuard64() {
        g_inCallTid.store(0, std::memory_order_release);
        sigaction(SIGSEGV, &g_prevSegv, nullptr);
        sigaction(SIGBUS, &g_prevBus, nullptr);
    }
};

extern "C" void LivePlaytime_CaptureUser64(void* pUser) {
    g_inFlight.fetch_add(1, std::memory_order_acquire);
    if (!g_shuttingDown.load(std::memory_order_acquire) && pUser) {
        uintptr_t addr = reinterpret_cast<uintptr_t>(pUser);
        uintptr_t prev = g_pUser.exchange(addr, std::memory_order_acq_rel);
        if (prev != addr) {
            LOG("[Stats] Captured CUser=%p for live playtime updates", pUser);
        }
    }
    g_inFlight.fetch_sub(1, std::memory_order_release);
}

static bool BuildTrampoline64(uint8_t* funcStart, size_t stolenLen) {
    if (stolenLen < kJumpPatchLen64 || stolenLen > sizeof(g_savedBytes)) return false;
    long ps = sysconf(_SC_PAGESIZE);
    if (ps <= 0) return false;

    uint8_t* mem = static_cast<uint8_t*>(
        mmap(nullptr, static_cast<size_t>(ps), PROT_READ | PROT_WRITE,
             MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
    if (mem == MAP_FAILED) return false;

    uint8_t* p = mem;
    auto emit = [&](std::initializer_list<uint8_t> b) { for (uint8_t x : b) *p++ = x; };
    auto emit64 = [&](uint64_t v) { std::memcpy(p, &v, sizeof(v)); p += sizeof(v); };

    emit({0x57, 0x56, 0x52, 0x51, 0x41, 0x50, 0x41, 0x51, 0x50}); // push rdi,rsi,rdx,rcx,r8,r9,rax
    emit({0x48, 0xB8}); emit64(reinterpret_cast<uint64_t>(&LivePlaytime_CaptureUser64));
    emit({0xFF, 0xD0});                                           // call rax
    emit({0x58, 0x41, 0x59, 0x41, 0x58, 0x59, 0x5A, 0x5E, 0x5F}); // pop rax,r9,r8,rcx,rdx,rsi,rdi

    std::memcpy(p, funcStart, stolenLen);
    p += stolenLen;

    emit({0xFF, 0x25, 0x00, 0x00, 0x00, 0x00});                   // jmp qword ptr [rip+0]
    emit64(reinterpret_cast<uint64_t>(funcStart + stolenLen));

    __builtin___clear_cache(reinterpret_cast<char*>(mem), reinterpret_cast<char*>(p));
    if (mprotect(mem, static_cast<size_t>(ps), PROT_READ | PROT_EXEC) != 0) {
        munmap(mem, static_cast<size_t>(ps));
        return false;
    }

    g_trampoline = mem;
    return true;
}

static std::vector<LinuxStats64::Range> BuildSteamRanges64(uintptr_t base, size_t size) {
    std::vector<LinuxStats64::Range> ranges;
    uintptr_t cachedBase = 0;
    size_t cachedSize = 0;
    std::vector<VtableHook::MappedRange> mapped;
    if (VtableHook::GetCachedSteamclient(cachedBase, cachedSize, mapped) &&
        cachedBase == base && !mapped.empty()) {
        ranges.reserve(mapped.size());
        for (const auto& r : mapped)
            ranges.push_back({r.start, r.end, r.executable, r.writable});
        return ranges;
    }
    if (base && size) {
        ranges.push_back({base, base + size, true, false});
        ranges.push_back({base, base + size, false, false});
    }
    return ranges;
}

bool Resolve(uintptr_t base, size_t size, ParseFromArrayFn parse) {
    g_parseFromArray = parse;
    g_writerStart = nullptr;
    g_writerPrologueLen = 0;
    g_msgCtor = nullptr;
    g_msgInit = nullptr;
    g_msgDtor = nullptr;
    g_respWrapperVt = 0;
    g_respDescriptor = 0;
    g_offBody = 0;
    g_respGamesArrayOff = 0;
    g_respGamesCountOff = 0;
    g_respGamesElemSkip = 0;

    const auto ranges = BuildSteamRanges64(base, size);
    LinuxStats64::LivePlaytimeResult res{};
    LinuxStats64::Diagnostics diag{};
    if (!LinuxStats64::ResolveLivePlaytime(ranges, res, &diag)) {
        LOG("[Stats] LivePlaytime x86-64 resolve failed at stage=%s (xrefs=%zu) -- live UI updates disabled",
            diag.failedStage, diag.lastPlayedXrefs);
        return false;
    }

    void** wrapVt = VtableHook::FindVtableByRTTIName(
        "12CProtoBufMsgI35CPlayer_GetLastPlayedTimes_ResponseE", base, size);
    if (!wrapVt) {
        LOG("[Stats] LivePlaytime x86-64: wrapper RTTI vtable not found -- live UI updates disabled");
        return false;
    }

    void** rawVt = VtableHook::FindVtableByRTTIName(
        "35CPlayer_GetLastPlayedTimes_Response", base, size);
    if (!rawVt) {
        LOG("[Stats] LivePlaytime x86-64: raw Response RTTI vtable not found -- live UI updates disabled");
        return false;
    }

    void* desc = VtableHook::FindGlobalWithVtable(reinterpret_cast<void*>(rawVt), base, size);
    if (!desc) {
        LOG("[Stats] LivePlaytime x86-64: Response descriptor not found -- live UI updates disabled");
        return false;
    }

    g_writerStart = reinterpret_cast<uint8_t*>(res.playtimeWriter);
    g_writerPrologueLen = res.writerPrologueLen;
    g_msgCtor = reinterpret_cast<MsgCtorFn>(res.msgCtor);
    g_msgInit = reinterpret_cast<MsgInitFn>(res.msgInit);
    g_msgDtor = reinterpret_cast<MsgDtorFn>(res.msgDtor);
    g_respWrapperVt = reinterpret_cast<uintptr_t>(wrapVt);
    g_respDescriptor = reinterpret_cast<uintptr_t>(desc);
    g_offBody = res.offBody;
    g_respGamesArrayOff = res.respGamesArrayOff;
    g_respGamesCountOff = res.respGamesCountOff;
    g_respGamesElemSkip = res.respGamesElemSkip;

    LOG("[Stats] LivePlaytime x86-64 resolved: writer=%p(pro=%zu) ctor=%p init=%p dtor=%p "
        "wrapVt=%p desc=%p bodyOff=0x%zx arrOff=0x%zx cntOff=0x%zx skip=%zu",
        g_writerStart, g_writerPrologueLen,
        reinterpret_cast<void*>(res.msgCtor),
        reinterpret_cast<void*>(res.msgInit),
        reinterpret_cast<void*>(res.msgDtor),
        wrapVt, desc, g_offBody, g_respGamesArrayOff, g_respGamesCountOff, g_respGamesElemSkip);
    return true;
}

bool InstallUserCapture() {
    if (!g_writerStart || g_writerPrologueLen < kJumpPatchLen64 ||
        g_writerPrologueLen > sizeof(g_savedBytes))
        return false;

    bool expected = false;
    if (!g_captureInstalled.compare_exchange_strong(expected, true)) return true;

    g_shuttingDown.store(false, std::memory_order_release);
    g_hookPoint = g_writerStart;
    g_savedLen = g_writerPrologueLen;
    std::memcpy(g_savedBytes, g_hookPoint, g_savedLen);

    if (!BuildTrampoline64(g_hookPoint, g_savedLen)) {
        g_captureInstalled.store(false, std::memory_order_release);
        return false;
    }
    if (!g_protection.Capture(g_hookPoint, g_savedLen) || !g_protection.MakeWritable()) {
        RemoveUserCapture();
        return false;
    }

    uint8_t patch[sizeof(g_savedBytes)];
    patch[0] = 0xFF; patch[1] = 0x25;
    patch[2] = 0x00; patch[3] = 0x00; patch[4] = 0x00; patch[5] = 0x00;
    uint64_t dst = reinterpret_cast<uint64_t>(g_trampoline);
    std::memcpy(patch + 6, &dst, sizeof(dst));
    for (size_t i = kJumpPatchLen64; i < g_savedLen; ++i) patch[i] = 0x90;

    std::memcpy(g_hookPoint, patch, g_savedLen);
    __builtin___clear_cache(reinterpret_cast<char*>(g_hookPoint),
                            reinterpret_cast<char*>(g_hookPoint + g_savedLen));
    if (!g_protection.Restore()) {
        RemoveUserCapture();
        return false;
    }
    LOG("[Stats] LivePlaytime x86-64 CUser-capture detour installed at %p (stolen=%zu) -> %p",
        g_hookPoint, g_savedLen, g_trampoline);
    return true;
}

bool RemoveUserCapture() {
    if (!g_captureInstalled.load(std::memory_order_acquire)) return true;
    g_shuttingDown.store(true, std::memory_order_release);

    if (g_protection.count) {
        if (!g_protection.MakeWritable()) {
            if (errno == ENOMEM && g_protection.AllPagesUnmapped()) {
                g_protection = {};
                g_captureInstalled.store(false, std::memory_order_release);
                return true;
            }
            return false;
        }
        std::memcpy(g_hookPoint, g_savedBytes, g_savedLen);
        __builtin___clear_cache(reinterpret_cast<char*>(g_hookPoint),
                                reinterpret_cast<char*>(g_hookPoint + g_savedLen));
        if (!g_protection.Restore()) return false;
    }
    for (int i = 0; i < 300 && g_inFlight.load(std::memory_order_acquire) > 0; ++i)
        usleep(10000); // up to 3s

    g_protection = {};
    g_hookPoint = nullptr;
    g_savedLen = 0;
    g_captureInstalled.store(false, std::memory_order_release);
    return true;
}

bool Ready() {
    return g_writerStart && g_msgCtor && g_msgInit && g_msgDtor &&
           g_respWrapperVt && g_respDescriptor && g_parseFromArray &&
           g_offBody && g_respGamesArrayOff && g_respGamesCountOff && g_respGamesElemSkip &&
           g_pUser.load(std::memory_order_acquire) != 0;
}

void Apply(const std::vector<uint8_t>& respBody) {
    if (respBody.empty() || !Ready()) return;
    void* pUser = reinterpret_cast<void*>(g_pUser.load(std::memory_order_acquire));

    alignas(16) uint64_t wrapper[kWrapQwords64] = {};

    CallGuard64 guard;
    if (sigsetjmp(g_jmp, 1) != 0) {
        LOG("[Stats] LivePlaytime::Apply crashed in steamclient call -- skipped");
        return;
    }

    g_msgCtor(wrapper, 0, 0);
    wrapper[0] = g_respWrapperVt;
    wrapper[1] = g_respDescriptor;
    g_msgInit(wrapper);

    void* inner = *reinterpret_cast<void**>(reinterpret_cast<uint8_t*>(wrapper) + g_offBody);
    if (!inner) {
        LOG("[Stats] LivePlaytime::Apply: inner body alloc failed");
        wrapper[0] = g_respWrapperVt;
        g_msgDtor(wrapper);
        return;
    }

    if (!g_parseFromArray(inner, respBody.data(), static_cast<int>(respBody.size()))) {
        LOG("[Stats] LivePlaytime::Apply: ParseFromArray failed (%zu bytes)", respBody.size());
        wrapper[0] = g_respWrapperVt;
        g_msgDtor(wrapper);
        return;
    }

    const auto* innerBytes = static_cast<const uint8_t*>(inner);
    const uintptr_t arrayBase = *reinterpret_cast<const uintptr_t*>(innerBytes + g_respGamesArrayOff);
    const int32_t count = *reinterpret_cast<const int32_t*>(innerBytes + g_respGamesCountOff);
    const uintptr_t games = arrayBase ? (arrayBase + g_respGamesElemSkip) : 0;

    if (games && count > 0) {
        auto writer = reinterpret_cast<WriterFn>(g_writerStart);
        writer(pUser, reinterpret_cast<void*>(games), count);
        LOG("[Stats] LivePlaytime::Apply: pushed %d game(s) to live client map", count);
    } else {
        LOG("[Stats] LivePlaytime::Apply: no games parsed (count=%d)", count);
    }

    wrapper[0] = g_respWrapperVt;
    g_msgDtor(wrapper);
}

static std::queue<std::vector<uint8_t>> g_queue;
static std::mutex g_queueMutex;

void Queue(const std::vector<uint8_t>& respBody) {
    if (respBody.empty()) return;
    std::lock_guard<std::mutex> lock(g_queueMutex);
    g_queue.push(respBody);
}

void DrainOnNetThread() {
    if (!Ready()) return;
    std::vector<std::vector<uint8_t>> batch;
    {
        std::lock_guard<std::mutex> lock(g_queueMutex);
        while (!g_queue.empty()) {
            batch.push_back(std::move(g_queue.front()));
            g_queue.pop();
        }
    }
    for (auto& body : batch)
        Apply(body);
}
#else

// Resolved steamclient.so entry points (file offsets from IDA, base added at
// runtime; sig-scanned below).
//   sub_182F530  writer:   (CUser*, Game** games, int count) -> syncTime
//   sub_182F840  wrapper:  (CUser*, Response_msg*) -> calls writer (games@+20,count@+12)
//   sub_2AC91C0  msg ctor: zeroes the CProtoBufMsg wrapper
//   sub_2ACA490  msg init: allocates the inner MessageLite body at wrapper[8]
//   sub_2AC8970  msg dtor
//   sub_1132CD0  registry int write (CUser+2648 obj, 3, key, val)
//   off_2E15B4C  CProtoBufMsg<...Response> typed wrapper vtable
//   off_2EA3FFC  CPlayer_GetLastPlayedTimes_Response descriptor
using WriterFn   = int(*)(int pUser, int games, int count);
using WrapperFn  = int(*)(int pUser, int respMsg);
using MsgCtorFn  = void(*)(int self, int a2, int a3);
using MsgInitFn  = void(*)(int self);
using MsgDtorFn  = void(*)(int self);

static uintptr_t g_base = 0;
static ParseFromArrayFn g_parseFromArray = nullptr;
static WrapperFn  g_wrapper = nullptr;   // sub_182F840
static MsgCtorFn  g_msgCtor = nullptr;
static MsgInitFn  g_msgInit = nullptr;
static MsgDtorFn  g_msgDtor = nullptr;
static uintptr_t  g_respWrapperVt = 0;   // base + 0x2E15B4C
static uintptr_t  g_respDescriptor = 0;  // base + 0x2EA3FFC

// Inner CPlayer_GetLastPlayedTimes_Response (32-bit): games array ptr @ +20,
// element count @ +12. CProtoBufMsg wrapper: inner body at wrapper[8].
static constexpr size_t RESP_OFF_GAMES_ARRAY = 20;
static constexpr size_t RESP_OFF_GAMES_COUNT = 12;
static constexpr size_t WRAP_INNER_SLOT      = 8;   // wrapper[8] = m_pProtoBufBody
static constexpr size_t WRAP_DWORDS          = 12;  // wrapper allocation (msg ctor writes up to +0x1C)

// Captured CUser pointer (recorded by the writer-entry detour).
static std::atomic<int> g_pUser{0};

// Signature scan; PIC call/add displacements are wildcarded.
struct Sig { const uint8_t* bytes; const uint8_t* mask; size_t len; };

// writer sub_182F530:  E8 ?? ?? ?? ?? 05 ?? ?? ?? ?? 55 89 E5 57 56 53 83 EC 3C 8B 4D 10 89 45 D0 85 C9 0F 8E
static const uint8_t kWriterB[] = {0xE8,0,0,0,0, 0x05,0,0,0,0, 0x55,0x89,0xE5,0x57,0x56,0x53,0x83,0xEC,0x3C,0x8B,0x4D,0x10,0x89,0x45,0xD0,0x85,0xC9,0x0F,0x8E};
static const uint8_t kWriterM[] = {1,0,0,0,0, 1,0,0,0,0, 1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1};

// Wrapper sub_182F840 loads games@[a2+20]/count@[a2+12]; Apply() inlines those,
// so only the writer + message helpers are sig-scanned.

// msg ctor sub_2AC91C0: 57 56 53 8B 74 24 10 E8 ?? ?? ?? ?? 81 C3 ?? ?? ?? ?? 83 EC 08 C7 46 04 00 00 00 00
static const uint8_t kCtorB[] = {0x57,0x56,0x53,0x8B,0x74,0x24,0x10,0xE8,0,0,0,0,0x81,0xC3,0,0,0,0,0x83,0xEC,0x08,0xC7,0x46,0x04,0,0,0,0};
static const uint8_t kCtorM[] = {1,1,1,1,1,1,1,1,0,0,0,0,1,1,0,0,0,0,1,1,1,1,1,1,0,0,0,0};

// msg init sub_2ACA490: 56 53 E8 ?? ?? ?? ?? 81 C3 ?? ?? ?? ?? 83 EC 04 8B 74 24 10 8B 46 20 85 C0 74 22
static const uint8_t kInitB[] = {0x56,0x53,0xE8,0,0,0,0,0x81,0xC3,0,0,0,0,0x83,0xEC,0x04,0x8B,0x74,0x24,0x10,0x8B,0x46,0x20,0x85,0xC0,0x74,0x22};
static const uint8_t kInitM[] = {1,1,1,0,0,0,0,1,1,0,0,0,0,1,1,1,1,1,1,1,1,1,1,1,1,1,1};

// msg dtor sub_2AC8970: 57 56 E8 ?? ?? ?? ?? 81 C6 ?? ?? ?? ?? 53 8B 5C 24 10 8B 53 28
static const uint8_t kDtorB[] = {0x57,0x56,0xE8,0,0,0,0,0x81,0xC6,0,0,0,0,0x53,0x8B,0x5C,0x24,0x10,0x8B,0x53,0x28};
static const uint8_t kDtorM[] = {1,1,1,0,0,0,0,1,1,0,0,0,0,1,1,1,1,1,1,1,1};

static void* ScanSig(uintptr_t base, size_t size, const uint8_t* b, const uint8_t* m, size_t len) {
    if (size < len) return nullptr;
    const uint8_t* s = (const uint8_t*)base;
    const uint8_t* end = s + size - len;
    for (; s <= end; ++s) {
        bool ok = true;
        for (size_t i = 0; i < len; ++i)
            if (m[i] && s[i] != b[i]) { ok = false; break; }
        if (ok) return (void*)s;
    }
    return nullptr;
}

// Crash guard: a layout mismatch in the parse/writer calls faults to SIGSEGV;
// convert it to a skipped update instead of a crash.
static sigjmp_buf g_jmp;
static volatile sig_atomic_t g_inCall = 0;
static void CrashHandler(int sig) {
    if (g_inCall) siglongjmp(g_jmp, sig);
    raise(sig);
}
class CallGuard {
public:
    CallGuard() {
        struct sigaction sa = {};
        sa.sa_handler = CrashHandler;
        sigemptyset(&sa.sa_mask);
        sa.sa_flags = SA_RESETHAND;
        sigaction(SIGSEGV, &sa, &m_segv);
        sigaction(SIGBUS, &sa, &m_bus);
        g_inCall = 1;
    }
    ~CallGuard() {
        g_inCall = 0;
        sigaction(SIGSEGV, &m_segv, nullptr);
        sigaction(SIGBUS, &m_bus, nullptr);
    }
private:
    struct sigaction m_segv = {};
    struct sigaction m_bus = {};
};

// CUser-capture detour on the writer entry. Writer (__cdecl) prologue:
//   +0x00 call get_pc_thunk; +0x05 add eax,delta   (PIC)
//   +0x0A push ebp; +0x0B mov ebp,esp
//   +0x0D push edi; +0x0E push esi; +0x0F push ebx; +0x10 sub esp,0x3C
// Detour at +0x0D (frame established, a1=CUser at [ebp+8]); the stolen bytes are
// position-independent and run in the trampoline before resuming.
static constexpr size_t WRITER_PROLOGUE = 0x0D; // detour point offset
static constexpr size_t WRITER_STOLEN   = 6;    // 57 56 53 83 EC 3C
static constexpr size_t WRITER_RESUME   = WRITER_PROLOGUE + WRITER_STOLEN;

static std::atomic<bool> g_captureInstalled{false};
static uint8_t* g_writerStart = nullptr;
static uint8_t* g_hookPoint = nullptr;
static uint8_t  g_savedBytes[16];
static size_t   g_savedLen = 0;
static MemoryProtection g_protection;
static uint8_t* g_trampoline = nullptr;

// Recorded on the writer's natural entry. ebp+8 = a1 = CUser.
extern "C" void LivePlaytime_CaptureUser(int pUser) {
    if (pUser && !g_pUser.load(std::memory_order_acquire)) {
        g_pUser.store(pUser, std::memory_order_release);
        LOG("[Stats] Captured CUser=%p for live playtime updates", (void*)(uintptr_t)pUser);
    }
}

// Trampoline: run stolen bytes, then read CUser from [ebp+8] and call the
// capture hook, then resume. ebp is already valid at the hook point.
//   <stolen: push edi; push esi; push ebx; sub esp,0x3C>
//   pushad
//   push dword [ebp+8]        ; a1 = CUser
//   mov  eax, LivePlaytime_CaptureUser
//   call eax
//   add  esp, 4
//   popad
//   push <resume>
//   ret
static bool BuildTrampoline(uint8_t* hookPoint) {
    long ps = sysconf(_SC_PAGESIZE);
    g_trampoline = (uint8_t*)mmap(nullptr, ps, PROT_READ | PROT_WRITE | PROT_EXEC,
                                  MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (g_trampoline == MAP_FAILED) { g_trampoline = nullptr; return false; }

    uint8_t* p = g_trampoline;
    auto emit = [&](std::initializer_list<uint8_t> b) { for (uint8_t x : b) *p++ = x; };
    auto emit32 = [&](uint32_t v) { *p++=v&0xFF; *p++=(v>>8)&0xFF; *p++=(v>>16)&0xFF; *p++=(v>>24)&0xFF; };

    memcpy(p, hookPoint, WRITER_STOLEN);  // stolen prologue insns
    p += WRITER_STOLEN;

    emit({0x60});                                   // pushad
    emit({0xFF, 0x75, 0x08});                       // push dword [ebp+8]  (CUser)
    emit({0xB8}); emit32((uint32_t)(uintptr_t)&LivePlaytime_CaptureUser); // mov eax, hook
    emit({0xFF, 0xD0});                             // call eax
    emit({0x83, 0xC4, 0x04});                       // add esp, 4
    emit({0x61});                                   // popad

    uintptr_t resume = (uintptr_t)g_writerStart + WRITER_RESUME;
    emit({0x68}); emit32((uint32_t)resume);         // push resume
    emit({0xC3});                                   // ret
    return true;
}

// Resolve vtable and descriptor from RTTI + code analysis (survives Steam updates).
// 1. Find RTTI typestring for CProtoBufMsg<...Response> in .rodata
// 2. Scan .data.rel.ro for typeinfo (ptr to typestring at offset +4)
// 3. Scan .data.rel.ro for vtable header ({0, typeinfo_ptr}) -> vptr = header + 8
// 4. Find wrapper function that stores the vptr, extract descriptor from wrapper[1] store
static bool ResolveVtableAndDescriptor(uintptr_t base, size_t size) {
    // Step 1: find the RTTI name string
    static const char kRttiName[] = "12CProtoBufMsgI35CPlayer_GetLastPlayedTimes_ResponseE";
    const uint8_t* s = (const uint8_t*)base;
    const uint8_t* end = s + size - sizeof(kRttiName);
    uintptr_t nameAddr = 0;
    for (const uint8_t* p = s; p <= end; ++p) {
        if (memcmp(p, kRttiName, sizeof(kRttiName) - 1) == 0) {
            nameAddr = (uintptr_t)p;
            break;
        }
    }
    if (!nameAddr) {
        LOG("[Stats] LivePlaytime: RTTI name string not found");
        return false;
    }

    // Step 2: find typeinfo (scan for 4-byte pointer to nameAddr)
    uintptr_t tiAddr = 0;
    uint32_t nameVal = (uint32_t)nameAddr;
    for (const uint8_t* p = s; p <= end - 3; p += 4) {
        if (*(const uint32_t*)p == nameVal) {
            tiAddr = (uintptr_t)p - 4; // typeinfo = { vptr_to_typeinfo_class, name_ptr }
            break;
        }
    }
    if (!tiAddr) {
        LOG("[Stats] LivePlaytime: typeinfo not found for RTTI name at %p", (void*)nameAddr);
        return false;
    }

    // Step 3: find vtable header ({offset_to_top=0, typeinfo_ptr=tiAddr})
    uint32_t tiVal = (uint32_t)tiAddr;
    uintptr_t vptr = 0;
    for (const uint8_t* p = s + 4; p <= end - 3; p += 4) {
        if (*(const uint32_t*)p == tiVal && *(const uint32_t*)(p - 4) == 0) {
            vptr = (uintptr_t)p + 4; // skip past typeinfo_ptr -> first vfunc slot
            break;
        }
    }
    if (!vptr) {
        LOG("[Stats] LivePlaytime: vtable not found for typeinfo at %p", (void*)tiAddr);
        return false;
    }
    g_respWrapperVt = vptr;
    LOG("[Stats] LivePlaytime: RTTI-resolved vptr=%p (typeinfo=%p)", (void*)vptr, (void*)tiAddr);

    // Step 4: find descriptor pointer. The CProtoBufMsg wrapper stores
    // [0]=wrapper_vptr, [1]=&raw_response_vptr. Resolve the raw Response class's
    // vptr from its RTTI, then scan .data.rel.ro for a pointer to it.
    static const char kRawRttiName[] = "35CPlayer_GetLastPlayedTimes_Response";
    uintptr_t rawNameAddr = 0;
    for (const uint8_t* p = s; p <= end - sizeof(kRawRttiName); ++p) {
        if (memcmp(p, kRawRttiName, sizeof(kRawRttiName) - 1) == 0) {
            // Distinguish from the CProtoBufMsg wrapper's RTTI
            if (p > s && *(p - 1) == 'I') continue; // "...I35CPlayer..." is the wrapper
            rawNameAddr = (uintptr_t)p;
            break;
        }
    }
    if (!rawNameAddr) {
        LOG("[Stats] LivePlaytime: raw Response RTTI name not found");
        return false;
    }

    // Find raw typeinfo (pointer to rawNameAddr at offset +4 of typeinfo)
    uint32_t rawNameVal = (uint32_t)rawNameAddr;
    uintptr_t rawTiAddr = 0;
    for (const uint8_t* p = s; p <= end - 3; p += 4) {
        if (*(const uint32_t*)p == rawNameVal) {
            rawTiAddr = (uintptr_t)p - 4;
            break;
        }
    }
    if (!rawTiAddr) {
        LOG("[Stats] LivePlaytime: raw Response typeinfo not found");
        return false;
    }

    // Find raw vtable header ({0, rawTiAddr}) -> raw vptr = header + 8
    uint32_t rawTiVal = (uint32_t)rawTiAddr;
    uintptr_t rawVptr = 0;
    for (const uint8_t* p = s + 4; p <= end - 3; p += 4) {
        if (*(const uint32_t*)p == rawTiVal && *(const uint32_t*)(p - 4) == 0) {
            rawVptr = (uintptr_t)p + 4;
            break;
        }
    }
    if (!rawVptr) {
        LOG("[Stats] LivePlaytime: raw Response vtable not found");
        return false;
    }

    // Descriptor = pointer in .data.rel.ro whose value is rawVptr
    uint32_t rawVptrVal = (uint32_t)rawVptr;
    uintptr_t descAddr = 0;
    for (const uint8_t* p = s; p <= end - 3; p += 4) {
        if (*(const uint32_t*)p == rawVptrVal && (uintptr_t)p != (rawVptr - 8 + 4)) {
            // Skip the vtable header itself (which also contains rawVptr-8's neighborhood)
            descAddr = (uintptr_t)p;
            break;
        }
    }
    if (!descAddr) {
        LOG("[Stats] LivePlaytime: descriptor pointer not found for raw vptr %p", (void*)rawVptr);
        return false;
    }
    g_respDescriptor = descAddr;
    LOG("[Stats] LivePlaytime: RTTI-resolved descriptor=%p (rawVptr=%p)", (void*)descAddr, (void*)rawVptr);
    return true;
}

bool Resolve(uintptr_t base, size_t size, ParseFromArrayFn parse) {
    g_base = base;
    g_parseFromArray = parse;

    void* writer = ScanSig(base, size, kWriterB, kWriterM, sizeof(kWriterB));
    void* ctor   = ScanSig(base, size, kCtorB,   kCtorM,   sizeof(kCtorB));
    void* init   = ScanSig(base, size, kInitB,   kInitM,   sizeof(kInitB));
    void* dtor   = ScanSig(base, size, kDtorB,   kDtorM,   sizeof(kDtorB));

    if (!writer || !ctor || !init || !dtor) {
        LOG("[Stats] LivePlaytime: signature scan incomplete (writer=%p ctor=%p init=%p dtor=%p) -- live UI updates disabled",
            writer, ctor, init, dtor);
        return false;
    }

    g_writerStart = (uint8_t*)writer;
    g_msgCtor = (MsgCtorFn)ctor;
    g_msgInit = (MsgInitFn)init;
    g_msgDtor = (MsgDtorFn)dtor;

    if (!ResolveVtableAndDescriptor(base, size)) {
        LOG("[Stats] LivePlaytime: vtable/descriptor resolution failed -- live UI updates disabled");
        return false;
    }

    LOG("[Stats] LivePlaytime resolved: writer=%p ctor=%p init=%p dtor=%p",
        writer, ctor, init, dtor);
    return true;
}

bool InstallUserCapture() {
    if (!g_writerStart) return false;
    bool expected = false;
    if (!g_captureInstalled.compare_exchange_strong(expected, true)) return true;

    g_hookPoint = g_writerStart + WRITER_PROLOGUE;
    if (!BuildTrampoline(g_hookPoint)) {
        g_captureInstalled.store(false);
        return false;
    }
    g_savedLen = WRITER_STOLEN;
    memcpy(g_savedBytes, g_hookPoint, g_savedLen);
    if (!g_protection.Capture(g_hookPoint, g_savedLen) || !g_protection.MakeWritable()) {
        RemoveUserCapture();
        return false;
    }
    int32_t rel = (int32_t)((uintptr_t)g_trampoline - ((uintptr_t)g_hookPoint + 5));
    g_hookPoint[0] = 0xE9;
    memcpy(g_hookPoint + 1, &rel, 4);
    for (size_t i = 5; i < g_savedLen; ++i) g_hookPoint[i] = 0x90; // nop pad
    __builtin___clear_cache((char*)g_hookPoint, (char*)g_hookPoint + g_savedLen);
    if (!g_protection.Restore()) {
        RemoveUserCapture();
        return false;
    }
    LOG("[Stats] LivePlaytime CUser-capture detour installed at %p", g_hookPoint);
    return true;
}

bool RemoveUserCapture() {
    if (!g_captureInstalled.load(std::memory_order_acquire)) return true;
    if (g_protection.count) {
        if (!g_protection.MakeWritable()) {
            if (errno == ENOMEM && g_protection.AllPagesUnmapped()) {
                g_protection = {};
                g_captureInstalled.store(false, std::memory_order_release);
                return true;
            }
            return false;
        }
        memcpy(g_hookPoint, g_savedBytes, g_savedLen);
        __builtin___clear_cache((char*)g_hookPoint, (char*)g_hookPoint + g_savedLen);
        if (!g_protection.Restore()) return false;
    }
    g_protection = {};
    g_captureInstalled.store(false, std::memory_order_release);
    return true;
}

bool Ready() {
    return g_msgCtor && g_msgInit && g_msgDtor && g_parseFromArray &&
           g_pUser.load(std::memory_order_acquire) != 0;
}

void Apply(const std::vector<uint8_t>& respBody) {
    if (respBody.empty() || !Ready()) return;
    int pUser = g_pUser.load(std::memory_order_acquire);

    // CProtoBufMsg<CPlayer_GetLastPlayedTimes_Response> on the stack (sub_182F8A0):
    // ctor zeroes it, [0]=typed vtable, [1]=descriptor, init allocates the inner
    // MessageLite body at wrapper[8].
    uint32_t wrapper[WRAP_DWORDS] = {0};

    CallGuard guard;
    if (sigsetjmp(g_jmp, 1) != 0) {
        LOG("[Stats] LivePlaytime::Apply crashed in steamclient call -- skipped");
        return;
    }

    g_msgCtor((int)(uintptr_t)wrapper, 0, 0);
    wrapper[0] = (uint32_t)g_respWrapperVt;
    wrapper[1] = (uint32_t)g_respDescriptor;
    g_msgInit((int)(uintptr_t)wrapper);

    int inner = (int)wrapper[WRAP_INNER_SLOT];
    if (!inner) {
        LOG("[Stats] LivePlaytime::Apply: inner body alloc failed");
        return;
    }

    if (!g_parseFromArray((void*)(uintptr_t)inner, respBody.data(), (int)respBody.size())) {
        LOG("[Stats] LivePlaytime::Apply: ParseFromArray failed (%zu bytes)", respBody.size());
        g_msgDtor((int)(uintptr_t)wrapper);
        return;
    }

    // sub_182F840: v = *(inner+20); if (v) v += 4; writer(pUser, v, *(inner+12)).
    int arrayBase = *(int*)((uint8_t*)(uintptr_t)inner + RESP_OFF_GAMES_ARRAY);
    int count     = *(int*)((uint8_t*)(uintptr_t)inner + RESP_OFF_GAMES_COUNT);
    int games     = arrayBase ? (arrayBase + 4) : 0;

    if (games && count > 0) {
        auto writer = (WriterFn)(g_writerStart);
        writer(pUser, games, count);
        LOG("[Stats] LivePlaytime::Apply: pushed %d game(s) to live client map", count);
    } else {
        LOG("[Stats] LivePlaytime::Apply: no games parsed (count=%d)", count);
    }

    g_msgDtor((int)(uintptr_t)wrapper);
}

// ── Net-thread-safe queue ──────────────────────────────────────────────────
static std::queue<std::vector<uint8_t>> g_queue;
static std::mutex g_queueMutex;

void Queue(const std::vector<uint8_t>& respBody) {
    if (respBody.empty()) return;
    std::lock_guard<std::mutex> lock(g_queueMutex);
    g_queue.push(respBody);
}

void DrainOnNetThread() {
    if (!Ready()) return;
    std::vector<std::vector<uint8_t>> batch;
    {
        std::lock_guard<std::mutex> lock(g_queueMutex);
        while (!g_queue.empty()) {
            batch.push_back(std::move(g_queue.front()));
            g_queue.pop();
        }
    }
    for (auto& body : batch)
        Apply(body);
}

#endif // !__x86_64__

} // namespace LivePlaytime
