// cloud_redirect.so entry point

#include "vtable_hook.h"

// Exported version string for update detection by UI
#ifndef CR_VERSION_STRING
#define CR_VERSION_STRING "0.0.0+unknown"
#endif
extern "C" __attribute__((visibility("default")))
const char* CR_GetVersion() { return CR_VERSION_STRING; }
#include "cloud_hooks.h"
#include "cloud_intercept.h"
#include "cloud_storage.h"
#include "coop_yield_linux.h"
#include "http_server.h"
#include "legacy_metadata_cleanup.h"
#include "log.h"
#include "rpc_handlers.h"
#include "steam_kv_injector.h"
#include "xdg.h"

#include <dlfcn.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <signal.h>
#include <setjmp.h>
#include <ucontext.h>
#include <execinfo.h>
#include <cstring>
#include <cstdio>
#include <atomic>
#include <string>
#include <cstdint>
#include <pthread.h>
#include <exception>
#include <chrono>

static VtableHook::VtableInfo g_vtableInfo{};
static VtableHook::CloudEnabledHookInfo g_cloudEnabledInfo{};
static std::atomic<bool> g_initialized{false};
static std::atomic<bool> g_logInitialized{false};
static pthread_t g_initThread{};
static bool g_initThreadStarted = false;
static bool g_hookCleanupPending = false;
static bool g_disabledByKillSwitch = false;
static std::atomic<bool> g_stopInit{false};

// Raw diagnostic logging (survives even if C++ runtime is broken)

static int g_debugFd = -1;
static char g_crashContext[192] = "none";

static void DebugLog(const char* msg)
{
    if (g_debugFd < 0) {
        std::string path = XdgConfigHome() + "/CloudRedirect/cr_debug.log";
        g_debugFd = open(path.c_str(), O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0600);
    }
    if (g_debugFd >= 0)
        write(g_debugFd, msg, strlen(msg));
}

extern "C" void CR_SetCrashContext(const char* hook, const char* method, uint32_t appId)
{
    if (!hook) hook = "unknown";
    if (!method) method = "(null)";
    snprintf(g_crashContext, sizeof(g_crashContext), "%s method=%s app=%u",
             hook, method, appId);
    g_crashContext[sizeof(g_crashContext) - 1] = '\0';
}

extern "C" void CR_ClearCrashContext()
{
    g_crashContext[0] = '\0';
}



static void EnsureLogInit()
{
    bool expected = false;
    if (g_logInitialized.compare_exchange_strong(expected, true))
        Log::Init();
}

// Quick JSON bool lookup for early-init config reads (before the full JSON
// parser is available). Returns defaultVal if the key is absent.
static bool ReadConfigBool(const char* key, bool defaultVal)
{
    std::string configPath = XdgConfigHome() + "/CloudRedirect/config.json";
    FILE* f = fopen(configPath.c_str(), "r");
    if (!f) return defaultVal;

    char buf[65536] = {};
    size_t n = fread(buf, 1, sizeof(buf) - 1, f);
    fclose(f);
    buf[n] = '\0';

    std::string needle = std::string("\"") + key + "\"";
    const char* pos = strstr(buf, needle.c_str());
    if (!pos) return defaultVal;

    const char* p = pos + needle.size();
    while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r' || *p == ':') ++p;

    if (strncmp(p, "false", 5) == 0) return false;
    if (strncmp(p, "true", 4) == 0) return true;
    return defaultVal;
}

static bool NotificationsEnabled() { return ReadConfigBool("notifications_enabled", true); }
static bool StatsSyncEnabled()     { return ReadConfigBool("stats_sync_enabled", true); }

static void Notify(const char* msg, bool critical = false)
{
    if (!NotificationsEnabled()) return;

    const std::string cli = XdgDataHome() + "/CloudRedirect/cloud_redirect_cli";
    // Double-fork so the short-lived notifier is reparented to init and never
    // lingers as a zombie child inside Steam.
    pid_t pid = fork();
    if (pid == 0) {
        pid_t child = fork();
        if (child == 0) {
            if (critical)
                execlp("notify-send", "notify-send", "-u", "critical", "CloudRedirect", msg, nullptr);
            else
                execlp("notify-send", "notify-send", "-t", "5000", "-u", "normal", "CloudRedirect", msg, nullptr);

            // Steam Runtime ships libnotify but may omit notify-send.
            execl(cli.c_str(), "cloud_redirect_cli", "--startup-notification",
                  critical ? "critical" : "normal", msg, nullptr);
            _exit(1);
        }
        _exit(0);
    }
    if (pid > 0) {
        while (waitpid(pid, nullptr, 0) < 0 && errno == EINTR) {}
    }
}

static std::string GetProcessName()
{
    char buf[256] = {};
    FILE* f = fopen("/proc/self/comm", "r");
    if (f) {
        if (fgets(buf, sizeof(buf), f)) {
            size_t len = strlen(buf);
            if (len > 0 && buf[len-1] == '\n') buf[len-1] = '\0';
        }
        fclose(f);
    }
    return buf;
}

static std::string GetExeBasename()
{
    char buf[4096] = {};
    ssize_t n = readlink("/proc/self/exe", buf, sizeof(buf) - 1);
    if (n <= 0) return {};
    buf[n] = '\0';
    const char* slash = strrchr(buf, '/');
    return slash ? (slash + 1) : buf;
}

static bool IsSrtLauncherService(const std::string& exeName)
{
    static constexpr const char kSuffix[] = "srt-launcher-service";
    constexpr size_t kSuffixLen = sizeof(kSuffix) - 1;
    if (exeName.size() < kSuffixLen) return false;
    if (exeName.compare(exeName.size() - kSuffixLen, kSuffixLen, kSuffix) != 0)
        return false;
    return exeName.size() == kSuffixLen || exeName[exeName.size() - kSuffixLen - 1] == '-';
}

static void CleanLdPreload()
{
    char* preload = getenv("LD_PRELOAD");
    if (!preload) return;

    Dl_info library{};
    struct stat loaded{};
    const bool haveIdentity = dladdr(reinterpret_cast<const void*>(&CleanLdPreload), &library) &&
        library.dli_fname && stat(library.dli_fname, &loaded) == 0;
    std::string val(preload);
    std::string cleaned;
    bool removed = false;
    size_t pos = 0;
    while (pos < val.size())
    {
        size_t sep = val.find_first_of(": ", pos);
        if (sep == std::string::npos) sep = val.size();
        std::string entry = val.substr(pos, sep - pos);
        const size_t slash = entry.rfind('/');
        const std::string base = (slash == std::string::npos) ? entry : entry.substr(slash + 1);
        struct stat candidate{};
        const bool isCloudRedirect = base == "cloud_redirect.so" ||
            (haveIdentity && !entry.empty() && stat(entry.c_str(), &candidate) == 0 &&
             candidate.st_dev == loaded.st_dev && candidate.st_ino == loaded.st_ino);
        if (isCloudRedirect)
        {
            removed = true;
        }
        else if (!entry.empty())
        {
            if (!cleaned.empty()) cleaned += ':';
            cleaned += entry;
        }
        pos = sep + 1;
    }
    if (!removed) return;
    if (cleaned.empty())
        unsetenv("LD_PRELOAD");
    else
        setenv("LD_PRELOAD", cleaned.c_str(), 1);
}

static bool RemoveInstalledHooks(bool drainPendingPlaytime)
{
    const auto start = std::chrono::steady_clock::now();
    // Stop intercepting and unhook vtables first so no new calls can enter
    // cloud_redirect.so while we drain in-flight callers and shut down storage.
    CloudHooks::Disable();
    CoopYieldLinux::Uninstall();
    bool removed = VtableHook::RemoveCloudEnabledHook(g_cloudEnabledInfo);
    removed = VtableHook::RemoveHooks(g_vtableInfo) && removed;
    const auto vtablesRemoved = std::chrono::steady_clock::now();
    removed = CloudHooks::BeginShutdown(drainPendingPlaytime) && removed;
    const auto hooksStopped = std::chrono::steady_clock::now();
    if (CloudHooks::StorageInitialized()) {
        CloudStorage::Shutdown();
        HttpServer::Stop();
    }
    g_initialized.store(false, std::memory_order_release);
    g_hookCleanupPending = !removed;
    if (drainPendingPlaytime) {
        using namespace std::chrono;
        Log::Info("Shutdown pid=%d: vtable cleanup=%lld ms, hook drain=%lld ms, storage/HTTP=%lld ms",
            getpid(),
            static_cast<long long>(duration_cast<milliseconds>(vtablesRemoved - start).count()),
            static_cast<long long>(duration_cast<milliseconds>(hooksStopped - vtablesRemoved).count()),
            static_cast<long long>(duration_cast<milliseconds>(steady_clock::now() - hooksStopped).count()));
    }
    return removed;
}

static void DoInit()
{
    DebugLog("[CR] DoInit: version=" CR_VERSION_STRING " finding steamclient.so in /proc/self/maps\n");
    Log::Info("=== CloudRedirect loaded [BUILD:" CR_RELEASE_VERSION "] ===");
    Log::Info("CloudRedirect build %s", CR_VERSION_STRING);

    // Kill-switch: if disable file exists, bail without hooking
    {
        std::string disablePath = XdgConfigHome() + "/CloudRedirect/disable";
        if (access(disablePath.c_str(), F_OK) == 0) {
            g_disabledByKillSwitch = true;
            DebugLog("[CR] DoInit: kill-switch active (CloudRedirect/disable exists), aborting\n");
            Log::Warn("Kill-switch active, skipping all hooks");
            return;
        }
    }

    size_t steamSize = 0;
    uintptr_t steamBase = VtableHook::FindSteamclient(steamSize);
    if (!steamBase)
    {
        DebugLog("[CR] DoInit: FAILED - steamclient.so not found\n");
        Log::Error("Init failed: steamclient.so not found in maps");
        Notify("Failed: steamclient.so not found", true);
        return;
    }
    Log::Info("steamclient.so base=%p size=0x%zx", (void*)steamBase, steamSize);

    // The steamrt64 bootstrap execs Steam again inside pressure-vessel. Do not
    // strip the preload in that launcher; only the process that loads the real
    // steamclient may stop passing it to children.
    CleanLdPreload();

    DebugLog("[CR] DoInit: finding transport vtable\n");
    void** vtable = VtableHook::FindTransportVtable(steamBase, steamSize);
    if (!vtable)
    {
        DebugLog("[CR] DoInit: FAILED - transport vtable not found\n");
        Log::Error("Init failed: transport vtable not found");
        Notify("Incompatible Steam client - hooks disabled", true);
        return;
    }
    Log::Info("Transport vtable at %p, slots: [5]=%p [7]=%p [8]=%p",
              (void*)vtable, vtable[5], vtable[7], vtable[8]);

    // Resolve every mandatory ABI-dependent operation before modifying Steam.
    // A partial port must not report success or intercept RPCs it cannot decode.
    bool pbOk = CloudHooks::ResolveProtobufHelpers(reinterpret_cast<void*>(steamBase), steamSize);
#if defined(__x86_64__)
    if (!pbOk || !SteamKvInjector::Init()) {
        Log::Error("Init failed: required protobuf/KV ABI could not be resolved; no hooks installed");
        Notify("Incompatible Steam client - hooks disabled", true);
        return;
    }

#else
    if (!pbOk)
        Log::Error("Protobuf helpers not fully resolved -- cloud RPCs may fail");
#endif

    if (g_stopInit.load(std::memory_order_acquire))
        return;

    // Register Linux cooperative job-yield before installing transport hooks so
    // even the earliest cloud RPCs never block Steam's BMainLoop.
    CoopYieldLinux::Install(steamBase, steamSize);

    DebugLog("[CR] DoInit: saving originals\n");
    CloudHooks::SetOriginals(vtable[5], vtable[7], vtable[8]);

    DebugLog("[CR] DoInit: installing transport hooks\n");
    g_hookCleanupPending = true;
    if (!VtableHook::InstallHooks(vtable, g_vtableInfo))
    {
        DebugLog("[CR] DoInit: FAILED - hook installation failed\n");
        Log::Error("Init failed: transport hook installation failed");
        return;
    }
    Log::Info("Transport hooks installed on slots 5/7/8");

    DebugLog("[CR] DoInit: looking for RemoteStorage vtable\n");
    void** rsVtable = VtableHook::FindRemoteStorageVtable(steamBase, steamSize);
    if (rsVtable)
    {
        if (VtableHook::InstallCloudEnabledHook(rsVtable, g_cloudEnabledInfo))
        {
            Log::Info("IsCloudEnabledForApp hook installed");
        }
        else {
            Log::Warn("IsCloudEnabledForApp hook install failed (cloud toggle may not work)");
            if (g_cloudEnabledInfo.vtable) return;
        }
    }
    else
        Log::Warn("CUserRemoteStorage vtable not found (cloud toggle may not work)");

    // Observe outbound CMsgClientGamesPlayed to track namespace-app playtime.
    // Skipped entirely when stats_sync_enabled=false in config.json -- avoids
    // patching steamclient.so when the user doesn't want stats/achievements.
    if (pbOk && StatsSyncEnabled())
    {
        if (!CloudHooks::InstallGamesPlayedObserver(steamBase, steamSize)) {
            Log::Error("Optional observer rollback failed; aborting initialization");
            return;
        }
    }
    else if (pbOk)
    {
        Log::Info("Stats/achievement sync disabled (stats_sync_enabled=false) -- hooks not installed");
    }

    // Sweep stray *.cloudredirect metadata from userdata/{app}/remote/.
    {
        std::string steamPath = CloudIntercept::GetSteamPath();
        if (!steamPath.empty())
            LegacyMetadataCleanup::PruneSteamUserdata(steamPath);
    }

#if !defined(__x86_64__)
    SteamKvInjector::Init();
#endif

    if (g_stopInit.load(std::memory_order_acquire))
        return;
    CloudHooks::Enable();
    g_initialized.store(true, std::memory_order_release);
    DebugLog("[CR] DoInit: SUCCESS\n");
    Log::Info("CloudRedirect initialized successfully (cloud save hooks active; optional observers reported above)");
    Notify("Loaded successfully");
}



// Only DeferredInitThread scans steamclient. Identify it by kernel TID rather
// than thread_local so a signal on another Steam thread never invokes dynamic
// TLS (__tls_get_addr) inside a signal handler.
static sigjmp_buf g_crashJmpBuf;
static std::atomic<pid_t> g_scanTid{0};
static struct sigaction g_prevSegv{};
static struct sigaction g_prevBus{};

static pid_t CurrentTid()
{
    return static_cast<pid_t>(syscall(SYS_gettid));
}

static void ScanCrashHandler(int sig, siginfo_t* info, void* ctx)
{
    if (g_scanTid.load(std::memory_order_acquire) == CurrentTid())
        siglongjmp(g_crashJmpBuf, 1);

    const struct sigaction& prev = (sig == SIGBUS) ? g_prevBus : g_prevSegv;
    if ((prev.sa_flags & SA_SIGINFO) && prev.sa_sigaction) {
        prev.sa_sigaction(sig, info, ctx);
        return;
    }
    if (prev.sa_handler == SIG_IGN)
        return;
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

// ── Post-init crash handler: dumps backtrace to log ─────────────────────
static volatile sig_atomic_t g_inCrashHandler = 0;

static char* AppendLiteral(char* out, char* end, const char* s)
{
    while (out < end && *s) *out++ = *s++;
    return out;
}

static char* AppendUInt(char* out, char* end, unsigned int v)
{
    char tmp[16];
    int n = 0;
    do {
        tmp[n++] = char('0' + (v % 10));
        v /= 10;
    } while (v && n < (int)sizeof(tmp));
    while (n > 0 && out < end) *out++ = tmp[--n];
    return out;
}

static char* AppendHex(char* out, char* end, uintptr_t v)
{
    static const char hex[] = "0123456789abcdef";
    out = AppendLiteral(out, end, "0x");
    bool started = false;
    for (int shift = (int)(sizeof(uintptr_t) * 8) - 4; shift >= 0; shift -= 4) {
        unsigned int nibble = (unsigned int)((v >> shift) & 0xF);
        if (nibble || started || shift == 0) {
            started = true;
            if (out < end) *out++ = hex[nibble];
        }
    }
    return out;
}

static uintptr_t FaultInstructionPointer(void* ctx)
{
    if (!ctx) return 0;
    ucontext_t* uc = static_cast<ucontext_t*>(ctx);
#if defined(__i386__)
    return static_cast<uintptr_t>(uc->uc_mcontext.gregs[14]); // REG_EIP
#elif defined(__x86_64__)
    return static_cast<uintptr_t>(uc->uc_mcontext.gregs[16]); // REG_RIP
#elif defined(__aarch64__)
    return static_cast<uintptr_t>(uc->uc_mcontext.pc);
#else
    return 0;
#endif
}

// Async-signal-safe: scan /proc/self/maps via raw read() for the mapping containing
// `addr`. Returns its base (0 if not found); dladdr is unreliable on stripped i386.
static uintptr_t ResolveModule(uintptr_t addr, char* nameOut, size_t nameCap)
{
    if (nameCap) nameOut[0] = '\0';
    int fd = open("/proc/self/maps", O_RDONLY | O_CLOEXEC);
    if (fd < 0) return 0;
    char buf[8192];
    char line[512];
    size_t lineLen = 0;
    uintptr_t result = 0;
    ssize_t n;
    bool done = false;
    while (!done && (n = read(fd, buf, sizeof(buf))) > 0) {
        for (ssize_t i = 0; i < n; ++i) {
            char c = buf[i];
            if (c != '\n') {
                if (lineLen < sizeof(line) - 1) line[lineLen++] = c;
                continue;
            }
            line[lineLen] = '\0';
            // Parse "start-end perms ... path"
            uintptr_t start = 0, e = 0;
            const char* p = line;
            while (*p && *p != '-') { start = start * 16 + (*p <= '9' ? *p - '0' : (*p | 0x20) - 'a' + 10); ++p; }
            if (*p == '-') ++p;
            while (*p && *p != ' ') { e = e * 16 + (*p <= '9' ? *p - '0' : (*p | 0x20) - 'a' + 10); ++p; }
            if (addr >= start && addr < e) {
                // path is the last token after the final space
                const char* path = line;
                for (const char* q = line; *q; ++q) if (*q == ' ' && q[1] && q[1] != ' ') path = q + 1;
                const char* slash = path;
                for (const char* q = path; *q; ++q) if (*q == '/') slash = q + 1;
                size_t j = 0;
                if (*slash && *slash != ' ')
                    for (; slash[j] && j < nameCap - 1; ++j) nameOut[j] = slash[j];
                nameOut[j] = '\0';
                result = start;
                done = true;
                break;
            }
            lineLen = 0;
        }
    }
    close(fd);
    return result;
}

static void WriteFrame(uintptr_t retAddr)
{
    char buf[256];
    char* out = buf;
    char* end = buf + sizeof(buf);
    char mod[128];
    uintptr_t base = ResolveModule(retAddr, mod, sizeof(mod));
    out = AppendLiteral(out, end, "[CR]   ");
    out = AppendHex(out, end, retAddr);
    if (base) {
        out = AppendLiteral(out, end, " ");
        out = AppendLiteral(out, end, mod[0] ? mod : "?");
        out = AppendLiteral(out, end, "+");
        out = AppendHex(out, end, retAddr - base);
    }
    out = AppendLiteral(out, end, "\n");
    if (g_debugFd >= 0) write(g_debugFd, buf, (size_t)(out - buf));
}

// Find steamclient.so's executable mapping (r-xp) range by scanning /proc/self/maps.
static bool SteamclientExecRange(uintptr_t& lo, uintptr_t& hi)
{
    lo = hi = 0;
    int fd = open("/proc/self/maps", O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    char buf[8192], line[512];
    size_t lineLen = 0;
    ssize_t n;
    bool found = false;
    while ((n = read(fd, buf, sizeof(buf))) > 0) {
        for (ssize_t i = 0; i < n; ++i) {
            char c = buf[i];
            if (c != '\n') { if (lineLen < sizeof(line) - 1) line[lineLen++] = c; continue; }
            line[lineLen] = '\0'; lineLen = 0;
            // need executable + steamclient.so
            bool isExec = false;
            for (const char* q = line; *q && *q != '\n'; ++q) {
                if (q[0] == ' ' && q[1] == 'r') { isExec = (q[3] == 'x'); break; }
            }
            bool isSc = false;
            for (const char* q = line; *q; ++q)
                if (q[0]=='s'&&q[1]=='t'&&q[2]=='e'&&q[3]=='a'&&q[4]=='m'&&q[5]=='c') { isSc = true; break; }
            if (isExec && isSc) {
                uintptr_t s = 0, e = 0; const char* p = line;
                while (*p && *p != '-') { s = s*16 + (*p<='9'?*p-'0':(*p|0x20)-'a'+10); ++p; }
                if (*p=='-') ++p;
                while (*p && *p != ' ') { e = e*16 + (*p<='9'?*p-'0':(*p|0x20)-'a'+10); ++p; }
                if (!found) { lo = s; hi = e; found = true; }
                else { if (s < lo) lo = s; if (e > hi) hi = e; }
            }
        }
    }
    close(fd);
    return found;
}

// Recover the call chain on stripped, fomit-frame-pointer i386 code: EBP-chaining is
// unreliable, so also scan the stack for words pointing into steamclient.so's .text.
static void ManualBacktrace(void* ctx)
{
#if defined(__i386__)
    ucontext_t* uc = static_cast<ucontext_t*>(ctx);
    uintptr_t ip  = (uintptr_t)uc->uc_mcontext.gregs[14]; // REG_EIP
    uintptr_t ebp = (uintptr_t)uc->uc_mcontext.gregs[6];  // REG_EBP
    uintptr_t esp = (uintptr_t)uc->uc_mcontext.gregs[7];  // REG_ESP
    WriteFrame(ip); // frame 0 = faulting instruction

    // Pass 1: EBP chain (works when frame pointers are present).
    const char* h1 = "[CR]  -- ebp chain --\n";
    if (g_debugFd >= 0) write(g_debugFd, h1, strlen(h1));
    uintptr_t prev = 0, bp = ebp;
    for (int depth = 0; depth < 32; ++depth) {
        if (bp < 0x1000 || (bp & 3) || bp <= prev) break;
        uintptr_t* fp = (uintptr_t*)bp;
        uintptr_t ret = fp[1];
        if (ret < 0x1000) break;
        WriteFrame(ret);
        prev = bp; bp = fp[0];
    }

    // Pass 2: stack scan for return addresses into steamclient.so .text.
    uintptr_t lo, hi;
    if (SteamclientExecRange(lo, hi)) {
        const char* h2 = "[CR]  -- stack scan (steamclient .text return addrs) --\n";
        if (g_debugFd >= 0) write(g_debugFd, h2, strlen(h2));
        uintptr_t scanEnd = esp + 0x4000; // 16KB window up the stack
        int printed = 0;
        for (uintptr_t s = esp & ~3u; s < scanEnd && printed < 48; s += 4) {
            uintptr_t w = *(uintptr_t*)s;
            if (w >= lo && w < hi) { WriteFrame(w); ++printed; }
        }
    }
#else
    (void)ctx;
#endif
}

static void CrashDumpHandler(int sig, siginfo_t* info, void* ctx)
{
    if (g_inCrashHandler) { _exit(128 + sig); }
    g_inCrashHandler = 1;

    char buf[512];
    char* out = buf;
    char* end = buf + sizeof(buf);
    out = AppendLiteral(out, end, "\n[CR] *** CRASH: signal ");
    out = AppendUInt(out, end, (unsigned int)sig);
    out = AppendLiteral(out, end, ", fault addr=");
    out = AppendHex(out, end, (uintptr_t)(info ? info->si_addr : nullptr));
    out = AppendLiteral(out, end, ", ip=");
    out = AppendHex(out, end, FaultInstructionPointer(ctx));
    if (g_crashContext[0]) {
        out = AppendLiteral(out, end, ", context=");
        out = AppendLiteral(out, end, g_crashContext);
    }
    out = AppendLiteral(out, end, ", pid=");
    out = AppendUInt(out, end, (unsigned int)getpid());
    out = AppendLiteral(out, end, " ***\n");
    if (g_debugFd >= 0)
        write(g_debugFd, buf, (size_t)(out - buf));


    // Manual EBP-chain unwind -> module+offset (glibc backtrace() is useless on
    // stripped, -fomit-frame-pointer i386 steamclient code).
    const char* btHeader = "[CR] Backtrace (manual ebp-walk, addr module+off):\n";
    if (g_debugFd >= 0) write(g_debugFd, btHeader, strlen(btHeader));
    ManualBacktrace(ctx);
    const char* btFooter = "[CR] End backtrace\n";
    if (g_debugFd >= 0) write(g_debugFd, btFooter, strlen(btFooter));

    // SA_RESETHAND already restored default - just re-raise for core dump
    raise(sig);
}

static void InstallCrashDumpHandler()
{
    struct sigaction sa = {};
    sa.sa_sigaction = CrashDumpHandler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = SA_SIGINFO | SA_RESETHAND;  // one-shot, with siginfo
    sigaction(SIGSEGV, &sa, nullptr);
    sigaction(SIGBUS, &sa, nullptr);
    sigaction(SIGABRT, &sa, nullptr);
}

static bool SteamclientMapped()
{
    FILE* f = fopen("/proc/self/maps", "r");
    if (!f) return false;
    char line[512];
    bool found = false;
    while (fgets(line, sizeof(line), f)) {
        if (strstr(line, "steamclient.so")) {
            found = true;
            break;
        }
    }
    fclose(f);
    return found;
}

static void RestoreScanHandler(int sig, const struct sigaction& prev)
{
    struct sigaction current{};
    if (sigaction(sig, nullptr, &current) == 0 &&
        (current.sa_flags & SA_SIGINFO) &&
        current.sa_sigaction == ScanCrashHandler) {
        sigaction(sig, &prev, nullptr);
    }
}

static void* DeferredInitThread(void*)
{
    // Poll for steamclient.so -- under LD_PRELOAD we load before Steam has
    // mapped steamclient, so a fixed delay is insufficient.
    DebugLog("[CR] DeferredInit: waiting for steamclient.so\n");
    for (int i = 0; !SteamclientMapped(); ++i) {
        if (g_stopInit.load(std::memory_order_acquire))
            return nullptr;
        // 3s at 100ms, then 27s at 250ms (~30s total) for slow cold boots/updates.
        if (i == 138) {
            DebugLog("[CR] DeferredInit: launcher process has no steamclient; leaving preload for runtime child\n");
            return nullptr;
        }
        usleep(i < 30 ? 100000 : 250000);
    }
    if (g_stopInit.load(std::memory_order_acquire))
        return nullptr;
    DebugLog("[CR] DeferredInit: starting\n");

    // Install crash guard so a bad memory read aborts init without taking Steam down.
    struct sigaction sa{};
    sa.sa_sigaction = ScanCrashHandler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = SA_SIGINFO;
    sigaction(SIGSEGV, &sa, &g_prevSegv);
    sigaction(SIGBUS, &sa, &g_prevBus);

    bool failed = false;
    g_disabledByKillSwitch = false;
    try {
        if (sigsetjmp(g_crashJmpBuf, 1) == 0) {
            g_scanTid.store(CurrentTid(), std::memory_order_release);
            DoInit();
        } else {
            DebugLog("[CR] DeferredInit: signal during init\n");
            Log::Error("Caught signal during initialization");
            failed = true;
        }
    } catch (const std::exception& error) {
        Log::Error("Initialization failed: %s", error.what());
        failed = true;
    } catch (...) {
        Log::Error("Initialization failed with an unknown exception");
        failed = true;
    }
    g_scanTid.store(0, std::memory_order_release);
    if (failed)
        g_initialized.store(false, std::memory_order_release);

    RestoreScanHandler(SIGSEGV, g_prevSegv);
    RestoreScanHandler(SIGBUS, g_prevBus);

    if (g_disabledByKillSwitch)
        return nullptr;

    if (g_initialized.load(std::memory_order_acquire)) {
        InstallCrashDumpHandler();
    } else {
        if (RemoveInstalledHooks(false)) {
            Log::Warn("Initialization incomplete; hooks removed and page permissions restored");
            if (failed) Notify("Initialization failed - hooks removed", true);
        } else {
            Log::Error("Initialization incomplete; hook rollback failed, interception disabled");
            Notify("Initialization failed - rollback incomplete, restart Steam", true);
        }
    }

    return nullptr;
}



__attribute__((constructor))
static void OnLoad()
{
    // The host-side srt-launcher-service runs alongside pressure-vessel to
    // spawn games and desktop helpers. Strip our preload synchronously before
    // main() so child games never inherit cloud_redirect.so.
    if (IsSrtLauncherService(GetExeBasename())) {
        CleanLdPreload();
        return;
    }

    std::string proc = GetProcessName();
    if (proc != "steam" && !SteamclientMapped())
        return;

    // Inside pressure-vessel, pv-adverb has already handed off to the real
    // Steam client. Strip our preload before main() spawns steamwebhelper or
    // child tools; outer bootstrap launchers keep LD_PRELOAD for pv-adverb.
    const char* container = getenv("container");
    if (proc == "steam" && container && strcmp(container, "pressure-vessel") == 0)
        CleanLdPreload();

    EnsureLogInit();
    DebugLog("[CR] OnLoad: target process (steam), spawning deferred init thread\n");
    Log::Info("cloud_redirect.so active in process 'steam' (pid=%d)", getpid());

    g_initThreadStarted = pthread_create(&g_initThread, nullptr, DeferredInitThread, nullptr) == 0;
    if (!g_initThreadStarted)
        DebugLog("[CR] OnLoad: FAILED to create init thread\n");
}

__attribute__((destructor))
static void OnUnload()
{
    // A launcher can exit without mapping steamclient. Cancel its poll before
    // joining, so exit does not wait for the full bootstrap timeout.
    if (g_initThreadStarted) {
        g_stopInit.store(true, std::memory_order_release);
        pthread_join(g_initThread, nullptr);
        g_initThreadStarted = false;
    }

    const bool initialized = g_initialized.load(std::memory_order_acquire);
    if (initialized || g_hookCleanupPending)
    {
        if (initialized) CloudIntercept::FlushPendingSyncStates();
        if (RemoveInstalledHooks(initialized))
            Log::Info("cloud_redirect.so unloaded");
        else
            Log::Error("Hook cleanup incomplete during unload");
    }
    if (g_debugFd >= 0) {
        close(g_debugFd);
        g_debugFd = -1;
    }
}

