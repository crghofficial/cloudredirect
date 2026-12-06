// Shared OAuth2 provider logic.

#include "cloud_provider_base.h"
#include "json.h"
#include "log.h"

#include <algorithm>
#include <charconv>
#include <ctime>
#include <thread>
#include <chrono>
#include <atomic>
#include <random>

using HttpUtil::HttpResp;

// HTTP 429/403 hit counter for batch throughput telemetry.
std::atomic<uint64_t> g_rateLimitHits{0};

// In-flight upload byte cap (see header). Default 24 MB; overridden from
// config.json "upload_inflight_mb" at DLL init.
std::atomic<uint64_t> g_uploadInFlightCapBytes{24ull << 20};

// ── ParsePath ──────────────────────────────────────────────────────────────

bool CloudProviderBase::ParsePath(const std::string& path,
                                   uint32_t& accountId, uint32_t& appId,
                                   std::string& relFilename) {
    size_t s1 = path.find('/');
    size_t accountEnd = (s1 != std::string::npos) ? s1 : path.size();
    auto r1 = std::from_chars(path.data(), path.data() + accountEnd, accountId);
    if (r1.ec != std::errc{}) return false;
    if (r1.ptr != path.data() + accountEnd) return false;

    if (s1 == std::string::npos || s1 + 1 >= path.size()) {
        appId = kNoAppId;
        relFilename.clear();
        return true;
    }

    size_t s2 = path.find('/', s1 + 1);
    size_t appEnd = (s2 != std::string::npos) ? s2 : path.size();
    auto r2 = std::from_chars(path.data() + s1 + 1, path.data() + appEnd, appId);
    if (r2.ec != std::errc{}) return false;
    if (r2.ptr != path.data() + appEnd) return false;
    if (appId == kNoAppId) return false;  // reserved sentinel must not collide

    relFilename = (s2 != std::string::npos && s2 + 1 < path.size())
                  ? path.substr(s2 + 1) : std::string();
    return true;
}

// ── ThrottleApiCall & shared rate-limit cooldown ───────────────────────────

static uint64_t SteadyNowMs() {
    using namespace std::chrono;
    return (uint64_t)duration_cast<milliseconds>(
        steady_clock::now().time_since_epoch()).count();
}

bool CloudProviderBase::IsTransientError(int status, const std::string& /*body*/) const {
    return status == 0 || status == 500 || status == 502 || status == 503 || status == 504;
}

std::string CloudProviderBase::DescribeError(int /*status*/, const std::string& /*body*/) const {
    return {};
}

int CloudProviderBase::ParseRetryAfterMs(const HttpResp& resp) const {
    auto it = resp.headers.find("retry-after");
    if (it == resp.headers.end() || it->second.empty()) return 0;
    const std::string& val = it->second;
    size_t start = val.find_first_not_of(" \t");
    if (start == std::string::npos) return 0;
    int secs = 0;
    auto res = std::from_chars(val.data() + start, val.data() + val.size(), secs);
    if (res.ec != std::errc{} || secs <= 0) return 0;
    if (secs > 60) secs = 60;
    return secs * 1000;
}

int CloudProviderBase::ComputeBackoffMs(int attempt, const HttpResp* resp) const {
    int base = m_backoffBaseMs.load(std::memory_order_relaxed);
    if (base <= 0) return 0;
    static thread_local std::mt19937 rng{std::random_device{}()};
    int shift = (attempt > 0) ? (std::min)(attempt - 1, 5) : 0;
    int baseMs = (std::min)(base * (1 << shift), 30000);
    int jitter = (baseMs >= 2)
        ? std::uniform_int_distribution<int>(0, baseMs / 2)(rng)
        : 0;
    int delayMs = (std::min)(baseMs + jitter, 30000);
    if (resp) {
        int retryAfterMs = ParseRetryAfterMs(*resp);
        if (retryAfterMs > delayMs) delayMs = retryAfterMs;
    }
    return delayMs;
}

void CloudProviderBase::RecordRateLimit(const HttpResp& resp) {
    g_rateLimitHits.fetch_add(1, std::memory_order_relaxed);
    int consecutive = m_consecutiveRateLimits.fetch_add(1, std::memory_order_relaxed) + 1;
    if (consecutive > 5) consecutive = 5;
    int cooldownMs = ComputeBackoffMs(consecutive, &resp);
    if (cooldownMs <= 0) return;

    uint64_t target = SteadyNowMs() + (uint64_t)cooldownMs;
    uint64_t cur = m_cooldownUntilTick.load(std::memory_order_acquire);
    while (target > cur &&
           !m_cooldownUntilTick.compare_exchange_weak(
               cur, target, std::memory_order_acq_rel, std::memory_order_acquire)) {
    }
}

void CloudProviderBase::RecordApiSuccess() {
    m_consecutiveRateLimits.store(0, std::memory_order_relaxed);
}

bool CloudProviderBase::SleepBackoffMs(int delayMs) const {
    if (delayMs <= 0) return !IsProviderShuttingDown();
    std::unique_lock<std::mutex> lk(m_shutdownMtx);
    bool interrupted = m_shutdownCv.wait_for(
        lk, std::chrono::milliseconds(delayMs),
        [this] { return m_shuttingDown.load(std::memory_order_acquire); });
    return !interrupted;
}

void CloudProviderBase::ThrottleApiCall() {
    if (IsProviderShuttingDown()) return;
    int overrideMs = m_minSpacingOverrideMs.load(std::memory_order_relaxed);
    uint64_t spacingMs = (uint64_t)(overrideMs >= 0 ? overrideMs : MinApiSpacingMs());

    uint64_t desired, last;
    do {
        last = m_lastApiCallTick.load(std::memory_order_acquire);
        uint64_t now = SteadyNowMs();
        uint64_t cooldown = m_cooldownUntilTick.load(std::memory_order_acquire);
        uint64_t earliest = (now < cooldown) ? cooldown : now;
        if (spacingMs > 0 && last != 0 && earliest < last + spacingMs) {
            desired = last + spacingMs;
        } else {
            desired = earliest;
        }
    } while (!m_lastApiCallTick.compare_exchange_weak(last, desired,
                std::memory_order_acq_rel, std::memory_order_acquire));

    uint64_t now = SteadyNowMs();
    if (now < desired) {
        SleepBackoffMs((int)(desired - now));
    }
}

// ── Token lifecycle ────────────────────────────────────────────────────────

bool CloudProviderBase::LoadTokens() {
    if (!m_tokenStore) {
        LOG("%s LoadTokens: no token store configured", LogTag());
        return false;
    }
    auto content = m_tokenStore->Read(m_tokenPath);
    if (content.empty()) {
        // Token store already logged the specific error
        return false;
    }
    auto j = Json::Parse(content);
    if (!ValidateTokenMetadata(j)) {
        m_tok = {};
        return false;
    }
    m_tok.access = j["access_token"].str();
    m_tok.refresh = j["refresh_token"].str();
    m_tok.expiresAt = j["expires_at"].integer();
    if (m_tok.refresh.empty()) {
        LOG("%s LoadTokens: token file exists but refresh_token is empty/missing", LogTag());
        return false;
    }
    return true;
}

bool CloudProviderBase::SaveTokens() {
    if (!m_tokenStore) return false;
    auto obj = Json::Object();
    obj.objVal["access_token"] = Json::String(m_tok.access);
    obj.objVal["refresh_token"] = Json::String(m_tok.refresh);
    obj.objVal["expires_at"] = Json::Number((double)m_tok.expiresAt);
    WriteExtraTokenMetadata(obj);

    std::string json = Json::Stringify(obj);
    if (!m_tokenStore->Write(m_tokenPath, json)) {
        LOG("%s WARNING: SaveTokens failed (write error)", LogTag());
        return false;
    }
    return true;
}

bool CloudProviderBase::TokenValid() const {
    return !m_tok.access.empty() && (int64_t)time(nullptr) < m_tok.expiresAt - 60;
}

bool CloudProviderBase::RefreshAccessToken() {
    std::string refreshTok;
    {
        std::lock_guard<std::mutex> lock(m_mtx);
        refreshTok = m_tok.refresh;
    }

    std::string body = BuildRefreshBody(refreshTok);
    auto r = Request("POST", TokenEndpointHost(), TokenEndpointPath(), body,
                     {"Content-Type: application/x-www-form-urlencoded"});
    if (r.status != 200) {
        LOG("%s Token refresh failed: HTTP %d", LogTag(), r.status);
        {
            std::lock_guard<std::mutex> lock(m_mtx);
            m_lastRefreshFailTime = (int64_t)time(nullptr);
        }
        if (m_authFailureCb) m_authFailureCb(AuthFailureName());
        return false;
    }
    auto j = Json::Parse(r.body);
    std::string newAccess = j["access_token"].str();
    if (newAccess.empty()) {
        LOG("%s Token refresh response missing access_token", LogTag());
        {
            std::lock_guard<std::mutex> lock(m_mtx);
            m_lastRefreshFailTime = (int64_t)time(nullptr);
        }
        if (m_authFailureCb) m_authFailureCb(AuthFailureName());
        return false;
    }
    int64_t expiresIn = j["expires_in"].integer();
    auto newRefresh = j["refresh_token"].str();

    std::lock_guard<std::mutex> lock(m_mtx);
    m_tok.access = std::move(newAccess);
    m_tok.expiresAt = (int64_t)time(nullptr) + expiresIn;
    if (!newRefresh.empty()) m_tok.refresh = std::move(newRefresh);
    if (!SaveTokens()) {
        LOG("%s WARNING: rotated refresh token may be lost if process crashes!", LogTag());
    }
    m_lastRefreshFailTime = 0;
    LOG("%s Token refreshed, valid for %lld s", LogTag(), (long long)expiresIn);
    return true;
}

std::string CloudProviderBase::GetAccessToken() {
    std::unique_lock<std::mutex> lock(m_mtx);

    if (TokenValid()) return m_tok.access;
    if (m_tok.refresh.empty()) {
        LOG("%s GetAccessToken: no refresh token", LogTag());
        if (m_authFailureCb) m_authFailureCb(AuthFailureName());
        return {};
    }

    if (m_refreshing) {
        if (!m_refreshCv.wait_for(lock, std::chrono::seconds(30),
                                   [this] { return !m_refreshing; })) {
            LOG("%s GetAccessToken: timed out waiting for in-flight refresh", LogTag());
            return {};
        }
        if (TokenValid()) return m_tok.access;
        LOG("%s GetAccessToken: other thread refresh failed", LogTag());
        return {};
    }

    if (m_lastRefreshFailTime > 0 &&
        (int64_t)time(nullptr) - m_lastRefreshFailTime < REFRESH_BACKOFF_SECS) {
        LOG("%s GetAccessToken: in backoff period", LogTag());
        return {};
    }

    m_refreshing = true;
    lock.unlock();

    bool ok = RefreshAccessToken();

    lock.lock();
    m_refreshing = false;
    m_refreshCv.notify_all();

    if (!ok) return {};
    return m_tok.access;
}

// ── Transport delegation ───────────────────────────────────────────────────

HttpResp CloudProviderBase::Request(const char* method, const char* host,
                                     const std::string& path,
                                     const std::string& body,
                                     const std::vector<std::string>& hdrs) {
    if (!m_transport || !m_transport->IsReady()) return {};
    return m_transport->Request(method, host, path, body, hdrs);
}

HttpResp CloudProviderBase::RequestUrl(const char* method, const std::string& fullUrl,
                                        const std::string& body,
                                        const std::vector<std::string>& hdrs) {
    if (!m_transport || !m_transport->IsReady()) return {};
    return m_transport->RequestUrl(method, fullUrl, body, hdrs);
}

HttpResp CloudProviderBase::AuthenticatedGetWithRedirect(const std::string& path) {
    auto token = GetAccessToken();
    if (token.empty()) return {};
    if (!m_transport || !m_transport->IsReady()) return {};

    ThrottleApiCall();
    std::string authHeader = "Authorization: Bearer " + token;
    return m_transport->AuthenticatedGetWithRedirect(ApiHost(), path, authHeader);
}

// ── API request with retry ─────────────────────────────────────────────────

HttpResp CloudProviderBase::ApiGet(const std::string& path) {
    return ApiRequest("GET", path, {}, {});
}

HttpResp CloudProviderBase::ApiRequest(const char* method, const std::string& path,
                                        const std::string& body,
                                        const std::string& contentType) {
    // Exponential backoff with jitter and provider-wide cooldown coordination.
    // Retries on rate-limit (429 / 403 rate-limit reason) and transient network/5xx errors.
    static constexpr int kMaxAttempts = 5;

    HttpResp lastResp;
    for (int attempt = 0; attempt < kMaxAttempts; ++attempt) {
        if (IsProviderShuttingDown()) return lastResp;
        if (attempt > 0) {
            int delayMs = ComputeBackoffMs(attempt, &lastResp);
            if (delayMs > 0) {
                LOG("%s Backoff %s %s: attempt %d, waiting %dms",
                    LogTag(), method, path.c_str(), attempt + 1, delayMs);
                if (!SleepBackoffMs(delayMs)) return lastResp;
            }
        }
        if (IsProviderShuttingDown()) return lastResp;
        auto token = GetAccessToken();
        if (token.empty()) {
            LOG("%s ApiRequest: no access token for %s %s", LogTag(), method, path.c_str());
            return {};
        }
        ThrottleApiCall();
        if (IsProviderShuttingDown()) return lastResp;
        std::vector<std::string> hdrs = {"Authorization: Bearer " + token};
        if (!contentType.empty())
            hdrs.push_back("Content-Type: " + contentType);
        lastResp = Request(method, ApiHost(), path, body, hdrs);
        // A rejected TLS handshake or untrusted certificate fails identically on every attempt.
        if (lastResp.tlsFailure) {
            LOG("%s TLS failure for %s %s, not retrying", LogTag(), method, path.c_str());
            return lastResp;
        }
        if (lastResp.status >= 200 && lastResp.status < 300) {
            RecordApiSuccess();
            return lastResp;
        }
        bool rateLimited = IsRateLimited(lastResp.status, lastResp.body);
        bool transient = IsTransientError(lastResp.status, lastResp.body);
        if (!rateLimited && !transient) {
            if (lastResp.status != 404) {
                auto desc = DescribeError(lastResp.status, lastResp.body);
                if (!desc.empty()) {
                    LOG("%s Non-retryable error (%s %s, HTTP %d, %s)",
                        LogTag(), method, path.c_str(), lastResp.status, desc.c_str());
                }
            }
            return lastResp;
        }
        if (rateLimited) {
            RecordRateLimit(lastResp);
        }
        auto desc = DescribeError(lastResp.status, lastResp.body);
        if (!desc.empty()) {
            LOG("%s %s (%s attempt %d, HTTP %d, %s), retrying",
                LogTag(), rateLimited ? "Rate limited" : "Transient error",
                method, attempt + 1, lastResp.status, desc.c_str());
        } else {
            LOG("%s %s (%s attempt %d, HTTP %d), retrying",
                LogTag(), rateLimited ? "Rate limited" : "Timeout/transient",
                method, attempt + 1, lastResp.status);
        }
    }
    auto desc = DescribeError(lastResp.status, lastResp.body);
    if (!desc.empty()) {
        LOG("%s Retries exhausted for %s %s (HTTP %d, %s)",
            LogTag(), method, path.c_str(), lastResp.status, desc.c_str());
    } else {
        LOG("%s Retries exhausted for %s %s (HTTP %d)",
            LogTag(), method, path.c_str(), lastResp.status);
    }
    return lastResp;
}

bool CloudProviderBase::InitForTesting(std::unique_ptr<IHttpTransport> transport,
                                       std::unique_ptr<ITokenStore> tokenStore,
                                       const std::string& tokenPath) {
    m_shuttingDown.store(false, std::memory_order_release);
    m_tokenPath = tokenPath;
    m_transport = std::move(transport);
    m_tokenStore = std::move(tokenStore);
    if (!m_transport || !m_transport->Init()) return false;
    if (!PrepareOAuthClient()) return false;
    LoadTokens();
    m_initialized = true;
    return true;
}

void CloudProviderBase::SetTimingForTesting(int minSpacingMs, int backoffBaseMs) {
    m_minSpacingOverrideMs.store(minSpacingMs, std::memory_order_relaxed);
    m_backoffBaseMs.store(backoffBaseMs < 0 ? 0 : backoffBaseMs, std::memory_order_relaxed);
    m_cooldownUntilTick.store(0, std::memory_order_relaxed);
    m_consecutiveRateLimits.store(0, std::memory_order_relaxed);
}

// ── Init / Shutdown / IsAuthenticated ──────────────────────────────────────

bool CloudProviderBase::InitSession(const std::string& tokenPath) {
    m_tokenPath = tokenPath;

    m_tokenStore = CreateTokenStore();
    m_transport = CreateHttpTransport(LogTag());

    if (!m_transport->Init()) {
        LOG("%s Transport init failed", LogTag());
        return false;
    }

    if (!PrepareOAuthClient()) {
        LOG("%s OAuth client configuration invalid; refusing to start provider", LogTag());
        return false;
    }

    if (LoadTokens()) {
        LOG("%s Tokens loaded from %s", LogTag(), tokenPath.c_str());
    } else {
        LOG("%s No tokens at %s -- authenticate via the CloudRedirect UI",
            LogTag(), tokenPath.c_str());
    }
    return true;
}

bool CloudProviderBase::Init(const std::string& configPath) {
    if (m_initialized) return true;
    m_shuttingDown.store(false, std::memory_order_release);
    m_initialized = InitSession(configPath);
    if (m_initialized)
        LOG("%s Initialized (tokens: %s)", ProviderTag(), configPath.c_str());
    else
        LOG("%s Init failed", ProviderTag());
    return m_initialized;
}

void CloudProviderBase::Shutdown() {
    {
        std::lock_guard<std::mutex> lk(m_shutdownMtx);
        m_shuttingDown.store(true, std::memory_order_release);
    }
    m_shutdownCv.notify_all();
    m_initialized = false;
    // Transport stays alive until unique_ptr destructor (after inflight drain).
    LOG("%s Shutdown", ProviderTag());
}

bool CloudProviderBase::IsAuthenticated() const {
    std::lock_guard<std::mutex> lock(m_mtx);
    return m_initialized && !m_tok.refresh.empty();
}
