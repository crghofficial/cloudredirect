#include "google_drive_provider.h"
#include "file_util.h"
#include "http_util.h"
#include "json.h"
#include "log.h"

#include <thread>
#include <chrono>
#include <random>
#include <fstream>
#include <filesystem>
#include <atomic>
#include <mutex>
#include <vector>
#include <cctype>
#include <cstring>

#ifdef _WIN32
#include <bcrypt.h>
#pragma comment(lib, "bcrypt.lib")
#endif

using HttpUtil::UrlEncode;
using HttpUtil::Iso8601ToUnix;
using HttpUtil::UnixToIso8601;
using HttpUtil::HttpResp;

// clasp (Google's Apps Script CLI) default built-in OAuth credentials
static constexpr const char* DEFAULT_CLIENT_ID =
    "1072944905499-vm2v2i5dvn0a0d2o4ca36i1vge8cvbn0.apps.googleusercontent.com";
static constexpr const char* DEFAULT_CLIENT_SECRET = "v6V3fKV_zWU7iw1DrpO1rknX";

static std::string TrimAscii(const std::string& s) {
    size_t b = 0;
    while (b < s.size() && std::isspace(static_cast<unsigned char>(s[b]))) ++b;
    size_t e = s.size();
    while (e > b && std::isspace(static_cast<unsigned char>(s[e - 1]))) --e;
    return s.substr(b, e - b);
}

static bool HasControlOrSpace(const std::string& s) {
    for (unsigned char c : s) {
        if (c <= 0x20 || c >= 0x7f) return true;
    }
    return false;
}

const char* GoogleDriveProvider::DefaultClientId() {
    return DEFAULT_CLIENT_ID;
}

bool GoogleDriveProvider::ValidateCustomClientId(const std::string& clientId) {
    static constexpr const char* kSuffix = ".apps.googleusercontent.com";
    static constexpr size_t kSuffixLen = 27;
    if (clientId.size() <= kSuffixLen || clientId.size() > 256) return false;
    if (HasControlOrSpace(clientId)) return false;
    return clientId.compare(clientId.size() - kSuffixLen, kSuffixLen, kSuffix) == 0;
}

std::string GoogleDriveProvider::ComputeOAuthClientHash(const std::string& clientId) {
    auto digest = FileUtil::SHA1(clientId.data(), clientId.size());
    std::string hex;
    hex.reserve(16);
    for (size_t i = 0; i < digest.size() && i < 8; ++i) {
        char buf[3];
        snprintf(buf, sizeof(buf), "%02x", digest[i]);
        hex += buf;
    }
    return hex;
}

std::string GoogleDriveProvider::MaskClientIdForLog(const std::string& clientId) {
    if (clientId.size() <= 16) return "<redacted>";
    return clientId.substr(0, 8) + "..." + clientId.substr(clientId.size() - 6);
}

bool GoogleDriveProvider::ParseGoogleOAuthJson(const std::string& rawJson,
                                               std::string& outClientId,
                                               std::string& outClientSecret) {
    outClientId.clear();
    outClientSecret.clear();
    if (rawJson.empty()) return false;
    auto j = Json::Parse(rawJson);
    if (j.type != Json::Type::Object) return false;

    const Json::Value* src = &j;
    if (j.has("installed") && j["installed"].type == Json::Type::Object) {
        src = &j["installed"];
    } else if (j.has("web") && j["web"].type == Json::Type::Object) {
        src = &j["web"];
    }

    if (!src->has("client_id") || (*src)["client_id"].type != Json::Type::String)
        return false;
    std::string cid = TrimAscii((*src)["client_id"].str());
    if (!ValidateCustomClientId(cid)) return false;

    std::string csec;
    if (src->has("client_secret") && (*src)["client_secret"].type == Json::Type::String) {
        csec = TrimAscii((*src)["client_secret"].str());
        if (!csec.empty() && (HasControlOrSpace(csec) || csec.size() > 512))
            return false;
    }

    outClientId = std::move(cid);
    outClientSecret = std::move(csec);
    return true;
}

std::string GoogleDriveProvider::CustomTokenFilename(const std::string& clientId) {
    std::string hash8 = ComputeOAuthClientHash(clientId).substr(0, 8);
#ifdef _WIN32
    return "google_tokens_custom_" + hash8 + ".json";
#else
    return "tokens_gdrive_custom_" + hash8 + ".json";
#endif
}

bool GoogleDriveProvider::LoadActiveOAuthConfig(const std::string& configDir,
                                                const std::string& configJson,
                                                ITokenStore* tokenStore,
                                                OAuthClientConfig& outCfg,
                                                std::string* outError) {
    outCfg = {};
    if (outError) outError->clear();

    std::string cfgText = configJson;
    if (cfgText.empty() && !configDir.empty()) {
        auto cfgPath = FileUtil::Utf8ToPath(configDir) / "config.json";
        std::ifstream f(cfgPath, std::ios::binary);
        if (f.good()) {
            cfgText.assign((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
        }
    }

    std::string mode = "default";
    if (!cfgText.empty()) {
        auto j = Json::Parse(cfgText);
        if (j.type == Json::Type::Object && j.has("gdrive_oauth_mode") &&
            j["gdrive_oauth_mode"].type == Json::Type::String &&
            !j["gdrive_oauth_mode"].str().empty()) {
            mode = j["gdrive_oauth_mode"].str();
        }
    }

    if (mode == "default") {
        outCfg.isCustom = false;
        outCfg.clientId = DEFAULT_CLIENT_ID;
        outCfg.clientSecret = DEFAULT_CLIENT_SECRET;
        outCfg.clientHash = ComputeOAuthClientHash(outCfg.clientId);
        return true;
    }

    if (mode != "custom") {
        if (outError) *outError = "unknown gdrive_oauth_mode";
        return false;
    }

    if (configDir.empty()) {
        if (outError) *outError = "missing config directory for custom OAuth credentials";
        return false;
    }

    std::string credPath = (FileUtil::Utf8ToPath(configDir) / "gdrive_oauth_client.json").string();
    std::string credJson;
    if (tokenStore) {
        credJson = tokenStore->Read(credPath);
    } else {
        std::ifstream cf(FileUtil::Utf8ToPath(credPath), std::ios::binary);
        if (cf.good()) {
            credJson.assign((std::istreambuf_iterator<char>(cf)), std::istreambuf_iterator<char>());
        }
    }
    if (credJson.empty()) {
        if (outError) *outError = "custom OAuth credentials file missing or unreadable";
        return false;
    }

    std::string cid, csec;
    if (!ParseGoogleOAuthJson(credJson, cid, csec)) {
        if (outError) *outError = "custom OAuth credentials file is invalid";
        return false;
    }

    outCfg.isCustom = true;
    outCfg.clientId = std::move(cid);
    outCfg.clientSecret = std::move(csec);
    outCfg.clientHash = ComputeOAuthClientHash(outCfg.clientId);
    return true;
}

void GoogleDriveProvider::SetOAuthClientForTesting(bool isCustom,
                                                   const std::string& clientId,
                                                   const std::string& clientSecret) {
    m_oauthOverrideForTesting = true;
    m_isCustomOAuth = isCustom;
    m_oauthClientId = clientId.empty() ? std::string(DEFAULT_CLIENT_ID) : clientId;
    m_oauthClientSecret = clientId.empty() ? std::string(DEFAULT_CLIENT_SECRET) : clientSecret;
    m_oauthClientHash = ComputeOAuthClientHash(m_oauthClientId);
}

bool GoogleDriveProvider::PrepareOAuthClient() {
    if (m_oauthOverrideForTesting) {
        if (m_oauthClientId.empty()) {
            m_oauthClientId = DEFAULT_CLIENT_ID;
            m_oauthClientSecret = DEFAULT_CLIENT_SECRET;
            m_isCustomOAuth = false;
        }
        if (m_oauthClientHash.empty())
            m_oauthClientHash = ComputeOAuthClientHash(m_oauthClientId);
        return true;
    }

    std::string dir;
    if (!m_tokenPath.empty()) {
        dir = FileUtil::Utf8ToPath(m_tokenPath).parent_path().string();
    }

    OAuthClientConfig cfg;
    std::string err;
    if (!LoadActiveOAuthConfig(dir, "", m_tokenStore.get(), cfg, &err)) {
        LOG("[GDrive] Failed to load active OAuth client config: %s", err.c_str());
        return false;
    }

    m_isCustomOAuth = cfg.isCustom;
    m_oauthClientId = std::move(cfg.clientId);
    m_oauthClientSecret = std::move(cfg.clientSecret);
    m_oauthClientHash = std::move(cfg.clientHash);

    if (m_isCustomOAuth) {
        LOG("[GDrive] Using custom OAuth client (id=%s, hash=%s)",
            MaskClientIdForLog(m_oauthClientId).c_str(),
            m_oauthClientHash.substr(0, 8).c_str());
    }
    return true;
}

bool GoogleDriveProvider::ValidateTokenMetadata(const Json::Value& tokenObj) const {
    std::string tokHash = tokenObj["oauth_client_hash"].str();
    if (m_isCustomOAuth) {
        if (tokHash.empty() || tokHash != m_oauthClientHash) {
            LOG("[GDrive] Refusing token whose oauth_client_hash does not match active custom OAuth client (expected=%s)",
                m_oauthClientHash.substr(0, 8).c_str());
            return false;
        }
        return true;
    }
    // Default OAuth mode: accept legacy tokens without oauth_client_hash,
    // but reject tokens explicitly bound to a different custom OAuth client.
    if (!tokHash.empty() && tokHash != m_oauthClientHash) {
        LOG("[GDrive] Refusing token bound to a custom OAuth client while in default OAuth mode");
        return false;
    }
    return true;
}

void GoogleDriveProvider::WriteExtraTokenMetadata(Json::Value& tokenObj) const {
    if (m_isCustomOAuth && !m_oauthClientHash.empty()) {
        tokenObj.objVal["oauth_client_hash"] = Json::String(m_oauthClientHash);
    }
}

void GoogleDriveProvider::Shutdown() {
    CloudProviderBase::Shutdown();
    std::lock_guard<std::recursive_mutex> lock(m_folderMtx);
    m_folders.clear();
    m_missingFolders.clear();
    m_newlyCreatedFolders.clear();
    m_accountPrefetchedAt.clear();
    m_ambiguousAppFolders.clear();
    m_coreMetaPrefetched = false;
    m_ambiguousMetaFiles.clear();
    m_files.clear();
    m_diskCachedFolderIds.clear();
    m_diskCacheLoaded = false;
}

std::string GoogleDriveProvider::StorageScopeKey() const {
    if (m_isCustomOAuth && m_oauthClientHash.size() >= 8) {
        return "gdrive:custom:" + m_oauthClientHash.substr(0, 8);
    }
    return "gdrive:default";
}

std::string GoogleDriveProvider::BuildRefreshBody(const std::string& refreshToken) const {
    const std::string& cid = m_oauthClientId.empty() ? std::string(DEFAULT_CLIENT_ID) : m_oauthClientId;
    const std::string& csec = m_oauthClientId.empty() ? std::string(DEFAULT_CLIENT_SECRET) : m_oauthClientSecret;
    std::string body = "client_id=" + UrlEncode(cid);
    if (!csec.empty()) {
        body += "&client_secret=" + UrlEncode(csec);
    }
    body += "&refresh_token=" + UrlEncode(refreshToken) +
            "&grant_type=refresh_token";
    return body;
}

static bool ContainsIgnoreCase(const std::string& haystack, const char* needle) {
    if (!needle || !*needle) return true;
    size_t nlen = std::strlen(needle);
    if (haystack.size() < nlen) return false;
    for (size_t i = 0; i + nlen <= haystack.size(); ++i) {
        size_t j = 0;
        while (j < nlen &&
               std::tolower(static_cast<unsigned char>(haystack[i + j])) ==
                   std::tolower(static_cast<unsigned char>(needle[j]))) {
            ++j;
        }
        if (j == nlen) return true;
    }
    return false;
}

static std::string SanitizeLogField(const std::string& raw, size_t maxLen) {
    std::string out;
    out.reserve((std::min)(raw.size(), maxLen));
    bool prevSpace = false;
    for (unsigned char c : raw) {
        if (out.size() >= maxLen) break;
        if (c == '\r' || c == '\n' || c == '\t') {
            if (!prevSpace && !out.empty()) {
                out.push_back(' ');
                prevSpace = true;
            }
            continue;
        }
        if (c < 0x20 || c >= 0x7f) continue;
        if (c == ' ') {
            if (prevSpace || out.empty()) continue;
            prevSpace = true;
        } else {
            prevSpace = false;
        }
        out.push_back((char)c);
    }
    while (!out.empty() && out.back() == ' ') out.pop_back();
    return out;
}

GoogleDriveProvider::ApiErrorInfo GoogleDriveProvider::ParseApiError(
    int status, const std::string& body) {
    ApiErrorInfo info;
    if (status == 0) {
        info.reason = "networkTimeout";
        info.scope = "network";
        info.isTransient = true;
        return info;
    }

    if (!body.empty() && body.find('{') != std::string::npos) {
        auto j = Json::Parse(body);
        if (j.type == Json::Type::Object && j.has("error") &&
            j["error"].type == Json::Type::Object) {
            const auto& err = j["error"];
            if (err.has("errors") && err["errors"].type == Json::Type::Array &&
                err["errors"].size() > 0) {
                const auto& first = err["errors"][(size_t)0];
                if (first.type == Json::Type::Object) {
                    if (first.has("reason"))
                        info.reason = SanitizeLogField(first["reason"].str(), 64);
                    if (first.has("domain"))
                        info.domain = SanitizeLogField(first["domain"].str(), 64);
                    if (first.has("message"))
                        info.message = SanitizeLogField(first["message"].str(), 120);
                }
            }
            if (info.reason.empty() && err.has("status")) {
                info.reason = SanitizeLogField(err["status"].str(), 64);
            }
            if (info.message.empty() && err.has("message")) {
                info.message = SanitizeLogField(err["message"].str(), 120);
            }
        }
    }

    if (status == 429) {
        info.isRateLimit = true;
        if (info.reason.empty()) info.reason = "tooManyRequests";
    } else if (status == 403) {
        if (info.reason == "userRateLimitExceeded") {
            info.isRateLimit = true;
            info.scope = "per-user";
        } else if (info.reason == "rateLimitExceeded") {
            info.isRateLimit = true;
            // Drive's unit-based "Total Query Cost" per-user quota reports
            // reason=rateLimitExceeded with "per user" in the error message.
            if (ContainsIgnoreCase(info.message, "per user") ||
                ContainsIgnoreCase(info.message, "peruser") ||
                ContainsIgnoreCase(body, "per user")) {
                info.scope = "per-user";
            } else {
                info.scope = "project/general";
            }
        } else if (info.reason == "sharingRateLimitExceeded") {
            info.isRateLimit = true;
            info.scope = "sharing";
        } else if (info.reason == "dailyLimitExceeded" || info.reason == "quotaExceeded") {
            info.isRateLimit = true;
            info.scope = "quota";
        } else if (info.reason == "backendError" || info.reason == "internalError") {
            info.isTransient = true;
            info.scope = "server";
        } else if (info.reason == "insufficientFilePermissions" ||
                   info.reason == "forbidden" ||
                   info.reason == "appNotAuthorizedToFile" ||
                   info.reason == "storageQuotaExceeded" ||
                   info.reason == "domainPolicy") {
            info.scope = "permission/storage";
        } else if (info.reason.empty() &&
                   body.find("rateLimitExceeded") != std::string::npos) {
            // Fallback for truncated/non-JSON rate-limit bodies.
            info.isRateLimit = true;
            info.reason = (body.find("userRateLimitExceeded") != std::string::npos)
                ? "userRateLimitExceeded" : "rateLimitExceeded";
            info.scope = (info.reason == "userRateLimitExceeded")
                ? "per-user" : "project/general";
        }
    } else if (status == 500 || status == 502 || status == 503 || status == 504) {
        info.isTransient = true;
        info.scope = "server";
    }

    if (info.scope.empty() && info.isRateLimit) {
        info.scope = (info.reason == "userRateLimitExceeded") ? "per-user" : "project/general";
    }
    return info;
}

bool GoogleDriveProvider::IsRateLimited(int status, const std::string& body) const {
    return ParseApiError(status, body).isRateLimit;
}

bool GoogleDriveProvider::IsTransientError(int status, const std::string& body) const {
    return ParseApiError(status, body).isTransient;
}

std::string GoogleDriveProvider::DescribeError(int status, const std::string& body) const {
    auto info = ParseApiError(status, body);
    if (info.reason.empty() && info.message.empty()) return {};
    std::string out;
    if (!info.reason.empty()) {
        out += "reason=" + info.reason;
        if (!info.scope.empty()) out += " [" + info.scope + "]";
    }
    if (!info.domain.empty()) {
        if (!out.empty()) out += ", ";
        out += "domain=" + info.domain;
    }
    if (!info.message.empty()) {
        if (!out.empty()) out += ", ";
        out += "msg=\"" + info.message + "\"";
    }
    return out;
}

std::string GoogleDriveProvider::EscapeQuery(const std::string& s) const {
    std::string out;
    for (char c : s) {
        if (c == '\'') out += "\\'";
        else if (c == '\\') out += "\\\\";
        else if (c == '\"') out += "\\\"";
        else out += c;
    }
    return out;
}

std::string GoogleDriveProvider::BuildChildCacheKey(const std::string& parentId,
                                                     const std::string& name) const {
    if (parentId.empty() || name.empty()) return {};
    return parentId + "/" + name;
}

void GoogleDriveProvider::CacheFolderChild(const std::string& parentId,
                                            const std::string& name,
                                            const std::string& id) {
    auto key = BuildChildCacheKey(parentId, name);
    if (key.empty() || id.empty()) return;
    std::lock_guard<std::recursive_mutex> lock(m_folderMtx);
    m_folders[key] = id;
}

void GoogleDriveProvider::CacheFileChild(const std::string& parentId,
                                          const std::string& name,
                                          const std::string& id) {
    auto key = BuildChildCacheKey(parentId, name);
    if (key.empty() || id.empty()) return;
    std::lock_guard<std::recursive_mutex> lock(m_folderMtx);
    m_files[key] = id;
}

void GoogleDriveProvider::InvalidateFolderChild(const std::string& parentId,
                                                 const std::string& name) {
    auto key = BuildChildCacheKey(parentId, name);
    if (key.empty()) return;
    std::lock_guard<std::recursive_mutex> lock(m_folderMtx);
    m_folders.erase(key);
}

void GoogleDriveProvider::InvalidateFileChild(const std::string& parentId,
                                               const std::string& name) {
    auto key = BuildChildCacheKey(parentId, name);
    if (key.empty()) return;
    std::lock_guard<std::recursive_mutex> lock(m_folderMtx);
    m_files.erase(key);
}

void GoogleDriveProvider::InvalidateFilesInFolder(const std::string& folderId) {
    if (folderId.empty()) return;
    std::lock_guard<std::recursive_mutex> lock(m_folderMtx);
    std::string prefix = folderId + "/";
    for (auto it = m_files.begin(); it != m_files.end(); ) {
        if (it->first.rfind(prefix, 0) == 0) {
            it = m_files.erase(it);
        } else {
            ++it;
        }
    }
}

std::string GoogleDriveProvider::GetCachedFileId(const std::string& name,
                                                  const std::string& folderId) {
    auto key = BuildChildCacheKey(folderId, name);
    if (key.empty()) return {};
    std::lock_guard<std::recursive_mutex> lock(m_folderMtx);
    auto it = m_files.find(key);
    return it == m_files.end() ? std::string() : it->second;
}

void GoogleDriveProvider::InvalidateFolderById(const std::string& folderId) {
    std::lock_guard<std::recursive_mutex> lock(m_folderMtx);
    bool persistentChanged = false;
    m_diskCachedFolderIds.erase(folderId);
    m_newlyCreatedFolders.erase(folderId);
    for (auto it = m_folders.begin(); it != m_folders.end(); ) {
        if (it->second == folderId) {
            LOG("[GDrive] Cache invalidate: %s -> %s", it->first.c_str(), it->second.c_str());
            if (it->first == "root") {
                persistentChanged = true;
            }
            if (it->first.rfind("acct_", 0) == 0) {
                persistentChanged = true;
                try {
                    uint32_t acctId = (uint32_t)std::stoul(it->first.substr(5));
                    m_accountPrefetchedAt.erase(acctId);
                    std::string appPrefix = "app_" + std::to_string(acctId) + "_";
                    for (auto ait = m_ambiguousAppFolders.begin(); ait != m_ambiguousAppFolders.end(); ) {
                        if (ait->rfind(appPrefix, 0) == 0) ait = m_ambiguousAppFolders.erase(ait);
                        else ++ait;
                    }
                } catch (...) {}
            }
            it = m_folders.erase(it);
        } else {
            ++it;
        }
    }

    std::string prefix = folderId + "/";
    for (auto it = m_folders.begin(); it != m_folders.end(); ) {
        if (it->first.rfind(prefix, 0) == 0) {
            it = m_folders.erase(it);
        } else {
            ++it;
        }
    }

    for (auto it = m_missingFolders.begin(); it != m_missingFolders.end(); ) {
        if (it->first.rfind(prefix, 0) == 0) {
            it = m_missingFolders.erase(it);
        } else {
            ++it;
        }
    }

    for (auto it = m_files.begin(); it != m_files.end(); ) {
        if (it->first.rfind(prefix, 0) == 0) {
            it = m_files.erase(it);
        } else {
            ++it;
        }
    }

    if (persistentChanged) {
        SavePersistentFolderCacheLocked();
    }
}

std::string GoogleDriveProvider::PersistentFolderCachePath() const {
    if (m_tokenPath.empty()) return {};
    auto p = FileUtil::Utf8ToPath(m_tokenPath);
    auto dir = p.parent_path();
    if (dir.empty()) return {};
    if (m_isCustomOAuth && m_oauthClientHash.size() >= 8) {
        return (dir / ("gdrive_folder_cache_custom_" + m_oauthClientHash.substr(0, 8) + ".json")).string();
    }
    return (dir / "gdrive_folder_cache.json").string();
}

std::string GoogleDriveProvider::CurrentAccountSignature() const {
    std::string refreshTok;
    {
        std::lock_guard<std::mutex> lock(m_mtx);
        refreshTok = m_tok.refresh;
    }
    if (refreshTok.empty()) return {};
    // Bind folder cache signature to BOTH the active OAuth client ID and the user's
    // refresh token so switching OAuth apps on the same Google account can never reuse
    // folder IDs belonging to a different drive.file app scope.
    std::string combined = m_oauthClientId + "\n" + refreshTok;
    auto digest = FileUtil::SHA1(combined.data(), combined.size());
    std::string hex;
    hex.reserve(16);
    for (size_t i = 0; i < digest.size() && i < 8; ++i) {
        char buf[3];
        snprintf(buf, sizeof(buf), "%02x", digest[i]);
        hex += buf;
    }
    return hex;
}

void GoogleDriveProvider::LoadPersistentFolderCacheLocked() {
    if (m_diskCacheLoaded) return;
    m_diskCacheLoaded = true;

    std::string cachePath = PersistentFolderCachePath();
    if (cachePath.empty()) return;
    std::string expectedSig = CurrentAccountSignature();
    if (expectedSig.empty()) return;

    std::ifstream f(FileUtil::Utf8ToPath(cachePath));
    if (!f.good()) return;
    std::string raw((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
    if (raw.empty()) return;

    auto j = Json::Parse(raw);
    if (j.type != Json::Type::Object) return;
    if (j["account_sig"].str() != expectedSig) {
        LOG("[GDrive] Persistent folder cache belongs to a different account; ignoring");
        return;
    }

    size_t loaded = 0;
    const auto& folders = j["folders"];
    if (folders.type == Json::Type::Object) {
        for (const auto& [k, v] : folders.objVal) {
            if (v.type != Json::Type::String) continue;
            std::string id = v.str();
            if (id.empty()) continue;
            if (k != "root" && k.rfind("acct_", 0) != 0) continue;
            if (m_folders.find(k) == m_folders.end()) {
                m_folders[k] = id;
                m_diskCachedFolderIds.insert(id);
                ++loaded;
            }
        }
    }
    if (loaded > 0) {
        LOG("[GDrive] Loaded %zu cached root/account folder ID(s) from disk", loaded);
    }
}

void GoogleDriveProvider::SavePersistentFolderCacheLocked() {
    std::string cachePath = PersistentFolderCachePath();
    if (cachePath.empty()) return;
    std::string sig = CurrentAccountSignature();
    if (sig.empty()) return;

    auto rootObj = Json::Object();
    rootObj.objVal["account_sig"] = Json::String(sig);
    auto foldersObj = Json::Object();
    for (const auto& [k, v] : m_folders) {
        if (v.empty()) continue;
        if (k == "root" || k.rfind("acct_", 0) == 0) {
            foldersObj.objVal[k] = Json::String(v);
        }
    }
    rootObj.objVal["folders"] = std::move(foldersObj);

    auto dest = FileUtil::Utf8ToPath(cachePath);
    auto tmp = FileUtil::Utf8ToPath(cachePath + ".tmp");
    std::ofstream out(tmp, std::ios::binary | std::ios::trunc);
    if (!out.good()) return;
    std::string serialized = Json::Stringify(rootObj);
    out.write(serialized.data(), static_cast<std::streamsize>(serialized.size()));
    out.close();
    if (!out.good()) return;
    std::error_code ec;
    std::filesystem::rename(tmp, dest, ec);
    if (ec) {
        std::filesystem::remove(dest, ec);
        ec.clear();
        std::filesystem::rename(tmp, dest, ec);
    }
}

GoogleDriveProvider::LookupStatus GoogleDriveProvider::VerifyFolderStillActive(
    const std::string& folderId) {
    if (folderId.empty()) return LookupStatus::Missing;
    auto r = ApiGet("/drive/v3/files/" + UrlEncode(folderId) + "?fields=id,trashed");
    if (r.status == 404) return LookupStatus::Missing;
    if (r.status != 200) return LookupStatus::Error;
    auto j = Json::Parse(r.body);
    if (j.type != Json::Type::Object) return LookupStatus::Error;
    if (j["trashed"].type == Json::Type::Bool && j["trashed"].boolVal) {
        return LookupStatus::Missing;
    }
    return LookupStatus::Exists;
}

GoogleDriveProvider::LookupStatus GoogleDriveProvider::FindDriveFolderStatus(
    const std::string& name, const std::string& parentId, std::string* outId) {
    std::string q = "name='" + EscapeQuery(name) + "'"
                    " and mimeType='application/vnd.google-apps.folder'"
                    " and trashed=false";
    if (parentId.empty()) q += " and 'root' in parents";
    else q += " and '" + EscapeQuery(parentId) + "' in parents";

    auto r = ApiGet("/drive/v3/files?q=" + UrlEncode(q) +
                    "&fields=files(id,createdTime)&orderBy=createdTime&pageSize=10");
    if (r.status == 404 && !parentId.empty()) {
        InvalidateFolderById(parentId);
        return LookupStatus::Missing;
    }
    if (r.status != 200) return LookupStatus::Error;
    auto j = Json::Parse(r.body);
    auto& files = j["files"];
    if (files.size() == 0) {
        InvalidateFolderChild(parentId, name);
        return LookupStatus::Missing;
    }
    if (files.size() > 1) {
        LOG("[GDrive] FindDriveFolderStatus '%s' parent=%s: found %zu results (T%zu)",
            name.c_str(), parentId.c_str(), files.size(),
            std::hash<std::thread::id>{}(std::this_thread::get_id()) % 10000);
        for (size_t i = 0; i < files.size(); ++i) {
            LOG("[GDrive]   [%zu] id=%s created=%s", i,
                files[i]["id"].str().c_str(),
                files[i]["createdTime"].str().c_str());
        }
    }
    // Keep the oldest folder (first by createdTime ascending)
    std::string keepId = files[(size_t)0]["id"].str();
    // Merge duplicate folders (can appear from cross-machine eventual consistency).
    // Never delete: move children to kept folder, rename empty dup.
    for (size_t i = 1; i < files.size(); ++i) {
        std::string dupId = files[i]["id"].str();
        LOG("[GDrive] Merging duplicate folder '%s' (id=%s into %s)",
            name.c_str(), dupId.c_str(), keepId.c_str());
        MergeDuplicateFolder(keepId, dupId, name, parentId);
    }
    CacheFolderChild(parentId, name, keepId);
    if (outId) *outId = keepId;
    return LookupStatus::Exists;
}

std::string GoogleDriveProvider::FindDriveFolder(const std::string& name,
                                                  const std::string& parentId) {
    std::string id;
    return FindDriveFolderStatus(name, parentId, &id) == LookupStatus::Exists ? id : std::string();
}

GoogleDriveProvider::LookupStatus GoogleDriveProvider::LookupRootFolder(std::string* outId) {
    {
        std::lock_guard<std::recursive_mutex> lock(m_folderMtx);
        LoadPersistentFolderCacheLocked();
        auto it = m_folders.find("root");
        if (it != m_folders.end()) {
            if (outId) *outId = it->second;
            return LookupStatus::Exists;
        }
    }

    std::string id;
    auto status = FindDriveFolderStatus("CloudRedirect", "", &id);
    if (status == LookupStatus::Exists) {
        std::lock_guard<std::recursive_mutex> lock(m_folderMtx);
        m_folders["root"] = id;
        m_diskCachedFolderIds.erase(id);
        SavePersistentFolderCacheLocked();
        if (outId) *outId = id;
    }
    return status;
}

GoogleDriveProvider::LookupStatus GoogleDriveProvider::LookupAccountFolder(uint32_t accountId,
                                                                            std::string* outId) {
    static constexpr auto kNegativeCacheTTL = std::chrono::minutes(5);
    std::string key = "acct_" + std::to_string(accountId);
    {
        std::lock_guard<std::recursive_mutex> lock(m_folderMtx);
        LoadPersistentFolderCacheLocked();
        auto it = m_folders.find(key);
        if (it != m_folders.end()) {
            if (outId) *outId = it->second;
            return LookupStatus::Exists;
        }
        auto neg = m_missingFolders.find(key);
        if (neg != m_missingFolders.end()) {
            if (std::chrono::steady_clock::now() - neg->second < kNegativeCacheTTL)
                return LookupStatus::Missing;
            m_missingFolders.erase(neg);
        }
    }

    std::string rootId;
    auto rootStatus = LookupRootFolder(&rootId);
    if (rootStatus != LookupStatus::Exists) return rootStatus;

    std::string id;
    auto status = FindDriveFolderStatus(std::to_string(accountId), rootId, &id);
    if (status == LookupStatus::Exists) {
        std::lock_guard<std::recursive_mutex> lock(m_folderMtx);
        m_folders[key] = id;
        m_diskCachedFolderIds.erase(id);
        SavePersistentFolderCacheLocked();
        if (outId) *outId = id;
    } else if (status == LookupStatus::Missing) {
        std::lock_guard<std::recursive_mutex> lock(m_folderMtx);
        m_missingFolders[key] = std::chrono::steady_clock::now();
    }
    return status;
}

GoogleDriveProvider::LookupStatus GoogleDriveProvider::PrefetchAccountAppFolders(
    uint32_t accountId, const std::string& accountFolderId) {
    static constexpr auto kAccountPrefetchTTL = std::chrono::seconds(60);
    std::lock_guard<std::mutex> prefetchLock(m_prefetchMtx);
    {
        std::lock_guard<std::recursive_mutex> lock(m_folderMtx);
        auto pit = m_accountPrefetchedAt.find(accountId);
        if (pit != m_accountPrefetchedAt.end() &&
            std::chrono::steady_clock::now() - pit->second < kAccountPrefetchTTL) {
            return LookupStatus::Exists;
        }
    }

    std::string q = "'" + EscapeQuery(accountFolderId) + "' in parents"
                    " and mimeType='application/vnd.google-apps.folder'"
                    " and trashed=false";
    std::string pageToken;
    std::unordered_map<std::string, std::string> uniqueIds;
    std::unordered_set<std::string> duplicateNames;

    do {
        std::string url = "/drive/v3/files?q=" + UrlEncode(q) +
                          "&fields=nextPageToken,files(id,name,createdTime)"
                          "&orderBy=createdTime&pageSize=1000";
        if (!pageToken.empty()) url += "&pageToken=" + UrlEncode(pageToken);
        auto r = ApiGet(url);
        if (r.status == 404) {
            InvalidateFolderById(accountFolderId);
            return LookupStatus::Missing;
        }
        if (r.status != 200) return LookupStatus::Error;
        auto j = Json::Parse(r.body);
        auto& files = j["files"];
        for (size_t i = 0; i < files.size(); ++i) {
            std::string id = files[i]["id"].str();
            std::string name = files[i]["name"].str();
            if (id.empty() || name.empty()) continue;
            if (duplicateNames.count(name)) continue;
            auto it = uniqueIds.find(name);
            if (it == uniqueIds.end()) {
                uniqueIds.emplace(std::move(name), std::move(id));
            } else {
                // Defer duplicate folder merging to FindDriveFolderStatus on access.
                duplicateNames.insert(name);
                uniqueIds.erase(it);
            }
        }
        pageToken = j["nextPageToken"].str();
    } while (!pageToken.empty());

    // Drive files.list returns HTTP 200 with an empty array even when parentId was
    // deleted/trashed. If accountFolderId came from disk cache and yielded 0 children,
    // verify it with a cheap 5-unit files.get before trusting the empty result.
    if (uniqueIds.empty() && duplicateNames.empty()) {
        bool fromDiskCache = false;
        {
            std::lock_guard<std::recursive_mutex> lock(m_folderMtx);
            fromDiskCache = (m_diskCachedFolderIds.count(accountFolderId) > 0);
        }
        if (fromDiskCache) {
            auto v = VerifyFolderStillActive(accountFolderId);
            if (v == LookupStatus::Error) return LookupStatus::Error;
            if (v == LookupStatus::Missing) {
                LOG("[GDrive] Cached account folder %s no longer exists on Drive; invalidating cache",
                    accountFolderId.c_str());
                InvalidateFolderById(accountFolderId);
                return LookupStatus::Missing;
            }
            std::lock_guard<std::recursive_mutex> lock(m_folderMtx);
            m_diskCachedFolderIds.erase(accountFolderId);
        }
    } else {
        std::lock_guard<std::recursive_mutex> lock(m_folderMtx);
        m_diskCachedFolderIds.erase(accountFolderId);
    }

    std::string appPrefix = "app_" + std::to_string(accountId) + "_";
    {
        std::lock_guard<std::recursive_mutex> lock(m_folderMtx);
        for (auto it = m_ambiguousAppFolders.begin(); it != m_ambiguousAppFolders.end(); ) {
            if (it->rfind(appPrefix, 0) == 0) it = m_ambiguousAppFolders.erase(it);
            else ++it;
        }
        for (const auto& [name, id] : uniqueIds) {
            std::string key = appPrefix + name;
            m_folders[key] = id;
            m_missingFolders.erase(key);
            CacheFolderChild(accountFolderId, name, id);
        }
        for (const auto& name : duplicateNames) {
            std::string key = appPrefix + name;
            m_folders.erase(key);
            m_missingFolders.erase(key);
            m_ambiguousAppFolders.insert(key);
        }
        m_accountPrefetchedAt[accountId] = std::chrono::steady_clock::now();
    }
    LOG("[GDrive] Prefetched %zu app folder(s) for account %u (%zu duplicate name(s))",
        uniqueIds.size(), accountId, duplicateNames.size());
    return LookupStatus::Exists;
}

bool GoogleDriveProvider::IsCoreMetadataFile(const std::string& name) const {
    return name == "state.cloudredirect" ||
           name == "stats.json" ||
           name == "cn.cloudredirect" ||
           name == "cn.dat";
}

GoogleDriveProvider::LookupStatus GoogleDriveProvider::EnsureCoreMetadataPrefetched(
    bool* outFetchedLive) {
    if (outFetchedLive) *outFetchedLive = false;
    static constexpr auto kCoreMetaPrefetchTTL = std::chrono::seconds(60);
    std::lock_guard<std::mutex> prefetchLock(m_metaPrefetchMtx);
    {
        std::lock_guard<std::recursive_mutex> lock(m_folderMtx);
        if (m_coreMetaPrefetched &&
            std::chrono::steady_clock::now() - m_coreMetaPrefetchedAt < kCoreMetaPrefetchTTL) {
            return LookupStatus::Exists;
        }
    }

    // One files.list across app-created files (drive.file scope) populates all
    // core metadata IDs (state/stats/cn/legacy cn.dat) at once instead of 100-unit per-app searches.
    const std::string q =
        "(name='state.cloudredirect' or name='stats.json'"
        " or name='cn.cloudredirect' or name='cn.dat')"
        " and mimeType!='application/vnd.google-apps.folder'"
        " and trashed=false";
    std::string pageToken;
    std::unordered_map<std::string, std::string> uniqueIds;
    std::unordered_set<std::string> duplicateKeys;

    do {
        std::string url = "/drive/v3/files?q=" + UrlEncode(q) +
                          "&fields=nextPageToken,files(id,name,parents)&pageSize=1000";
        if (!pageToken.empty()) url += "&pageToken=" + UrlEncode(pageToken);
        auto r = ApiGet(url);
        if (r.status != 200) return LookupStatus::Error;
        auto j = Json::Parse(r.body);
        auto& files = j["files"];
        for (size_t i = 0; i < files.size(); ++i) {
            std::string id = files[i]["id"].str();
            std::string name = files[i]["name"].str();
            auto& parents = files[i]["parents"];
            if (id.empty() || name.empty() || parents.type != Json::Type::Array) continue;
            for (size_t p = 0; p < parents.size(); ++p) {
                std::string parentId = parents[p].str();
                std::string key = BuildChildCacheKey(parentId, name);
                if (key.empty() || duplicateKeys.count(key)) continue;
                auto it = uniqueIds.find(key);
                if (it == uniqueIds.end()) {
                    uniqueIds.emplace(std::move(key), id);
                } else {
                    duplicateKeys.insert(key);
                    uniqueIds.erase(it);
                }
            }
        }
        pageToken = j["nextPageToken"].str();
    } while (!pageToken.empty());

    size_t cachedCount = uniqueIds.size();
    size_t dupCount = duplicateKeys.size();
    {
        std::lock_guard<std::recursive_mutex> lock(m_folderMtx);
        m_ambiguousMetaFiles = std::move(duplicateKeys);
        for (const auto& [key, id] : uniqueIds) {
            m_files[key] = id;
        }
        for (const auto& key : m_ambiguousMetaFiles) {
            m_files.erase(key);
        }
        m_coreMetaPrefetched = true;
        m_coreMetaPrefetchedAt = std::chrono::steady_clock::now();
    }
    if (outFetchedLive) *outFetchedLive = true;
    LOG("[GDrive] Prefetched %zu core metadata file ID(s) (%zu duplicate(s))",
        cachedCount, dupCount);
    return LookupStatus::Exists;
}

GoogleDriveProvider::LookupStatus GoogleDriveProvider::LookupAppFolder(uint32_t accountId,
                                                                        uint32_t appId,
                                                                        std::string* outId) {
    static constexpr auto kAccountPrefetchTTL = std::chrono::seconds(60);
    std::string key = "app_" + std::to_string(accountId) + "_" + std::to_string(appId);
    {
        std::lock_guard<std::recursive_mutex> lock(m_folderMtx);
        auto it = m_folders.find(key);
        if (it != m_folders.end()) {
            if (outId) *outId = it->second;
            return LookupStatus::Exists;
        }
        auto pit = m_accountPrefetchedAt.find(accountId);
        if (pit != m_accountPrefetchedAt.end() &&
            std::chrono::steady_clock::now() - pit->second < kAccountPrefetchTTL &&
            !m_ambiguousAppFolders.count(key)) {
            return LookupStatus::Missing;
        }
    }

    std::string accountFolder;
    auto accountStatus = LookupAccountFolder(accountId, &accountFolder);
    if (accountStatus != LookupStatus::Exists) return accountStatus;

    auto prefetchStatus = PrefetchAccountAppFolders(accountId, accountFolder);
    if (prefetchStatus == LookupStatus::Missing) {
        // Stale disk-cached account folder was invalidated; re-resolve live once.
        accountStatus = LookupAccountFolder(accountId, &accountFolder);
        if (accountStatus != LookupStatus::Exists) return accountStatus;
        prefetchStatus = PrefetchAccountAppFolders(accountId, accountFolder);
    }
    if (prefetchStatus == LookupStatus::Error) return LookupStatus::Error;
    if (prefetchStatus == LookupStatus::Missing) return LookupStatus::Missing;

    bool needsDirectLookup = false;
    {
        std::lock_guard<std::recursive_mutex> lock(m_folderMtx);
        auto it = m_folders.find(key);
        if (it != m_folders.end()) {
            if (outId) *outId = it->second;
            return LookupStatus::Exists;
        }
        if (m_ambiguousAppFolders.count(key)) {
            needsDirectLookup = true;
        } else {
            return LookupStatus::Missing;
        }
    }

    if (!needsDirectLookup) return LookupStatus::Missing;

    std::string id;
    auto status = FindDriveFolderStatus(std::to_string(appId), accountFolder, &id);
    if (status == LookupStatus::Exists) {
        std::lock_guard<std::recursive_mutex> lock(m_folderMtx);
        m_folders[key] = id;
        m_ambiguousAppFolders.erase(key);
        if (outId) *outId = id;
    } else if (status == LookupStatus::Missing) {
        std::lock_guard<std::recursive_mutex> lock(m_folderMtx);
        m_ambiguousAppFolders.erase(key);
    }
    return status;
}

std::string GoogleDriveProvider::CreateDriveFolder(const std::string& name,
                                                    const std::string& parentId) {
    auto meta = Json::Object();
    meta.objVal["name"] = Json::String(name);
    meta.objVal["mimeType"] = Json::String("application/vnd.google-apps.folder");
    if (!parentId.empty()) {
        auto arr = Json::Array();
        arr.arrVal.push_back(Json::String(parentId));
        meta.objVal["parents"] = std::move(arr);
    }
    LOG("[GDrive] CreateFolder '%s' under parent=%s (T%zu)",
        name.c_str(), parentId.empty() ? "root" : parentId.c_str(),
        std::hash<std::thread::id>{}(std::this_thread::get_id()) % 10000);
    auto r = ApiRequest("POST", "/drive/v3/files?fields=id", Json::Stringify(meta));
    if (r.status < 200 || r.status >= 300) {
        LOG("[GDrive] CreateFolder '%s' failed: HTTP %d", name.c_str(), r.status);
        return {};
    }
    auto id = Json::Parse(r.body)["id"].str();
    LOG("[GDrive] CreateFolder '%s' -> %s (HTTP %d)", name.c_str(), id.c_str(), r.status);
    return id;
}

std::string GoogleDriveProvider::GetRootFolder() {
    {
        std::lock_guard<std::recursive_mutex> lock(m_folderMtx);
        auto it = m_folders.find("root");
        if (it != m_folders.end()) return it->second;
    }
    std::string id;
    auto st = LookupRootFolder(&id);
    if (st == LookupStatus::Exists) {
        if (!id.empty()) {
            std::lock_guard<std::recursive_mutex> lock(m_folderMtx);
            m_folders["root"] = id;
        }
        return id;
    }
    // Never create a duplicate folder when the lookup failed due to API/network error.
    if (st != LookupStatus::Missing) return {};

    // Serialize folder creation to prevent duplicate folders from concurrent workers
    std::lock_guard<std::recursive_mutex> createLock(m_folderCreateMtx);
    {
        std::lock_guard<std::recursive_mutex> lock(m_folderMtx);
        auto it = m_folders.find("root");
        if (it != m_folders.end()) return it->second;
    }
    id = CreateDriveFolder("CloudRedirect", "");
    if (!id.empty()) {
        std::lock_guard<std::recursive_mutex> lock(m_folderMtx);
        m_folders["root"] = id;
        SavePersistentFolderCacheLocked();
    }
    return id;
}

std::string GoogleDriveProvider::GetAccountFolder(uint32_t accountId) {
    std::string key = "acct_" + std::to_string(accountId);
    {
        std::lock_guard<std::recursive_mutex> lock(m_folderMtx);
        auto it = m_folders.find(key);
        if (it != m_folders.end()) return it->second;
    }
    std::string id;
    auto st = LookupAccountFolder(accountId, &id);
    if (st == LookupStatus::Exists) {
        if (!id.empty()) {
            std::lock_guard<std::recursive_mutex> lock(m_folderMtx);
            m_folders[key] = id;
        }
        return id;
    }
    if (st != LookupStatus::Missing) return {};

    // Serialize folder creation to prevent duplicate folders from concurrent workers
    std::lock_guard<std::recursive_mutex> createLock(m_folderCreateMtx);
    {
        std::lock_guard<std::recursive_mutex> lock(m_folderMtx);
        auto it = m_folders.find(key);
        if (it != m_folders.end()) return it->second;
    }
    auto root = GetRootFolder();
    if (root.empty()) return {};
    std::string name = std::to_string(accountId);
    id = CreateDriveFolder(name, root);
    if (!id.empty()) {
        std::lock_guard<std::recursive_mutex> lock(m_folderMtx);
        m_folders[key] = id;
        m_missingFolders.erase(key);
        m_ambiguousAppFolders.erase(key);
        m_newlyCreatedFolders[id] = std::chrono::steady_clock::now();
        SavePersistentFolderCacheLocked();
    }
    return id;
}

std::string GoogleDriveProvider::GetAppFolder(uint32_t accountId, uint32_t appId) {
    std::string key = "app_" + std::to_string(accountId) + "_" + std::to_string(appId);
    {
        std::lock_guard<std::recursive_mutex> lock(m_folderMtx);
        auto it = m_folders.find(key);
        if (it != m_folders.end()) return it->second;
    }
    std::string id;
    auto st = LookupAppFolder(accountId, appId, &id);
    if (st == LookupStatus::Exists) {
        if (!id.empty()) {
            std::lock_guard<std::recursive_mutex> lock(m_folderMtx);
            m_folders[key] = id;
        }
        return id;
    }
    if (st != LookupStatus::Missing) return {};

    // Serialize folder creation to prevent duplicate folders from concurrent workers
    std::lock_guard<std::recursive_mutex> createLock(m_folderCreateMtx);
    {
        std::lock_guard<std::recursive_mutex> lock(m_folderMtx);
        auto it = m_folders.find(key);
        if (it != m_folders.end()) return it->second;
    }
    auto acctFolder = GetAccountFolder(accountId);
    if (acctFolder.empty()) return {};
    std::string name = std::to_string(appId);
    id = CreateDriveFolder(name, acctFolder);
    if (!id.empty()) {
        std::lock_guard<std::recursive_mutex> lock(m_folderMtx);
        m_folders[key] = id;
        m_missingFolders.erase(key);
        m_ambiguousAppFolders.erase(key);
        m_newlyCreatedFolders[id] = std::chrono::steady_clock::now();
    }
    return id;
}

GoogleDriveProvider::LookupStatus GoogleDriveProvider::ResolveSubfolders(
    const std::string& parentId, const std::string& relDir, std::string* outId, bool create,
    bool* outCreatedAny) {
    if (outCreatedAny) *outCreatedAny = false;
    if (relDir.empty()) {
        if (outId) *outId = parentId;
        return LookupStatus::Exists;
    }

    // Hold the creation mutex only during CreateDriveFolder; FindDriveFolderStatus
    // (network I/O) runs unlocked so threads can resolve existing folders concurrently.
    std::unique_lock<std::recursive_mutex> createLock(m_folderCreateMtx, std::defer_lock);

    std::string current = parentId;
    size_t start = 0;
    while (start < relDir.size()) {
        size_t slash = relDir.find('/', start);
        std::string seg = (slash != std::string::npos) ?
            relDir.substr(start, slash - start) : relDir.substr(start);
        if (!seg.empty()) {
            std::string cacheKey = BuildChildCacheKey(current, seg);

            static constexpr auto kSubfolderMissingTTL = std::chrono::seconds(60);
            static constexpr auto kNewlyCreatedTTL = std::chrono::seconds(60);
            bool parentNewlyCreated = false;
            {
                std::lock_guard<std::recursive_mutex> lock(m_folderMtx);
                auto it = m_folders.find(cacheKey);
                if (it != m_folders.end()) {
                    current = it->second;
                    start = (slash != std::string::npos) ? slash + 1 : relDir.size();
                    continue;
                }
                auto nc = m_newlyCreatedFolders.find(current);
                if (nc != m_newlyCreatedFolders.end()) {
                    if (std::chrono::steady_clock::now() - nc->second < kNewlyCreatedTTL) {
                        parentNewlyCreated = true;
                    } else {
                        m_newlyCreatedFolders.erase(nc);
                    }
                }
                if (!create) {
                    if (parentNewlyCreated) {
                        return LookupStatus::Missing;
                    }
                    auto neg = m_missingFolders.find(cacheKey);
                    if (neg != m_missingFolders.end()) {
                        if (std::chrono::steady_clock::now() - neg->second < kSubfolderMissingTTL)
                            return LookupStatus::Missing;
                        m_missingFolders.erase(neg);
                    }
                }
            }

            std::string id;
            // If we just created `current` in this session, no remote child folder
            // can exist yet unless a sibling worker created it (checked under
            // createLock below). Skip the 100-unit files.list search.
            LookupStatus lookupStatus = parentNewlyCreated
                ? LookupStatus::Missing
                : FindDriveFolderStatus(seg, current, &id);
            if (lookupStatus == LookupStatus::Error) {
                // Propagate API/network errors instead of pretending the folder is
                // missing or creating a duplicate folder after HTTP 403/5xx.
                return LookupStatus::Error;
            }
            if (lookupStatus == LookupStatus::Missing) {
                if (!create) {
                    std::lock_guard<std::recursive_mutex> lock(m_folderMtx);
                    m_missingFolders[cacheKey] = std::chrono::steady_clock::now();
                    return LookupStatus::Missing;
                }
                if (!createLock.owns_lock()) createLock.lock();
                // Re-check cache after acquiring the creation lock.
                {
                    std::lock_guard<std::recursive_mutex> lock(m_folderMtx);
                    auto it = m_folders.find(cacheKey);
                    if (it != m_folders.end()) {
                        current = it->second;
                        start = (slash != std::string::npos) ? slash + 1 : relDir.size();
                        continue;
                    }
                }
                id = CreateDriveFolder(seg, current);
                if (!id.empty()) {
                    if (outCreatedAny) *outCreatedAny = true;
                    std::lock_guard<std::recursive_mutex> lock(m_folderMtx);
                    m_newlyCreatedFolders[id] = std::chrono::steady_clock::now();
                }
            }
            if (id.empty()) return LookupStatus::Error;

            {
                std::lock_guard<std::recursive_mutex> lock(m_folderMtx);
                m_folders[cacheKey] = id;
                m_missingFolders.erase(cacheKey);
                current = id;
            }
        }
        start = (slash != std::string::npos) ? slash + 1 : relDir.size();
    }
    if (outId) *outId = current;
    return LookupStatus::Exists;
}

std::vector<GoogleDriveProvider::DriveFileInfo>
GoogleDriveProvider::ListFolder(const std::string& folderId, bool* ok) {
    std::vector<DriveFileInfo> result;
    if (ok) *ok = false;

    std::string q = "'" + EscapeQuery(folderId) + "' in parents and trashed=false";
    std::string baseUrl = "/drive/v3/files?q=" + UrlEncode(q) +
        "&fields=nextPageToken,files(id,name,mimeType,modifiedTime,size)&pageSize=1000";
    std::string pageToken;
    bool firstPage = true;

    do {
        std::string url = baseUrl;
        if (!pageToken.empty())
            url += "&pageToken=" + UrlEncode(pageToken);

        auto r = ApiGet(url);
        if (r.status == 404) {
            InvalidateFolderById(folderId);
            // First-page 404 = empty listing. Mid-pagination 404 means the
            // folder vanished between pages; partial result is unsafe to
            // mark complete, so report failure.
            if (firstPage) {
                if (ok) *ok = true;
            } else {
                LOG("[GDrive] ListFolder %s: mid-pagination 404; folder removed "
                    "between pages, reporting listing failure", folderId.c_str());
                // *ok remains false
            }
            return result;
        }
        if (r.status != 200) return result;
        firstPage = false;

        auto j = Json::Parse(r.body);
        auto& files = j["files"];
        for (size_t i = 0; i < files.size(); ++i) {
            DriveFileInfo df;
            df.id = files[i]["id"].str();
            df.name = files[i]["name"].str();
            df.modifiedTime = Iso8601ToUnix(files[i]["modifiedTime"].str());
            auto sizeStr = files[i]["size"].str();
            df.size = sizeStr.empty() ? 0 : strtoll(sizeStr.c_str(), nullptr, 10);
            df.isFolder = files[i]["mimeType"].str() == "application/vnd.google-apps.folder";
            result.push_back(std::move(df));
        }

        pageToken = j["nextPageToken"].str();
    } while (!pageToken.empty());

    std::unordered_map<std::string, size_t> fileCounts;
    std::unordered_map<std::string, size_t> folderCounts;
    fileCounts.reserve(result.size());
    folderCounts.reserve(result.size());
    for (const auto& item : result) {
        if (item.isFolder) ++folderCounts[item.name];
        else ++fileCounts[item.name];
    }
    {
        std::lock_guard<std::recursive_mutex> lock(m_folderMtx);
        InvalidateFilesInFolder(folderId);
        for (const auto& item : result) {
            if (item.isFolder) {
                if (folderCounts[item.name] != 1) continue;
                auto key = BuildChildCacheKey(folderId, item.name);
                if (!key.empty()) m_folders[key] = item.id;
            } else {
                if (fileCounts[item.name] != 1) continue;
                auto key = BuildChildCacheKey(folderId, item.name);
                if (!key.empty()) m_files[key] = item.id;
            }
        }
    }

    if (ok) *ok = true;
    return result;
}

static constexpr int MAX_RECURSION_DEPTH = 32;

bool GoogleDriveProvider::ListRecursive(const std::string& folderId, const std::string& prefix,
                                          std::vector<RemoteFile>& out,
                                          bool* outComplete, int depth) {
    if (depth >= MAX_RECURSION_DEPTH) {
        LOG("[GDrive] ListRecursive: max depth %d reached at %s, stopping",
            MAX_RECURSION_DEPTH, prefix.c_str());
        // Cap reached: not an error, but mark incomplete so destructive
        // prunes are suppressed.
        if (outComplete) *outComplete = false;
        return true;
    }
    bool ok = false;
    auto items = ListFolder(folderId, &ok);
    if (!ok) return false;
    for (auto& item : items) {
        std::string path = prefix.empty() ? item.name : prefix + "/" + item.name;
        if (item.isFolder) {
            if (!ListRecursive(item.id, path, out, outComplete, depth + 1)) return false;
        } else {
            out.push_back({item.id, path, item.modifiedTime, item.size});
        }
    }
    return true;
}

ICloudProvider::DownloadStatus
GoogleDriveProvider::DownloadFileByIdStatus(const std::string& fileId,
                                              std::vector<uint8_t>& outData) {
    auto r = ApiGet("/drive/v3/files/" + fileId + "?alt=media");
    if (r.status == 200) {
        outData.assign(r.body.begin(), r.body.end());
        return DownloadStatus::Ok;
    }
    if (r.status == 404) {
        return DownloadStatus::Missing;
    }
    auto desc = DescribeError(r.status, r.body);
    LOG("[GDrive] DownloadFileById: HTTP %d%s%s",
        r.status, desc.empty() ? "" : ", ", desc.c_str());
    return DownloadStatus::Error;
}

std::optional<std::vector<uint8_t>>
GoogleDriveProvider::DownloadFileById(const std::string& fileId) {
    std::vector<uint8_t> data;
    if (DownloadFileByIdStatus(fileId, data) != DownloadStatus::Ok) {
        return std::nullopt;
    }
    return data;
}

std::vector<ICloudProvider::SearchHit>
GoogleDriveProvider::SearchByName(const std::string& filename, bool* outSupported) {
    if (outSupported) *outSupported = true;
    std::vector<SearchHit> hits;

    // Per-folder-id name resolution with a tiny local cache (account/app
    // folders repeat across hits). Returns "" on failure.
    std::unordered_map<std::string, std::pair<std::string, std::string>> folderInfo; // id -> {name, parentId}
    auto getFolder = [&](const std::string& id) -> std::pair<std::string, std::string> {
        auto it = folderInfo.find(id);
        if (it != folderInfo.end()) return it->second;
        auto r = ApiGet("/drive/v3/files/" + id + "?fields=name,parents");
        std::pair<std::string, std::string> info;
        if (r.status == 200) {
            auto j = Json::Parse(r.body);
            info.first = j["name"].str();
            auto& parents = j["parents"];
            if (parents.size() > 0) info.second = parents[(size_t)0].str();
        }
        folderInfo[id] = info;
        return info;
    };

    // Global search for the exact filename.
    std::string q = "name='" + EscapeQuery(filename) + "'"
                    " and mimeType!='application/vnd.google-apps.folder'"
                    " and trashed=false";
    std::string baseUrl = "/drive/v3/files?q=" + UrlEncode(q) +
        "&fields=nextPageToken,files(id,name,parents)&pageSize=1000";
    std::string pageToken;

    do {
        std::string url = baseUrl;
        if (!pageToken.empty()) url += "&pageToken=" + UrlEncode(pageToken);

        auto r = ApiGet(url);
        if (r.status != 200) {
            LOG("[GDrive] SearchByName('%s'): HTTP %d", filename.c_str(), r.status);
            if (hits.empty() && outSupported) *outSupported = (r.status == 404);
            return hits;
        }

        auto j = Json::Parse(r.body);
        auto& files = j["files"];
        for (size_t i = 0; i < files.size(); ++i) {
            std::string fileId = files[i]["id"].str();
            auto& parents = files[i]["parents"];
            if (parents.size() == 0) continue;

            // parent = appId folder, grandparent = accountId folder.
            std::string appFolderId = parents[(size_t)0].str();
            auto appInfo = getFolder(appFolderId);          // {appId, accountFolderId}
            if (appInfo.first.empty() || appInfo.second.empty()) continue;
            auto acctInfo = getFolder(appInfo.second);      // {accountId, rootFolderId}
            if (acctInfo.first.empty()) continue;

            // Only accept numeric account/app folder names (our layout).
            bool ok = !appInfo.first.empty() && !acctInfo.first.empty();
            for (char c : appInfo.first)  if (c < '0' || c > '9') { ok = false; break; }
            for (char c : acctInfo.first) if (c < '0' || c > '9') { ok = false; break; }
            if (!ok) continue;

            auto content = DownloadFileById(fileId);
            if (!content || content->empty()) continue;

            SearchHit hit;
            hit.path = acctInfo.first + "/" + appInfo.first + "/" + filename;
            hit.content = std::move(*content);
            hits.push_back(std::move(hit));
        }

        pageToken = j["nextPageToken"].str();
    } while (!pageToken.empty());

    LOG("[GDrive] SearchByName('%s'): %zu match(es)", filename.c_str(), hits.size());
    return hits;
}

static std::string BuildDriveVersionToken(const std::string& id, const Json::Value& meta) {
    if (id.empty()) return {};
    std::string ver = meta.has("version") ? meta["version"].str() : "";
    std::string mtime = meta.has("modifiedTime") ? meta["modifiedTime"].str() : "";
    std::string md5 = meta.has("md5Checksum") ? meta["md5Checksum"].str() : "";
    std::string sz = meta.has("size") ? meta["size"].str() : "";
    if (ver.empty() && mtime.empty() && md5.empty()) return {};
    return id + ":" + ver + ":" + mtime + ":" + md5 + ":" + sz;
}

GoogleDriveProvider::LookupStatus GoogleDriveProvider::FetchFileMetaVersion(
    const std::string& fileId, std::string& outVersion, bool& outTrashed) {
    outVersion.clear();
    outTrashed = false;
    if (fileId.empty()) return LookupStatus::Missing;

    // Lightweight metadata-only GET (5 Drive API quota units vs 100 for files.list
    // and 200 for alt=media downloads).
    auto r = ApiGet("/drive/v3/files/" + fileId +
                    "?fields=id,trashed,version,modifiedTime,md5Checksum,size");
    if (r.status == 404) return LookupStatus::Missing;
    if (r.status != 200) return LookupStatus::Error;

    auto j = Json::Parse(r.body);
    if (j.type != Json::Type::Object) return LookupStatus::Error;
    if (j.has("trashed") && j["trashed"].type == Json::Type::Bool && j["trashed"].boolVal) {
        outTrashed = true;
        return LookupStatus::Missing;
    }
    std::string id = j.has("id") ? j["id"].str() : fileId;
    outVersion = BuildDriveVersionToken(id, j);
    return LookupStatus::Exists;
}

GoogleDriveProvider::LookupStatus GoogleDriveProvider::FindFileInFolderStatus(
    const std::string& name, const std::string& folderId,
    std::string* outId, std::string* outVersion) {
    std::string q = "name='" + EscapeQuery(name) + "'"
                    " and '" + EscapeQuery(folderId) + "' in parents"
                    " and mimeType!='application/vnd.google-apps.folder'"
                    " and trashed=false";
    auto r = ApiGet("/drive/v3/files?q=" + UrlEncode(q) +
                    "&fields=files(id,createdTime,size,modifiedTime,version,md5Checksum)&orderBy=modifiedTime desc&pageSize=10");
    if (r.status == 404) {
        InvalidateFolderById(folderId);
        return LookupStatus::Missing;
    }
    if (r.status != 200) return LookupStatus::Error;
    auto j = Json::Parse(r.body);
    auto& files = j["files"];
    if (files.size() == 0) {
        InvalidateFileChild(folderId, name);
        return LookupStatus::Missing;
    }
    // Keep the most recently modified file (newest data wins in cross-PC races)
    std::string keepId = files[(size_t)0]["id"].str();
    if (outVersion) *outVersion = BuildDriveVersionToken(keepId, files[(size_t)0]);
    if (files.size() > 1) {
        LOG("[GDrive] Duplicate file '%s' in folder %s (%zu copies); keeping newest id=%s, deleting rest",
            name.c_str(), folderId.c_str(), files.size(), keepId.c_str());
        for (size_t i = 1; i < files.size(); ++i) {
            std::string dupId = files[i]["id"].str();
            if (!DeleteById(dupId)) {
                LOG("[GDrive] WARNING: failed to delete duplicate file %s", dupId.c_str());
            }
        }
    }
    CacheFileChild(folderId, name, keepId);
    if (outId) *outId = keepId;
    return LookupStatus::Exists;
}

GoogleDriveProvider::DuplicateFileIdsResult GoogleDriveProvider::FindDuplicateFileIdsInFolder(
    const std::string& name, const std::string& folderId) {
    DuplicateFileIdsResult result;

    std::string q = "name='" + EscapeQuery(name) + "'"
                    " and '" + EscapeQuery(folderId) + "' in parents"
                    " and mimeType!='application/vnd.google-apps.folder'"
                    " and trashed=false";
    auto r = ApiGet("/drive/v3/files?q=" + UrlEncode(q) +
                    "&fields=files(id,modifiedTime)&orderBy=modifiedTime desc&pageSize=100");
    if (r.status == 404) {
        InvalidateFolderById(folderId);
        result.ok = true;
        return result;
    }
    if (r.status != 200) return result;

    auto j = Json::Parse(r.body);
    auto& files = j["files"];
    result.ids.reserve(files.size());
    for (size_t i = 0; i < files.size(); ++i) {
        result.ids.push_back(files[i]["id"].str());
    }
    result.ok = true;
    return result;
}

std::string GoogleDriveProvider::FindFileInFolder(const std::string& name,
                                                   const std::string& folderId) {
    std::string id;
    return FindFileInFolderStatus(name, folderId, &id) == LookupStatus::Exists ? id : std::string();
}

GoogleDriveProvider::UploadStatus GoogleDriveProvider::UploadOrUpdate(
    const std::string& name, const std::string& folderId,
    const uint8_t* data, size_t len, int64_t timestamp,
    const std::string& existingId) {
    auto token = GetAccessToken();
    if (token.empty()) return UploadStatus::Error;

    // metadata JSON
    auto meta = Json::Object();
    meta.objVal["name"] = Json::String(name);
    if (timestamp > 0)
        meta.objVal["modifiedTime"] = Json::String(UnixToIso8601(timestamp));
    if (existingId.empty()) {
        auto arr = Json::Array();
        arr.arrVal.push_back(Json::String(folderId));
        meta.objVal["parents"] = std::move(arr);
    }
    std::string metaJson = Json::Stringify(meta);

    // Google Drive API limits simple/multipart upload to 5 MB.
    // Use resumable upload for larger files.
    static constexpr size_t kResumableThreshold = 5 * 1024 * 1024;
    if (len > kResumableThreshold) {
        auto status = ResumableUpload(name, folderId, data, len, metaJson, existingId);
        if (status != UploadStatus::Error) return status;
        // Resumable failed; don't fall through to multipart since it will
        // also fail for files over 5 MB.
        return UploadStatus::Error;
    }

    // multipart body with random boundary (files <= 5 MB)
    char randHex[33];
    {
        uint8_t randBytes[16];
#ifdef _WIN32
        BCryptGenRandom(NULL, randBytes, 16, BCRYPT_USE_SYSTEM_PREFERRED_RNG);
#else
        std::ifstream urandom("/dev/urandom", std::ios::binary);
        if (urandom) {
            urandom.read(reinterpret_cast<char*>(randBytes), 16);
        } else {
            auto seed = std::chrono::steady_clock::now().time_since_epoch().count();
            std::mt19937 rng(static_cast<unsigned>(seed ^ reinterpret_cast<uintptr_t>(&meta)));
            for (int i = 0; i < 16; i++)
                randBytes[i] = (uint8_t)(rng() & 0xFF);
        }
#endif
        for (int i = 0; i < 16; i++)
            snprintf(randHex + i * 2, 3, "%02x", randBytes[i]);
    }
    std::string boundary = std::string("cr_") + randHex;
    std::string body;
    body.reserve(metaJson.size() + len + 256);
    body += "--"; body += boundary; body += "\r\n";
    body += "Content-Type: application/json; charset=UTF-8\r\n\r\n";
    body += metaJson;
    body += "\r\n--"; body += boundary; body += "\r\n";
    body += "Content-Type: application/octet-stream\r\n\r\n";
    body.append((const char*)data, len);
    body += "\r\n--"; body += boundary; body += "--\r\n";

    std::string path;
    const char* method;
    if (existingId.empty()) {
        path = "/upload/drive/v3/files?uploadType=multipart&fields=id";
        method = "POST";
    } else {
        path = "/upload/drive/v3/files/" + existingId + "?uploadType=multipart&fields=id";
        method = "PATCH";
    }

    std::vector<std::string> uploadHdrs = {
        "Authorization: Bearer " + token,
        std::string("Content-Type: multipart/related; boundary=") + boundary};

    HttpResp r;
    for (int attempt = 0; attempt < 5; ++attempt) {
        if (IsProviderShuttingDown()) return UploadStatus::Error;
        if (attempt > 0) {
            int delayMs = ComputeBackoffMs(attempt, &r);
            if (delayMs > 0) {
                LOG("[GDrive] Upload backoff attempt %d, waiting %dms", attempt + 1, delayMs);
                if (!SleepBackoffMs(delayMs)) return UploadStatus::Error;
            }
            if (IsProviderShuttingDown()) return UploadStatus::Error;
            token = GetAccessToken();
            if (token.empty()) return UploadStatus::Error;
            uploadHdrs[0] = "Authorization: Bearer " + token;
        }
        ThrottleApiCall();
        if (IsProviderShuttingDown()) return UploadStatus::Error;
        r = Request(method, "www.googleapis.com", path, body, uploadHdrs);
        if (r.tlsFailure) {
            LOG("[GDrive] Upload TLS failure for '%s', not retrying", name.c_str());
            return UploadStatus::Error;
        }
        if (r.status >= 200 && r.status < 300) {
            RecordApiSuccess();
            break;
        }
        bool rateLimited = IsRateLimited(r.status, r.body);
        bool transient = IsTransientError(r.status, r.body);
        if (!rateLimited && !transient) break;
        if (rateLimited) RecordRateLimit(r);
        auto desc = DescribeError(r.status, r.body);
        LOG("[GDrive] Upload %s (attempt %d, HTTP %d%s%s)",
            rateLimited ? "rate limited" : "transient error", attempt + 1, r.status,
            desc.empty() ? "" : ", ", desc.c_str());
    }

    if (r.status == 404 && !existingId.empty()) {
        InvalidateFileChild(folderId, name);
        return UploadStatus::MissingTarget;
    }
    if (r.status < 200 || r.status >= 300) {
        auto desc = DescribeError(r.status, r.body);
        LOG("[GDrive] Upload '%s' failed: HTTP %d%s%s", name.c_str(), r.status,
            desc.empty() ? "" : ", ", desc.c_str());
        return UploadStatus::Error;
    }
    auto uploadedId = Json::Parse(r.body)["id"].str();
    if (!uploadedId.empty()) {
        CacheFileChild(folderId, name, uploadedId);
    } else if (!existingId.empty()) {
        CacheFileChild(folderId, name, existingId);
    }
    return UploadStatus::Success;
}

GoogleDriveProvider::UploadStatus GoogleDriveProvider::ResumableUpload(
    const std::string& name, const std::string& folderId,
    const uint8_t* data, size_t len, const std::string& metaJson,
    const std::string& existingId) {
    // Step 1: Initiate resumable upload session.
    // POST (create) or PATCH (update) with metadata → server returns session URI
    // in the Location header.
    auto token = GetAccessToken();
    if (token.empty()) return UploadStatus::Error;

    std::string initPath;
    const char* method;
    if (existingId.empty()) {
        initPath = "/upload/drive/v3/files?uploadType=resumable&fields=id";
        method = "POST";
    } else {
        initPath = "/upload/drive/v3/files/" + existingId + "?uploadType=resumable&fields=id";
        method = "PATCH";
    }

    std::vector<std::string> initHdrs = {
        "Authorization: Bearer " + token,
        "Content-Type: application/json; charset=UTF-8",
        "X-Upload-Content-Type: application/octet-stream",
        "X-Upload-Content-Length: " + std::to_string(len)
    };

    HttpResp initResp;
    for (int attempt = 0; attempt < 5; ++attempt) {
        if (IsProviderShuttingDown()) return UploadStatus::Error;
        if (attempt > 0) {
            int delayMs = ComputeBackoffMs(attempt, &initResp);
            if (delayMs > 0) {
                LOG("[GDrive] Resumable init backoff attempt %d, waiting %dms",
                    attempt + 1, delayMs);
                if (!SleepBackoffMs(delayMs)) return UploadStatus::Error;
            }
            if (IsProviderShuttingDown()) return UploadStatus::Error;
            token = GetAccessToken();
            if (token.empty()) return UploadStatus::Error;
            initHdrs[0] = "Authorization: Bearer " + token;
        }
        ThrottleApiCall();
        if (IsProviderShuttingDown()) return UploadStatus::Error;
        initResp = Request(method, "www.googleapis.com", initPath, metaJson, initHdrs);
        if (initResp.tlsFailure) {
            LOG("[GDrive] Resumable init TLS failure for '%s', not retrying", name.c_str());
            return UploadStatus::Error;
        }
        if (initResp.status >= 200 && initResp.status < 300) {
            RecordApiSuccess();
            break;
        }
        bool rateLimited = IsRateLimited(initResp.status, initResp.body);
        bool transient = IsTransientError(initResp.status, initResp.body);
        if (!rateLimited && !transient) break;
        if (rateLimited) RecordRateLimit(initResp);
        auto desc = DescribeError(initResp.status, initResp.body);
        LOG("[GDrive] Resumable init %s (attempt %d, HTTP %d%s%s)",
            rateLimited ? "rate limited" : "transient error", attempt + 1, initResp.status,
            desc.empty() ? "" : ", ", desc.c_str());
    }

    if (initResp.status == 404 && !existingId.empty()) {
        InvalidateFileChild(folderId, name);
        return UploadStatus::MissingTarget;
    }
    if (initResp.status < 200 || initResp.status >= 300) {
        auto desc = DescribeError(initResp.status, initResp.body);
        LOG("[GDrive] Resumable init '%s' failed: HTTP %d%s%s", name.c_str(), initResp.status,
            desc.empty() ? "" : ", ", desc.c_str());
        return UploadStatus::Error;
    }

    std::string sessionUrl = initResp.location;
    if (sessionUrl.empty() || sessionUrl.find("https://") != 0) {
        LOG("[GDrive] Resumable init '%s': missing or invalid Location header", name.c_str());
        return UploadStatus::Error;
    }

    // Step 2: Upload data in a single PUT to the session URI.
    // Google streams data as it arrives, so the response comes quickly after
    // the final byte is received (no multipart parsing delay).
    std::string dataBody((const char*)data, len);
    std::vector<std::string> dataHdrs = {
        "Content-Length: " + std::to_string(len),
        "Content-Type: application/octet-stream"
    };

    HttpResp dataResp;
    for (int attempt = 0; attempt < 5; ++attempt) {
        if (IsProviderShuttingDown()) return UploadStatus::Error;
        if (attempt > 0) {
            int delayMs = ComputeBackoffMs(attempt, &dataResp);
            if (delayMs > 0 && !SleepBackoffMs(delayMs)) return UploadStatus::Error;
        }
        ThrottleApiCall();
        if (IsProviderShuttingDown()) return UploadStatus::Error;
        dataResp = RequestUrl("PUT", sessionUrl, dataBody, dataHdrs);
        if (dataResp.tlsFailure) {
            LOG("[GDrive] Resumable upload TLS failure for '%s', not retrying", name.c_str());
            return UploadStatus::Error;
        }
        if (dataResp.status == 200 || dataResp.status == 201) {
            RecordApiSuccess();
            break;
        }
        bool rateLimited = IsRateLimited(dataResp.status, dataResp.body);
        bool transient = IsTransientError(dataResp.status, dataResp.body);
        if (!rateLimited && !transient) break;
        if (rateLimited) RecordRateLimit(dataResp);
        auto desc = DescribeError(dataResp.status, dataResp.body);
        LOG("[GDrive] Resumable upload '%s' retry %d (HTTP %d%s%s)",
            name.c_str(), attempt + 1, dataResp.status,
            desc.empty() ? "" : ", ", desc.c_str());
    }

    if (dataResp.status == 404 && !existingId.empty()) {
        InvalidateFileChild(folderId, name);
        return UploadStatus::MissingTarget;
    }
    if (dataResp.status < 200 || dataResp.status >= 300) {
        auto desc = DescribeError(dataResp.status, dataResp.body);
        LOG("[GDrive] Resumable upload '%s' failed: HTTP %d%s%s", name.c_str(), dataResp.status,
            desc.empty() ? "" : ", ", desc.c_str());
        return UploadStatus::Error;
    }

    auto uploadedId = Json::Parse(dataResp.body)["id"].str();
    if (!uploadedId.empty()) {
        CacheFileChild(folderId, name, uploadedId);
    } else if (!existingId.empty()) {
        CacheFileChild(folderId, name, existingId);
    }
    return UploadStatus::Success;
}

bool GoogleDriveProvider::MoveFileToFolder(const std::string& fileId,
                                            const std::string& oldParentId,
                                            const std::string& newParentId) {
    std::string path = "/drive/v3/files/" + fileId +
        "?addParents=" + UrlEncode(newParentId) +
        "&removeParents=" + UrlEncode(oldParentId) +
        "&fields=id";
    auto r = ApiRequest("PATCH", path, "", "application/json");
    return r.status >= 200 && r.status < 300;
}

bool GoogleDriveProvider::RenameDriveItem(const std::string& itemId, const std::string& newName) {
    auto obj = Json::Object();
    obj.objVal["name"] = Json::String(newName);
    std::string body = Json::Stringify(obj);
    auto r = ApiRequest("PATCH", "/drive/v3/files/" + itemId + "?fields=id",
                        body, "application/json");
    return r.status >= 200 && r.status < 300;
}

void GoogleDriveProvider::MergeDuplicateFolder(const std::string& keepId,
                                                const std::string& dupId,
                                                const std::string& folderName,
                                                const std::string& parentId) {
    // Move all children from the duplicate folder into the kept folder,
    // then rename the (now-empty) dup so it won't match future queries.
    // Never delete folders — a partial move must not lose files.
    bool listOk = false;
    auto children = ListFolder(dupId, &listOk);
    if (!listOk) {
        LOG("[GDrive] MergeDuplicateFolder: failed to list dup folder %s; skipping merge",
            dupId.c_str());
        return;
    }

    int moved = 0;
    for (const auto& child : children) {
        if (MoveFileToFolder(child.id, dupId, keepId)) {
            ++moved;
        } else {
            LOG("[GDrive] MergeDuplicateFolder: failed to move %s (%s) from %s to %s",
                child.name.c_str(), child.id.c_str(), dupId.c_str(), keepId.c_str());
        }
    }

    // Rename the empty dup to prevent future folder-name queries from matching it.
    char dateBuf[32];
    time_t now = time(nullptr);
    struct tm tm;
#ifdef _WIN32
    gmtime_s(&tm, &now);
#else
    gmtime_r(&now, &tm);
#endif
    strftime(dateBuf, sizeof(dateBuf), "%Y%m%d%H%M%S", &tm);
    std::string newName = folderName + "_dup_" + dateBuf;
    if (!RenameDriveItem(dupId, newName)) {
        LOG("[GDrive] MergeDuplicateFolder: rename of %s failed; folder may re-match on next lookup",
            dupId.c_str());
    }

    InvalidateFolderChild(parentId, folderName);
    LOG("[GDrive] MergeDuplicateFolder: merged %d/%zu children from %s into %s",
        moved, children.size(), dupId.c_str(), keepId.c_str());
}

bool GoogleDriveProvider::DeleteById(const std::string& fileId) {
    auto r = ApiRequest("DELETE", "/drive/v3/files/" + fileId, "", "");
    if (r.status < 200 || r.status >= 300) {
        auto desc = DescribeError(r.status, r.body);
        LOG("[GDrive] DeleteById %s: HTTP %d%s%s",
            fileId.c_str(), r.status, desc.empty() ? "" : ", ", desc.c_str());
    }
    return r.status >= 200 && r.status < 300;
}

GoogleDriveProvider::LookupStatus GoogleDriveProvider::ResolvePath(uint32_t accountId, uint32_t appId,
                                                                    const std::string& filename,
                                                                    std::string& outParentId,
                                                                    std::string& outLeafName,
                                                                    bool create,
                                                                    bool* outCreatedParent) {
    if (outCreatedParent) *outCreatedParent = false;
    std::string appFolder;
    LookupStatus appStatus = LookupStatus::Error;
    if (create) {
        appFolder = GetAppFolder(accountId, appId);
        appStatus = appFolder.empty() ? LookupStatus::Error : LookupStatus::Exists;
    } else {
        appStatus = LookupAppFolder(accountId, appId, &appFolder);
    }
    if (appStatus != LookupStatus::Exists) return appStatus;

    size_t lastSlash = filename.rfind('/');
    std::string dirPart = (lastSlash != std::string::npos) ? filename.substr(0, lastSlash) : "";
    outLeafName = (lastSlash != std::string::npos) ? filename.substr(lastSlash + 1) : filename;
    if (dirPart.empty()) {
        outParentId = appFolder;
        return LookupStatus::Exists;
    }
    return ResolveSubfolders(appFolder, dirPart, &outParentId, create, outCreatedParent);
}

bool GoogleDriveProvider::DoDriveDelete(uint32_t accountId, uint32_t appId,
                                          const std::string& filename) {
    if (GetAccessToken().empty()) return false;

    std::string parentId, leafName;
    auto status = ResolvePath(accountId, appId, filename, parentId, leafName, /*create=*/false);
    if (status == LookupStatus::Missing) {
        LOG("[GDrive] %s not on Drive, nothing to delete", filename.c_str());
        return true;
    }
    if (status != LookupStatus::Exists) return false;

    auto duplicateLookup = FindDuplicateFileIdsInFolder(leafName, parentId);
    if (!duplicateLookup.ok) return false;
    if (duplicateLookup.ids.empty()) {
        LOG("[GDrive] %s not on Drive, nothing to delete", filename.c_str());
        return true;
    }
    bool ok = true;
    for (const auto& fileId : duplicateLookup.ids) {
        if (!DeleteById(fileId)) ok = false;
    }
    if (ok) {
        InvalidateFileChild(parentId, leafName);
        LOG("[GDrive] Deleted %s for acct %u app %u", filename.c_str(), accountId, appId);
    }
    return ok;
}

bool GoogleDriveProvider::Upload(const std::string& path,
                                  const uint8_t* data, size_t len) {
    uint32_t accountId, appId;
    std::string relFilename;
    if (!ParsePath(path, accountId, appId, relFilename) || relFilename.empty()) {
        LOG("[GDriveProvider] Upload: bad path '%s'", path.c_str());
        return false;
    }

    std::string parentId, leafName;
    bool createdParent = false;
    if (ResolvePath(accountId, appId, relFilename, parentId, leafName,
                    /*create=*/true, &createdParent) != LookupStatus::Exists)
        return false;

    const bool isCasBlob = (relFilename.rfind("blobs/", 0) == 0);
    auto existingId = GetCachedFileId(leafName, parentId);
    UploadStatus uploadStatus = UploadStatus::Error;

    // Trust cached file ID directly; UploadOrUpdate returns MissingTarget on 404
    // (e.g., if another device deleted the file), triggering cache invalidation and retry.
    if (!existingId.empty()) {
        uploadStatus = UploadOrUpdate(leafName, parentId, data, len, 0, existingId);
        if (uploadStatus == UploadStatus::MissingTarget) {
            if (ResolvePath(accountId, appId, relFilename, parentId, leafName, /*create=*/true)
                != LookupStatus::Exists) {
                return false;
            }
            std::string foundId;
            auto lookupSt = FindFileInFolderStatus(leafName, parentId, &foundId);
            if (lookupSt == LookupStatus::Error) return false;
            existingId = (lookupSt == LookupStatus::Exists) ? foundId : std::string();
            uploadStatus = UploadOrUpdate(leafName, parentId, data, len, 0, existingId);
        }
    } else {
        // A newly created parent folder cannot already contain this file; skip the
        // 100-unit files.list lookup for brand-new CAS blob folders.
        if (!(isCasBlob && createdParent)) {
            std::string foundId;
            auto lookupSt = FindFileInFolderStatus(leafName, parentId, &foundId);
            if (lookupSt == LookupStatus::Error) {
                LOG("[GDriveProvider] Upload FAILED %s (file lookup error)", path.c_str());
                return false;
            }
            existingId = (lookupSt == LookupStatus::Exists) ? foundId : std::string();
        }
        uploadStatus = UploadOrUpdate(leafName, parentId, data, len, 0, existingId);
        // Post-create dedup check for mutable metadata files only (CAS blobs are
        // content-addressed and immutable, so an extra 100-unit search is pure waste).
        if (!isCasBlob && uploadStatus == UploadStatus::Success && existingId.empty()) {
            std::string verifiedId;
            FindFileInFolderStatus(leafName, parentId, &verifiedId);
        }
    }

    bool ok = uploadStatus == UploadStatus::Success;
    if (ok)
        LOG("[GDriveProvider] Uploaded %s (%zu bytes)", path.c_str(), len);
    else
        LOG("[GDriveProvider] Upload FAILED %s", path.c_str());
    return ok;
}

bool GoogleDriveProvider::UploadBatch(const std::vector<UploadItem>& items) {
    // Drive has no batch upload API. Parallel workers mirror native (10 max, MB-capped).
    if (items.empty()) return true;

    // Per-batch throughput telemetry: wall time + rate-limit hit delta.
    auto batchStart = std::chrono::steady_clock::now();
    uint64_t rlBefore = g_rateLimitHits.load(std::memory_order_relaxed);

    // Limit concurrent Drive uploads to 4 to avoid burst rate limits while
    // keeping home uplinks saturated.
    static constexpr size_t kMaxParallel = 4;
    // Lower than native's 64MB: Drive throttles per connection, so capping in-flight
    // bytes keeps each blob above the request receive timeout on a home uplink.
    // Runtime-configurable (config.json "upload_inflight_mb"); default 24 MB.
    const uint64_t kMaxBytesInFlight =
        g_uploadInFlightCapBytes.load(std::memory_order_relaxed);

    std::atomic<size_t> next{0};
    std::atomic<bool> failed{false};
    std::atomic<size_t> dedupSkips{0};        // CAS-existing blobs skipped in-worker
    std::mutex doneMtx;
    std::vector<std::string> uploadedPaths;   // for rollback, guarded by doneMtx

    // Worker: claim items by index until exhausted or a failure is seen.
    auto worker = [&]() {
        for (;;) {
            if (failed.load(std::memory_order_relaxed)) return;
            size_t i = next.fetch_add(1, std::memory_order_relaxed);
            if (i >= items.size()) return;
            const UploadItem& item = items[i];
            // An exception escaping a std::thread entry calls std::terminate, so catch
            // here (bad_alloc is likelier with up to 10 buffers in flight).
            bool ok = false;
            try {
                // Single-pass CAS dedup + upload: resolves/creates parent folder once and
                // checks existence at most once (zero extra files.list on new CAS folders).
                uint32_t accountId = 0, appId = 0;
                std::string relFilename;
                if (!ParsePath(item.path, accountId, appId, relFilename) || relFilename.empty()) {
                    LOG("[GDriveProvider] UploadBatch: bad path '%s'", item.path.c_str());
                    ok = false;
                } else {
                    std::string parentId, leafName;
                    bool createdParent = false;
                    auto resStatus = ResolvePath(accountId, appId, relFilename, parentId, leafName,
                                                 /*create=*/true, &createdParent);
                    if (resStatus == LookupStatus::Exists) {
                        bool alreadyExists = false;
                        bool lookupFailed = false;
                        if (!createdParent) {
                            std::string existingId;
                            auto findStatus = FindFileInFolderStatus(leafName, parentId, &existingId);
                            if (findStatus == LookupStatus::Exists) {
                                alreadyExists = true;
                            } else if (findStatus == LookupStatus::Error) {
                                lookupFailed = true;
                            }
                        }
                        if (alreadyExists) {
                            dedupSkips.fetch_add(1, std::memory_order_relaxed);
                            ok = true;  // already durable; nothing to roll back
                        } else if (!lookupFailed) {
                            auto upStatus = UploadOrUpdate(leafName, parentId,
                                                           item.data.data(), item.data.size(), 0, "");
                            ok = (upStatus == UploadStatus::Success);
                            if (ok) {
                                LOG("[GDriveProvider] Uploaded %s (%zu bytes)",
                                    item.path.c_str(), item.data.size());
                                std::lock_guard<std::mutex> lk(doneMtx);
                                uploadedPaths.push_back(item.path);
                            }
                        }
                    }
                }
            } catch (const std::exception& e) {
                LOG("[GDriveProvider] UploadBatch: worker threw on '%s': %s",
                    item.path.c_str(), e.what());
            } catch (...) {
                LOG("[GDriveProvider] UploadBatch: worker threw (unknown) on '%s'",
                    item.path.c_str());
            }
            if (!ok) {
                failed.store(true, std::memory_order_relaxed);
                LOG("[GDriveProvider] UploadBatch: failed to upload '%s'", item.path.c_str());
                return;
            }
        }
    };

    // Worker count = min(kMaxParallel, items), capped further by avg size so total
    // bytes in flight stay roughly under kMaxBytesInFlight.
    uint64_t totalBytes = 0;
    for (const auto& it : items) totalBytes += it.data.size();
    size_t byCount = (std::min)(kMaxParallel, items.size());
    size_t byBytes = byCount;
    if (totalBytes > kMaxBytesInFlight && items.size() > 1) {
        // Keep concurrent bytes roughly under the cap (avg item size based).
        uint64_t avg = totalBytes / items.size();
        if (avg > 0) {
            size_t cap = (size_t)(kMaxBytesInFlight / avg);
            byBytes = (cap < 1) ? 1 : cap;
        }
    }
    size_t workerCount = (std::min)(byCount, byBytes);
    if (workerCount < 1) workerCount = 1;

    std::vector<std::thread> pool;
    pool.reserve(workerCount);

    // Plain spawn-then-join worker pool. BMainLoop responsiveness is handled by the
    // CompleteBatch handler (PumpUntil at the active-coroutine level), not here -- the
    // coroutine is inactive this deep, so a yield would corrupt it.
    for (size_t t = 0; t < workerCount; ++t) pool.emplace_back(worker);
    for (auto& th : pool) th.join();

    if (failed.load(std::memory_order_relaxed)) {
        LOG("[GDriveProvider] UploadBatch: a parallel upload failed; rolling back %zu uploaded blob(s)",
            uploadedPaths.size());
        for (const auto& path : uploadedPaths) Remove(path);
        return false;
    }
    double elapsedSec = std::chrono::duration<double>(
        std::chrono::steady_clock::now() - batchStart).count();
    uint64_t rlHits = g_rateLimitHits.load(std::memory_order_relaxed) - rlBefore;
    double filesPerSec = elapsedSec > 0 ? items.size() / elapsedSec : 0.0;
    double mbPerSec = elapsedSec > 0 ? (totalBytes / (1024.0 * 1024.0)) / elapsedSec : 0.0;
    LOG("[GDriveProvider] UploadBatch: %zu file(s) (%zu uploaded, %zu CAS-skipped) "
        "with %zu parallel worker(s) in %.1fs (%.2f files/s, %.2f MB/s, %llu rate-limit hits)",
        items.size(), items.size() - dedupSkips.load(), dedupSkips.load(),
        workerCount, elapsedSec, filesPerSec, mbPerSec,
        (unsigned long long)rlHits);
    return true;
}

ICloudProvider::DownloadStatus GoogleDriveProvider::DownloadWithStatus(
    const std::string& path, std::vector<uint8_t>& outData) {
    outData.clear();
    uint32_t accountId, appId;
    std::string relFilename;
    if (!ParsePath(path, accountId, appId, relFilename) || relFilename.empty()) {
        LOG("[GDriveProvider] Download: bad path '%s'", path.c_str());
        return DownloadStatus::Error;
    }

    std::string parentId, leafName;
    auto status = ResolvePath(accountId, appId, relFilename, parentId, leafName, /*create=*/false);
    if (status == LookupStatus::Missing) {
        LOG("[GDriveProvider] Download: '%s' not found on Drive", path.c_str());
        return DownloadStatus::Missing;
    }
    if (status != LookupStatus::Exists) {
        LOG("[GDriveProvider] Download FAILED %s (folder lookup error)", path.c_str());
        return DownloadStatus::Error;
    }

    // Fast path: reuse cached file ID to skip a 100-unit files.list search.
    // On 404 (e.g., deleted/recreated by another device), invalidate and re-lookup.
    std::string cachedId = GetCachedFileId(leafName, parentId);
    if (cachedId.empty() && IsCoreMetadataFile(leafName)) {
        bool fetchedLive = false;
        auto pf = EnsureCoreMetadataPrefetched(&fetchedLive);
        if (pf != LookupStatus::Exists) {
            LOG("[GDriveProvider] Download FAILED %s (metadata prefetch error)", path.c_str());
            return DownloadStatus::Error;
        }
        cachedId = GetCachedFileId(leafName, parentId);
        // If absent in a full core-metadata prefetch (and not an ambiguous duplicate),
        // skip the redundant 100-unit files.list when:
        //  - we just ran a live prefetch in this call, OR
        //  - the file is a frozen legacy format (stats.json / cn.dat), OR
        //  - the file is cn.cloudredirect within 10s of the prefetch.
        if (cachedId.empty()) {
            std::string key = BuildChildCacheKey(parentId, leafName);
            std::lock_guard<std::recursive_mutex> lock(m_folderMtx);
            const bool isFrozenLegacy = (leafName == "stats.json" || leafName == "cn.dat");
            const bool isRecentCn = (leafName == "cn.cloudredirect") &&
                (std::chrono::steady_clock::now() - m_coreMetaPrefetchedAt < std::chrono::seconds(10));
            if (!m_ambiguousMetaFiles.count(key) &&
                (fetchedLive || isFrozenLegacy || isRecentCn)) {
                LOG("[GDriveProvider] Download: '%s' not found on Drive", path.c_str());
                return DownloadStatus::Missing;
            }
        }
    }
    if (!cachedId.empty()) {
        auto dlStatus = DownloadFileByIdStatus(cachedId, outData);
        if (dlStatus == DownloadStatus::Ok) {
            LOG("[GDriveProvider] Downloaded %s (%zu bytes)", path.c_str(), outData.size());
            return DownloadStatus::Ok;
        }
        if (dlStatus == DownloadStatus::Error) {
            LOG("[GDriveProvider] Download FAILED %s", path.c_str());
            return DownloadStatus::Error;
        }
        // Confirmed 404 on cached ID: clear stale ID and fall through to live lookup.
        InvalidateFileChild(parentId, leafName);
    }

    std::string fileId;
    auto fileStatus = FindFileInFolderStatus(leafName, parentId, &fileId);
    if (fileStatus == LookupStatus::Missing) {
        LOG("[GDriveProvider] Download: '%s' not found on Drive", path.c_str());
        return DownloadStatus::Missing;
    }
    if (fileStatus != LookupStatus::Exists || fileId.empty()) {
        LOG("[GDriveProvider] Download FAILED %s (file lookup error)", path.c_str());
        return DownloadStatus::Error;
    }

    auto dlStatus = DownloadFileByIdStatus(fileId, outData);
    if (dlStatus == DownloadStatus::Missing) {
        InvalidateFileChild(parentId, leafName);
        LOG("[GDriveProvider] Download: '%s' not found on Drive (404)", path.c_str());
        return DownloadStatus::Missing;
    }
    if (dlStatus != DownloadStatus::Ok) {
        LOG("[GDriveProvider] Download FAILED %s", path.c_str());
        return DownloadStatus::Error;
    }

    LOG("[GDriveProvider] Downloaded %s (%zu bytes)", path.c_str(), outData.size());
    return DownloadStatus::Ok;
}

ICloudProvider::ConditionalDownloadStatus GoogleDriveProvider::DownloadIfModified(
    const std::string& path,
    const std::string& knownVersion,
    std::vector<uint8_t>& outData,
    std::string& outVersion) {
    outData.clear();
    outVersion.clear();

    uint32_t accountId, appId;
    std::string relFilename;
    if (!ParsePath(path, accountId, appId, relFilename) || relFilename.empty()) {
        LOG("[GDriveProvider] DownloadIfModified: bad path '%s'", path.c_str());
        return ConditionalDownloadStatus::Error;
    }

    std::string parentId, leafName;
    auto status = ResolvePath(accountId, appId, relFilename, parentId, leafName, /*create=*/false);
    if (status == LookupStatus::Missing) {
        return ConditionalDownloadStatus::Missing;
    }
    if (status != LookupStatus::Exists) {
        return ConditionalDownloadStatus::Error;
    }

    // Fast path: cached file ID -> 5-unit metadata check (version/mtime/md5/trashed).
    std::string cachedId = GetCachedFileId(leafName, parentId);
    if (cachedId.empty() && IsCoreMetadataFile(leafName)) {
        auto pf = EnsureCoreMetadataPrefetched();
        if (pf != LookupStatus::Exists) {
            return ConditionalDownloadStatus::Error;
        }
        cachedId = GetCachedFileId(leafName, parentId);
    }
    if (!cachedId.empty()) {
        std::string remoteVersion;
        bool trashed = false;
        auto metaSt = FetchFileMetaVersion(cachedId, remoteVersion, trashed);
        if (metaSt == LookupStatus::Error) {
            return ConditionalDownloadStatus::Error;
        }
        if (metaSt == LookupStatus::Exists && !trashed) {
            if (!knownVersion.empty() && !remoteVersion.empty() && remoteVersion == knownVersion) {
                outVersion = remoteVersion;
                return ConditionalDownloadStatus::NotModified;
            }
            auto dlSt = DownloadFileByIdStatus(cachedId, outData);
            if (dlSt == DownloadStatus::Ok) {
                outVersion = remoteVersion;
                LOG("[GDriveProvider] Downloaded %s (%zu bytes)", path.c_str(), outData.size());
                return ConditionalDownloadStatus::Ok;
            }
            if (dlSt == DownloadStatus::Error) {
                LOG("[GDriveProvider] Download FAILED %s", path.c_str());
                return ConditionalDownloadStatus::Error;
            }
            // 404 between metadata and media GET -> invalidate and re-lookup below.
        }
        InvalidateFileChild(parentId, leafName);
    }

    // Cache miss or invalidated ID -> live lookup (also fetches version/md5/mtime).
    std::string fileId, remoteVersion;
    auto fileStatus = FindFileInFolderStatus(leafName, parentId, &fileId, &remoteVersion);
    if (fileStatus == LookupStatus::Missing) {
        return ConditionalDownloadStatus::Missing;
    }
    if (fileStatus != LookupStatus::Exists || fileId.empty()) {
        return ConditionalDownloadStatus::Error;
    }
    if (!knownVersion.empty() && !remoteVersion.empty() && remoteVersion == knownVersion) {
        outVersion = remoteVersion;
        return ConditionalDownloadStatus::NotModified;
    }

    auto dlSt = DownloadFileByIdStatus(fileId, outData);
    if (dlSt == DownloadStatus::Missing) {
        InvalidateFileChild(parentId, leafName);
        return ConditionalDownloadStatus::Missing;
    }
    if (dlSt != DownloadStatus::Ok) {
        LOG("[GDriveProvider] Download FAILED %s", path.c_str());
        return ConditionalDownloadStatus::Error;
    }
    outVersion = remoteVersion;
    LOG("[GDriveProvider] Downloaded %s (%zu bytes)", path.c_str(), outData.size());
    return ConditionalDownloadStatus::Ok;
}

bool GoogleDriveProvider::Download(const std::string& path,
                                    std::vector<uint8_t>& outData) {
    return DownloadWithStatus(path, outData) == DownloadStatus::Ok;
}

bool GoogleDriveProvider::Remove(const std::string& path) {
    uint32_t accountId, appId;
    std::string relFilename;
    if (!ParsePath(path, accountId, appId, relFilename) || relFilename.empty()) {
        LOG("[GDriveProvider] Remove: bad path '%s'", path.c_str());
        return false;
    }

    bool ok = DoDriveDelete(accountId, appId, relFilename);
    if (ok)
        LOG("[GDriveProvider] Removed %s", path.c_str());
    return ok;
}

ICloudProvider::ExistsStatus GoogleDriveProvider::CheckExists(const std::string& path) {
    uint32_t accountId, appId;
    std::string relFilename;
    if (!ParsePath(path, accountId, appId, relFilename) || relFilename.empty())
        return ExistsStatus::Error;

    std::string parentId, leafName;
    auto status = ResolvePath(accountId, appId, relFilename, parentId, leafName, /*create=*/false);
    if (status == LookupStatus::Missing) return ExistsStatus::Missing;
    if (status != LookupStatus::Exists) return ExistsStatus::Error;

    // Fast path for frozen legacy metadata cleanup probes (e.g., RemoveCloudMetadataIfPresent
    // checking for cn.dat after every FetchCloudCN).
    if (leafName == "cn.dat" || leafName == "stats.json") {
        std::string cachedId = GetCachedFileId(leafName, parentId);
        if (cachedId.empty()) {
            auto pf = EnsureCoreMetadataPrefetched();
            if (pf != LookupStatus::Exists) return ExistsStatus::Error;
            cachedId = GetCachedFileId(leafName, parentId);
            if (cachedId.empty()) {
                std::string key = BuildChildCacheKey(parentId, leafName);
                std::lock_guard<std::recursive_mutex> lock(m_folderMtx);
                if (!m_ambiguousMetaFiles.count(key)) return ExistsStatus::Missing;
            }
        }
        if (!cachedId.empty()) return ExistsStatus::Exists;
    }

    auto fileStatus = FindFileInFolderStatus(leafName, parentId);
    if (fileStatus == LookupStatus::Exists) return ExistsStatus::Exists;
    if (fileStatus == LookupStatus::Missing) return ExistsStatus::Missing;
    return ExistsStatus::Error;
}

std::vector<ICloudProvider::FileInfo>
GoogleDriveProvider::List(const std::string& prefix) {
    std::vector<FileInfo> result;
    ListChecked(prefix, result);
    return result;
}

bool GoogleDriveProvider::ListSubfoldersChecked(const std::string& prefix,
                                                std::vector<std::string>& outFolders) {
    // Used by CLI list-remote-app-ids to avoid full recursive enumeration.
    outFolders.clear();

    uint32_t accountId, appId;
    std::string relPrefix;
    if (!ParsePath(prefix, accountId, appId, relPrefix)) {
        LOG("[GDriveProvider] ListSubfolders '%s': unparseable prefix", prefix.c_str());
        return false;
    }

    // Only account-wide listing makes sense for subfolder enumeration
    if (appId != kNoAppId) {
        // For app-level prefix, fall back to default implementation
        return ICloudProvider::ListSubfoldersChecked(prefix, outFolders);
    }

    // A missing root or account folder means no data has been uploaded yet,
    // which is an empty result rather than a failure.
    std::string rootId;
    auto rootStatus = LookupRootFolder(&rootId);
    if (rootStatus == LookupStatus::Missing) return true;
    if (rootStatus != LookupStatus::Exists) return false;

    std::string accountFolder;
    auto accountStatus = LookupAccountFolder(accountId, &accountFolder);
    if (accountStatus == LookupStatus::Missing) return true;
    if (accountStatus != LookupStatus::Exists) return false;

    // List immediate children of account folder (folders only)
    bool ok = false;
    auto items = ListFolder(accountFolder, &ok);
    if (!ok) return false;

    for (auto& item : items) {
        if (item.isFolder) {
            outFolders.push_back(item.name);
        }
    }

    LOG("[GDriveProvider] ListSubfolders '%s': %zu folders", prefix.c_str(), outFolders.size());
    return true;
}

bool GoogleDriveProvider::ListChecked(const std::string& prefix, std::vector<FileInfo>& result,
                                       bool* outComplete) {
    result.clear();
    if (outComplete) *outComplete = false;

    // Absent folder = complete-empty listing.
    auto returnComplete = [&]() {
        if (outComplete) *outComplete = true;
        return true;
    };

    uint32_t accountId, appId;
    std::string relPrefix;
    if (!ParsePath(prefix, accountId, appId, relPrefix)) {
        return false;
    }

    // Account-wide enumeration: walk the account folder and emit
    // {accountId}/<appId>/<rest> for every file under every app subfolder.
    if (appId == kNoAppId) {
        std::string rootId;
        auto rootStatus = LookupRootFolder(&rootId);
        if (rootStatus == LookupStatus::Error) return false;
        if (rootStatus == LookupStatus::Missing) return returnComplete();

        std::string accountFolder;
        auto accountStatus = LookupAccountFolder(accountId, &accountFolder);
        if (accountStatus == LookupStatus::Error) return false;
        if (accountStatus == LookupStatus::Missing) return returnComplete();

        std::vector<RemoteFile> remoteFiles;
        bool recursiveComplete = true;
        if (!ListRecursive(accountFolder, "", remoteFiles, &recursiveComplete)) {
            return false;
        }

        std::string basePrefix = std::to_string(accountId) + "/";
        result.reserve(remoteFiles.size());
        for (auto& rf : remoteFiles) {
            FileInfo fi;
            fi.path = basePrefix + rf.relativePath;
            fi.size = (uint64_t)rf.size;
            fi.modifiedTime = (uint64_t)rf.modifiedTime;
            result.push_back(std::move(fi));
        }

        LOG("[GDriveProvider] List '%s': %zu files (complete=%d)",
            prefix.c_str(), result.size(), (int)recursiveComplete);
        if (outComplete) *outComplete = recursiveComplete;
        return true;
    }

    std::string appFolder;
    {
        std::lock_guard<std::recursive_mutex> lock(m_folderMtx);
        auto it = m_folders.find("app_" + std::to_string(accountId) + "_" + std::to_string(appId));
        if (it != m_folders.end()) appFolder = it->second;
    }
    if (appFolder.empty()) {
        auto appStatus = LookupAppFolder(accountId, appId, &appFolder);
        if (appStatus == LookupStatus::Error) return false;
        if (appStatus == LookupStatus::Missing) return returnComplete();

        std::lock_guard<std::recursive_mutex> lock(m_folderMtx);
        m_folders["app_" + std::to_string(accountId) + "_" + std::to_string(appId)] = appFolder;
    }

    // Resolve any sub-prefix (e.g. "blobs/") via ResolveSubfolders so cached
    // folder IDs are reused instead of re-querying Drive on every listing.
    std::string listRoot = appFolder;
    std::string pathPrefix;
    if (!relPrefix.empty()) {
        std::string dir = relPrefix;
        if (!dir.empty() && dir.back() == '/') dir.pop_back();
        auto subStatus = ResolveSubfolders(appFolder, dir, &listRoot, /*create=*/false);
        if (subStatus == LookupStatus::Error) return false;
        if (subStatus == LookupStatus::Missing) return returnComplete();
        pathPrefix = relPrefix;
        if (!pathPrefix.empty() && pathPrefix.back() != '/') pathPrefix += '/';
    }

    // Local flag so the recursion can downgrade completeness independently.
    std::vector<RemoteFile> remoteFiles;
    bool recursiveComplete = true;
    if (!ListRecursive(listRoot, "", remoteFiles, &recursiveComplete)) {
        return false;
    }

    std::string basePrefix = std::to_string(accountId) + "/" + std::to_string(appId) + "/";
    if (!pathPrefix.empty()) basePrefix += pathPrefix;

    result.reserve(remoteFiles.size());
    for (auto& rf : remoteFiles) {
        FileInfo fi;
        fi.path = basePrefix + rf.relativePath;
        fi.size = (uint64_t)rf.size;
        fi.modifiedTime = (uint64_t)rf.modifiedTime;
        result.push_back(std::move(fi));
    }

    LOG("[GDriveProvider] List '%s': %zu files (complete=%d)",
        prefix.c_str(), result.size(), (int)recursiveComplete);
    if (outComplete) *outComplete = recursiveComplete;
    return true;
}
