// Regression tests for Google Drive API error handling, rate-limit coordination,
// conditional stats.json polling, ID caching, and SHA-verified local blob cache.
// Runs completely offline against an in-memory mock Drive v3 HTTP transport.

#include "google_drive_provider.h"
#include "onedrive_provider.h"
#include "s3_provider.h"
#include "r2_provider.h"
#include "local_disk_provider.h"
#include "cloud_storage.h"
#include "cloud_work_queue.h"
#include "app_state.h"
#include "stats_store.h"
#include "local_storage.h"
#include "local_metadata_store.h"
#include "pending_ops_journal.h"
#include "metadata_sync.h"
#include "file_util.h"
#include "http_util.h"
#include "json.h"

#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>
#include <mutex>
#include <regex>
#include <string>
#include <thread>
#include <vector>

namespace {

int g_failures = 0;

#define EXPECT_TRUE(cond, msg) do { \
    if (!(cond)) { \
        std::cerr << "[FAIL] " << __func__ << ":" << __LINE__ << ": " << (msg) << "\n"; \
        ++g_failures; \
    } \
} while (0)

#define EXPECT_EQ(a, b, msg) do { \
    auto _va = (a); auto _vb = (b); \
    if (!(_va == _vb)) { \
        std::cerr << "[FAIL] " << __func__ << ":" << __LINE__ << ": " << (msg) \
                  << " (got=" << _va << ", expected=" << _vb << ")\n"; \
        ++g_failures; \
    } \
} while (0)

struct DriveEntry {
    std::string id;
    std::string name;
    std::string parentId;
    bool isFolder = false;
    bool trashed = false;
    std::string content;
    int64_t version = 1;
    std::string md5 = "md5_v1";
    std::string createdTime = "2026-12-01T10:00:00Z";
    std::string modifiedTime = "2026-12-01T10:00:00Z";
};

struct DriveMetrics {
    int listCalls = 0;         // 100 quota units
    int metaGetCalls = 0;      // 5 quota units
    int downloadCalls = 0;     // 200 quota units
    int createFolderCalls = 0; // 50 quota units
    int uploadCalls = 0;       // 50 quota units
    int deleteCalls = 0;       // 50 quota units
    int totalCalls = 0;

    int quotaUnits() const {
        return listCalls * 100 + metaGetCalls * 5 + downloadCalls * 200
             + createFolderCalls * 50 + uploadCalls * 50 + deleteCalls * 50;
    }

    void reset() {
        listCalls = metaGetCalls = downloadCalls = createFolderCalls = uploadCalls = deleteCalls = totalCalls = 0;
    }
};

struct MockDriveServer {
    std::mutex mtx;
    std::map<std::string, DriveEntry> entries;
    int nextId = 1;
    DriveMetrics metrics;

    // Fault injection knobs
    bool force403OnList = false;
    bool force403OnDownload = false;
    bool forceTlsFailure = false;
    std::string force403Reason = "rateLimitExceeded";
    std::string retryAfterHeader;
    int transientFailuresRemaining = 0;
    int transientFailureStatus = 0; // 0 = network disconnect, 503 = server error
    std::string failUploadLeafName; // if non-empty, fail uploads of this leaf name with 403

    std::string newId() { return "id_" + std::to_string(nextId++); }

    std::string findOrCreateFolderLocked(const std::string& name, const std::string& parentId) {
        for (const auto& [id, e] : entries) {
            if (!e.trashed && e.isFolder && e.name == name && e.parentId == parentId)
                return id;
        }
        DriveEntry e;
        e.id = newId();
        e.name = name;
        e.parentId = parentId;
        e.isFolder = true;
        entries[e.id] = e;
        return e.id;
    }

    std::string seedFile(const std::vector<std::string>& folderChain,
                         const std::string& filename,
                         const std::string& content) {
        std::lock_guard<std::mutex> lk(mtx);
        std::string cur = "root";
        for (const auto& seg : folderChain) cur = findOrCreateFolderLocked(seg, cur);
        for (auto& [id, e] : entries) {
            if (!e.trashed && !e.isFolder && e.name == filename && e.parentId == cur) {
                e.content = content;
                e.version++;
                e.md5 = "md5_v" + std::to_string(e.version);
                e.modifiedTime = std::string("2026-12-06T12:00:")
                    + (e.version < 10 ? "0" : "") + std::to_string(e.version % 60) + "Z";
                return id;
            }
        }
        DriveEntry e;
        e.id = newId();
        e.name = filename;
        e.parentId = cur;
        e.isFolder = false;
        e.content = content;
        e.version = 1;
        e.md5 = "md5_v1";
        entries[e.id] = e;
        return e.id;
    }

    void updateFileRemotely(const std::string& fileId, const std::string& newContent) {
        std::lock_guard<std::mutex> lk(mtx);
        auto it = entries.find(fileId);
        if (it != entries.end()) {
            it->second.content = newContent;
            it->second.version++;
            it->second.md5 = "md5_v" + std::to_string(it->second.version);
            it->second.modifiedTime = std::string("2026-12-06T12:30:")
                + (it->second.version < 10 ? "0" : "") + std::to_string(it->second.version % 60) + "Z";
        }
    }

    void trashFileRemotely(const std::string& fileId) {
        std::lock_guard<std::mutex> lk(mtx);
        auto it = entries.find(fileId);
        if (it != entries.end()) it->second.trashed = true;
    }

    void deleteFileRemotely(const std::string& fileId) {
        std::lock_guard<std::mutex> lk(mtx);
        entries.erase(fileId);
    }

    int countFoldersNamed(const std::string& name) {
        std::lock_guard<std::mutex> lk(mtx);
        int count = 0;
        for (const auto& [id, e] : entries) {
            if (!e.trashed && e.isFolder && e.name == name) ++count;
        }
        return count;
    }

    std::string make403Body(const std::string& reason) {
        return "{\"error\":{\"code\":403,\"message\":\"Limit exceeded\",\"errors\":[{\"domain\":\"usageLimits\",\"reason\":\""
            + reason + "\",\"message\":\"Limit exceeded\"}]}}";
    }

    HttpUtil::HttpResp handle(const char* method, const std::string& path,
                              const std::string& body) {
        std::lock_guard<std::mutex> lk(mtx);
        metrics.totalCalls++;
        std::string m(method);

        if (forceTlsFailure) {
            HttpUtil::HttpResp r;
            r.status = 0;
            r.tlsFailure = true;
            return r;
        }

        if (transientFailuresRemaining > 0) {
            --transientFailuresRemaining;
            HttpUtil::HttpResp r;
            r.status = transientFailureStatus;
            if (r.status == 403) r.body = make403Body(force403Reason);
            else if (r.status == 429) r.body = "{\"error\":{\"code\":429,\"message\":\"Too many requests\"}}";
            else if (r.status == 503) r.body = "{\"error\":{\"code\":503,\"message\":\"Backend Error\"}}";
            if (!retryAfterHeader.empty()) r.headers["retry-after"] = retryAfterHeader;
            return r;
        }

        // 1. files.list
        if (m == "GET" && path.rfind("/drive/v3/files?", 0) == 0) {
            metrics.listCalls++;
            if (force403OnList) {
                HttpUtil::HttpResp r;
                r.status = 403;
                r.body = make403Body(force403Reason);
                if (!retryAfterHeader.empty()) r.headers["retry-after"] = retryAfterHeader;
                return r;
            }
            std::string qEncoded;
            size_t qPos = path.find("q=");
            if (qPos != std::string::npos) {
                size_t qEnd = path.find('&', qPos + 2);
                qEncoded = (qEnd == std::string::npos)
                    ? path.substr(qPos + 2)
                    : path.substr(qPos + 2, qEnd - (qPos + 2));
            }
            std::string q = HttpUtil::UrlDecode(qEncoded);

            std::unordered_set<std::string> wantedNames;
            std::string wantedParent;
            bool onlyFolders = (q.find("mimeType='application/vnd.google-apps.folder'") != std::string::npos);
            bool excludeFolders = (q.find("mimeType!='application/vnd.google-apps.folder'") != std::string::npos);
            {
                std::regex nameRe("name='([^']*)'");
                for (std::sregex_iterator it(q.begin(), q.end(), nameRe), end; it != end; ++it) {
                    wantedNames.insert((*it)[1].str());
                }
            }
            {
                std::regex parentRe("'([^']*)' in parents");
                std::smatch sm;
                if (std::regex_search(q, sm, parentRe)) wantedParent = sm[1].str();
            }

            auto arr = Json::Array();
            for (const auto& [id, e] : entries) {
                if (e.trashed) continue;
                if (!wantedNames.empty() && !wantedNames.count(e.name)) continue;
                if (!wantedParent.empty() && e.parentId != wantedParent) continue;
                if (onlyFolders && !e.isFolder) continue;
                if (excludeFolders && e.isFolder) continue;

                auto obj = Json::Object();
                obj.objVal["id"] = Json::String(e.id);
                obj.objVal["name"] = Json::String(e.name);
                auto parentsArr = Json::Array();
                parentsArr.arrVal.push_back(Json::String(e.parentId));
                obj.objVal["parents"] = std::move(parentsArr);
                obj.objVal["mimeType"] = Json::String(
                    e.isFolder ? "application/vnd.google-apps.folder" : "application/octet-stream");
                obj.objVal["createdTime"] = Json::String(e.createdTime);
                obj.objVal["modifiedTime"] = Json::String(e.modifiedTime);
                obj.objVal["size"] = Json::String(std::to_string(e.content.size()));
                obj.objVal["version"] = Json::String(std::to_string(e.version));
                obj.objVal["md5Checksum"] = Json::String(e.md5);
                arr.arrVal.push_back(std::move(obj));
            }
            auto root = Json::Object();
            root.objVal["files"] = std::move(arr);
            HttpUtil::HttpResp r;
            r.status = 200;
            r.body = Json::Stringify(root);
            return r;
        }

        // 2. files.get?alt=media
        if (m == "GET" && path.rfind("/drive/v3/files/", 0) == 0 &&
            path.find("alt=media") != std::string::npos) {
            metrics.downloadCalls++;
            if (force403OnDownload) {
                HttpUtil::HttpResp r;
                r.status = 403;
                r.body = make403Body(force403Reason);
                return r;
            }
            size_t start = strlen("/drive/v3/files/");
            size_t qPos = path.find('?', start);
            std::string fileId = path.substr(start, qPos - start);
            auto it = entries.find(fileId);
            HttpUtil::HttpResp r;
            if (it == entries.end() || it->second.trashed || it->second.isFolder) {
                r.status = 404;
                r.body = "{\"error\":{\"code\":404,\"message\":\"File not found\"}}";
                return r;
            }
            r.status = 200;
            r.body = it->second.content;
            return r;
        }

        // 3. files.get metadata
        if (m == "GET" && path.rfind("/drive/v3/files/", 0) == 0) {
            metrics.metaGetCalls++;
            size_t start = strlen("/drive/v3/files/");
            size_t qPos = path.find('?', start);
            std::string fileId = (qPos == std::string::npos)
                ? path.substr(start) : path.substr(start, qPos - start);
            auto it = entries.find(fileId);
            HttpUtil::HttpResp r;
            if (it == entries.end()) {
                r.status = 404;
                r.body = "{\"error\":{\"code\":404,\"message\":\"File not found\"}}";
                return r;
            }
            auto obj = Json::Object();
            obj.objVal["id"] = Json::String(it->second.id);
            obj.objVal["name"] = Json::String(it->second.name);
            { Json::Value b; b.type = Json::Type::Bool; b.boolVal = it->second.trashed; obj.objVal["trashed"] = b; }
            obj.objVal["version"] = Json::String(std::to_string(it->second.version));
            obj.objVal["modifiedTime"] = Json::String(it->second.modifiedTime);
            obj.objVal["md5Checksum"] = Json::String(it->second.md5);
            obj.objVal["size"] = Json::String(std::to_string(it->second.content.size()));
            r.status = 200;
            r.body = Json::Stringify(obj);
            return r;
        }

        // 4. CreateFolder
        if (m == "POST" && path.rfind("/drive/v3/files", 0) == 0) {
            metrics.createFolderCalls++;
            auto j = Json::Parse(body);
            DriveEntry e;
            e.id = newId();
            e.name = j["name"].str();
            e.isFolder = (j["mimeType"].str() == "application/vnd.google-apps.folder");
            auto& parents = j["parents"];
            e.parentId = (parents.size() > 0) ? parents[(size_t)0].str() : "root";
            entries[e.id] = e;

            auto resp = Json::Object();
            resp.objVal["id"] = Json::String(e.id);
            HttpUtil::HttpResp r;
            r.status = 200;
            r.body = Json::Stringify(resp);
            return r;
        }

        // 5. Multipart upload (POST create / PATCH update)
        if ((m == "POST" || m == "PATCH") && path.rfind("/upload/drive/v3/files", 0) == 0) {
            metrics.uploadCalls++;
            std::string metaJson, fileBytes;
            size_t jsonStart = body.find("application/json");
            if (jsonStart != std::string::npos) {
                size_t hdrEnd = body.find("\r\n\r\n", jsonStart);
                size_t partEnd = body.find("\r\n--", hdrEnd + 4);
                if (hdrEnd != std::string::npos && partEnd != std::string::npos)
                    metaJson = body.substr(hdrEnd + 4, partEnd - (hdrEnd + 4));
            }
            size_t octStart = body.find("application/octet-stream");
            if (octStart != std::string::npos) {
                size_t hdrEnd = body.find("\r\n\r\n", octStart);
                size_t partEnd = body.rfind("\r\n--");
                if (hdrEnd != std::string::npos && partEnd != std::string::npos && partEnd >= hdrEnd + 4)
                    fileBytes = body.substr(hdrEnd + 4, partEnd - (hdrEnd + 4));
            }
            auto meta = Json::Parse(metaJson);
            std::string leaf = meta["name"].str();
            if (!failUploadLeafName.empty() && leaf == failUploadLeafName) {
                HttpUtil::HttpResp r;
                r.status = 403;
                r.body = make403Body("insufficientFilePermissions");
                return r;
            }

            HttpUtil::HttpResp r;
            if (m == "PATCH") {
                size_t prefixLen = strlen("/upload/drive/v3/files/");
                size_t qPos = path.find('?', prefixLen);
                std::string fileId = path.substr(prefixLen, qPos - prefixLen);
                auto it = entries.find(fileId);
                if (it == entries.end() || it->second.trashed) {
                    r.status = 404;
                    r.body = "{\"error\":{\"code\":404,\"message\":\"File not found\"}}";
                    return r;
                }
                it->second.content = fileBytes;
                it->second.version++;
                it->second.md5 = "md5_v" + std::to_string(it->second.version);
                it->second.modifiedTime = std::string("2026-12-06T12:40:")
                    + (it->second.version < 10 ? "0" : "") + std::to_string(it->second.version % 60) + "Z";
                auto resp = Json::Object();
                resp.objVal["id"] = Json::String(fileId);
                r.status = 200;
                r.body = Json::Stringify(resp);
                return r;
            } else {
                DriveEntry e;
                e.id = newId();
                e.name = leaf;
                auto& parents = meta["parents"];
                e.parentId = (parents.size() > 0) ? parents[(size_t)0].str() : "root";
                e.isFolder = false;
                e.content = fileBytes;
                e.version = 1;
                e.md5 = "md5_v1";
                entries[e.id] = e;
                auto resp = Json::Object();
                resp.objVal["id"] = Json::String(e.id);
                r.status = 200;
                r.body = Json::Stringify(resp);
                return r;
            }
        }

        // 6. DELETE
        if (m == "DELETE" && path.rfind("/drive/v3/files/", 0) == 0) {
            metrics.deleteCalls++;
            std::string fileId = path.substr(strlen("/drive/v3/files/"));
            entries.erase(fileId);
            HttpUtil::HttpResp r;
            r.status = 204;
            return r;
        }

        HttpUtil::HttpResp r;
        r.status = 400;
        r.body = "unhandled: " + m + " " + path;
        return r;
    }
};

class MockTransport : public IHttpTransport {
public:
    explicit MockTransport(MockDriveServer* srv) : m_srv(srv) {}
    bool Init() override { m_ready = true; return true; }
    void Shutdown() override { m_ready = false; }
    bool IsReady() const override { return m_ready; }
    HttpUtil::HttpResp Request(const char* method, const char*,
                               const std::string& path,
                               const std::string& body,
                               const std::vector<std::string>&) override {
        return m_srv->handle(method, path, body);
    }
    HttpUtil::HttpResp RequestUrl(const char*, const std::string&,
                                  const std::string&,
                                  const std::vector<std::string>&) override {
        return {};
    }
    HttpUtil::HttpResp AuthenticatedGetWithRedirect(const std::string&,
                                                    const std::string&,
                                                    const std::string&) override {
        return {};
    }
private:
    MockDriveServer* m_srv;
    bool m_ready = false;
};

class MockTokenStore : public ITokenStore {
public:
    explicit MockTokenStore(std::string refreshTok = "test_refresh_tok")
        : m_refreshTok(std::move(refreshTok)) {}
    std::string Read(const std::string&) override {
        return "{\"access_token\":\"test_access_tok\",\"refresh_token\":\"" + m_refreshTok +
               "\",\"expires_at\":4102444800}";
    }
    bool Write(const std::string&, const std::string&) override { return true; }
    bool IsEncryptionAvailable() const override { return true; }
private:
    std::string m_refreshTok;
};

std::unique_ptr<GoogleDriveProvider> MakeTestProvider(MockDriveServer& srv,
                                                      int minSpacingMs = 0,
                                                      int backoffBaseMs = 0) {
    auto p = std::make_unique<GoogleDriveProvider>();
    p->InitForTesting(std::make_unique<MockTransport>(&srv),
                      std::make_unique<MockTokenStore>());
    p->SetTimingForTesting(minSpacingMs, backoffBaseMs);
    return p;
}

std::string Sha1Hex(const std::string& s) {
    auto sha = FileUtil::SHA1(reinterpret_cast<const uint8_t*>(s.data()), s.size());
    std::string hex;
    hex.reserve(40);
    for (uint8_t b : sha) {
        char buf[3];
        snprintf(buf, sizeof(buf), "%02x", b);
        hex += buf;
    }
    return hex;
}

// ── Test 1: Google Drive API error reason parsing & safe log sanitization ──
void TestErrorReasonParsing() {
    auto e1 = GoogleDriveProvider::ParseApiError(
        403, "{\"error\":{\"errors\":[{\"domain\":\"usageLimits\",\"reason\":\"userRateLimitExceeded\",\"message\":\"User Rate Limit Exceeded\"}]}}");
    EXPECT_TRUE(e1.isRateLimit, "userRateLimitExceeded should be rate-limited");
    EXPECT_EQ(e1.reason, "userRateLimitExceeded", "exact reason parsed");
    EXPECT_EQ(e1.scope, "per-user", "scope should distinguish per-user");

    auto e2 = GoogleDriveProvider::ParseApiError(
        403, "{\"error\":{\"errors\":[{\"domain\":\"usageLimits\",\"reason\":\"rateLimitExceeded\",\"message\":\"Rate Limit Exceeded\"}]}}");
    EXPECT_TRUE(e2.isRateLimit, "rateLimitExceeded should be rate-limited");
    EXPECT_EQ(e2.scope, "project/general", "scope should distinguish project/general");

    auto e2b = GoogleDriveProvider::ParseApiError(
        403, "{\"error\":{\"errors\":[{\"domain\":\"usageLimits\",\"reason\":\"rateLimitExceeded\",\"message\":\"Quota exceeded for quota metric 'Total Query Cost' and limit 'Units per minute per user' of service 'drive.googleapis.com'.\"}]}}");
    EXPECT_TRUE(e2b.isRateLimit, "Total Query Cost per-user 403 should be rate-limited");
    EXPECT_EQ(e2b.reason, "rateLimitExceeded", "reason preserved");
    EXPECT_EQ(e2b.scope, "per-user", "message mentioning 'per user' must classify as per-user");

    auto e3 = GoogleDriveProvider::ParseApiError(
        403, "{\"error\":{\"errors\":[{\"domain\":\"usageLimits\",\"reason\":\"dailyLimitExceeded\",\"message\":\"Daily Limit Exceeded\"}]}}");
    EXPECT_TRUE(e3.isRateLimit, "dailyLimitExceeded should be rate-limited");
    EXPECT_EQ(e3.scope, "quota", "scope should be quota");

    auto e4 = GoogleDriveProvider::ParseApiError(
        403, "{\"error\":{\"errors\":[{\"domain\":\"global\",\"reason\":\"insufficientFilePermissions\",\"message\":\"No access\"}]}}");
    EXPECT_TRUE(!e4.isRateLimit && !e4.isTransient, "permission 403 must NOT be retried");

    auto e5 = GoogleDriveProvider::ParseApiError(
        403, "{\"error\":{\"errors\":[{\"domain\":\"usageLimits\",\"reason\":\"storageQuotaExceeded\",\"message\":\"Drive full\"}]}}");
    EXPECT_TRUE(!e5.isRateLimit && !e5.isTransient, "storageQuotaExceeded must NOT be retried");

    auto e6 = GoogleDriveProvider::ParseApiError(503, "{\"error\":{\"message\":\"Backend\nError\t\x01\"}}");
    EXPECT_TRUE(e6.isTransient && !e6.isRateLimit, "503 is transient, not rate-limit");
    EXPECT_TRUE(e6.message.find('\n') == std::string::npos, "sanitized message strips newlines");

    auto e7 = GoogleDriveProvider::ParseApiError(0, "");
    EXPECT_TRUE(e7.isTransient, "HTTP 0 timeout is transient");
}

// ── Test 2: HTTP 403 / 503 / 0 NEVER masquerade as Missing or trigger CreateFolder ──
void TestApiErrorsNeverCreateFoldersOrMisreportMissing() {
    MockDriveServer srv;
    srv.seedFile({"CloudRedirect", "100", "200", "blobs"}, "keep.sav", "hello");
    auto prov = MakeTestProvider(srv);

    // Warm root/account/app/blobs folder cache
    std::vector<uint8_t> warm;
    EXPECT_TRUE(prov->Download("100/200/blobs/keep.sav", warm), "warmup download succeeds");

    // Force 403 on all files.list queries
    srv.metrics.reset();
    srv.force403OnList = true;
    srv.force403Reason = "rateLimitExceeded";

    int foldersBefore = srv.countFoldersNamed("sub403");
    std::vector<uint8_t> payload = {'a', 'b', 'c'};
    bool upOk = prov->Upload("100/200/blobs/sub403/new.sav", payload.data(), payload.size());
    EXPECT_TRUE(!upOk, "Upload must fail cleanly on HTTP 403");
    EXPECT_EQ(srv.metrics.createFolderCalls, 0, "HTTP 403 must NEVER trigger CreateFolder");
    EXPECT_EQ(srv.countFoldersNamed("sub403"), foldersBefore, "No duplicate/spurious folder created");

    // DownloadWithStatus must report Error (NOT Missing!) in a single path
    srv.metrics.reset();
    std::vector<uint8_t> dlOut;
    auto dlSt = prov->DownloadWithStatus("100/200/blobs/sub403/new.sav", dlOut);
    EXPECT_TRUE(dlSt == ICloudProvider::DownloadStatus::Error,
                "DownloadWithStatus must return Error on HTTP 403, not Missing");
    EXPECT_EQ(srv.metrics.listCalls, 5, "Only 1 retry cycle (5 attempts), no double CheckExists");

    // Non-retryable 403 (insufficientFilePermissions) must stop after 1 attempt
    srv.metrics.reset();
    srv.force403Reason = "insufficientFilePermissions";
    auto dlPerm = prov->DownloadWithStatus("100/200/blobs/sub403/new.sav", dlOut);
    EXPECT_TRUE(dlPerm == ICloudProvider::DownloadStatus::Error, "permission 403 returns Error");
    EXPECT_EQ(srv.metrics.listCalls, 1, "Non-retryable 403 must NOT retry 5 times");

    // TLS failure must stop after 1 attempt
    srv.force403OnList = false;
    srv.forceTlsFailure = true;
    srv.metrics.reset();
    auto dlTls = prov->DownloadWithStatus("100/200/blobs/other.sav", dlOut);
    EXPECT_TRUE(dlTls == ICloudProvider::DownloadStatus::Error, "TLS failure returns Error");
    EXPECT_EQ(srv.metrics.totalCalls, 1, "TLS failure must NOT retry");
}

// ── Test 3: Network disconnect / 503 recovery succeeds automatically ──
void TestTransientDisconnectRecovery() {
    MockDriveServer srv;
    srv.seedFile({"CloudRedirect", "100", "200"}, "state.cloudredirect", "{\"cn\":7}");
    auto prov = MakeTestProvider(srv);

    // First 2 calls drop connection (HTTP 0), 3rd succeeds
    srv.transientFailuresRemaining = 2;
    srv.transientFailureStatus = 0;
    std::vector<uint8_t> out;
    auto st = prov->DownloadWithStatus("100/200/state.cloudredirect", out);
    EXPECT_TRUE(st == ICloudProvider::DownloadStatus::Ok, "Should recover after 2 network disconnects");
    EXPECT_EQ(std::string(out.begin(), out.end()), "{\"cn\":7}", "Recovered content intact");

    // 503 server error recovery
    srv.transientFailuresRemaining = 2;
    srv.transientFailureStatus = 503;
    out.clear();
    st = prov->DownloadWithStatus("100/200/state.cloudredirect", out);
    EXPECT_TRUE(st == ICloudProvider::DownloadStatus::Ok, "Should recover after 2 HTTP 503s");
}

// ── Test 4: Conditional DownloadIfModified + remote edit + remote delete/recreate ──
void TestConditionalStatsPollingAndRemoteChanges() {
    MockDriveServer srv;
    std::string statsId = srv.seedFile({"CloudRedirect", "100", "0"},
                                       "stats.json", "{\"200\":{\"playtime\":{\"minutes_forever\":60}}}");
    auto prov = MakeTestProvider(srv);

    // Poll 1: initial fetch (discovers ID + version + downloads)
    std::vector<uint8_t> data;
    std::string ver;
    auto st = prov->DownloadIfModified("100/0/stats.json", "", data, ver);
    EXPECT_TRUE(st == ICloudProvider::ConditionalDownloadStatus::Ok, "Initial conditional download succeeds");
    EXPECT_TRUE(!ver.empty(), "Version token populated");

    // Polls 2..21 (20 unchanged polls): must ONLY do 5-unit metadata GET, ZERO downloads, ZERO lists!
    srv.metrics.reset();
    for (int i = 0; i < 20; ++i) {
        std::string nextVer;
        auto cst = prov->DownloadIfModified("100/0/stats.json", ver, data, nextVer);
        EXPECT_TRUE(cst == ICloudProvider::ConditionalDownloadStatus::NotModified,
                    "Unchanged stats.json must return NotModified");
    }
    EXPECT_EQ(srv.metrics.listCalls, 0, "Zero files.list calls on unchanged polls");
    EXPECT_EQ(srv.metrics.downloadCalls, 0, "Zero alt=media downloads on unchanged polls");
    EXPECT_EQ(srv.metrics.metaGetCalls, 20, "Exactly 20 lightweight metadata GETs");
    EXPECT_EQ(srv.metrics.quotaUnits(), 100, "20 polls cost only 100 quota units (5 each)");

    // Another device updates stats.json -> MUST be detected immediately on the next poll!
    srv.updateFileRemotely(statsId, "{\"200\":{\"playtime\":{\"minutes_forever\":95}}}");
    srv.metrics.reset();
    std::string newVer;
    st = prov->DownloadIfModified("100/0/stats.json", ver, data, newVer);
    EXPECT_TRUE(st == ICloudProvider::ConditionalDownloadStatus::Ok, "Remote edit must trigger fresh download");
    EXPECT_TRUE(std::string(data.begin(), data.end()).find("95") != std::string::npos,
                "Downloaded bytes contain another device's updated playtime");
    EXPECT_TRUE(newVer != ver, "Version token updated after remote change");
    EXPECT_EQ(srv.metrics.listCalls, 0, "Remote in-place update still needed zero files.list");
    ver = newVer;

    // Another device trashes old file and creates a brand new file with a new ID
    srv.trashFileRemotely(statsId);
    srv.seedFile({"CloudRedirect", "100", "0"},
                 "stats.json", "{\"200\":{\"playtime\":{\"minutes_forever\":140}}}");
    std::string recreatedVer;
    st = prov->DownloadIfModified("100/0/stats.json", ver, data, recreatedVer);
    EXPECT_TRUE(st == ICloudProvider::ConditionalDownloadStatus::Ok,
                "Trashed/recreated file must invalidate stale cached ID and fetch replacement");
    EXPECT_TRUE(std::string(data.begin(), data.end()).find("140") != std::string::npos,
                "Recreated file content fetched cleanly");
}

// ── Test 5: Shared cooldown coordinates concurrent callers on 429 + Retry-After ──
void TestSharedRateLimitCooldown() {
    MockDriveServer srv;
    srv.seedFile({"CloudRedirect", "100", "200"}, "a.txt", "aaa");
    srv.seedFile({"CloudRedirect", "100", "200"}, "b.txt", "bbb");

    // Use small real backoff (20ms) and verify Retry-After/cooldown delays concurrent caller
    auto prov = MakeTestProvider(srv, /*minSpacingMs=*/0, /*backoffBaseMs=*/40);
    std::vector<uint8_t> d;
    EXPECT_TRUE(prov->Download("100/200/a.txt", d), "warm a");
    EXPECT_TRUE(prov->Download("100/200/b.txt", d), "warm b");

    // Inject 1 HTTP 429 on first request; concurrent second request should wait for cooldown
    srv.transientFailuresRemaining = 1;
    srv.transientFailureStatus = 429;
    auto t0 = std::chrono::steady_clock::now();
    std::thread t1([&]() {
        std::vector<uint8_t> out;
        prov->Download("100/200/a.txt", out);
    });
    std::this_thread::sleep_for(std::chrono::milliseconds(5));
    std::vector<uint8_t> outB;
    bool okB = prov->Download("100/200/b.txt", outB);
    t1.join();
    auto elapsedMs = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - t0).count();
    EXPECT_TRUE(okB, "Concurrent download succeeds after cooldown");
    EXPECT_TRUE(elapsedMs >= 35, "Shared cooldown paused callers instead of hammering immediately");
}

// ── Test 6: RetrieveBlob SHA-verified cache hit + stale cache rejection + 403 safety ──
void TestRetrieveBlobCacheIntegrityAndRemoteChange() {
    namespace fs = std::filesystem;
    std::string tmp = "/tmp/cr_gdrive_test_cache_" + std::to_string((long long)time(nullptr));
    fs::remove_all(tmp);
    fs::create_directories(tmp);

    MockDriveServer srv;
    auto prov = MakeTestProvider(srv);
    GoogleDriveProvider* rawProv = prov.get();

    uint32_t acct = 555, app = 777;
    std::string v1 = "save-bytes-version-1";
    std::string sha1 = Sha1Hex(v1);
    srv.seedFile({"CloudRedirect", "555", "777", "blobs", "slot1.sav"}, sha1, v1);

    CloudStorage::CloudAppState st;
    st.cn = 1;
    CloudStorage::FileEntry fe;
    fe.sha = FileUtil::SHA1(reinterpret_cast<const uint8_t*>(v1.data()), v1.size());
    fe.size = v1.size();
    fe.timestamp = 1796500000;
    st.files["slot1.sav"] = fe;
    srv.seedFile({"CloudRedirect", "555", "777"}, "state.cloudredirect", CloudStorage::SerializeState(st));

    CloudWorkQueue::SetRetryBackoffUnitMs(0);
    CloudWorkQueue::SetWorkerThreadCount(1);
    CloudStorage::Init(tmp + "/", std::move(prov));
    LocalStorage::Init(tmp + "/storage/");
    LocalMetadataStore::Init(tmp + "/storage/");
    PendingOpsJournal::Init(tmp + "/storage/");
    LocalStorage::InitApp(acct, app);

    // Seed matching local cache
    LocalStorage::WriteFileNoIncrement(acct, app, "slot1.sav",
        reinterpret_cast<const uint8_t*>(v1.data()), v1.size());

    // 1. Warm cache + empty expectedShaHex (http_server path) -> MUST hit local cache (0 blob downloads!)
    srv.metrics.reset();
    bool found = false;
    auto got1 = CloudStorage::RetrieveBlob(acct, app, "slot1.sav", &found);
    EXPECT_TRUE(found, "Cached blob found");
    EXPECT_EQ(std::string(got1.begin(), got1.end()), v1, "Served exact cached bytes");
    // Only state.cloudredirect was downloaded (1 download), ZERO blob downloads!
    EXPECT_EQ(srv.metrics.downloadCalls, 1, "Zero blob downloads on SHA-verified cache hit");

    // 2. Corrupt local cache -> SHA mismatch MUST trigger fresh download from Drive!
    std::string corrupt = "CORRUPTED-LOCAL-BYTES";
    LocalStorage::WriteFileNoIncrement(acct, app, "slot1.sav",
        reinterpret_cast<const uint8_t*>(corrupt.data()), corrupt.size());
    srv.metrics.reset();
    found = false;
    auto got2 = CloudStorage::RetrieveBlob(acct, app, "slot1.sav", &found);
    EXPECT_TRUE(found, "Corrupt cache healed from cloud");
    EXPECT_EQ(std::string(got2.begin(), got2.end()), v1, "Never served corrupted local cache");
    EXPECT_TRUE(srv.metrics.downloadCalls >= 1, "Downloaded clean blob from cloud");

    // 3. Another device pushes v2 (new SHA + new CN in state.cloudredirect).
    // Wait out serve cache or fetch live via FetchCloudState to simulate fresh launch.
    std::string v2 = "save-bytes-version-2-from-other-pc";
    std::string sha2 = Sha1Hex(v2);
    srv.seedFile({"CloudRedirect", "555", "777", "blobs", "slot1.sav"}, sha2, v2);
    st.cn = 2;
    st.files["slot1.sav"].sha = FileUtil::SHA1(reinterpret_cast<const uint8_t*>(v2.data()), v2.size());
    st.files["slot1.sav"].size = v2.size();
    srv.seedFile({"CloudRedirect", "555", "777"}, "state.cloudredirect", CloudStorage::SerializeState(st));
    // Refresh live cloud state (what BeginSession/GetChangelist does before downloads)
    auto live = CloudStorage::FetchCloudState(acct, app);
    EXPECT_TRUE(live.status == CloudStorage::StateFetchStatus::Ok && live.state.cn == 2,
                "Live cloud state reflects other device's CN=2");

    found = false;
    auto got3 = CloudStorage::RetrieveBlob(acct, app, "slot1.sav", &found);
    EXPECT_TRUE(found, "Remote updated blob found");
    EXPECT_EQ(std::string(got3.begin(), got3.end()), v2,
              "Stale local cache rejected; remote device's v2 save served!");

    // 4. Cloud HTTP 403 during blob download with stale local cache MUST NOT serve stale bytes!
    LocalStorage::WriteFileNoIncrement(acct, app, "slot1.sav",
        reinterpret_cast<const uint8_t*>(v1.data()), v1.size()); // stale v1 on disk, cloud wants v2
    srv.force403OnDownload = true;
    srv.force403OnList = true;
    srv.metrics.reset();
    found = false;
    auto got4 = CloudStorage::RetrieveBlob(acct, app, "slot1.sav", &found);
    EXPECT_TRUE(!found && got4.empty(),
                "On cloud 403 with stale local cache, must refuse serving stale save");
    srv.force403OnDownload = false;
    srv.force403OnList = false;

    // 5. Failed background upload retries and recovers when provider recovers
    srv.transientFailuresRemaining = 1;
    srv.transientFailureStatus = 503;
    CloudWorkQueue::WorkItem wi;
    wi.type = CloudWorkQueue::WorkItem::Upload;
    wi.cloudPath = "555/777/blobs/retry_test.sav";
    wi.data = {'r', 'e', 't', 'r', 'y', 'o', 'k'};
    CloudWorkQueue::EnqueueWork(std::move(wi));
    EXPECT_TRUE(CloudWorkQueue::DrainQueueForApp(acct, app),
                "Background upload retries and succeeds after transient failure");
    std::vector<uint8_t> uploaded;
    EXPECT_TRUE(rawProv->Download("555/777/blobs/retry_test.sav", uploaded),
                "Retried upload is durable on Drive");
    EXPECT_EQ(std::string(uploaded.begin(), uploaded.end()), "retryok", "Uploaded bytes match");

    CloudStorage::Shutdown();
    fs::remove_all(tmp);
}

// ── Test 7: UploadBatch CAS dedup, zero extra list on new folders, and rollback ──
void TestUploadBatchEfficiencyAndRollback() {
    MockDriveServer srv;
    auto prov = MakeTestProvider(srv);

    // Seed 2 existing CAS blobs
    std::string ex0 = "existing-0", ex1 = "existing-1";
    std::string shaEx0 = Sha1Hex(ex0), shaEx1 = Sha1Hex(ex1);
    srv.seedFile({"CloudRedirect", "10", "20", "blobs", "ex0.sav"}, shaEx0, ex0);
    srv.seedFile({"CloudRedirect", "10", "20", "blobs", "ex1.sav"}, shaEx1, ex1);

    // Warm root/acct/app/blobs folders
    std::vector<ICloudProvider::FileInfo> listWarm;
    prov->ListChecked("10/20/blobs/", listWarm);

    std::vector<ICloudProvider::UploadItem> batch;
    for (int i = 0; i < 4; ++i) {
        std::string c = "new-blob-" + std::to_string(i);
        batch.push_back({"10/20/blobs/new" + std::to_string(i) + ".sav/" + Sha1Hex(c),
                         std::vector<uint8_t>(c.begin(), c.end())});
    }
    batch.push_back({"10/20/blobs/ex0.sav/" + shaEx0, std::vector<uint8_t>(ex0.begin(), ex0.end())});
    batch.push_back({"10/20/blobs/ex1.sav/" + shaEx1, std::vector<uint8_t>(ex1.begin(), ex1.end())});

    srv.metrics.reset();
    EXPECT_TRUE(prov->UploadBatch(batch), "UploadBatch succeeds");
    EXPECT_EQ(srv.metrics.uploadCalls, 4, "Only 4 new blobs uploaded; 2 existing CAS-skipped");
    EXPECT_EQ(srv.metrics.createFolderCalls, 4, "4 new blob folders created");
    // Folder lookups for 4 new folders (4 list) + 2 file lookups for existing blobs (2 list) = 6 list calls total!
    // (Baseline would have been 4*4 + 2 = 18 list calls!)
    EXPECT_TRUE(srv.metrics.listCalls <= 6, "Minimal files.list calls in UploadBatch");

    // Partial failure rollback test: fail 2nd upload -> 1st upload must be rolled back!
    std::string okBlob = "will-be-rolled-back", failBlob = "will-fail";
    std::string failSha = Sha1Hex(failBlob);
    srv.failUploadLeafName = failSha;
    std::vector<ICloudProvider::UploadItem> failBatch = {
        {"10/20/blobs/rb_ok.sav/" + Sha1Hex(okBlob), std::vector<uint8_t>(okBlob.begin(), okBlob.end())},
        {"10/20/blobs/rb_fail.sav/" + failSha, std::vector<uint8_t>(failBlob.begin(), failBlob.end())},
    };
    EXPECT_TRUE(!prov->UploadBatch(failBatch), "Batch with failed item must return false");
    srv.failUploadLeafName.clear();
    EXPECT_TRUE(prov->CheckExists("10/20/blobs/rb_ok.sav/" + Sha1Hex(okBlob)) == ICloudProvider::ExistsStatus::Missing,
                "Rolled-back blob removed cleanly");
    EXPECT_TRUE(prov->CheckExists("10/20/blobs/ex0.sav/" + shaEx0) == ICloudProvider::ExistsStatus::Exists,
                "Pre-existing CAS blob left intact during rollback");
}

// ── Test 8: Other providers (LocalDiskProvider) remain 100% compatible ──
void TestLocalDiskProviderCompatibility() {
    namespace fs = std::filesystem;
    std::string tmp = "/tmp/cr_localdisk_compat_" + std::to_string((long long)time(nullptr));
    fs::remove_all(tmp);
    fs::create_directories(tmp);

    LocalDiskProvider disk;
    EXPECT_TRUE(disk.Init(tmp), "LocalDiskProvider Init succeeds");

    std::vector<uint8_t> out;
    auto missingSt = disk.DownloadWithStatus("1/2/missing.sav", out);
    EXPECT_TRUE(missingSt == ICloudProvider::DownloadStatus::Missing,
                "Default DownloadWithStatus reports Missing on LocalDiskProvider");

    std::string payload = "local-disk-bytes";
    EXPECT_TRUE(disk.Upload("1/2/hello.sav",
                            reinterpret_cast<const uint8_t*>(payload.data()), payload.size()),
                "LocalDiskProvider Upload succeeds");

    std::string ver;
    auto condSt = disk.DownloadIfModified("1/2/hello.sav", "", out, ver);
    EXPECT_TRUE(condSt == ICloudProvider::ConditionalDownloadStatus::Ok,
                "Default DownloadIfModified succeeds on LocalDiskProvider");
    EXPECT_EQ(std::string(out.begin(), out.end()), payload, "LocalDiskProvider payload intact");

    disk.Shutdown();
    fs::remove_all(tmp);
}

// ── Test 9: StatsStore conditional pull skips unchanged & picks up remote changes ──
void TestStatsStoreConditionalPullAndDirtyProtection() {
    namespace fs = std::filesystem;
    std::string tmp = "/tmp/cr_stats_cond_" + std::to_string((long long)time(nullptr));
    fs::remove_all(tmp);
    fs::create_directories(tmp);

    StatsStore::ResetForTesting();
    MetadataSync::syncPlaytime.store(true);
    MetadataSync::syncAchievements.store(true);
    StatsStore::SetAccountIdProvider([]() -> uint32_t { return 900; });
    StatsStore::SetNamespacePredicate([](uint32_t id) { return id == 42; });
    StatsStore::Init(tmp + "/", "");

    int cloudDownloads = 0;
    std::string remoteVer = "v1";
    int remotePlaytime = 10;
    uint32_t remoteAchBits = 1; // bit 0 unlocked on other device

    StatsStore::SetCloudConditionalPull(
        [&](const std::string& knownVer,
            std::unordered_map<uint32_t, std::string>& out,
            std::string& outVer) -> StatsStore::CloudPullStatus {
            if (!knownVer.empty() && knownVer == remoteVer) {
                return StatsStore::CloudPullStatus::NotModified;
            }
            ++cloudDownloads;
            outVer = remoteVer;
            out[42] = "{\"achievements\":[{\"stat_id\":1,\"bits\":" + std::to_string(remoteAchBits)
                    + ",\"unlock_times\":[1796500100,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0]}],"
                    + "\"playtime\":{\"minutes_forever\":" + std::to_string(remotePlaytime)
                    + ",\"last_played\":1796500100,\"windows\":" + std::to_string(remotePlaytime)
                    + ",\"mac\":0,\"linux\":0,\"per_device\":{\"OTHER_PC\":{\"windows\":"
                    + std::to_string(remotePlaytime) + ",\"mac\":0,\"linux\":0}}}}";
            return StatsStore::CloudPullStatus::Updated;
        });

    // Initial refresh picks up remote playtime = 10 + achievement bit 0
    auto c1 = StatsStore::RefreshFromCloud({42});
    EXPECT_EQ(cloudDownloads, 1, "Initial pull downloaded once");
    EXPECT_EQ(c1.size(), 1u, "Initial pull reported changed app 42");
    EXPECT_EQ(StatsStore::GetPlaytime(42).minutesForever, 10u, "Playtime synced from remote");
    auto snap1 = StatsStore::Snapshot(42);
    EXPECT_TRUE(!snap1.achievements.empty() && (snap1.achievements[0].bits & 1u) == 1u,
                "Remote achievement bit 0 synced");

    // 5 unchanged refreshes -> ZERO downloads, ZERO changed reports!
    for (int i = 0; i < 5; ++i) {
        auto cn = StatsStore::RefreshFromCloud({42});
        EXPECT_EQ(cn.size(), 0u, "Unchanged refresh reports no change");
    }
    EXPECT_EQ(cloudDownloads, 1, "5 unchanged refreshes caused ZERO extra downloads");

    // Remote device advances playtime to 25 and unlocks achievement bit 1 -> picked up immediately!
    remoteVer = "v2";
    remotePlaytime = 25;
    remoteAchBits = 3; // bits 0 and 1 unlocked
    auto c2 = StatsStore::RefreshFromCloud({42});
    EXPECT_EQ(cloudDownloads, 2, "Changed version triggered download");
    EXPECT_EQ(c2.size(), 1u, "Remote playtime/achievement advance detected");
    EXPECT_EQ(StatsStore::GetPlaytime(42).minutesForever, 25u, "Remote playtime updated to 25");
    auto snap2 = StatsStore::Snapshot(42);
    EXPECT_TRUE(!snap2.achievements.empty() && (snap2.achievements[0].bits & 3u) == 3u,
                "Remote achievement bit 1 merged without losing bit 0");

    // MarkCloudBlobDirty smoke check (used when pushAll aborts on transient error)
    StatsStore::MarkCloudBlobDirty();

    StatsStore::ResetForTesting();
    fs::remove_all(tmp);
}

// ── Test 10: Shutdown interrupts long shared cooldowns immediately (<500ms) ──
void TestShutdownInterruptsCooldownImmediately() {
    MockDriveServer srv;
    srv.seedFile({"CloudRedirect", "100", "200"}, "a.txt", "aaa");
    auto prov = MakeTestProvider(srv, /*minSpacingMs=*/0, /*backoffBaseMs=*/10000);
    std::vector<uint8_t> warm;
    EXPECT_TRUE(prov->Download("100/200/a.txt", warm), "warm a.txt");

    // Force 429 with Retry-After: 10 so thread enters a 10s shared cooldown
    srv.transientFailuresRemaining = 5;
    srv.transientFailureStatus = 429;
    srv.retryAfterHeader = "10";

    auto t0 = std::chrono::steady_clock::now();
    std::thread caller([&]() {
        std::vector<uint8_t> out;
        prov->DownloadWithStatus("100/200/a.txt", out);
    });
    std::this_thread::sleep_for(std::chrono::milliseconds(50));
    prov->Shutdown();
    caller.join();
    auto elapsedMs = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - t0).count();
    EXPECT_TRUE(elapsedMs < 500,
                "CloudProviderBase::Shutdown must interrupt a 10s rate-limit cooldown immediately");

    // Also verify CloudWorkQueue::Shutdown wakes workers paused in long shared backoff
    MockDriveServer srv2;
    srv2.force403OnList = true;
    srv2.force403Reason = "insufficientFilePermissions"; // fail fast on 1st attempt
    auto prov2 = MakeTestProvider(srv2, /*minSpacingMs=*/0, /*backoffBaseMs=*/0);
    CloudWorkQueue::SetRetryBackoffUnitMs(5000); // 10s shared worker backoff after failure
    CloudWorkQueue::SetWorkerThreadCount(2);
    CloudWorkQueue::Init(prov2.get(), [](const std::string&) {});

    CloudWorkQueue::WorkItem wi;
    wi.type = CloudWorkQueue::WorkItem::Upload;
    wi.cloudPath = "100/200/blobs/slow_backoff.sav";
    wi.data = {'x'};
    CloudWorkQueue::EnqueueWork(std::move(wi));
    std::this_thread::sleep_for(std::chrono::milliseconds(60));

    auto q0 = std::chrono::steady_clock::now();
    CloudWorkQueue::Shutdown();
    auto qMs = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - q0).count();
    EXPECT_TRUE(qMs < 500,
                "CloudWorkQueue::Shutdown must not block on 10s shared worker backoff");
    CloudWorkQueue::SetRetryBackoffUnitMs(0);
}

// ── Test 11: OneDriveProvider behavioral compatibility (Upload/Download/404/429) ──
class MockOneDriveTransport : public IHttpTransport {
public:
    std::mutex mtx;
    std::map<std::string, std::string> files; // path -> bytes
    int fail429Remaining = 0;
    bool force500 = false;

    bool Init() override { m_ready = true; return true; }
    void Shutdown() override { m_ready = false; }
    bool IsReady() const override { return m_ready; }

    HttpUtil::HttpResp Request(const char* method, const char*,
                               const std::string& path,
                               const std::string& body,
                               const std::vector<std::string>&) override {
        std::lock_guard<std::mutex> lk(mtx);
        HttpUtil::HttpResp r;
        if (force500) { r.status = 500; return r; }
        if (fail429Remaining > 0) {
            --fail429Remaining;
            r.status = 429;
            return r;
        }
        std::string m(method);
        std::string key = NormalizeKey(path);
        if (m == "PUT" && path.find(":/content") != std::string::npos) {
            files[key] = body;
            filesById["od_1"] = body;
            r.status = 200;
            r.body = "{\"id\":\"od_1\"}";
            return r;
        }
        if (m == "GET") {
            auto it = files.find(key);
            if (it == files.end()) { r.status = 404; return r; }
            r.status = 200;
            r.body = "{\"id\":\"od_1\",\"size\":" + std::to_string(it->second.size()) + "}";
            return r;
        }
        if (m == "DELETE") {
            files.erase(key);
            r.status = 204;
            return r;
        }
        r.status = 400;
        return r;
    }

    HttpUtil::HttpResp RequestUrl(const char* method, const std::string& fullUrl,
                                  const std::string& body,
                                  const std::vector<std::string>& hdrs) override {
        // Strip scheme + host to extract path+query for the in-memory S3 handler.
        std::string path = fullUrl;
        size_t schemePos = path.find("://");
        if (schemePos != std::string::npos) {
            size_t slash = path.find('/', schemePos + 3);
            path = (slash != std::string::npos) ? path.substr(slash) : "/";
        }
        return Request(method, "", path, body, hdrs);
    }

    HttpUtil::HttpResp AuthenticatedGetWithRedirect(const std::string&,
                                                    const std::string& path,
                                                    const std::string&) override {
        std::lock_guard<std::mutex> lk(mtx);
        HttpUtil::HttpResp r;
        if (force500) { r.status = 500; return r; }
        auto idPos = path.find("/items/");
        if (idPos != std::string::npos) {
            size_t start = idPos + 7;
            size_t slash = path.find('/', start);
            std::string id = (slash != std::string::npos) ? path.substr(start, slash - start) : path.substr(start);
            auto it = filesById.find(id);
            if (it == filesById.end()) { r.status = 404; return r; }
            r.status = 200;
            r.body = it->second;
            return r;
        }
        auto it = files.find(NormalizeKey(path));
        if (it == files.end()) { r.status = 404; return r; }
        r.status = 200;
        r.body = it->second;
        return r;
    }

    std::map<std::string, std::string> filesById;

private:
    static std::string NormalizeKey(const std::string& path) {
        size_t pos = path.find("/root:/");
        if (pos == std::string::npos) return path;
        std::string sub = path.substr(pos + 7);
        size_t colon = sub.find(':');
        if (colon != std::string::npos) sub = sub.substr(0, colon);
        return sub;
    }
    bool m_ready = false;
};

void TestOneDriveBehavioralCompatibility() {
    auto transport = std::make_unique<MockOneDriveTransport>();
    MockOneDriveTransport* raw = transport.get();

    OneDriveProvider od;
    EXPECT_TRUE(od.InitForTesting(std::move(transport), std::make_unique<MockTokenStore>()),
                "OneDrive InitForTesting succeeds");
    od.SetTimingForTesting(0, 0);

    // Upload + DownloadWithStatus + DownloadIfModified
    std::string payload = "onedrive-save-bytes";
    EXPECT_TRUE(od.Upload("1/2/slot.sav",
                          reinterpret_cast<const uint8_t*>(payload.data()), payload.size()),
                "OneDrive Upload succeeds");

    std::vector<uint8_t> out;
    auto st = od.DownloadWithStatus("1/2/slot.sav", out);
    EXPECT_TRUE(st == ICloudProvider::DownloadStatus::Ok, "OneDrive DownloadWithStatus Ok");
    EXPECT_EQ(std::string(out.begin(), out.end()), payload, "OneDrive payload matches");

    std::string ver;
    auto cst = od.DownloadIfModified("1/2/slot.sav", "any", out, ver);
    EXPECT_TRUE(cst == ICloudProvider::ConditionalDownloadStatus::Ok,
                "OneDrive default DownloadIfModified downloads cleanly");

    // Confirmed 404 -> Missing
    auto miss = od.DownloadWithStatus("1/2/absent.sav", out);
    EXPECT_TRUE(miss == ICloudProvider::DownloadStatus::Missing,
                "OneDrive DownloadWithStatus reports Missing on 404");

    // 429 retry recovery on CheckExists
    raw->fail429Remaining = 2;
    EXPECT_TRUE(od.CheckExists("1/2/slot.sav") == ICloudProvider::ExistsStatus::Exists,
                "OneDrive CheckExists recovers from 429");

    // 500 error -> Error (not Missing)
    raw->force500 = true;
    auto err = od.DownloadWithStatus("1/2/slot.sav", out);
    EXPECT_TRUE(err == ICloudProvider::DownloadStatus::Error,
                "OneDrive DownloadWithStatus reports Error on HTTP 500");
    raw->force500 = false;

    od.Shutdown();
}

// ── Test 12: S3Provider & R2Provider behavioral compatibility ──
struct MockS3Store {
    std::mutex mtx;
    std::map<std::string, std::string> objects;
    int forceStatus = 0;
};

static MockS3Store* g_mockS3 = nullptr;
static std::string g_mockTokenJsonOverride;

class MockS3Transport : public IHttpTransport {
public:
    bool Init() override { m_ready = true; return true; }
    void Shutdown() override { m_ready = false; }
    bool IsReady() const override { return m_ready; }
    HttpUtil::HttpResp Request(const char* method, const char*,
                               const std::string& path,
                               const std::string& body,
                               const std::vector<std::string>&) override {
        HttpUtil::HttpResp r;
        if (!g_mockS3) { r.status = 500; return r; }
        std::lock_guard<std::mutex> lk(g_mockS3->mtx);
        if (g_mockS3->forceStatus != 0) { r.status = g_mockS3->forceStatus; return r; }
        std::string m(method);
        if (m == "GET" && path.find("?versioning") != std::string::npos) {
            r.status = 200;
            r.body = "<VersioningConfiguration/>";
            return r;
        }
        std::string key = path;
        size_t q = key.find('?');
        if (q != std::string::npos) key = key.substr(0, q);
        if (m == "PUT") {
            g_mockS3->objects[key] = body;
            r.status = 200;
            return r;
        }
        if (m == "GET") {
            auto it = g_mockS3->objects.find(key);
            if (it == g_mockS3->objects.end()) { r.status = 404; return r; }
            r.status = 200;
            r.body = it->second;
            return r;
        }
        if (m == "HEAD") {
            r.status = g_mockS3->objects.count(key) ? 200 : 404;
            return r;
        }
        if (m == "DELETE") {
            g_mockS3->objects.erase(key);
            r.status = 204;
            return r;
        }
        r.status = 400;
        return r;
    }
    HttpUtil::HttpResp RequestUrl(const char* method, const std::string& fullUrl,
                                  const std::string& body,
                                  const std::vector<std::string>& hdrs) override {
        // Strip scheme + host to extract path+query for the in-memory S3 handler.
        std::string path = fullUrl;
        size_t schemePos = path.find("://");
        if (schemePos != std::string::npos) {
            size_t slash = path.find('/', schemePos + 3);
            path = (slash != std::string::npos) ? path.substr(slash) : "/";
        }
        return Request(method, "", path, body, hdrs);
    }
    HttpUtil::HttpResp AuthenticatedGetWithRedirect(const std::string&, const std::string&,
                                                    const std::string&) override { return {}; }
private:
    bool m_ready = false;
};

void VerifyS3StyleProvider(ICloudProvider& prov, const char* label,
                           const std::string& credsJson) {
    MockS3Store s3;
    g_mockS3 = &s3;
    g_mockTokenJsonOverride = credsJson;

    EXPECT_TRUE(prov.Init("mock_s3_creds.json"), std::string(label) + " Init succeeds");

    std::vector<uint8_t> out;
    EXPECT_TRUE(prov.DownloadWithStatus("1/2/missing.sav", out) == ICloudProvider::DownloadStatus::Missing,
                std::string(label) + " DownloadWithStatus reports Missing on 404");

    std::string payload = std::string("payload-") + label;
    EXPECT_TRUE(prov.Upload("1/2/save.sav",
                            reinterpret_cast<const uint8_t*>(payload.data()), payload.size()),
                std::string(label) + " Upload succeeds");
    EXPECT_TRUE(prov.CheckExists("1/2/save.sav") == ICloudProvider::ExistsStatus::Exists,
                std::string(label) + " CheckExists returns Exists");

    std::string ver;
    auto cst = prov.DownloadIfModified("1/2/save.sav", "v0", out, ver);
    EXPECT_TRUE(cst == ICloudProvider::ConditionalDownloadStatus::Ok,
                std::string(label) + " DownloadIfModified succeeds");
    EXPECT_EQ(std::string(out.begin(), out.end()), payload,
              std::string(label) + " downloaded payload matches");

    s3.forceStatus = 403;
    EXPECT_TRUE(prov.DownloadWithStatus("1/2/save.sav", out) == ICloudProvider::DownloadStatus::Error,
                std::string(label) + " DownloadWithStatus reports Error on HTTP 403");
    s3.forceStatus = 0;

    EXPECT_TRUE(prov.Remove("1/2/save.sav"), std::string(label) + " Remove succeeds");
    EXPECT_TRUE(prov.CheckExists("1/2/save.sav") == ICloudProvider::ExistsStatus::Missing,
                std::string(label) + " CheckExists returns Missing after Remove");

    prov.Shutdown();
    g_mockS3 = nullptr;
    g_mockTokenJsonOverride.clear();
}

void TestAccountAppFolderPrefetchAndDuplicateSafety() {
    MockDriveServer srv;
    // Seed 10 existing apps under account 12345 (with both state.cloudredirect and cn.cloudredirect),
    // plus 1 duplicate folder pair for app 9999.
    for (int i = 0; i < 10; ++i) {
        std::string appStr = std::to_string(2000 + i);
        srv.seedFile({"CloudRedirect", "12345", appStr}, "state.cloudredirect", "state_" + appStr);
        srv.seedFile({"CloudRedirect", "12345", appStr}, "cn.cloudredirect", std::to_string(i + 1));
    }
    // Manually add two folders named "9999" under account 12345 to verify duplicate handling.
    std::string acctFolderId;
    {
        std::lock_guard<std::mutex> lk(srv.mtx);
        for (const auto& [id, e] : srv.entries) {
            if (e.isFolder && e.name == "12345") { acctFolderId = id; break; }
        }
        DriveEntry d1;
        d1.id = srv.newId();
        d1.name = "9999";
        d1.parentId = acctFolderId;
        d1.isFolder = true;
        d1.createdTime = "2026-01-01T00:00:00Z";
        srv.entries[d1.id] = d1;

        DriveEntry d2;
        d2.id = srv.newId();
        d2.name = "9999";
        d2.parentId = acctFolderId;
        d2.isFolder = true;
        d2.createdTime = "2026-01-02T00:00:00Z";
        srv.entries[d2.id] = d2;
    }

    auto prov = MakeTestProvider(srv);
    // Probe 50 apps: 10 exist on Drive (without stats.json), 40 have no folder at all.
    for (int i = 0; i < 50; ++i) {
        std::vector<uint8_t> out;
        auto st = prov->DownloadWithStatus("12345/" + std::to_string(2000 + i) + "/stats.json", out);
        EXPECT_TRUE(st == ICloudProvider::DownloadStatus::Missing,
                    "absent stats.json should report Missing");
    }
    // Expected listCalls:
    //   1 (CloudRedirect root) + 1 (account 12345) + 1 (account app-folder prefetch)
    //   + 1 (core metadata prefetch for all state.cloudredirect + stats.json) = 4 total!
    EXPECT_TRUE(srv.metrics.listCalls <= 4,
                "50-app probe with folder+metadata prefetch must stay <= 4 listCalls (got " +
                std::to_string(srv.metrics.listCalls) + ")");

    // Now download state.cloudredirect + cn.cloudredirect and CheckExists(cn.dat) for all 10 apps:
    // must use 0 extra files.list calls!
    int listsBeforeStates = srv.metrics.listCalls;
    for (int i = 0; i < 10; ++i) {
        std::vector<uint8_t> out;
        std::string appStr = std::to_string(2000 + i);
        auto st = prov->DownloadWithStatus("12345/" + appStr + "/state.cloudredirect", out);
        EXPECT_TRUE(st == ICloudProvider::DownloadStatus::Ok,
                    "prefetched state.cloudredirect must download cleanly");
        EXPECT_EQ(std::string(out.begin(), out.end()), "state_" + appStr,
                  "prefetched state.cloudredirect content must match");

        auto cnSt = prov->DownloadWithStatus("12345/" + appStr + "/cn.cloudredirect", out);
        EXPECT_TRUE(cnSt == ICloudProvider::DownloadStatus::Ok,
                    "prefetched cn.cloudredirect must download cleanly");
        EXPECT_EQ(std::string(out.begin(), out.end()), std::to_string(i + 1),
                  "prefetched cn.cloudredirect content must match");

        auto legacyCn = prov->CheckExists("12345/" + appStr + "/cn.dat");
        EXPECT_TRUE(legacyCn == ICloudProvider::ExistsStatus::Missing,
                    "absent legacy cn.dat must report Missing without extra files.list");
    }
    EXPECT_EQ(srv.metrics.listCalls, listsBeforeStates,
              "downloading 10 state+cn files and checking 10 cn.dat files must use 0 extra files.list calls");

    // Duplicate app folder "9999" must not be negative-cached; accessing it triggers direct lookup.
    std::vector<uint8_t> dupOut;
    auto dupSt = prov->DownloadWithStatus("12345/9999/stats.json", dupOut);
    EXPECT_TRUE(dupSt == ICloudProvider::DownloadStatus::Missing,
                "duplicate folder access should resolve cleanly and report missing stats.json");

    // Verify missing subfolder negative cache: probing 10 missing Playtime bins hits
    // "blobs" subfolder lookup once instead of 10 times.
    int beforePlaytimeLists = srv.metrics.listCalls;
    for (int i = 0; i < 10; ++i) {
        std::vector<uint8_t> out;
        prov->DownloadWithStatus("12345/0/blobs/Playtime/" + std::to_string(3000 + i) + ".bin", out);
    }
    int playtimeLists = srv.metrics.listCalls - beforePlaytimeLists;
    EXPECT_TRUE(playtimeLists <= 2,
                "repeated missing Playtime subfolder probes must be negative-cached (got " +
                std::to_string(playtimeLists) + ")");

    prov->Shutdown();
}

void TestStatsStoreSeedNonBlockingAndLegacyMarkers() {
    auto tmpRoot = std::filesystem::temp_directory_path() / "cr_stats_seed_marker_test";
    std::error_code ec;
    std::filesystem::remove_all(tmpRoot, ec);
    std::filesystem::create_directories(tmpRoot, ec);

    StatsStore::ResetForTesting();
    StatsStore::Init(tmpRoot.string(), "");
    StatsStore::SetAccountIdProvider([]() -> uint32_t { return 77777; });
    StatsStore::SetNamespacePredicate([](uint32_t) { return true; });

    std::atomic<int> calls1001{0}, calls1002{0}, calls1003{0};
    std::atomic<bool> fail1003{true};
    std::atomic<bool> legacy1001Finished{false};

    StatsStore::SetCloudProvider(
        [](std::unordered_map<uint32_t, std::string>& out) -> bool {
            out.clear();
            return true;
        },
        [](const std::unordered_map<uint32_t, std::string>&) {},
        nullptr,
        nullptr);
    StatsStore::SetCloudLegacyCheckedPull(
        [&](uint32_t appId, std::string& outJson) -> StatsStore::LegacyPullStatus {
            if (appId == 1001) {
                calls1001.fetch_add(1);
                std::this_thread::sleep_for(std::chrono::milliseconds(180));
                outJson = "{\"playtime\":{\"forever\":45,\"last_two_weeks\":45,\"last_played\":1700000000,\"windows\":45,\"mac\":0,\"linux\":0}}";
                legacy1001Finished.store(true);
                return StatsStore::LegacyPullStatus::Found;
            }
            if (appId == 1002) {
                calls1002.fetch_add(1);
                return StatsStore::LegacyPullStatus::Missing;
            }
            if (appId == 1003) {
                calls1003.fetch_add(1);
                if (fail1003.load()) return StatsStore::LegacyPullStatus::Error;
                outJson = "{\"playtime\":{\"forever\":90,\"last_two_weeks\":90,\"last_played\":1700000000,\"windows\":90,\"mac\":0,\"linux\":0}}";
                return StatsStore::LegacyPullStatus::Found;
            }
            return StatsStore::LegacyPullStatus::Missing;
        });

    std::vector<uint32_t> apps = {1001, 1002, 1003};
    std::thread seedThread([&]() { StatsStore::SeedApps(apps); });

    // WaitForSeed must unblock BEFORE the slow legacy migration sleep finishes.
    EXPECT_TRUE(StatsStore::WaitForSeed(2000), "WaitForSeed must succeed promptly");
    EXPECT_TRUE(!legacy1001Finished.load(),
                "WaitForSeed must release before background MigrateLegacyBlobs finishes");
    seedThread.join();

    EXPECT_EQ(calls1001.load(), 1, "first launch queries legacy 1001 once");
    EXPECT_EQ(calls1002.load(), 1, "first launch queries legacy 1002 once");
    EXPECT_EQ(calls1003.load(), 1, "first launch queries legacy 1003 once");
    EXPECT_EQ(StatsStore::Snapshot(1001).playtime.minutesForever, (uint32_t)45,
              "migrated legacy app 1001 playtime merged into live cache");

    // Simulate a second Steam launch (fresh in-memory store, same disk markers).
    fail1003.store(false);
    StatsStore::ResetForTesting();
    StatsStore::Init(tmpRoot.string(), "");
    StatsStore::SetAccountIdProvider([]() -> uint32_t { return 77777; });
    StatsStore::SetNamespacePredicate([](uint32_t) { return true; });
    StatsStore::SetCloudProvider(
        [](std::unordered_map<uint32_t, std::string>& out) -> bool {
            out.clear();
            return true;
        },
        [](const std::unordered_map<uint32_t, std::string>&) {},
        nullptr,
        nullptr);
    StatsStore::SetCloudLegacyCheckedPull(
        [&](uint32_t appId, std::string& outJson) -> StatsStore::LegacyPullStatus {
            if (appId == 1001) { calls1001.fetch_add(1); return StatsStore::LegacyPullStatus::Missing; }
            if (appId == 1002) { calls1002.fetch_add(1); return StatsStore::LegacyPullStatus::Missing; }
            if (appId == 1003) {
                calls1003.fetch_add(1);
                outJson = "{\"playtime\":{\"forever\":90,\"last_two_weeks\":90,\"last_played\":1700000000,\"windows\":90,\"mac\":0,\"linux\":0}}";
                return StatsStore::LegacyPullStatus::Found;
            }
            return StatsStore::LegacyPullStatus::Missing;
        });

    StatsStore::SeedApps(apps);
    EXPECT_EQ(calls1001.load(), 1, "already-migrated app 1001 must NOT be re-queried on next launch");
    EXPECT_EQ(calls1002.load(), 1, "confirmed-missing app 1002 must NOT be re-queried on next launch");
    EXPECT_EQ(calls1003.load(), 2, "transient-error app 1003 MUST be retried on next launch");
    EXPECT_EQ(StatsStore::Snapshot(1003).playtime.minutesForever, (uint32_t)90,
              "retried app 1003 legacy playtime recovered after transient error clears");

    StatsStore::ResetForTesting();
    std::filesystem::remove_all(tmpRoot, ec);
}

void TestPersistentFolderCacheSelfHealingAndAccountIsolation() {
    auto tmpDir = std::filesystem::temp_directory_path() / "cr_gdrive_folder_cache_test";
    std::error_code ec;
    std::filesystem::remove_all(tmpDir, ec);
    std::filesystem::create_directories(tmpDir, ec);
    std::string tokenPath = (tmpDir / "tokens_gdrive.json").string();
    std::string cachePath = (tmpDir / "gdrive_folder_cache.json").string();

    MockDriveServer srv;
    for (int i = 0; i < 5; ++i) {
        std::string appStr = std::to_string(5000 + i);
        srv.seedFile({"CloudRedirect", "777", appStr}, "state.cloudredirect", "v1_" + appStr);
    }

    // Launch 1: cold start discovers root + account folders and writes disk cache.
    {
        auto p1 = std::make_unique<GoogleDriveProvider>();
        p1->InitForTesting(std::make_unique<MockTransport>(&srv),
                           std::make_unique<MockTokenStore>("refresh_account_A"),
                           tokenPath);
        p1->SetTimingForTesting(0, 0);
        std::vector<uint8_t> out;
        EXPECT_TRUE(p1->DownloadWithStatus("777/5000/state.cloudredirect", out) ==
                        ICloudProvider::DownloadStatus::Ok,
                    "cold start download succeeds");
        p1->Shutdown();
    }
    EXPECT_TRUE(std::filesystem::exists(cachePath), "persistent folder cache file created");
    {
        std::ifstream cf(cachePath);
        std::string raw((std::istreambuf_iterator<char>(cf)), std::istreambuf_iterator<char>());
        EXPECT_TRUE(raw.find("refresh_account_A") == std::string::npos,
                    "folder cache must NEVER contain raw refresh token");
    }

    // Launch 2: warm start reuses disk-cached root + account IDs -> ONLY 2 files.list total
    // (1 account app-folder prefetch + 1 core metadata prefetch), saving 200 quota units!
    int listsBeforeWarm = srv.metrics.listCalls;
    {
        auto p2 = std::make_unique<GoogleDriveProvider>();
        p2->InitForTesting(std::make_unique<MockTransport>(&srv),
                           std::make_unique<MockTokenStore>("refresh_account_A"),
                           tokenPath);
        p2->SetTimingForTesting(0, 0);
        for (int i = 0; i < 5; ++i) {
            std::vector<uint8_t> out;
            std::string appStr = std::to_string(5000 + i);
            EXPECT_TRUE(p2->DownloadWithStatus("777/" + appStr + "/state.cloudredirect", out) ==
                            ICloudProvider::DownloadStatus::Ok,
                        "warm start download succeeds");
            EXPECT_EQ(std::string(out.begin(), out.end()), "v1_" + appStr,
                      "warm start content matches");
        }
        p2->Shutdown();
    }
    int warmLists = srv.metrics.listCalls - listsBeforeWarm;
    EXPECT_EQ(warmLists, 2, "warm start across 5 apps must use exactly 2 files.list calls");

    // Self-healing test: trash old account folder on Drive and recreate a new one with fresh saves.
    std::string oldAcctId;
    {
        std::lock_guard<std::mutex> lk(srv.mtx);
        for (auto& [id, e] : srv.entries) {
            if (e.isFolder && e.name == "777" && !e.trashed) {
                oldAcctId = id;
                e.trashed = true;
            } else if (!e.trashed && e.parentId == oldAcctId) {
                e.trashed = true;
            }
        }
        // Trash old children under oldAcctId as well.
        for (auto& [id, e] : srv.entries) {
            if (e.parentId == oldAcctId) e.trashed = true;
        }
    }
    srv.seedFile({"CloudRedirect", "777", "5000"}, "state.cloudredirect", "recreated_5000");

    {
        auto p3 = std::make_unique<GoogleDriveProvider>();
        p3->InitForTesting(std::make_unique<MockTransport>(&srv),
                           std::make_unique<MockTokenStore>("refresh_account_A"),
                           tokenPath);
        p3->SetTimingForTesting(0, 0);
        std::vector<uint8_t> out;
        EXPECT_TRUE(p3->DownloadWithStatus("777/5000/state.cloudredirect", out) ==
                        ICloudProvider::DownloadStatus::Ok,
                    "stale disk-cached account folder must self-heal when trashed on Drive");
        EXPECT_EQ(std::string(out.begin(), out.end()), "recreated_5000",
                  "self-healed lookup must fetch recreated save state");
        p3->Shutdown();
    }

    // Account isolation test: a different refresh token must ignore account A's cached IDs.
    int listsBeforeOtherAccount = srv.metrics.listCalls;
    {
        auto p4 = std::make_unique<GoogleDriveProvider>();
        p4->InitForTesting(std::make_unique<MockTransport>(&srv),
                           std::make_unique<MockTokenStore>("refresh_account_B"),
                           tokenPath);
        p4->SetTimingForTesting(0, 0);
        std::vector<uint8_t> out;
        EXPECT_TRUE(p4->DownloadWithStatus("777/5000/state.cloudredirect", out) ==
                        ICloudProvider::DownloadStatus::Ok,
                    "different Google account resolves cleanly");
        p4->Shutdown();
    }
    int otherAcctLists = srv.metrics.listCalls - listsBeforeOtherAccount;
    EXPECT_TRUE(otherAcctLists >= 4,
                "different Google account must ignore another account's folder cache (got " +
                std::to_string(otherAcctLists) + ")");

    std::filesystem::remove_all(tmpDir, ec);
}

void TestLegacyPlaytimeCheckedMarkers() {
    auto tmpRoot = std::filesystem::temp_directory_path() / "cr_stats_pt_marker_test";
    std::error_code ec;
    std::filesystem::remove_all(tmpRoot, ec);
    std::filesystem::create_directories(tmpRoot, ec);

    std::atomic<int> calls2001{0}, calls2002{0};
    std::atomic<bool> fail2002{true};

    auto setup = [&]() {
        StatsStore::ResetForTesting();
        StatsStore::Init(tmpRoot.string(), "");
        StatsStore::SetAccountIdProvider([]() -> uint32_t { return 88888; });
        StatsStore::SetNamespacePredicate([](uint32_t) { return true; });
        StatsStore::SetCloudProvider(
            [](std::unordered_map<uint32_t, std::string>& out) -> bool { out.clear(); return true; },
            [](const std::unordered_map<uint32_t, std::string>&) {},
            nullptr, nullptr);
        StatsStore::SetCloudLegacyPlaytimeCheckedPull(
            [&](uint32_t appId, std::string& outJson) -> StatsStore::LegacyPullStatus {
                if (appId == 2001) {
                    calls2001.fetch_add(1);
                    return StatsStore::LegacyPullStatus::Missing;
                }
                if (appId == 2002) {
                    calls2002.fetch_add(1);
                    if (fail2002.load()) return StatsStore::LegacyPullStatus::Error;
                    outJson = "{\"LastPlayed\":\"1700000000\",\"Playtime\":\"77\",\"Playtime2wks\":\"12\"}";
                    return StatsStore::LegacyPullStatus::Found;
                }
                return StatsStore::LegacyPullStatus::Missing;
            });
    };

    std::vector<uint32_t> apps = {2001, 2002};
    setup();
    StatsStore::SeedApps(apps);
    EXPECT_EQ(calls2001.load(), 1, "first launch probes playtime 2001 once");
    EXPECT_EQ(calls2002.load(), 1, "first launch probes playtime 2002 once");

    // Second launch: 2001 was confirmed Missing -> 0 calls; 2002 had Error -> retried and recovered!
    fail2002.store(false);
    setup();
    StatsStore::SeedApps(apps);
    EXPECT_EQ(calls2001.load(), 1, "confirmed-missing legacy playtime must mark done on launch 1");
    EXPECT_EQ(calls2002.load(), 2, "transient-error legacy playtime must retry on launch 2");
    EXPECT_EQ(StatsStore::Snapshot(2002).playtime.minutesForever, (uint32_t)77,
              "recovered legacy playtime minutes preserved");

    // Third launch: both 2001 and 2002 are done -> 0 calls!
    setup();
    StatsStore::SeedApps(apps);
    EXPECT_EQ(calls2001.load(), 1, "2001 stays done on launch 3");
    EXPECT_EQ(calls2002.load(), 2, "2002 stays done on launch 3");

    StatsStore::ResetForTesting();
    std::filesystem::remove_all(tmpRoot, ec);
}

void TestS3AndR2BehavioralCompatibility() {
    S3Provider s3;
    VerifyS3StyleProvider(
        s3, "S3Provider",
        "{\"access_key_id\":\"AKIA_TEST\",\"secret_access_key\":\"SECRET_TEST\","
        "\"bucket\":\"cr-saves\",\"endpoint\":\"s3.us-east-1.amazonaws.com\",\"region\":\"us-east-1\"}");

    R2Provider r2;
    VerifyS3StyleProvider(
        r2, "R2Provider",
        "{\"account_id\":\"0123456789abcdef0123456789abcdef\",\"access_key_id\":\"R2_KEY\",\"secret_access_key\":\"R2_SECRET\","
        "\"bucket\":\"cr-r2-saves\"}");
}

// ── Custom Google OAuth Regression Tests ────────────────────────────────────

void TestCustomOAuthValidationAndJsonParsing() {
    const std::string validCid = "123456789012-abcDEF_0123-xyz.apps.googleusercontent.com";
    EXPECT_TRUE(GoogleDriveProvider::ValidateCustomClientId(validCid),
                "valid Desktop OAuth client_id accepted");
    EXPECT_TRUE(!GoogleDriveProvider::ValidateCustomClientId(""),
                "empty client_id rejected");
    EXPECT_TRUE(!GoogleDriveProvider::ValidateCustomClientId("not-a-google-id.example.com"),
                "non-google suffix rejected");
    EXPECT_TRUE(!GoogleDriveProvider::ValidateCustomClientId(".apps.googleusercontent.com"),
                "empty prefix before suffix rejected");
    EXPECT_TRUE(!GoogleDriveProvider::ValidateCustomClientId("12345 bad.apps.googleusercontent.com"),
                "whitespace in client_id rejected");
    EXPECT_TRUE(!GoogleDriveProvider::ValidateCustomClientId("12345\n.apps.googleusercontent.com"),
                "newline in client_id rejected");

    const std::string hashA = GoogleDriveProvider::ComputeOAuthClientHash(validCid);
    const std::string hashA2 = GoogleDriveProvider::ComputeOAuthClientHash(validCid);
    const std::string hashDef = GoogleDriveProvider::ComputeOAuthClientHash(GoogleDriveProvider::DefaultClientId());
    EXPECT_EQ(hashA.size(), (size_t)16, "OAuth client hash must be 16 lowercase hex chars");
    EXPECT_EQ(hashA, hashA2, "OAuth client hash must be deterministic");
    EXPECT_TRUE(hashA != hashDef, "custom client hash must differ from default client hash");

    const std::string masked = GoogleDriveProvider::MaskClientIdForLog(validCid);
    EXPECT_TRUE(masked.find("abcDEF_0123") == std::string::npos,
                "masked client_id must hide middle characters");
    EXPECT_TRUE(masked.find("...") != std::string::npos && masked.size() < validCid.size(),
                "masked client_id is shortened with ellipsis");

    // Google Cloud Desktop ("installed") JSON
    std::string cid, csec;
    const std::string installedJson =
        "{\"installed\":{\"client_id\":\"99887766-desktop123.apps.googleusercontent.com\","
        "\"client_secret\":\"GOCSPX-secret-desktop\",\"auth_uri\":\"https://accounts.google.com/o/oauth2/auth\"}}";
    EXPECT_TRUE(GoogleDriveProvider::ParseGoogleOAuthJson(installedJson, cid, csec),
                "installed Google OAuth JSON parsed");
    EXPECT_EQ(cid, "99887766-desktop123.apps.googleusercontent.com", "installed client_id extracted");
    EXPECT_EQ(csec, "GOCSPX-secret-desktop", "installed client_secret extracted");

    // Google Cloud Web ("web") JSON
    const std::string webJson =
        "{\"web\":{\"client_id\":\"55443322-webapp456.apps.googleusercontent.com\","
        "\"client_secret\":\"GOCSPX-secret-web\"}}";
    EXPECT_TRUE(GoogleDriveProvider::ParseGoogleOAuthJson(webJson, cid, csec),
                "web Google OAuth JSON parsed");
    EXPECT_EQ(cid, "55443322-webapp456.apps.googleusercontent.com", "web client_id extracted");

    // Plain object JSON (saved by CloudRedirect in gdrive_oauth_client.json)
    const std::string plainJson =
        "{\"client_id\":\"11223344-plain789.apps.googleusercontent.com\",\"client_secret\":\"GOCSPX-plain\"}";
    EXPECT_TRUE(GoogleDriveProvider::ParseGoogleOAuthJson(plainJson, cid, csec),
                "plain OAuth JSON parsed");
    EXPECT_EQ(cid, "11223344-plain789.apps.googleusercontent.com", "plain client_id extracted");

    // Invalid JSON inputs
    EXPECT_TRUE(!GoogleDriveProvider::ParseGoogleOAuthJson("{not json", cid, csec),
                "malformed JSON rejected");
    EXPECT_TRUE(!GoogleDriveProvider::ParseGoogleOAuthJson("{\"installed\":{\"client_id\":\"bad\"}}", cid, csec),
                "invalid client_id inside installed JSON rejected");
    EXPECT_TRUE(!GoogleDriveProvider::ParseGoogleOAuthJson("{\"installed\":{\"client_secret\":\"only\"}}", cid, csec),
                "missing client_id rejected");
}

void TestCustomOAuthConfigResolutionAndFailClosed() {
    auto tmpDir = std::filesystem::temp_directory_path() / "cr_custom_oauth_cfg_test";
    std::error_code ec;
    std::filesystem::remove_all(tmpDir, ec);
    std::filesystem::create_directories(tmpDir, ec);

    const std::string cfgDir = tmpDir.string();
    const std::string cfgPath = (tmpDir / "config.json").string();
    const std::string credPath = (tmpDir / "gdrive_oauth_client.json").string();
    auto writeText = [](const std::string& p, const std::string& s) {
        std::ofstream f(p, std::ios::binary | std::ios::trunc);
        f.write(s.data(), (std::streamsize)s.size());
    };

    // 1. Upgrade compatibility: legacy config.json with no gdrive_oauth_mode -> default OAuth.
    const std::string legacyCfg = "{\"provider\":\"gdrive\"}";
    writeText(cfgPath, legacyCfg);
    GoogleDriveProvider::OAuthClientConfig oauthCfg;
    std::string err;
    EXPECT_TRUE(GoogleDriveProvider::LoadActiveOAuthConfig(cfgDir, "", nullptr, oauthCfg, &err),
                "legacy config without gdrive_oauth_mode loads default OAuth");
    EXPECT_TRUE(!oauthCfg.isCustom, "legacy config uses default mode");
    EXPECT_EQ(oauthCfg.clientId, GoogleDriveProvider::DefaultClientId(), "legacy config uses default client ID");

    std::string resolvedDefault = ResolveProviderTokenPath(cfgDir, legacyCfg, "gdrive");
    EXPECT_TRUE(resolvedDefault.find("tokens_gdrive.json") != std::string::npos ||
                resolvedDefault.find("google_tokens.json") != std::string::npos,
                "default mode resolves default token filename");

    // 2. Fail closed when gdrive_oauth_mode == "custom" but gdrive_oauth_client.json is missing.
    const std::string customCfg = "{\"provider\":\"gdrive\",\"gdrive_oauth_mode\":\"custom\"}";
    writeText(cfgPath, customCfg);
    EXPECT_TRUE(!GoogleDriveProvider::LoadActiveOAuthConfig(cfgDir, "", nullptr, oauthCfg, &err),
                "custom mode without credentials file must fail closed");
    EXPECT_EQ(ResolveProviderTokenPath(cfgDir, customCfg, "gdrive"), "",
              "ResolveProviderTokenPath must fail closed (never fall back to default token) when custom creds missing");

    // 3. Fail closed when gdrive_oauth_client.json is corrupted/invalid.
    writeText(credPath, "{\"client_id\":\"bad-id\",\"client_secret\":\"x\"}");
    EXPECT_TRUE(!GoogleDriveProvider::LoadActiveOAuthConfig(cfgDir, "", nullptr, oauthCfg, &err),
                "custom mode with invalid client_id must fail closed");
    EXPECT_EQ(ResolveProviderTokenPath(cfgDir, customCfg, "gdrive"), "",
              "ResolveProviderTokenPath fails closed on invalid custom credentials");

    // 4. Fail closed on unknown gdrive_oauth_mode.
    const std::string mysteryCfg = "{\"provider\":\"gdrive\",\"gdrive_oauth_mode\":\"mystery\"}";
    writeText(cfgPath, mysteryCfg);
    EXPECT_TRUE(!GoogleDriveProvider::LoadActiveOAuthConfig(cfgDir, "", nullptr, oauthCfg, &err),
                "unknown gdrive_oauth_mode must fail closed");

    // 5. Valid custom credentials resolve isolated token path with client hash8.
    const std::string customCid = "777777777777-mycustomapp.apps.googleusercontent.com";
    const std::string customHash8 = GoogleDriveProvider::ComputeOAuthClientHash(customCid).substr(0, 8);
    writeText(cfgPath, customCfg);
    writeText(credPath, "{\"client_id\":\"" + customCid + "\",\"client_secret\":\"GOCSPX-custom-sec\"}");
    EXPECT_TRUE(GoogleDriveProvider::LoadActiveOAuthConfig(cfgDir, "", nullptr, oauthCfg, &err),
                "valid custom credentials load cleanly");
    EXPECT_TRUE(oauthCfg.isCustom, "custom flag set");
    EXPECT_EQ(oauthCfg.clientId, customCid, "custom client_id loaded");
    EXPECT_EQ(oauthCfg.clientSecret, "GOCSPX-custom-sec", "custom client_secret loaded");

    std::string resolvedCustom = ResolveProviderTokenPath(cfgDir, customCfg, "gdrive");
    EXPECT_TRUE(resolvedCustom.find("custom_" + customHash8 + ".json") != std::string::npos,
                "custom mode resolves isolated token file with client hash8 (got " + resolvedCustom + ")");
    EXPECT_TRUE(resolvedCustom != resolvedDefault,
                "custom token path must differ from default token path");

    // 6. Safe rollback to default mode immediately restores default token path.
    const std::string defaultCfg = "{\"provider\":\"gdrive\",\"gdrive_oauth_mode\":\"default\"}";
    writeText(cfgPath, defaultCfg);
    EXPECT_TRUE(GoogleDriveProvider::LoadActiveOAuthConfig(cfgDir, "", nullptr, oauthCfg, &err),
                "rollback to default mode succeeds");
    EXPECT_TRUE(!oauthCfg.isCustom, "rollback restores default mode");
    EXPECT_EQ(ResolveProviderTokenPath(cfgDir, defaultCfg, "gdrive"), resolvedDefault,
              "rollback restores default token path cleanly");

    std::filesystem::remove_all(tmpDir, ec);
}

void TestCustomOAuthTokenBindingAndRefresh() {
    class RefreshCaptureTransport : public IHttpTransport {
    public:
        std::string lastRefreshHost;
        std::string lastRefreshPath;
        std::string lastRefreshBody;
        int refreshCount = 0;
        bool failRefresh = false;

        bool Init() override { m_ready = true; return true; }
        void Shutdown() override { m_ready = false; }
        bool IsReady() const override { return m_ready; }
        HttpUtil::HttpResp Request(const char* method, const char* host,
                                   const std::string& path,
                                   const std::string& body,
                                   const std::vector<std::string>&) override {
            HttpUtil::HttpResp r;
            if (std::string(method) == "POST" && std::string(host) == "oauth2.googleapis.com") {
                refreshCount++;
                lastRefreshHost = host;
                lastRefreshPath = path;
                lastRefreshBody = body;
                if (failRefresh) {
                    r.status = 400;
                    r.body = "{\"error\":\"invalid_client\"}";
                } else {
                    r.status = 200;
                    r.body = "{\"access_token\":\"fresh_custom_access\",\"expires_in\":3600}";
                }
                return r;
            }
            r.status = 200;
            r.body = "{\"files\":[]}";
            return r;
        }
        HttpUtil::HttpResp RequestUrl(const char*, const std::string&, const std::string&,
                                      const std::vector<std::string>&) override { return {}; }
        HttpUtil::HttpResp AuthenticatedGetWithRedirect(const std::string&, const std::string&,
                                                        const std::string&) override { return {}; }
    private:
        bool m_ready = false;
    };

    class InMemoryTokenStore : public ITokenStore {
    public:
        explicit InMemoryTokenStore(std::string initial) : m_data(std::move(initial)) {}
        std::string Read(const std::string&) override { return m_data; }
        bool Write(const std::string&, const std::string& content) override {
            m_data = content;
            writeCount++;
            return true;
        }
        bool IsEncryptionAvailable() const override { return true; }
        std::string m_data;
        int writeCount = 0;
    };

    const std::string cidA = "111111111111-clienta.apps.googleusercontent.com";
    const std::string secA = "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n";
    const std::string hashA = GoogleDriveProvider::ComputeOAuthClientHash(cidA);
    const std::string cidB = "222222222222-clientb.apps.googleusercontent.com";
    const std::string secB = "GOCSPX-secret-B";

    // 1. Default mode accepts legacy token without oauth_client_hash (upgrade compatibility).
    {
        auto p = std::make_unique<GoogleDriveProvider>();
        p->SetOAuthClientForTesting(false, "", "");
        auto* transport = new RefreshCaptureTransport();
        auto* store = new InMemoryTokenStore(
            "{\"access_token\":\"old_tok\",\"refresh_token\":\"def_ref\",\"expires_at\":4102444800}");
        EXPECT_TRUE(p->InitForTesting(std::unique_ptr<IHttpTransport>(transport),
                                      std::unique_ptr<ITokenStore>(store)),
                    "default mode accepts legacy token without oauth_client_hash");
        EXPECT_EQ(p->StorageScopeKey(), "gdrive:default", "default scope key");
        p->Shutdown();
    }

    // 2. Default mode REJECTS a token bound to a custom client.
    {
        auto p = std::make_unique<GoogleDriveProvider>();
        p->SetOAuthClientForTesting(false, "", "");
        auto* transport = new RefreshCaptureTransport();
        auto* store = new InMemoryTokenStore(
            "{\"access_token\":\"tok\",\"refresh_token\":\"cust_ref\",\"expires_at\":4102444800,"
            "\"oauth_client_hash\":\"" + hashA + "\"}");
        EXPECT_TRUE(p->InitForTesting(std::unique_ptr<IHttpTransport>(transport),
                                      std::unique_ptr<ITokenStore>(store)),
                    "default mode transport initializes");
        EXPECT_TRUE(!p->IsAuthenticated(),
                    "default mode must reject custom-bound token (unauthenticated)");
        std::vector<uint8_t> out;
        EXPECT_TRUE(p->DownloadWithStatus("777/100/state.cloudredirect", out) ==
                        ICloudProvider::DownloadStatus::Error,
                    "default mode refuses API calls with rejected custom-bound token");
        EXPECT_EQ(transport->refreshCount, 0, "rejected custom-bound token must never trigger refresh");
        p->Shutdown();
    }

    // 3. Custom mode REJECTS a legacy default token (missing oauth_client_hash).
    {
        auto p = std::make_unique<GoogleDriveProvider>();
        p->SetOAuthClientForTesting(true, cidA, secA);
        auto* transport = new RefreshCaptureTransport();
        auto* store = new InMemoryTokenStore(
            "{\"access_token\":\"tok\",\"refresh_token\":\"def_ref\",\"expires_at\":4102444800}");
        EXPECT_TRUE(p->InitForTesting(std::unique_ptr<IHttpTransport>(transport),
                                      std::unique_ptr<ITokenStore>(store)),
                    "custom mode transport initializes");
        EXPECT_TRUE(!p->IsAuthenticated(),
                    "custom mode must reject unbound legacy token (unauthenticated)");
        EXPECT_EQ(transport->refreshCount, 0, "rejected legacy token must never trigger custom refresh");
        p->Shutdown();
    }

    // 4. Custom client B REJECTS a token bound to custom client A.
    {
        auto p = std::make_unique<GoogleDriveProvider>();
        p->SetOAuthClientForTesting(true, cidB, secB);
        auto* transport = new RefreshCaptureTransport();
        auto* store = new InMemoryTokenStore(
            "{\"access_token\":\"tok\",\"refresh_token\":\"ref_a\",\"expires_at\":4102444800,"
            "\"oauth_client_hash\":\"" + hashA + "\"}");
        EXPECT_TRUE(p->InitForTesting(std::unique_ptr<IHttpTransport>(transport),
                                      std::unique_ptr<ITokenStore>(store)),
                    "custom client B transport initializes");
        EXPECT_TRUE(!p->IsAuthenticated(),
                    "custom client B must reject token bound to custom client A");
        EXPECT_EQ(transport->refreshCount, 0, "mismatched custom token must never trigger refresh");
        p->Shutdown();
    }

    // 5. Custom client A refreshes an expired token using its OWN client_id & client_secret,
    //    preserves oauth_client_hash on SaveTokens, and NEVER writes client_secret into token JSON.
    {
        auto p = std::make_unique<GoogleDriveProvider>();
        p->SetOAuthClientForTesting(true, cidA, secA);
        auto* transport = new RefreshCaptureTransport();
        auto* store = new InMemoryTokenStore(
            "{\"access_token\":\"expired_tok\",\"refresh_token\":\"ref_a\",\"expires_at\":1,"
            "\"oauth_client_hash\":\"" + hashA + "\"}");
        EXPECT_TRUE(p->InitForTesting(std::unique_ptr<IHttpTransport>(transport),
                                      std::unique_ptr<ITokenStore>(store)),
                    "custom client A loads expired matching token");
        EXPECT_EQ(p->StorageScopeKey(), "gdrive:custom:" + hashA.substr(0, 8), "custom scope key includes client hash8");

        // Trigger a Drive API request so EnsureToken() refreshes the expired access token.
        std::vector<uint8_t> out;
        p->DownloadWithStatus("777/100/state.cloudredirect", out);

        EXPECT_EQ(transport->refreshCount, 1, "expired custom token triggered one refresh");
        EXPECT_TRUE(transport->lastRefreshBody.find("client_id=" + cidA) != std::string::npos,
                    "refresh request sends custom client_id");
        EXPECT_TRUE(transport->lastRefreshBody.find("client_secret=" + secA) != std::string::npos,
                    "refresh request sends custom client_secret");
        EXPECT_TRUE(transport->lastRefreshBody.find(GoogleDriveProvider::DefaultClientId()) == std::string::npos,
                    "refresh request must never include default client_id");
        EXPECT_TRUE(store->writeCount >= 1, "refreshed token persisted");
        EXPECT_TRUE(store->m_data.find("\"oauth_client_hash\":\"" + hashA + "\"") != std::string::npos ||
                    store->m_data.find("\"oauth_client_hash\": \"" + hashA + "\"") != std::string::npos,
                    "saved token preserves oauth_client_hash");
        EXPECT_TRUE(store->m_data.find(secA) == std::string::npos,
                    "saved token file must never contain client_secret");
        p->Shutdown();
    }

    // 6. Failed custom refresh must not corrupt or overwrite the stored token.
    {
        auto p = std::make_unique<GoogleDriveProvider>();
        p->SetOAuthClientForTesting(true, cidA, "wrong_secret");
        auto* transport = new RefreshCaptureTransport();
        transport->failRefresh = true;
        const std::string origTok =
            "{\"access_token\":\"expired_tok\",\"refresh_token\":\"ref_a\",\"expires_at\":1,"
            "\"oauth_client_hash\":\"" + hashA + "\"}";
        auto* store = new InMemoryTokenStore(origTok);
        EXPECT_TRUE(p->InitForTesting(std::unique_ptr<IHttpTransport>(transport),
                                      std::unique_ptr<ITokenStore>(store)),
                    "provider initializes with matching token before refresh attempt");
        std::vector<uint8_t> out;
        EXPECT_TRUE(p->DownloadWithStatus("777/100/state.cloudredirect", out) ==
                        ICloudProvider::DownloadStatus::Error,
                    "request fails with Error when custom refresh fails");
        EXPECT_EQ(store->writeCount, 0, "failed refresh must not overwrite stored token");
        EXPECT_EQ(store->m_data, origTok, "stored token remains intact after failed refresh");
        p->Shutdown();
    }
}

void TestCustomOAuthCacheAndMigrationScopeIsolation() {
    auto tmpDir = std::filesystem::temp_directory_path() / "cr_custom_oauth_iso_test";
    std::error_code ec;
    std::filesystem::remove_all(tmpDir, ec);
    std::filesystem::create_directories(tmpDir, ec);

    // Two completely separate Drive views (simulating drive.file isolation between default & custom apps
    // for the EXACT SAME Google account refresh token!).
    MockDriveServer srvDefault;
    srvDefault.seedFile({"CloudRedirect", "777", "5000"}, "state.cloudredirect", "default_app_save");
    MockDriveServer srvCustomA;
    srvCustomA.seedFile({"CloudRedirect", "777", "5000"}, "state.cloudredirect", "custom_a_save");

    const std::string cidA = "333333333333-alpha.apps.googleusercontent.com";
    const std::string hashA = GoogleDriveProvider::ComputeOAuthClientHash(cidA);
    const std::string hashA8 = hashA.substr(0, 8);
    const std::string defTokPath = (tmpDir / "tokens_gdrive.json").string();
    const std::string custTokPath = (tmpDir / ("tokens_gdrive_custom_" + hashA8 + ".json")).string();

    class BoundMockTokenStore : public ITokenStore {
    public:
        BoundMockTokenStore(std::string refreshTok, std::string clientHash)
            : m_refresh(std::move(refreshTok)), m_hash(std::move(clientHash)) {}
        std::string Read(const std::string&) override {
            if (m_hash.empty()) {
                return "{\"access_token\":\"tok\",\"refresh_token\":\"" + m_refresh + "\",\"expires_at\":4102444800}";
            }
            return "{\"access_token\":\"tok\",\"refresh_token\":\"" + m_refresh +
                   "\",\"expires_at\":4102444800,\"oauth_client_hash\":\"" + m_hash + "\"}";
        }
        bool Write(const std::string&, const std::string&) override { return true; }
        bool IsEncryptionAvailable() const override { return true; }
    private:
        std::string m_refresh;
        std::string m_hash;
    };

    // 1. Default OAuth populates gdrive_folder_cache.json
    {
        auto pDef = std::make_unique<GoogleDriveProvider>();
        pDef->SetOAuthClientForTesting(false, "", "");
        pDef->InitForTesting(std::make_unique<MockTransport>(&srvDefault),
                             std::make_unique<BoundMockTokenStore>("same_google_refresh_token", ""),
                             defTokPath);
        pDef->SetTimingForTesting(0, 0);
        std::vector<uint8_t> out;
        EXPECT_TRUE(pDef->DownloadWithStatus("777/5000/state.cloudredirect", out) ==
                        ICloudProvider::DownloadStatus::Ok,
                    "default OAuth downloads default save");
        EXPECT_EQ(std::string(out.begin(), out.end()), "default_app_save", "default save content matches");
        pDef->Shutdown();
    }
    EXPECT_TRUE(std::filesystem::exists(tmpDir / "gdrive_folder_cache.json"),
                "default OAuth writes gdrive_folder_cache.json");

    // 2. Custom OAuth A with the EXACT SAME refresh_token uses its OWN folder cache file & resolves cleanly!
    {
        auto pCust = std::make_unique<GoogleDriveProvider>();
        pCust->SetOAuthClientForTesting(true, cidA, "GOCSPX-alpha");
        pCust->InitForTesting(std::make_unique<MockTransport>(&srvCustomA),
                              std::make_unique<BoundMockTokenStore>("same_google_refresh_token", hashA),
                              custTokPath);
        pCust->SetTimingForTesting(0, 0);
        std::vector<uint8_t> out;
        EXPECT_TRUE(pCust->DownloadWithStatus("777/5000/state.cloudredirect", out) ==
                        ICloudProvider::DownloadStatus::Ok,
                    "custom OAuth A downloads custom A save without reusing default folder cache");
        EXPECT_EQ(std::string(out.begin(), out.end()), "custom_a_save", "custom A save content matches");
        pCust->Shutdown();
    }
    EXPECT_TRUE(std::filesystem::exists(tmpDir / ("gdrive_folder_cache_custom_" + hashA8 + ".json")),
                "custom OAuth A writes isolated gdrive_folder_cache_custom_<hash8>.json");

    // 3. Even if someone manually copies default's folder cache over custom A's cache file,
    //    CurrentAccountSignature (which hashes client_id + refresh_token) rejects the mismatched cache!
    std::filesystem::copy_file(tmpDir / "gdrive_folder_cache.json",
                               tmpDir / ("gdrive_folder_cache_custom_" + hashA8 + ".json"),
                               std::filesystem::copy_options::overwrite_existing, ec);
    int listsBeforeTampered = srvCustomA.metrics.listCalls;
    {
        auto pCust2 = std::make_unique<GoogleDriveProvider>();
        pCust2->SetOAuthClientForTesting(true, cidA, "GOCSPX-alpha");
        pCust2->InitForTesting(std::make_unique<MockTransport>(&srvCustomA),
                               std::make_unique<BoundMockTokenStore>("same_google_refresh_token", hashA),
                               custTokPath);
        pCust2->SetTimingForTesting(0, 0);
        std::vector<uint8_t> out;
        EXPECT_TRUE(pCust2->DownloadWithStatus("777/5000/state.cloudredirect", out) ==
                        ICloudProvider::DownloadStatus::Ok,
                    "custom OAuth A ignores folder cache signed by default OAuth even with same refresh token");
        EXPECT_EQ(std::string(out.begin(), out.end()), "custom_a_save", "custom A still fetches its own save");
        pCust2->Shutdown();
    }
    EXPECT_TRUE(srvCustomA.metrics.listCalls - listsBeforeTampered >= 3,
                "mismatched OAuth client signature forces fresh folder resolution");

    // 4. StatsStore legacy playtime migration markers are isolated per OAuth scope!
    auto statsRoot = tmpDir / "stats_root";
    std::filesystem::create_directories(statsRoot, ec);
    std::atomic<int> defaultProbes{0}, customProbes{0};

    auto runSeedForScope = [&](const std::string& scope, std::atomic<int>& counter) {
        StatsStore::ResetForTesting();
        StatsStore::Init(statsRoot.string(), "");
        StatsStore::SetCloudScopeId(scope);
        StatsStore::SetAccountIdProvider([]() -> uint32_t { return 99999; });
        StatsStore::SetNamespacePredicate([](uint32_t) { return true; });
        StatsStore::SetCloudProvider(
            [](std::unordered_map<uint32_t, std::string>& out) -> bool { out.clear(); return true; },
            [](const std::unordered_map<uint32_t, std::string>&) {},
            nullptr, nullptr);
        StatsStore::SetCloudLegacyPlaytimeCheckedPull(
            [&](uint32_t, std::string&) -> StatsStore::LegacyPullStatus {
                counter.fetch_add(1);
                return StatsStore::LegacyPullStatus::Missing;
            });
        StatsStore::SeedApps({3001});
    };

    // Launch 1 on default scope -> probes once & writes legacy default marker path
    runSeedForScope("gdrive:default", defaultProbes);
    EXPECT_EQ(defaultProbes.load(), 1, "default scope probes legacy playtime once");
    EXPECT_TRUE(std::filesystem::exists(statsRoot / "stats" / ".legacy_pt_cloud_v2" / "3001"),
                "default scope keeps backward-compatible .legacy_pt_cloud_v2/<app> path");

    // Launch 2 on custom scope A -> must NOT be blocked by default scope's marker!
    runSeedForScope("gdrive:custom:" + hashA8, customProbes);
    EXPECT_EQ(customProbes.load(), 1, "custom scope probes legacy playtime independently from default scope");
    EXPECT_TRUE(std::filesystem::exists(statsRoot / "stats" / ".legacy_pt_cloud_v2" / ("gdrive_custom_" + hashA8) / "3001"),
                "custom scope writes marker into isolated scope subdirectory");

    // Launch 3 back on default scope (rollback) -> default marker still present -> 0 extra probes!
    runSeedForScope("gdrive:default", defaultProbes);
    EXPECT_EQ(defaultProbes.load(), 1, "rollback to default scope reuses preserved default marker (0 extra probes)");

    // Launch 4 back on custom scope A -> custom marker still present -> 0 extra probes!
    runSeedForScope("gdrive:custom:" + hashA8, customProbes);
    EXPECT_EQ(customProbes.load(), 1, "custom scope reuses its own isolated marker (0 extra probes)");

    StatsStore::ResetForTesting();
    std::filesystem::remove_all(tmpDir, ec);
}

} // namespace

// Offline stubs so this test binary can never reach the real network or OS keyring.
std::unique_ptr<IHttpTransport> CreateHttpTransport(const char*) {
    if (g_mockS3) return std::make_unique<MockS3Transport>();
    return nullptr;
}
std::unique_ptr<ITokenStore> CreateTokenStore() {
    class OverrideTokenStore : public ITokenStore {
    public:
        std::string Read(const std::string& path) override {
            if (!g_mockTokenJsonOverride.empty()) return g_mockTokenJsonOverride;
            if (!path.empty()) {
                std::ifstream f(path, std::ios::binary);
                if (f.good()) {
                    return std::string((std::istreambuf_iterator<char>(f)),
                                       std::istreambuf_iterator<char>());
                }
            }
            return "{\"access_token\":\"test_access_tok\",\"refresh_token\":\"test_refresh_tok\",\"expires_at\":4102444800}";
        }
        bool Write(const std::string&, const std::string&) override { return true; }
        bool IsEncryptionAvailable() const override { return true; }
    };
    return std::make_unique<OverrideTokenStore>();
}

void TestNewlyCreatedFolderSkipsRedundantChildLists() {
    std::cout << "[TEST] Newly created folders skip redundant 100-unit child files.list queries\n";
    MockDriveServer srv;
    auto prov = MakeTestProvider(srv);

    // Seed account folder (exists on Drive), but app 2276980 has NO blobs folder yet.
    srv.seedFile({"CloudRedirect", "12345", "2276980"}, "state.cloudredirect", "{\"cn\":1}");
    std::vector<uint8_t> out;
    EXPECT_TRUE(prov->DownloadWithStatus("12345/2276980/state.cloudredirect", out) ==
                    ICloudProvider::DownloadStatus::Ok,
                "initial state download must succeed");

    int listsBefore = srv.metrics.listCalls;

    // Upload 6 files into a brand-new deep nested directory tree (mirrors FACEMINER).
    std::vector<ICloudProvider::UploadItem> batch;
    const char* names[6] = {"CURRENT", "LOG", "MANIFEST-000001", "000005.ldb", "000007.ldb", "000006.log"};
    for (int i = 0; i < 6; ++i) {
        ICloudProvider::UploadItem item;
        item.path = std::string("12345/2276980/blobs/FACEMINER/Local Storage/leveldb/") +
                    names[i] + "/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" + std::to_string(i);
        item.data = {'h', 'i', static_cast<uint8_t>('0' + i)};
        batch.push_back(std::move(item));
    }
    EXPECT_TRUE(prov->UploadBatch(batch), "first-time nested batch upload must succeed");

    int listsAfter = srv.metrics.listCalls;
    int deltaLists = listsAfter - listsBefore;
    // Previously this fired 10+ files.list queries (blobs + 3 subdirs + 6 file folders).
    // With newly-created folder tracking, only the top-level 'blobs' lookup runs (1..4 max
    // if parallel workers race on 'blobs' before the first worker creates it).
    EXPECT_TRUE(deltaLists <= 4,
                "newly created nested subfolders must skip redundant child files.list searches (got " +
                std::to_string(deltaLists) + ")");

    // Verify all 6 files actually exist and are downloadable without duplicate folders.
    for (int i = 0; i < 6; ++i) {
        std::string p = std::string("12345/2276980/blobs/FACEMINER/Local Storage/leveldb/") +
                        names[i] + "/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" + std::to_string(i);
        std::vector<uint8_t> dl;
        EXPECT_TRUE(prov->DownloadWithStatus(p, dl) == ICloudProvider::DownloadStatus::Ok,
                    "uploaded nested blob must be downloadable");
        EXPECT_EQ((int)dl.size(), 3, "downloaded blob size must match");
    }
}

void TestFreshPrefetchSkipsRedundantMissingCnList() {
    std::cout << "[TEST] Fresh core-metadata prefetch skips redundant files.list for absent cn.cloudredirect\n";
    MockDriveServer srv;
    auto prov = MakeTestProvider(srv);

    // Seed app with state.cloudredirect only (NO cn.cloudredirect).
    srv.seedFile({"CloudRedirect", "12345", "5001"}, "state.cloudredirect", "{\"cn\":3}");
    std::vector<uint8_t> out;
    EXPECT_TRUE(prov->DownloadWithStatus("12345/5001/state.cloudredirect", out) ==
                    ICloudProvider::DownloadStatus::Ok,
                "state.cloudredirect must download");

    int listsBefore = srv.metrics.listCalls;
    auto cnSt = prov->DownloadWithStatus("12345/5001/cn.cloudredirect", out);
    int listsAfter = srv.metrics.listCalls;

    EXPECT_TRUE(cnSt == ICloudProvider::DownloadStatus::Missing,
                "absent cn.cloudredirect must report Missing");
    EXPECT_EQ(listsAfter - listsBefore, 0,
              "absent cn.cloudredirect right after core-metadata prefetch must make 0 extra files.list calls");
}

int main() {
    TestErrorReasonParsing();
    TestApiErrorsNeverCreateFoldersOrMisreportMissing();
    TestTransientDisconnectRecovery();
    TestConditionalStatsPollingAndRemoteChanges();
    TestSharedRateLimitCooldown();
    TestRetrieveBlobCacheIntegrityAndRemoteChange();
    TestUploadBatchEfficiencyAndRollback();
    TestLocalDiskProviderCompatibility();
    TestStatsStoreConditionalPullAndDirtyProtection();
    TestShutdownInterruptsCooldownImmediately();
    TestOneDriveBehavioralCompatibility();
    TestS3AndR2BehavioralCompatibility();
    TestAccountAppFolderPrefetchAndDuplicateSafety();
    TestStatsStoreSeedNonBlockingAndLegacyMarkers();
    TestPersistentFolderCacheSelfHealingAndAccountIsolation();
    TestLegacyPlaytimeCheckedMarkers();
    TestCustomOAuthValidationAndJsonParsing();
    TestCustomOAuthConfigResolutionAndFailClosed();
    TestCustomOAuthTokenBindingAndRefresh();
    TestCustomOAuthCacheAndMigrationScopeIsolation();
    TestNewlyCreatedFolderSkipsRedundantChildLists();
    TestFreshPrefetchSkipsRedundantMissingCnList();

    if (g_failures == 0) {
        std::cout << "[PASS] All google_drive_sync_tests passed!\n";
        return 0;
    }
    std::cerr << "[FAIL] " << g_failures << " failure(s) in google_drive_sync_tests.\n";
    return 1;
}
