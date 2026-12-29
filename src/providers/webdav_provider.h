#pragma once

#include "cloud_provider.h"
#include "cloud_provider_base.h"
#include <array>
#include <atomic>
#include <mutex>
#include <set>

// Linux WebDAV backend for CloudRedirect's existing, account-scoped layout.
class WebDavProvider final : public ICloudProvider {
public:
    const char* Name() const override { return "webdav"; }
    bool Init(const std::string& path) override;
    void Shutdown() override { ready_ = false; }
    bool IsAuthenticated() const override { return ready_; }
    std::string StorageScopeKey() const override { return "webdav:" + scope_; }
    bool Upload(const std::string&, const uint8_t*, size_t) override;
    bool Download(const std::string&, std::vector<uint8_t>&) override;
    DownloadStatus DownloadWithStatus(const std::string&, std::vector<uint8_t>&) override;
    ConditionalDownloadStatus DownloadIfModified(const std::string&, const std::string&,
                                                std::vector<uint8_t>&, std::string&) override;
    ExistsStatus CheckExists(const std::string&) override;
    bool Remove(const std::string&) override;
    std::vector<FileInfo> List(const std::string&) override;
    bool ListChecked(const std::string&, std::vector<FileInfo>&, bool* = nullptr) override;
    bool ListSubfoldersChecked(const std::string&, std::vector<std::string>&) override;

    // CLI only: test the draft independently of the active profile. Empty = success.
    std::string Configure(const Json::Value& draft, const std::string& savePath);

private:
    std::unique_ptr<IHttpTransport> http_;
    std::atomic<bool> ready_{false};
    std::string endpoint_, directory_, prefix_, scope_, authorization_;
    std::mutex dirsMutex_;
    std::array<std::mutex, 32> creationLocks_;
    std::set<std::string> knownDirs_;

    std::string Open(const Json::Value&, std::string password);
    std::string Probe();
    bool RootAvailable();
    ExistsStatus InspectFile(const std::string& path);
    HttpUtil::HttpResp Request(const char* method, const std::string& relative,
                               const std::string& body = {}, std::vector<std::string> headers = {});
    bool EnsureDirectories(const std::string& relative);
    static constexpr int parsed = -1; // otherwise return the HTTP status, including 0 for transport failure
    int ReadDirectory(const std::string& dir, std::vector<FileInfo>& files,
                      std::vector<std::string>& folders, bool children = true);
    static bool ParseDirectory(const std::string& xml, const std::string& prefix,
                               const std::string& dir, std::vector<FileInfo>& files,
                               std::vector<std::string>& folders);
    static bool ValidPath(const std::string& path, bool directory);
};
