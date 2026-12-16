#pragma once
#include "cloud_provider_base.h"
#include <unordered_map>
#include <unordered_set>
#include <chrono>
#include <optional>

// Google Drive provider.
// Inherits shared OAuth2/WinHTTP infrastructure from CloudProviderBase.
//
// Paths are flat: "{accountId}/{appId}/blobs/{filename}", etc.
// Mapped to Drive folder hierarchy: CloudRedirect/{accountId}/{appId}/...

class GoogleDriveProvider : public CloudProviderBase {
public:
    const char* Name() const override { return "Google Drive"; }
    void Shutdown() override;
    std::string StorageScopeKey() const override;

    struct OAuthClientConfig {
        bool isCustom = false;
        std::string clientId;
        std::string clientSecret;
        std::string clientHash; // 16 lowercase hex chars of SHA-1(clientId)
    };

    static const char* DefaultClientId();
    static bool ValidateCustomClientId(const std::string& clientId);
    static std::string ComputeOAuthClientHash(const std::string& clientId);
    static std::string MaskClientIdForLog(const std::string& clientId);
    static bool ParseGoogleOAuthJson(const std::string& rawJson,
                                     std::string& outClientId,
                                     std::string& outClientSecret);
    static std::string CustomTokenFilename(const std::string& clientId);
    static bool LoadActiveOAuthConfig(const std::string& configDir,
                                      const std::string& configJson,
                                      ITokenStore* tokenStore,
                                      OAuthClientConfig& outCfg,
                                      std::string* outError = nullptr);

    // Test hook: configure an explicit OAuth client before InitForTesting().
    void SetOAuthClientForTesting(bool isCustom,
                                  const std::string& clientId,
                                  const std::string& clientSecret);
    bool IsUsingCustomOAuth() const { return m_isCustomOAuth; }
    std::string ActiveOAuthClientHash() const { return m_oauthClientHash; }

    bool Upload(const std::string& path, const uint8_t* data, size_t len) override;
    bool UploadBatch(const std::vector<UploadItem>& items) override;
    bool Download(const std::string& path, std::vector<uint8_t>& outData) override;
    DownloadStatus DownloadWithStatus(const std::string& path,
                                      std::vector<uint8_t>& outData) override;
    ConditionalDownloadStatus DownloadIfModified(
        const std::string& path,
        const std::string& knownVersion,
        std::vector<uint8_t>& outData,
        std::string& outVersion) override;
    bool Remove(const std::string& path) override;
    ExistsStatus CheckExists(const std::string& path) override;
    std::vector<FileInfo> List(const std::string& prefix) override;
    bool ListSubfoldersChecked(const std::string& prefix,
                               std::vector<std::string>& outFolders) override;
    bool ListChecked(const std::string& prefix, std::vector<FileInfo>& outFiles,
                     bool* outComplete = nullptr) override;
    std::vector<SearchHit> SearchByName(const std::string& filename,
                                        bool* outSupported = nullptr) override;

    struct ApiErrorInfo {
        std::string reason;
        std::string domain;
        std::string scope;   // "per-user", "project/general", "quota", "server", "permission", etc.
        std::string message; // sanitized single-line summary (never raw body/tokens)
        bool isRateLimit = false;
        bool isTransient = false;
    };
    static ApiErrorInfo ParseApiError(int status, const std::string& body);

protected:
    // CloudProviderBase hooks
    const char* LogTag() const override { return "[GDrive]"; }
    const char* ProviderTag() const override { return "[GDriveProvider]"; }
    const char* ApiHost() const override { return "www.googleapis.com"; }
    const char* TokenEndpointHost() const override { return "oauth2.googleapis.com"; }
    const char* TokenEndpointPath() const override { return "/token"; }
    const char* AuthFailureName() const override { return "Google Drive"; }
    int MinApiSpacingMs() const override { return 100; }
    bool PrepareOAuthClient() override;
    bool ValidateTokenMetadata(const Json::Value& tokenObj) const override;
    void WriteExtraTokenMetadata(Json::Value& tokenObj) const override;
    std::string BuildRefreshBody(const std::string& refreshToken) const override;
    bool IsRateLimited(int status, const std::string& body) const override;
    bool IsTransientError(int status, const std::string& body) const override;
    std::string DescribeError(int status, const std::string& body) const override;

private:
    // Active OAuth client configuration (default built-in or user-provided custom Desktop client)
    bool m_isCustomOAuth = false;
    bool m_oauthOverrideForTesting = false;
    std::string m_oauthClientId;
    std::string m_oauthClientSecret;
    std::string m_oauthClientHash;

    // Google Drive folder/file ID cache
    std::unordered_map<std::string, std::string> m_folders;
    std::unordered_map<std::string, std::chrono::steady_clock::time_point> m_missingFolders; // negative cache with TTL
    std::unordered_map<std::string, std::chrono::steady_clock::time_point> m_newlyCreatedFolders; // freshly created folder IDs (skip redundant child list)
    std::unordered_map<uint32_t, std::chrono::steady_clock::time_point> m_accountPrefetchedAt;
    std::unordered_set<std::string> m_ambiguousAppFolders; // duplicate folder names deferred to FindDriveFolderStatus
    std::chrono::steady_clock::time_point m_coreMetaPrefetchedAt{};
    bool m_coreMetaPrefetched = false;
    std::unordered_set<std::string> m_ambiguousMetaFiles;  // duplicate parent/name pairs deferred to FindFileInFolderStatus
    std::unordered_map<std::string, std::string> m_files;
    std::unordered_set<std::string> m_diskCachedFolderIds; // IDs loaded from disk cache (verified if empty)
    bool m_diskCacheLoaded = false;
    std::recursive_mutex m_folderMtx;
    std::recursive_mutex m_folderCreateMtx;  // serializes find-or-create to prevent duplicate folders
    std::mutex m_prefetchMtx;                // coalesces concurrent account folder prefetches
    std::mutex m_metaPrefetchMtx;            // coalesces concurrent core metadata prefetches

    enum class LookupStatus { Missing, Exists, Error };
    enum class UploadStatus { Success, MissingTarget, Error };

    // Folder management (Drive is ID-based, not path-based)
    std::string EscapeQuery(const std::string& s) const;
    std::string BuildChildCacheKey(const std::string& parentId, const std::string& name) const;
    void CacheFolderChild(const std::string& parentId, const std::string& name,
                          const std::string& id);
    void CacheFileChild(const std::string& parentId, const std::string& name,
                        const std::string& id);
    void InvalidateFolderChild(const std::string& parentId, const std::string& name);
    void InvalidateFileChild(const std::string& parentId, const std::string& name);
    void InvalidateFilesInFolder(const std::string& folderId);
    std::string GetCachedFileId(const std::string& name, const std::string& folderId);
    void InvalidateFolderById(const std::string& folderId);
    LookupStatus FindDriveFolderStatus(const std::string& name, const std::string& parentId,
                                       std::string* outId = nullptr);
    std::string PersistentFolderCachePath() const;
    std::string CurrentAccountSignature() const;
    void LoadPersistentFolderCacheLocked();
    void SavePersistentFolderCacheLocked();
    LookupStatus VerifyFolderStillActive(const std::string& folderId);
    LookupStatus LookupRootFolder(std::string* outId = nullptr);
    LookupStatus LookupAccountFolder(uint32_t accountId, std::string* outId = nullptr);
    LookupStatus PrefetchAccountAppFolders(uint32_t accountId, const std::string& accountFolderId);
    LookupStatus EnsureCoreMetadataPrefetched(bool* outFetchedLive = nullptr);
    bool IsCoreMetadataFile(const std::string& name) const;
    LookupStatus LookupAppFolder(uint32_t accountId, uint32_t appId,
                                 std::string* outId = nullptr);
    std::string FindDriveFolder(const std::string& name, const std::string& parentId);
    std::string CreateDriveFolder(const std::string& name, const std::string& parentId);
    std::string GetRootFolder();
    std::string GetAccountFolder(uint32_t accountId);
    std::string GetAppFolder(uint32_t accountId, uint32_t appId);
    LookupStatus ResolveSubfolders(const std::string& parentId, const std::string& relDir,
                                   std::string* outId, bool create,
                                   bool* outCreatedAny = nullptr);

    // File operations
    struct DriveFileInfo {
        std::string id;
        std::string name;
        int64_t modifiedTime = 0;
        int64_t size = 0;
        bool isFolder = false;
    };

    struct RemoteFile {
        std::string id;
        std::string relativePath;
        int64_t modifiedTime = 0;
        int64_t size = 0;
    };

    struct DuplicateFileIdsResult {
        std::vector<std::string> ids;
        bool ok = false;
    };

    std::vector<DriveFileInfo> ListFolder(const std::string& folderId, bool* ok = nullptr);
    bool ListRecursive(const std::string& folderId, const std::string& prefix,
                       std::vector<RemoteFile>& out,
                       bool* outComplete = nullptr, int depth = 0);
    std::optional<std::vector<uint8_t>> DownloadFileById(const std::string& fileId);
    DownloadStatus DownloadFileByIdStatus(const std::string& fileId,
                                          std::vector<uint8_t>& outData);
    LookupStatus FindFileInFolderStatus(const std::string& name, const std::string& folderId,
                                        std::string* outId = nullptr,
                                        std::string* outVersion = nullptr);
    LookupStatus FetchFileMetaVersion(const std::string& fileId,
                                      std::string& outVersion,
                                      bool& outTrashed);
    DuplicateFileIdsResult FindDuplicateFileIdsInFolder(const std::string& name,
                                                        const std::string& folderId);
    std::string FindFileInFolder(const std::string& name, const std::string& folderId);
    UploadStatus UploadOrUpdate(const std::string& name, const std::string& folderId,
                                const uint8_t* data, size_t len, int64_t timestamp,
                                const std::string& existingId = {});
    UploadStatus ResumableUpload(const std::string& name, const std::string& folderId,
                                 const uint8_t* data, size_t len,
                                 const std::string& metaJson,
                                 const std::string& existingId);
    bool MoveFileToFolder(const std::string& fileId, const std::string& oldParentId,
                          const std::string& newParentId);
    bool RenameDriveItem(const std::string& itemId, const std::string& newName);
    void MergeDuplicateFolder(const std::string& keepId, const std::string& dupId,
                              const std::string& folderName, const std::string& parentId);
    bool DeleteById(const std::string& fileId);
    LookupStatus ResolvePath(uint32_t accountId, uint32_t appId, const std::string& filename,
                             std::string& outParentId, std::string& outLeafName,
                             bool create, bool* outCreatedParent = nullptr);
    bool DoDriveDelete(uint32_t accountId, uint32_t appId, const std::string& filename);
};
