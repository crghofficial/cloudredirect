#include "webdav_provider.h"
#include "webdav_keyring.h"
#include "file_util.h"
#include "json.h"
#include "sha256_hmac.h"

#include <chrono>
#include <deque>
#include <filesystem>
#include <fstream>
#include <functional>
#include <random>
#include <thread>

namespace {
using Response = HttpUtil::HttpResp;
constexpr char properties[] =
    "<?xml version=\"1.0\" encoding=\"utf-8\"?>"
    "<d:propfind xmlns:d=\"DAV:\"><d:prop><d:resourcetype/><d:getcontentlength/>"
    "<d:getlastmodified/><d:getetag/></d:prop></d:propfind>";

bool HasControls(const std::string& s) {
    return std::any_of(s.begin(), s.end(), [](unsigned char c) { return c < 32 || c == 127; });
}

// Plus is literal in URL paths. The shared decoder also supports form data.
std::string DecodePath(std::string s) {
    for (size_t i = 0; (i = s.find('+', i)) != std::string::npos; i += 3) s.replace(i, 1, "%2B");
    return HttpUtil::UrlDecode(s);
}

bool IsLoopback(const std::string& authority) {
    for (const std::string host : {"127.0.0.1", "[::1]", "localhost"}) {
        if (authority == host) return true;
        if (authority.starts_with(host + ":") && authority.size() > host.size() + 1 &&
            authority.find_first_not_of("0123456789", host.size() + 1) == std::string::npos) return true;
    }
    return false;
}

std::string Failure(int status) {
    if (status == 401) return "WebDAV 认证失败（401），请检查用户名和应用专用密码。";
    if (status == 403) return "WebDAV 拒绝访问（403），请检查目录读写权限。";
    if (status == 404) return "找不到 WebDAV 端点或目录（404）。";
    if (status == 507) return "WebDAV 存储空间不足（507）。";
    if (!status) return "无法连接 WebDAV，请检查网络、地址和 HTTPS 证书。";
    if (status == 207 || status == 200) return "WebDAV 返回的目录清单无效或不完整。";
    return "WebDAV 请求失败，HTTP " + std::to_string(status);
}

bool PutOk(int code) { return code == 200 || code == 201 || code == 204; }
bool DeleteOk(int code) { return code == 200 || code == 204 || code == 404; }
}

bool WebDavProvider::ValidPath(const std::string& path, bool directory) {
    if (path.empty()) return directory;
    if (HasControls(path) || path.front() == '/' || path.find('\\') != std::string::npos ||
        path.find("//") != std::string::npos || (!directory && path.back() == '/')) return false;
    for (size_t i = 0; i < path.size();) {
        size_t end = path.find('/', i);
        auto part = path.substr(i, end - i);
        if (part == "." || part == "..") return false;
        if (end == std::string::npos) break;
        i = end + 1;
    }
    return true;
}

std::string WebDavProvider::Open(const Json::Value& profile, std::string password) {
    ready_ = false;
    knownDirs_.clear();
    authorization_.clear();
    auto endpoint = profile["endpoint"].str();
    auto user = profile["username"].str();
    bool anonymous = profile["anonymous"].boolean();
    if (HasControls(endpoint) || endpoint.find_first_of("?#\\") != std::string::npos ||
        (!endpoint.starts_with("https://") && !endpoint.starts_with("http://")))
        return "请输入 HTTP 或 HTTPS WebDAV 地址，不要包含查询参数或片段。";
    size_t begin = endpoint.find("://") + 3;
    size_t slash = endpoint.find('/', begin);
    std::string host = endpoint.substr(begin, slash - begin);
    if (host.empty() || host.find_first_of(" @%") != std::string::npos)
        return "请单独输入用户名，服务器地址中不能包含登录信息。";
    const bool plainHttp = endpoint.starts_with("http://");
    if (plainHttp && !IsLoopback(host) && !profile["allow_insecure_http"].boolean())
        return "非回环 HTTP 会明文传输凭据和存档，请改用 HTTPS 或勾选“允许非回环 HTTP”。";
    auto path = slash == std::string::npos ? "" : DecodePath(endpoint.substr(slash + 1));
    if (!ValidPath(path, true)) return "WebDAV 地址路径无效。";
    if (!path.empty() && path.back() != '/') path += '/';
    endpoint_ = endpoint.substr(0, slash) + "/" + HttpUtil::UrlEncode(path, true);
    directory_ = profile["directory"].str();
    if (directory_.starts_with('/')) directory_.erase(0, 1);
    if (directory_.empty() || !ValidPath(directory_, true)) return "请指定独立的存档子目录。";
    if (directory_.back() != '/') directory_ += '/';
    prefix_ = "/" + path + directory_;
    if (anonymous ? (!user.empty() || !password.empty()) : (user.empty() || HasControls(user) || user.find(':') != std::string::npos))
        return "请输入有效的 WebDAV 用户名，或明确选择匿名访问。";
    scope_ = crypto::Sha256Hex(endpoint_ + "\n" + directory_ + "\n" + user);
    if (!anonymous) {
        if (password.empty() && !WebDavKeyring::Lookup(scope_, password))
            return "无法读取此地址和用户的系统密钥环条目，请解锁密钥环或输入密码。";
        if (password.find('\0') != std::string::npos) return "密码中不能含有空字符。";
        const std::string basic = user + ":" + password;
        authorization_ = "Authorization: Basic " + crypto::Base64Encode(
            reinterpret_cast<const uint8_t*>(basic.data()), basic.size());
    }
    http_ = CreateHttpTransport("[WebDAV]");
    if (!http_ || !http_->Init()) return "无法初始化 WebDAV 网络传输。";
    TransportOptions options{};
    options.allowInsecureHttp = plainHttp;
    http_->SetOptions(options);
    ready_ = true;
    return {};
}

bool WebDavProvider::Init(const std::string& path) {
    ready_ = false;
    std::ifstream f(path, std::ios::binary);
    if (!f) return false;
    std::string data((std::istreambuf_iterator<char>(f)), {});
    return Open(Json::Parse(data), {}).empty();
}

Response WebDavProvider::Request(const char* method, const std::string& relative,
                                 const std::string& body, std::vector<std::string> headers) {
    if (!authorization_.empty()) headers.push_back(authorization_);
    auto url = endpoint_ + HttpUtil::UrlEncode(relative, true);
    const std::string verb(method);
    for (int attempt = 0; ready_; ++attempt) {
        auto r = http_->RequestUrl(method, url, body, headers);
        // Some DAV frontends hand GETs off to an HTTPS object store. Never
        // forward the DAV login to it, or redirect writes and directory ops.
        if (verb == "GET" && (r.status == 302 || r.status == 307) && r.location.starts_with("https://")) {
            r = http_->RequestUrl("GET", r.location, {}, {});
            // An expired object-store link says nothing about the DAV resource.
            if (r.status != 200) return {};
        }
        if (r.status == 401) ready_ = false;
        const bool transient = !r.status || r.status == 408 || r.status == 429 ||
                               r.status == 502 || r.status == 503 || r.status == 504;
        if (!transient || r.tlsFailure || attempt == 2 || !ready_) return r;
        std::this_thread::sleep_for(std::chrono::milliseconds(250 << attempt));
    }
    return {};
}

bool WebDavProvider::EnsureDirectories(const std::string& relative) {
    const std::string full = directory_ + relative;
    for (size_t i = 0; (i = full.find('/', i)) != std::string::npos;) {
        auto dir = full.substr(0, ++i);
        {
            std::lock_guard lock(dirsMutex_);
            if (knownDirs_.count(dir)) continue;
        }
        // A batch may start many uploads into the same new collection. Some
        // servers race on simultaneous MKCOLs. Recheck after the first writer.
        std::lock_guard creating(creationLocks_[std::hash<std::string>{}(dir) % creationLocks_.size()]);
        {
            std::lock_guard lock(dirsMutex_);
            if (knownDirs_.count(dir)) continue;
        }
        auto r = Request("MKCOL", dir);
        if (r.status != 201 && r.status != 200 && r.status != 204) {
            if (r.status != 405 && r.status != 409 && r.status != 301 && r.status != 403) return false;
            r = Request("PROPFIND", dir, properties, {"Depth: 0", "Content-Type: application/xml"});
            if (r.status != 207 && r.status != 200) return false;
        }
        std::lock_guard lock(dirsMutex_);
        knownDirs_.insert(dir);
    }
    return true;
}

bool WebDavProvider::Upload(const std::string& path, const uint8_t* data, size_t len) {
    if (!ready_ || !ValidPath(path, false) || (len && !data)) return false;
    std::string body;
    if (len) body.assign(reinterpret_cast<const char*>(data), len);
    for (int pass = 0; pass < 2; ++pass) {
        if (!EnsureDirectories(path)) return false;
        auto r = Request("PUT", directory_ + path, body, {"Content-Type: application/octet-stream",
                         "Content-Length: " + std::to_string(len)});
        if (r.status != 409 && r.status != 404) return PutOk(r.status);
        std::lock_guard lock(dirsMutex_);
        knownDirs_.clear();
    }
    return false;
}

ICloudProvider::ConditionalDownloadStatus WebDavProvider::DownloadIfModified(
        const std::string& path, const std::string& known, std::vector<uint8_t>& data, std::string& version) {
    using Status = ConditionalDownloadStatus;
    const std::string etag = known;
    version.clear();
    data.clear();
    if (!ready_ || !ValidPath(path, false) || HasControls(etag)) return Status::Error;
    std::vector<std::string> headers;
    if (!etag.empty()) headers.push_back("If-None-Match: " + etag);
    auto r = Request("GET", directory_ + path, {}, headers);
    if (r.status == 404 && RootAvailable()) return Status::Missing;
    if (r.status == 304 && !etag.empty()) { version = etag; return Status::NotModified; }
    if (r.status != 200) return Status::Error;
    version = r.headers["etag"];
    data.assign(r.body.begin(), r.body.end());
    return Status::Ok;
}

ICloudProvider::DownloadStatus WebDavProvider::DownloadWithStatus(const std::string& path, std::vector<uint8_t>& data) {
    std::string version;
    auto s = DownloadIfModified(path, {}, data, version);
    if (s == ConditionalDownloadStatus::Ok) return DownloadStatus::Ok;
    return s == ConditionalDownloadStatus::Missing ? DownloadStatus::Missing : DownloadStatus::Error;
}

bool WebDavProvider::Download(const std::string& path, std::vector<uint8_t>& data) {
    return DownloadWithStatus(path, data) == DownloadStatus::Ok;
}

ICloudProvider::ExistsStatus WebDavProvider::CheckExists(const std::string& path) {
    if (!ready_ || !ValidPath(path, false)) return ExistsStatus::Error;
    auto r = Request("HEAD", directory_ + path);
    if (r.status == 405 || r.status == 501 || (r.status >= 300 && r.status < 400)) return InspectFile(path);
    if (r.status == 200 || r.status == 204) return ExistsStatus::Exists;
    return r.status == 404 && RootAvailable() ? ExistsStatus::Missing : ExistsStatus::Error;
}

bool WebDavProvider::Remove(const std::string& path) {
    if (!ready_ || !ValidPath(path, false)) return false;
    // WebDAV DELETE on a collection removes its descendants. In particular,
    // a legacy blob name can now be a directory containing multiple revisions.
    auto status = InspectFile(path);
    if (status == ExistsStatus::Missing) return true;
    return status == ExistsStatus::Exists && DeleteOk(Request("DELETE", directory_ + path).status);
}

int WebDavProvider::ReadDirectory(const std::string& dir, std::vector<FileInfo>& files,
                                  std::vector<std::string>& folders, bool children) {
    auto r = Request("PROPFIND", directory_ + dir, properties,
                     {children ? "Depth: 1" : "Depth: 0", "Content-Type: application/xml"});
    if ((r.status == 207 || r.status == 200) && ParseDirectory(r.body, prefix_, dir, files, folders)) return parsed;
    return r.status;
}

// A vanished share, an unmounted drive or the wrong DAV route can return 404
// for every path. Only a reachable collection can confirm an absent save.
bool WebDavProvider::RootAvailable() {
    std::vector<FileInfo> files;
    std::vector<std::string> folders;
    return ReadDirectory({}, files, folders, false) == parsed;
}

bool WebDavProvider::ListSubfoldersChecked(const std::string& prefix, std::vector<std::string>& out) {
    out.clear();
    if (!ready_ || !ValidPath(prefix, true)) return false;
    std::string dir = prefix;
    if (!dir.empty() && dir.back() != '/') dir += '/';
    std::vector<FileInfo> files;
    std::vector<std::string> folders;
    auto status = ReadDirectory(dir, files, folders);
    if (status != parsed) return !dir.empty() && status == 404 && RootAvailable();
    for (auto& child : folders) out.push_back(child.substr(dir.size(), child.size() - dir.size() - 1));
    return true;
}

std::vector<ICloudProvider::FileInfo> WebDavProvider::List(const std::string& prefix) {
    std::vector<FileInfo> out;
    ListChecked(prefix, out);
    return out;
}

// As in Vigno04's WebDAV backend, walk collections with Depth: 1. Do not
// publish a partial result if a previously observed subdirectory disappears.
bool WebDavProvider::ListChecked(const std::string& prefix, std::vector<FileInfo>& out, bool* complete) {
    out.clear();
    if (complete) *complete = false;
    if (!ready_ || !ValidPath(prefix, true)) return false;
    std::string root = prefix;
    if (!root.empty() && root.back() != '/') root += '/';
    std::deque<std::string> queue{root};
    std::vector<FileInfo> files;
    size_t count = 0;
    while (!queue.empty()) {
        auto dir = std::move(queue.front());
        queue.pop_front();
        std::vector<std::string> folders;
        auto status = ReadDirectory(dir, files, folders);
        if (status == 404 && dir == root && !dir.empty() && RootAvailable()) break;
        if (status != parsed || ++count + queue.size() + folders.size() > 20000 || files.size() > 200000) return false;
        for (auto& f : folders) queue.push_back(std::move(f));
    }
    out.swap(files);
    if (complete) *complete = true;
    return true;
}

std::string WebDavProvider::Probe() {
    std::vector<FileInfo> files;
    std::vector<std::string> dirs;
    int status = ReadDirectory({}, files, dirs);
    if (status == 404) {
        if (!EnsureDirectories({})) return "无法创建存档目录，请检查 WebDAV 端点及写入权限。";
        status = ReadDirectory({}, files, dirs);
    }
    if (status != parsed) return Failure(status);
    // Never probe with an existing save name. Conditional create prevents overwrites.
    std::random_device rng;
    const auto name = directory_ + "cr-check-" + std::to_string(rng()) + "-" + std::to_string(rng()) + ".tmp";
    const std::string payload("CR\0DAV", 6);
    auto put = Request("PUT", name, payload, {"If-None-Match: *", "Content-Type: application/octet-stream"});
    if (!PutOk(put.status)) return Failure(put.status);
    auto get = Request("GET", name);
    auto del = Request("DELETE", name);
    if (!DeleteOk(del.status)) return "测试文件清理失败，请检查删除权限。";
    if (get.status != 200) return Failure(get.status);
    if (get.body != payload) return "上传和下载的测试数据不一致。";
    return {};
}

std::string WebDavProvider::Configure(const Json::Value& draft, const std::string& savePath) {
    const auto& password = draft["password"].str();
    auto error = Open(draft, password);
    if (!error.empty()) return error;
    error = Probe();
    if (!error.empty() || savePath.empty()) return error;
    if (!password.empty() && !WebDavKeyring::Store(scope_, password))
        return "读写测试通过，但无法保存到系统密钥环。请启用并解锁 Secret Service。";
    // Only allowlisted, non-secret fields reach disk. Never serialize the input draft.
    auto profile = Json::Object();
    profile.objVal["endpoint"] = Json::String(endpoint_);
    profile.objVal["directory"] = Json::String(directory_);
    profile.objVal["username"] = Json::String(draft["username"].str());
    auto& anonymous = profile.objVal["anonymous"];
    anonymous.type = Json::Type::Bool;
    anonymous.boolVal = draft["anonymous"].boolean();
    if (endpoint_.starts_with("http://") && draft["allow_insecure_http"].boolean()) {
        auto& allow = profile.objVal["allow_insecure_http"];
        allow.type = Json::Type::Bool;
        allow.boolVal = true;
    }
    std::error_code ec;
    std::filesystem::create_directories(std::filesystem::path(savePath).parent_path(), ec);
    if (ec || !FileUtil::AtomicWriteText(savePath, Json::Stringify(profile))) return "无法保存 WebDAV 配置。";
    return {};
}
