#include "webdav_provider.h"
#include <cstdio>
#include <cstdlib>
#include <future>

#define CHECK(expr) do { if (!(expr)) { std::fprintf(stderr, "WebDAV test failed at line %d: %s\n", __LINE__, #expr); return 1; } } while (0)

int main(int argc, char** argv) {
    // The integration runner creates a fresh loopback server and isolated profile.
    CHECK(argc == 2 && std::getenv("CR_DAV_TEST_SANDBOX"));
    WebDavProvider p;
    CHECK(p.Init(argv[1]));
    CHECK(p.StorageScopeKey().starts_with("webdav:") && p.IsAuthenticated());
    const std::string root = "123/456/blobs/";
    const std::string name = root + "存档+ # & %/一.bin";
    const std::vector<uint8_t> bytes{0, 1, 2, 3, 0, 128, 255};
    CHECK(!p.Upload("../invalid", nullptr, 0));
    CHECK(!p.Remove("/"));
    CHECK(!p.Remove("123/456/"));
    CHECK(p.CheckExists(name) == ICloudProvider::ExistsStatus::Missing);
    CHECK(p.Upload(name, bytes.data(), bytes.size()));
    CHECK(p.CheckExists(name) == ICloudProvider::ExistsStatus::Exists);
    CHECK(p.UploadBatch({{name, {42}}})); // CAS hit: the original data must survive
    std::vector<uint8_t> data;
    std::string tag, fresh;
    using Status = ICloudProvider::ConditionalDownloadStatus;
    CHECK(p.DownloadIfModified(name, {}, data, tag) == Status::Ok && data == bytes);
    if (!tag.empty()) CHECK(p.DownloadIfModified(name, tag, data, fresh) == Status::NotModified && fresh == tag);
    CHECK(p.Upload(root + "empty.bin", nullptr, 0));
    CHECK(p.Download(root + "empty.bin", data) && data.empty());
    std::vector<std::future<bool>> uploads;
    for (int i = 0; i < 3; i++) {
        uploads.push_back(std::async(std::launch::async, [&, i] {
            return p.Upload(root + "shared/" + std::to_string(i), bytes.data(), bytes.size());
        }));
    }
    for (auto& f : uploads) CHECK(f.get());
    CHECK(!p.Remove(root + "shared")); // Never delete an entire collection by its slashless name.
    bool complete = false;
    std::vector<ICloudProvider::FileInfo> files;
    CHECK(p.ListChecked("123/456/", files, &complete) && complete && files.size() == 5);
    CHECK(std::any_of(files.begin(), files.end(), [&](auto& f) { return f.path == name && f.size == bytes.size(); }));
    for (auto& f : files) CHECK(p.Remove(f.path));
    CHECK(p.DownloadWithStatus(name, data) == ICloudProvider::DownloadStatus::Missing);
    CHECK(p.Remove(name));
    p.Shutdown();
    CHECK(!p.IsAuthenticated() && !p.Upload(name, nullptr, 0));
    return 0;
}
