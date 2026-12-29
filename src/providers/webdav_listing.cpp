#include "webdav_provider.h"

#include <charconv>
#include <ctime>
#include <dlfcn.h>

namespace {
// Load Expat only for WebDAV. Keep the Steam Runtime library loadable on
// installations without Expat and fail closed if XML cannot be validated.
struct Expat {
    using Parser = void*;
    using Start = void (*)(void*, const char*, const char**);
    using End = void (*)(void*, const char*);
    using Text = void (*)(void*, const char*, int);
    void* lib = dlopen("libexpat.so.1", RTLD_NOW | RTLD_LOCAL);
    template<class T> T symbol(const char* name) {
        return lib ? reinterpret_cast<T>(dlsym(lib, name)) : nullptr;
    }
    Parser (*create)(const char*, char) = symbol<decltype(create)>("XML_ParserCreateNS");
    void (*destroy)(Parser) = symbol<decltype(destroy)>("XML_ParserFree");
    void (*userData)(Parser, void*) = symbol<decltype(userData)>("XML_SetUserData");
    void (*elements)(Parser, Start, End) = symbol<decltype(elements)>("XML_SetElementHandler");
    void (*characters)(Parser, Text) = symbol<decltype(characters)>("XML_SetCharacterDataHandler");
    int (*parse)(Parser, const char*, int, int) = symbol<decltype(parse)>("XML_Parse");
};

struct Properties {
    bool typed = false, collection = false;
    std::string size, modified, version;
};

struct Entry {
    std::string href;
    Properties props;

    std::string Path() const {
        std::string path = href;
        if (path.starts_with("https://") || path.starts_with("http://")) {
            auto slash = path.find('/', path.find("://") + 3);
            if (slash == std::string::npos) return {};
            path.erase(0, slash);
        }
        if (path.find_first_of("?#") != std::string::npos) return {};
        for (size_t i = 0; (i = path.find('+', i)) != std::string::npos; i += 3) path.replace(i, 1, "%2B");
        return HttpUtil::UrlDecode(path);
    }
};

// 207 responses can contain a separate 404 propstat for optional properties.
// Only use successful properties, and require every resource to be typed.
struct Listing {
    std::vector<std::string> stack;
    std::vector<Entry> entries;
    Entry entry;
    Properties props;
    std::string text;
    int status = 0;
    bool bad = false;

    static void Start(void* data, const char* name, const char**) {
        auto& s = *static_cast<Listing*>(data);
        if (s.bad) return;
        s.stack.emplace_back(name);
        s.text.clear();
        auto n = s.stack.size();
        const auto& tag = s.stack.back();
        if (n > 32 || (n == 1 && tag != "DAV:|multistatus")) s.bad = true;
        if (n == 2 && tag == "DAV:|response") s.entry = {};
        if (n == 3 && tag == "DAV:|propstat") { s.props = {}; s.status = 0; }
        if (n == 5 && tag == "DAV:|resourcetype") s.props.typed = true;
        if (n == 6 && tag == "DAV:|collection" && s.stack[4] == "DAV:|resourcetype") s.props.collection = true;
    }

    static void Text(void* data, const char* p, int len) {
        auto& s = *static_cast<Listing*>(data);
        if (s.text.size() + len > 65536) s.bad = true;
        if (!s.bad) s.text.append(p, len);
    }

    static void End(void* data, const char*) {
        auto& s = *static_cast<Listing*>(data);
        if (s.bad) return;
        auto n = s.stack.size();
        auto tag = s.stack.back();
        s.stack.pop_back();
        if (n < 2) return;
        if (n == 2) {
            if (tag == "DAV:|response") {
                if (!s.entry.props.typed || s.entry.href.empty()) s.bad = true;
                s.entries.push_back(std::move(s.entry));
            }
            return;
        }
        if (s.stack[1] != "DAV:|response") return;
        if (tag == "DAV:|status" && (n == 3 || n == 4)) {
            auto space = s.text.find(' ');
            if (space == std::string::npos || !s.text.starts_with("HTTP/")) { s.bad = true; return; }
            int code = 0;
            std::from_chars(s.text.data() + space + 1, s.text.data() + s.text.size(), code);
            if (code != 200 && !(n == 4 && code == 404)) s.bad = true;
            s.status = code;
        }
        if (n == 3 && tag == "DAV:|href") s.entry.href = s.text;
        if (n == 5 && s.stack[3] == "DAV:|prop") {
            if (tag == "DAV:|getcontentlength") s.props.size = s.text;
            if (tag == "DAV:|getlastmodified") s.props.modified = s.text;
            if (tag == "DAV:|getetag") s.props.version = s.text;
        }
        if (n == 3 && tag == "DAV:|propstat") {
            if (!s.status) s.bad = true;
            if (s.status != 200) return;
            auto& p = s.entry.props;
            if (s.props.typed) { p.typed = true; p.collection = s.props.collection; }
            if (!s.props.size.empty()) p.size = s.props.size;
            if (!s.props.modified.empty()) p.modified = s.props.modified;
            if (!s.props.version.empty()) p.version = s.props.version;
        }
    }

    bool Parse(const std::string& xml) {
        static const Expat api;
        if (!api.create || !api.destroy || !api.userData || !api.elements || !api.characters || !api.parse ||
            xml.size() > 32 * 1024 * 1024 || xml.find("<!DOCTYPE") != std::string::npos ||
            xml.find('\0') != std::string::npos) return false;
        auto parser = api.create("UTF-8", '|');
        if (!parser) return false;
        api.userData(parser, this);
        api.elements(parser, Start, End);
        api.characters(parser, Text);
        bool ok = api.parse(parser, xml.data(), static_cast<int>(xml.size()), 1) == 1;
        api.destroy(parser);
        return ok && !bad && !entries.empty();
    }
};
}

ICloudProvider::ExistsStatus WebDavProvider::InspectFile(const std::string& path) {
    auto r = Request("PROPFIND", directory_ + path,
                     "<propfind xmlns=\"DAV:\"><prop><resourcetype/></prop></propfind>",
                     {"Depth: 0", "Content-Type: application/xml"});
    if (r.status == 404 && RootAvailable()) return ExistsStatus::Missing;
    Listing listing;
    if ((r.status != 207 && r.status != 200) || !listing.Parse(r.body) || listing.entries.size() != 1)
        return ExistsStatus::Error;
    const auto& item = listing.entries.front();
    return !item.props.collection && item.Path() == prefix_ + path ? ExistsStatus::Exists : ExistsStatus::Error;
}

bool WebDavProvider::ParseDirectory(const std::string& xml, const std::string& prefix,
                                    const std::string& dir, std::vector<FileInfo>& files,
                                    std::vector<std::string>& folders) {
    Listing listing;
    if (!listing.Parse(xml)) return false;
    const auto base = prefix + dir;
    bool self = false;
    std::set<std::string> names;
    for (auto& e : listing.entries) {
        auto path = e.Path();
        if (path == base || path + '/' == base) {
            if (!e.props.collection) return false;
            self = true;
            continue;
        }
        if (!path.starts_with(base)) return false;
        auto name = path.substr(base.size());
        if (e.props.collection && name.ends_with('/')) name.pop_back();
        if (name.find('/') != std::string::npos || !ValidPath(name, false) || !names.insert(name).second) return false;
        if (e.props.collection) {
            folders.push_back(dir + name + '/');
            continue;
        }
        FileInfo f;
        f.path = dir + name;
        const auto& size = e.props.size;
        if (!size.empty()) {
            auto result = std::from_chars(size.data(), size.data() + size.size(), f.size);
            if (result.ec != std::errc{} || result.ptr != size.data() + size.size()) return false;
        }
        std::tm tm{};
        if (strptime(e.props.modified.c_str(), "%a, %d %b %Y %H:%M:%S GMT", &tm)) {
            auto stamp = timegm(&tm);
            if (stamp > 0) f.modifiedTime = stamp;
        }
        f.versionId = e.props.version;
        files.push_back(std::move(f));
    }
    return self;
}
