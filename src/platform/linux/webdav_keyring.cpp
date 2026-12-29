#include "webdav_keyring.h"
#include <dlfcn.h>

namespace WebDavKeyring {
namespace {
// Optional libsecret-1 ABI. The Steam Runtime sysroot has no GLib headers;
// avoid a hard dependency for anonymous WebDAV and other providers.
struct SecretSchema;
struct Keyring {
    void* lib = dlopen("libsecret-1.so.0", RTLD_NOW | RTLD_LOCAL);
    template<class T> T symbol(const char* name) {
        return lib ? reinterpret_cast<T>(dlsym(lib, name)) : nullptr;
    }
    using Create = SecretSchema* (*)(const char*, int, ...);
    using Lookup = char* (*)(const SecretSchema*, void*, void**, ...);
    using Store = int (*)(const SecretSchema*, const char*, const char*, const char*, void*, void**, ...);
    Create create = symbol<Create>("secret_schema_new");
    Lookup lookup = symbol<Lookup>("secret_password_lookup_sync");
    Store store = symbol<Store>("secret_password_store_sync");
    using Free = void (*)(char*);
    Free freePassword = symbol<Free>("secret_password_free");
    // SECRET_SCHEMA_NONE and SECRET_SCHEMA_ATTRIBUTE_STRING both have value 0.
    SecretSchema* schema = create && lookup && store && freePassword
        ? create("org.cloudredirect.WebDav", 0, "scope", 0, static_cast<const char*>(nullptr)) : nullptr;
};

Keyring& Service() {
    // Keep the module loaded: libsecret registers process-wide GLib types.
    static Keyring service;
    return service;
}
}

bool Lookup(const std::string& scope, std::string& value) {
    auto& s = Service();
    if (!s.schema) return false;
    char* stored = s.lookup(s.schema, nullptr, nullptr, "scope", scope.c_str(), static_cast<const char*>(nullptr));
    if (!stored) return false;
    value.assign(stored);
    s.freePassword(stored);
    return !value.empty();
}

bool Store(const std::string& scope, const std::string& value) {
    auto& s = Service();
    return s.schema && s.store(s.schema, "default", "CloudRedirect WebDAV", value.c_str(),
                                nullptr, nullptr, "scope", scope.c_str(), static_cast<const char*>(nullptr));
}
}
