#include <cstdio>
#include <cstring>
#include <dlfcn.h>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <string>
#include <unordered_map>

// Verify that preloading cloud_redirect.so into a non-Steam C++ process neither
// crashes std::string / libstdc++ via symbol interposition nor hides its two
// public entry points.
int main() {
    if (!dlsym(RTLD_DEFAULT, "CR_GetVersion") || !dlsym(RTLD_DEFAULT, "CloudRedirect_CliMain")) {
        std::fprintf(stderr, "Missing public CloudRedirect exports under LD_PRELOAD\n");
        return 1;
    }

    // Exercise COW std::string mutations and destruction (previously aborted
    // with "free(): invalid size" when cloud_redirect.so leaked weak _ZNSs*
    // symbols linked against its private static libstdc++).
    for (int i = 0; i < 64; ++i) {
        std::string s;
        s.reserve(128);
        s.assign("cloudredirect-", 14);
        s.append("preload-isolation-", 18);
        s.push_back('0' + (i % 10));
        s.insert(0, ">>", 2);
        s.replace(0, 2, "<<");
        if (s.size() != 35) {
            std::fprintf(stderr, "Unexpected string size: %zu\n", s.size());
            return 2;
        }
    }

    try {
        throw std::runtime_error(std::string(200, 'x'));
    } catch (const std::exception& e) {
        if (std::strlen(e.what()) != 200)
            return 3;
    }

    auto mtx = std::make_shared<std::mutex>();
    {
        std::lock_guard<std::mutex> lock(*mtx);
    }
    std::unordered_map<uint64_t, std::shared_ptr<std::mutex>> table;
    table[42] = mtx;
    return table.size() == 1 ? 0 : 4;
}
