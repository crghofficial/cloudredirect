#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dlfcn.h>
#include <unistd.h>

int main(int argc, char** argv) {
    if (argc != 2 || !dlsym(RTLD_DEFAULT, "CR_GetVersion"))
        return 1;
    // Let the preload start waiting for steamclient when running as a launcher.
    usleep(200000);
    const char* preload = std::getenv("LD_PRELOAD");
    if (std::strcmp(argv[1], "--expect-unset") == 0) {
        if (preload && preload[0] != '\0') {
            std::fprintf(stderr, "Expected LD_PRELOAD to be cleared, got: %s\n", preload);
            return 2;
        }
        return 0;
    }
    if (!preload || std::strcmp(preload, argv[1]) != 0) {
        std::fprintf(stderr, "Expected LD_PRELOAD='%s', got '%s'\n",
                     argv[1], preload ? preload : "(null)");
        return 2;
    }
    return 0;
}
