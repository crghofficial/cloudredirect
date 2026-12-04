#pragma once

// Linux SysV x86-64 CAppInfoCache / KeyValues resolver.
// Matches instruction patterns instead of fixed RVAs and rejects ambiguous hits.
#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <initializer_list>
#include <vector>

namespace LinuxKv64 {

struct Range {
    uintptr_t begin, end;
    bool executable, writable;
};

// /proc/maps ends are page aligned while PT_LOAD p_memsz need not be, so clip
// to the overlap instead of dropping the final anonymous BSS mapping.
inline bool ClipRange(uintptr_t lo, uintptr_t hi, uintptr_t imageBegin, uintptr_t imageEnd,
                      bool executable, bool writable, Range& result) {
    lo = std::max(lo, imageBegin);
    hi = std::min(hi, imageEnd);
    if (lo >= hi)
        return false;
    result = {lo, hi, executable, writable};
    return true;
}

struct Addresses {
    uintptr_t engineGlobal = 0, readConfig = 0, getSection = 0;
    uintptr_t findKey = 0, setU64 = 0, setInt = 0, setString = 0;
    uint32_t cacheOffset = 0;
};

inline bool Contains(const std::vector<Range>& ranges, uintptr_t at, size_t len,
                     bool executable = false, bool writable = false) {
    if (at + len < at)
        return false;
    for (const auto& range : ranges) {
        if (at >= range.begin && at + len <= range.end &&
            (!executable || range.executable) &&
            (!writable || range.writable)) {
            return true;
        }
    }
    return false;
}

inline uintptr_t Unique(const std::vector<Range>& ranges, std::initializer_list<int> pattern) {
    uintptr_t result = 0;
    for (const auto& range : ranges) {
        if (!range.executable || range.end < range.begin || range.end - range.begin < pattern.size())
            continue;
        const auto* bytes = reinterpret_cast<const uint8_t*>(range.begin);
        for (size_t i = 0; i <= range.end - range.begin - pattern.size(); ++i) {
            size_t j = 0;
            for (int byte : pattern) {
                if (byte >= 0 && bytes[i + j] != byte)
                    break;
                ++j;
            }
            if (j == pattern.size()) {
                if (result)
                    return 0;
                result = range.begin + i;
            }
        }
    }
    return result;
}

inline uintptr_t Rel32(uintptr_t instruction, size_t displacement, size_t length) {
    int32_t disp = 0;
    std::memcpy(&disp, reinterpret_cast<const void*>(instruction + displacement), sizeof(disp));
    return instruction + length + static_cast<intptr_t>(disp);
}

inline bool Resolve(const std::vector<Range>& ranges, Addresses& out) {
    Addresses addrs;
    // ReadConfigU64's tree walk fixes root/nodes/stride to +0x28/+0x40/32.
    addrs.findKey = Unique(ranges, {0x41, 0x57, 0x49, 0x89, 0xf7, 0x41, 0x56, 0x49, 0x89, 0xf6,
                                    0x41, 0x55, 0x41, 0x54, 0x41, 0x89, 0xd4, 0x55, 0x53, 0x48,
                                    0x89, 0xfb, 0x48, 0x81, 0xec, 0x48, 0x04, 0,    0});
    addrs.setU64 = Unique(ranges,
                          {0x48, 0x85, 0xff, 0x74, 0x2b, 0x55, 0x48, 0x89, 0xf5, 0x53, 0x48, 0x89, 0xfb,
                           0x48, 0x83, 0xec, 0x08, 0xe8, -1,   -1,   -1,   -1,   0x0f, 0xb6, 0x43, 0x13,
                           0x48, 0x89, 0x2b, 0x83, 0xe0, 0xe1, 0x83, 0xc8, 0x0e, 0x88, 0x43, 0x13});
    addrs.setInt = Unique(ranges,
                          {0x48, 0x85, 0xff, 0x74, 0x2b, 0x55, 0x89, 0xf5, 0x53, 0x48, 0x89, 0xfb,
                           0x48, 0x83, 0xec, 0x08, 0xe8, -1,   -1,   -1,   -1,   0x0f, 0xb6, 0x43, 0x13,
                           0x89, 0x2b, 0x83, 0xe0, 0xe1, 0x83, 0xc8, 0x04, 0x88, 0x43, 0x13});
    addrs.setString = Unique(ranges, {0x48, 0x85, 0xff, 0x74, 0x7b, 0x41, 0x54, 0x55, 0x48, 0x89,
                                      0xf5, 0x53, 0x48, 0x89, 0xfb, 0xe8, -1,   -1,   -1,   -1,
                                      0x48, 0x85, 0xed, 0x74, 0x6f, 0x48, 0x89, 0xef});

    // Quota and maxnumfiles are read by the same CUserRemoteStorage method;
    // its global load and cache LEA tie the engine pointer to ReadConfigU64.
    uintptr_t engine = Unique(
        ranges, {0x4c, 0x8d, 0x3d, -1,   -1,   -1,   -1,   0x49, 0x8b, 0x07, 0x4c, 0x8d, 0xb0, -1,
                 -1,   -1,   -1,   0x4c, 0x89, 0xf7, 0xe8, -1,   -1,   -1,   -1,   0x45, 0x31, 0xc0,
                 0x89, 0xde, 0xba, 0x0a, 0,    0,    0,    0x48, 0x8d, 0x0d, -1,   -1,   -1,   -1,
                 0x4c, 0x89, 0xf7, 0x89, 0x5c, 0x24, 0x0c, 0xe8, -1,   -1,   -1,   -1});
    if (!addrs.findKey || !addrs.setU64 || !addrs.setInt || !addrs.setString || !engine)
        return false;

    addrs.readConfig = Rel32(engine + 49, 1, 5);
    const uint8_t readPrefix[] = {0x55, 0x53, 0x4c, 0x89, 0xc3, 0x48, 0x83, 0xec, 0x08, 0x48,
                                  0x63, 0x47, 0x28, 0x83, 0xf8, 0xff, 0x74, 0x32, 0x48, 0x8b,
                                  0x7f, 0x40, 0x41, 0x89, 0xd1, 0x48, 0x89, 0xcd};
    if (!Contains(ranges, addrs.readConfig, sizeof(readPrefix), true) ||
        std::memcmp(reinterpret_cast<void*>(addrs.readConfig), readPrefix, sizeof(readPrefix)) != 0)
        return false;

    addrs.engineGlobal = Rel32(engine, 3, 7);
    std::memcpy(&addrs.cacheOffset, reinterpret_cast<const void*>(engine + 13), sizeof(addrs.cacheOffset));
    if (addrs.cacheOffset == 0 || addrs.cacheOffset > 0x100000 ||
        !Contains(ranges, addrs.engineGlobal, sizeof(void*), false, true))
        return false;

    uintptr_t quotaName = Rel32(engine + 35, 3, 7);
    if (!Contains(ranges, quotaName, 6) ||
        std::memcmp(reinterpret_cast<void*>(quotaName), "quota", 6) != 0)
        return false;

    // Scan ReadConfigU64 for its direct calls to GetSection and the read-only
    // FindKey wrapper (which tail-jumps into the 4-argument FindKey above).
    constexpr size_t kCallWindowStart = 0x40;
    constexpr size_t kCallWindowEnd = 0xB0;
    if (!Contains(ranges, addrs.readConfig, kCallWindowEnd + 5, true))
        return false;

    const uint8_t sectionPrefix[] = {0x83, 0xfe, 0x07, 0x7f, 0x2b, 0x83, 0xfe, 0x01};
    const uint8_t wrapperPrefix[] = {0x31, 0xc9, 0x31, 0xd2, 0xe9};
    uintptr_t foundSection = 0;
    bool foundWrapper = false;
    const auto* code = reinterpret_cast<const uint8_t*>(addrs.readConfig);
    for (size_t off = kCallWindowStart; off < kCallWindowEnd; ++off) {
        if (code[off] != 0xe8)
            continue;
        uintptr_t target = Rel32(addrs.readConfig + off, 1, 5);
        if (!foundSection && Contains(ranges, target, 30, true) &&
            std::memcmp(reinterpret_cast<void*>(target), sectionPrefix, sizeof(sectionPrefix)) == 0) {
            foundSection = target;
        } else if (!foundWrapper && Contains(ranges, target, 9, true) &&
                   std::memcmp(reinterpret_cast<void*>(target), wrapperPrefix, sizeof(wrapperPrefix)) == 0 &&
                   Rel32(target + 4, 1, 5) == addrs.findKey) {
            foundWrapper = true;
        }
    }
    if (!foundSection || !foundWrapper)
        return false;

    addrs.getSection = foundSection;
    out = addrs;
    return true;
}

} // namespace LinuxKv64
