#pragma once

// Linux SysV x86-64 CAppInfoCache / KeyValues resolver.
// Matches instruction patterns and call-graph invariants instead of fixed RVAs
// or hardcoded CAppInfoCache RB-tree offsets, and rejects ambiguous hits.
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
    uint32_t cacheOffset = 0, rootOffset = 0, nodesOffset = 0;
};

struct Diagnostics {
    const char* failedStage = "ok";
    bool hasSetU64 = false;
    bool hasSetInt = false;
    bool hasSetString = false;
    bool hasEngine = false;
    bool hasReadConfigLayout = false;
    bool hasRbTreeWalk = false;
    bool hasEngineGlobal = false;
    bool hasQuotaString = false;
    bool hasGetSection = false;
    bool hasFindKeyRo = false;
    uint32_t rootOffset = 0;
    uint32_t nodesOffset = 0;
    uint32_t findKey4Targets = 0;
    uint32_t findKey4Calls = 0;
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

inline uintptr_t Rel8(uintptr_t instruction, size_t displacement, size_t length) {
    int8_t disp = 0;
    std::memcpy(&disp, reinterpret_cast<const void*>(instruction + displacement), sizeof(disp));
    return instruction + length + static_cast<intptr_t>(disp);
}

inline bool LooksLikeFindKey(const std::vector<Range>& ranges, uintptr_t target) {
    constexpr size_t kBodyCheck = 0x100;
    if (!Contains(ranges, target, kBodyCheck, true))
        return false;
    const auto* body = reinterpret_cast<const uint8_t*>(target);

    // KeyValues::FindKey allocates a 1024-byte stack buffer for '/'-split path segments.
    bool hasStackBuf = false;
    for (size_t i = 0; i + 7 <= 0x30; ++i) {
        if (body[i] == 0x48 && body[i + 1] == 0x81 && body[i + 2] == 0xec) {
            uint32_t frameSize = 0;
            std::memcpy(&frameSize, body + i + 3, sizeof(frameSize));
            if (frameSize >= 0x380 && frameSize <= 0x580) {
                hasStackBuf = true;
                break;
            }
        }
    }
    if (!hasStackBuf)
        return false;

    // Must scan for the '/' subkey path separator (mov $0x2f, %esi).
    for (size_t i = 0; i + 5 <= kBodyCheck; ++i) {
        if (body[i] == 0xbe && body[i + 1] == 0x2f && body[i + 2] == 0x00 &&
            body[i + 3] == 0x00 && body[i + 4] == 0x00) {
            return true;
        }
    }
    return false;
}

inline bool ContainsBytes(const uint8_t* haystack, size_t haystackLen,
                          const uint8_t* needle, size_t needleLen) {
    if (needleLen > haystackLen)
        return false;
    for (size_t i = 0; i + needleLen <= haystackLen; ++i) {
        if (std::memcmp(haystack + i, needle, needleLen) == 0)
            return true;
    }
    return false;
}

// Parse ReadConfigU64's CUtlRBTree header loads and verify the exact 32-byte
// node walk (left@+0, right@+4, appId@+0x10, appInfo@+0x18).
inline bool ParseReadConfigTree(const std::vector<Range>& ranges, uintptr_t readConfig,
                                uint32_t& outRootOffset, uint32_t& outNodesOffset,
                                uintptr_t& outFoundNode, Diagnostics& diag) {
    if (!Contains(ranges, readConfig, 0x30, true))
        return false;
    const auto* code = reinterpret_cast<const uint8_t*>(readConfig);

    // push rbp; push rbx; mov r8, rbx; sub rsp, 8
    const uint8_t prologue[] = {0x55, 0x53, 0x4c, 0x89, 0xc3, 0x48, 0x83, 0xec, 0x08};
    if (std::memcmp(code, prologue, sizeof(prologue)) != 0)
        return false;

    size_t pos = sizeof(prologue);
    // movslq disp(%rdi), %rax  (root index at cache + rootOffset)
    uint32_t rootOff = 0;
    if (code[pos] == 0x48 && code[pos + 1] == 0x63 && code[pos + 2] == 0x47) {
        int8_t d8 = static_cast<int8_t>(code[pos + 3]);
        if (d8 < 0)
            return false;
        rootOff = static_cast<uint32_t>(d8);
        pos += 4;
    } else if (code[pos] == 0x48 && code[pos + 1] == 0x63 && code[pos + 2] == 0x87) {
        int32_t d32 = 0;
        std::memcpy(&d32, code + pos + 3, sizeof(d32));
        if (d32 < 0)
            return false;
        rootOff = static_cast<uint32_t>(d32);
        pos += 7;
    } else {
        return false;
    }

    // cmp $-1, %eax; je rel8
    if (code[pos] != 0x83 || code[pos + 1] != 0xf8 || code[pos + 2] != 0xff || code[pos + 3] != 0x74)
        return false;
    pos += 5;

    // mov disp(%rdi), %rdi  (nodes array pointer at cache + nodesOffset)
    uint32_t nodesOff = 0;
    if (code[pos] == 0x48 && code[pos + 1] == 0x8b && code[pos + 2] == 0x7f) {
        int8_t d8 = static_cast<int8_t>(code[pos + 3]);
        if (d8 < 0)
            return false;
        nodesOff = static_cast<uint32_t>(d8);
        pos += 4;
    } else if (code[pos] == 0x48 && code[pos + 1] == 0x8b && code[pos + 2] == 0xbf) {
        int32_t d32 = 0;
        std::memcpy(&d32, code + pos + 3, sizeof(d32));
        if (d32 < 0)
            return false;
        nodesOff = static_cast<uint32_t>(d32);
        pos += 7;
    } else {
        return false;
    }

    // CUtlRBTree layout invariant: m_Elements.m_Memory.m_pMemory follows m_Root by 0x18 bytes.
    if (rootOff > 0x1000 || nodesOff != rootOff + 0x18)
        return false;

    // mov %edx, %r9d; mov %rcx, %rbp; jmp rel8 (loopEntry)
    const uint8_t saveArgs[] = {0x41, 0x89, 0xd1, 0x48, 0x89, 0xcd, 0xeb};
    if (std::memcmp(code + pos, saveArgs, sizeof(saveArgs)) != 0)
        return false;
    uintptr_t loopEntry = Rel8(readConfig + pos + 6, 1, 2);
    if (loopEntry <= readConfig + pos + 8 || loopEntry > readConfig + 0x80)
        return false;

    diag.hasReadConfigLayout = true;
    diag.rootOffset = rootOff;
    diag.nodesOffset = nodesOff;

    // Verify the exact 32-byte RB-tree node walk at loopEntry:
    //   shl $5, %rax; lea (%rdi,%rax,1), %rdx; mov 0x10(%rdx), %ecx; cmp %ecx, %esi; jb left
    //   cmp %esi, %ecx; jae found; movslq 0x4(%rdx), %rax; cmp $-1, %eax
    if (!Contains(ranges, loopEntry, 0x20, true))
        return false;
    const auto* lp = reinterpret_cast<const uint8_t*>(loopEntry);
    const uint8_t stepHead[] = {0x48, 0xc1, 0xe0, 0x05, 0x48, 0x8d, 0x14, 0x07,
                                0x8b, 0x4a, 0x10, 0x39, 0xce, 0x72};
    if (std::memcmp(lp, stepHead, sizeof(stepHead)) != 0)
        return false;
    uintptr_t leftStep = Rel8(loopEntry + 13, 1, 2);
    const uint8_t leftCheck[] = {0x48, 0x63, 0x02, 0x83, 0xf8, 0xff};
    if (!Contains(ranges, leftStep, sizeof(leftCheck), true) ||
        std::memcmp(reinterpret_cast<const void*>(leftStep), leftCheck, sizeof(leftCheck)) != 0)
        return false;

    if (lp[15] != 0x39 || lp[16] != 0xf1 || lp[17] != 0x73)
        return false;
    uintptr_t foundNode = Rel8(loopEntry + 17, 1, 2);
    const uint8_t foundCheck[] = {0x48, 0x8b, 0x7c, 0x07, 0x18};
    if (!Contains(ranges, foundNode, sizeof(foundCheck), true) ||
        std::memcmp(reinterpret_cast<const void*>(foundNode), foundCheck, sizeof(foundCheck)) != 0)
        return false;

    const uint8_t rightCheck[] = {0x48, 0x63, 0x42, 0x04, 0x83, 0xf8, 0xff};
    if (std::memcmp(lp + 19, rightCheck, sizeof(rightCheck)) != 0)
        return false;

    diag.hasRbTreeWalk = true;
    outRootOffset = rootOff;
    outNodesOffset = nodesOff;
    outFoundNode = foundNode;
    return true;
}

// Resolve 4-arg KeyValues::FindKey(this, const char* keyName, bool bCreate, bool* pCreated)
// from verified call sites feeding directly into KeyValues::SetUint64 / KeyValues::SetString:
//   xor %ecx, %ecx (pCreated=nullptr), mov $1, %edx (bCreate=true), lea ascii(%rip), %rsi,
//   call FindKey4; mov %rax, %rdi; ...; call SetUint64 / SetString
inline uintptr_t ResolveCreateFindKey(const std::vector<Range>& ranges,
                                      uintptr_t setU64, uintptr_t setString,
                                      uint32_t& outTargets, uint32_t& outCalls) {
    outTargets = 0;
    outCalls = 0;
    uintptr_t uniqueTarget = 0;
    uint32_t callCount = 0;
    bool ambiguous = false;

    const uint8_t xorEcx[] = {0x31, 0xc9};
    const uint8_t movEdx1[] = {0xba, 0x01, 0x00, 0x00, 0x00};

    for (const auto& range : ranges) {
        if (!range.executable || range.end <= range.begin || range.end - range.begin < 64)
            continue;
        const auto* bytes = reinterpret_cast<const uint8_t*>(range.begin);
        const size_t len = range.end - range.begin;
        for (size_t i = 48; i + 5 <= len; ++i) {
            if (bytes[i] != 0xe8)
                continue;
            uintptr_t callee = Rel32(range.begin + i, 1, 5);
            if (callee != setU64 && callee != setString)
                continue;

            for (size_t back = 8; back <= 16 && back <= i; ++back) {
                size_t callOff = i - back;
                if (bytes[callOff] != 0xe8 ||
                    bytes[callOff + 5] != 0x48 || bytes[callOff + 6] != 0x89 || bytes[callOff + 7] != 0xc7)
                    continue;

                uintptr_t cand = Rel32(range.begin + callOff, 1, 5);
                if (!LooksLikeFindKey(ranges, cand))
                    continue;

                size_t winStart = (callOff >= 36) ? (callOff - 36) : 0;
                const uint8_t* win = bytes + winStart;
                size_t winLen = callOff - winStart;
                if (!ContainsBytes(win, winLen, xorEcx, sizeof(xorEcx)) ||
                    !ContainsBytes(win, winLen, movEdx1, sizeof(movEdx1)))
                    continue;

                // Verify a RIP-relative ASCII key-name LEA into %rsi (48 8d 35 rel32).
                bool hasAsciiKeyLea = false;
                for (size_t k = 0; k + 7 <= winLen; ++k) {
                    if (win[k] == 0x48 && win[k + 1] == 0x8d && win[k + 2] == 0x35) {
                        uintptr_t strAddr = Rel32(range.begin + winStart + k, 3, 7);
                        if (Contains(ranges, strAddr, 2)) {
                            const auto* s = reinterpret_cast<const uint8_t*>(strAddr);
                            if (s[0] >= 0x20 && s[0] < 0x7f) {
                                hasAsciiKeyLea = true;
                                break;
                            }
                        }
                    }
                }
                if (!hasAsciiKeyLea)
                    continue;

                if (uniqueTarget == 0) {
                    uniqueTarget = cand;
                    outTargets = 1;
                    callCount = 1;
                } else if (uniqueTarget == cand) {
                    ++callCount;
                } else {
                    ++outTargets;
                    ambiguous = true;
                }
                break;
            }
        }
    }

    outCalls = callCount;
    if (ambiguous || uniqueTarget == 0 || callCount < 3)
        return 0;
    return uniqueTarget;
}

inline bool Resolve(const std::vector<Range>& ranges, Addresses& out, Diagnostics* diagOut = nullptr) {
    Diagnostics diag;
    auto fail = [&](const char* stage) {
        diag.failedStage = stage;
        if (diagOut)
            *diagOut = diag;
        return false;
    };

    Addresses addrs;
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
    diag.hasSetU64 = addrs.setU64 != 0;
    diag.hasSetInt = addrs.setInt != 0;
    diag.hasSetString = addrs.setString != 0;

    // Quota and maxnumfiles are read by the same CUserRemoteStorage method;
    // its global load and cache LEA tie the engine pointer to ReadConfigU64.
    uintptr_t engine = Unique(
        ranges, {0x4c, 0x8d, 0x3d, -1,   -1,   -1,   -1,   0x49, 0x8b, 0x07, 0x4c, 0x8d, 0xb0, -1,
                 -1,   -1,   -1,   0x4c, 0x89, 0xf7, 0xe8, -1,   -1,   -1,   -1,   0x45, 0x31, 0xc0,
                 0x89, 0xde, 0xba, 0x0a, 0,    0,    0,    0x48, 0x8d, 0x0d, -1,   -1,   -1,   -1,
                 0x4c, 0x89, 0xf7, 0x89, 0x5c, 0x24, 0x0c, 0xe8, -1,   -1,   -1,   -1});
    diag.hasEngine = engine != 0;

    if (!addrs.setU64 || !addrs.setInt || !addrs.setString)
        return fail("setters");
    if (!engine)
        return fail("engine_site");

    addrs.readConfig = Rel32(engine + 49, 1, 5);
    uintptr_t foundNode = 0;
    if (!ParseReadConfigTree(ranges, addrs.readConfig, addrs.rootOffset, addrs.nodesOffset, foundNode, diag))
        return fail(diag.hasReadConfigLayout ? "rbtree_walk" : "read_config_layout");

    addrs.engineGlobal = Rel32(engine, 3, 7);
    std::memcpy(&addrs.cacheOffset, reinterpret_cast<const void*>(engine + 13), sizeof(addrs.cacheOffset));
    if (addrs.cacheOffset == 0 || addrs.cacheOffset > 0x100000 ||
        !Contains(ranges, addrs.engineGlobal, sizeof(void*), false, true))
        return fail("engine_global");
    diag.hasEngineGlobal = true;

    uintptr_t quotaName = Rel32(engine + 35, 3, 7);
    if (!Contains(ranges, quotaName, 6) ||
        std::memcmp(reinterpret_cast<void*>(quotaName), "quota", 6) != 0)
        return fail("quota_string");
    diag.hasQuotaString = true;

    // Resolve 4-arg KeyValues::FindKey(this, name, bCreate, pCreated) from its
    // verified call graph into SetUint64 / SetString (works across both classic
    // unified FindKey and Steam Beta's split read-only/create FindKey).
    addrs.findKey = ResolveCreateFindKey(ranges, addrs.setU64, addrs.setString,
                                         diag.findKey4Targets, diag.findKey4Calls);
    if (!addrs.findKey)
        return fail("find_key4");

    // Scan ReadConfigU64 after foundNode for its direct calls to GetSection and
    // the read-only FindKey helper.
    constexpr size_t kCallWindowStart = 0x10;
    constexpr size_t kCallWindowEnd = 0x50;
    if (!Contains(ranges, foundNode, kCallWindowEnd + 5, true))
        return fail("read_config_calls");

    const uint8_t sectionPrefix[] = {0x83, 0xfe, 0x07, 0x7f, 0x2b, 0x83, 0xfe, 0x01};
    const uint8_t classicWrapperPrefix[] = {0x31, 0xc9, 0x31, 0xd2, 0xe9};
    uintptr_t foundSection = 0;
    bool foundFindKeyRo = false;
    const auto* tail = reinterpret_cast<const uint8_t*>(foundNode);
    for (size_t off = kCallWindowStart; off < kCallWindowEnd; ++off) {
        if (tail[off] != 0xe8)
            continue;
        uintptr_t target = Rel32(foundNode + off, 1, 5);
        if (!foundSection && Contains(ranges, target, 30, true) &&
            std::memcmp(reinterpret_cast<void*>(target), sectionPrefix, sizeof(sectionPrefix)) == 0) {
            foundSection = target;
            diag.hasGetSection = true;
        } else if (foundSection && !foundFindKeyRo && Contains(ranges, target, 5, true)) {
            const auto* tgt = reinterpret_cast<const uint8_t*>(target);
            if (Contains(ranges, target, 9, true) &&
                std::memcmp(tgt, classicWrapperPrefix, sizeof(classicWrapperPrefix)) == 0 &&
                Rel32(target + 4, 1, 5) == addrs.findKey) {
                // Classic read-only wrapper: xor ecx,ecx; xor edx,edx; jmp FindKey4
                foundFindKeyRo = true;
                diag.hasFindKeyRo = true;
            } else if (tgt[0] == 0xe9 && LooksLikeFindKey(ranges, Rel32(target, 1, 5))) {
                // Steam Beta split read-only wrapper: jmp FindKeyRO
                foundFindKeyRo = true;
                diag.hasFindKeyRo = true;
            } else if (LooksLikeFindKey(ranges, target)) {
                foundFindKeyRo = true;
                diag.hasFindKeyRo = true;
            }
        }
    }
    if (!foundSection || !foundFindKeyRo)
        return fail("read_config_calls");

    addrs.getSection = foundSection;
    out = addrs;
    if (diagOut)
        *diagOut = diag;
    return true;
}

} // namespace LinuxKv64
