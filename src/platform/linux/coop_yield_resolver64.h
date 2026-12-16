#pragma once

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <vector>

namespace LinuxCoopYield64 {

struct Range {
    uintptr_t start;
    uintptr_t end;
    bool executable;
    bool writable;
};

struct Result {
    uintptr_t jobCurGlobal = 0;        // CJob** g_pJobCur in .bss/.data
    uintptr_t yieldWaitTime = 0;       // bool CJob::BYieldingWaitTime(CJob*, uint32_t usec, const char* name)
    uintptr_t yieldIfTimeSlice = 0;    // bool CJob::BYieldIfTimeSlice(CJob*, const char* ctx, bool* outYielded)
};

struct Diagnostics {
    const char* failedStage = "none";
    size_t dtorXrefs = 0;
    size_t thisEqJobCurXrefs = 0;
    size_t waitTimeCandidates = 0;
    size_t timeSliceCandidates = 0;
};

inline bool Contains(const std::vector<Range>& ranges, uintptr_t address, size_t size,
                     bool needExec = false, bool needWrite = false) {
    if (!address || address > UINTPTR_MAX - size) return false;
    const uintptr_t end = address + size;
    for (const auto& r : ranges) {
        if (needExec && !r.executable) continue;
        if (needWrite && !r.writable) continue;
        if (address >= r.start && end <= r.end) return true;
    }
    return false;
}

inline int32_t ReadI32(uintptr_t address) {
    int32_t v = 0;
    std::memcpy(&v, reinterpret_cast<const void*>(address), sizeof(v));
    return v;
}

inline uintptr_t FindUniqueCString(const std::vector<Range>& ranges, const char* needle) {
    const size_t len = std::strlen(needle) + 1;
    uintptr_t match = 0;
    for (const auto& r : ranges) {
        if (r.executable || r.end - r.start < len) continue;
        const auto* base = reinterpret_cast<const uint8_t*>(r.start);
        const size_t size = r.end - r.start;
        for (size_t i = 0; i + len <= size; ++i) {
            if (base[i] == static_cast<uint8_t>(needle[0]) &&
                std::memcmp(base + i, needle, len) == 0) {
                if (i > 0 && base[i - 1] != 0) continue;
                const uintptr_t addr = r.start + i;
                if (match && match != addr) return 0;
                match = addr;
            }
        }
    }
    return match;
}

inline std::vector<uintptr_t> FindRipRelLeaXrefs(const std::vector<Range>& ranges, uintptr_t target) {
    std::vector<uintptr_t> hits;
    if (!target) return hits;
    for (const auto& r : ranges) {
        if (!r.executable || r.end - r.start < 7) continue;
        const auto* base = reinterpret_cast<const uint8_t*>(r.start);
        const size_t size = r.end - r.start;
        for (size_t i = 0; i + 7 <= size; ++i) {
            if ((base[i] == 0x48 || base[i] == 0x4C) && base[i + 1] == 0x8D &&
                (base[i + 2] & 0xC7) == 0x05) {
                const int32_t disp = ReadI32(r.start + i + 3);
                const uintptr_t resolved = r.start + i + 7 + static_cast<intptr_t>(disp);
                if (resolved == target)
                    hits.push_back(r.start + i);
            }
        }
    }
    return hits;
}

inline bool RangeHasRipRelLeaTo(const std::vector<Range>& ranges,
                                uintptr_t start, uintptr_t end, uintptr_t target) {
    if (!target || end <= start || end - start < 7) return false;
    if (!Contains(ranges, start, end - start, true)) return false;
    const auto* code = reinterpret_cast<const uint8_t*>(start);
    const size_t len = end - start;
    for (size_t i = 0; i + 7 <= len; ++i) {
        if ((code[i] == 0x48 || code[i] == 0x4C) && code[i + 1] == 0x8D &&
            (code[i + 2] & 0xC7) == 0x05) {
            const int32_t disp = ReadI32(start + i + 3);
            if (start + i + 7 + static_cast<intptr_t>(disp) == target)
                return true;
        }
    }
    return false;
}

inline bool LooksLikeFunctionEntryByte(const uint8_t* p, size_t avail) {
    if (!p || avail < 4) return false;
    if (p[0] == 0xF3 && p[1] == 0x0F && p[2] == 0x1E && p[3] == 0xFA) return true; // endbr64
    if (p[0] == 0x48 && (p[1] == 0x39 || p[1] == 0x3B) && (p[2] & 0xC7) == 0x05) return true; // cmp [rip+..], r64
    if (p[0] >= 0x50 && p[0] <= 0x57) return true; // push r64
    if (p[0] == 0x41 && p[1] >= 0x54 && p[1] <= 0x57) return true; // push r12..r15
    if (p[0] == 0x48 && p[1] == 0x83 && p[2] == 0xEC) return true; // sub rsp, imm8
    if (p[0] == 0x48 && p[1] == 0x81 && p[2] == 0xEC) return true; // sub rsp, imm32
    return false;
}

// Find enclosing 16-byte-aligned function start preceding `insAddr` (up to maxBack bytes).
// Stops at inter-function padding (>= 2 consecutive 0xCC bytes or ret/jmp + 0xCC/0x90).
inline uintptr_t FindEnclosingFuncStart(const std::vector<Range>& ranges,
                                        uintptr_t insAddr, size_t maxBack = 0x40) {
    const Range* execRange = nullptr;
    for (const auto& r : ranges) {
        if (r.executable && insAddr >= r.start && insAddr < r.end) {
            execRange = &r;
            break;
        }
    }
    if (!execRange) return 0;

    const uintptr_t minAddr = (insAddr > execRange->start + maxBack)
        ? (insAddr - maxBack) : execRange->start;
    // Walk 16-byte aligned candidates backward from insAddr (inclusive).
    uintptr_t cand = insAddr & ~static_cast<uintptr_t>(0xF);
    while (cand >= minAddr) {
        if (cand < execRange->end - 4 &&
            LooksLikeFunctionEntryByte(reinterpret_cast<const uint8_t*>(cand),
                                       execRange->end - cand)) {
            if (cand == execRange->start) return cand;
            // Check for inter-function padding immediately before `cand`.
            const uint8_t prev1 = *reinterpret_cast<const uint8_t*>(cand - 1);
            if (prev1 == 0xCC) {
                // Distinguish >=2-byte 0xCC padding or `ret/jmp + 0xCC` from an
                // inline Assert `__debugbreak()` (which is a single 0xCC followed by jmp).
                if (cand >= execRange->start + 2) {
                    const uint8_t prev2 = *reinterpret_cast<const uint8_t*>(cand - 2);
                    if (prev2 == 0xCC || prev2 == 0xC3) return cand;
                } else {
                    return cand;
                }
            } else if (prev1 == 0xC3 || prev1 == 0x90) {
                return cand;
            }
        }
        if (cand < 16) break;
        cand -= 16;
    }
    return 0;
}

// Find approximate end of function starting at fnStart by scanning for >=2 consecutive
// 0xCC padding bytes (inter-function alignment gap), bounded by maxLen.
inline uintptr_t FindApproxFuncEnd(const std::vector<Range>& ranges,
                                   uintptr_t fnStart, size_t maxLen = 0x180) {
    const Range* execRange = nullptr;
    for (const auto& r : ranges) {
        if (r.executable && fnStart >= r.start && fnStart < r.end) {
            execRange = &r;
            break;
        }
    }
    if (!execRange) return fnStart;
    const uintptr_t limit = std::min(execRange->end, fnStart + maxLen);
    const auto* code = reinterpret_cast<const uint8_t*>(fnStart);
    const size_t len = limit - fnStart;
    for (size_t i = 8; i + 2 <= len; ++i) {
        if (code[i] == 0xCC && code[i + 1] == 0xCC) {
            return fnStart + i;
        }
    }
    return limit;
}

// Collect all direct `jmp rel32` (E9) targets inside [start, end) that land outside [start, end).
inline std::vector<uintptr_t> FindTailJumpTargets(const std::vector<Range>& ranges,
                                                  uintptr_t start, uintptr_t end) {
    std::vector<uintptr_t> targets;
    if (end <= start || end - start < 5) return targets;
    if (!Contains(ranges, start, end - start, true)) return targets;
    const auto* code = reinterpret_cast<const uint8_t*>(start);
    const size_t len = end - start;
    for (size_t i = 0; i + 5 <= len; ++i) {
        if (code[i] != 0xE9) continue;
        const int32_t disp = ReadI32(start + i + 1);
        const uintptr_t target = start + i + 5 + static_cast<intptr_t>(disp);
        if (target >= start && target < end) continue;
        if (!Contains(ranges, target, 16, true)) continue;
        if (std::find(targets.begin(), targets.end(), target) == targets.end())
            targets.push_back(target);
    }
    return targets;
}

// Returns true if [start, end) contains `cmp [rip+disp], rdi` (48 39 3D)
// or `cmp rdi, [rip+disp]` (48 3B 3D) referencing exactGlobal.
inline bool HasCmpRdiWithGlobal(const std::vector<Range>& ranges,
                                uintptr_t start, uintptr_t end, uintptr_t exactGlobal) {
    if (!exactGlobal || end <= start || end - start < 7) return false;
    if (!Contains(ranges, start, end - start, true)) return false;
    const auto* code = reinterpret_cast<const uint8_t*>(start);
    const size_t len = end - start;
    for (size_t i = 0; i + 7 <= len; ++i) {
        if (code[i] == 0x48 && (code[i + 1] == 0x39 || code[i + 1] == 0x3B) &&
            code[i + 2] == 0x3D) {
            const int32_t disp = ReadI32(start + i + 3);
            if (start + i + 7 + static_cast<intptr_t>(disp) == exactGlobal)
                return true;
        }
    }
    return false;
}

inline bool Resolve(const std::vector<Range>& ranges, Result& out, Diagnostics* diag = nullptr) {
    out = {};
    Diagnostics localDiag;
    auto finish = [&](bool ok, const char* stage) {
        localDiag.failedStage = ok ? "none" : stage;
        if (diag) *diag = localDiag;
        return ok;
    };

    // 1. Anchor ~CJob via its unique diagnostic string and cross-verify g_pJobCur
    //    against "this == g_pJobCur" assertions across CJob methods.
    const uintptr_t dtorStr = FindUniqueCString(
        ranges, "~CJOB: %s has an unexpected threaded work item.");
    if (!dtorStr) return finish(false, "dtor_string");

    const auto dtorXrefs = FindRipRelLeaXrefs(ranges, dtorStr);
    localDiag.dtorXrefs = dtorXrefs.size();
    if (dtorXrefs.size() != 1) return finish(false, "dtor_xref");

    const uintptr_t thisEqStr = FindUniqueCString(ranges, "this == g_pJobCur");
    if (!thisEqStr) return finish(false, "this_eq_string");

    const auto thisEqXrefs = FindRipRelLeaXrefs(ranges, thisEqStr);
    localDiag.thisEqJobCurXrefs = thisEqXrefs.size();
    if (thisEqXrefs.size() < 5) return finish(false, "this_eq_xrefs");

    // Extract candidate writable globals compared/stored in ~CJob after dtorStr.
    std::vector<uintptr_t> jobCurCandidates;
    {
        const uintptr_t scanStart = dtorXrefs[0];
        uintptr_t scanEnd = scanStart;
        for (const auto& r : ranges) {
            if (r.executable && scanStart >= r.start && scanStart < r.end) {
                scanEnd = std::min(r.end, scanStart + static_cast<size_t>(0x500));
                break;
            }
        }
        const auto* code = reinterpret_cast<const uint8_t*>(scanStart);
        const size_t len = scanEnd - scanStart;
        for (size_t i = 0; i + 7 <= len; ++i) {
            if (i >= 4 && code[i] == 0xCC && code[i + 1] == 0xCC && code[i + 2] == 0xCC)
                break;
            if ((code[i] == 0x48 || code[i] == 0x4C) &&
                (code[i + 1] == 0x39 || code[i + 1] == 0x3B ||
                 code[i + 1] == 0x89 || code[i + 1] == 0x8B) &&
                (code[i + 2] & 0xC7) == 0x05) {
                const int32_t disp = ReadI32(scanStart + i + 3);
                const uintptr_t target = scanStart + i + 7 + static_cast<intptr_t>(disp);
                if (Contains(ranges, target, sizeof(uintptr_t), false, true) &&
                    std::find(jobCurCandidates.begin(), jobCurCandidates.end(), target) == jobCurCandidates.end()) {
                    jobCurCandidates.push_back(target);
                }
            }
        }
    }

    uintptr_t verifiedJobCur = 0;
    for (uintptr_t cand : jobCurCandidates) {
        size_t cmpMatches = 0;
        for (uintptr_t xref : thisEqXrefs) {
            const uintptr_t winStart = (xref > 0x40) ? (xref - 0x40) : 0;
            if (!Contains(ranges, winStart, xref - winStart, true)) continue;
            const auto* code = reinterpret_cast<const uint8_t*>(winStart);
            const size_t wlen = xref - winStart;
            for (size_t i = 0; i + 7 <= wlen; ++i) {
                if ((code[i] == 0x48 || code[i] == 0x4C) &&
                    (code[i + 1] == 0x39 || code[i + 1] == 0x3B) &&
                    (code[i + 2] & 0xC7) == 0x05) {
                    const int32_t disp = ReadI32(winStart + i + 3);
                    if (winStart + i + 7 + static_cast<intptr_t>(disp) == cand) {
                        ++cmpMatches;
                        break;
                    }
                }
            }
        }
        if (cmpMatches >= 5) {
            if (verifiedJobCur && verifiedJobCur != cand)
                return finish(false, "jobcur_ambiguous");
            verifiedJobCur = cand;
        }
    }
    if (!verifiedJobCur) return finish(false, "jobcur_not_found");
    out.jobCurGlobal = verifiedJobCur;

    // 2. Resolve CJob::BYieldingWaitTime(CJob* this, uint32_t usec, const char* name).
    const uintptr_t strWaitTime = FindUniqueCString(ranges, "BYieldingWaitTime");
    const uintptr_t strFmt = FindUniqueCString(ranges, "%s (%1.2fms)");
    const uintptr_t strWaitFor = FindUniqueCString(ranges, "wait for time");
    const uintptr_t strOneFrame = FindUniqueCString(ranges, "BYieldingWaitOneFrame");
    const uintptr_t strWithLimit = FindUniqueCString(ranges, "BYieldingWaitTimeWithLimit");
    const uintptr_t strWithLimitRT = FindUniqueCString(ranges, "BYieldingWaitTimeWithLimitRealTime");
    const uintptr_t strNonZero = FindUniqueCString(ranges, "0 != cMicrosecondsToSleep");
    const uintptr_t strMaxTimeout = FindUniqueCString(
        ranges, "cMicrosecondsToSleep < k_cMicroSecJobPausedTimeout");

    if (strWaitTime && strFmt && strWaitFor && strNonZero && strMaxTimeout) {
        std::vector<uintptr_t> seenStarts;
        for (uintptr_t xref : thisEqXrefs) {
            const uintptr_t fnStart = FindEnclosingFuncStart(ranges, xref, 0x40);
            if (!fnStart) continue;
            if (std::find(seenStarts.begin(), seenStarts.end(), fnStart) != seenStarts.end())
                continue;
            seenStarts.push_back(fnStart);

            const uintptr_t fnEnd = FindApproxFuncEnd(ranges, fnStart, 0x160);
            if (!HasCmpRdiWithGlobal(ranges, fnStart, std::min(fnEnd, fnStart + 0x38), verifiedJobCur))
                continue;
            if (!RangeHasRipRelLeaTo(ranges, fnStart, fnEnd, strWaitTime) ||
                !RangeHasRipRelLeaTo(ranges, fnStart, fnEnd, strFmt) ||
                !RangeHasRipRelLeaTo(ranges, fnStart, fnEnd, strWaitFor))
                continue;
            if ((strOneFrame && RangeHasRipRelLeaTo(ranges, fnStart, fnEnd, strOneFrame)) ||
                (strWithLimit && RangeHasRipRelLeaTo(ranges, fnStart, fnEnd, strWithLimit)) ||
                (strWithLimitRT && RangeHasRipRelLeaTo(ranges, fnStart, fnEnd, strWithLimitRT)))
                continue;

            // Reject BYieldingWaitOneFrame even if its string were stripped: it passes
            // hardcoded 0xC350 (50000 us) in edx right before the tail jump.
            bool hasHardcoded50ms = false;
            const auto* fcode = reinterpret_cast<const uint8_t*>(fnStart);
            const size_t flen = fnEnd - fnStart;
            for (size_t i = 0; i + 5 <= flen; ++i) {
                if (fcode[i] == 0xBA && fcode[i + 1] == 0x50 && fcode[i + 2] == 0xC3 &&
                    fcode[i + 3] == 0x00 && fcode[i + 4] == 0x00) {
                    hasHardcoded50ms = true;
                    break;
                }
            }
            if (hasHardcoded50ms) continue;

            // Verify tail-jump lands in CJobMgr::BYieldingWaitTime.
            bool tailVerified = false;
            for (uintptr_t tgt : FindTailJumpTargets(ranges, fnStart, fnEnd)) {
                const uintptr_t tgtEnd = FindApproxFuncEnd(ranges, tgt, 0x160);
                if (RangeHasRipRelLeaTo(ranges, tgt, tgtEnd, strNonZero) &&
                    RangeHasRipRelLeaTo(ranges, tgt, tgtEnd, strMaxTimeout)) {
                    tailVerified = true;
                    break;
                }
            }
            if (!tailVerified) continue;

            ++localDiag.waitTimeCandidates;
            out.yieldWaitTime = fnStart;
        }
        if (localDiag.waitTimeCandidates != 1)
            out.yieldWaitTime = 0;
    }

    // 3. Resolve CJob::BYieldIfTimeSlice(CJob* this, const char* ctx, bool* outYielded)
    //    as an independent fallback primitive.
    {
        std::vector<uintptr_t> seenStarts;
        for (uintptr_t xref : thisEqXrefs) {
            const uintptr_t fnStart = FindEnclosingFuncStart(ranges, xref, 0x40);
            if (!fnStart || fnStart == out.yieldWaitTime) continue;
            if (std::find(seenStarts.begin(), seenStarts.end(), fnStart) != seenStarts.end())
                continue;
            seenStarts.push_back(fnStart);

            const uintptr_t fnEnd = FindApproxFuncEnd(ranges, fnStart, 0xC0);
            if (!HasCmpRdiWithGlobal(ranges, fnStart, std::min(fnEnd, fnStart + 0x20), verifiedJobCur))
                continue;

            // Verify tail-jump lands in CJobMgr::BYieldIfTimeSlice (checks 10,000 us = 0x2710).
            bool tailVerified = false;
            for (uintptr_t tgt : FindTailJumpTargets(ranges, fnStart, fnEnd)) {
                const uintptr_t tgtEnd = FindApproxFuncEnd(ranges, tgt, 0x120);
                if (!Contains(ranges, tgt, tgtEnd - tgt, true)) continue;
                const auto* tcode = reinterpret_cast<const uint8_t*>(tgt);
                const size_t tlen = tgtEnd - tgt;
                for (size_t i = 0; i + 6 <= tlen; ++i) {
                    // cmp rax, 0x2710 (48 3D 10 27 00 00) or cmp eax/r64, 0x2710
                    if (tcode[i] == 0x48 && tcode[i + 1] == 0x3D &&
                        tcode[i + 2] == 0x10 && tcode[i + 3] == 0x27 &&
                        tcode[i + 4] == 0x00 && tcode[i + 5] == 0x00) {
                        tailVerified = true;
                        break;
                    }
                }
                if (tailVerified) break;
            }
            if (!tailVerified) continue;

            ++localDiag.timeSliceCandidates;
            out.yieldIfTimeSlice = fnStart;
        }
        if (localDiag.timeSliceCandidates != 1)
            out.yieldIfTimeSlice = 0;
    }

    if (!out.yieldWaitTime && !out.yieldIfTimeSlice)
        return finish(false, "no_yield_primitive");

    return finish(true, "none");
}

} // namespace LinuxCoopYield64
