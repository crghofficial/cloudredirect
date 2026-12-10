#pragma once

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <vector>

namespace LinuxStats64 {

struct Range {
    uintptr_t start;
    uintptr_t end;
    bool executable;
    bool writable;
};

struct BAsyncSendResult {
    uintptr_t funcAddr = 0;
    size_t prologueLen = 0;
};

struct LivePlaytimeResult {
    uintptr_t playtimeWriter = 0;
    size_t writerPrologueLen = 0;
    uintptr_t msgCtor = 0;
    uintptr_t msgInit = 0;
    uintptr_t msgDtor = 0;
    size_t offEmsg = 0;
    size_t offBody = 0;
    size_t respGamesCountOff = 0;
    size_t respGamesArrayOff = 0;
    size_t respGamesElemSkip = 0;
};

struct Diagnostics {
    const char* failedStage = "none";
    size_t bAsyncSendXrefs = 0;
    size_t bAsyncSendCandidates = 0;
    size_t lastPlayedXrefs = 0;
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
    const size_t len = std::strlen(needle) + 1; // include NUL terminator
    uintptr_t match = 0;
    for (const auto& r : ranges) {
        if (r.executable || r.end - r.start < len) continue;
        const auto* base = reinterpret_cast<const uint8_t*>(r.start);
        const size_t size = r.end - r.start;
        for (size_t i = 0; i + len <= size; ++i) {
            if (base[i] == static_cast<uint8_t>(needle[0]) &&
                std::memcmp(base + i, needle, len) == 0) {
                // Ensure we matched the start of a C-string (preceded by NUL or section start)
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

// Strict whitelist decoder for position-independent x86-64 function prologues.
// Returns the exact instruction-boundary length >= minLen (up to maxOut), or 0
// if any instruction in the stolen prefix is RIP-relative, control-flow, or unknown.
inline size_t MeasureSafePrologue64(const uint8_t* code, size_t avail,
                                    size_t minLen = 14, size_t maxOut = 24) {
    if (!code || avail < minLen) return 0;
    size_t pos = 0;
    while (pos < minLen) {
        if (pos >= avail || pos >= maxOut) return 0;
        const uint8_t b0 = code[pos];
        size_t insnLen = 0;

        // endbr64: F3 0F 1E FA
        if (pos + 4 <= avail && b0 == 0xF3 && code[pos + 1] == 0x0F &&
            code[pos + 2] == 0x1E && code[pos + 3] == 0xFA) {
            insnLen = 4;
        }
        // push r64 (rax..rdi): 50..57
        else if (b0 >= 0x50 && b0 <= 0x57) {
            insnLen = 1;
        }
        // push r8..r15: 41 50..57
        else if (pos + 2 <= avail && b0 == 0x41 && code[pos + 1] >= 0x50 && code[pos + 1] <= 0x57) {
            insnLen = 2;
        }
        // mov reg32, reg32 (mod==11): 89 C0..FF
        else if (pos + 2 <= avail && b0 == 0x89 && (code[pos + 1] & 0xC0) == 0xC0) {
            insnLen = 2;
        }
        // REX mov reg, reg (mod==11): (41|44|45|48|49|4C|4D) 89 C0..FF
        else if (pos + 3 <= avail &&
                 (b0 == 0x41 || b0 == 0x44 || b0 == 0x45 ||
                  b0 == 0x48 || b0 == 0x49 || b0 == 0x4C || b0 == 0x4D) &&
                 code[pos + 1] == 0x89 && (code[pos + 2] & 0xC0) == 0xC0) {
            insnLen = 3;
        }
        // sub rsp, imm8: 48 83 EC <imm8>
        else if (pos + 4 <= avail && b0 == 0x48 && code[pos + 1] == 0x83 && code[pos + 2] == 0xEC) {
            insnLen = 4;
        }
        // sub rsp, imm32: 48 81 EC <imm32>
        else if (pos + 7 <= avail && b0 == 0x48 && code[pos + 1] == 0x81 && code[pos + 2] == 0xEC) {
            insnLen = 7;
        } else {
            return 0;
        }

        pos += insnLen;
        if (pos > maxOut) return 0;
    }
    return pos;
}

inline uintptr_t FindEnclosingAlignedStart(const std::vector<Range>& ranges,
                                           uintptr_t xrefAddr, size_t maxBack = 0x80) {
    for (size_t back = 0x10; back <= maxBack; ++back) {
        if (xrefAddr <= back) break;
        const uintptr_t cand = xrefAddr - back;
        if ((cand & 0xF) != 0) continue;
        if (!Contains(ranges, cand - 1, 2, true)) continue;
        const uint8_t prev = *reinterpret_cast<const uint8_t*>(cand - 1);
        if (prev == 0xCC || prev == 0x90) return cand;
    }
    return 0;
}

inline bool ContainsBytes(const uint8_t* hay, size_t hayLen, const uint8_t* pat, size_t patLen) {
    if (hayLen < patLen) return false;
    for (size_t i = 0; i + patLen <= hayLen; ++i) {
        if (hay[i] == pat[0] && std::memcmp(hay + i, pat, patLen) == 0)
            return true;
    }
    return false;
}

inline bool ResolveBAsyncSend(const std::vector<Range>& ranges, BAsyncSendResult& out,
                              Diagnostics* diag = nullptr) {
    out = {};
    Diagnostics local{};
    auto fail = [&](const char* stage) {
        local.failedStage = stage;
        if (diag) *diag = local;
        return false;
    };

    const uintptr_t strAddr = FindUniqueCString(ranges, "CProtoBufMsg::BAsyncSend");
    if (!strAddr) return fail("basyncsend_string");

    const auto xrefs = FindRipRelLeaXrefs(ranges, strAddr);
    local.bAsyncSendXrefs = xrefs.size();
    if (xrefs.empty()) return fail("basyncsend_xrefs");

    // Overload 1: CProtoBufMsgBase::BAsyncSend(CProtoBufMsgBase* this, uint32_t connHandle)
    // Distinct from the 4-arg overload because it queries virtual GetSerializedBodySize
    // via `mov rax, [rbx]; mov rdi, rbx; call qword ptr [rax+0x20]`.
    static const uint8_t kMovRbxRdi[] = {0x48, 0x89, 0xFB};
    static const uint8_t kVirtGetSize[] = {0x48, 0x8B, 0x03, 0x48, 0x89, 0xDF, 0xFF, 0x50, 0x20};

    BAsyncSendResult found{};
    for (uintptr_t xref : xrefs) {
        const uintptr_t fn = FindEnclosingAlignedStart(ranges, xref, 0x80);
        if (!fn || !Contains(ranges, fn, 0xB0, true)) continue;
        const auto* code = reinterpret_cast<const uint8_t*>(fn);
        const size_t proLen = MeasureSafePrologue64(code, 0x30, 14, 24);
        if (!proLen) continue;
        if (!ContainsBytes(code, proLen, kMovRbxRdi, sizeof(kMovRbxRdi))) continue;

        const size_t bodyWindow = 0x80;
        if (!Contains(ranges, xref, bodyWindow, true)) continue;
        const auto* afterLea = reinterpret_cast<const uint8_t*>(xref);
        if (!ContainsBytes(afterLea, bodyWindow, kVirtGetSize, sizeof(kVirtGetSize))) continue;

        ++local.bAsyncSendCandidates;
        found.funcAddr = fn;
        found.prologueLen = proLen;
    }

    if (local.bAsyncSendCandidates != 1) return fail("basyncsend_unique");

    out = found;
    if (diag) *diag = local;
    return true;
}

inline bool ResolveLivePlaytime(const std::vector<Range>& ranges, LivePlaytimeResult& out,
                                Diagnostics* diag = nullptr) {
    out = {};
    Diagnostics local{};
    auto fail = [&](const char* stage) {
        local.failedStage = stage;
        if (diag) *diag = local;
        return false;
    };

    const uintptr_t glpStr = FindUniqueCString(ranges, "Player.ClientGetLastPlayedTimes#1");
    if (!glpStr) return fail("last_played_string");

    const uintptr_t bodyAssertStr = FindUniqueCString(ranges, "!m_pProtoBufBody");
    if (!bodyAssertStr) return fail("body_assert_string");

    const auto xrefs = FindRipRelLeaXrefs(ranges, glpStr);
    local.lastPlayedXrefs = xrefs.size();
    if (xrefs.size() != 1) return fail("last_played_xref");
    const uintptr_t xref = xrefs[0];

    if (!Contains(ranges, xref - 0x40, 0xC0, true)) return fail("last_played_window");

    // Extract the last two E8 direct calls before `lea rsi, "Player.ClientGetLastPlayedTimes#1"`:
    //   call msgCtor
    //   ...
    //   call msgInit
    std::vector<uintptr_t> preCalls;
    for (uintptr_t addr = xref - 0x40; addr + 5 <= xref; ++addr) {
        const auto* p = reinterpret_cast<const uint8_t*>(addr);
        if (p[0] != 0xE8) continue;
        const uintptr_t tgt = addr + 5 + static_cast<intptr_t>(ReadI32(addr + 1));
        if (Contains(ranges, tgt, 0x40, true))
            preCalls.push_back(tgt);
    }
    if (preCalls.size() < 2) return fail("msg_ctor_init_calls");
    const uintptr_t msgCtor = preCalls[preCalls.size() - 2];
    const uintptr_t msgInit = preCalls[preCalls.size() - 1];

    // Verify msgCtor sets high bit on emsg (`or esi, 0x80000000`) and stores `[rdi+offEmsg], esi`.
    if (!Contains(ranges, msgCtor, 0x70, true)) return fail("msg_ctor_range");
    const auto* ctorCode = reinterpret_cast<const uint8_t*>(msgCtor);
    static const uint8_t kOrEmsg[] = {0x81, 0xCE, 0x00, 0x00, 0x00, 0x80};
    if (!ContainsBytes(ctorCode, 0x30, kOrEmsg, sizeof(kOrEmsg))) return fail("msg_ctor_emsg_mask");
    size_t offEmsg = 0;
    for (size_t i = 0; i + 3 <= 0x68; ++i) {
        if (ctorCode[i] == 0x89 && ctorCode[i + 1] == 0x77 &&
            ctorCode[i + 2] >= 0x10 && ctorCode[i + 2] <= 0x60) {
            offEmsg = ctorCode[i + 2];
            break;
        }
    }
    if (!offEmsg) return fail("msg_ctor_off_emsg");

    // Verify msgInit checks `cmp qword ptr [rdi+offBody], 0`, references "!m_pProtoBufBody",
    // and stores `mov [rbx+offBody], rdi`.
    if (!Contains(ranges, msgInit, 0x60, true)) return fail("msg_init_range");
    const auto* initCode = reinterpret_cast<const uint8_t*>(msgInit);
    size_t offBody = 0;
    for (size_t i = 0; i + 5 <= 0x20; ++i) {
        if (initCode[i] == 0x48 && initCode[i + 1] == 0x83 &&
            initCode[i + 2] == 0x7F && initCode[i + 4] == 0x00 &&
            initCode[i + 3] >= 0x20 && initCode[i + 3] <= 0x60) {
            offBody = initCode[i + 3];
            break;
        }
    }
    if (!offBody) return fail("msg_init_off_body");

    bool initRefsBodyAssert = false;
    for (size_t i = 0; i + 7 <= 0x48; ++i) {
        if ((initCode[i] == 0x48 || initCode[i] == 0x4C) && initCode[i + 1] == 0x8D &&
            (initCode[i + 2] & 0xC7) == 0x05) {
            const int32_t disp = ReadI32(msgInit + i + 3);
            if (msgInit + i + 7 + static_cast<intptr_t>(disp) == bodyAssertStr) {
                initRefsBodyAssert = true;
                break;
            }
        }
    }
    if (!initRefsBodyAssert) return fail("msg_init_assert");

    const uint8_t storeBodyPat[4] = {0x48, 0x89, 0x7B, static_cast<uint8_t>(offBody)};
    if (!ContainsBytes(initCode, 0x60, storeBodyPat, sizeof(storeBodyPat)))
        return fail("msg_init_store_body");

    // Scan after `lea rsi, "Player.ClientGetLastPlayedTimes#1"` for `test al, al; je <dtorBlock>`.
    uintptr_t jeAddr = 0;
    uintptr_t jeTarget = 0;
    for (uintptr_t addr = xref + 7; addr + 4 <= xref + 0x38; ++addr) {
        const auto* p = reinterpret_cast<const uint8_t*>(addr);
        if (p[0] == 0x84 && p[1] == 0xC0 && p[2] == 0x74) {
            const int8_t rel8 = static_cast<int8_t>(p[3]);
            if (rel8 > 0x10 && rel8 < 0x70) {
                jeAddr = addr;
                jeTarget = addr + 4 + static_cast<intptr_t>(rel8);
                break;
            }
        }
    }
    if (!jeAddr || !Contains(ranges, jeTarget, 0x28, true)) return fail("last_played_branch");

    // Between `jeAddr + 4` and `jeTarget`: extract inner array/count/elemSkip offsets and PlaytimeWriter call.
    size_t arrayOff = 0;
    size_t countOff = 0;
    size_t elemSkip = 0;
    uintptr_t writerAddr = 0;
    for (uintptr_t addr = jeAddr + 4; addr < jeTarget; ++addr) {
        const auto* p = reinterpret_cast<const uint8_t*>(addr);
        const size_t rem = jeTarget - addr;
        // mov rsi, [rax + disp8]: 48 8B 70 <disp8>
        if (!arrayOff && rem >= 4 && p[0] == 0x48 && p[1] == 0x8B && p[2] == 0x70 &&
            p[3] >= 0x08 && p[3] <= 0x60) {
            arrayOff = p[3];
        }
        // mov edx, [rax + disp8]: 8B 50 <disp8>
        if (!countOff && rem >= 3 && p[0] == 0x8B && p[1] == 0x50 &&
            p[2] >= 0x08 && p[2] <= 0x60) {
            countOff = p[2];
        }
        // lea rax, [rsi + disp8]: 48 8D 46 <disp8>
        if (!elemSkip && rem >= 4 && p[0] == 0x48 && p[1] == 0x8D && p[2] == 0x46 &&
            (p[3] == 0x08 || p[3] == 0x04)) {
            elemSkip = p[3];
        }
        // First E8 call inside the success branch is PlaytimeWriter(CUser*, Game**, int count).
        if (!writerAddr && rem >= 5 && p[0] == 0xE8) {
            const uintptr_t tgt = addr + 5 + static_cast<intptr_t>(ReadI32(addr + 1));
            if (Contains(ranges, tgt, 0x40, true)) {
                writerAddr = tgt;
                break;
            }
        }
    }
    if (!writerAddr || !arrayOff || !countOff || !elemSkip) return fail("playtime_writer_call");

    // Validate PlaytimeWriter entry prologue and early `test edx, edx; jle` count guard.
    const auto* writerCode = reinterpret_cast<const uint8_t*>(writerAddr);
    const size_t writerProLen = MeasureSafePrologue64(writerCode, 0x28, 14, 24);
    if (!writerProLen) return fail("playtime_writer_prologue");
    static const uint8_t kCountGuard[] = {0x85, 0xD2, 0x0F, 0x8E};
    if (!ContainsBytes(writerCode, 0x38, kCountGuard, sizeof(kCountGuard)))
        return fail("playtime_writer_guard");

    // Extract msgDtor from the first E8 call at jeTarget and verify it clears `[rbx+offBody]`.
    uintptr_t msgDtor = 0;
    for (uintptr_t addr = jeTarget; addr + 5 <= jeTarget + 0x20; ++addr) {
        const auto* p = reinterpret_cast<const uint8_t*>(addr);
        if (p[0] != 0xE8) continue;
        const uintptr_t tgt = addr + 5 + static_cast<intptr_t>(ReadI32(addr + 1));
        if (Contains(ranges, tgt, 0x50, true)) {
            msgDtor = tgt;
            break;
        }
    }
    if (!msgDtor) return fail("msg_dtor_call");

    const auto* dtorCode = reinterpret_cast<const uint8_t*>(msgDtor);
    const uint8_t clearBodyPat[8] = {0x48, 0xC7, 0x43, static_cast<uint8_t>(offBody), 0, 0, 0, 0};
    if (!ContainsBytes(dtorCode, 0x50, clearBodyPat, sizeof(clearBodyPat)))
        return fail("msg_dtor_verify");

    out.playtimeWriter = writerAddr;
    out.writerPrologueLen = writerProLen;
    out.msgCtor = msgCtor;
    out.msgInit = msgInit;
    out.msgDtor = msgDtor;
    out.offEmsg = offEmsg;
    out.offBody = offBody;
    out.respGamesCountOff = countOff;
    out.respGamesArrayOff = arrayOff;
    out.respGamesElemSkip = elemSkip;
    if (diag) *diag = local;
    return true;
}

} // namespace LinuxStats64
