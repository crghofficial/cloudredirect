#include "stats_resolver64.h"

#include <algorithm>
#include <cstdlib>
#include <cstring>
#include <elf.h>
#include <fstream>
#include <iostream>
#include <iterator>
#include <sys/mman.h>
#include <vector>

static void Require(bool ok, const char* message) {
    if (!ok) {
        std::cerr << "FAIL: " << message << '\n';
        std::exit(1);
    }
}

int main(int argc, char** argv) {
    // Prologue measurement whitelist checks
    const uint8_t bAsyncPro[] = {
        0x41, 0x57, 0x41, 0x56, 0x41, 0x55, 0x41, 0x54,
        0x55, 0x53, 0x48, 0x89, 0xFB, 0x48, 0x83, 0xEC, 0x68
    };
    Require(LinuxStats64::MeasureSafePrologue64(bAsyncPro, sizeof(bAsyncPro)) == 17,
            "BAsyncSend prologue length mismatch");

    const uint8_t writerPro[] = {
        0x41, 0x57, 0x41, 0x56, 0x41, 0x55, 0x41, 0x54,
        0x55, 0x53, 0x48, 0x83, 0xEC, 0x38
    };
    Require(LinuxStats64::MeasureSafePrologue64(writerPro, sizeof(writerPro)) == 14,
            "PlaytimeWriter prologue length mismatch");

    const uint8_t endbrPro[] = {
        0xF3, 0x0F, 0x1E, 0xFA,
        0x41, 0x57, 0x41, 0x56, 0x55, 0x53, 0x48, 0x81, 0xEC, 0x08, 0x01, 0x00, 0x00
    };
    Require(LinuxStats64::MeasureSafePrologue64(endbrPro, sizeof(endbrPro)) == 17,
            "endbr64 + sub rsp, imm32 prologue rejected");

    // RIP-relative mov inside first 14 bytes must be rejected
    const uint8_t ripRelPro[] = {
        0x55, 0x53, 0x48, 0x8B, 0x05, 0x10, 0x00, 0x00, 0x00,
        0x48, 0x83, 0xEC, 0x20, 0x90, 0x90
    };
    Require(LinuxStats64::MeasureSafePrologue64(ripRelPro, sizeof(ripRelPro)) == 0,
            "RIP-relative instruction in stolen prefix was accepted");

    // Relative call/jump inside first 14 bytes must be rejected
    const uint8_t callPro[] = {
        0x55, 0x53, 0xE8, 0x00, 0x00, 0x00, 0x00,
        0x48, 0x83, 0xEC, 0x20, 0x90, 0x90, 0x90
    };
    Require(LinuxStats64::MeasureSafePrologue64(callPro, sizeof(callPro)) == 0,
            "call instruction in stolen prefix was accepted");

    // Empty / synthetic image must fail cleanly at the first stage
    std::vector<uint8_t> smallBuf(64, 0);
    std::vector<LinuxStats64::Range> smallRanges = {
        {reinterpret_cast<uintptr_t>(smallBuf.data()),
         reinterpret_cast<uintptr_t>(smallBuf.data() + smallBuf.size()), false, false}
    };
    LinuxStats64::BAsyncSendResult sendRes{};
    LinuxStats64::LivePlaytimeResult lpRes{};
    LinuxStats64::Diagnostics diag{};
    Require(!LinuxStats64::ResolveBAsyncSend(smallRanges, sendRes, &diag),
            "empty image accepted for BAsyncSend");
    Require(std::strcmp(diag.failedStage, "basyncsend_string") == 0,
            "unexpected BAsyncSend failure stage on empty image");
    Require(!LinuxStats64::ResolveLivePlaytime(smallRanges, lpRes, &diag),
            "empty image accepted for LivePlaytime");
    Require(std::strcmp(diag.failedStage, "last_played_string") == 0,
            "unexpected LivePlaytime failure stage on empty image");

    if (argc != 2) {
        std::cout << "synthetic stats64 resolver checks passed\n";
        return 0;
    }

    // Load real Steam x86-64 ELF PT_LOAD segments into memory
    std::ifstream f(argv[1], std::ios::binary);
    std::vector<uint8_t> bytes((std::istreambuf_iterator<char>(f)), {});
    Require(bytes.size() >= sizeof(Elf64_Ehdr), "missing ELF");
    const auto* eh = reinterpret_cast<const Elf64_Ehdr*>(bytes.data());
    Require(std::memcmp(eh->e_ident, ELFMAG, SELFMAG) == 0 && eh->e_machine == EM_X86_64,
            "requires x86-64 ELF");
    Require(eh->e_phoff + eh->e_phnum * sizeof(Elf64_Phdr) <= bytes.size(), "invalid phdrs");
    const auto* ph = reinterpret_cast<const Elf64_Phdr*>(bytes.data() + eh->e_phoff);

    size_t imageSize = 0;
    for (size_t i = 0; i < eh->e_phnum; ++i)
        if (ph[i].p_type == PT_LOAD)
            imageSize = std::max(imageSize, static_cast<size_t>(ph[i].p_vaddr + ph[i].p_memsz));

    auto* image = static_cast<uint8_t*>(
        mmap(nullptr, imageSize, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
    Require(image != MAP_FAILED, "mmap failed");
    const auto base = reinterpret_cast<uintptr_t>(image);

    std::vector<LinuxStats64::Range> ranges;
    for (size_t i = 0; i < eh->e_phnum; ++i) {
        if (ph[i].p_type == PT_LOAD) {
            Require(ph[i].p_offset + ph[i].p_filesz <= bytes.size(), "invalid segment");
            std::memcpy(image + ph[i].p_vaddr, bytes.data() + ph[i].p_offset, ph[i].p_filesz);
            ranges.push_back({base + ph[i].p_vaddr, base + ph[i].p_vaddr + ph[i].p_memsz,
                              bool(ph[i].p_flags & PF_X), bool(ph[i].p_flags & PF_W)});
        }
    }

    Require(LinuxStats64::ResolveBAsyncSend(ranges, sendRes, &diag),
            "actual Steam ELF BAsyncSend resolve failed");
    Require(sendRes.prologueLen >= 14 && sendRes.prologueLen <= 24,
            "unexpected BAsyncSend prologue length");

    Require(LinuxStats64::ResolveLivePlaytime(ranges, lpRes, &diag),
            "actual Steam ELF LivePlaytime resolve failed");
    Require(lpRes.writerPrologueLen >= 14 && lpRes.writerPrologueLen <= 24,
            "unexpected PlaytimeWriter prologue length");
    Require(lpRes.offEmsg == 0x28 && lpRes.offBody == 0x38,
            "unexpected CProtoBufMsgBase offsets");
    Require(lpRes.respGamesCountOff == 0x18 && lpRes.respGamesArrayOff == 0x20 &&
            lpRes.respGamesElemSkip == 8,
            "unexpected CPlayer_GetLastPlayedTimes_Response offsets");

    std::cout << std::hex
              << "bAsyncSend=" << (sendRes.funcAddr - base)
              << "(pro=" << std::dec << sendRes.prologueLen << ")"
              << std::hex
              << " writer=" << (lpRes.playtimeWriter - base)
              << "(pro=" << std::dec << lpRes.writerPrologueLen << ")"
              << std::hex
              << " ctor=" << (lpRes.msgCtor - base)
              << " init=" << (lpRes.msgInit - base)
              << " dtor=" << (lpRes.msgDtor - base)
              << " offEmsg=0x" << lpRes.offEmsg
              << " offBody=0x" << lpRes.offBody << '\n';

    // Corruption-rejection checks: corrupting any target must fail cleanly
    LinuxStats64::BAsyncSendResult badSend{};
    LinuxStats64::LivePlaytimeResult badLp{};
    LinuxStats64::Diagnostics badDiag{};

    uint8_t saved = *reinterpret_cast<uint8_t*>(sendRes.funcAddr);
    *reinterpret_cast<uint8_t*>(sendRes.funcAddr) = 0xCC;
    Require(!LinuxStats64::ResolveBAsyncSend(ranges, badSend, &badDiag),
            "corrupted BAsyncSend prologue accepted");
    Require(std::strcmp(badDiag.failedStage, "basyncsend_unique") == 0,
            "expected basyncsend_unique failure stage");
    *reinterpret_cast<uint8_t*>(sendRes.funcAddr) = saved;

    saved = *reinterpret_cast<uint8_t*>(lpRes.playtimeWriter);
    *reinterpret_cast<uint8_t*>(lpRes.playtimeWriter) = 0xCC;
    Require(!LinuxStats64::ResolveLivePlaytime(ranges, badLp, &badDiag),
            "corrupted PlaytimeWriter prologue accepted");
    Require(std::strcmp(badDiag.failedStage, "playtime_writer_prologue") == 0,
            "expected playtime_writer_prologue failure stage");
    *reinterpret_cast<uint8_t*>(lpRes.playtimeWriter) = saved;

    std::vector<uint8_t> savedCtor(0x30);
    std::memcpy(savedCtor.data(), reinterpret_cast<void*>(lpRes.msgCtor), savedCtor.size());
    std::memset(reinterpret_cast<void*>(lpRes.msgCtor), 0xCC, savedCtor.size());
    Require(!LinuxStats64::ResolveLivePlaytime(ranges, badLp, &badDiag),
            "corrupted msgCtor accepted");
    Require(std::strcmp(badDiag.failedStage, "msg_ctor_emsg_mask") == 0,
            "expected msg_ctor_emsg_mask failure stage");
    std::memcpy(reinterpret_cast<void*>(lpRes.msgCtor), savedCtor.data(), savedCtor.size());

    std::vector<uint8_t> savedInit(0x20);
    std::memcpy(savedInit.data(), reinterpret_cast<void*>(lpRes.msgInit), savedInit.size());
    std::memset(reinterpret_cast<void*>(lpRes.msgInit), 0xCC, savedInit.size());
    Require(!LinuxStats64::ResolveLivePlaytime(ranges, badLp, &badDiag),
            "corrupted msgInit accepted");
    Require(std::strcmp(badDiag.failedStage, "msg_init_off_body") == 0,
            "expected msg_init_off_body failure stage");
    std::memcpy(reinterpret_cast<void*>(lpRes.msgInit), savedInit.data(), savedInit.size());

    std::vector<uint8_t> savedDtor(0x50);
    std::memcpy(savedDtor.data(), reinterpret_cast<void*>(lpRes.msgDtor), savedDtor.size());
    std::memset(reinterpret_cast<void*>(lpRes.msgDtor), 0xCC, savedDtor.size());
    Require(!LinuxStats64::ResolveLivePlaytime(ranges, badLp, &badDiag),
            "corrupted msgDtor accepted");
    Require(std::strcmp(badDiag.failedStage, "msg_dtor_verify") == 0,
            "expected msg_dtor_verify failure stage");
    std::memcpy(reinterpret_cast<void*>(lpRes.msgDtor), savedDtor.data(), savedDtor.size());

    munmap(image, imageSize);
    std::cout << "Steam stats64 resolution and corruption-rejection checks passed\n";
    return 0;
}
