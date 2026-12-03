#pragma once

#include <cstdint>
#include <cstddef>
#include <vector>
#include "memory_protection.h"

namespace VtableHook
{
    struct MappedRange
    {
        uintptr_t start;
        uintptr_t end;
        bool executable;
        bool writable;
    };

    // Resolved vtable state
    struct VtableInfo
    {
        void** vtable;              // Pointer to the function pointer array (past offset-to-top + typeinfo)
        void*  origSlot5;           // BYieldingSendMessageAndGetReply
        void*  origSlot7;           // NotificationDirect
        void*  origSlot8;           // SyncSend2
        MemoryProtection protection;
    };

    struct CloudEnabledHookInfo
    {
        void** vtable;
        void*  origSlot;
        size_t slotIndex;
        MemoryProtection protection;
    };

    // Copy readable process memory without dereferencing an untrusted pointer.
    bool ReadMemory(const void* address, void* output, size_t size);

    // Find steamclient.so in memory via /proc/self/maps.
    // Returns base address, sets size. Returns 0 on failure.
    uintptr_t FindSteamclient(size_t& outSize);

    // Return readable mappings clipped to steamclient.so from the last FindSteamclient().
    bool GetCachedSteamclient(uintptr_t& outBase, size_t& outSize,
                              std::vector<MappedRange>& outRanges);

    // Locate CClientUnifiedServiceTransport vtable via RTTI scan.
    // steamBase/steamSize from FindSteamclient().
    // Returns pointer to function pointer array (slot 0), or nullptr.
    void** FindTransportVtable(uintptr_t steamBase, size_t steamSize);

    // Locate CUserRemoteStorage vtable via RTTI scan.
    void** FindRemoteStorageVtable(uintptr_t steamBase, size_t steamSize);

    // Locate the primary vtable for a type by its Itanium-mangled RTTI name
    // (e.g. "22CMsgClientGetUserStatsE"). Returns slot-0 pointer or nullptr.
    void** FindVtableByRTTIName(const char* mangledName,
                                uintptr_t steamBase, size_t steamSize);

    // Find a global instance whose first word holds `vtablePtr` by scanning
    // writable ranges. Returns nullptr if none found.
    void* FindGlobalWithVtable(void* vtablePtr,
                               uintptr_t steamBase, size_t steamSize);

    // Swap vtable slots 5, 7, 8 with our hooks. Saves originals into `info`.
    bool InstallHooks(void** vtable, VtableInfo& info);

    // Hook slot 24 (IsCloudEnabledForApp) on CUserRemoteStorage.
    bool InstallCloudEnabledHook(void** vtable, CloudEnabledHookInfo& info);

    // Restore original vtable slots.
    bool RemoveHooks(VtableInfo& info);
    bool RemoveCloudEnabledHook(CloudEnabledHookInfo& info);
}
