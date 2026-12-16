#pragma once

#include <cstdint>
#include <cstddef>

namespace CloudHooks
{
    // Store originals before publishing hooks to Steam.
    void SetOriginals(void* origSlot5, void* origSlot7, void* origSlot8);

    // Called by the vtable installer before publishing IsCloudEnabledForApp.
    void SetOriginalIsCloudEnabled(void* orig);

    // Resolve protobuf helper functions from the loaded steamclient.so.
    // Must be called after steamclient is loaded. Returns true on success.
    bool ResolveProtobufHelpers(void* steamclientBase, size_t steamclientSize);

    // Install the GamesPlayed observer (playtime tracking) using the resolved
    // protobuf serializer. False means a failed patch could not be rolled back.
    bool InstallGamesPlayedObserver(uintptr_t steamclientBase, size_t steamclientSize);

    // Publish interception only after startup has completed.
    void Enable();

    // Stop intercepting new calls immediately (pass through to Steam).
    void Disable();

    // True once EnsureInitialized() has started storage and the local HTTP server.
    bool StorageInitialized();

    // Drain in-flight hooks and background threads. Init rollback passes
    // drainPendingPlaytime=false so queued playtime writes never run on the init thread.
    bool BeginShutdown(bool drainPendingPlaytime = true);
}
