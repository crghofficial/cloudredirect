#pragma once

#include <cstddef>
#include <cstdint>

namespace CoopYieldLinux {

// Resolve Steam's cooperative job-yield primitives (g_pJobCur, Coroutine_IsActive,
// CJob::BYieldingWaitTime / CJob::BYieldIfTimeSlice) and register them with CoopYield.
// Optional/fail-closed: returns false and leaves CoopYield in safe non-yielding mode
// if the current Steam build does not match every strict verification check.
bool Install(uintptr_t steamBase, size_t steamSize);

// Disable the cooperative yield hook before unloading or shutting down.
void Uninstall();

// Diagnostic telemetry for verifying live coroutine yields in logs/tests.
uint64_t GetYieldCount();

} // namespace CoopYieldLinux
