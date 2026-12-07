// SPDX-License-Identifier: BSD-3-Clause

#include "runtime/malloc_policy.h"

#include <malloc.h>
#include <sys/prctl.h>

#include <algorithm>
#include <atomic>

namespace bess::runtime {

namespace {

std::atomic<size_t> released_bytes{0};
std::atomic<uint64_t> trims{0};

void Trim() noexcept {
  (void)malloc_trim(0);  // 1 when it released memory; trims count calls
  trims.fetch_add(1, std::memory_order_relaxed);
}

}  // namespace

void CapMallocArenas() noexcept { mallopt(M_ARENA_MAX, kMallocArenas); }

bool DisableThp() noexcept { return prctl(PR_SET_THP_DISABLE, 1, 0, 0, 0) == 0; }

void NoteReleasedBytes(size_t bytes) noexcept {
  released_bytes.fetch_add(bytes, std::memory_order_relaxed);
}

bool TrimAfterRelease(size_t threshold) noexcept {
  size_t released = released_bytes.load(std::memory_order_relaxed);
  do {
    if (released < threshold) {
      return false;
    }
    // Claim the bytes once. If another trim or release changed the count,
    // check the new count against the threshold before taking it.
  } while (!released_bytes.compare_exchange_weak(released, 0, std::memory_order_relaxed));
  Trim();
  return true;
}

uint64_t malloc_trims() noexcept { return trims.load(std::memory_order_relaxed); }

size_t MallocFreeBound(size_t reserve_bytes) noexcept {
  return reserve_bytes == 0 ? kMallocTrimAfterBytes : reserve_bytes / 4;
}

bool MallocFreeCheck::Check(std::chrono::steady_clock::time_point now, size_t bound) noexcept {
  if (now < next_) {
    return false;
  }
  next_ = now + period_;
  const size_t free_bytes = mallinfo2().fordblks;
  const uint64_t seen = malloc_trims();
  if (seen != trims_seen_) {  // TrimAfterRelease gave these pages back
    trims_seen_ = seen;
    base_ = free_bytes;
    return false;
  }
  base_ = std::min(base_, free_bytes);
  if (free_bytes - base_ <= bound) {
    return false;
  }
  Trim();
  trims_seen_ = malloc_trims();
  base_ = free_bytes;
  return true;
}

}  // namespace bess::runtime
