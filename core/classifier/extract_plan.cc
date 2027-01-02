// SPDX-License-Identifier: BSD-3-Clause

#include "classifier/extract_plan.h"

#include "classifier/plan_copy.h"
#include "utils/common.h"

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <limits>
#include <utility>

namespace bess::classifier {
namespace {

ConstBytes Source(const SourceView &view, SourceKind kind) {
  return kind == SourceKind::kPacket ? view.packet : view.metadata;
}

// Unchecked op execution: the caller has established that the source spans
// cover every op (one required-bytes check per packet) and that the key span
// covers the key (key.size() >= key_size_, with destination ranges validated
// at Compile time).
inline void CopyOpUnchecked(const ExtractOp &op, ConstBytes source_bytes,
                            std::byte *dst) noexcept {
  const std::byte *src = source_bytes.data() + op.source_offset;
  if (op.mask.empty()) {
    CopyBytes(dst + op.destination_offset, src, op.size);
  } else {
    CopyMasked(dst + op.destination_offset, src, op.size, op.mask.data());
  }
}

// One op over every valid row: the width is chosen once per batch, not once
// per row.
template <size_t Size, bool Masked>
void CopyColumn(const ExtractOp &op, std::span<const SourceView> sources,
                uint64_t valid, std::byte *output, size_t key_stride) noexcept {
  const bool packet = op.source == SourceKind::kPacket;
  const size_t from = op.source_offset;
  const size_t size = Size != 0 ? Size : op.size;
  [[maybe_unused]] const std::byte *mask = op.mask.data();
  std::byte *dst = output + op.destination_offset;
  const size_t n = sources.size();
  for (size_t i = 0; i < n; i++, dst += key_stride) {
    if ((valid >> i & 1) == 0) [[unlikely]] {
      continue;
    }
    const std::byte *src =
        (packet ? sources[i].packet.data() : sources[i].metadata.data()) + from;
    if constexpr (Masked) {
      CopyMasked(dst, src, size, mask);
    } else {
      CopyBytes(dst, src, size);
    }
  }
}

template <bool Masked>
void CopyColumnOf(const ExtractOp &op, std::span<const SourceView> sources,
                  uint64_t valid, std::byte *output, size_t key_stride) noexcept {
  switch (op.size) {
    case 1:
      return CopyColumn<1, Masked>(op, sources, valid, output, key_stride);
    case 2:
      return CopyColumn<2, Masked>(op, sources, valid, output, key_stride);
    case 4:
      return CopyColumn<4, Masked>(op, sources, valid, output, key_stride);
    case 8:
      return CopyColumn<8, Masked>(op, sources, valid, output, key_stride);
    case 16:
      return CopyColumn<16, Masked>(op, sources, valid, output, key_stride);
    case 32:
      return CopyColumn<32, Masked>(op, sources, valid, output, key_stride);
    default:
      return CopyColumn<0, Masked>(op, sources, valid, output, key_stride);
  }
}

bool CanCoalesce(const ExtractOp &previous, const ExtractOp &current) {
  if (!previous.mask.empty() || !current.mask.empty()) {
    return false;
  }
  return previous.source == current.source &&
         current.source_offset >= previous.source_offset &&
         current.source_offset - previous.source_offset == previous.size &&
         current.destination_offset >= previous.destination_offset &&
         current.destination_offset - previous.destination_offset == previous.size &&
         previous.size <= std::numeric_limits<size_t>::max() - current.size;
}

// Saturating end computation for required-bytes precomputation: source
// offsets are runtime values, so guard against offset + size overflow.
size_t SaturatingEnd(size_t offset, size_t size) {
  if (size > std::numeric_limits<size_t>::max() - offset) {
    return std::numeric_limits<size_t>::max();
  }
  return offset + size;
}

}  // namespace

ClassifierResult<ExtractPlan> ExtractPlan::Compile(
    const RuntimeClassifierSchema &schema) {
  ClassifierResult<void> valid = schema.Validate();
  if (!valid) {
    return std::unexpected(valid.error());
  }

  std::vector<ExtractOp> ops;
  ops.reserve(schema.key_fields.size());
  for (const RuntimeKeyField &field : schema.key_fields) {
    ExtractOp op{field.source, field.source_offset, field.key_offset,
                 field.size, field.normalization.mask};
    ops.push_back(std::move(op));
  }
  std::stable_sort(ops.begin(), ops.end(),
                   [](const ExtractOp &lhs, const ExtractOp &rhs) {
                     return lhs.destination_offset < rhs.destination_offset;
                   });

  std::vector<ExtractOp> coalesced;
  coalesced.reserve(ops.size());
  for (const ExtractOp &op : ops) {
    if (!coalesced.empty()) {
      ExtractOp &previous = coalesced.back();
      const bool contiguous = CanCoalesce(previous, op);
      if (contiguous) {
        previous.size += op.size;
        continue;
      }
    }
    coalesced.push_back(op);
  }

  ExtractBatchFn kernel = &ExtractPlan::ExecuteGeneric;
  ExtractKernel kernel_kind = ExtractKernel::kGeneric;
  if (coalesced.size() == 1) {
    if (coalesced[0].source == SourceKind::kPacket) {
      kernel = SelectSingle<SourceKind::kPacket>(coalesced[0]);
      kernel_kind = ExtractKernel::kSinglePacket;
    } else {
      kernel = SelectSingle<SourceKind::kMetadata>(coalesced[0]);
      kernel_kind = ExtractKernel::kSingleMetadata;
    }
  } else if (coalesced.size() == 2) {
    // The measured two-field module case has no coalescing opportunity. Keep
    // its two exact-width copies but remove the per-row op-range loop.
    kernel = &ExtractPlan::ExecuteTwoOps;
    kernel_kind = ExtractKernel::kTwoOp;
  }

  // One required-bytes check per source per packet is equivalent to checking
  // every op: all ops fit iff the furthest op end fits.
  size_t required_packet_bytes = 0;
  size_t required_metadata_bytes = 0;
  for (const ExtractOp &op : coalesced) {
    const size_t end = SaturatingEnd(op.source_offset, op.size);
    if (op.source == SourceKind::kPacket) {
      required_packet_bytes = std::max(required_packet_bytes, end);
    } else {
      required_metadata_bytes = std::max(required_metadata_bytes, end);
    }
  }

  // Dense coverage: ops (sorted by destination) tile [0, key_size) exactly.
  // Validation already rejects overlaps and out-of-key destinations, so
  // checking exact tiling suffices.
  size_t covered_end = 0;
  bool covers = true;
  for (const ExtractOp &op : coalesced) {
    if (op.destination_offset != covered_end) {
      covers = false;
      break;
    }
    covered_end += op.size;
  }
  covers = covers && covered_end == schema.key_size;

  return ExtractPlan(schema.key_size, schema.bounds, std::move(coalesced),
                     kernel, kernel_kind, required_packet_bytes,
                     required_metadata_bytes, covers);
}

bool ExtractPlan::ExecuteOne(const SourceView &source,
                             MutableBytes key) const noexcept {
  if (key.size() < key_size_) {
    return false;
  }
  // One check per source covers every op (see Compile); a failed check
  // writes nothing, so invalid rows stay pristine for the caller to zero.
  if (bounds_ == BoundsPolicy::kCheck) {
    if (source.packet.size() < required_packet_bytes_) {
      return false;
    }
    if (source.metadata.size() < required_metadata_bytes_) {
      return false;
    }
  }
  for (const ExtractOp &op : ops_) {
    // Destination ranges are validated at Compile time against key_size_,
    // which key.size() covers.
    CopyOpUnchecked(op, Source(source, op.source), key.data());
  }
  return true;
}

bool ExtractPlan::Execute(const SourceView &source,
                          MutableBytes key) const noexcept {
  return ExecuteOne(source, key);
}

uint64_t ExtractPlan::ExecuteBatch(std::span<const SourceView> sources,
                                   MutableBytes output,
                                   size_t key_stride) const noexcept {
  promise(sources.size() <= 64);
  promise(key_stride >= key_size_);
  promise(sources.empty() || key_stride <= output.size() / sources.size());
  if (sources.empty()) {
    return 0;
  }
  return kernel_(*this, sources, output, key_stride);
}

uint64_t ExtractPlan::ExecuteGeneric(const ExtractPlan &plan,
                                     std::span<const SourceView> sources,
                                     MutableBytes output,
                                     size_t key_stride) noexcept {
  uint64_t valid = 0;
  const bool check = plan.bounds_ == BoundsPolicy::kCheck;
  const size_t need_packet = plan.required_packet_bytes_;
  const size_t need_metadata = plan.required_metadata_bytes_;
  for (size_t i = 0; i < sources.size(); i++) {
    const SourceView &source = sources[i];
    if (check && (source.packet.size() < need_packet ||
                  source.metadata.size() < need_metadata)) {
      continue;
    }
    valid |= (uint64_t{1} << i);
  }
  for (const ExtractOp &op : plan.ops_) {
    if (op.mask.empty()) {
      CopyColumnOf<false>(op, sources, valid, output.data(), key_stride);
    } else {
      CopyColumnOf<true>(op, sources, valid, output.data(), key_stride);
    }
  }
  return valid;
}

uint64_t ExtractPlan::ExecuteTwoOps(const ExtractPlan &plan,
                                    std::span<const SourceView> sources,
                                    MutableBytes output,
                                    size_t key_stride) noexcept {
  uint64_t valid = 0;
  const ExtractOp &first = plan.ops_[0];
  const ExtractOp &second = plan.ops_[1];
  const bool check = plan.bounds_ == BoundsPolicy::kCheck;
  const size_t need_packet = plan.required_packet_bytes_;
  const size_t need_metadata = plan.required_metadata_bytes_;
  for (size_t i = 0; i < sources.size(); i++) {
    const SourceView &source = sources[i];
    if (check && (source.packet.size() < need_packet ||
                  source.metadata.size() < need_metadata)) {
      continue;
    }
    std::byte *dst = output.data() + i * key_stride;
    CopyOpUnchecked(first, Source(source, first.source), dst);
    CopyOpUnchecked(second, Source(source, second.source), dst);
    valid |= (uint64_t{1} << i);
  }
  return valid;
}

template <SourceKind Source>
ExtractBatchFn ExtractPlan::SelectSingle(const ExtractOp &op) noexcept {
  const bool masked = !op.mask.empty();
  switch (op.size) {
    case 1:
      return masked ? &ExecuteSingle<Source, 1, true>
                    : &ExecuteSingle<Source, 1, false>;
    case 2:
      return masked ? &ExecuteSingle<Source, 2, true>
                    : &ExecuteSingle<Source, 2, false>;
    case 4:
      return masked ? &ExecuteSingle<Source, 4, true>
                    : &ExecuteSingle<Source, 4, false>;
    case 8:
      return masked ? &ExecuteSingle<Source, 8, true>
                    : &ExecuteSingle<Source, 8, false>;
    case 16:
      return masked ? &ExecuteSingle<Source, 16, true>
                    : &ExecuteSingle<Source, 16, false>;
    case 32:
      return masked ? &ExecuteSingle<Source, 32, true>
                    : &ExecuteSingle<Source, 32, false>;
    default:
      return masked ? &ExecuteSingle<Source, 0, true>
                    : &ExecuteSingle<Source, 0, false>;
  }
}

template <SourceKind Source, size_t Size, bool Masked>
uint64_t ExtractPlan::ExecuteSingle(const ExtractPlan &plan,
                                    std::span<const SourceView> sources,
                                    MutableBytes output,
                                    size_t key_stride) noexcept {
  // Loop invariants, read out of the op once.
  const ExtractOp &op = plan.ops_[0];
  const bool check = plan.bounds_ == BoundsPolicy::kCheck;
  const size_t need = Source == SourceKind::kPacket
                          ? plan.required_packet_bytes_
                          : plan.required_metadata_bytes_;
  const size_t source_offset = op.source_offset;
  const size_t size = Size != 0 ? Size : op.size;
  [[maybe_unused]] const std::byte *mask = op.mask.data();
  std::byte *const keys = output.data() + op.destination_offset;
  uint64_t valid = 0;
  for (size_t i = 0; i < sources.size(); i++) {
    const ConstBytes bytes =
        Source == SourceKind::kPacket ? sources[i].packet : sources[i].metadata;
    if (check && bytes.size() < need) {
      continue;
    }
    const std::byte *src = bytes.data() + source_offset;
    std::byte *dst = keys + (i * key_stride);
    if constexpr (Masked) {
      CopyMasked(dst, src, size, mask);
    } else {
      CopyBytes(dst, src, size);
    }
    valid |= (uint64_t{1} << i);
  }
  return valid;
}

}  // namespace bess::classifier
