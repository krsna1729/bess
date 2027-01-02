// SPDX-License-Identifier: BSD-3-Clause

#include "classifier/result_plan.h"

#include <algorithm>
#include <limits>
#include <utility>

#include "classifier/plan_copy.h"
#include "utils/common.h"

namespace bess::classifier {
namespace {

[[gnu::always_inline]] inline size_t SizeClass(size_t size) {
  switch (size) {
    case 1:
      return 0;
    case 2:
      return 1;
    case 4:
      return 2;
    case 8:
      return 3;
    case 16:
      return 4;
    case 32:
      return 5;
    default:
      return 6;
  }
}

// The control-plane form used while compiling; the packet path uses PackedOp.
struct CoalescedOp {
  BufferKind destination = BufferKind::kMetadata;
  size_t value_offset = 0;
  size_t destination_offset = 0;
  size_t size = 0;
  std::vector<std::byte> mask;
};

bool CanCoalesce(const CoalescedOp &previous, const CoalescedOp &current) {
  if (previous.destination != current.destination) {
    return false;
  }
  // A masked field's bytes are value & mask; merging it with another op would
  // need a combined mask, so the key side leaves masked fields alone too.
  if (!previous.mask.empty() || !current.mask.empty()) {
    return false;
  }
  return current.value_offset >= previous.value_offset &&
         current.value_offset - previous.value_offset == previous.size &&
         current.destination_offset >= previous.destination_offset &&
         current.destination_offset - previous.destination_offset ==
             previous.size &&
         // A run wider than PackedOp's 16-bit width would compile to a record
         // the packet path cannot index: stop the run at that bound, so every
         // field the schema accepts has a plan (each field is already at most
         // the same width, and two such sizes cannot overflow the sum).
         previous.size + current.size <=
             std::numeric_limits<uint16_t>::max();
}

[[gnu::always_inline]] inline std::byte *Base(const DestinationView &view,
                                              BufferKind kind) noexcept {
  return kind == BufferKind::kPacket ? view.packet.data()
                                     : view.metadata.data();
}

// One placement with the width known at compile time (Size 0: at run time).
template <size_t Size>
[[gnu::always_inline]] inline void PlaceOne(const PackedOp &op,
                                            const std::byte *mask,
                                            ConstBytes value,
                                            const DestinationView &view) noexcept {
  std::byte *dst = Base(view, static_cast<BufferKind>(op.destination)) +
                   op.destination_offset;
  const std::byte *src = value.data() + op.value_offset;
  const size_t width = Size != 0 ? Size : op.size;
  if (op.masked != 0) {
    CopyMasked(dst, src, width, mask);
  } else {
    CopyBytes(dst, src, width);
  }
}

// Dispatch by size class so the copy below sees a constant width; a runtime
// width would become a memcpy call per packet.
[[gnu::always_inline]] inline void Place(const PackedOp &op,
                                         const std::byte *masks,
                                         ConstBytes value,
                                         const DestinationView &view) noexcept {
  const std::byte *mask =
      op.masked != 0 ? masks + op.mask_offset : nullptr;
  switch (SizeClass(op.size)) {
    case 0:
      PlaceOne<1>(op, mask, value, view);
      break;
    case 1:
      PlaceOne<2>(op, mask, value, view);
      break;
    case 2:
      PlaceOne<4>(op, mask, value, view);
      break;
    case 3:
      PlaceOne<8>(op, mask, value, view);
      break;
    case 4:
      PlaceOne<16>(op, mask, value, view);
      break;
    case 5:
      PlaceOne<32>(op, mask, value, view);
      break;
    default:
      PlaceOne<0>(op, mask, value, view);
      break;
  }
}

// One op over every row.
template <size_t Size, bool Masked>
void PlaceColumn(const PackedOp &op, const std::byte *mask,
                 std::span<const ConstBytes> values,
                 std::span<const DestinationView> destinations) noexcept {
  const auto destination = static_cast<BufferKind>(op.destination);
  const size_t from = op.value_offset;
  const size_t to = op.destination_offset;
  const size_t size = Size != 0 ? Size : op.size;
  for (size_t i = 0; i < values.size(); i++) {
    std::byte *dst = Base(destinations[i], destination) + to;
    const std::byte *src = values[i].data() + from;
    if constexpr (Masked) {
      CopyMasked(dst, src, size, mask);
    } else {
      CopyBytes(dst, src, size);
    }
  }
}

template <bool Masked>
void PlaceColumnOf(const PackedOp &op, const std::byte *mask,
                   std::span<const ConstBytes> values,
                   std::span<const DestinationView> destinations) noexcept {
  switch (SizeClass(op.size)) {
    case 0:
      return PlaceColumn<1, Masked>(op, mask, values, destinations);
    case 1:
      return PlaceColumn<2, Masked>(op, mask, values, destinations);
    case 2:
      return PlaceColumn<4, Masked>(op, mask, values, destinations);
    case 3:
      return PlaceColumn<8, Masked>(op, mask, values, destinations);
    case 4:
      return PlaceColumn<16, Masked>(op, mask, values, destinations);
    case 5:
      return PlaceColumn<32, Masked>(op, mask, values, destinations);
    default:
      return PlaceColumn<0, Masked>(op, mask, values, destinations);
  }
}

}  // namespace

ClassifierResult<ResultPlan> ResultPlan::Compile(
    const RuntimeClassifierSchema &schema) {
  ClassifierResult<void> valid = schema.Validate();
  if (!valid) {
    return std::unexpected(valid.error());
  }

  std::vector<CoalescedOp> ops;
  ops.reserve(schema.result_fields.size());
  for (const RuntimeResultField &field : schema.result_fields) {
    ops.push_back(CoalescedOp{field.destination, field.value_offset,
                              field.destination_offset, field.size,
                              field.normalization.mask});
  }
  std::stable_sort(ops.begin(), ops.end(),
                   [](const CoalescedOp &lhs, const CoalescedOp &rhs) {
                     if (lhs.destination != rhs.destination) {
                       return lhs.destination < rhs.destination;
                     }
                     return lhs.destination_offset < rhs.destination_offset;
                   });

  std::vector<CoalescedOp> coalesced;
  coalesced.reserve(ops.size());
  for (const CoalescedOp &op : ops) {
    if (!coalesced.empty() && CanCoalesce(coalesced.back(), op)) {
      coalesced.back().size += op.size;
      continue;
    }
    coalesced.push_back(op);
  }

  std::vector<PackedOp> packed;
  std::vector<std::byte> masks;
  packed.reserve(coalesced.size());
  size_t required_packet = 0;
  size_t required_metadata = 0;
  for (const CoalescedOp &op : coalesced) {
    if (op.value_offset > std::numeric_limits<uint32_t>::max() ||
        op.destination_offset > std::numeric_limits<uint32_t>::max() ||
        op.size > std::numeric_limits<uint16_t>::max()) {
      return std::unexpected(ClassifierError{
          ClassifierErrorCode::kInvalidPlan,
          "classifier result plan exceeds the packed 32-bit offsets", std::nullopt});
    }
    PackedOp out;
    out.value_offset = static_cast<uint32_t>(op.value_offset);
    out.destination_offset = static_cast<uint32_t>(op.destination_offset);
    out.size = static_cast<uint16_t>(op.size);
    out.destination = static_cast<uint8_t>(op.destination);
    out.masked = op.mask.empty() ? 0 : 1;
    if (!op.mask.empty()) {
      out.mask_offset = static_cast<uint32_t>(masks.size());
      masks.insert(masks.end(), op.mask.begin(), op.mask.end());
    }
    packed.push_back(out);

    const size_t end = op.destination_offset + op.size;
    if (op.destination == BufferKind::kPacket) {
      required_packet = std::max(required_packet, end);
    } else {
      required_metadata = std::max(required_metadata, end);
    }
  }

  ResultBatchFn kernel = &ResultPlan::ApplyGeneric;
  ResultKernel kind = ResultKernel::kGeneric;
  if (packed.size() == 1) {
    kernel = SelectSingle(packed[0]);
    kind = ResultKernel::kSingle;
  } else if (packed.size() == 2) {
    kernel = &ResultPlan::ApplyTwoOps;
    kind = ResultKernel::kTwoOp;
  }

  return ResultPlan(schema.value_size, std::move(packed), std::move(masks),
                    kernel, kind, required_packet, required_metadata);
}

[[gnu::always_inline]] inline bool ResultPlan::Fits(
    ConstBytes value, const DestinationView &destination) const noexcept {
  return value.size() >= value_size_ &&
         destination.packet.size() >= required_packet_bytes_ &&
         destination.metadata.size() >= required_metadata_bytes_;
}

bool ResultPlan::Apply(ConstBytes value,
                       const DestinationView &destination) const noexcept {
  return kernel_(*this, std::span<const ConstBytes>(&value, 1),
                 std::span<const DestinationView>(&destination, 1));
}

bool ResultPlan::ApplyBatch(
    std::span<const ConstBytes> values,
    std::span<const DestinationView> destinations) const noexcept {
  promise(values.size() == destinations.size());
  return kernel_(*this, values, destinations);
}

ResultBatchFn ResultPlan::SelectSingle(const PackedOp &op) noexcept {
  const bool masked = op.masked != 0;
  switch (SizeClass(op.size)) {
    case 0:
      return masked ? &ApplySingleSized<1, true> : &ApplySingleSized<1, false>;
    case 1:
      return masked ? &ApplySingleSized<2, true> : &ApplySingleSized<2, false>;
    case 2:
      return masked ? &ApplySingleSized<4, true> : &ApplySingleSized<4, false>;
    case 3:
      return masked ? &ApplySingleSized<8, true> : &ApplySingleSized<8, false>;
    case 4:
      return masked ? &ApplySingleSized<16, true> : &ApplySingleSized<16, false>;
    case 5:
      return masked ? &ApplySingleSized<32, true> : &ApplySingleSized<32, false>;
    default:
      return masked ? &ApplySingleSized<0, true> : &ApplySingleSized<0, false>;
  }
}

template <size_t Size, bool Masked>
bool ResultPlan::ApplySingleSized(
    const ResultPlan &plan, std::span<const ConstBytes> values,
    std::span<const DestinationView> destinations) noexcept {
  const PackedOp &op = plan.ops_[0];
  // Loop invariants: the destination buffer, the offsets and the required
  // length are the same for every record. Reading them out of the op per item
  // is what made this path several times the direct copy.
  const bool to_packet =
      static_cast<BufferKind>(op.destination) == BufferKind::kPacket;
  const size_t src_off = op.value_offset;
  const size_t dst_off = op.destination_offset;
  const size_t value_size = plan.value_size_;
  const size_t need =
      to_packet ? plan.required_packet_bytes_ : plan.required_metadata_bytes_;
  [[maybe_unused]] const std::byte *mask =
      plan.masks_.data() + op.mask_offset;
  const ConstBytes *records = values.data();
  const DestinationView *views = destinations.data();
  const size_t count = values.size();
  for (size_t i = 0; i < count; i++) {
    if (records[i].size() < value_size) {
      return false;
    }
    std::byte *base;
    if (to_packet) {
      if (views[i].packet.size() < need) {
        return false;
      }
      base = views[i].packet.data();
    } else {
      if (views[i].metadata.size() < need) {
        return false;
      }
      base = views[i].metadata.data();
    }
    const std::byte *src = records[i].data() + src_off;
    std::byte *dst = base + dst_off;
    if constexpr (Size != 0) {
      if constexpr (Masked) {
        CopyMasked(dst, src, Size, mask);
      } else {
        CopyBytes(dst, src, Size);
      }
    } else {
      if constexpr (Masked) {
        CopyMasked(dst, src, op.size, mask);
      } else {
        CopyBytes(dst, src, op.size);
      }
    }
  }
  return true;
}

bool ResultPlan::ApplyTwoOps(const ResultPlan &plan,
                             std::span<const ConstBytes> values,
                             std::span<const DestinationView> destinations) noexcept {
  const PackedOp *ops = plan.ops_.data();
  const std::byte *masks = plan.masks_.data();
  for (size_t i = 0; i < values.size(); i++) {
    if (!plan.Fits(values[i], destinations[i])) {
      return false;
    }
    Place(ops[0], masks, values[i], destinations[i]);
    Place(ops[1], masks, values[i], destinations[i]);
  }
  return true;
}

bool ResultPlan::ApplyGeneric(const ResultPlan &plan,
                              std::span<const ConstBytes> values,
                              std::span<const DestinationView> destinations) noexcept {
  for (size_t i = 0; i < values.size(); i++) {
    if (!plan.Fits(values[i], destinations[i])) {
      return false;
    }
  }
  // The width and the mask state are chosen once per op and batch.
  for (const PackedOp &op : plan.ops_) {
    if (op.masked != 0) {
      PlaceColumnOf<true>(op, plan.masks_.data() + op.mask_offset, values,
                          destinations);
    } else {
      PlaceColumnOf<false>(op, nullptr, values, destinations);
    }
  }
  return true;
}

}  // namespace bess::classifier
