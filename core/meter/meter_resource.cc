// SPDX-License-Identifier: BSD-3-Clause

#include "meter/meter_resource.h"

#include <algorithm>
#include <any>
#include <utility>

#include "utils/logging.h"

namespace bess::meter {

class MeterResource::UpsertOp final : public dataplane::StagedOp {
 public:
  explicit UpsertOp(MeterResource &owner) : owner_(owner) {}
  void Publish(dataplane::Retirer &retirer) noexcept override {
    owner_.PublishStaged(retirer);
  }

 private:
  MeterResource &owner_;
};

class MeterResource::EraseOp final : public dataplane::StagedOp {
 public:
  EraseOp(MeterResource &owner, MeterId id) : owner_(owner), id_(id) {}
  void Publish(dataplane::Retirer &retirer) noexcept override {
    owner_.PublishErases(retirer);
  }
  // The reservation marked the meter as retiring and prepaid its removal
  // stage; a transaction that will not publish puts both back.
  void Abort() noexcept override {
    owner_.retiring_.erase(id_);
    owner_.RefundErase();
  }

 private:
  MeterResource &owner_;
  MeterId id_;
};

MeterResource::MeterResource(std::string name, size_t capacity,
                             rcu::RcuPtr<MeterSet> &published,
                             utils::MemoryGrowth *lease, MeterSharing sharing)
    : Resource(std::move(name)),
      sharing_(sharing),
      held_(Bytes(capacity)),
      growth_(lease, &held_),
      control_growth_(lease, &held_),
      published_(published),
      live_(std::make_unique<MeterSetBuilder>(capacity)),
      retiring_(ControlAllocator<MeterId>(&control_growth_)),
      erasing_(ControlAllocator<MeterId>(&control_growth_)) {
  live_->set_memory_growth(&growth_);
  published_.Initialize(live_->Build());
  generations_ = 1;
}

MeterResource::~MeterResource() = default;

bool MeterResource::Contains(const dataplane::ResourceKey &key) const {
  MeterId id;
  if (!dataplane::DecodeKey(key, &id) || !live_->Contains(id)) {
    return false;
  }
  return !retiring_.contains(id);
}

std::expected<dataplane::Resource::Reservation, std::string>
MeterResource::Reserve(const dataplane::Op &op) {
  MeterId id;
  if (!dataplane::DecodeKey(op.key, &id) || id.value() == 0 ||
      id.value() > live_->capacity()) {
    return std::unexpected("invalid meter id");
  }
  if (op.kind == dataplane::OpKind::kErase) {
    if (!Contains(op.key)) {
      return std::unexpected("not found");
    }
    // The key stops accepting writes now, but stays in every published
    // generation until the removal cascade: a referrer's old value can still
    // hand a reader this id, and a simultaneous upsert of another meter must
    // not make it disappear early. The cascade's edit without it (one id's
    // path, MeterSet::Bytes) is admitted now: a removal stage cannot refuse,
    // so a refusal refuses this erase. The transaction's erases share one
    // removal step, declared by the first.
    auto erase = std::make_unique<EraseOp>(*this, id);
    PrepayErase();
    try {
      erasing_.push_back(id);
    } catch (...) {
      RefundErase();
      throw;
    }
    try {
      retiring_.insert(id);
    } catch (...) {
      erasing_.pop_back();
      RefundErase();
      throw;
    }
    const uint32_t steps = erasing_.size() == 1 ? 1 : 0;
    Reservation reservation{
        std::move(erase), {}, Footprint{.removals = steps}, true, {}};
    return reservation;
  }

  const MeterProfileSpec *policy = std::any_cast<MeterProfileSpec>(&op.value);
  if (policy == nullptr) {
    return std::unexpected("wrong value type (want MeterProfileSpec)");
  }
  if (auto valid = ValidateMeterProfileSpec(*policy); !valid) {
    return std::unexpected(std::string("invalid profile: ") +
                           MeterErrorName(valid.error()));
  }
  if (retiring_.contains(id)) {
    return std::unexpected(
        "the meter is still retiring (removed less than a grace period ago)");
  }

  // Everything fallible happens on the private builder. Prepare builds one
  // generation for all operations after their validation has succeeded.
  BeginTransaction();
  const bool existed = staged_->Contains(id);
  auto applied = existed ? staged_->Reconfigure(id, *policy)
                         : staged_->Add(id, *policy, sharing_);
  if (!applied) {
    return std::unexpected(MeterErrorName(applied.error()));
  }
  // Publishing replaces the generation that is live now.
  Reservation reservation{std::make_unique<UpsertOp>(*this),
                          {}, Footprint{.retires = 1}, live_->Contains(id), {}};
  return reservation;
}

void MeterResource::BeginTransaction() {
  if (staged_ == nullptr) {
    staged_ = live_->Clone();  // O(1): shares the index with live_
    published_staged_ = false;
  }
}

std::expected<void, std::string> MeterResource::Prepare() {
  if (staged_ != nullptr) {
    staged_generation_ = staged_->Build();
  }
  return {};
}

void MeterResource::EndTransaction() noexcept {
  staged_generation_.reset();
  staged_.reset();
  published_staged_ = false;
  ErasedIds(erasing_.get_allocator()).swap(erasing_);  // nothing kept admitted
}

void MeterResource::PublishStaged(dataplane::Retirer &retirer) {
  if (!published_staged_) {
    live_.swap(staged_);
    retirer.Retire(published_.Exchange(std::move(staged_generation_)));
    generations_++;
    published_staged_ = true;
  }
}

void MeterResource::PublishErases(dataplane::Retirer &retirer) noexcept {
  if (erasing_.empty()) {
    return;
  }
  // The step runs one grace period after this publish: by then no reader can
  // still obtain an id from a referrer's old value.
  retirer.RemoveLater([&owner = *this, ids = std::move(erasing_),
                       prepaid = true](dataplane::Retirer &later) mutable {
    owner.Unpublish(ids, prepaid, later);
  });
  erasing_.clear();
}

void MeterResource::Unpublish(const ErasedIds &ids, bool &prepaid,
                              dataplane::Retirer &later) {
  const size_t prepay = MeterSet::Bytes(live_->capacity()) * ids.size();
  if (!prepaid) {
    growth_.Prepay(prepay);  // a retry: the refused attempt gave it back
    prepaid = true;
  }
  if (std::none_of(ids.begin(), ids.end(),
                   [&](MeterId id) { return retiring_.contains(id); })) {
    growth_.Refund(prepay);
    return;  // all re-added: the published generation has the new meters
  }

  // The edit is paid from these erases' prepay (Growth::Grow), and what it
  // did not use -- or gave back, if it failed -- is released after. Its DPDK
  // memory is not checked against the limit again (a removal stage runs
  // under utils::Headroom::kPrepaid, D-207), but the heap can still be out of
  // pages: then nothing changed but the prepay, given back, and the engine
  // runs this stage again.
  const size_t had = growth_.prepaid_bytes;
  auto settle = [&]() noexcept {
    growth_.paying = false;
    growth_.Refund(prepay - (had - growth_.prepaid_bytes));
  };
  growth_.paying = true;
  std::unique_ptr<const MeterSet> generation;
  try {
    for (const MeterId id : ids) {
      // Not erased yet (a retry after Build was refused finds some erased).
      if (retiring_.contains(id) && live_->Contains(id)) {
        auto erased = live_->Erase(id);
        CHECK(erased) << MeterErrorName(erased.error());
      }
    }
    generation = live_->Build();
  } catch (...) {
    settle();
    prepaid = false;
    throw;
  }
  settle();
  for (const MeterId id : ids) {
    retiring_.erase(id);
  }
  later.Retire(published_.Exchange(std::move(generation)));
  generations_++;
}

void MeterResource::PrepayErase() {
  growth_.Prepay(MeterSet::Bytes(live_->capacity()));
}

void MeterResource::RefundErase() noexcept {
  growth_.Refund(MeterSet::Bytes(live_->capacity()));
}

void MeterResource::Growth::Grow(size_t bytes, size_t glibc_bytes) {
  if (!paying) {
    lease_->Grow(bytes, glibc_bytes);
  } else {
    // Already admitted by the erase's Reserve; MeterSet::Bytes bounds what
    // one edit of the builder admits, all of it index nodes.
    CHECK(bytes <= prepaid_bytes && glibc_bytes == 0)
        << "meter removal exceeds its prepaid admission";
    prepaid_bytes -= bytes;
  }
  held_->fetch_add(bytes, std::memory_order_relaxed);
}

void MeterResource::Growth::Shrink(size_t bytes, size_t glibc_bytes) noexcept {
  held_->fetch_sub(bytes, std::memory_order_relaxed);
  lease_->Shrink(bytes, glibc_bytes);
}

void MeterResource::Growth::Prepay(size_t bytes) {
  lease_->Grow(bytes, 0);
  prepaid_bytes += bytes;
}

void MeterResource::Growth::Refund(size_t bytes) noexcept {
  prepaid_bytes -= bytes;
  lease_->Shrink(bytes, 0);
}

void MeterResource::ControlGrowth::Grow(size_t bytes, size_t glibc_bytes) {
  lease_->Grow(bytes, glibc_bytes);
  held_->fetch_add(bytes, std::memory_order_relaxed);
}

void MeterResource::ControlGrowth::Shrink(size_t bytes,
                                          size_t glibc_bytes) noexcept {
  held_->fetch_sub(bytes, std::memory_order_relaxed);
  lease_->Shrink(bytes, glibc_bytes);
}

}  // namespace bess::meter
