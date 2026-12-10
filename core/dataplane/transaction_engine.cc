// SPDX-License-Identifier: BSD-3-Clause

#include "dataplane/transaction_engine.h"

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <new>
#include <thread>
#include <utility>

#include "utils/logging.h"

namespace bess {
namespace dataplane {

namespace internal {
void (*g_publish_window_hook)(bool entering) = nullptr;
}  // namespace internal

namespace {

std::string Describe(std::string_view resource, std::string_view key) {
  std::string out = std::string(resource) + "/";
  char byte[4];
  for (unsigned char c : key) {
    std::snprintf(byte, sizeof(byte), "%02x", c);
    out += byte;
  }
  return out;
}

// Runs `fn` on scope exit unless dismissed (the scope_fail idiom): the abort
// path of a transaction cannot be skipped by an early return.
template <typename Fn>
class AbortGuard {
 public:
  explicit AbortGuard(Fn fn) : fn_(std::move(fn)) {}
  ~AbortGuard() {
    if (armed_) {
      fn_();
    }
  }
  AbortGuard(const AbortGuard &) = delete;
  AbortGuard &operator=(const AbortGuard &) = delete;
  void Dismiss() { armed_ = false; }

 private:
  Fn fn_;
  bool armed_ = true;
};

}  // namespace

TransactionEngine::Registration *TransactionEngine::Resolve(
    const Registration &from, std::string_view resource) {
  for (const auto &[name, reg] : from.deps) {
    if (name == resource) {
      return reg;
    }
  }
  return nullptr;
}

std::expected<void, std::string> TransactionEngine::Register(
    Resource *resource) {
  const auto lock = Lock();
  if (resources_.contains(resource->name())) {
    return std::unexpected("resource '" + resource->name() +
                           "' is already registered");
  }
  auto reg = std::make_unique<Registration>(ledger_growth_);
  reg->resource = resource;
  for (const std::string &dep : resource->declared_references()) {
    if (dep == resource->name()) {
      return std::unexpected("resource '" + dep + "' cannot reference itself");
    }
    auto it = resources_.find(dep);
    if (it == resources_.end()) {
      // Its resource has not registered yet: bound when it does, so module
      // creation order (the planner's, by name) cannot decide the graph.
      reg->unresolved.push_back(dep);
      continue;
    }
    reg->deps.emplace_back(dep, it->second.get());
  }
  if (!resource->declared_references().empty() && resource->LiveCount() != 0) {
    return std::unexpected("resource '" + resource->name() +
                           "' is populated and may reference others: its "
                           "existing references are unknown to the engine");
  }
  resource->registration_ = reg.get();
  resources_.emplace(resource->name(), std::move(reg));
  // Everything that declared this name binds to it now (and this resource to
  // its key holder, if that registered first).
  for (auto &[name, other] : resources_) {
    RebindDependenciesLocked(*other);
  }
  RebuildIncomingLocked();
  ranks_dirty_ = true;
  // Ranks are derived here too, not only before Apply: a resource's rank is
  // then meaningful as soon as the graph settles, which is what the engine's
  // own tests and any introspection read.
  RecomputeRanksLocked();
  return {};
}

void TransactionEngine::RebindDependenciesLocked(Registration &reg) {
  for (size_t i = 0; i < reg.unresolved.size();) {
    auto it = resources_.find(std::string_view(reg.unresolved[i]));
    if (it == resources_.end()) {
      i++;
      continue;
    }
    reg.deps.emplace_back(reg.unresolved[i], it->second.get());
    // scale: a resource's declared dependencies (a handful), at registration.
    reg.unresolved.erase(reg.unresolved.begin() +
                         static_cast<std::ptrdiff_t>(i));
  }
  if (reg.key_holder == nullptr && !reg.resource->key_holder_.empty()) {
    auto it = resources_.find(std::string_view(reg.resource->key_holder_));
    if (it != resources_.end()) {
      reg.key_holder = it->second.get();
    }
  }
}

TransactionEngine::LedgerKey::LedgerKey(std::string_view key,
                                        utils::MemoryGrowth *growth)
    : growth_(growth) {
  if (key.size() < sizeof(bytes_)) {
    std::memcpy(bytes_, key.data(), key.size());
    bytes_[15] = static_cast<char>(key.size());
    return;
  }
  char *apart = utils::AdmittedGlibcAllocator<char>(growth_).allocate(key.size());
  std::memcpy(apart, key.data(), key.size());
  const auto size = static_cast<uint32_t>(key.size());
  std::memcpy(bytes_, static_cast<const void *>(&apart), sizeof(apart));
  std::memcpy(bytes_ + sizeof(apart), &size, sizeof(size));
  bytes_[15] = static_cast<char>(kApart);
}

TransactionEngine::LedgerKey::LedgerKey(LedgerKey &&other) noexcept
    : growth_(other.growth_) {
  std::memcpy(bytes_, other.bytes_, sizeof(bytes_));
  other.bytes_[15] = 0;  // empty, owns nothing
}

TransactionEngine::LedgerKey::~LedgerKey() {
  if (static_cast<unsigned char>(bytes_[15]) == kApart) {
    const std::string_view key = *this;
    utils::AdmittedGlibcAllocator<char>(growth_).deallocate(
        const_cast<char *>(key.data()), key.size());
  }
}

TransactionEngine::LedgerKey::operator std::string_view() const noexcept {
  if (static_cast<unsigned char>(bytes_[15]) != kApart) {
    return {bytes_, static_cast<size_t>(bytes_[15])};
  }
  const char *apart = nullptr;
  uint32_t size = 0;
  std::memcpy(static_cast<void *>(&apart), bytes_, sizeof(apart));
  std::memcpy(&size, bytes_ + sizeof(apart), sizeof(size));
  return {apart, size};
}

void TransactionEngine::RebuildIncomingLocked() {
  for (auto &[name, reg] : resources_) {
    // Releasing resources can only remove references. Keep existing nodes
    // and long-key storage so teardown needs no new ledger admission.
    for (auto &[key, count] : reg->incoming) {
      count = 0;
    }
  }
  for (const auto &[name, reg] : resources_) {
    reg->resource->VisitReferences([&](const Reference &ref) {
      Registration *target = Resolve(*reg, ref.resource);
      Registration *holder =
          target == nullptr ? nullptr
                            : Holder(target, ref.key, /*in_transaction=*/false);
      if (holder != nullptr) {
        auto it = holder->incoming.find(std::string_view(ref.key));
        if (it == holder->incoming.end()) {
          // Registration may bind a previously dangling reference.
          it = holder->incoming.try_emplace(
              LedgerKey(ref.key, ledger_growth_), 0).first;
        }
        ++it->second;
      }
    });
  }
  for (auto &[name, reg] : resources_) {
    std::erase_if(reg->incoming, [](const auto &entry) { return entry.second == 0; });
  }
}

void TransactionEngine::RecomputeRanksLocked() {
  if (!ranks_dirty_) {
    return;
  }
  ranks_dirty_ = false;
  for (auto &[name, reg] : resources_) {
    reg->resource->rank_ = 0;
  }
  // Relaxation over the bound graph: in a DAG every rank settles within
  // one pass per resource, so a rank still moving after that is a cycle.
  bool changed = false;
  for (size_t pass = 0; pass <= resources_.size(); pass++) {
    changed = false;
    for (auto &[name, reg] : resources_) {
      int rank = 0;
      for (const auto &[dep_name, dep] : reg->deps) {
        rank = std::max(rank, dep->resource->rank_ + 1);
        // A reference to `dep` may be counted on its key holder, which must
        // publish first too (D-187).
        if (dep->key_holder != nullptr) {
          rank = std::max(rank, dep->key_holder->resource->rank_ + 1);
        }
      }
      if (rank != reg->resource->rank_) {
        reg->resource->rank_ = rank;
        changed = true;
      }
    }
    if (!changed) {
      break;
    }
  }
  if (changed) {
    reference_cycle_ = true;
    LOG(ERROR) << "registered resources declare a reference cycle: no "
                  "publication order exists, so transactions are refused "
                  "until the graph changes";
  } else {
    reference_cycle_ = false;
  }
}

std::expected<void, std::string> TransactionEngine::Unregister(
    const std::string &name) {
  return Unregister(std::span<const std::string>(&name, 1));
}

std::expected<void, std::string> TransactionEngine::Unregister(
    std::span<const std::string> names) {
  const auto lock = Lock();
  std::vector<Registration *> group;
  for (const std::string &name : names) {
    auto res = resources_.find(std::string_view(name));
    if (res == resources_.end()) {
      return std::unexpected("resource '" + name + "' is not registered");
    }
    if (std::find(group.begin(), group.end(), res->second.get()) ==
        group.end()) {
      group.push_back(res->second.get());
    }
  }
  auto in_group = [&](const Registration *r) {
    return std::find(group.begin(), group.end(), r) != group.end();
  };
  for (Registration *reg : group) {
    const std::string &name = reg->resource->name();
    // Nothing outside the group may reference it. A resource that declares
    // the name but has not bound it (its resource was never registered)
    // counts: the declaration is what the ledger would use. So does one that
    // declares it as its key holder (D-187): references to that resource are
    // counted here.
    bool referenced_in_group = false;
    for (const auto &[other_name, other] : resources_) {
      const bool holds_for = other->resource->key_holder_ == name;
      const bool declares =
          holds_for || Resolve(*other, name) != nullptr ||
          std::find(other->unresolved.begin(), other->unresolved.end(),
                    name) != other->unresolved.end();
      if (!declares) {
        continue;
      }
      if (!in_group(other.get())) {
        return std::unexpected("resource '" + other_name +
                               (holds_for ? "' hands keys to '"
                                          : "' may reference '") +
                               name + "' (unregister it first, or with it)");
      }
      referenced_in_group = true;
    }
    // Live keys hold references into their dependencies, so a resource may
    // go with keys in it only if everything it may reference goes with it:
    // no ledger outside the group counts its keys. A table that references
    // nothing (ExactMatch's rules, D-022), or a Router's routes leaving
    // with its next hops (D-023), qualifies.
    for (const auto &[dep_name, dep] : reg->deps) {
      if (!in_group(dep) && reg->resource->LiveCount() != 0) {
        return std::unexpected("resource '" + name + "' still has " +
                               std::to_string(reg->resource->LiveCount()) +
                               " live key(s) referencing '" + dep_name + "'");
      }
    }
    // Only a member can have referenced it (see above); anything else in
    // the ledger would be a bookkeeping error, reported rather than dropped.
    if (!referenced_in_group && !reg->incoming.empty()) {
      return std::unexpected("keys of '" + name + "' are still referenced");
    }
  }
  // Pending removal steps capture these resources' tables: unregistering
  // (after which the module may destroy them) must wait until they ran.
  ReclaimRetiredLocked();
  // Objects already handed to RCU are destroyed by code in the resource's
  // module (the deleter it instantiated); it must not go before the last of
  // them has run.
  domain_.ReclaimReady();
  for (Registration *reg : group) {
    const std::string &name = reg->resource->name();
    if (reg->pending_removals != 0) {
      return std::unexpected("removals of '" + name +
                             "' are still waiting for readers");
    }
    if (const size_t left = reg->outstanding.load(std::memory_order_acquire);
        left != 0) {
      return std::unexpected(std::to_string(left) +
                             " retired object(s) of '" + name +
                             "' are still waiting for readers");
    }
  }
  for (Registration *reg : group) {
    reg->resource->registration_ = nullptr;
    auto res = resources_.find(std::string_view(reg->resource->name()));
    resources_.erase(res);
  }
  return {};
}

std::expected<void, std::string> TransactionEngine::ReleaseForTeardown(
    std::span<const std::string> names) {
  const auto lock = Lock();
  // Pending removal steps capture these resources' tables, and objects handed
  // to RCU are destroyed by code in the resource's module: neither may outlive
  // the release (as for Unregister).
  ReclaimRetiredLocked();
  domain_.ReclaimReady();

  std::vector<Registration *> group;
  for (const std::string &name : names) {
    auto res = resources_.find(std::string_view(name));
    if (res == resources_.end()) {
      continue;  // already released, or never registered
    }
    if (std::find(group.begin(), group.end(), res->second.get()) ==
        group.end()) {
      group.push_back(res->second.get());
    }
  }
  auto in_group = [&](const Registration *r) {
    return std::find(group.begin(), group.end(), r) != group.end();
  };
  for (Registration *reg : group) {
    const std::string &name = reg->resource->name();
    if (reg->pending_removals != 0) {
      return std::unexpected("removals of '" + name +
                             "' are still waiting for readers");
    }
    if (const size_t left = reg->outstanding.load(std::memory_order_acquire);
        left != 0) {
      return std::unexpected(std::to_string(left) +
                             " retired object(s) of '" + name +
                             "' are still waiting for readers");
    }
  }

  // Declarations naming a released resource stay declared but unbound.
  // Surviving values may temporarily name missing keys; rebuilding counts
  // after the release, and again when a replacement registers, keeps their
  // references in the ledger without retaining the old resource's lifetime.
  for (Registration *reg : group) {
    const std::string &name = reg->resource->name();
    if (!reg->incoming.empty()) {
      LOG(WARNING) << "resource '" << name << "' is released with "
                   << reg->incoming.size()
                   << " key(s) still referenced: those references are now "
                      "dangling (they resolve to nothing)";
    }
    for (auto &[other_name, other] : resources_) {
      if (in_group(other.get())) {
        continue;
      }
      const size_t removed = std::erase_if(
          other->deps, [&](const auto &dep) { return dep.first == name; });
      if (removed != 0 &&
          std::find(other->unresolved.begin(), other->unresolved.end(),
                    name) == other->unresolved.end()) {
        other->unresolved.push_back(name);
      }
      if (other->key_holder == reg) {
        other->key_holder = nullptr;  // bound again by a replacement
      }
    }
  }
  for (Registration *reg : group) {
    reg->resource->registration_ = nullptr;
    resources_.erase(resources_.find(std::string_view(reg->resource->name())));
  }
  RebuildIncomingLocked();
  ranks_dirty_ = true;
  return {};
}

Resource *TransactionEngine::FindResource(std::string_view name) const {
  const auto lock = Lock();
  auto it = resources_.find(name);
  return it == resources_.end() ? nullptr : it->second->resource;
}

std::vector<std::string> TransactionEngine::ResourceNames() const {
  const auto lock = Lock();
  std::vector<std::string> names;
  names.reserve(resources_.size());
  for (const auto &[name, reg] : resources_) {
    names.push_back(name);
  }
  std::sort(names.begin(), names.end());
  return names;
}

std::expected<void, std::string> ResourceRegistry::Register(Resource *resource) {
  return engine_.Register(resource);
}
std::expected<void, std::string> ResourceRegistry::Unregister(const std::string &name) {
  return engine_.Unregister(name);
}
std::expected<void, std::string> ResourceRegistry::Unregister(
    std::span<const std::string> names) {
  return engine_.Unregister(names);
}
std::expected<void, std::string> ResourceRegistry::ReleaseForTeardown(
    std::span<const std::string> names) {
  return engine_.ReleaseForTeardown(names);
}
size_t ResourceRegistry::ReferenceCount(const std::string &resource,
                                        const ResourceKey &key) const {
  return engine_.ReferenceCount(resource, key);
}
uint64_t ResourceRegistry::generation() const { return engine_.generation(); }

ResourceRegistry::OwnedApplyResult ResourceRegistry::ApplyOwned(
    std::span<const Resource *const> owned, std::span<const Op> ops) {
  TransactionEngine::Result result = engine_.ApplyOwned(owned, ops);
  OwnedApplyResult answer;
  answer.generation = result.generation;
  switch (result.outcome) {
    case TransactionEngine::Outcome::kApplied:
      answer.outcome = OwnedApplyResult::Outcome::kApplied;
      return answer;
    case TransactionEngine::Outcome::kBusy:
      answer.outcome = OwnedApplyResult::Outcome::kBusy;
      return answer;
    case TransactionEngine::Outcome::kRejected:
    // Only with an expected generation or a scope-snapshot request, neither of
    // which ApplyOwned makes; a refusal all the same.
    case TransactionEngine::Outcome::kConflict:
    case TransactionEngine::Outcome::kUnsupported:
      break;
  }
  answer.outcome = OwnedApplyResult::Outcome::kRejected;
  answer.over_budget = result.over_budget;
  for (size_t i = 0; i < result.ops.size(); i++) {
    if (result.ops[i].status == TransactionEngine::OpStatus::kFailed) {
      answer.failed_op = i;
      answer.error = std::move(result.ops[i].error);
      break;
    }
  }
  return answer;
}

uint64_t TransactionEngine::generation() const {
  const auto lock = Lock();
  return generation_;
}

void TransactionEngine::AdvanceGeneration() {
  const auto lock = Lock();
  generation_++;
}

size_t TransactionEngine::ReferenceCount(const std::string &resource,
                                         const ResourceKey &key) const {
  const auto lock = Lock();
  return ReferenceCountLocked(resource, key);
}

size_t TransactionEngine::ReferenceCountLocked(const std::string &resource,
                                               const ResourceKey &key) const {
  auto res = resources_.find(resource);
  if (res == resources_.end()) {
    return 0;
  }
  auto it = res->second->incoming.find(std::string_view(key));
  return it == res->second->incoming.end() ? 0 : it->second;
}

size_t TransactionEngine::ReclaimRetired() {
  if (pending_cascades() == 0 && domain_.pending_retired() == 0) {
    return 0;
  }
  const auto lock = Lock();
  return ReclaimRetiredLocked();
}

size_t TransactionEngine::ReclaimRetiredLocked() {
  const size_t retire_budget = domain_.retire_high_water() / 2;
  size_t kept = 0;
  // scale: only pending cascades, bounded by kMaxPendingCascades and the retire budget.
  for (size_t c = 0; c < cascades_.size(); c++) {
    Cascade &cascade = cascades_[c];
    while (cascade.next < cascade.stages.size() &&
           domain_.IsComplete(cascade.token)) {
      std::vector<Step> &stage = cascade.stages[cascade.next];
      const size_t left = stage.size() - cascade.ran;
      // Each step retires at most one object. Run a stage only if that keeps
      // the RCU queue within budget, so reclamation never pushes it to the
      // point where RetireErased() waits for readers under this lock; a
      // stage that does not fit waits for readers to drain the queue.
      if (domain_.pending_retired() + left > retire_budget) {
        break;
      }
      // The stage spends what its erases admitted in Reserve (D-207): its
      // allocations are not checked against the memory limit again, so a
      // stage at the limit completes rather than waiting for memory use to
      // drop. The retirement room it reserves is bounded by the budget above.
      const utils::Headroom prepaid(utils::Headroom::kPrepaid);
      Retirer retirer;
      try {
        retirer.retire_.reserve(left);
        domain_.ReserveRetirements(left);
      } catch (const std::bad_alloc &) {
        break;  // Nothing ran; keep this stage for the next pass.
      }
      bool refused = false;
      for (; cascade.ran < stage.size(); cascade.ran++) {
        Step &step = stage[cascade.ran];
        Registration &owner = RegistrationOf(step.owner);
        retirer.owner_ = step.owner;
        retirer.outstanding_ = &owner.outstanding;
        try {
          step.fn(retirer);
        } catch (const std::bad_alloc &e) {
          // Memory refused (a stage's edit is DPDK memory, D-198; prepaid,
          // it is not checked against the limit, but the heap can still be
          // out of pages): the step changed nothing and runs again after
          // another grace period. The steps before it ran and must not run
          // again (a slot emptied twice).
          const auto now = std::chrono::steady_clock::now();
          if (now >= next_removal_warning_) {
            next_removal_warning_ = now + std::chrono::seconds(1);
            LOG(WARNING) << "removal step of '" << step.owner->name()
                         << "' refused, retried later: " << e.what();
          }
          refused = true;
          break;
        }
        deferred_objects_--;
        owner.pending_removals--;
      }
      if (!refused) {
        cascade.next++;
        cascade.ran = 0;
      }
      // The next stage (or the retry) waits a grace period from here, and
      // what this stage emptied is freed after it.
      cascade.token = domain_.StartGracePeriod();
      retirer.Finish(domain_, cascade.token);
      if (refused) {
        break;
      }
    }
    if (cascade.next < cascade.stages.size()) {
      if (kept != c) {
        cascades_[kept] = std::move(cascade);
      }
      kept++;
    }
  }
  if (kept != cascades_.size()) {
    cascades_.resize(kept);
    pending_cascades_.store(kept, std::memory_order_relaxed);
  }
  if (domain_.pending_retired() != 0) {
    domain_.ReclaimReady();
  }
  return kept;
}

TransactionEngine::Result TransactionEngine::Reject(size_t n_ops,
                                                    size_t failed,
                                                    std::string error) const {
  Result result;
  result.outcome = Outcome::kRejected;
  result.generation = generation_;
  result.ops.resize(n_ops);
  if (failed < n_ops) {
    result.ops[failed] = OpResult{OpStatus::kFailed, std::move(error)};
  }
  return result;
}

TransactionEngine::Result TransactionEngine::Busy(size_t n_ops) const {
  Result result;
  result.outcome = Outcome::kBusy;
  result.generation = generation_;
  result.ops.resize(n_ops);
  return result;
}

TransactionEngine::Result TransactionEngine::Apply(std::span<const Op> ops,
                                                  std::optional<uint64_t> expected_generation,
                                                  Consistency consistency, OnBusy on_busy) {
  return Counted(ApplyImpl(ops, {}, expected_generation, consistency, nullptr), on_busy);
}

TransactionEngine::Result TransactionEngine::Apply(
    std::span<const Op> ops, std::span<const ScopeReplacement> replacements,
    std::optional<uint64_t> expected_generation, Consistency consistency,
    OnBusy on_busy) {
  return Counted(ApplyImpl(ops, replacements, expected_generation, consistency, nullptr),
                 on_busy);
}

TransactionEngine::Result TransactionEngine::ApplyOwned(
    std::span<const Resource *const> owned, std::span<const Op> ops) {
  return Counted(ApplyImpl(ops, {}, std::nullopt, Consistency::kReferential, &owned),
                 OnBusy::kAnswer);
}

TransactionEngine::Result TransactionEngine::Counted(Result result, OnBusy on_busy) {
  if (result.outcome == Outcome::kBusy && on_busy == OnBusy::kRetry) {
    busy_retried_.fetch_add(1, std::memory_order_relaxed);
    return result;
  }
  const size_t index = static_cast<size_t>(result.outcome);
  if (index < outcome_counts_.size()) {
    outcome_counts_[index].fetch_add(1, std::memory_order_relaxed);
  }
  return result;
}

TransactionEngine::OutcomeCounts TransactionEngine::outcome_counts() const {
  OutcomeCounts counts{};
  for (size_t i = 0; i < counts.size(); i++) {
    counts[i] = outcome_counts_[i].load(std::memory_order_relaxed);
  }
  return counts;
}

TransactionEngine::Result TransactionEngine::ApplyImpl(
    std::span<const Op> ops, std::span<const ScopeReplacement> replacements,
    std::optional<uint64_t> expected_generation, Consistency consistency,
    const std::span<const Resource *const> *owned) {
  const auto lock = Lock();
  const size_t n = ops.size();
  // D-207: a transaction that only erases may use half the reserve, so a
  // daemon at its memory limit can always be emptied (utils::Headroom). The
  // erases a scope replacement adds (ScopeReplacement) do not change that.
  const utils::Headroom headroom(
      n != 0 && std::ranges::all_of(
                    ops, [](const Op &op) { return op.kind == OpKind::kErase; })
          ? utils::Headroom::kErase
          : utils::Headroom::kNone);
  ReclaimRetiredLocked();  // frees ids whose removal has completed
  // Ranks come from the bound dependency graph, which registrations may have
  // changed since the last Apply (a referent registering after its referrer).
  RecomputeRanksLocked();

  if (reference_cycle_) {
    return Reject(n, 0,
                  "registered resources declare a reference cycle; the engine "
                  "cannot order their publication");
  }

  if (expected_generation && *expected_generation != generation_) {
    Result result;
    result.outcome = Outcome::kConflict;
    result.generation = generation_;
    result.ops.resize(n);
    return result;
  }

  // Working storage: cleared, capacity kept from earlier transactions.
  Scratch &w = scratch_;
  w.reg.assign(n, nullptr);
  w.keys.clear();
  w.reservations.clear();
  w.staged.clear();
  w.deltas.clear();
  w.touched.clear();
  w.role.clear();
  w.candidates.clear();
  w.retire.clear();
  w.retire_scope.clear();

  // -- scope replacements: what each operation is to them --------------------
  if (!replacements.empty()) {
    w.role.assign(n, Role::kPlain);
    size_t next = 0;
    // scale: one step per replacement and per object; the request bounds both.
    for (const ScopeReplacement &r : replacements) {
      if (r.first < next || r.first >= n || r.objects >= n - r.first) {
        return Reject(n, std::min(r.first, n),
                      "scope replacements must follow each other within the "
                      "operations, each its objects then its scope");
      }
      for (size_t i = r.first; i < r.first + r.objects; i++) {
        w.role[i] = Role::kObject;
      }
      w.role[r.first + r.objects] = Role::kScope;
      next = r.first + r.objects + 1;
    }
  }
  const auto role = [&](size_t i) {
    return w.role.empty() ? Role::kPlain : w.role[i];
  };

  // -- structure: known resources, one operation per key --------------------
  for (size_t i = 0; i < n; i++) {
    const Op &op = ops[i];
    auto it = resources_.find(std::string_view(op.resource));
    if (it == resources_.end()) {
      return Reject(n, i, "unknown resource '" + op.resource + "'");
    }
    // An owner's transaction (ApplyOwned, D-200): the resource the name
    // resolves to must be one of the caller's objects. A handful at most, so a
    // scan; checked here, under the mutex, so it holds through the apply.
    if (owned != nullptr &&
        std::find(owned->begin(), owned->end(), it->second->resource) ==
            owned->end()) {
      return Reject(n, i,
                    "resource '" + op.resource + "' is not owned by the caller");
    }
    w.reg[i] = it->second.get();
    // A replaced scope switches in one store whatever the transaction's level;
    // an object is held to no level, as nothing can name it yet (checked
    // below); a plain operation is held to the level requested.
    const Role r = role(i);
    const bool snapshot =
        r == Role::kScope ||
        (r == Role::kPlain && consistency == Consistency::kScopeSnapshot);
    if (snapshot && w.reg[i]->resource->ProvidedConsistency() !=
                        Consistency::kScopeSnapshot) {
      // Not a rejection of the operation's content: this request can never
      // succeed against this resource. Said so, not served as referential.
      Result result = Reject(
          n, i,
          "resource '" + op.resource +
              (r == Role::kScope
                   ? "' cannot be a replaced scope"
                   : "' cannot take part in a scope-snapshot transaction") +
              ": its operations become visible one by one (referential)");
      result.outcome = Outcome::kUnsupported;
      return result;
    }
    if (op.kind == OpKind::kUpsert && !op.value.has_value()) {
      return Reject(n, i, "upsert without a value");
    }
    if (r == Role::kObject && op.kind == OpKind::kUpsert) {
      // Changed in place, an entry something already names would be visible
      // before the switch: the old Version would not be whole any more.
      const Registration *holder = Holder(w.reg[i], op.key, /*in_transaction=*/false);
      if (holder != nullptr) {
        auto ref = holder->incoming.find(std::string_view(op.key));
        if (ref != holder->incoming.end() && ref->second != 0) {
          return Reject(n, i,
                        Describe(op.resource, op.key) + " is referenced " +
                            std::to_string(ref->second) +
                            " time(s): a scope replacement's object must be "
                            "new to readers (change a shared entry with a "
                            "plain operation)");
        }
      }
    }
    w.keys.push_back(KeyRef{w.reg[i], op.key, static_cast<uint32_t>(i)});
  }
  auto key_less = [](const KeyRef &a, const KeyRef &b) {
    return a.reg != b.reg ? a.reg < b.reg
                          : a.key != b.key ? a.key < b.key : a.op < b.op;
  };
  std::sort(w.keys.begin(), w.keys.end(), key_less);
  {
    // The first operation, in request order, that repeats a key.
    uint32_t duplicate = kNone;
    for (size_t k = 1; k < w.keys.size(); k++) {
      if (w.keys[k].reg == w.keys[k - 1].reg &&
          w.keys[k].key == w.keys[k - 1].key) {
        duplicate = std::min(duplicate, w.keys[k].op);
      }
    }
    if (duplicate != kNone) {
      return Reject(n, duplicate,
                    "second operation on " +
                        Describe(ops[duplicate].resource, ops[duplicate].key) +
                        " in one transaction");
    }
  }
  // The operation on (reg, key) in this transaction, if any.
  auto op_on = [&](Registration *reg, std::string_view key) -> uint32_t {
    auto it = std::lower_bound(
        w.keys.begin(), w.keys.end(), KeyRef{reg, key, 0}, key_less);
    return it != w.keys.end() && it->reg == reg && it->key == key ? it->op
                                                                  : kNone;
  };

  // -- what replaced scopes may retire ---------------------------------------
  // D-213: candidates come only from the old Versions' direct references.
  // Following their dependencies would infer ownership from reachability.
  // Not a key the transaction names (its operation decides), nor one a key
  // holder holds (D-187: the key is the holder's to release).
  for (size_t i = 0; i < n; i++) {
    if (role(i) != Role::kScope) {
      continue;
    }
    // scale: the references one Version holds; its resource bounds them.
    for (Reference &ref : w.reg[i]->resource->ReferencesOf(ops[i].key)) {
      Registration *target = Resolve(*w.reg[i], ref.resource);
      if (target == nullptr ||
          Holder(target, ref.key, /*in_transaction=*/false) != target ||
          op_on(target, ref.key) != kNone) {
        continue;
      }
      w.candidates.push_back(
          Candidate{target, std::move(ref.key), static_cast<uint32_t>(i)});
    }
  }
  if (!w.candidates.empty()) {
    // A Version may name one entry twice, and two replaced scopes may share
    // one: one erase per key, reported on the first scope that drops it.
    const auto candidate_less = [](const Candidate &a, const Candidate &b) {
      return a.target != b.target ? a.target < b.target
             : a.key != b.key     ? a.key < b.key
                                  : a.scope < b.scope;
    };
    std::sort(w.candidates.begin(), w.candidates.end(), candidate_less);
    w.candidates.erase(
        std::unique(w.candidates.begin(), w.candidates.end(),
                    [](const Candidate &a, const Candidate &b) {
                      return a.target == b.target && a.key == b.key;
                    }),
        w.candidates.end());
    // Keep the candidates searchable by key while visiting referrers first:
    // an old action can drop a reference to a meter also named by the scope.
    w.order.resize(w.candidates.size());
    // scale: at most the replaced Versions' direct references.
    for (size_t i = 0; i < w.order.size(); ++i) {
      w.order[i] = i;
    }
    std::sort(w.order.begin(), w.order.end(), [&](size_t a, size_t b) {
      const int ra = w.candidates[a].target->resource->rank();
      const int rb = w.candidates[b].target->resource->rank();
      return ra != rb ? ra > rb : a < b;
    });
  }

  // Operation n + k is the erase of w.retire[k], added below.
  const size_t capacity = n + w.candidates.size();
  w.reg.resize(capacity, nullptr);
  w.observed.clear();
  w.observed.resize(capacity);
  w.removals_by_op.assign(capacity, 0);
  w.reservations.reserve(capacity);  // stable elements: views point into them
  w.retire.reserve(w.candidates.size());  // stable too: deltas view its keys
  w.retire_scope.reserve(w.candidates.size());
  const auto op_at = [&](size_t i) -> const Op & {
    return i < n ? ops[i] : w.retire[i - n];
  };
  // A refusal of an added erase is the replacement's: reported on its scope.
  const auto reject = [&](size_t i, std::string error) {
    if (i >= n) {
      const size_t k = i - n;
      error = "retiring " + Describe(w.retire[k].resource, w.retire[k].key) +
              ", which the old Version named: " + error;
      i = w.retire_scope[k];
    }
    return Reject(n, i, std::move(error));
  };

  // -- reserve: all fallible work, nothing visible ---------------------------
  // In ascending resource rank (referents first), request order within a
  // rank: a referrer's Reserve() sees what the transaction does to the keys
  // it may name, wherever the request lists them -- a route listed before the
  // binding of the next hop it names reserves as if listed after it. Results
  // stay in request order.
  w.reserve_order.resize(n);
  for (size_t i = 0; i < n; i++) {
    w.reserve_order[i] = static_cast<uint32_t>(i);
  }
  // The index is the last key, so std::sort gives the stable order without
  // the temporary buffer std::stable_sort allocates on every call.
  std::sort(w.reserve_order.begin(), w.reserve_order.end(),
            [&](uint32_t a, uint32_t b) {
              const int ra = w.reg[a]->resource->rank();
              const int rb = w.reg[b]->resource->rank();
              return ra != rb ? ra < rb : a < b;
            });
  // Room for the abort bookkeeping first: once a Reserve() has placed
  // something (a pending key), recording it for abort must not be able to
  // throw (external review: a failed push_back leaked the key).
  w.staged.reserve(capacity);
  w.touched.reserve(capacity);
  AbortGuard abort([&] {
    for (auto it = w.staged.rbegin(); it != w.staged.rend(); ++it) {
      it->work->Abort();
    }
    for (Registration *r : w.touched) {
      r->touched = false;
      r->resource->EndTransaction();
    }
    for (const Delta &d : w.deltas) {
      if (d.change > 0) {
        auto it = d.target->incoming.find(d.key);
        if (it != d.target->incoming.end() && it->second == 0) {
          d.target->incoming.erase(it);
        }
      }
    }
  });

  Resource::Footprint footprint;  // summed over the transaction
  // Retirement runs behind readers. Never let the RCU retire queue approach
  // the point where RetireErased() waits for readers (while this lock is
  // held): what the transaction declares must fit half the high water.
  // Checked as the declarations add up, so a batch over it is refused after
  // reserving about a budget's worth, not all of it.
  const size_t retire_budget = domain_.retire_high_water() / 2;
  // Reserves operation i; a refusal is the transaction's answer.
  auto reserve = [&](size_t i) -> std::optional<Result> {
    const Op &op = op_at(i);
    Registration *reg = w.reg[i];
    if (!reg->touched) {
      w.touched.push_back(reg);  // cannot throw: reserved above
      reg->touched = true;
    }
    reg->last_op = static_cast<uint32_t>(i);
    auto reserved = reg->resource->Reserve(op);
    if (!reserved) {
      return reject(i, std::move(reserved.error()));
    }
    if (reserved->busy) {
      // A busy answer should stage nothing; if it did, release it like any
      // reservation the transaction will not publish.
      if (reserved->staged != nullptr) {
        reserved->staged->Abort();
      }
      return Busy(n);
    }
    // Neither push can throw (both reserved for every operation): the
    // reservation is armed for abort before anything else that can fail runs.
    w.observed[i] = std::move(reserved->staged->observed);
    w.reservations.push_back(std::move(*reserved));
    Resource::Reservation &r = w.reservations.back();
    // Aborted with the rest from here on: any rejection below must undo
    // this operation's reservation too (a pending key, say).
    w.staged.push_back(Staged{i, std::move(r.staged)});
    if (op.kind == OpKind::kErase) {
      // Checked below even if no reference to it changes in this transaction.
      w.deltas.push_back(Delta{reg, op.key, 0, kNone});
    }
    if (r.existed) {
      for (const Reference &ref : r.previous_references) {
        Registration *target = Resolve(*reg, ref.resource);
        // A teardown release can leave a live referrer naming an unbound
        // resource. Erasing that referrer is allowed; its old reference has
        // no registered target whose incoming count needs decrementing. It
        // was counted on its committed holder, which cannot have changed
        // while the reference held the key (D-187).
        Registration *holder =
            target == nullptr
                ? nullptr
                : Holder(target, ref.key, /*in_transaction=*/false);
        if (holder != nullptr) {
          w.deltas.push_back(Delta{holder, ref.key, -1, kNone});
        }
      }
    }
    if (op.kind == OpKind::kUpsert) {
      for (const Reference &ref : r.references) {
        // Only declared references: the publication order is derived from
        // the declarations, so an undeclared one could publish before its
        // referent.
        Registration *target = Resolve(*reg, ref.resource);
        if (target == nullptr) {
          return reject(i,
                        "undeclared reference: '" + reg->resource->name() +
                            "' may not reference '" + ref.resource +
                            "' (declare it when constructing the resource)");
        }
        // The key's holder as this transaction leaves it (D-187): every
        // resource ranking below the referrer, the holder included, has
        // reserved its operations.
        Registration *holder = Holder(target, ref.key, /*in_transaction=*/true);
        if (holder == nullptr) {
          return reject(i,
                        "references missing " + Describe(ref.resource, ref.key) +
                            " (its key holder '" +
                            target->resource->key_holder() +
                            "' is not registered)");
        }
        // Holds by construction (declared references and key holders are
        // registered first and rank below); checked because publication
        // order depends on it.
        DCHECK_LT(holder->resource->rank(), reg->resource->rank());
        if (!holder->resource->DefersErase()) {
          return reject(i,
                        "resource '" + holder->resource->name() +
                            "' cannot be referenced: its erases take effect "
                            "at once (Resource::DefersErase)");
        }
        w.deltas.push_back(
            Delta{holder, ref.key, +1, static_cast<uint32_t>(i)});
      }
    }
    footprint.retires += r.footprint.retires;
    footprint.removals += r.footprint.removals;
    footprint.callbacks += r.footprint.callbacks;
    w.removals_by_op[i] = r.footprint.removals;
    const size_t may_retire = size_t{footprint.retires} + size_t{footprint.removals};
    if (may_retire > retire_budget) {
      // A scope replacement's operations and the retirements it causes
      // (index n and above) cannot be split; a plain operation beside
      // replacements can still move to a transaction of its own.
      const bool replaced = i >= n || role(i) != Role::kPlain;
      Result result =
          reject(replacements.empty() ? 0 : i,
                 "transaction retires up to " + std::to_string(may_retire) +
                     " objects, more than one batch allows (" +
                     std::to_string(retire_budget) +
                     (replaced ? "); scope replacements are not split"
                               : "); split it"));
      result.over_budget = true;
      result.may_retire = may_retire;
      return result;
    }
    return std::nullopt;
  };
  for (const uint32_t index : w.reserve_order) {
    if (auto refused = reserve(index)) {
      return std::move(*refused);
    }
  }

  // Merge the deltas per referent: sorted, then one entry per (target, key)
  // with the summed change and the first operation that added a reference.
  const auto delta_less = [](const Delta &a, const Delta &b) {
    return a.target != b.target ? a.target < b.target : a.key < b.key;
  };
  const auto merge_deltas = [&] {
    std::sort(w.deltas.begin(), w.deltas.end(), delta_less);
    size_t out = 0;
    for (size_t k = 0; k < w.deltas.size(); k++) {
      if (out != 0 && w.deltas[out - 1].target == w.deltas[k].target &&
          w.deltas[out - 1].key == w.deltas[k].key) {
        w.deltas[out - 1].change += w.deltas[k].change;
        w.deltas[out - 1].added_by =
            std::min(w.deltas[out - 1].added_by, w.deltas[k].added_by);
      } else {
        w.deltas[out++] = w.deltas[k];
      }
    }
    w.deltas.resize(out);
  };
  merge_deltas();

  // -- retire what the old Versions named and nothing references now ---------
  // The count each candidate is left with is ledger arithmetic: its committed
  // count plus what the transaction changes, the erases added here included
  // (referrers come first, so a retired action's meter is counted without
  // it). An erase is reserved like any operation: refused, busy or over
  // budget, it is the transaction's answer, and nothing was applied.
  if (!w.candidates.empty()) {
    const size_t merged = w.deltas.size();
    // scale: one visit per distinct direct referent of the replaced Versions.
    for (size_t index : w.order) {
      const Candidate &c = w.candidates[index];
      // A key bound to the holder in this transaction is the holder's too.
      if (Holder(c.target, c.key, /*in_transaction=*/true) != c.target) {
        continue;
      }
      const std::string_view key(c.key);
      auto current = c.target->incoming.find(key);
      int64_t after = current == c.target->incoming.end()
                          ? 0
                          : static_cast<int64_t>(current->second);
      const Delta probe{c.target, key, 0, kNone};
      auto merged_end = w.deltas.begin() + static_cast<ptrdiff_t>(merged);
      if (auto d = std::lower_bound(w.deltas.begin(), merged_end, probe, delta_less);
          d != merged_end && d->target == c.target && d->key == key) {
        after += d->change;
      }
      if (after + c.retired_delta > 0 || !c.target->resource->Contains(c.key)) {
        continue;
      }
      const size_t i = n + w.retire.size();
      // Neither push reallocates: both reserved for every candidate.
      w.retire.push_back(Op::Erase(c.target->resource->name(), c.key));
      w.retire_scope.push_back(c.scope);
      w.reg[i] = c.target;
      const size_t previous_deltas = w.deltas.size();
      if (auto refused = reserve(i)) {
        return std::move(*refused);
      }
      // Index only newly dropped references, rather than scanning the
      // cumulative delta tail for every candidate. Never add candidates here.
      // scale: only the outgoing references of this one retired object.
      for (size_t k = previous_deltas; k < w.deltas.size(); ++k) {
        const Delta &d = w.deltas[k];
        if (d.change == 0) {
          continue;
        }
        auto target = std::lower_bound(
            w.candidates.begin(), w.candidates.end(), d,
            [](const Candidate &candidate, const Delta &delta) {
              return candidate.target != delta.target
                         ? candidate.target < delta.target
                         : candidate.key < delta.key;
            });
        if (target != w.candidates.end() && target->target == d.target &&
            target->key == d.key) {
          target->retired_delta += d.change;
        }
      }
    }
    if (w.deltas.size() != merged) {
      merge_deltas();
    }
  }
  const size_t total = n + w.retire.size();

  // -- bounded backpressure -------------------------------------------------
  // Count what is queued and what pending removal cascades will still retire
  // with this transaction's share; refuse retriably -- the reservations are
  // aborted, so nothing becomes visible.
  const size_t may_retire =
      size_t{footprint.retires} + size_t{footprint.removals};
  if (domain_.pending_retired() + deferred_objects_ + may_retire >
          retire_budget ||
      cascades_.size() >= kMaxPendingCascades) {
    return Busy(n);
  }

  // -- references the transaction leaves behind -----------------------------
  for (const Delta &d : w.deltas) {
    auto current = d.target->incoming.find(d.key);
    const int64_t after =
        (current == d.target->incoming.end()
             ? 0
             : static_cast<int64_t>(current->second)) +
        d.change;
    if (after <= 0) {
      continue;
    }
    const uint32_t op = op_on(d.target, d.key);
    const bool exists_after = op != kNone
                                  ? ops[op].kind == OpKind::kUpsert
                                  : d.target->resource->Contains(
                                        ResourceKey(d.key));
    if (exists_after) {
      continue;
    }
    if (op != kNone) {
      // The transaction erases a key that is still referenced afterwards.
      return Reject(n, op,
                    Describe(d.target->resource->name(), d.key) +
                        " is still referenced " + std::to_string(after) +
                        " time(s)");
    }
    if (d.added_by != kNone) {
      return Reject(n, d.added_by,
                    "references missing " +
                        Describe(d.target->resource->name(), d.key));
    }
  }

  // -- prepare: one build per resource for the whole transaction -----------
  // After every check, so a refused or busy transaction builds nothing.
  for (Registration *r : w.touched) {
    if (auto prepared = r->resource->Prepare(); !prepared) {
      return reject(r->last_op, std::move(prepared.error()));
    }
  }

  // -- commit bookkeeping, allocated before anything is visible -------------
  w.order.resize(w.staged.size());
  for (size_t i = 0; i < w.order.size(); i++) {
    w.order[i] = i;
  }
  // Stable by staged index (the last key), without std::stable_sort's
  // per-call buffer, as for the reserve order above.
  std::sort(w.order.begin(), w.order.end(), [&](size_t a, size_t b) {
    const Op &x = op_at(w.staged[a].op);
    const Op &y = op_at(w.staged[b].op);
    const bool xu = x.kind == OpKind::kUpsert;
    const bool yu = y.kind == OpKind::kUpsert;
    if (xu != yu) {
      return xu;  // upserts before erases
    }
    const int rx = w.reg[w.staged[a].op]->resource->rank();
    const int ry = w.reg[w.staged[b].op]->resource->rank();
    if (rx != ry) {
      return xu ? rx < ry : rx > ry;
    }
    return a < b;
  });

  // Exactly what the resources declared (their Reserve() footprints): the
  // retirer's storage, and room in the RCU retire queue for what Finish()
  // hands over after commit, so neither publication nor the handoff
  // allocates.
  Retirer retirer;
  retirer.retire_.reserve(footprint.retires);
  retirer.after_.reserve(footprint.callbacks);
  retirer.removals_.reserve(footprint.removals);
  domain_.ReserveRetirements(footprint.retires);
  // The removal cascade's skeleton, from the declared removals: one stage
  // per rank, highest first, sized exactly.
  std::vector<int> stage_ranks;
  Cascade cascade{0, {}, 0};
  if (footprint.removals != 0) {
    for (size_t i = 0; i < total; i++) {
      if (w.removals_by_op[i] != 0) {
        stage_ranks.push_back(w.reg[i]->resource->rank());
      }
    }
    std::sort(stage_ranks.begin(), stage_ranks.end(), std::greater<int>());
    stage_ranks.erase(std::unique(stage_ranks.begin(), stage_ranks.end()),
                      stage_ranks.end());
    cascade.stages.resize(stage_ranks.size());
    for (size_t s_i = 0; s_i < stage_ranks.size(); s_i++) {
      size_t steps = 0;
      for (size_t i = 0; i < total; i++) {
        if (w.reg[i]->resource->rank() == stage_ranks[s_i]) {
          steps += w.removals_by_op[i];
        }
      }
      cascade.stages[s_i].reserve(steps);
    }
    // scale: at most kMaxPendingCascades (4096) cascades; reserving one more
    // per Apply reallocates at most once per pending cascade (DP-9).
    cascades_.reserve(cascades_.size() + 1);
  }

  // Ledger entries for new references, so publishing only updates counts.
  for (const Delta &d : w.deltas) {
    if (d.change > 0 && !d.target->incoming.contains(d.key)) {
      d.target->incoming.try_emplace(LedgerKey(d.key, ledger_growth_), 0);
    }
  }

  // The result a commit returns, built now: once publication starts nothing
  // may fail, and a std::bad_alloc after the commit would report an applied
  // transaction as failed.
  Result applied;
  applied.outcome = Outcome::kApplied;
  applied.ops.assign(n, OpResult{OpStatus::kApplied, {}});
  // What the resources returned travels with the result. Moved here, before
  // publication, so nothing allocates once it starts.
  for (size_t i = 0; i < n; i++) {
    applied.ops[i].observed = std::move(w.observed[i]);
  }
  // scale: one entry per retired key, which the replaced Versions bound.
  applied.retired.reserve(w.retire.size());
  for (size_t k = 0; k < w.retire.size(); k++) {
    applied.retired.push_back(RetiredKey{w.retire[k].resource, w.retire[k].key,
                                         std::move(w.observed[n + k])});
  }
  applied.may_retire = may_retire;

  // -- publish: from here on nothing may fail, and nothing allocates --------
  if (internal::g_publish_window_hook != nullptr) {
    internal::g_publish_window_hook(true);
  }
  retirer.enforce_ = true;
  for (size_t i : w.order) {
    Registration *owner = w.reg[w.staged[i].op];
    retirer.rank_ = owner->resource->rank();
    retirer.owner_ = owner->resource;
    retirer.owner_name_ = owner->resource->name().c_str();
    retirer.outstanding_ = &owner->outstanding;
    w.staged[i].work->Publish(retirer);
  }
  retirer.enforce_ = false;
  abort.Dismiss();
  for (const Delta &d : w.deltas) {
    auto it = d.target->incoming.find(d.key);
    if (it == d.target->incoming.end()) {
      continue;  // change <= 0 for a key with no references: nothing to record
    }
    const int64_t after = static_cast<int64_t>(it->second) + d.change;
    if (after <= 0) {
      d.target->incoming.erase(it);
    } else {
      it->second = static_cast<size_t>(after);
    }
  }
  for (Retirer::Removal &removal : retirer.removals_) {
    // Every removal was declared by its operation, whose rank has a stage
    // sized for it (Retirer enforced the count).
    size_t s_i = 0;
    while (stage_ranks[s_i] != removal.rank) {
      s_i++;
    }
    cascade.stages[s_i].push_back(Step{removal.owner, std::move(removal.step)});
    RegistrationOf(removal.owner).pending_removals++;
    deferred_objects_++;
  }
  retirer.removals_.clear();
  generation_++;

  // -- committed: resources' own cleanup and asynchronous reclamation --------
  for (Registration *r : w.touched) {
    r->touched = false;
    r->resource->EndTransaction();
  }
  w.touched.clear();
  std::erase_if(cascade.stages, [](const auto &stage) { return stage.empty(); });
  if (!retirer.empty() || !cascade.stages.empty()) {
    const rcu::GracePeriod token = domain_.StartGracePeriod();
    if (!cascade.stages.empty()) {
      cascade.token = token;
      cascades_.push_back(std::move(cascade));
      pending_cascades_.store(cascades_.size(), std::memory_order_relaxed);
    }
    retirer.Finish(domain_, token);  // into reserved room: no allocation
  }
  if (internal::g_publish_window_hook != nullptr) {
    internal::g_publish_window_hook(false);
  }
  domain_.ReclaimReady();

  applied.generation = generation_;
  return applied;
}

TransactionEngine::Result TransactionEngine::ApplyBatched(
    std::span<const Op> ops, Consistency consistency) {
  // An empty request is trivially applied: the caller asked for nothing to be
  // in effect, and nothing is.
  if (ops.empty()) {
    Result result;
    result.outcome = Outcome::kApplied;
    result.generation = generation_;
    return result;
  }
  // One result per request operation, every batch's at its place in `ops`:
  // what an applied batch's operations returned (D-210) is kept.
  Result all;
  all.ops.resize(ops.size());  // scale: one result per request operation
  size_t offset = 0;
  // The fitted batch size carries over: a clear of N keys that fits B per
  // batch is found once (log2(N/B) refusals), not again after every batch.
  size_t take = ops.size();
  while (offset < ops.size()) {
    take = std::min(take, ops.size() - offset);
    auto backoff = std::chrono::microseconds(200);
    for (int retry = 0;; retry++) {
      Result result =
          Apply(ops.subspan(offset, take), std::nullopt, consistency);
      if (result.outcome == Outcome::kApplied) {
        std::move(result.ops.begin(), result.ops.end(),
                  all.ops.begin() + static_cast<std::ptrdiff_t>(offset));
        all.outcome = Outcome::kApplied;
        all.generation = result.generation;
        all.may_retire = result.may_retire;
        offset += take;
        take = FitBatch(result, take);
        break;
      }
      // Busy: reclamation is behind the readers and nothing in this batch was
      // attempted, so the same batch may be retried - and it must be the same
      // batch, because the batches before it are applied and an erase of an
      // already-erased key is refused ("not found"), not ignored. That is why
      // the retry lives here rather than in a caller looping over the whole
      // request.
      if (result.outcome == Outcome::kBusy && retry < 5) {
        std::this_thread::sleep_for(backoff);
        backoff *= 2;
        continue;
      }
      // Over budget: halve and try again. The budget is the engine's own
      // (retire_high_water()/2) and what an operation retires depends on its
      // cascade, not on its count, so a batch cannot be sized from the
      // request - it is found by asking.
      if (result.outcome == Outcome::kRejected && result.over_budget &&
          take > 1) {
        take = FitBatch(result, take);
        continue;
      }
      // A real failure, or a single operation that cannot fit a batch alone:
      // report it, naming its resource. The batches before it stay applied
      // with their results; this batch's and the rest are not applied.
      for (size_t i = 0; i < result.ops.size(); i++) {
        if (result.ops[i].status == OpStatus::kFailed) {
          result.ops[i].resource = ops[offset + i].resource;
          break;
        }
      }
      std::move(result.ops.begin(), result.ops.end(),
                all.ops.begin() + static_cast<std::ptrdiff_t>(offset));
      result.ops = std::move(all.ops);
      return result;
    }
  }
  return all;
}

size_t TransactionEngine::FitBatch(const Result &result, size_t take) const {
  if (result.over_budget) {
    return std::max<size_t>(1, take / 2);
  }
  if (result.outcome == Outcome::kApplied && result.may_retire * 2 <= retire_budget()) {
    return std::max(take, std::min(take * 2, std::max<size_t>(1, retire_budget())));
  }
  return take;
}

}  // namespace dataplane
}  // namespace bess
