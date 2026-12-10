// SPDX-License-Identifier: BSD-3-Clause

#ifndef BESS_DATAPLANE_TRANSACTION_ENGINE_H_
#define BESS_DATAPLANE_TRANSACTION_ENGINE_H_

#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <expected>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

#include "dataplane/resource.h"
#include "dataplane/resource_registry.h"
#include "rcu/rcu_domain.h"
#include "utils/dpdk_memory.h"

namespace bess {
namespace dataplane {

// Applies transactions over registered resources (G1.2b). Decision D-021
// (docs/decisions.md); prior art D-020.
//
// Apply(ops) is all-or-nothing and never visible in part to a failed
// transaction:
//
//   1. check expected_generation (optimistic concurrency);
//   2. reserve: every operation, in ascending resource rank (referents
//      first; request order within a rank), does all its fallible work
//      (Resource::Reserve), so the order a request lists its operations in
//      does not change what it means; then every reference the transaction
//      leaves is
//      checked -- a value may only name a key that exists afterwards, and a
//      key may only be erased if nothing references it afterwards; then each
//      resource the transaction touched prepares once (Resource::Prepare: a
//      resource that rebuilds builds here, once for all its operations). Any
//      failure aborts every reservation: nothing was published.
//   3. publish (infallible): upserts in ascending resource rank (referents
//      first), then erases in descending rank (referrers first), so a packet
//      never resolves a reference to a missing key;
//   4. one grace period for the whole transaction retires what it replaced;
//   5. erased keys that may still be referenced by an in-flight reader stay
//      readable and leave in a removal cascade: the highest-rank resource's
//      erased keys are emptied one grace period after the publish, each lower
//      rank one grace period after the rank above. A reader that saw a
//      referrer just before it went away is done before its referent goes.
//      ReclaimRetired() (also run at the start of every Apply) advances it.
//
// Transactions are strictly serializable: one at a time, in arrival order
// (the engine is the single writer of every registered resource).
//
// Visibility to packets is requested per transaction (Consistency, M8, D-050)
// and is never silently downgraded:
//
//   kReferential (default): packets may see the operations of a successful
//     transaction take effect one by one, in the order above, and nothing of
//     a failed one. A packet that can name a key finds it.
//   kScopeSnapshot: only for transactions whose every operation is on a
//     resource that provides it (Resource::ProvidedConsistency, ScopeResource).
//     Each scope switches from its whole old version to its whole new one in
//     a single store. Any other operation makes the engine answer
//     Outcome::kUnsupported before reserving anything.
//
// A scope replacement (ScopeReplacement, D-213) is part of a transaction: the
// entries its new Version names, the scope's switch, and the erases of the
// old Version's entries that nothing references afterwards are reserved,
// checked and published with the transaction's other operations, so the
// whole transaction is still all or nothing.
namespace internal {
// Test-only: called with true as the publication phase starts and false as it
// ends (a test counts allocations in between; none are allowed). Null in
// production.
extern void (*g_publish_window_hook)(bool entering);
}  // namespace internal

class TransactionEngine {
 public:
  enum class OpStatus : uint8_t {
    kApplied,
    kFailed,        // this operation caused the rejection
    kNotApplied,    // the transaction was rejected for another operation
  };

  struct OpResult {
    OpStatus status = OpStatus::kNotApplied;
    std::string error;  // for kFailed
    // The resource the operation named, when the engine knows it: set on a
    // result ApplyBatched() returns, so a caller reporting a failure does not
    // have to map an index back to its own request.
    std::string resource;
    // What the operation returned (Resource::StagedOp::observed). Set only
    // when the operation was applied.
    std::string observed;
  };

  // A key a scope replacement erased because the old Version named it and
  // nothing references it after the transaction (D-213). Its id stays
  // retiring for a grace period, like any erased key.
  struct RetiredKey {
    std::string resource;
    ResourceKey key;
    std::string observed;  // what its erase returned (D-210)
  };

  // A scope replacement among the operations given to Apply() (D-213):
  // ops[first, first + objects) enumerate the replacement's object operations
  // (including explicit erases); ops[first + objects] is the scope -- an
  // upsert of the new Version, or its erase. Replacements follow each other
  // in `ops`, after the plain operations.
  //
  //  - The scope's resource must provide kScopeSnapshot whatever the
  //    transaction's consistency (else kUnsupported): it switches in one
  //    store.
  //  - An object is not held to the transaction's consistency: nothing can
  //    name it before the switch. That is checked, not assumed: an object
  //    upsert of a key something already references is refused, since
  //    changing it in place would be visible before the switch. (Change a
  //    shared entry with a plain operation.)
  //  - Each key the old Version references that nothing references after
  //    the transaction, that the transaction does not name, and that its
  //    resource holds itself (a key held by a D-187 key holder, a bound next
  //    hop, is the holder's) is erased in the same transaction and listed in
  //    Result::retired. Only direct references are candidates; reserve those
  //    references for objects the scope owns. A zero ledger count alone
  //    cannot distinguish an owned dependency from a shared or independently
  //    managed entry. Explicitly list erases for owned indirect dependencies
  //    not enumerated by the old Version; the ledger still guards each erase.
  //    A refusal of an automatic erase is reported on the scope.
  struct ScopeReplacement {
    size_t first = 0;
    size_t objects = 0;
  };

  enum class Outcome : uint8_t {
    kApplied,
    kRejected,  // an operation failed; results say which and why; nothing
                // was applied
    kConflict,  // expected_generation did not match; nothing was attempted
    kBusy,      // reclamation is behind (readers slow to quiesce), or an
                // operation waits for a grace period (Reservation::busy);
                // nothing was attempted -- retry later
    kUnsupported,  // the requested consistency cannot be provided by an
                   // operation's resource (ops say which); nothing was
                   // attempted and the request will not succeed as it stands
  };

  struct Result {
    Outcome outcome = Outcome::kRejected;
    uint64_t generation = 0;      // after the transaction
    std::vector<OpResult> ops;    // one per operation, in request order
    // When applied: the keys scope replacements erased (ScopeReplacement),
    // referrers first.
    std::vector<RetiredKey> retired;
    // The retire-budget refusal specifically: the transaction is well-formed
    // but would retire more objects than one batch allows, so it must be
    // split rather than fixed (a scope replacement cannot be split: it is
    // refused). ApplyBatched() reads it; a caller of Apply() finds the same
    // fact in the failed operation's error text.
    bool over_budget = false;
    // What the transaction may retire: all of it when applied, what was
    // reserved before the refusal when over budget. FitBatch() reads it.
    size_t may_retire = 0;
  };

  // `ledger_growth`: admits the reference ledger (every resource's incoming
  // reference counts: control-plane state that grows with the keys values
  // reference, D-206 class C) as it grows, and takes it back as it shrinks;
  // it must outlive the engine. Null: unadmitted (tests, library users).
  explicit TransactionEngine(rcu::RcuDomain &domain,
                             utils::MemoryGrowth *ledger_growth = nullptr)
      : domain_(domain), ledger_growth_(ledger_growth) {}

  // The public face given to modules and libraries (resource_registry.h).
  ResourceRegistry &registry() noexcept { return registry_; }

  TransactionEngine(const TransactionEngine &) = delete;
  TransactionEngine &operator=(const TransactionEngine &) = delete;

  // Registers `resource` (not owned; it must outlive its registration).
  // Refused: a taken name, a self-dependency, or a populated resource that
  // may reference others (its existing references would be missing from the
  // ledger).
  //
  // A declared reference to a resource that is not registered yet is kept
  // unresolved and bound when that resource registers: modules are created in
  // an order the graph does not control (the desired-state planner creates
  // them by name), so a referrer may legitimately appear before its referent.
  // Until the reference is bound, a transaction value that names it is
  // refused ("undeclared reference"), so no key can hold an outgoing
  // reference the ledger does not know about. Ranks are derived from the
  // bound graph before each Apply.
  std::expected<void, std::string> Register(Resource *resource);

  // Refused while: another registered resource declares this one as a
  // reference; it has live keys and may reference others (erase them in a
  // transaction first -- their outgoing references are in the ledger; a
  // resource that references nothing may go with its keys, D-022); keys of
  // it are referenced; or its
  // removal cascade still holds steps for it (they capture its tables, which
  // the module must not destroy before). It advances the cascade first, so
  // with no reader online -- workers paused or stopped, as at module
  // teardown -- that last condition clears in the same call.
  std::expected<void, std::string> Unregister(const std::string &name);
  // Several resources at once. Resources that reference only each other
  // (routes and the next hops they name) may leave together with their
  // keys: their references are all inside the group. D-023.
  std::expected<void, std::string> Unregister(
      std::span<const std::string> names);

  // Teardown release: a module being destroyed hands its resources back while
  // the module graph is being disconnected around it, so the order modules
  // are destroyed in (the planner's, by name) must not decide whether
  // teardown works. Same as Unregister() except two checks that only make
  // sense while the resource stays in a live graph:
  //
  //  - a declaration naming a released resource is left declared but unbound
  //    (so a replacement module with the same name binds it again, and until
  //    then a value naming it is refused as undeclared);
  //  - a resource may leave with live keys, and with its keys still named by
  //    other resources' live keys: those references become dangling and are
  //    logged. Nothing may resolve through the released table any more (the
  //    graph edges that reached it are gone), and the ledger no longer counts
  //    its keys.
  //
  // What still blocks: pending removal steps and retired objects not yet
  // destroyed (they capture the resource's tables), as for Unregister().
  // Missing names are ignored: releasing is idempotent.
  std::expected<void, std::string> ReleaseForTeardown(
      std::span<const std::string> names);

  // What a kBusy outcome of this Apply() is to its caller: passed on as the
  // answer, or retried by the caller itself (then it is not an answer).
  enum class OnBusy : uint8_t { kAnswer, kRetry };

  // `consistency` is a request, not a hint: if any operation's resource
  // cannot provide it the answer is Outcome::kUnsupported (the failed
  // operation carries the reason), never a weaker transaction.
  Result Apply(std::span<const Op> ops,
               std::optional<uint64_t> expected_generation = std::nullopt,
               Consistency consistency = Consistency::kReferential,
               OnBusy on_busy = OnBusy::kAnswer);
  // Apply() with scope replacements among `ops` (ScopeReplacement): one
  // transaction, all or nothing. `consistency` applies to the plain
  // operations; each scope switches in one store either way.
  Result Apply(std::span<const Op> ops,
               std::span<const ScopeReplacement> replacements,
               std::optional<uint64_t> expected_generation = std::nullopt,
               Consistency consistency = Consistency::kReferential,
               OnBusy on_busy = OnBusy::kAnswer);

  // Apply() with the defaults (no expected generation, referential, kBusy
  // answered), refused unless every operation's resource is one of `owned`
  // (ResourceRegistry::ApplyOwned, D-200). The ownership check runs under the
  // engine's mutex with the rest of the structure checks, so a resource cannot
  // change hands between the check and the apply.
  Result ApplyOwned(std::span<const Resource *const> owned,
                    std::span<const Op> ops);

  // Apply() with the operations split into transactions that each respect the
  // engine's retire budget. A caller whose op list is proportional to a
  // resource's contents - a clear of a map with many keys - cannot size a
  // transaction itself: what one retires depends on the operations' cascades,
  // not on their count, and the budget is not the caller's to know. So this
  // splits adaptively (apply what fits; on the budget refusal halve and try
  // again, FitBatch) and applies the batches in request order, keeping the
  // fitted size from one batch to the next.
  //
  // Convergence, not atomicity: the batches that applied stay applied, and the
  // caller's next Apply finishes the rest, the desired state being unchanged.
  // The answer has one result per operation of `ops`, in its order: the
  // applied batches' results (what their operations returned included), then on
  // a failure the failing batch's and kNotApplied for the rest, the outcome
  // being the failing batch's. The failed operation carries its resource name.
  Result ApplyBatched(std::span<const Op> ops,
                      Consistency consistency = Consistency::kReferential);
  // The next batch size after `result` of a batch of `take` operations, for
  // ApplyBatched and a caller that batches itself (one that must not wait
  // inside the engine): halved on the retire-budget refusal, doubled (to at
  // most retire_budget() operations) after a batch that retired at most half
  // the budget, else kept.
  size_t FitBatch(const Result &result, size_t take) const;
  // What one transaction may retire (half the RCU retire high water).
  size_t retire_budget() const { return domain_.retire_high_water() / 2; }

  // How many Apply() calls ended in each Outcome, indexed by the enum's value
  // (operational metrics, M25). kBusy counts answers only: a kBusy under
  // OnBusy::kRetry counts in busy_retried() instead, so a request its caller
  // waited out counts once, as what it finally was. Both only grow.
  static constexpr size_t kOutcomes = 8;
  using OutcomeCounts = std::array<uint64_t, kOutcomes>;
  OutcomeCounts outcome_counts() const;
  uint64_t busy_retried() const { return busy_retried_.load(std::memory_order_relaxed); }
  // Removal cascades still pending, sampled without the engine lock.
  size_t pending_cascades() const {
    return pending_cascades_.load(std::memory_order_relaxed);
  }

  // Advances ready removal stages and destroys ready RCU objects without
  // waiting for a grace period. Returns how many cascades are still pending.
  // Control thread only; in the daemon the caller holds the control lock.
  size_t ReclaimRetired();

  // Advances on every applied transaction and on AdvanceGeneration().
  uint64_t generation() const;
  // Records a change to resource state made outside a transaction (an action
  // that edits a resource; D-129), so that a writer that read the old state
  // fails its expected generation instead of undoing the change.
  void AdvanceGeneration();
  // The registered resource with this name, or null. The pointer is valid
  // while it stays registered (callers hold the control-plane lock).
  Resource *FindResource(std::string_view name) const;
  // FindResource() for `count` names under one acquisition of the engine's
  // lock: calls found(i, resource or null) for the name name_of(i), in
  // order. `found` runs under that lock and must not call the engine.
  template <typename NameOf, typename Found>
  void FindResources(size_t count, NameOf &&name_of, Found &&found) const {
    const auto lock = Lock();
    for (size_t i = 0; i < count; i++) {
      auto it = resources_.find(std::string_view(name_of(i)));
      found(i, it == resources_.end() ? nullptr : it->second->resource);
    }
  }
  // How many times the engine's lock has been taken (only grows): what a
  // test counts per transaction. Read without the lock.
  uint64_t lock_acquisitions() const {
    return lock_acquisitions_.load(std::memory_order_relaxed);
  }
  // Registered resource names, sorted.
  std::vector<std::string> ResourceNames() const;
  // References to `key` of `resource` held by other resources' values.
  size_t ReferenceCount(const std::string &resource,
                        const ResourceKey &key) const;

 private:
  // More pending removal cascades than this and Apply() answers kBusy.
  static constexpr size_t kMaxPendingCascades = 4096;

  // Takes the engine's lock and counts it (lock_acquisitions()).
  std::unique_lock<std::mutex> Lock() const {
    std::unique_lock<std::mutex> lock(mutex_);
    // Written only while holding the lock: a load and a store, no locked
    // instruction.
    lock_acquisitions_.store(lock_acquisitions_.load(std::memory_order_relaxed) + 1,
                             std::memory_order_relaxed);
    return lock;
  }
  Result Reject(size_t n_ops, size_t failed, std::string error) const;
  // The retriable answer with nothing attempted (Outcome::kBusy).
  Result Busy(size_t n_ops) const;
  // `owned`: null for Apply(); for ApplyOwned(), the resources its operations
  // may name.
  Result ApplyImpl(std::span<const Op> ops,
                   std::span<const ScopeReplacement> replacements,
                   std::optional<uint64_t> expected_generation,
                   Consistency consistency,
                   const std::span<const Resource *const> *owned);
  // ReferenceCount() with the lock already held.
  size_t ReferenceCountLocked(const std::string &resource,
                              const ResourceKey &key) const;
  // Counts `result` in the outcome metrics (see outcome_counts()).
  Result Counted(Result result, OnBusy on_busy);
  size_t ReclaimRetiredLocked();

  struct Registration;

  // Binds `reg`'s unresolved references to newly registered resources, and
  // derives every rank from the bound graph (a referrer ranks one above the
  // highest resource it may reference). Cheap and idempotent; called when a
  // registration changes the graph and before each Apply.
  void RebindDependenciesLocked(Registration &reg);
  void RecomputeRanksLocked();
  // Registration/teardown are rare; rebuild counts from the live values
  // rather than keep references to a removed registration or duplicate the
  // outgoing ledger on every transaction.
  void RebuildIncomingLocked();


  // Hash maps keyed by strings, looked up by string_view without a copy.
  struct StringHash {
    using is_transparent = void;
    size_t operator()(std::string_view s) const noexcept {
      return std::hash<std::string_view>{}(s);
    }
  };
  template <typename V>
  using StringMap =
      std::unordered_map<std::string, V, StringHash, std::equal_to<>>;

  // A referenced key (EncodeKey bytes): inline up to 15 bytes -- the ids
  // references name -- else in a block of its own, admitted through the
  // ledger hook like the nodes. A ledger node is then 40 bytes, a 48-byte
  // malloc chunk, against 64 with a std::string key, whose longer keys went
  // unadmitted (D-207). Looked up as a string_view.
  class LedgerKey {
   public:
    LedgerKey(std::string_view key, utils::MemoryGrowth *growth);
    LedgerKey(LedgerKey &&other) noexcept;
    LedgerKey(const LedgerKey &) = delete;
    LedgerKey &operator=(const LedgerKey &) = delete;
    LedgerKey &operator=(LedgerKey &&) = delete;
    ~LedgerKey();
    operator std::string_view() const noexcept;  // NOLINT(google-explicit-constructor)
    friend bool operator==(const LedgerKey &a, std::string_view b) noexcept {
      return std::string_view(a) == b;
    }
    friend bool operator==(const LedgerKey &a, const LedgerKey &b) noexcept {
      return std::string_view(a) == std::string_view(b);
    }

   private:
    static constexpr unsigned char kApart = 0xff;  // in bytes_[15]
    // Inline: the bytes, their count in bytes_[15]. Apart: the block's
    // address and a uint32_t size, kApart in bytes_[15].
    char bytes_[16];
    utils::MemoryGrowth *growth_;
  };

  // Everything the engine keeps about one registered resource.
  struct Registration {
    explicit Registration(utils::MemoryGrowth *ledger_growth)
        : incoming(Incoming::allocator_type(ledger_growth)) {}

    // References to its keys held by other resources' values: key -> count.
    // Glibc, its nodes, bucket array and longer keys (LedgerKey) admitted
    // exactly through the engine's ledger hook (D-206, class C).
    using Incoming = std::unordered_map<
        LedgerKey, size_t, StringHash, std::equal_to<>,
        utils::AdmittedGlibcAllocator<std::pair<const LedgerKey, size_t>>>;

    Resource *resource = nullptr;
    // Its declared references that are bound (the referent is registered).
    std::vector<std::pair<std::string, Registration *>> deps;
    // Declared references whose resource has not registered yet.
    std::vector<std::string> unresolved;
    // Its declared key holder (Resource::key_holder), once registered.
    Registration *key_holder = nullptr;
    Incoming incoming;
    // Retired objects of it handed to RCU and not yet destroyed.
    std::atomic<size_t> outstanding{0};
    size_t pending_removals = 0;  // cascade steps not yet run
    bool touched = false;         // during Apply: needs EndTransaction()
    uint32_t last_op = 0;         // during Apply: names a Prepare() refusal
  };
  static Registration &RegistrationOf(const Resource *resource) {
    return *static_cast<Registration *>(resource->registration_);
  }
  // The registration a reference from `from` names, if `from` declared it.
  static Registration *Resolve(const Registration &from,
                               std::string_view resource);
  // The registration a reference to `key` of `target` is counted on (D-187):
  // `target`, or its key holder for a key the holder holds -- null while the
  // holder is not registered.
  static Registration *Holder(Registration *target, const ResourceKey &key,
                              bool in_transaction) {
    const Resource &resource = *target->resource;
    return resource.key_holder_.empty() ||
                   !resource.HeldByKeyHolder(key, in_transaction)
               ? target
               : target->key_holder;
  }

  // One transaction's removals, stage by stage (ranks, highest first); the
  // next stage runs once `token` completes. `ran` steps of stages[next] have
  // run: a step refused memory is retried from there, its stage not replayed.
  struct Step {
    const Resource *owner;
    Retirer::Step fn;
  };
  struct Cascade {
    rcu::GracePeriod token;
    std::vector<std::vector<Step>> stages;
    size_t next = 0;
    size_t ran = 0;
  };

  // Per-transaction working storage, kept across transactions so its
  // capacity is reused (no allocation per Apply in the steady state).
  struct KeyRef {
    Registration *reg;
    std::string_view key;
    uint32_t op;
  };
  struct Delta {
    Registration *target;
    std::string_view key;
    int64_t change;
    uint32_t added_by;  // first operation adding a reference; kNone if none
  };
  static constexpr uint32_t kNone = ~uint32_t{0};
  struct Staged {
    size_t op;
    std::unique_ptr<StagedOp> work;
  };
  // What an operation is to a scope replacement (ScopeReplacement).
  enum class Role : uint8_t { kPlain, kObject, kScope };
  // A key the old Version of a replaced scope references: erased with the
  // transaction if nothing references it afterwards.
  struct Candidate {
    Registration *target;
    ResourceKey key;
    uint32_t scope;  // the scope operation that drops it
    int64_t retired_delta = 0;  // references dropped by automatic erases
  };
  struct Scratch {
    std::vector<Registration *> reg;  // by operation index, retirements last
    std::vector<KeyRef> keys;
    std::vector<Resource::Reservation> reservations;
    std::vector<Staged> staged;
    std::vector<std::string> observed;  // by operation index
    std::vector<uint32_t> removals_by_op;
    std::vector<Delta> deltas;
    std::vector<size_t> order;
    std::vector<uint32_t> reserve_order;  // operation indexes, by rank
    std::vector<Registration *> touched;
    // Scope replacements only (empty otherwise).
    std::vector<Role> role;
    std::vector<Candidate> candidates;
    std::vector<Op> retire;  // operation n + k erases retire[k]
    std::vector<uint32_t> retire_scope;  // and is reported on this operation
  };

  rcu::RcuDomain &domain_;
  utils::MemoryGrowth *ledger_growth_;  // Registration::incoming's hook
  mutable std::mutex mutex_;
  mutable std::atomic<uint64_t> lock_acquisitions_{0};
  StringMap<std::unique_ptr<Registration>> resources_;
  std::vector<Cascade> cascades_;
  // Published under mutex_ so a tick with no work need not take the lock.
  std::atomic<size_t> pending_cascades_{0};
  // Objects that pending removal cascades will still retire (one per step).
  size_t deferred_objects_ = 0;
  std::chrono::steady_clock::time_point next_removal_warning_ =
      std::chrono::steady_clock::time_point::min();
  uint64_t generation_ = 0;
  Scratch scratch_;
  // Ranks need deriving from the bound dependency graph (a registration
  // changed it, or a reference bound late).
  bool ranks_dirty_ = false;
  // The bound graph contains a cycle: no publication order exists, so Apply
  // refuses every transaction until the graph changes (a registration bug).
  bool reference_cycle_ = false;
  ResourceRegistry registry_{*this};
  std::array<std::atomic<uint64_t>, kOutcomes> outcome_counts_{};
  std::atomic<uint64_t> busy_retried_{0};
};

}  // namespace dataplane
}  // namespace bess

#endif  // BESS_DATAPLANE_TRANSACTION_ENGINE_H_
