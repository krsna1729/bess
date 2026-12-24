// Copyright (c) 2014-2016, The Regents of the University of California.
// Copyright (c) 2016-2017, Nefeli Networks, Inc.
// SPDX-License-Identifier: BSD-3-Clause

#ifndef BESS_MODULES_QUEUE_H_
#define BESS_MODULES_QUEUE_H_

#include <rte_ring.h>

#include <atomic>
#include <expected>
#include <memory>
#include <string>

#include "framework/memory_scope.h"
#include "framework/singleton_resource.h"
#include "module.h"
#include "pb/module_msg.pb.h"
#include "stats/counter_set.h"
#include "stats/event_throttle.h"
#include "stats/metric_registry.h"

class Queue : public Module {
 public:
  static const Commands cmds;
  static const ResourceTables resource_tables;
  // Upstream workers enqueue into one multi-producer ring the task drains.
  static constexpr ModuleCapabilities kCapabilities{ModuleCapabilities::State::kShared,
                                                    ModuleCapabilities::FlowAffinity::kNone};

  Queue()
      : Module(),
        queue_(),
        prefetch_(),
        backpressure_(),
        burst_(),
        held_(false),
        enqueue_fn_(&rte_ring_mp_enqueue_burst),
        size_(),
        high_water_(),
        low_water_(),
        stats_() {
    is_task_ = true;
    propagate_workers_ = false;
    max_allowed_workers_ = Worker::kMaxWorkers;
  }

  CommandResponse Init(const bess::pb::QueueArg &arg);

  void DeInit() override;

  int OnEvent(bess::Event event) override;

  struct task_result RunTask(Context *ctx, bess::PacketBatch *batch,
                             void *arg) override;
  void ProcessBatch(Context *ctx, bess::PacketBatch *batch) override;

  std::string GetDesc() const override;

  CommandResponse CommandGetStatus(
      const bess::pb::QueueCommandGetStatusArg &arg);

  CheckConstraintResult CheckModuleConstraints() const override;

 private:
  const double kHighWaterRatio = 0.90;
  const double kLowWaterRatio = 0.15;

  // Frees a ring's queued packets, then the ring.
  struct RingFree {
    void operator()(struct rte_ring *ring) const;
  };
  using RingPtr = std::unique_ptr<struct rte_ring, RingFree>;

  // "<name>/settings" (D-129), staged: the new ring (null: same size)
  // allocated in stage, after its bytes were admitted (`lease`, D-198),
  // swapped in at apply. The lease is declared first so it is released after
  // the ring it admits is freed.
  struct Staged {
    bess::framework::MemoryLease lease;
    RingPtr ring;
    uint64_t size = 0;
    int burst = 0;
    bool prefetch = false;
    bool backpressure = false;
  };

  // An empty ring of `slots` slots, or the errno why not.
  static std::expected<RingPtr, int> AllocRing(uint64_t slots);
  // Moves `from`'s packets to `to`, freeing those that do not fit.
  static void MigrateRing(struct rte_ring *from, struct rte_ring *to);
  // set_size's validation of a size.
  static std::expected<void, std::string> ValidSize(uint64_t size);

  std::expected<Staged, std::string> StageSettings(
      const bess::pb::QueueSettings &value) const;
  void ApplySettings(Staged &staged);
  bess::pb::QueueSettings ReadSettings() const;

  int Resize(int slots);

  // Readjusts the water level according to `size_`.
  void AdjustWaterLevels();

  CommandResponse SetSize(uint64_t size);

  struct rte_ring *queue_;
  // The admission of queue_'s bytes ("ring", D-198), released after the ring
  // is freed.
  bess::framework::MemoryLease ring_lease_;
  bool prefetch_;

  // Whether backpressure should be applied or not
  bool backpressure_;

  // Set by THREAD_SAFE commands while workers read it.

  std::atomic<int> burst_;
  // "<name>/hold" (QueueHold): live gate on the task. ProcessBatch keeps
  // enqueueing while true; RunTask returns without dequeuing.
  std::atomic<bool> held_;
  using EnqueueFn = unsigned int (*)(struct rte_ring *, void * const *,
                                     unsigned int, unsigned int *);
  EnqueueFn enqueue_fn_;


  // Queue capacity
  uint64_t size_;

  // High water occupancy
  uint64_t high_water_;

  // Low water occupancy
  uint64_t low_water_;

  // Single-consumer and overflow statistics. The consumer updates dequeued,
  // and any producer whose enqueue is short updates dropped; THREAD_SAFE
  // get_status reads them while workers run (relaxed atomics; plain counters
  // lose updates).
  struct {
    std::atomic<uint64_t> dequeued;
    std::atomic<uint64_t> dropped;
  } stats_;

  // Accepted handoffs by producing worker: one burst and its accepted
  // packets. Init admits the CounterSet through MemoryScope before creating
  // it (D-198); each worker gets its own cache lines, and enqueued_packets is
  // its total, so producers never share an atomic line. stats_ holds the
  // single-consumer and overflow counts.
  static constexpr size_t kHandoffBursts = 0;
  static constexpr size_t kHandoffPackets = 1;
  bess::framework::Sized<bess::stats::CounterSet> handoffs_;

  bess::stats::MetricSource observations_;

  bess::pb::QueueArg init_arg_;
  // Packets dropped because the ring was full (M25, D-089).
  bess::stats::EventThrottle full_;

  bess::framework::Singleton<bess::pb::QueueSettings, Staged> settings_;
  bess::framework::Singleton<bess::pb::QueueHold, bool> hold_resource_;
};

#endif  // BESS_MODULES_QUEUE_H_
