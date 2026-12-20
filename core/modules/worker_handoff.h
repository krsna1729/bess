// SPDX-License-Identifier: BSD-3-Clause
#ifndef BESS_MODULES_WORKER_HANDOFF_H_
#define BESS_MODULES_WORKER_HANDOFF_H_

#include <atomic>
#include <cstdint>
#include <string>
#include <vector>

#include "dataplane/handoff.h"
#include "framework/memory_scope.h"
#include "module.h"
#include "pb/module_msg.pb.h"
#include "stats/metric_registry.h"
#include "worker.h"

// Sends each packet on from the worker a metadata attribute names (D-221):
// local packets continue at once, the others go in bursts into their worker's
// channel (D-054's HandoffChannel, many producers, one consumer) and that
// worker's task i sends them on. A batch whose packets are all local costs a
// one-byte read and a compare per packet; no atomic, no copy.
class WorkerHandoff final : public Module {
 public:
  static const gate_idx_t kNumIGates = 1;
  static const gate_idx_t kNumOGates = 1;
  static const Commands cmds;
  static const ResourceTables resource_tables;
  // The module keeps no state of its own; it moves packets to the worker that
  // owns their flow, so that downstream per-worker state sees each flow once.
  static constexpr ModuleCapabilities kCapabilities{
      ModuleCapabilities::State::kNone,
      ModuleCapabilities::FlowAffinity::kNone};

  WorkerHandoff() : Module() {
    is_task_ = true;
    max_allowed_workers_ = Worker::kMaxWorkers;
  }

  CommandResponse Init(const bess::pb::WorkerHandoffArg &arg);
  void DeInit() override;

  void ProcessBatch(Context *ctx, bess::PacketBatch *batch) override;
  struct task_result RunTask(Context *ctx, bess::PacketBatch *batch,
                             void *arg) override;

  // Task i runs on worker i: a channel no task of its worker drains would only
  // fill, and a task on another worker would break the affinity it exists for.
  CheckConstraintResult CheckModuleConstraints() const override;

  std::string GetDesc() const override;

 private:
  using Channel =
      bess::dataplane::HandoffChannel<bess::dataplane::NoContext,
                                      bess::dataplane::HandoffTopology::kMpSc>;

  // One producing worker's counts. Only that worker writes them (a relaxed
  // load and store, no read-modify-write), each on its own cache line, so
  // counting moves no line between cores.
  struct alignas(64) Counts {
    std::atomic<uint64_t> handed_off{0};
    std::atomic<uint64_t> handoffs{0};
    std::atomic<uint64_t> refused{0};
    std::atomic<uint64_t> unowned{0};
  };

  static void Add(std::atomic<uint64_t> &counter, uint64_t n) {
    counter.store(counter.load(std::memory_order_relaxed) + n,
                  std::memory_order_relaxed);
  }

  int attr_ = -1;
  size_t workers_ = 0;
  bess::framework::MemoryLease channels_lease_;
  std::vector<Channel::Ptr> channels_;
  Counts counts_[Worker::kMaxWorkers];
  bess::stats::MetricSource observations_;
};

#endif  // BESS_MODULES_WORKER_HANDOFF_H_
