// SPDX-License-Identifier: BSD-3-Clause

#include "worker_handoff.h"

#include <algorithm>
#include <cstdint>
#include <span>
#include <string>

#include "task.h"
#include "traffic_class.h"
#include "utils/format.h"

const Commands WorkerHandoff::cmds = {};
const ResourceTables WorkerHandoff::resource_tables = {};

CommandResponse WorkerHandoff::Init(const bess::pb::WorkerHandoffArg &arg) {
  if (arg.attribute().empty()) {
    return CommandFailure(EINVAL, "attribute is required");
  }
  if (arg.workers() < 1 || arg.workers() > Worker::kMaxWorkers) {
    return CommandFailure(EINVAL, "workers must be in [1, %d]",
                          Worker::kMaxWorkers);
  }
  bess::dataplane::HandoffConfig config;
  if (arg.capacity() != 0) {
    config.capacity = arg.capacity();
  }
  const size_t one = Channel::Bytes(config);
  if (one == 0) {
    return CommandFailure(EINVAL, "capacity must be in [1, %zu]",
                          Channel::kMaxCapacity);
  }
  attr_ = AddMetadataAttr(arg.attribute(), 1,
                          bess::metadata::Attribute::AccessMode::kRead);
  if (attr_ < 0) {
    return CommandFailure(-attr_, "add_metadata_attr() failed");
  }
  workers_ = arg.workers();
  // Admit first, allocate second (D-198): a refusal leaves nothing built.
  channels_lease_ =
      init_context().memory().Lease("channels", one * workers_, one * workers_);
  channels_.reserve(workers_);
  for (size_t i = 0; i < workers_; i++) {
    auto channel = Channel::Create(config);
    if (!channel) {
      return CommandFailure(ENOMEM, "%s",
                            bess::dataplane::ToString(channel.error()));
    }
    channels_.push_back(std::move(*channel));
    if (RegisterTask(reinterpret_cast<void *>(static_cast<uintptr_t>(i))) ==
        INVALID_TASK_ID) {
      return CommandFailure(ENOMEM, "task creation failed");
    }
  }
  observations_ = init_context().metrics().Register(
      [this](bess::stats::MetricWriter &writer) {
        for (size_t w = 0; w < Worker::kMaxWorkers; w++) {
          const Counts &c = counts_[w];
          const uint64_t handed_off =
              c.handed_off.load(std::memory_order_relaxed);
          const uint64_t handoffs = c.handoffs.load(std::memory_order_relaxed);
          const uint64_t refused = c.refused.load(std::memory_order_relaxed);
          const uint64_t unowned = c.unowned.load(std::memory_order_relaxed);
          // Every channel's worker, so a zero is reported rather than absent;
          // any other worker once it has counted something.
          if (w >= workers_ &&
              (handed_off | handoffs | refused | unowned) == 0) {
            continue;
          }
          const bess::dataplane::WorkerId worker(static_cast<uint32_t>(w));
          WriteObservation(writer, "handed_off_packets", handed_off, worker);
          WriteObservation(writer, "handoffs", handoffs, worker);
          WriteObservation(writer, "refused_packets", refused, worker);
          WriteObservation(writer, "unowned_packets", unowned, worker);
        }
      });
  return CommandSuccess();
}

void WorkerHandoff::DeInit() {
  observations_.Reset();
  channels_
      .clear();  // frees what is still queued (HandoffChannel's destructor)
  channels_lease_.reset();
}

void WorkerHandoff::ProcessBatch(Context *ctx, bess::PacketBatch *batch) {
  const size_t self = ctx->wid.value();
  const int cnt = batch->cnt();
  const auto offset = attr_offset(attr_);
  uint8_t owner[bess::PacketBatch::kMaxBurst];
  int remote = 0;
  int unowned = 0;
  for (int i = 0; i < cnt; i++) {
    owner[i] = get_attr_with_offset<uint8_t>(offset, batch->packet(i));
    unowned += owner[i] >= workers_;
    remote += owner[i] != self && owner[i] < workers_;
  }
  Counts &mine = counts_[self];
  if (unowned != 0) [[unlikely]] {
    Add(mine.unowned, unowned);
  }
  if (remote == 0) [[likely]] {
    RunNextModule(ctx, batch);
    return;
  }

  // Counting sort of the remote packets by worker, keeping each worker's
  // packets in batch order; the local ones continue on gate 0 in order.
  uint16_t starts[Worker::kMaxWorkers + 1] = {};
  for (int i = 0; i < cnt; i++) {
    if (owner[i] != self && owner[i] < workers_) {
      starts[owner[i] + 1]++;
    }
  }
  for (size_t w = 0; w < workers_; w++) {
    starts[w + 1] += starts[w];
  }
  Channel::Item items[bess::PacketBatch::kMaxBurst];
  uint16_t next[Worker::kMaxWorkers];
  std::copy_n(starts, workers_, next);
  for (int i = 0; i < cnt; i++) {
    if (owner[i] == self || owner[i] >= workers_) {
      EmitPacket(ctx, batch->packet(i), 0);
    } else {
      items[next[owner[i]]++].packet = batch->handles()[i];
    }
  }
  uint64_t handoffs = 0;
  uint64_t refused = 0;
  for (size_t w = 0; w < workers_; w++) {
    const size_t n = starts[w + 1] - starts[w];
    if (n == 0) {
      continue;
    }
    handoffs++;
    const std::span<Channel::Item> burst(items + starts[w], n);
    const bess::dataplane::PuntResult result =
        channels_[w]->TryPuntBurst(burst);
    for (size_t k = result.accepted; k < n; k++) {
      bess::PacketFree(burst[k].packet);
    }
    refused += n - result.accepted;
  }
  Add(mine.handed_off, static_cast<uint64_t>(remote) - refused);
  Add(mine.handoffs, handoffs);
  if (refused != 0) [[unlikely]] {
    Add(mine.refused, refused);
  }
}

struct task_result WorkerHandoff::RunTask(Context *ctx,
                                          bess::PacketBatch *batch, void *arg) {
  const size_t channel = reinterpret_cast<uintptr_t>(arg);
  Channel::Item items[bess::PacketBatch::kMaxBurst];
  const size_t n = channels_[channel]->Dequeue(std::span<Channel::Item>(items));
  if (n == 0) {
    return {.block = true, .packets = 0, .bits = 0};
  }
  constexpr uint64_t kPacketOverhead = 24;
  uint64_t bytes = 0;
  for (size_t i = 0; i < n; i++) {
    batch->handles()[i] = items[i].packet;
    bytes += batch->packet(i).total_len();
  }
  batch->set_cnt(static_cast<int>(n));
  RunNextModule(ctx, batch);
  return {.block = false,
          .packets = static_cast<uint32_t>(n),
          .bits = (bytes + n * kPacketOverhead) * 8};
}

CheckConstraintResult WorkerHandoff::CheckModuleConstraints() const {
  const CheckConstraintResult result = Module::CheckModuleConstraints();
  for (const Task *task : tasks()) {
    const size_t channel = reinterpret_cast<uintptr_t>(task->arg());
    const bess::LeafTrafficClass *tc = task->GetTC();
    const auto worker = tc != nullptr ? tc->OwnerWorker() : std::nullopt;
    if (!worker || worker->value() != channel) {
      LOG(ERROR) << name() << ": task " << channel << " drains worker "
                 << channel
                 << "'s channel and must run on that worker; it runs on "
                 << (worker ? std::to_string(worker->value())
                            : std::string("no worker"));
      return CHECK_FATAL_ERROR;
    }
  }
  return result;
}

std::string WorkerHandoff::GetDesc() const {
  size_t queued = 0;
  for (const Channel::Ptr &channel : channels_) {
    queued += channel->stats().occupancy;
  }
  return bess::utils::Format("%zu workers, %zu queued", workers_, queued);
}

ADD_MODULE(WorkerHandoff, "worker_handoff",
           "sends each packet on from the worker a metadata attribute names")
