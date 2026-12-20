// SPDX-License-Identifier: BSD-3-Clause

// WorkerHandoff in process (D-221): which packets continue on the running
// worker, which wait in which worker's channel and in what order, what a full
// channel does, and the per-worker counts that report it. The packet's first
// byte names its worker (SetMetadata copies it into the attribute).

#include <gtest/gtest.h>

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "module_graph.h"
#include "pb/module_msg.pb.h"
#include "runtime/runtime_state.h"
#include "testing/module_harness.h"
#include "testing/packet_builder.h"

namespace {

using bess::testing::Bytes;
using bess::testing::ModuleHarness;

// A 64-byte frame whose first byte is `owner` and whose second is `tag`, so
// a test can tell the frames apart and check their order.
Bytes Frame(uint8_t owner, uint8_t tag) {
  Bytes b(64, 0);
  b[0] = owner;
  b[1] = tag;
  return b;
}

std::vector<uint8_t> Tags(const std::vector<Bytes> &frames) {
  std::vector<uint8_t> tags;
  for (const Bytes &f : frames) {
    tags.push_back(f[1]);
  }
  return tags;
}

// The "owner" attribute from each packet's first byte, into a WorkerHandoff.
struct Chain {
  Module *set = nullptr;
  Module *handoff = nullptr;
};

Chain Build(ModuleHarness &h, uint32_t workers, uint64_t capacity = 0) {
  bess::pb::SetMetadataArg set;
  auto *attr = set.add_attrs();
  attr->set_name("owner");
  attr->set_size(1);
  attr->set_offset(0);
  bess::pb::WorkerHandoffArg arg;
  arg.set_attribute("owner");
  arg.set_workers(workers);
  arg.set_capacity(capacity);
  Chain c{h.Create("SetMetadata", set, "set"),
          h.Create("WorkerHandoff", arg, "wh")};
  EXPECT_NE(nullptr, c.set);
  EXPECT_NE(nullptr, c.handoff);
  if (c.set != nullptr && c.handoff != nullptr) {
    EXPECT_EQ(0, ModuleGraph::ConnectModules(c.set, 0, c.handoff, 0, true));
  }
  return c;
}

// The module's observation `name` for producing worker `worker`.
std::optional<double> Observation(std::string_view name,
                                  std::string_view worker) {
  for (const auto &sample : bess::runtime::runtime().metrics().Collect()) {
    if (sample.name != "bess_module_observations_total") {
      continue;
    }
    bool module = false, observation = false, from = false;
    for (const auto &[key, value] : sample.labels) {
      module = module || (key == "module" && value == "wh");
      observation = observation || (key == "observation" && value == name);
      from = from || (key == "worker" && value == worker);
    }
    if (module && observation && from) {
      return sample.value;
    }
  }
  return std::nullopt;
}

// Every packet names the running worker: all continue at once, in order, and
// nothing is handed off (the counts say zero, not nothing).
TEST(WorkerHandoffTest, PacketsOfTheRunningWorkerContinueAtOnce) {
  ModuleHarness h;
  Chain c = Build(h, 2);
  ASSERT_NE(nullptr, c.handoff);
  h.SetWorker(bess::dataplane::WorkerId(1));
  auto out = h.RunPipeline(c.set, 0, {Frame(1, 10), Frame(1, 11), Frame(1, 12)},
                           c.handoff, {0});
  EXPECT_EQ((std::vector<uint8_t>{10, 11, 12}), Tags(out[0]));
  EXPECT_TRUE(h.RunTask(c.handoff, {0}, 0)[0].empty());
  EXPECT_TRUE(h.RunTask(c.handoff, {0}, 1)[0].empty());
  EXPECT_EQ(0.0, Observation("handoffs", "1").value_or(-1));
  EXPECT_EQ(0.0, Observation("handed_off_packets", "1").value_or(-1));
}

// A mixed batch on worker 0: its own packets continue in order, the others
// wait in worker 1's channel, in order, as one burst, and task 1 sends them.
TEST(WorkerHandoffTest, OtherWorkersPacketsWaitInTheirChannelInOrder) {
  ModuleHarness h;
  Chain c = Build(h, 2);
  ASSERT_NE(nullptr, c.handoff);
  h.SetWorker(bess::dataplane::WorkerId(0));
  auto out = h.RunPipeline(
      c.set, 0,
      {Frame(0, 1), Frame(1, 2), Frame(0, 3), Frame(1, 4), Frame(1, 5)},
      c.handoff, {0});
  EXPECT_EQ((std::vector<uint8_t>{1, 3}), Tags(out[0]));
  EXPECT_EQ("2 workers, 3 queued", c.handoff->GetDesc());
  EXPECT_TRUE(h.RunTask(c.handoff, {0}, 0)[0].empty())
      << "worker 0's channel holds nothing";
  h.SetWorker(bess::dataplane::WorkerId(1));
  EXPECT_EQ((std::vector<uint8_t>{2, 4, 5}),
            Tags(h.RunTask(c.handoff, {0}, 1)[0]));
  EXPECT_EQ(1.0, Observation("handoffs", "0").value_or(-1))
      << "one burst for one worker";
  EXPECT_EQ(3.0, Observation("handed_off_packets", "0").value_or(-1));
  EXPECT_EQ("2 workers, 0 queued", c.handoff->GetDesc());
}

// Three workers: one batch hands off once per worker it names.
TEST(WorkerHandoffTest, OneHandoffPerWorkerNamedInABatch) {
  ModuleHarness h;
  Chain c = Build(h, 3);
  ASSERT_NE(nullptr, c.handoff);
  h.SetWorker(bess::dataplane::WorkerId(0));
  auto out = h.RunPipeline(c.set, 0,
                           {Frame(2, 1), Frame(1, 2), Frame(2, 3), Frame(1, 4)},
                           c.handoff, {0});
  EXPECT_TRUE(out[0].empty());
  EXPECT_EQ((std::vector<uint8_t>{2, 4}),
            Tags(h.RunTask(c.handoff, {0}, 1)[0]));
  EXPECT_EQ((std::vector<uint8_t>{1, 3}),
            Tags(h.RunTask(c.handoff, {0}, 2)[0]));
  EXPECT_EQ(2.0, Observation("handoffs", "0").value_or(-1));
  EXPECT_EQ(4.0, Observation("handed_off_packets", "0").value_or(-1));
}

// A worker id past `workers` has no channel: the packet continues where it
// is, counted.
TEST(WorkerHandoffTest, AWorkerPastTheChannelsIsUnownedAndStays) {
  ModuleHarness h;
  Chain c = Build(h, 2);
  ASSERT_NE(nullptr, c.handoff);
  h.SetWorker(bess::dataplane::WorkerId(0));
  auto out =
      h.RunPipeline(c.set, 0, {Frame(7, 1), Frame(0, 2)}, c.handoff, {0});
  EXPECT_EQ((std::vector<uint8_t>{1, 2}), Tags(out[0]));
  EXPECT_EQ(1.0, Observation("unowned_packets", "0").value_or(-1));
  EXPECT_EQ(0.0, Observation("handoffs", "0").value_or(-1));
}

// A full channel takes what fits, in order, and the rest of the burst is
// dropped and counted.
TEST(WorkerHandoffTest, AFullChannelDropsTheRestOfTheBurst) {
  ModuleHarness h;
  Chain c = Build(h, 2, /*capacity=*/2);
  ASSERT_NE(nullptr, c.handoff);
  h.SetWorker(bess::dataplane::WorkerId(0));
  h.RunPipeline(c.set, 0, {Frame(1, 1), Frame(1, 2), Frame(1, 3)}, c.handoff,
                {0});
  EXPECT_EQ(2.0, Observation("handed_off_packets", "0").value_or(-1));
  EXPECT_EQ(1.0, Observation("refused_packets", "0").value_or(-1));
  h.SetWorker(bess::dataplane::WorkerId(1));
  EXPECT_EQ((std::vector<uint8_t>{1, 2}),
            Tags(h.RunTask(c.handoff, {0}, 1)[0]));
}

TEST(WorkerHandoffTest, InitRefusesWhatItCannotServe) {
  ModuleHarness h;
  bess::pb::WorkerHandoffArg arg;
  arg.set_workers(2);
  EXPECT_NE("", h.CreateError("WorkerHandoff", arg)) << "no attribute";
  arg.set_attribute("owner");
  arg.set_workers(0);
  EXPECT_NE("", h.CreateError("WorkerHandoff", arg)) << "no worker";
  arg.set_workers(65);
  EXPECT_NE("", h.CreateError("WorkerHandoff", arg)) << "past the worker ids";
}

}  // namespace
