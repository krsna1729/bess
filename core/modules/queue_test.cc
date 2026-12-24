// SPDX-License-Identifier: BSD-3-Clause

// Queue's "<name>/settings" singleton (D-129) in process: size, burst,
// prefetch and backpressure set through the resource's codec, read back, and
// the setters it supersedes refused as actions.

#include <gtest/gtest.h>
#include <rte_eal.h>

#include <cerrno>
#include <memory>
#include <random>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "dataplane/transaction_engine.h"
#include "framework/resource_bindings.h"
#include "framework/resource_codec.h"
#include "metadata.h"
#include "module_graph.h"
#include "pb/module_msg.pb.h"
#include "runtime/runtime_state.h"
#include "stats/counter_set.h"
#include "testing/module_harness.h"
#include "testing/packet_builder.h"
#include "utils/dpdk_memory.h"

namespace {

using bess::testing::Bytes;
using bess::testing::FlowSpec;
using bess::testing::ModuleHarness;

// True when "<resource>"'s codec says applying it requires paused workers.
bool RequiresPausedWorkers(const std::string &resource) {
  const bess::dataplane::Resource *r =
      bess::runtime::runtime().transactions().FindResource(resource);
  EXPECT_NE(nullptr, r) << resource;
  if (r == nullptr) {
    return false;
  }
  const bess::framework::ResourceCodec *codec =
      bess::framework::ResourceBindings::ProcessDefault().Find(*r);
  EXPECT_NE(nullptr, codec) << resource;
  return codec != nullptr && codec->requires_paused_workers();
}

std::vector<Bytes> Packets(int n) {
  std::mt19937 rng(1);
  std::vector<Bytes> out;
  for (int i = 0; i < n; i++) {
    out.push_back(bess::testing::TcpPacket(FlowSpec{}, rng));
  }
  return out;
}

bess::pb::QueueSettings Settings(uint64_t size, uint64_t burst) {
  bess::pb::QueueSettings s;
  s.set_size(size);
  s.set_burst(burst);
  return s;
}

bess::pb::QueueHold Hold(bool hold) {
  bess::pb::QueueHold h;
  h.set_hold(hold);
  return h;
}

uint64_t Status(ModuleHarness &h, Module *q, uint64_t *size) {
  CommandResponse r =
      h.Action(q, "get_status", bess::pb::QueueCommandGetStatusArg());
  EXPECT_EQ(0, r.error().code()) << r.error().errmsg();
  bess::pb::QueueCommandGetStatusResponse status;
  EXPECT_TRUE(r.data().UnpackTo(&status));
  *size = status.size();
  return status.count();
}

std::optional<double> Observation(
    std::string_view name,
    std::optional<bess::dataplane::WorkerId> worker = std::nullopt) {
  for (const auto &sample : bess::runtime::runtime().metrics().Collect()) {
    if (sample.name != "bess_module_observations_total") {
      continue;
    }
    bool module_matches = false;
    bool observation_matches = false;
    bool worker_matches = worker == std::nullopt;
    for (const auto &[key, value] : sample.labels) {
      module_matches = module_matches || (key == "module" && value == "q");
      observation_matches =
          observation_matches || (key == "observation" && value == name);
      if (key == "worker") {
        worker_matches = worker != std::nullopt &&
                         value == std::to_string(worker->value());
      }
    }
    if (module_matches && observation_matches && worker_matches) {
      EXPECT_EQ(bess::stats::MetricKind::kCounter, sample.kind);
      return sample.value;
    }
  }
  return std::nullopt;
}

// The burst bounds a release; a resize keeps the queued packets.
TEST(QueueSettingsTest, ResourceSetsBurstAndSize) {
  ModuleHarness h;
  Module *q = h.Create("Queue", bess::pb::QueueArg(), "q");
  ASSERT_NE(nullptr, q);
  h.Run(q, 0, Packets(5), {});

  ASSERT_EQ("", h.SetResource("q/settings", Settings(64, 2)));
  uint64_t size = 0;
  EXPECT_EQ(5u, Status(h, q, &size));
  EXPECT_EQ(64u, size);
  EXPECT_EQ(2u, h.RunTask(q, {0})[0].size());
  EXPECT_EQ(3u, Status(h, q, &size));
}

TEST(QueueSettingsTest, ReadBackMatches) {
  ModuleHarness h;
  ASSERT_NE(nullptr, h.Create("Queue", bess::pb::QueueArg(), "q"));
  bess::pb::QueueSettings s = Settings(256, 7);
  s.set_prefetch(true);
  s.set_backpressure(true);
  ASSERT_EQ("", h.SetResource("q/settings", s));
  EXPECT_EQ("", h.ReadBackDiffers("q/settings", {{nullptr, &s}}));
}

TEST(QueueSettingsTest, BadValuesRefused) {
  ModuleHarness h;
  ASSERT_NE(nullptr, h.Create("Queue", bess::pb::QueueArg(), "q"));
  EXPECT_NE("", h.SetResource("q/settings", Settings(0, 32)));
  EXPECT_NE("", h.SetResource("q/settings", Settings(100, 32)));
  EXPECT_NE("", h.SetResource("q/settings", Settings(32768, 32)));
  EXPECT_NE("", h.SetResource("q/settings", Settings(64, 33)));
  const bess::pb::QueueSettings unchanged = Settings(1024, bess::PacketBatch::kMaxBurst);
  EXPECT_EQ("", h.ReadBackDiffers("q/settings", {{nullptr, &unchanged}}));
}

TEST(QueueSettingsTest, RequiresPausedWorkers) {
  ModuleHarness h;
  ASSERT_NE(nullptr, h.Create("Queue", bess::pb::QueueArg(), "q"));
  EXPECT_TRUE(RequiresPausedWorkers("q/settings"));
}

TEST(QueueHoldTest, LiveHoldKeepsPacketsAndReleaseDrains) {
  ModuleHarness h;
  Module *q = h.Create("Queue", bess::pb::QueueArg(), "q");
  ASSERT_NE(nullptr, q);
  bess::pb::QueueHold held = Hold(true);

  ASSERT_EQ("", h.SetResource("q/hold", held));
  h.Run(q, 0, Packets(5), {});
  uint64_t size = 0;
  EXPECT_EQ(5u, Status(h, q, &size));
  EXPECT_EQ(1024u, size);
  EXPECT_EQ(0u, h.RunTask(q, {0})[0].size());
  EXPECT_EQ(5u, Status(h, q, &size));
  EXPECT_EQ("", h.ReadBackDiffers("q/hold", {{nullptr, &held}}));

  ASSERT_EQ("", h.SetResource("q/hold", Hold(false)));
  EXPECT_EQ(5u, h.RunTask(q, {0})[0].size());
  EXPECT_EQ(0u, Status(h, q, &size));
}

TEST(QueueHoldTest, HoldIsLive) {
  ModuleHarness h;
  ASSERT_NE(nullptr, h.Create("Queue", bess::pb::QueueArg(), "q"));
  EXPECT_FALSE(RequiresPausedWorkers("q/hold"));
}

TEST(QueueObservationTest, OverflowDrainAndResizeKeepLifetimeCounts) {
  {
    ModuleHarness h;
    bess::pb::QueueArg arg;
    arg.set_size(4);  // rte_ring holds size - 1 packets
    Module *q = h.Create("Queue", arg, "q");
    ASSERT_NE(nullptr, q);
    const auto packets = Packets(5);
    h.Run(q, 0, packets, {});
    EXPECT_EQ(3.0, Observation("enqueued_packets"));
    EXPECT_EQ(2.0, Observation("queue_full_packets"));
    EXPECT_EQ(0.0, Observation("dequeued_packets"));
    const std::vector<Bytes> accepted(packets.begin(), packets.begin() + 3);
    EXPECT_EQ(accepted, h.RunTask(q, {0})[0]);
    EXPECT_EQ(3.0, Observation("dequeued_packets"));
    ASSERT_EQ("", h.SetResource("q/settings", Settings(8, 4)));
    EXPECT_EQ(3.0, Observation("enqueued_packets"));
    EXPECT_EQ(2.0, Observation("queue_full_packets"));
    EXPECT_EQ(3.0, Observation("dequeued_packets"));
  }
  EXPECT_EQ(std::nullopt, Observation("queue_full_packets"));
}

TEST(QueueObservationTest, PerWorkerHandoffBurstsAndPackets) {
  const bess::dataplane::WorkerId w0(0);
  const bess::dataplane::WorkerId w2(2);
  {
    ModuleHarness h;
    bess::pb::QueueArg arg;
    arg.set_size(4);  // rte_ring holds 3 packets
    Module *q = h.Create("Queue", arg, "q");
    ASSERT_NE(nullptr, q);

    h.SetWorker(w0);
    h.Run(q, 0, Packets(2), {});  // w0: 2 accepted
    h.SetWorker(w2);
    h.Run(q, 0, Packets(2), {});  // w2: 1 accepted, 1 dropped (ring full)
    h.SetWorker(w0);
    h.Run(q, 0, Packets(2), {});  // full: no accepted handoff
    ASSERT_EQ(3u, h.RunTask(q, {0})[0].size());
    h.SetWorker(w2);
    h.Run(q, 0, Packets(2), {});  // w2: 2 accepted after the drain

    EXPECT_EQ(1.0, Observation("handoff_bursts", w0));
    EXPECT_EQ(2.0, Observation("handoff_packets", w0));
    EXPECT_EQ(2.0, Observation("handoff_bursts", w2));
    EXPECT_EQ(3.0, Observation("handoff_packets", w2));
    EXPECT_EQ(std::nullopt,
              Observation("handoff_bursts", bess::dataplane::WorkerId(1)));
    EXPECT_EQ(5.0, Observation("enqueued_packets"));
    EXPECT_EQ(3.0, Observation("queue_full_packets"));

    CommandResponse r =
        h.Action(q, "get_status", bess::pb::QueueCommandGetStatusArg());
    ASSERT_EQ(0, r.error().code());
    bess::pb::QueueCommandGetStatusResponse status;
    ASSERT_TRUE(r.data().UnpackTo(&status));
    EXPECT_EQ(5u, status.enqueued());
    EXPECT_EQ(3u, status.dequeued());
    EXPECT_EQ(3u, status.dropped());
  }
  EXPECT_EQ(std::nullopt, Observation("handoff_bursts", w0));
}

TEST(QueueObservationTest, HandoffCounterAdmissionRefusesInit) {
  struct RestorePolicy {
    bess::utils::MemoryPolicy saved = bess::utils::memory_policy();
    ~RestorePolicy() { bess::utils::SetMemoryPolicy(saved); }
  };
  ModuleHarness h;
  // Construct first so the module base's own 4096 B dead-end counter set is
  // not what the 1-byte limit refuses; Init's 5120 B handoff CounterSet is.
  const auto &builders = ModuleBuilder::all_module_builders();
  const auto it = builders.find("Queue");
  ASSERT_NE(builders.end(), it);
  std::unique_ptr<Module> queue(it->second.CreateModule(
      "refused_queue", &bess::metadata::default_pipeline));
  ASSERT_NE(nullptr, queue);
  google::protobuf::Any arg;
  ASSERT_TRUE(arg.PackFrom(bess::pb::QueueArg()));
  {
    RestorePolicy restore;
    bess::utils::MemoryPolicy tight;
    tight.limit_bytes = 1;
    tight.limit_source = "test";
    bess::utils::SetMemoryPolicy(tight);
    const CommandResponse response = queue->InitWithGenericArg(arg);
    ASSERT_EQ(ENOMEM, response.error().code()) << response.error().errmsg();
    const std::vector<std::string> names = {"handoff_bursts", "handoff_packets"};
    const size_t charged = rte_eal_has_hugepages()
                               ? bess::stats::CounterSet::GlibcBytes(names)
                               : bess::stats::CounterSet::Bytes(names);
    EXPECT_NE(std::string::npos,
              response.error().errmsg().find(std::to_string(charged)))
        << response.error().errmsg();
  }
  ModuleGraph::DestroyModule(queue.release());
  ASSERT_NE(nullptr, h.Create("Queue", bess::pb::QueueArg(), "q"));
}

}  // namespace
