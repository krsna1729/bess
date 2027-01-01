// SPDX-License-Identifier: BSD-3-Clause

#ifndef BESS_MODULES_HOST_PUNT_H_
#define BESS_MODULES_HOST_PUNT_H_

#include <cstddef>
#include <cstdint>
#include <memory>
#include <new>
#include <optional>
#include <string>
#include <vector>

#include "framework/memory_scope.h"
#include "meter/meter.h"
#include "module.h"
#include "pb/module_msg.pb.h"
#include "route/punt.h"
#include "stats/counter_set.h"
#include "stats/metric_registry.h"
#include "utils/dpdk_memory.h"

// Hands the frames that are for this node's own addresses to its host's stack
// (D-232), through a gate per interface: a port whose other end is a Linux
// interface with the same MAC and addresses.
//
// It sits where a graph already drops, so traffic the graph forwards never
// passes it. A frame is an interface's by address (route::IsForInterface),
// then the first rule that matches it decides: the interface's gate at the
// rule's rate, or a drop. What no rule names is dropped. A rate is held per
// interface and rule, in packets, across all workers: what floods one cannot
// take another's.
class HostPunt final : public Module {
 public:
  static constexpr gate_idx_t kNumIGates = MAX_GATES;
  static constexpr gate_idx_t kNumOGates = MAX_GATES;
  // A frame is checked against each interface and rule in turn.
  static constexpr int kMaxInterfaces = 64;
  static constexpr int kMaxRules = 64;
  static constexpr uint64_t kDefaultBurst = 64;
  static constexpr uint64_t kMaxRate = 10'000'000;

  // Workers share each meter's buckets, under the meter's lock.
  static constexpr ModuleCapabilities kCapabilities{ModuleCapabilities::State::kShared,
                                                    ModuleCapabilities::FlowAffinity::kNone};

  HostPunt() { max_allowed_workers_ = Worker::kMaxWorkers; }

  CommandResponse Init(const bess::pb::HostPuntArg &arg);
  void DeInit() override;
  void ProcessBatch(Context *ctx, bess::PacketBatch *batch) override;
  std::string GetDesc() const override;

  // A counter by name: not_for_us, no_rule, copy_failed, and of each rule
  // handed_<rule> and limited_<rule>, or dropped_<rule>. 0 for another name.
  uint64_t Count(const std::string &counter) const;

 private:
  static constexpr size_t kNotForUs = 0;
  static constexpr size_t kNoRule = 1;
  static constexpr size_t kCopyFailed = 2;
  static constexpr size_t kFixedCounters = 3;

  struct Gates {
    gate_idx_t input = 0;
    gate_idx_t gate = 0;
  };
  struct Rule {
    std::string name;
    bess::route::PuntMatch match;
    bool drop = false;
  };
  // A rate per interface and rule that hands over. Its size is fixed.
  class Limits {
   public:
    Limits(size_t interfaces, std::vector<bess::meter::MeterProfile> profiles);
    ~Limits();
    Limits(const Limits &) = delete;
    Limits &operator=(const Limits &) = delete;
    static size_t Bytes(size_t interfaces,
                        const std::vector<bess::meter::MeterProfile> &profiles) noexcept;
    static size_t GlibcBytes(size_t interfaces,
                             const std::vector<bess::meter::MeterProfile> &profiles) noexcept;
    size_t bytes() const noexcept;
    // `profile` is the rule's position among those that hand over.
    bool Allow(size_t interface, size_t profile, uint64_t now) noexcept {
      return states()[interface * profiles_.size() + profile].Check(now, 1) ==
             bess::meter::MeterColor::kGreen;
    }

   private:
    struct alignas(bess::meter::MeterState) Storage {
      std::byte bytes[sizeof(bess::meter::MeterState)];
    };
    bess::meter::MeterState *states() noexcept {
      return std::launder(reinterpret_cast<bess::meter::MeterState *>(storage_.data()));
    }
    std::vector<bess::meter::MeterProfile> profiles_;  // the states point into it
    bess::utils::DpdkArray<Storage> storage_;
  };

  CommandResponse AddInterface(const bess::pb::HostPuntArg::Interface &arg);
  CommandResponse AddRule(const bess::pb::HostPuntArg::Rule &arg,
                          std::vector<bess::meter::MeterProfile> &profiles);
  // The rule that hands the frame to `interface`, or nothing: then the drop is
  // counted.
  std::optional<size_t> Decide(const bess::route::PuntFrame &frame, size_t interface, uint64_t now,
                    const bess::stats::CounterSet::Update &count) noexcept;

  std::vector<bess::route::PuntInterface> interfaces_;
  std::vector<Gates> gates_;  // of each interface
  std::vector<Rule> rules_;
  std::vector<size_t> profile_of_;  // of each rule, in limits_
  bool requests_ = false;
  bess::framework::Sized<Limits> limits_;
  bess::framework::Sized<bess::stats::CounterSet> counters_;
  bess::stats::MetricSource observations_;
};

#endif  // BESS_MODULES_HOST_PUNT_H_
