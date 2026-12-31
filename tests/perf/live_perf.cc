// SPDX-License-Identifier: BSD-3-Clause

// Classified live performance tests: which part of BESS got slower (D-092,
// D-138). Each test is a small pipeline on one pinned worker that isolates one
// cost; the result is ns per packet from the measured modules' output-gate
// counters (the default Track hook every connection has) over a timed window.
//
//   F  framework, cross-cutting -- every pipeline pays it:
//        F.floor        Source -> Sink
//        F.hop/N        Source -> N x Bypass -> Sink      (slope: cost per module hop)
//        F.hopnt/16     F.hop/16 without the default Track hook on the Bypasses' gates
//                       (F.hop/16 - F.hopnt/16 = 16 gates' Track cost)
//        F.fanout/N     Source -> RoundRobin(N gates) -> N Sinks
//        F.split/N      F.fanout/N with packets alternating gates inside each burst
//        F.fanin/N      N x Source -> Merge -> one Sink
//        F.tc/N         N Sources under one round_robin traffic class (scheduler cost)
//        F.size/B       F.floor with B-byte packets (allocation and copy)
//        F.queue        Source -> Queue | worker 1: Queue -> Sink (cross-worker handoff)
//        F.flowgen      FlowGen -> Sink: a source module, F.floor is its control
//   M  module, localised -- ns per packet above M.base (Source -> Rewrite ->
//        RandomUpdate -> Bypass -> Sink, the headers and flow mix every M test uses).
//   C  route churn -- ns per packet through a destination-mode Router while a
//        client commits route changes at a set rate, against the same table with
//        the control plane silent (C.<v4|v6>.<1k|10k|64k>.silent):
//        C.<family>.<table>.<change>.<changes per second, or max>
//          idle      withdraw and re-add prefixes no packet uses
//          withdraw  withdraw and re-add prefixes packets use (a default covers)
//          move      re-point prefixes packets use at another next hop
//          mac       rewrite next hops' destination MACs
//          bulk      move, 256 routes per transaction
//        After the window every packet the source sent must have left by a gate
//        the changes allow, and with the changes undone every packet must leave
//        by the original one; else the row is an error. C and L run only when
//        --tests names them.
//   L  the same rows on the 10k tables with the Router between a Timestamp and
//        a Measure: per-packet latency, and not a throughput.
//
// Runs: one or more builds, palindromic rounds (A B ... B A), each round a
// fresh bessd (sudo -n) running every selected test, under an isolation tool
// such as `omarchy-benchmark --isolate`:
//
//   live_perf --build current --build other=/tree/build/x/core/bessd --rounds 4 --cpu 2,4
//
// --save keeps medians and raw values (JSON); --baseline FILE --threshold P
// compares the last build against a saved run and exits 1 when a test is
// slower by more than P percent.

#include <fcntl.h>
#include <sched.h>
#include <google/protobuf/descriptor.h>
#include <google/protobuf/descriptor.pb.h>
#include <google/protobuf/dynamic_message.h>
#include <google/protobuf/struct.pb.h>
#include <google/protobuf/util/json_util.h>
#include <spawn.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <netinet/in.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <sstream>
#include <stdexcept>
#include <stop_token>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <variant>
#include <vector>

#include "bess/sdk/client.h"
#include "daemon_stop.h"
#include "placement_check.h"
#include "schema_types.h"

extern char **environ;

namespace {

namespace fs = std::filesystem;
namespace gp = google::protobuf;
namespace v2 = bess::pb::v2;
using Clock = std::chrono::steady_clock;

constexpr int kFlows = 1024;  // source addresses the M tests cycle through
constexpr const char *kCounters = "instructions,cycles,L1-dcache-load-misses,branch-misses";

// -- packets ---------------------------------------------------------------------

// An Ethernet/IPv4/UDP frame of `size` bytes, IPv4 checksum filled. The
// source port is unprivileged: NAT maps a port below 1024 only into a range
// below 1024, and M.nat's range starts at 1024.
std::string Ipv4Udp(uint32_t src = 0x0a000001, uint32_t dst = 0x0b000001, uint16_t sport = 40000,
                    uint16_t dport = 2000, size_t size = 60) {
  std::string f = {0x02, 0, 0, 0, 0, 0x02, 0x02, 0, 0, 0, 0, 0x01, 0x08, 0x00};
  const size_t payload = size > f.size() + 28 ? size - f.size() - 28 : 0;
  const size_t total = 28 + payload;
  uint8_t ip[20] = {0x45, 0, uint8_t(total >> 8), uint8_t(total), 0, 0, 0, 0, 64, 17, 0, 0,
                    uint8_t(src >> 24), uint8_t(src >> 16), uint8_t(src >> 8), uint8_t(src),
                    uint8_t(dst >> 24), uint8_t(dst >> 16), uint8_t(dst >> 8), uint8_t(dst)};
  uint32_t sum = 0;
  for (int i = 0; i < 20; i += 2) {
    sum += (ip[i] << 8) | ip[i + 1];
  }
  sum = (sum & 0xffff) + (sum >> 16);
  sum = ~((sum & 0xffff) + (sum >> 16)) & 0xffff;
  ip[10] = sum >> 8;
  ip[11] = sum & 0xff;
  f.append(reinterpret_cast<const char *>(ip), 20);
  const size_t udp_len = 8 + payload;
  const uint8_t udp[8] = {uint8_t(sport >> 8), uint8_t(sport), uint8_t(dport >> 8), uint8_t(dport),
                          uint8_t(udp_len >> 8), uint8_t(udp_len), 0, 0};
  f.append(reinterpret_cast<const char *>(udp), 8);
  f.append(payload, '\0');
  return f;
}

using bess::perf::Base64;
using bess::perf::Be32;
using bess::perf::Types;

// A frame from a space-separated hex string: the smoke test's own bytes, so an
// arm and its control carry exactly what ci/smoke-gtpu.sh checks.
std::string FromHex(const std::string &hex) {
  std::string out;
  for (size_t i = 0; i < hex.size(); i++) {
    if (hex[i] == ' ') {
      continue;
    }
    out.push_back(static_cast<char>(std::stoi(hex.substr(i, 2), nullptr, 16)));
    i++;
  }
  return out;
}

// The G-PDU deploy/smoke-gtpu.yaml sends: Eth / IPv4 / UDP 2152 / GTP-U
// (TEID 0x11223344) / a 37-byte inner IPv4 packet.
const std::string &GtpuFrame() {
  static const std::string frame = FromHex(
      "02 00 00 00 00 01 02 00 00 00 00 02 08 00 45 00 00 49 00 01 40 00 40 11 ea 78 0a 14 1e 01"
      " 0a 14 1e 02 08 68 08 68 00 35 00 00 30 ff 00 25 11 22 33 44 45 00 00 25 00 01 40 00 40 11"
      " 20 b7 0a 00 00 01 08 08 08 08 04 d2 00 35 00 11 00 00 68 65 6c 6c 6f 2d 75 70 66");
  return frame;
}

// The G-PDU deploy/smoke-gtpu.yaml's `rewrite_up` sends (95 bytes): the frame
// above with a PDU Session Container, which is where a real gNB puts the QoS
// flow. The E flag (0x34) makes the four-octet optional tail present, whose
// last octet names the container (0x85, TS 29.281); the container's length
// octet 0x01 covers its two content octets and its next-type octet, the first
// content octet 0x10 is the uplink PDU type (1), and the QFI 5 sits in the low
// six bits of the second. The three lengths grew by the eight bytes (IPv4
// 0x51, UDP 0x3d, GTP-U 0x2d) and the IPv4 checksum with them (0xea70); the
// inner packet is byte for byte the frame above, so the decap's own checks
// still read it. This is the frame that makes the decap's chain walk run: with
// no container there is nothing to walk, which is what the plain arm measures.
const std::string &GtpuFrameWithPduSessionContainer() {
  static const std::string frame = FromHex(
      "02 00 00 00 00 01 02 00 00 00 00 02 08 00 45 00 00 51 00 01 40 00 40 11 ea 70 0a 14 1e 01"
      " 0a 14 1e 02 08 68 08 68 00 3d 00 00 34 ff 00 2d 11 22 33 44 00 00 00 85 01 10 05 00 45 00"
      " 00 25 00 01 40 00 40 11 20 b7 0a 00 00 01 08 08 08 08 04 d2 00 35 00 11 00 00 68 65 6c 6c"
      " 6f 2d 75 70 66");
  return frame;
}

// The inner frame the downlink carries: Eth / IPv4 / UDP, 51 bytes.
const std::string &InnerFrame() {
  static const std::string frame = FromHex(
      "02 00 00 00 00 04 02 00 00 00 00 03 08 00 45 00 00 25 00 01 40 00 40 11 20 b7 0a 00 00 01"
      " 08 08 08 08 04 d2 00 35 00 11 00 00 68 65 6c 6c 6f 2d 75 70 66");
  return frame;
}

// -- the catalogue -----------------------------------------------------------------

// What a test builds: the pipeline, on worker 0 (and worker 1 where it says).
class Build {
 public:
  explicit Build(Types &types) : types_(types) {}

  void Mod(const std::string &mclass, const std::string &name, const std::string &json = "{}") {
    args_.push_back(types_.Make(types_.InitType(mclass), json));
    b_.Module(name, mclass, args_.back().get());
  }
  void Conn(const std::string &a, const std::string &b, uint32_t ogate = 0, uint32_t igate = 0) {
    b_.Connect(a, ogate, b, igate);
  }
  // The connection out of `module`'s gate 0 without the default Track hook.
  void NoTrack(const std::string &module) { no_track_.insert(module); }
  void Task(const std::string &module, std::optional<int> wid, const std::string &parent = "") {
    v2::TaskPlacement t;
    t.set_module(module);
    if (wid) {
      t.set_wid(*wid);
    }
    t.set_parent(parent);
    b_.Task(t);
  }
  void TrafficClass(const std::string &name, const std::string &policy, int wid) {
    v2::TrafficClass tc;
    tc.set_name(name);
    tc.set_policy(policy);
    tc.set_wid(wid);
    b_.TrafficClass(tc);
  }
  void Entry(const std::string &resource, const std::string &key_type, const std::string &key,
             const std::string &value_type, const std::string &value) {
    auto k = types_.Make(key_type, key);
    auto v = types_.Make(value_type, value);
    b_.Entry(resource, *k, *v);
  }
  void Setting(const std::string &resource, const std::string &type, const std::string &value) {
    b_.Setting(resource, *types_.Make(type, value));
  }
  void Worker(int wid, int core) { b_.Worker(wid, core, ""); }
  // Installed only after timing: checks source-key/result-byte pairs.
  std::function<void(Build &)> placement_validation;
  std::string placement_validation_exit = "verify";

  v2::Pipeline Pipeline() const {
    auto p = b_.Build();
    if (!p) {
      throw std::runtime_error("pipeline: " + p.error().message);
    }
    for (v2::Connection &c : *p->mutable_connections()) {
      if (no_track_.contains(c.upstream())) {
        c.set_skip_default_hooks(true);
      }
    }
    return *p;
  }

 private:
  Types &types_;
  bess::sdk::PipelineBuilder b_;
  std::vector<std::unique_ptr<gp::Message>> args_;
  std::set<std::string> no_track_;
};

using Builder = std::function<std::vector<std::string>(Build &)>;

enum class Change { kSilent, kIdle, kWithdraw, kMove, kMac, kBulk };

// The route changes of a C or L test (see "route churn" below).
struct Churn {
  bool ipv6 = false;
  int routes = 0;
  Change change = Change::kSilent;
  int rate = 0;  // changes per second; negative: as fast as one client commits
  bool latency = false;
};

struct Test {
  std::string name;
  char cls;
  Builder build;
  bool two_workers = false;
  std::optional<Churn> churn = std::nullopt;
};

std::string Source(Build &b, const std::string &name = "src", int size = 60,
                   const std::optional<std::string> &frame = std::nullopt) {
  b.Mod("Source", name, R"({"pkt_size": )" + std::to_string(size) + "}");
  if (frame) {
    b.Mod("Rewrite", name + "_rw", R"({"templates": [")" + Base64(*frame) + R"("]})");
    b.Conn(name, name + "_rw");
    return name + "_rw";
  }
  return name;
}

std::vector<std::string> FFloor(Build &b, int size) {
  b.Mod("Sink", "sink");
  b.Conn(Source(b, "src", size), "sink");
  return {"src"};
}

Builder FHop(int n, bool track) {
  return [n, track](Build &b) {
    std::string last = Source(b);
    for (int i = 0; i < n; i++) {
      const std::string bp = "bp" + std::to_string(i);
      b.Mod("Bypass", bp);
      b.Conn(last, bp);
      last = bp;
      if (!track) {
        b.NoTrack(bp);
      }
    }
    b.Mod("Sink", "sink");
    b.Conn(last, "sink");
    return std::vector<std::string>{"src"};
  };
}

std::string Gates(int n) {
  std::string out = "[";
  for (int g = 0; g < n; g++) {
    out += (g ? ", " : "") + std::to_string(g);
  }
  return out + "]";
}

Builder FFanout(int n, bool per_packet) {
  return [n, per_packet](Build &b) {
    b.Mod("RoundRobin", "rr",
          R"({"gates": )" + Gates(n) + (per_packet ? R"(, "mode": "packet"})" : "}"));
    b.Conn(Source(b), "rr");
    for (int g = 0; g < n; g++) {
      b.Mod("Sink", "sink" + std::to_string(g));
      b.Conn("rr", "sink" + std::to_string(g), g);
    }
    return std::vector<std::string>{"src"};
  };
}

Builder FFanin(int n) {
  return [n](Build &b) {
    b.Mod("Merge", "merge");
    b.Mod("Sink", "sink");
    b.Conn("merge", "sink");
    std::vector<std::string> names;
    for (int i = 0; i < n; i++) {
      const std::string src = "src" + std::to_string(i);
      b.Mod("Source", src, R"({"pkt_size": 60})");
      b.Conn(src, "merge", 0, i);
      names.push_back(src);
    }
    return names;
  };
}

Builder FTc(int n) {
  return [n](Build &b) {
    b.TrafficClass("rr_root", "round_robin", 0);
    std::vector<std::string> names;
    for (int i = 0; i < n; i++) {
      const std::string src = "src" + std::to_string(i);
      b.Mod("Source", src, R"({"pkt_size": 60})");
      b.Mod("Sink", "sink" + std::to_string(i));
      b.Conn(src, "sink" + std::to_string(i));
      b.Task(src, std::nullopt, "rr_root");
      names.push_back(src);
    }
    return names;
  };
}

std::vector<std::string> FQueue(Build &b) {
  b.Mod("Queue", "q", R"({"size": 1024})");
  b.Mod("Sink", "sink");
  b.Conn(Source(b), "q");
  b.Conn("q", "sink");
  b.Task("src", 0);
  b.Task("q", 1);
  return {"q"};
}

// FlowGen generating UDP flows from M's 60-byte frame, far above what one
// worker makes (1,000 concurrent flows, 10^6 packets per second each), so the
// row is the cost of making a packet; quick_rampup starts every flow at once.
std::vector<std::string> FFlowGen(Build &b) {
  b.Mod("FlowGen", "fg",
        R"({"template": ")" + Base64(Ipv4Udp()) +
            R"(", "pps": 1e9, "flow_rate": 1e4, "flow_duration": 0.1, "quick_rampup": true})");
  b.Mod("Sink", "sink");
  b.Conn("fg", "sink");
  return {"fg"};
}

// Source -> Rewrite -> RandomUpdate (kFlows source addresses) -> [rest] -> Sink;
// `rest`: (module, output gates) in order, created by the caller except Bypass.
// `dest_span` > 0 adds a second field to the same RandomUpdate: the traffic
// then draws its destination from dest_span addresses starting at 11.0.0.0,
// which is what a module that routes by destination pays for -- the FIB's
// working set, not the number of rules. One module, not two, so a sweep's
// pipeline has exactly the shape M.router's has.
std::vector<std::string> MBase(Build &b, std::vector<std::pair<std::string, int>> rest = {},
                               const std::optional<std::string> &frame = std::nullopt,
                               uint64_t dest_span = 0) {
  std::string last = Source(b, "src", 60, frame ? *frame : Ipv4Udp());
  std::string fields =
      R"({"offset": 26, "size": 4, "min": )" + std::to_string(0x0a000001) +
      R"(, "max": )" + std::to_string(0x0a000000 + kFlows) + "}";
  if (dest_span > 0) {
    fields += R"(, {"offset": 30, "size": 4, "min": )" + std::to_string(0x0b000000) +
              R"(, "max": )" + std::to_string(0x0b000000 + dest_span - 1) + "}";
  }
  b.Mod("RandomUpdate", "ru", R"({"fields": [)" + fields + "]}");
  b.Conn(last, "ru");
  last = "ru";
  if (rest.empty()) {
    rest = {{"bp", 1}};
  }
  for (const auto &[name, gates] : rest) {
    if (name == "bp") {
      b.Mod("Bypass", "bp");
    }
    b.Conn(last, name);
    last = name;
    if (gates > 1) {
      for (int g = 0; g < gates; g++) {
        b.Mod("Sink", "sink" + std::to_string(g));
        b.Conn(name, "sink" + std::to_string(g), g);
      }
      return {"src"};
    }
  }
  b.Mod("Sink", "sink");
  b.Conn(last, "sink");
  return {"src"};
}

// ExactMatch on the source address: rules for addresses base + i, i in
// [0, kFlows) stepping `step`, to gate 1; the default gate 0.
Builder MExactMatch(uint32_t base, int step) {
  return [base, step](Build &b) {
    b.Mod("ExactMatch", "em", R"({"fields": [{"offset": 26, "num_bytes": 4}]})");
    b.Setting("em/settings", "ExactMatchSettings", R"({"default_gate": 0})");
    for (int i = 0; i < kFlows; i += step) {
      b.Entry("em/rules", "ExactMatchRuleKey",
              R"({"fields": [{"value_bin": ")" + Base64(Be32(base + i)) + R"("}]})",
              "ExactMatchRuleValue", R"({"gate": 1})");
    }
    return MBase(b, {{"em", 2}});
  };
}

std::string IntField(uint64_t v) {
  return R"({"value_int": )" + std::to_string(v) + "}";
}

void WmRule(Build &b, const std::vector<uint64_t> &values, const std::vector<uint64_t> &masks,
            int priority) {
  std::string vs, ms;
  for (size_t i = 0; i < values.size(); i++) {
    vs += (i ? ", " : "") + IntField(values[i]);
    ms += (i ? ", " : "") + IntField(masks[i]);
  }
  b.Entry("wm/rules", "WildcardMatchRuleKey", R"({"values": [)" + vs + R"(], "masks": [)" + ms + "]}",
          "WildcardMatchRuleValue",
          R"({"gate": 1, "priority": )" + std::to_string(priority) + "}");
}

constexpr uint32_t kWmMasks[] = {0xffffff00, 0xffff0000, 0xff000000, 0xfffff000};

std::vector<std::string> MWildcardMatch(Build &b) {
  b.Mod("WildcardMatch", "wm",
        R"({"fields": [{"offset": 26, "num_bytes": 4}, {"offset": 30, "num_bytes": 4}]})");
  b.Setting("wm/settings", "WildcardMatchSettings", R"({"default_gate": 0})");
  for (int i = 0; i < 4; i++) {
    WmRule(b, {0x0a000000 & kWmMasks[i], 0x0b000000}, {kWmMasks[i], 0xff000000}, i);
  }
  return MBase(b, {{"wm", 2}});
}

// The four masks on a 13-byte 5-tuple key (source, destination, protocol,
// source port wildcarded, destination port): 8-, 4- and 1-byte mask steps.
std::vector<std::string> MWildcardMatch13(Build &b) {
  b.Mod("WildcardMatch", "wm",
        R"({"fields": [{"offset": 26, "num_bytes": 4}, {"offset": 30, "num_bytes": 4},)"
        R"( {"offset": 23, "num_bytes": 1}, {"offset": 34, "num_bytes": 2},)"
        R"( {"offset": 36, "num_bytes": 2}]})");
  b.Setting("wm/settings", "WildcardMatchSettings", R"({"default_gate": 0})");
  for (int i = 0; i < 4; i++) {
    WmRule(b, {0x0a000000 & kWmMasks[i], 0x0b000000, 17, 0, 2000},
           {kWmMasks[i], 0xff000000, 0xff, 0, 0xffff}, i);
  }
  return MBase(b, {{"wm", 2}});
}

// n masks in use (/8 .. /8+n-1), all at one priority: every mask is looked
// up (the worst case). Above 8 needs max_tuples.
Builder MWildcardMasks(int n) {
  return [n](Build &b) {
    b.Mod("WildcardMatch", "wm",
          R"({"fields": [{"offset": 26, "num_bytes": 4}, {"offset": 30, "num_bytes": 4}])" +
              (n > 8 ? R"(, "max_tuples": )" + std::to_string(n) : std::string()) + "}");
    b.Setting("wm/settings", "WildcardMatchSettings", R"({"default_gate": 0})");
    for (int i = 0; i < n; i++) {
      const uint32_t mask = uint32_t(0xffffffffull << (32 - (8 + i)));
      WmRule(b, {0x0a000000 & mask, 0x0b000000}, {mask, 0xff000000}, 0);
    }
    return MBase(b, {{"wm", 2}});
  };
}

// The session slice: ExactMatch (one rule per flow) -> Meter (never red) ->
// Router. A rule's result names the meter and the next hop directly.
std::vector<std::string> MSession(Build &b) {
  b.Mod("ExactMatch", "em",
        R"({"fields": [{"offset": 26, "num_bytes": 4}],)"
        R"( "result_fields": [)"
        R"({"attr_name": "meter_id", "value_offset": 0, "num_bytes": 4,)"
        R"( "reference": "mt/meters", "reference_key": "BE32"},)"
        R"({"attr_name": "next_hop_id", "value_offset": 4, "num_bytes": 4,)"
        R"( "reference": "rt/next_hops", "reference_key": "BE32"}]})");
  b.Mod("Meter", "mt", R"({"capacity": 64})");
  // The next-hop-id mode: no FIB, no routes (D-183).
  b.Mod("Router", "rt", R"({"max_next_hops": 64})");
  b.Entry("mt/meters", "MeterIdKey", R"({"id": 1})", "MeterPolicyValue",
          R"({"tr_tcm": {"committed_rate": "1000000000000", "committed_burst": "1000000000",)"
          R"( "peak_rate": "1000000000000", "peak_burst": "1000000000"}})");
  b.Entry("rt/next_hops", "RouterNextHopIdKey", R"({"id": 1})", "RouterNextHopValue",
          R"({"egress_gate": 0})");
  for (int i = 0; i < kFlows; i++) {
    b.Entry("em/rules", "ExactMatchRuleKey",
            R"({"fields": [{"value_bin": ")" + Base64(Be32(0x0a000001 + i)) + R"("}]})",
            "ExactMatchRuleValue",
            R"({"result": ")" + Base64(Be32(1) + Be32(1)) + R"("})");
  }
  return MBase(b, {{"em", 1}, {"mt", 1}, {"rt", 1}});
}

// The FIB at module level: the Router in destination mode (D-155), 256 /16s
// plus the default -- the table IPLookup measured, on the module that holds
// it now, with a next hop per side of the split it made with gates.
Builder MRouter(const std::string &backend) {
  return [backend](Build &b) {
    b.Mod("Router", "rt",
          R"({"mode": "ROUTE_MODE_DESTINATION", "max_ipv4_routes": 512, "max_next_hops": 2, "backend": ")" +
              backend + R"("})");
    b.Entry("rt/next_hops", "RouterNextHopIdKey", R"({"id": 1})", "RouterNextHopValue",
            R"({"egress_gate": 1, "dst_mac": "AgAAAAAC", "src_mac": "AgAAAAAB"})");
    b.Entry("rt/next_hops", "RouterNextHopIdKey", R"({"id": 2})", "RouterNextHopValue",
            R"({"egress_gate": 0, "dst_mac": "AgAAAAAC", "src_mac": "AgAAAAAB"})");
    for (int i = 0; i < 256; i++) {
      b.Entry("rt/routes", "RouterRouteKey",
              R"({"ipv4": "11.)" + std::to_string(i) + R"(.0.0", "prefix_length": 16})",
              "RouterRouteValue", R"({"next_hop_id": 1})");
    }
    b.Entry("rt/routes", "RouterRouteKey", R"({"ipv4": "0.0.0.0", "prefix_length": 0})",
            "RouterRouteValue", R"({"next_hop_id": 2})");
    return MBase(b, {{"rt", 2}});
  };
}

// M.router with only the default route: a deploy's transport router, whose
// routes are all /0. Every packet resolves to the default kept beside the FIB
// structure, which the table never builds (route_table.h).
std::vector<std::string> MRouterDefault(Build &b) {
  b.Mod("Router", "rt",
        R"({"mode": "ROUTE_MODE_DESTINATION", "max_ipv4_routes": 512, "max_next_hops": 2})");
  b.Entry("rt/next_hops", "RouterNextHopIdKey", R"({"id": 1})", "RouterNextHopValue",
          R"({"egress_gate": 1, "dst_mac": "AgAAAAAC", "src_mac": "AgAAAAAB"})");
  b.Entry("rt/next_hops", "RouterNextHopIdKey", R"({"id": 2})", "RouterNextHopValue",
          R"({"egress_gate": 0, "dst_mac": "AgAAAAAC", "src_mac": "AgAAAAAB"})");
  b.Entry("rt/routes", "RouterRouteKey", R"({"ipv4": "0.0.0.0", "prefix_length": 0})",
          "RouterRouteValue", R"({"next_hop_id": 2})");
  return MBase(b, {{"rt", 2}});
}

// M.router with the two magnitudes that decide what a destination lookup
// costs: `routes` /24 prefixes and `dest_span` destination addresses the
// traffic draws from, both starting at 11.0.0.0. The prefixes are consecutive,
// so the traffic's range covers exactly the first dest_span/256 of them: what
// varies is the FIB's working set against the table's size, with every packet
// matching a route rather than the default. 65536 is the layout's maximum
// (11.255.255.0/24); above it the address plan needs another octet.
Builder MRouterScale(int routes, uint64_t dest_span,
                     const std::string &backend = "ROUTE_BACKEND_LPM") {
  return [routes, dest_span, backend](Build &b) {
    b.Mod("Router", "rt",
          R"({"mode": "ROUTE_MODE_DESTINATION", "max_ipv4_routes": )" +
              std::to_string(routes + routes / 4) + R"(, "max_next_hops": 2, "backend": ")" +
              backend + R"("})");
    b.Entry("rt/next_hops", "RouterNextHopIdKey", R"({"id": 1})", "RouterNextHopValue",
            R"({"egress_gate": 1, "dst_mac": "AgAAAAAC", "src_mac": "AgAAAAAB"})");
    b.Entry("rt/next_hops", "RouterNextHopIdKey", R"({"id": 2})", "RouterNextHopValue",
            R"({"egress_gate": 0, "dst_mac": "AgAAAAAC", "src_mac": "AgAAAAAB"})");
    for (int i = 0; i < routes; i++) {
      b.Entry("rt/routes", "RouterRouteKey",
              R"({"ipv4": "11.)" + std::to_string(i / 256) + "." + std::to_string(i % 256) +
                  R"(.0", "prefix_length": 24})",
              "RouterRouteValue", R"({"next_hop_id": 1})");
    }
    b.Entry("rt/routes", "RouterRouteKey", R"({"ipv4": "0.0.0.0", "prefix_length": 0})",
            "RouterRouteValue", R"({"next_hop_id": 2})");
    return MBase(b, {{"rt", 2}}, std::nullopt, dest_span);
  };
}

// -- route churn (C, L) -------------------------------------------------------------
//
// `routes` consecutive prefixes (/24 or /48), route i through next hop
// 1 + i % kChurnHops on gate 1, and a default on gate 0. A moved route goes
// through hop kChurnHops + 1 + i % kChurnHops, on gate 2. Packets draw their
// destination from the first half of the prefixes, so the gate says which
// route a packet took, and the second half can change without a packet using it.

constexpr int kChurnHops = 64;
constexpr int kChurnDefaultHop = 2 * kChurnHops + 1;
constexpr int kChurnBulk = 256;

std::string ChurnRouteKey(bool ipv6, int i) {
  if (ipv6) {
    char text[64];
    std::snprintf(text, sizeof(text), R"({"ipv6": "2001:db8:%x::", "prefix_length": 48})",
                  static_cast<unsigned>(i));
    return text;
  }
  return R"({"ipv4": "11.)" + std::to_string(i / 256) + "." + std::to_string(i % 256) +
         R"(.0", "prefix_length": 24})";
}

std::string ChurnRouteValue(int i, bool moved) {
  return R"({"next_hop_id": )" +
         std::to_string(1 + i % kChurnHops + (moved ? kChurnHops : 0)) + "}";
}

std::string ChurnHopValue(int gate, uint8_t last_mac_byte) {
  const std::string dst = {0x02, 0, 0, 0, 0, static_cast<char>(last_mac_byte)};
  return R"({"egress_gate": )" + std::to_string(gate) + R"(, "dst_mac": ")" + Base64(dst) +
         R"(", "src_mac": "AgAAAAAB"})";
}

// An Ethernet/IPv6/UDP frame with no payload, to 2001:db8::1.
std::string Ipv6Udp() {
  return FromHex(
      "02 00 00 00 00 02 02 00 00 00 00 01 86 dd 60 00 00 00 00 08 11 40"
      " 20 01 0d b8 ff ff 00 00 00 00 00 00 0a 00 00 01"
      " 20 01 0d b8 00 00 00 00 00 00 00 00 00 00 00 01"
      " 9c 40 07 d0 00 08 00 00");
}

std::vector<std::string> ChurnPipeline(Build &b, const Churn &c) {
  const std::string capacity = std::to_string(c.routes + 1);
  // Every /48 reserves three tbl8 groups (RouterArg.max_ipv6_tbl8s).
  const std::string family =
      c.ipv6 ? R"("max_ipv6_routes": )" + capacity + R"(, "max_ipv6_tbl8s": )" +
                   std::to_string(3 * (c.routes + 1))
             : R"("max_ipv4_routes": )" + capacity;
  b.Mod("Router", "rt",
        R"({"mode": "ROUTE_MODE_DESTINATION", "max_next_hops": )" +
            std::to_string(kChurnDefaultHop) + ", " + family + "}");
  for (int id = 1; id <= kChurnDefaultHop; id++) {
    const int gate = id == kChurnDefaultHop ? 0 : id > kChurnHops ? 2 : 1;
    b.Entry("rt/next_hops", "RouterNextHopIdKey", R"({"id": )" + std::to_string(id) + "}",
            "RouterNextHopValue", ChurnHopValue(gate, 2));
  }
  for (int i = 0; i < c.routes; i++) {
    b.Entry("rt/routes", "RouterRouteKey", ChurnRouteKey(c.ipv6, i), "RouterRouteValue",
            ChurnRouteValue(i, false));
  }
  b.Entry("rt/routes", "RouterRouteKey",
          c.ipv6 ? R"({"ipv6": "::", "prefix_length": 0})"
                 : R"({"ipv4": "0.0.0.0", "prefix_length": 0})",
          "RouterRouteValue", R"({"next_hop_id": )" + std::to_string(kChurnDefaultHop) + "}");

  const int used = c.routes / 2;
  const auto field = [](int offset, int size, uint64_t min, uint64_t max) {
    return R"({"offset": )" + std::to_string(offset) + R"(, "size": )" + std::to_string(size) +
           R"(, "min": )" + std::to_string(min) + R"(, "max": )" + std::to_string(max) + "}";
  };
  const std::string source = field(c.ipv6 ? 34 : 26, 4, 0x0a000001, 0x0a000000 + kFlows);
  const std::string destination =
      c.ipv6 ? field(42, 2, 0, static_cast<uint64_t>(used) - 1)
             : field(30, 4, 0x0b000000, 0x0b000000 + uint64_t{256} * static_cast<uint64_t>(used) - 1);
  b.Mod("RandomUpdate", "ru", R"({"fields": [)" + source + ", " + destination + "]}");
  b.Conn(Source(b, "src", 60, c.ipv6 ? Ipv6Udp() : Ipv4Udp()), "ru");
  std::string last = "ru";
  if (c.latency) {
    b.Mod("Timestamp", "stamp", R"({"attr_name": "sent"})");
    b.Mod("Measure", "latency",
          R"({"attr_name": "sent", "latency_ns_max": 1000000, "latency_ns_resolution": 10})");
    b.Mod("Sink", "sink");
    b.Conn("ru", "stamp");
    b.Conn("latency", "sink");
    last = "stamp";
  }
  b.Conn(last, "rt");
  for (int g = 0; g < 3; g++) {
    if (c.latency) {
      b.Conn("rt", "latency", g);
    } else {
      b.Mod("Sink", "sink" + std::to_string(g));
      b.Conn("rt", "sink" + std::to_string(g), g);
    }
  }
  return {"src"};
}

std::vector<std::string> ML2Forward(Build &b) {
  b.Mod("L2Forward", "l2");
  b.Entry("l2/macs", "L2ForwardMacKey", R"({"addr": "02:00:00:00:00:02"})", "L2ForwardMacValue",
          R"({"gate": 1})");
  b.Setting("l2/settings", "L2ForwardSettings", R"({"default_gate": 0})");
  return MBase(b, {{"l2", 2}});
}

std::vector<std::string> MAcl(Build &b) {
  std::string rules;
  for (int i = 0; i < 16; i++) {
    rules += std::string(i ? ", " : "") + R"({"src_ip": "10.0.)" + std::to_string(i) +
             R"(.0/24", "dst_ip": "11.0.0.0/8", "drop": false})";
  }
  b.Mod("ACL", "acl", R"({"rules": [)" + rules + "]}");
  return MBase(b, {{"acl", 1}});
}

// The same 16 rules as the ACL arm, with the two things a firewall has and
// ACL does not: a protocol and a port *range* per rule (ACL's ports are single
// values, and WildcardMatch must write a range as 2n-2 prefixes and pay for
// each in its tuple budget). The traffic matches the first rule.
std::vector<std::string> MFirewall(Build &b) {
  std::string rules;
  for (int i = 0; i < 16; i++) {
    rules += std::string(i ? ", " : "") + R"({"src_ip": "10.0.)" + std::to_string(i) +
             R"(.0/24", "dst_ip": "11.0.0.0/8", "proto": 17,)" +
             R"( "dst_port_low": 1000, "dst_port_high": 3000})";
  }
  b.Mod("Firewall", "fw", R"({"rules": [)" + rules + "]}");
  return MBase(b, {{"fw", 1}});
}

// The same policy with a rule that cannot match the traffic: every packet
// scans every group and is dropped, which is the cost of a miss.
std::vector<std::string> MFirewallMiss(Build &b) {
  b.Mod("Firewall", "fw",
        R"({"rules": [{"src_ip": "12.0.0.0/8", "dst_ip": "11.0.0.0/8", "proto": 17,)"
        R"( "dst_port_low": 1000, "dst_port_high": 3000}]})");
  return MBase(b, {{"fw", 1}});
}

// -- the UPF plugin's arms (--plugin DIR loads it) ----------------------------------
//
// Each arm brings its own control: the same frame through the same chain with a
// Bypass in the module's slot, so the delta is the module (and, for the decap,
// the rule in front of it) and not a frame size or a hop.

// The uplink's front and tail, shared by the decap's arm and its control, all
// of it deploy/smoke-gtpu.yaml's own composition: the TEID classifier with one
// rule per session (no rule is what its default gate drops), and the reader
// that makes the decap's "upf_teid" attribute real -- a write-only attribute
// gets no offset at all, so without a reader the write is a no-op and the arm
// would measure less than the graph that ships.
void MGtpuDecapShared(Build &b, bool qfi = false) {
  b.Mod("WildcardMatch", "teid", R"({"fields": [{"offset": 46, "num_bytes": 4}]})");
  b.Entry("teid/rules", "WildcardMatchRuleKey",
          R"({"values": [{"value_bin": ")" + Base64(Be32(0x11223344)) + R"("}],)"
          R"( "masks": [{"value_bin": "/////w=="}]})",
          "WildcardMatchRuleValue", R"({"priority": 100, "gate": 0})");
  // The container frame's arm reads `qfi` as well: that is the write the chain
  // walk produces, and a write-only attribute gets no offset at all.
  b.Mod("MetadataTest", "mt", qfi ? R"({"read": {"upf_teid": 4, "qfi": 1}})"
                                  : R"({"read": {"upf_teid": 4}})");
}

// Source -> Rewrite(G-PDU) -> TEID classifier -> GtpuDecap -> reader -> Sink.
std::vector<std::string> MGtpuDecap(Build &b) {
  MGtpuDecapShared(b);
  b.Mod("GtpuDecap", "decap", R"({})");
  return MBase(b, {{"teid", 1}, {"decap", 1}, {"mt", 1}}, GtpuFrame());
}

// The same chain with a Bypass in the decap's slot: the delta is the decap.
std::vector<std::string> MGtpuDecapControl(Build &b) {
  MGtpuDecapShared(b);
  return MBase(b, {{"teid", 1}, {"bp", 1}, {"mt", 1}}, GtpuFrame());
}

// The same pair over the container frame, where the decap's chain walk actually
// runs (the plain arm has no container to walk): this is the number that says
// whether fusing the TEID lookup with the decap buys anything.
std::vector<std::string> MGtpuDecapQfi(Build &b) {
  MGtpuDecapShared(b, /*qfi=*/true);
  b.Mod("GtpuDecap", "decap", R"({})");
  return MBase(b, {{"teid", 1}, {"decap", 1}, {"mt", 1}},
               GtpuFrameWithPduSessionContainer());
}

std::vector<std::string> MGtpuDecapQfiControl(Build &b) {
  MGtpuDecapShared(b, /*qfi=*/true);
  return MBase(b, {{"teid", 1}, {"bp", 1}, {"mt", 1}},
               GtpuFrameWithPduSessionContainer());
}

// The downlink's front and tail, shared the same way: the ActionId the PDR
// rule writes (D-141) and the reader that keeps the attribute real.
void MGtpuEncapShared(Build &b) {
  b.Mod("SetMetadata", "md",
        R"({"attrs": [{"name": "action_id", "size": "4", "value_int": "1"}]})");
  b.Mod("MetadataTest", "mt", R"({"read": {"action_id": 4}})");
}

// Source -> Rewrite(inner frame) -> SetMetadata(action_id 1) -> GtpuEncap ->
// reader -> Sink, with the session's tunnel record: a downlink PDR's delivery.
// The record is the encap module's table, so only this chain declares it.
std::vector<std::string> MGtpuEncap(Build &b) {
  MGtpuEncapShared(b);
  b.Mod("GtpuEncap", "enc", R"({"src_ip": "10.20.30.1"})");
  b.Entry("enc/tunnels", "upf.pb.TunnelKey", R"({"action_id": 1})", "upf.pb.TunnelEntry",
          R"({"teid": 287454020, "gnb_ip": "10.20.30.2", "ether_src": "AgAAAAAB",)"
          R"( "ether_dst": "AgAAAAAC"})");
  return MBase(b, {{"md", 1}, {"enc", 1}, {"mt", 1}}, InnerFrame());
}

std::vector<std::string> MGtpuEncapControl(Build &b) {
  MGtpuEncapShared(b);
  return MBase(b, {{"md", 1}, {"bp", 1}, {"mt", 1}}, InnerFrame());
}

// SetMetadata writes the PDR rule's ActionId (D-141) and a reader keeps the
// attribute real: what the counting module reads, and what its control arm
// shares.
void MUrrCountFront(Build &b) {
  b.Mod("SetMetadata", "md",
        R"({"attrs": [{"name": "action_id", "size": "4", "value_int": "1"}]})");
  b.Mod("MetadataTest", "mt", R"({"read": {"action_id": 4}})");
}

// Source -> SetMetadata(action_id 1) -> UrrCount -> reader -> Sink, with an
// entry for the rule the module counts: the chain the compiler writes a charged
// session into. M.urr_count.empty is the module present with no entry, which is
// what a graph whose sessions do not all charge pays -- the early-out the design
// prices at one lookup (docs/design.md, "Per feature, per packet"). Its control
// arm is the same chain with Bypass in the module's slot.
std::vector<std::string> MUrrCount(Build &b) {
  MUrrCountFront(b);
  b.Mod("UrrCount", "cnt", R"({"capacity": 65536})");
  b.Entry("cnt/counters", "upf.pb.CounterKey", R"({"action_id": 1})",
          "upf.pb.CounterEntry", R"({})");
  return MBase(b, {{"md", 1}, {"cnt", 1}, {"mt", 1}}, InnerFrame());
}

std::vector<std::string> MUrrCountEmpty(Build &b) {
  MUrrCountFront(b);
  b.Mod("UrrCount", "cnt", R"({"capacity": 65536})");
  return MBase(b, {{"md", 1}, {"cnt", 1}, {"mt", 1}}, InnerFrame());
}

std::vector<std::string> MUrrCountControl(Build &b) {
  MUrrCountFront(b);
  return MBase(b, {{"md", 1}, {"bp", 1}, {"mt", 1}}, InnerFrame());
}


// -- result-placement matrix (live) ---------------------------------------
//
// The 1-vs-2 lookup question, on the real dataplane:
//   1a INLINE-EM  Source -> ExactMatch(key 4B, M result fields) -> reader -> Sink
//   1b INLINE-WM  Same with WildcardMatch (masked tuple path)
//   2a EM+EM      Source -> ExactMatch(key 4B, 1x4B action_id) -> ExactMatch
//                 (key = action_id, M result fields) -> reader -> Sink
//   2b WM+EM      Same, with WildcardMatch as the first stage
// The reader is one MetadataTest hop in every arm, reached through gate 0.
// M = 1..8; N = 1024 / 65536 rules; 64-byte packets.

// Source -> Rewrite(64B UDP) -> RandomUpdate(source over `span`) -> rest ->
// Sink. Same shape as MBase, with the traffic span equal to the rule count so
// a 64K table is actually exercised.
std::vector<std::string> MBaseSpan(Build &b, uint64_t span,
                                   std::vector<std::pair<std::string, int>> rest) {
  std::string last = Source(b, "src", 64, Ipv4Udp(0x0a000001, 0x0b000001, 40000, 2000, 64));
  b.Mod("RandomUpdate", "ru",
        R"({"fields": [{"offset": 26, "size": 4, "min": )" +
            std::to_string(0x0a000001) + R"(, "max": )" +
            std::to_string(0x0a000000 + span) + "}]}");
  b.Conn(last, "ru");
  last = "ru";
  for (const auto &[name, gates] : rest) {
    b.Conn(last, name);
    last = name;
    if (gates > 1) {
      for (int g = 0; g < gates; g++) {
        b.Mod("Sink", "sink" + std::to_string(g));
        b.Conn(name, "sink" + std::to_string(g), g);
      }
      return {"src"};
    }
  }
  b.Mod("Sink", "sink");
  b.Conn(last, "sink");
  return {"src"};
}

std::string ResultFieldsArg(size_t m) {
  std::string out = "[";
  for (size_t i = 0; i < m; i++) {
    out += std::string(i ? ", " : "") + R"({"attr_name": "res_)" + std::to_string(i) +
           R"(", "value_offset": )" + std::to_string(4 * i) +
           R"(, "num_bytes": 4})";
  }
  return out + "]";
}

std::string ReaderArg(size_t m) {
  std::string out = R"({"read": {)";
  for (size_t i = 0; i < m; i++) {
    out += std::string(i ? ", " : "") + R"("res_)" + std::to_string(i) + R"(": 4)";
  }
  return out + "}}";
}

std::string MRecordBytes(size_t base, size_t m) {
  std::string record;
  for (size_t j = 0; j < m; j++) {
    record += Be32(static_cast<uint32_t>(base + j + 1));
  }
  return record;
}

std::string MRecord(size_t base, size_t m) {
  return Base64(MRecordBytes(base, m));
}

std::string InlineArg(size_t m, bool wm) {
  return std::string(R"({"fields": [{"offset": 26, "num_bytes": 4}], "result_fields": )") +
         ResultFieldsArg(m) + (wm ? R"(, "max_tuples": 1})" : "}");
}

std::string ProducerArg(bool wm) {
  return std::string(R"({"fields": [{"offset": 26, "num_bytes": 4}], "result_fields": [{"attr_name": "action_id", "value_offset": 0, "num_bytes": 4}] )") +
         (wm ? R"(, "max_tuples": 1})" : "}");
}

std::string ConsumerArg(size_t m) {
  return std::string(R"({"fields": [{"attr_name": "action_id", "num_bytes": 4}], "result_fields": )") +
         ResultFieldsArg(m) + "}";
}

std::string ResultFieldsMixed8Arg() {
  return R"([{"attr_name": "res_4", "value_offset": 0, "num_bytes": 4},
             {"attr_name": "res_2", "value_offset": 4, "num_bytes": 2},
             {"attr_name": "res_1a", "value_offset": 6, "num_bytes": 1},
             {"attr_name": "res_1b", "value_offset": 7, "num_bytes": 1}])";
}

std::string ReaderMixed8Arg() {
  return R"({"read": {"res_4": 4, "res_2": 2, "res_1a": 1, "res_1b": 1}})";
}

std::string ResultFieldsMixed16Arg() {
  return R"([{"attr_name": "res_8", "value_offset": 0, "num_bytes": 8},
             {"attr_name": "res_4", "value_offset": 8, "num_bytes": 4},
             {"attr_name": "res_2", "value_offset": 12, "num_bytes": 2},
             {"attr_name": "res_1a", "value_offset": 14, "num_bytes": 1},
             {"attr_name": "res_1b", "value_offset": 15, "num_bytes": 1}])";
}

std::string ReaderMixed16Arg() {
  return R"({"read": {"res_8": 8, "res_4": 4, "res_2": 2, "res_1a": 1, "res_1b": 1}})";
}

// The verifier is absent from the measured graph. Afterwards it accepts only
// the expected result bytes for the packet's source key, including aliases.
void PlacementValidation(Build &b, size_t rules, size_t actions, size_t m,
                         bool mixed = false) {
  b.placement_validation = [=](Build &v) {
    std::vector<std::pair<std::string, size_t>> fields;
    if (mixed) {
      fields = m == 2
                   ? std::vector<std::pair<std::string, size_t>>{
                         {"res_4", 4}, {"res_2", 2}, {"res_1a", 1}, {"res_1b", 1}}
                   : std::vector<std::pair<std::string, size_t>>{
                         {"res_8", 8}, {"res_4", 4}, {"res_2", 2},
                         {"res_1a", 1}, {"res_1b", 1}};
    } else {
      for (size_t i = 0; i < m; i++) {
        fields.emplace_back("res_" + std::to_string(i), 4);
      }
    }
    // Reserve one of ExactMatch's eight fields for the source key.
    size_t record_offset = 0;
    for (size_t start = 0; start < fields.size(); start += 7) {
      const size_t end = std::min(start + 7, fields.size());
      const std::string verifier = start == 0 ? "verify" : "verify_tail";
      std::string arg = R"({"fields":[{"offset":26,"num_bytes":4})";
      for (size_t j = start; j < end; j++) {
        arg += R"(,{"attr_name":")" + fields[j].first + R"(","num_bytes":)" +
               std::to_string(fields[j].second) + "}";
      }
      v.Mod("ExactMatch", verifier, arg + "]}");
      v.Setting(verifier + "/settings", "ExactMatchSettings", R"({"default_gate":8192})");
      for (size_t i = 0; i < rules; i++) {
        const std::string record = MRecordBytes(i % actions, m);
        std::string key = R"({"fields":[{"value_bin":")" +
                          Base64(Be32(static_cast<uint32_t>(0x0a000001 + i))) + R"("})";
        size_t offset = record_offset;
        for (size_t j = start; j < end; j++) {
          const size_t size = fields[j].second;
          key += R"(,{"value_bin":")" + Base64(record.substr(offset, size)) + R"("})";
          offset += size;
        }
        v.Entry(verifier + "/rules", "ExactMatchRuleKey", key + "]}",
                "ExactMatchRuleValue", R"({"gate":0})");
      }
      if (start != 0) {
        v.Conn("verify", verifier);
      }
      v.placement_validation_exit = verifier;
      for (size_t j = start; j < end; j++) {
        record_offset += fields[j].second;
      }
    }
  };
}


void AddFirstStageRules(Build &b, bool wm, const std::string &name, size_t rules,
                        size_t m, bool inline_layout, size_t num_actions = 0) {
  const std::string mask = Base64(std::string(4, '\xff'));
  for (size_t i = 0; i < rules; i++) {
    const std::string key = Base64(Be32(static_cast<uint32_t>(0x0a000001 + i)));
    const uint32_t action_id =
        num_actions > 0 ? static_cast<uint32_t>((i % num_actions) + 1)
                        : static_cast<uint32_t>(i + 1);
    const std::string record =
        inline_layout ? MRecord(action_id - 1, m) : Base64(Be32(action_id));
    if (wm) {
      b.Entry(name + "/rules", "WildcardMatchRuleKey",
              R"({"values": [{"value_bin": ")" + key + R"("}], "masks": [{"value_bin": ")" +
                  mask + R"("}]})",
              "WildcardMatchRuleValue",
              R"({"priority": 0, "gate": 0, "result": ")" + record + R"("})");
    } else {
      b.Entry(name + "/rules", "ExactMatchRuleKey",
              R"({"fields": [{"value_bin": ")" + key + R"("}]})",
              "ExactMatchRuleValue",
              R"({"gate": 0, "result": ")" + record + R"("})");
    }
  }
}

std::vector<std::string> MPlaceInline(Build &b, bool wm, size_t rules, size_t m, int pct) {
  const std::string name = "first";
  const std::string cls = wm ? "WildcardMatch" : "ExactMatch";
  const std::string settings = wm ? "WildcardMatchSettings" : "ExactMatchSettings";
  b.Mod(cls, name, InlineArg(m, wm));
  b.Setting(name + "/settings", settings, R"({"default_gate": 8192})");
  const size_t actions = std::max<size_t>(1, rules * static_cast<size_t>(pct) / 100);
  AddFirstStageRules(b, wm, name, rules, m, true, actions);
  PlacementValidation(b, rules, actions, m);
  b.Mod("MetadataTest", "mt", ReaderArg(m));
  return MBaseSpan(b, rules, {{name, 1}, {"mt", 1}});
}

std::vector<std::string> MPlaceTwoStage(Build &b, bool wm, size_t rules, size_t m, int pct) {
  const std::string name = "first";
  const std::string cls = wm ? "WildcardMatch" : "ExactMatch";
  const std::string settings = wm ? "WildcardMatchSettings" : "ExactMatchSettings";
  const size_t num_actions =
      std::max<size_t>(1, (rules * static_cast<size_t>(pct)) / 100);
  b.Mod(cls, name, ProducerArg(wm));
  b.Setting(name + "/settings", settings, R"({"default_gate": 8192})");
  AddFirstStageRules(b, wm, name, rules, m, false, num_actions);
  b.Mod("ExactMatch", "second", ConsumerArg(m));
  b.Setting("second/settings", "ExactMatchSettings", R"({"default_gate": 8192})");
  for (size_t i = 0; i < num_actions; i++) {
    b.Entry("second/rules", "ExactMatchRuleKey",
            R"({"fields": [{"value_bin": ")" +
                Base64(Be32(static_cast<uint32_t>(i + 1))) + R"("}]})",
            "ExactMatchRuleValue",
            R"({"gate": 0, "result": ")" + MRecord(i, m) + R"("})");
  }
  b.Mod("MetadataTest", "mt", ReaderArg(m));
  PlacementValidation(b, rules, num_actions, m);
  return MBaseSpan(b, rules, {{name, 1}, {"second", 1}, {"mt", 1}});
}
std::vector<std::string> MPlaceInlineMixed(Build &b, bool wm, size_t rules, bool is_16b, int pct) {
  const std::string name = "first";
  const std::string cls = wm ? "WildcardMatch" : "ExactMatch";
  const std::string settings = wm ? "WildcardMatchSettings" : "ExactMatchSettings";
  const std::string fields_arg = is_16b ? ResultFieldsMixed16Arg() : ResultFieldsMixed8Arg();
  const std::string reader_arg = is_16b ? ReaderMixed16Arg() : ReaderMixed8Arg();
  const size_t m = is_16b ? 4 : 2;
  b.Mod(cls, name, std::string(R"({"fields": [{"offset": 26, "num_bytes": 4}], "result_fields": )") +
                       fields_arg + (wm ? R"(, "max_tuples": 1})" : "}"));
  b.Setting(name + "/settings", settings, R"({"default_gate": 8192})");
  const size_t actions = std::max<size_t>(1, rules * static_cast<size_t>(pct) / 100);
  AddFirstStageRules(b, wm, name, rules, m, true, actions);
  PlacementValidation(b, rules, actions, m, true);
  b.Mod("MetadataTest", "mt", reader_arg);
  return MBaseSpan(b, rules, {{name, 1}, {"mt", 1}});
}

std::vector<std::string> MPlaceTwoStageMixed(Build &b, bool wm, size_t rules, bool is_16b, int pct) {
  const std::string name = "first";
  const std::string cls = wm ? "WildcardMatch" : "ExactMatch";
  const std::string settings = wm ? "WildcardMatchSettings" : "ExactMatchSettings";
  const std::string fields_arg = is_16b ? ResultFieldsMixed16Arg() : ResultFieldsMixed8Arg();
  const std::string reader_arg = is_16b ? ReaderMixed16Arg() : ReaderMixed8Arg();
  const size_t m = is_16b ? 4 : 2;
  const size_t num_actions = std::max<size_t>(1, (rules * static_cast<size_t>(pct)) / 100);
  b.Mod(cls, name, ProducerArg(wm));
  b.Setting(name + "/settings", settings, R"({"default_gate": 8192})");
  AddFirstStageRules(b, wm, name, rules, m, false, num_actions);
  b.Mod("ExactMatch", "second", std::string(R"({"fields": [{"attr_name": "action_id", "num_bytes": 4}], "result_fields": )") +
                                    fields_arg + "}");
  b.Setting("second/settings", "ExactMatchSettings", R"({"default_gate": 8192})");
  for (size_t i = 0; i < num_actions; i++) {
    b.Entry("second/rules", "ExactMatchRuleKey",
            R"({"fields": [{"value_bin": ")" +
                Base64(Be32(static_cast<uint32_t>(i + 1))) + R"("}]})",
            "ExactMatchRuleValue",
            R"({"gate": 0, "result": ")" + MRecord(i, m) + R"("})");
  }
  b.Mod("MetadataTest", "mt", reader_arg);
  PlacementValidation(b, rules, num_actions, m, true);
  return MBaseSpan(b, rules, {{name, 1}, {"second", 1}, {"mt", 1}});
}

std::vector<Test> Catalogue() {
  const auto m = [](const std::string &mclass, const std::string &name, const std::string &arg,
                    int gates) -> Builder {
    return [=](Build &b) {
      b.Mod(mclass, name, arg);
      return MBase(b, {{name, gates}});
    };
  };
  std::vector<Test> tests = {
      {"F.floor", 'F', [](Build &b) { return FFloor(b, 60); }},
      {"F.hop/1", 'F', FHop(1, true)},
      {"F.hop/4", 'F', FHop(4, true)},
      {"F.hop/16", 'F', FHop(16, true)},
      {"F.hopnt/16", 'F', FHop(16, false)},
      {"F.fanout/4", 'F', FFanout(4, false)},
      {"F.split/2", 'F', FFanout(2, true)},
      {"F.fanin/4", 'F', FFanin(4)},
      {"F.tc/1", 'F', FTc(1)},
      {"F.tc/16", 'F', FTc(16)},
      {"F.size/1500", 'F', [](Build &b) { return FFloor(b, 1500); }},
      {"F.queue", 'F', FQueue, true},
      {"F.flowgen", 'F', FFlowGen},
      {"M.base", 'M', [](Build &b) { return MBase(b); }},
      {"M.exactmatch", 'M', MExactMatch(0x0a000001, 1)},
      // Every other flow matches: bursts split across two gates.
      {"M.exactmatch/mixed", 'M', MExactMatch(0x0a000001, 2)},
      // Every flow misses (the rules hold other addresses).
      {"M.exactmatch/miss", 'M', MExactMatch(0x0b000001, 1)},
      // Bursts split across 2 gates packet by packet: the emit cost alone.
      {"M.split/2", 'M', m("RoundRobin", "rr", R"({"gates": [0, 1], "mode": "packet"})", 2)},
      // Every packet on both gates: the original on gate 0, a copy (fresh
      // mbuf, bytes and metadata) on gate 1, so above M.split/2 the row is
      // the copy and its second sink.
      {"M.replicate", 'M', m("Replicate", "repl", R"({"gates": [0, 1]})", 2)},
      {"M.wildcardmatch", 'M', MWildcardMatch},
      {"M.wildcardmatch/13b", 'M', MWildcardMatch13},
      {"M.wildcardmatch/8", 'M', MWildcardMasks(8)},
      {"M.wildcardmatch/16", 'M', MWildcardMasks(16)},
      {"M.session", 'M', MSession},
      {"M.router", 'M', MRouter("ROUTE_BACKEND_LPM")},
      {"M.router/fib", 'M', MRouter("ROUTE_BACKEND_FIB")},
      {"M.router/default", 'M', MRouterDefault},
      {"M.router/s256", 'M', MRouterScale(256, 256u)},
      {"M.router/s64k", 'M', MRouterScale(256, 1u << 16u)},
      {"M.router/r2560s64k", 'M', MRouterScale(2560, 1u << 16u)},
      {"M.router/r2560", 'M', MRouterScale(2560, uint64_t{2560} * 256)},
      {"M.router/r10240", 'M', MRouterScale(10240, uint64_t{10240} * 256)},
      {"M.router/r65536", 'M', MRouterScale(65536, uint64_t{65536} * 256)},
      {"M.router/r2560s64k-fib", 'M',
       MRouterScale(2560, 1u << 16u, "ROUTE_BACKEND_FIB")},
      {"M.l2forward", 'M', ML2Forward},
      {"M.acl", 'M', MAcl},
      // The Split module on the IPv4 TOS byte (0): every frame leaves on gate
      // 0, so the row is the read and the per-packet emit. (M.split/2 is
      // RoundRobin.)
      {"M.split_offset", 'M', m("Split", "sp", R"({"size": 1, "offset": 15})", 1)},
      // Measure looking for an in-packet stamp at 42 (the UDP payload): no
      // frame carries one, so the row is the per-packet test and the lock.
      {"M.measure", 'M', m("Measure", "ms", R"({"offset": 42})", 1)},
      {"M.firewall", 'M', MFirewall},
      {"M.firewall/miss", 'M', MFirewallMiss},
      {"M.hashlb", 'M', m("HashLB", "lb", R"({"gates": [0, 1, 2, 3], "mode": "l3"})", 4)},
      {"M.update", 'M',
       m("Update", "up",
         R"({"fields": [{"offset": 22, "size": 1, "value": 32},)"
         R"( {"offset": 0, "size": 6, "value": )" +
             std::to_string(0x020000000003ull) + "}]}",
         1)},
      // The fixed-header rewriters (D-153's checked write, WritableHead):
      // every frame is long enough and unshared, so each takes the inline
      // case.
      {"M.macswap", 'M', m("MACSwap", "ms", "{}", 1)},
      {"M.ipswap", 'M', m("IPSwap", "ips", "{}", 1)},
      {"M.update_ttl", 'M', m("UpdateTTL", "ttl", "{}", 1)},
      // Every source address the front end draws (10.0.0.1 on) is in the
      // range: each frame is translated, and leaves on gate 1.
      {"M.static_nat", 'M',
       m("StaticNAT", "snat",
         R"({"pairs": [{"int_range": {"start": "10.0.0.0", "end": "10.0.255.255"},)"
         R"( "ext_range": {"start": "192.0.0.0", "end": "192.0.255.255"}}]})",
         2)},
      // The checksum modules. RandomUpdate rewrites the source address, so
      // the IPv4 checksum the frame carries is wrong and verify sends most
      // frames out of gate 1; the UDP checksum is 0 ("none"), which verify
      // passes. Without verify each frame's checksum is recomputed.
      {"M.ip_checksum", 'M', m("IPChecksum", "ipc", "{}", 1)},
      {"M.ip_checksum/verify", 'M', m("IPChecksum", "ipc", R"({"verify": true})", 2)},
      {"M.l4_checksum", 'M', m("L4Checksum", "l4c", "{}", 1)},
      {"M.l4_checksum/verify", 'M', m("L4Checksum", "l4c", R"({"verify": true})", 2)},
      {"M.nat", 'M',
       m("NAT", "nat",
         R"({"ext_addrs": [{"ext_addr": "192.0.2.1", "port_ranges": [{"begin": 1024, "end": 65535}]}]})",
         2)},
      {"M.vlan", 'M',
       [](Build &b) {
         b.Mod("VLANPush", "vpush", R"({"tci": 7})");
         b.Mod("VLANPop", "vpop");
         return MBase(b, {{"vpush", 1}, {"vpop", 1}});
       }},
      // A 14-byte header of constants only.
      {"M.genericencap", 'M',
       m("GenericEncap", "ge",
         R"({"fields": [{"size": 6, "value": {"value_int": )" + std::to_string(0x020000000002ull) +
             R"(}}, {"size": 6, "value": {"value_int": )" + std::to_string(0x020000000001ull) +
             R"(}}, {"size": 2, "value": {"value_int": 2048}}]})",
         1)},
      // The prepending encapsulations and the decapsulation. No upstream
      // writer: the header attributes read as zeros. Every frame has the
      // headroom and is unshared, so each prepend takes the inline case.
      {"M.ether_encap", 'M', m("EtherEncap", "ee", "{}", 1)},
      {"M.vxlan_encap", 'M', m("VXLANEncap", "vxe", "{}", 1)},
      {"M.ip_encap", 'M', m("IPEncap", "ipe", "{}", 1)},
      {"M.generic_decap", 'M', m("GenericDecap", "gd", R"({"bytes": 14})", 1)},
      // Timestamp and SetMetadata write attributes GenericEncap reads.
      {"M.metadata", 'M',
       [](Build &b) {
         b.Mod("Timestamp", "ts", R"({"attr_name": "ts"})");
         b.Mod("SetMetadata", "sm", R"({"attrs": [{"name": "tag", "size": 4, "value_int": 7}]})");
         b.Mod("GenericEncap", "ge",
               R"({"fields": [{"size": 8, "attribute": "ts"}, {"size": 4, "attribute": "tag"},)"
               R"( {"size": 2, "value": {"value_int": 2048}}]})");
         return MBase(b, {{"ts", 1}, {"sm", 1}, {"ge", 1}});
       }},
      // One compiled filter that every packet matches.
      {"M.bpf", 'M',
       m("BPF", "bpf",
         R"({"filters": [{"priority": 0, "filter": "udp dst port 2000", "gate": 1}]})", 2)},
      // The UPF plugin's two modules, each with the control arm that shares
      // its frame (see the builders above). Skipped without --plugin DIR.
      {"M.gtpu_decap.base", 'M', MGtpuDecapControl},
      {"M.gtpu_decap", 'M', MGtpuDecap},
      {"M.gtpu_decap.qfi.base", 'M', MGtpuDecapQfiControl},
      {"M.gtpu_decap.qfi", 'M', MGtpuDecapQfi},
      {"M.gtpu_encap.base", 'M', MGtpuEncapControl},
      {"M.gtpu_encap", 'M', MGtpuEncap},
      {"M.urr_count.base", 'M', MUrrCountControl},
      {"M.urr_count", 'M', MUrrCount},
      {"M.urr_count.empty", 'M', MUrrCountEmpty},
  };
  for (size_t m : {1u, 2u, 3u, 4u, 5u, 6u, 7u, 8u}) {
    for (size_t n : {size_t{1024}, size_t{65536}}) {
      const std::string suffix = "/m" + std::to_string(m) + "/n" + std::to_string(n);
      for (int pct : {100, 50, 30, 20, 10, 5}) {
        const std::string rsuf = suffix + "/r" + std::to_string(pct);
        tests.push_back({"M.place/inline-em" + rsuf, 'M',
                         [=](Build &b) { return MPlaceInline(b, false, n, m, pct); }});
        tests.push_back({"M.place/inline-wm" + rsuf, 'M',
                         [=](Build &b) { return MPlaceInline(b, true, n, m, pct); }});
        tests.push_back({"M.place/em-em" + rsuf, 'M',
                         [=](Build &b) { return MPlaceTwoStage(b, false, n, m, pct); }});
        tests.push_back({"M.place/wm-em" + rsuf, 'M',
                         [=](Build &b) { return MPlaceTwoStage(b, true, n, m, pct); }});
      }
    }
  }
  for (bool is_16b : {false, true}) {
    const std::string tag = is_16b ? "/mixed16" : "/mixed8";
    for (size_t n : {size_t{1024}, size_t{65536}}) {
      const std::string suffix = tag + "/n" + std::to_string(n);
      for (int pct : {100, 50, 20}) {
        const std::string rsuf = suffix + "/r" + std::to_string(pct);
        tests.push_back({"M.place/inline-em" + rsuf, 'M',
                         [=](Build &b) { return MPlaceInlineMixed(b, false, n, is_16b, pct); }});
        tests.push_back({"M.place/inline-wm" + rsuf, 'M',
                         [=](Build &b) { return MPlaceInlineMixed(b, true, n, is_16b, pct); }});
        tests.push_back({"M.place/em-em" + rsuf, 'M',
                         [=](Build &b) { return MPlaceTwoStageMixed(b, false, n, is_16b, pct); }});
        tests.push_back({"M.place/wm-em" + rsuf, 'M',
                         [=](Build &b) { return MPlaceTwoStageMixed(b, true, n, is_16b, pct); }});
      }
    }
  }
  for (const bool latency : {false, true}) {
    for (const bool ipv6 : {false, true}) {
      for (const auto &[table, routes] :
           {std::pair{"1k", 1024}, std::pair{"10k", 10240}, std::pair{"64k", 65536}}) {
        if (latency && routes != 10240) {
          continue;
        }
        const char cls = latency ? 'L' : 'C';
        const std::string prefix =
            std::string(1, cls) + (ipv6 ? ".v6." : ".v4.") + table + ".";
        const auto add = [&](const std::string &name, Change change, int rate) {
          const Churn c{ipv6, routes, change, rate, latency};
          tests.push_back({prefix + name, cls,
                           [c](Build &b) { return ChurnPipeline(b, c); }, false, c});
        };
        add("silent", Change::kSilent, 0);
        for (const auto &[name, change] :
             {std::pair{"idle", Change::kIdle}, std::pair{"withdraw", Change::kWithdraw},
              std::pair{"move", Change::kMove}, std::pair{"mac", Change::kMac},
              std::pair{"bulk", Change::kBulk}}) {
          for (const int rate : {10, 100, 1000, 10000, -1}) {
            if (change == Change::kBulk && rate > 0 && rate < 1000) {
              continue;  // under four transactions a second
            }
            add(std::string(name) + "." + (rate < 0 ? "max" : std::to_string(rate)), change, rate);
          }
        }
      }
    }
  }
  return tests;
}

// The row a C or L test is read against: its table with no route changes.
std::string SilentRow(const std::string &name) {
  size_t end = 0;
  for (int dots = 0; dots < 3; dots++) {
    end = name.find('.', end) + 1;
  }
  return name.substr(0, end) + "silent";
}

// -- one round: a fresh bessd, every test ------------------------------------------

struct Options {
  std::vector<std::string> tests;
  std::vector<int> cpus = {2, 4};
  std::optional<int> control_cpu;
  double duration = 1.0;
  double warmup = 0.3;
  bool counters = false;
  int rounds = 3;
  std::string save;
  std::string baseline;
  double threshold = 5.0;
  // A directory of plugins the daemon loads (--modules=). It also enables the
  // M.gtpu_* and M.urr_count* arms, which need the UPF plugin's classes.
  std::string plugin;
  bool allow_dirty_placement = false;  // silence the placement warning
};

struct BuildSpec {
  std::string name;
  std::string bessd;
  std::vector<std::string> flags;
};

// A test's outcome: ns per packet and counters per packet, or an error.
struct Sample {
  std::optional<double> ns;
  std::map<std::string, double> counters;
  std::string error;
};

int FreePort() {
  const int fd = socket(AF_INET, SOCK_STREAM, 0);
  sockaddr_in a{};
  a.sin_family = AF_INET;
  a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  socklen_t len = sizeof(a);
  bind(fd, reinterpret_cast<sockaddr *>(&a), sizeof(a));
  getsockname(fd, reinterpret_cast<sockaddr *>(&a), &len);
  close(fd);
  return ntohs(a.sin_port);
}

bool Listening(int port) {
  const int fd = socket(AF_INET, SOCK_STREAM, 0);
  sockaddr_in a{};
  a.sin_family = AF_INET;
  a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  a.sin_port = htons(port);
  const bool ok = connect(fd, reinterpret_cast<sockaddr *>(&a), sizeof(a)) == 0;
  close(fd);
  return ok;
}

pid_t Spawn(const std::vector<std::string> &argv, int out_fd = -1) {
  std::vector<char *> args;
  for (const std::string &a : argv) {
    args.push_back(const_cast<char *>(a.c_str()));
  }
  args.push_back(nullptr);
  posix_spawn_file_actions_t actions;
  posix_spawn_file_actions_init(&actions);
  const int null_fd = open("/dev/null", O_WRONLY);
  posix_spawn_file_actions_adddup2(&actions, out_fd >= 0 ? out_fd : null_fd, 1);
  posix_spawn_file_actions_adddup2(&actions, out_fd >= 0 ? out_fd : null_fd, 2);
  pid_t pid = -1;
  const int rc = posix_spawnp(&pid, args[0], &actions, nullptr, args.data(), environ);
  posix_spawn_file_actions_destroy(&actions);
  close(null_fd);
  if (rc != 0) {
    throw std::runtime_error("cannot run " + argv[0]);
  }
  return pid;
}

int Run(const std::vector<std::string> &argv) {
  int status = 0;
  waitpid(Spawn(argv), &status, 0);
  return WIFEXITED(status) ? WEXITSTATUS(status) : 128 + WTERMSIG(status);
}

// Packets that left `modules` by output gate `gate` (none named: by any).
double OutPackets(bess::sdk::Client &client, const std::vector<std::string> &modules,
                  const std::optional<int> &gate = std::nullopt) {
  auto samples = client.Metrics();
  if (!samples) {
    throw std::runtime_error("metrics: " + samples.error().message);
  }
  double total = 0;
  for (const v2::MetricSample &s : *samples) {
    const auto &l = s.labels();
    if (s.name() == "bess_gate_packets_total" && l.contains("direction") &&
        l.at("direction") == "out" && l.contains("module") &&
        (!gate || (l.contains("gate") && l.at("gate") == std::to_string(*gate))) &&
        std::find(modules.begin(), modules.end(), l.at("module")) != modules.end()) {
      total += s.value();
    }
  }
  return total;
}

std::string Fmt(const char *format, double v) {
  char buf[64];
  std::snprintf(buf, sizeof(buf), format, v);
  return buf;
}

std::optional<double> Median(std::vector<double> v) {
  if (v.empty()) {
    return std::nullopt;
  }
  std::sort(v.begin(), v.end());
  const size_t n = v.size();
  return n % 2 ? v[n / 2] : (v[n / 2 - 1] + v[n / 2]) / 2;
}

void Check(const bess::sdk::Result<void> &r, const std::string &what) {
  if (!r) {
    throw std::runtime_error(what + ": " + r.error().message);
  }
}

// Reports where the daemon put the workers -- its own verdict from
// GetPipeline (D-123), never a topology the client derives. Checked once per
// distinct placement, since a round reuses the same cores for every test and a
// warning repeated per test buries the run.
void ReportPlacement(bess::sdk::Client &client, const Options &o) {
  auto snapshot = client.Pipeline();
  if (!snapshot) {
    return;
  }
  std::vector<int> cores;
  for (const v2::WorkerPlacement &w : snapshot->workers) {
    cores.push_back(w.core());
  }
  std::sort(cores.begin(), cores.end());
  static std::vector<int> reported;
  if (cores == reported) {
    return;
  }
  reported = cores;
  if (auto caps = client.Capabilities()) {
    bess::perf::PrintPlacement(caps->placement());
  }
  bess::perf::ReportWorkerPlacement(snapshot->workers, o.allow_dirty_placement);
}

double Percentile(const std::vector<double> &sorted, double p) {
  return sorted[std::min(sorted.size() - 1,
                         static_cast<size_t>(static_cast<double>(sorted.size()) * p))];
}

// Moves the calling thread off worker 0's CPU (the only worker of a churn
// test) and, while an allowed CPU is left, off the daemon's control CPU and
// then off the other --cpu CPUs, where the daemon starts its threads.
void LeaveWorkerCpu(const Options &o) {
  cpu_set_t chosen;
  if (sched_getaffinity(0, sizeof(chosen), &chosen) != 0) {
    throw std::runtime_error("route churn: cannot read the CPU affinity");
  }
  CPU_CLR(o.cpus[0], &chosen);
  std::vector<int> avoid(o.cpus.begin() + 1, o.cpus.end());
  if (o.control_cpu) {
    avoid.insert(avoid.begin(), *o.control_cpu);
  }
  for (const int cpu : avoid) {
    cpu_set_t without = chosen;
    CPU_CLR(cpu, &without);
    if (CPU_COUNT(&without) > 0) {
      chosen = without;
    }
  }
  if (CPU_COUNT(&chosen) == 0 || sched_setaffinity(0, sizeof(chosen), &chosen) != 0) {
    throw std::runtime_error("route churn needs an allowed CPU besides worker 0's");
  }
}

// Commits a test's route changes from its own thread until Stop. Transactions
// are due on a fixed schedule: a late one goes at once, so the rate falls short
// only when one client's commits cannot keep up. One change per transaction up
// to 1,000 a second, then a thousand transactions a second carry the rest.
class RouteChurn {
 public:
  RouteChurn(bess::sdk::Client &client, Types &types, const Churn &c, const Options &o)
      : client_(client), c_(c) {
    batch_ = c.change == Change::kBulk ? kChurnBulk : c.rate > 1000 ? c.rate / 1000 : 1;
    const auto encode = [&types](const char *type, const std::string &json) {
      return types.Make(type, json)->SerializeAsString();
    };
    if (c.change == Change::kMac) {
      resource_ = Find("rt/next_hops");
      for (int id = 1; id <= kChurnHops; id++) {
        keys_.push_back(encode("RouterNextHopIdKey", R"({"id": )" + std::to_string(id) + "}"));
        values_[0].push_back(encode("RouterNextHopValue", ChurnHopValue(1, 2)));
        values_[1].push_back(encode("RouterNextHopValue", ChurnHopValue(1, 3)));
      }
    } else {
      resource_ = Find("rt/routes");
      const int used = c.routes / 2;
      const int from = c.change == Change::kIdle ? used : 0;
      for (int i = from; i < from + used; i++) {
        keys_.push_back(encode("RouterRouteKey", ChurnRouteKey(c.ipv6, i)));
        values_[0].push_back(encode("RouterRouteValue", ChurnRouteValue(i, false)));
        values_[1].push_back(encode("RouterRouteValue", ChurnRouteValue(i, true)));
      }
    }
    thread_ = std::jthread([this, &o](const std::stop_token &stop) {
      try {
        LeaveWorkerCpu(o);
        Run(stop);
      } catch (const std::exception &e) {
        error_ = e.what();
      }
    });
  }

  // Joins the thread, which first undoes a change it left, and fails if a
  // commit did.
  void Stop() {
    thread_.request_stop();
    thread_.join();
    if (!error_.empty()) {
      throw std::runtime_error("route churn: " + error_);
    }
  }

  // After Stop: what was committed within [from, to]; no latency if nothing
  // was (a window shorter than the rate's period).
  void Report(Clock::time_point from, Clock::time_point to,
              std::map<std::string, double> &out) const {
    std::vector<double> us;
    for (const auto &[done, latency] : commits_) {
      if (done >= from && done <= to) {
        us.push_back(latency);
      }
    }
    const double seconds = std::chrono::duration<double>(to - from).count();
    out["changes_per_s"] = static_cast<double>(us.size()) * batch_ / seconds;
    if (us.empty()) {
      return;
    }
    std::sort(us.begin(), us.end());
    out["commit_p50_us"] = Percentile(us, 0.50);
    out["commit_p99_us"] = Percentile(us, 0.99);
  }

 private:
  bess::sdk::Resource Find(const std::string &name) {
    auto r = client_.Resource(name);
    if (!r) {
      throw std::runtime_error(name + ": " + r.error().message);
    }
    return *r;
  }

  // Changes keys [first, first + batch_) to their other state, then (the next
  // transaction) back, then the keys after them. Stops only with every key as
  // built: a change already made is undone at once.
  void Run(const std::stop_token &stop) {
    const bool withdraws = c_.change == Change::kIdle || c_.change == Change::kWithdraw;
    const auto start = Clock::now();
    size_t first = 0;
    for (uint64_t n = 0; n % 2 == 1 || !stop.stop_requested(); n++) {
      if (c_.rate > 0) {
        const auto due =
            start + std::chrono::duration_cast<Clock::duration>(std::chrono::duration<double>(
                        static_cast<double>(n) * batch_ / c_.rate));
        // In short sleeps: a stop does not wait for a slow rate's next change.
        while (Clock::now() < due && !stop.stop_requested()) {
          std::this_thread::sleep_until(std::min(due, Clock::now() + std::chrono::milliseconds(20)));
        }
        if (stop.stop_requested() && n % 2 == 0) {
          return;
        }
      }
      const bool changed = n % 2 == 0;
      auto tx = client_.NewTransaction();
      for (int i = 0; i < batch_; i++) {
        const size_t k = (first + static_cast<size_t>(i)) % keys_.size();
        const auto staged = changed && withdraws
                                ? tx.EraseEncoded(resource_, keys_[k])
                                : tx.UpsertEncoded(resource_, keys_[k], values_[changed][k]);
        if (!staged) {
          throw std::runtime_error(staged.error().message);
        }
      }
      if (!changed) {
        first = (first + static_cast<size_t>(batch_)) % keys_.size();
      }
      const auto sent = Clock::now();
      const auto applied = tx.Commit();
      const auto done = Clock::now();
      if (!applied) {
        const auto &e = applied.error();
        throw std::runtime_error(e.failures.empty() ? e.message : e.failures.front().error);
      }
      commits_.emplace_back(done, std::chrono::duration<double, std::micro>(done - sent).count());
    }
  }

  bess::sdk::Client &client_;
  const Churn c_;
  int batch_ = 1;
  bess::sdk::Resource resource_;
  std::vector<std::string> keys_;
  std::array<std::vector<std::string>, 2> values_;  // [0] as built, [1] changed
  std::vector<std::pair<Clock::time_point, double>> commits_;  // the thread's until Stop
  std::string error_;                                          // the thread's until Stop
  std::jthread thread_;  // last: joined before what it uses is destroyed
};

// With the workers paused and every change undone. The packets so far: each
// left the router, by a gate the changes allow, and changes that move packets
// to another gate moved some. Then the packets of a further 50 ms: each left by
// the original gate, so no route in use was left withdrawn or moved. Gates do
// not show what a mac or idle change did.
void CheckForwarding(bess::sdk::Client &client, Change change) {
  const double sent = OutPackets(client, {"src"});
  const double fallback = OutPackets(client, {"rt"}, 0);
  const double original = OutPackets(client, {"rt"}, 1);
  const double moved = OutPackets(client, {"rt"}, 2);
  const bool withdraws = change == Change::kWithdraw;
  const bool moves = change == Change::kMove || change == Change::kBulk;
  if (sent <= 0 || fallback + original + moved != sent || (fallback > 0) != withdraws ||
      (moved > 0) != moves) {
    throw std::runtime_error("forwarding: sent " + Fmt("%.0f", sent) + ", route " +
                             Fmt("%.0f", original) + ", moved " + Fmt("%.0f", moved) +
                             ", default " + Fmt("%.0f", fallback));
  }
  Check(client.ResumeWorkers(), "resume for the restored routes");
  std::this_thread::sleep_for(std::chrono::milliseconds(50));
  Check(client.PauseWorkers(), "pause after the restored routes");
  const double after = OutPackets(client, {"src"}) - sent;
  const double restored = OutPackets(client, {"rt"}, 1) - original;
  if (after <= 0 || restored != after) {
    throw std::runtime_error("forwarding with the changes undone: sent " + Fmt("%.0f", after) +
                             ", by the original route " + Fmt("%.0f", restored));
  }
}

// The latency histogram since the last clear, in ns.
void ReportLatency(bess::sdk::Client &client, Types &types, std::map<std::string, double> &out) {
  const auto arg =
      types.Make("MeasureCommandGetSummaryArg", R"({"latency_percentiles": [50, 99, 99.9]})");
  auto any = client.InvokeAction("latency", "get_summary", *arg);
  if (!any) {
    throw std::runtime_error("get_summary: " + any.error().message);
  }
  const auto summary = types.Make("MeasureCommandGetSummaryResponse", "{}");
  if (!summary->ParseFromString(any->value())) {
    throw std::runtime_error("get_summary: unreadable response");
  }
  const gp::Message &h = summary->GetReflection()->GetMessage(
      *summary, summary->GetDescriptor()->FindFieldByName("latency"));
  const auto field = [&h](const char *name) { return h.GetDescriptor()->FindFieldByName(name); };
  if (h.GetReflection()->GetUInt64(h, field("count")) == 0) {
    throw std::runtime_error("no latency sample");
  }
  const char *const keys[] = {"latency_p50_ns", "latency_p99_ns", "latency_p999_ns"};
  for (int i = 0; i < 3; i++) {
    out[keys[i]] = static_cast<double>(
        h.GetReflection()->GetRepeatedUInt64(h, field("percentile_values_ns"), i));
  }
  out["latency_over_1ms"] =
      static_cast<double>(h.GetReflection()->GetUInt64(h, field("above_range")));
}

Sample RunTest(bess::sdk::Client &client, Types &types, const Test &test, const Options &o) {
  Sample out;
  try {
    Check(client.PauseWorkers(), "pause");
    auto cleared = client.ApplyPipeline(v2::Pipeline());
    if (!cleared) {
      throw std::runtime_error("reset: " + cleared.error().message);
    }
    Build b(types);
    b.Worker(0, o.cpus[0]);
    // Worker 1 only where a test places a task on it.
    if (test.two_workers && o.cpus.size() > 1) {
      b.Worker(1, o.cpus[1]);
    }
    const std::vector<std::string> modules = test.build(b);
    auto applied = client.ApplyPipeline(b.Pipeline());
    if (!applied) {
      throw std::runtime_error(applied.error().message);
    }
    ReportPlacement(client, o);
    Check(client.ResumeWorkers(), "resume");
    std::unique_ptr<RouteChurn> churn;
    if (test.churn && test.churn->change != Change::kSilent) {
      churn = std::make_unique<RouteChurn>(client, types, *test.churn, o);
    }
    std::this_thread::sleep_for(std::chrono::duration<double>(o.warmup));
    if (test.churn && test.churn->latency) {
      if (auto r = client.InvokeAction("latency", "clear", *types.Make("EmptyArg", "{}")); !r) {
        throw std::runtime_error("clear: " + r.error().message);
      }
    }
    // Hardware counters on worker 0's CPU over the window: per packet, more
    // instructions is more code; more cycles at equal instructions is stalls.
    pid_t perf = -1;
    const std::string perf_out = "/tmp/live_perf_counters_" + std::to_string(getpid());
    if (o.counters) {
      perf = Spawn({"perf", "stat", "-x", ",", "-o", perf_out, "-C", std::to_string(o.cpus[0]),
                    "-e", kCounters, "sleep", std::to_string(o.duration)});
    }
    // Each count is timed at the middle of its call: route changes make the
    // calls slower, and not equally.
    const auto count = [&](double *packets) {
      const auto before = Clock::now();
      *packets = OutPackets(client, modules);
      return before + (Clock::now() - before) / 2;
    };
    double p0 = 0, p1 = 0;
    const auto t0 = count(&p0);
    std::this_thread::sleep_for(std::chrono::duration<double>(o.duration));
    const auto t1 = count(&p1);
    const double seconds = std::chrono::duration<double>(t1 - t0).count();
    if (p1 > p0) {
      out.ns = seconds * 1e9 / (p1 - p0);
    }
    if (perf > 0) {
      int status = 0;
      waitpid(perf, &status, 0);
      if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        static bool warned = false;
        if (!warned) {
          std::fprintf(stderr,
                       "live_perf: perf stat failed; no counters (needs perf and "
                       "kernel.perf_event_paranoid <= 0)\n");
          warned = true;
        }
      }
      std::ifstream in(perf_out);
      std::string line;
      while (std::getline(in, line)) {
        std::vector<std::string> f;
        std::stringstream ss(line);
        for (std::string x; std::getline(ss, x, ',');) {
          f.push_back(x);
        }
        if (f.size() > 2 && !f[0].empty() && std::isdigit(static_cast<unsigned char>(f[0][0]))) {
          // 'instructions', or 'cpu_core/instructions/' on hybrid CPUs.
          std::string event = f[2];
          if (auto slash = event.find('/'); slash != std::string::npos) {
            event = event.substr(slash + 1, event.find('/', slash + 1) - slash - 1);
          } else {
            event = event.substr(0, event.find(':'));
          }
          out.counters[event + "_per_pkt"] += std::stod(f[0]) / std::max(1.0, p1 - p0);
        }
      }
      fs::remove(perf_out);
    }
    if (test.churn) {
      if (test.churn->latency) {
        ReportLatency(client, types, out.counters);
      }
      if (churn) {
        churn->Stop();
        churn->Report(t0, t1, out.counters);
      }
      Check(client.PauseWorkers(), "pause for the forwarding check");
      CheckForwarding(client, test.churn->change);
    }
    if (test.name.starts_with("M.place/")) {
      Check(client.PauseWorkers(), "pause for placement validation");
      const double sent = OutPackets(client, {"src"});
      for (const char *stage : {"first", "second", "mt"}) {
        if (std::string_view(stage) == "second" &&
            test.name.find("/inline-") != std::string::npos) {
          continue;
        }
        const double forwarded = OutPackets(client, {stage});
        if (sent <= 0 || forwarded != sent) {
          throw std::runtime_error(
              std::string("placement path incomplete at ") + stage +
              ": forwarded " + std::to_string(forwarded) +
              " of " + std::to_string(sent) + " source packets");
        }
      }
      b.placement_validation(b);
      auto verified = b.Pipeline();
      for (auto &connection : *verified.mutable_connections()) {
        if (connection.upstream() == "mt") {
          connection.set_downstream("verify");
        }
      }
      auto *exit = verified.add_connections();
      exit->set_upstream(b.placement_validation_exit);
      exit->set_downstream("sink");
      auto installed = client.ApplyPipeline(verified);
      if (!installed) {
        throw std::runtime_error("install result validator: " + installed.error().message);
      }
      const double before = OutPackets(client, {"src"});
      Check(client.ResumeWorkers(), "resume for result validation");
      std::this_thread::sleep_for(std::chrono::milliseconds(50));
      Check(client.PauseWorkers(), "pause after result validation");
      const double checked = OutPackets(client, {b.placement_validation_exit});
      if (checked <= 0 || checked != OutPackets(client, {"src"}) - before) {
        throw std::runtime_error("placement result bytes differ from expected rule/action mapping");
      }
    }
  } catch (const std::exception &e) {
    // Recorded, not fatal: a test this build cannot run.
    out.ns.reset();
    out.counters.clear();
    std::string what = e.what();
    out.error = "error: " + what.substr(0, std::min<size_t>(160, what.find('\n')));
  }
  return out;
}

// The C and L rows of one build: medians over the rounds, and each round's ns
// against the same round's silent row as median [lowest, highest]. Returns the
// number of rounds that failed.
int ReportChurn(const std::string &build, const std::vector<Test> &tests,
                std::map<std::string, std::vector<Sample>> &samples) {
  int failed = 0;
  for (const char cls : {'C', 'L'}) {
    if (std::none_of(tests.begin(), tests.end(), [cls](const Test &t) { return t.cls == cls; })) {
      continue;
    }
    if (cls == 'C') {
      std::printf("\n-- route churn (%s)\n%-24s %8s %8s %24s %11s %9s %9s\n", build.c_str(), "test",
                  "Mpps", "ns/pkt", "vs silent", "changes/s", "p50 us", "p99 us");
    } else {
      std::printf("\n-- route churn, router latency (%s)\n%-24s %9s %9s %9s %9s %11s\n",
                  build.c_str(), "test", "p50 ns", "p99 ns", "p99.9 ns", "over 1ms", "changes/s");
    }
    for (const Test &t : tests) {
      if (t.cls != cls) {
        continue;
      }
      const std::vector<Sample> &rows = samples[t.name];
      const std::vector<Sample> &silent = samples[SilentRow(t.name)];
      std::vector<double> ns, change;
      std::set<std::string> errors;
      for (size_t i = 0; i < rows.size(); i++) {
        if (!rows[i].ns) {
          failed++;
          errors.insert(rows[i].error.empty() ? "error: no packets" : rows[i].error);
          continue;
        }
        ns.push_back(*rows[i].ns);
        if (i < silent.size() && silent[i].ns) {
          change.push_back((*rows[i].ns / *silent[i].ns - 1) * 100);
        }
      }
      const auto counter = [&rows](const char *key, const char *format) -> std::string {
        std::vector<double> v;
        for (const Sample &s : rows) {
          if (const auto it = s.counters.find(key); it != s.counters.end()) {
            v.push_back(it->second);
          }
        }
        const auto m = Median(v);
        return m ? Fmt(format, *m) : "-";
      };
      std::printf("%-24s", t.name.c_str());
      if (cls == 'C') {
        const auto m = Median(ns);
        std::string against = "-";
        if (t.churn->change != Change::kSilent && !change.empty()) {
          const auto [low, high] = std::minmax_element(change.begin(), change.end());
          against = Fmt("%+.1f%%", *Median(change)) + " [" + Fmt("%+.1f", *low) + ", " +
                    Fmt("%+.1f", *high) + "]";
        }
        std::printf(" %8s %8s %24s %11s %9s %9s", m ? Fmt("%.2f", 1000 / *m).c_str() : "n/a",
                    m ? Fmt("%.2f", *m).c_str() : "n/a", against.c_str(),
                    counter("changes_per_s", "%.0f").c_str(),
                    counter("commit_p50_us", "%.0f").c_str(),
                    counter("commit_p99_us", "%.0f").c_str());
      } else {
        std::printf(" %9s %9s %9s %9s %11s", counter("latency_p50_ns", "%.0f").c_str(),
                    counter("latency_p99_ns", "%.0f").c_str(),
                    counter("latency_p999_ns", "%.0f").c_str(),
                    counter("latency_over_1ms", "%.0f").c_str(),
                    counter("changes_per_s", "%.0f").c_str());
      }
      for (const std::string &e : errors) {
        std::printf("  %s", e.c_str());
      }
      std::printf("\n");
    }
  }
  return failed;
}

std::map<std::string, Sample> RunRound(const BuildSpec &spec, const std::vector<Test> &tests,
                                       const Options &o) {
  const int port = FreePort();
  const std::string pidfile = "/tmp/live_perf_" + std::to_string(port) + ".pid";
  std::vector<std::string> cmd = {"sudo", "-n", "env"};
  if (const char *ld = std::getenv("BESS_DPDK_LIB")) {
    cmd.push_back(std::string("LD_LIBRARY_PATH=") + ld);
  } else if (const char *ld2 = std::getenv("LD_LIBRARY_PATH")) {
    cmd.push_back(std::string("LD_LIBRARY_PATH=") + ld2);
  }
  cmd.insert(cmd.end(), {spec.bessd, "-f", "-p", std::to_string(port), "--skip_root_check",
                         "--mem_backing=normal", "-i", pidfile, "-c", std::to_string(o.cpus.back())});
  cmd.insert(cmd.end(), spec.flags.begin(), spec.flags.end());
  if (!o.plugin.empty()) {
    cmd.push_back("--modules=" + o.plugin);
  }
  const pid_t daemon = Spawn(cmd);
  std::map<std::string, Sample> out;
  try {
    for (int i = 0; i < 120 && !Listening(port); i++) {
      std::this_thread::sleep_for(std::chrono::milliseconds(250));
    }
    if (o.control_cpu) {
      // Every daemon thread not pinned to one CPU (main, gRPC, DPDK service
      // threads) onto the control CPU; workers pin themselves.
      const pid_t pid = bess::perf::PidfilePid(pidfile);
      if (pid == 0) {
        throw std::runtime_error("no daemon pid in " + pidfile);
      }
      for (const auto &task : fs::directory_iterator("/proc/" + std::to_string(pid) + "/task")) {
        std::ifstream status(task.path() / "status");
        std::string line;
        while (std::getline(status, line)) {
          if (line.starts_with("Cpus_allowed_list:")) {
            const std::string allowed = line.substr(line.find_first_not_of(" \t", 18));
            if (allowed.find_first_of(",-") != std::string::npos) {
              Run({"sudo", "-n", "taskset", "-p", "-c", std::to_string(*o.control_cpu),
                   task.path().filename().string()});
            }
          }
        }
      }
    }
    auto client = bess::sdk::Client::Dial("localhost:" + std::to_string(port));
    Types types(*client);
    for (const Test &t : tests) {
      out[t.name] = RunTest(*client, types, t, o);
    }
    (void)client->PauseWorkers();
    (void)client->ApplyPipeline(v2::Pipeline());
  } catch (const std::exception &e) {
    for (const Test &t : tests) {
      out[t.name].error = std::string("error: ") + e.what();
    }
  }
  // By the pid bessd wrote, not by its name (daemon_stop.h).
  bess::perf::StopDaemon(daemon, pidfile, [](pid_t pid, int sig) {
    Run({"sudo", "-n", "kill", "-" + std::to_string(sig), std::to_string(pid)});
  });
  Run({"sudo", "-n", "rm", "-f", pidfile});
  return out;
}

// -- builds, report, save, baseline --------------------------------------------------

// 'current' (the bessd of this build directory), 'current:<tree>[:<builddir>
// [:<bessd flags, comma-separated>]]' (builddir default build/perf-release;
// the same binary under other flags is a build of its own), or
// 'name=<bessd>[,flag...]'. The daemon starts with --mem_backing=normal; build
// flags come after it, so e.g. 'huge=<bessd>,--mem_backing=hugepages,
// --mem_hugepage_mb=1024' overrides it.
BuildSpec ParseBuild(const std::string &text) {
  if (text == "current") {
    const fs::path self = fs::read_symlink("/proc/self/exe");
    return {"current", (self.parent_path().parent_path().parent_path() / "core" / "bessd").string(),
            {}};
  }
  if (text.starts_with("current:")) {
    std::vector<std::string> parts;
    std::stringstream ss(text);
    for (std::string p; parts.size() < 3 && std::getline(ss, p, ':');) {
      parts.push_back(p);
    }
    std::string flags;
    std::getline(ss, flags);
    const fs::path tree = parts.size() > 1 ? parts[1] : ".";
    const std::string build = parts.size() > 2 ? parts[2] : "build/perf-release";
    BuildSpec spec{tree.filename().string() + (parts.size() > 2 ? "/" + fs::path(build).filename().string() : ""),
                   (tree / build / "core" / "bessd").string(),
                   {}};
    std::stringstream fl(flags);
    for (std::string f; std::getline(fl, f, ',');) {
      if (!f.empty()) {
        spec.flags.push_back(f);
        spec.name += " " + f;
      }
    }
    return spec;
  }
  const size_t eq = text.find('=');
  if (eq == std::string::npos) {
    throw std::runtime_error("--build " + text + ": current[:tree[:builddir[:flags]]] or name=<bessd>[,flag...]");
  }
  BuildSpec spec{text.substr(0, eq), "", {}};
  std::stringstream ss(text.substr(eq + 1));
  std::getline(ss, spec.bessd, ',');
  for (std::string f; std::getline(ss, f, ',');) {
    spec.flags.push_back(f);
  }
  return spec;
}

std::string JsonString(const std::string &s) {
  std::string out = "\"";
  for (const char c : s) {
    if (c == '"' || c == '\\') {
      out += '\\';
      out += c;
    } else if (static_cast<unsigned char>(c) < 0x20) {
      char escaped[8];
      std::snprintf(escaped, sizeof(escaped), "\\u%04x", static_cast<unsigned>(c));
      out += escaped;
    } else {
      out += c;
    }
  }
  return out + "\"";
}

std::string JsonNumber(const std::optional<double> &v) {
  return v ? Fmt("%.6g", *v) : "null";
}

int Main(int argc, char **argv) {
  Options o;
  std::vector<BuildSpec> builds;
  std::string tests_arg = "F,M";
  for (int i = 1; i < argc; i++) {
    const std::string a = argv[i];
    const auto value = [&]() -> std::string {
      if (i + 1 >= argc) {
        throw std::runtime_error(a + " needs a value");
      }
      return argv[++i];
    };
    if (a == "--tests") {
      tests_arg = value();
    } else if (a == "--build") {
      builds.push_back(ParseBuild(value()));
    } else if (a == "--rounds") {
      o.rounds = std::stoi(value());
    } else if (a == "--cpu") {
      o.cpus.clear();
      std::stringstream ss(value());
      for (std::string c; std::getline(ss, c, ',');) {
        o.cpus.push_back(std::stoi(c));
      }
    } else if (a == "--control-cpu") {
      o.control_cpu = std::stoi(value());
    } else if (a == "--duration") {
      o.duration = std::stod(value());
    } else if (a == "--warmup") {
      o.warmup = std::stod(value());
    } else if (a == "--counters") {
      o.counters = true;
    } else if (a == "--allow-dirty-placement") {
      o.allow_dirty_placement = true;
    } else if (a == "--save") {
      o.save = value();
    } else if (a == "--baseline") {
      o.baseline = value();
    } else if (a == "--threshold") {
      o.threshold = std::stod(value());
    } else if (a == "--plugin") {
      o.plugin = value();
    } else if (a == "--list") {
      for (const Test &t : Catalogue()) {
        std::printf("%s\n", t.name.c_str());
      }
      return 0;
    } else {
      std::fprintf(stderr,
                   "usage: live_perf [--tests NAME|F|M|C|L,... (default F,M)] [--build SPEC]... [--rounds N]\n"
                   "  [--cpu W0[,W1]] [--control-cpu C] [--duration S] [--warmup S] [--counters]\n"
                   "  [--allow-dirty-placement] [--save FILE] [--baseline FILE [--threshold PCT]]\n"
                   "  [--plugin DIR] [--list]\n"
                   "SPEC: current | current:<tree>[:<builddir>[:<flags,...>]] | name=<bessd>[,flag...]\n");
      return 2;
    }
  }
  if (o.cpus.empty()) {
    throw std::runtime_error("--cpu names no CPU");
  }
  if (builds.empty()) {
    builds.push_back(ParseBuild("current"));
  }
  const std::vector<Test> all = Catalogue();
  std::vector<std::string> wanted;
  std::stringstream ws(tests_arg);
  for (std::string w; std::getline(ws, w, ',');) {
    wanted.push_back(w);
  }
  std::vector<Test> tests;
  int skipped_plugin = 0;
  for (const Test &t : all) {
    const bool selected =
        std::any_of(wanted.begin(), wanted.end(), [&](const std::string &w) {
          return t.name == w || t.name.starts_with(w + ".");
        });
    if (!selected) {
      continue;
    }
    // The UPF arms need the UPF plugin's classes; without --plugin the daemon
    // cannot build their graphs at all.
    static const char *const kPluginArms[] = {"M.gtpu_", "M.urr_count"};
    bool needs_plugin = false;
    for (const char *prefix : kPluginArms) {
      needs_plugin |= t.name.starts_with(prefix);
    }
    if (o.plugin.empty() && needs_plugin) {
      skipped_plugin++;
      continue;
    }
    tests.push_back(t);
  }
  if (tests.empty() && skipped_plugin == 0) {
    throw std::runtime_error("--tests " + tests_arg + " names no test (see --list)");
  }
  if (skipped_plugin > 0) {
    std::fprintf(stderr, "note: %d test(s) skipped (they need --plugin DIR)\n", skipped_plugin);
  }
  const bool any_m =
      std::any_of(tests.begin(), tests.end(), [](const Test &t) { return t.cls == 'M'; });
  if (any_m && std::none_of(tests.begin(), tests.end(),
                            [](const Test &t) { return t.name == "M.base"; })) {
    tests.insert(tests.begin(), *std::find_if(all.begin(), all.end(),
                                              [](const Test &t) { return t.name == "M.base"; }));
  }

  for (size_t i = 0; i < tests.size(); i++) {
    if (!tests[i].churn) {
      continue;
    }
    const std::string silent = SilentRow(tests[i].name);
    const auto named = [&silent](const Test &t) { return t.name == silent; };
    if (std::none_of(tests.begin(), tests.end(), named)) {
      tests.insert(tests.begin() + static_cast<std::ptrdiff_t>(i),
                   *std::find_if(all.begin(), all.end(), named));
    }
  }

  // build -> test -> samples in round order.
  std::map<std::string, std::map<std::string, std::vector<Sample>>> data;
  for (int r = 0; r < o.rounds; r++) {
    std::vector<BuildSpec> order = builds;
    if (r % 2) {
      std::reverse(order.begin(), order.end());
    }
    for (const BuildSpec &spec : order) {
      const auto t0 = Clock::now();
      for (auto &[name, sample] : RunRound(spec, tests, o)) {
        data[spec.name][name].push_back(sample);
      }
      std::fprintf(stderr, "round %d %-10s %.0fs\n", r + 1, spec.name.c_str(),
                   std::chrono::duration<double>(Clock::now() - t0).count());
    }
  }

  // Medians per build, M tests also as the delta above M.base.
  std::map<std::pair<std::string, std::string>, std::optional<double>> med;
  const auto values = [&](const std::string &b, const std::string &t) {
    std::vector<double> v;
    for (const Sample &s : data[b][t]) {
      if (s.ns) {
        v.push_back(*s.ns);
      }
    }
    return v;
  };
  for (const BuildSpec &b : builds) {
    for (const Test &t : tests) {
      med[{b.name, t.name}] = Median(values(b.name, t.name));
    }
  }
  const std::string &first = builds.front().name, &last = builds.back().name;
  std::printf("\n%-20s", "test");
  for (const BuildSpec &b : builds) {
    std::printf(" %12s", b.name.c_str());
  }
  std::printf(" %9s  pairs %s>%s\n", "change", last.c_str(), first.c_str());
  for (const auto &[cls, title] :
       {std::pair{'F', "framework (cross-cutting): ns/packet"},
        std::pair{'M', "modules (localised): ns/packet above M.base"},
        std::pair{'C', "route churn: ns/packet"}}) {
    if (cls == 'C' && builds.size() < 2) {
      continue;  // ReportChurn's table has it
    }
    std::printf("-- %s\n", title);
    for (const Test &t : tests) {
      if (t.cls != cls) {
        continue;
      }
      std::vector<std::optional<double>> row;
      for (const BuildSpec &b : builds) {
        std::optional<double> v = med[{b.name, t.name}];
        const std::optional<double> base = med[{b.name, "M.base"}];
        if (cls == 'M' && t.name != "M.base" && v && base) {
          *v -= *base;
        }
        row.push_back(v);
      }
      std::printf("%-20s", t.name.c_str());
      for (const auto &v : row) {
        std::printf(" %12s", v ? Fmt("%.2f", *v).c_str() : "n/a");
      }
      const auto &a = row.front(), &z = row.back();
      std::printf(" %9s", a && z && *a > 0 ? Fmt("%+8.1f%%", (*z / *a - 1) * 100).c_str() : "n/a");
      const std::vector<double> pa = values(first, t.name), pz = values(last, t.name);
      int worse = 0;
      for (size_t i = 0; i < std::min(pa.size(), pz.size()); i++) {
        worse += pz[i] > pa[i];
      }
      std::set<std::string> errors;
      for (const BuildSpec &b : builds) {
        for (const Sample &s : data[b.name][t.name]) {
          if (!s.error.empty()) {
            errors.insert(s.error);
          }
        }
      }
      std::printf("  %d/%zu", worse, std::min(pa.size(), pz.size()));
      for (const std::string &e : errors) {
        std::printf("  %s", e.c_str());
      }
      std::printf("\n");
    }
  }
  int churn_failures = 0;
  for (const BuildSpec &b : builds) {
    churn_failures += ReportChurn(b.name, tests, data[b.name]);
  }
  if (o.counters) {
    std::printf("\n-- counters per packet on worker 0 (median): instructions / cycles / L1D misses"
                " / branch misses\n");
    for (const Test &t : tests) {
      std::printf("%-20s", t.name.c_str());
      for (const BuildSpec &b : builds) {
        std::string row;
        for (const char *k : {"instructions_per_pkt", "cycles_per_pkt",
                              "L1-dcache-load-misses_per_pkt", "branch-misses_per_pkt"}) {
          std::vector<double> v;
          for (const Sample &s : data[b.name][t.name]) {
            if (s.counters.contains(k)) {
              v.push_back(s.counters.at(k));
            }
          }
          const auto m = Median(v);
          row += (row.empty() ? "" : " / ") + (m ? Fmt("%.1f", *m) : std::string("n/a"));
        }
        std::printf("   %s: %s", b.name.c_str(), row.c_str());
      }
      std::printf("\n");
    }
  }
  if (!o.save.empty()) {
    std::ofstream f(o.save);
    f << "{\n  \"tests\": [";
    for (size_t i = 0; i < tests.size(); i++) {
      f << (i ? ", " : "") << JsonString(tests[i].name);
    }
    f << "],\n  \"builds\": [";
    for (size_t i = 0; i < builds.size(); i++) {
      f << (i ? ", " : "") << JsonString(builds[i].name);
    }
    std::string cpus;
    for (const int c : o.cpus) {
      cpus += (cpus.empty() ? "" : ",") + std::to_string(c);
    }
    f << "],\n  \"cpu\": " << JsonString(cpus) << ",\n  \"rounds\": " << o.rounds
      << ",\n  \"duration\": " << o.duration << ",\n  \"raw\": {";
    for (size_t bi = 0; bi < builds.size(); bi++) {
      f << (bi ? "," : "") << "\n    " << JsonString(builds[bi].name) << ": {";
      for (size_t ti = 0; ti < tests.size(); ti++) {
        f << (ti ? ", " : "") << JsonString(tests[ti].name) << ": [";
        const auto &samples = data[builds[bi].name][tests[ti].name];
        for (size_t si = 0; si < samples.size(); si++) {
          f << (si ? ", " : "")
            << (samples[si].ns ? JsonNumber(samples[si].ns) : JsonString(samples[si].error));
        }
        f << "]";
      }
      f << "}";
    }
    f << "\n  },\n  \"counters\": {";
    // Per build and test, each counter's per-round values (rounds without
    // counters leave none).
    for (size_t bi = 0; bi < builds.size(); bi++) {
      f << (bi ? "," : "") << "\n    " << JsonString(builds[bi].name) << ": {";
      for (size_t ti = 0; ti < tests.size(); ti++) {
        std::map<std::string, std::vector<double>> by_key;
        for (const Sample &s : data[builds[bi].name][tests[ti].name]) {
          for (const auto &[k, v] : s.counters) {
            by_key[k].push_back(v);
          }
        }
        f << (ti ? ", " : "") << JsonString(tests[ti].name) << ": {";
        bool first = true;
        for (const auto &[k, vs] : by_key) {
          f << (first ? "" : ", ") << JsonString(k) << ": [";
          for (size_t i = 0; i < vs.size(); i++) {
            f << (i ? ", " : "") << JsonNumber(vs[i]);
          }
          f << "]";
          first = false;
        }
        f << "}";
      }
      f << "}";
    }
    f << "\n  },\n  \"median\": {";
    for (size_t bi = 0; bi < builds.size(); bi++) {
      f << (bi ? "," : "") << "\n    " << JsonString(builds[bi].name) << ": {";
      for (size_t ti = 0; ti < tests.size(); ti++) {
        f << (ti ? ", " : "") << JsonString(tests[ti].name) << ": "
          << JsonNumber(med[{builds[bi].name, tests[ti].name}]);
      }
      f << "}";
    }
    f << "\n  }\n}\n";
  }
  if (!o.baseline.empty()) {
    std::ifstream in(o.baseline);
    std::stringstream text;
    text << in.rdbuf();
    gp::Struct saved;
    if (auto ok = gp::util::JsonStringToMessage(text.str(), &saved); !ok.ok()) {
      throw std::runtime_error(o.baseline + ": " + std::string(ok.message()));
    }
    const auto &saved_builds = saved.fields().at("builds").list_value().values();
    const auto &ref = saved.fields()
                          .at("median")
                          .struct_value()
                          .fields()
                          .at(saved_builds.rbegin()->string_value())
                          .struct_value()
                          .fields();
    // A test this run has no result for fails: a gate must not pass on an
    // error. One the saved run lacks (a newer test) is only noted.
    std::vector<std::string> failed, uncompared;
    for (const Test &t : tests) {
      const auto it = ref.find(t.name);
      const std::optional<double> z = med[{last, t.name}];
      if (!z) {
        failed.push_back(t.name + " no result");
        continue;
      }
      if (it == ref.end() || !it->second.has_number_value() || it->second.number_value() <= 0) {
        uncompared.push_back(t.name);
        continue;
      }
      const double a = it->second.number_value();
      if ((*z / a - 1) * 100 > o.threshold) {
        failed.push_back(t.name + " " + Fmt("%+.1f%%", (*z / a - 1) * 100));
      }
    }
    const auto join = [](const std::vector<std::string> &v) {
      std::string s;
      for (const std::string &e : v) {
        s += (s.empty() ? "" : ", ") + e;
      }
      return s;
    };
    std::printf("\nagainst %s: %s\n", o.baseline.c_str(),
                failed.empty() ? ("no test slower than " + Fmt("%.1f%%", o.threshold)).c_str()
                               : join(failed).c_str());
    if (!uncompared.empty()) {
      std::printf("not in %s: %s\n", o.baseline.c_str(), join(uncompared).c_str());
    }
    return failed.empty() && churn_failures == 0 ? 0 : 1;
  }
  return churn_failures == 0 ? 0 : 1;
}

}  // namespace

int main(int argc, char **argv) {
  try {
    return Main(argc, argv);
  } catch (const std::exception &e) {
    std::fprintf(stderr, "live_perf: %s\n", e.what());
    return 2;
  }
}
