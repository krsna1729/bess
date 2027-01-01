// SPDX-License-Identifier: BSD-3-Clause

// HostPunt: which frames go to the host, on which gate, and how many.

#include "modules/host_punt.h"

#include <gtest/gtest.h>

#include <cstdint>
#include <map>
#include <string>
#include <utility>
#include <vector>

#include "packet.h"
#include "pb/module_msg.pb.h"
#include "testing/module_harness.h"
#include "testing/packet_builder.h"

namespace {

using bess::testing::Bytes;
using bess::testing::MakePacket;
using bess::testing::ModuleHarness;
using bess::testing::PacketBuilder;
using Arg = bess::pb::HostPuntArg;
using Gates = std::map<gate_idx_t, std::vector<Bytes>>;

// Interfaces 1 and 2 share link 0; interface 3 is on link 1. Gate = number.
constexpr const char *kMac[] = {"", "02:00:00:00:00:01", "02:00:00:00:00:02", "02:00:00:00:00:03"};
constexpr const char *kPeer = "02:00:00:00:00:99";
constexpr const char *kAll = "ff:ff:ff:ff:ff:ff";
constexpr const char *kZero = "00:00:00:00:00:00";

Arg::Rule *AddRule(Arg &arg, const std::string &name, uint64_t rate = 10'000'000,
                   uint64_t burst = 1000) {
  Arg::Rule *rule = arg.add_rules();
  rule->set_name(name);
  rule->set_packets_per_second(rate);
  rule->set_burst(burst);
  return rule;
}

Arg Interfaces() {
  Arg arg;
  for (int i = 1; i <= 3; i++) {
    auto *interface = arg.add_interfaces();
    interface->set_mac_addr(kMac[i]);
    interface->add_addresses("192.0." + std::to_string(i) + ".1");
    interface->add_addresses("2001:db8:" + std::to_string(i) + "::1");
    interface->set_input(i == 3 ? 1 : 0);
    interface->set_gate(static_cast<uint64_t>(i));
  }
  return arg;
}

Arg Everything() {
  Arg arg = Interfaces();
  AddRule(arg, "all");
  return arg;
}

Bytes Udp4(const char *mac, const char *dst, uint16_t port = 3784) {
  return PacketBuilder().Ether(mac, kPeer).IPv4("192.0.1.2", dst).Udp(5000, port).Payload("hello").Build();
}
Bytes Udp6(const char *mac, const char *dst) {
  return PacketBuilder().Ether(mac, kPeer).IPv6("2001:db8:1::2", dst).Udp(5000, 3784).Payload("hello").Build();
}
Bytes Arp(const char *mac, uint16_t op, const char *sender, const char *target) {
  return PacketBuilder().Ether(mac, kPeer).Arp(op, kPeer, sender, kZero, target).Build();
}
// A Neighbor Solicitation or Advertisement; HostPunt reads its type and target.
Bytes Nd(const char *mac, const char *dst, uint8_t type, const char *target, uint8_t hop_limit = 255) {
  Bytes body(20);
  const auto address = bess::testing::Ip6(target);
  std::copy(address.begin(), address.end(), body.begin() + 4);
  Bytes frame = PacketBuilder().Ether(mac, kPeer).IPv6("fe80::99", dst).Payload(Bytes(24)).Build();
  frame[14 + 6] = 58;
  frame[14 + 7] = hop_limit;
  frame[54] = type;
  std::copy(body.begin(), body.end(), frame.begin() + 58);
  return frame;
}

class HostPuntTest : public ::testing::Test {
 protected:
  HostPunt *Create(const Arg &arg) { return dynamic_cast<HostPunt *>(h_.Create("HostPunt", arg)); }
  // The gates one frame left on.
  std::vector<gate_idx_t> GatesOf(HostPunt *m, const Bytes &frame, gate_idx_t input = 0) {
    std::vector<gate_idx_t> out;
    for (const auto &[gate, packets] : h_.Run(m, input, {frame}, {0, 1, 2, 3})) {
      for (const Bytes &packet : packets) {
        EXPECT_EQ(frame, packet) << "handed over changed";
        out.push_back(gate);
      }
    }
    return out;
  }
  ModuleHarness h_;
};
using Out = std::vector<gate_idx_t>;

TEST_F(HostPuntTest, AFrameForAnInterfaceLeavesOnItsGate) {
  HostPunt *m = Create(Everything());
  ASSERT_NE(nullptr, m);
  EXPECT_EQ(Out{1}, GatesOf(m, Udp4(kMac[1], "192.0.1.1")));
  EXPECT_EQ(Out{2}, GatesOf(m, Udp6(kMac[2], "2001:db8:2::1")));
  EXPECT_EQ(Out{3}, GatesOf(m, Udp4(kMac[3], "192.0.3.1"), 1));
  EXPECT_EQ(Out{3}, GatesOf(m, Udp4(kMac[3], "192.0.3.1"), 7)) << "an input of no interface";
  EXPECT_EQ(Out{1}, GatesOf(m, Udp6(kMac[1], "fe80::1"))) << "link-local";
  EXPECT_EQ(Out{1}, GatesOf(m, Udp4(kMac[1], "192.0.2.1"))) << "another address of the node";
  EXPECT_EQ(Out{1}, GatesOf(m, Udp6(kMac[1], "2001:db8:3::1"))) << "another address of the node";
  EXPECT_EQ(7u, m->Count("handed_all"));

  EXPECT_EQ(Out{}, GatesOf(m, Udp4(kMac[3], "192.0.3.1"), 0)) << "from another link";
  EXPECT_EQ(Out{}, GatesOf(m, Udp4(kMac[1], "10.0.0.1"))) << "a packet to forward";
  EXPECT_EQ(Out{}, GatesOf(m, Udp4(kPeer, "192.0.1.1"))) << "another station's";
  EXPECT_EQ(Out{}, GatesOf(m, Udp6(kMac[1], "ff02::5"))) << "multicast to one station";
  EXPECT_EQ(4u, m->Count("not_for_us"));
}

TEST_F(HostPuntTest, AGroupFrameGoesToEachInterfaceOfItsLinkOnce) {
  HostPunt *m = Create(Everything());
  ASSERT_NE(nullptr, m);
  const Bytes ospf = Udp4("01:00:5e:00:00:05", "224.0.0.5");
  EXPECT_EQ((Out{1, 2}), GatesOf(m, ospf, 0));
  EXPECT_EQ(Out{3}, GatesOf(m, ospf, 1));
  EXPECT_EQ(Out{}, GatesOf(m, ospf, 2)) << "a link without interfaces";
  EXPECT_EQ((Out{1, 2}), GatesOf(m, Udp6("33:33:00:00:00:05", "ff02::5"), 0));
  EXPECT_EQ((Out{1, 2}), GatesOf(m, Udp4(kAll, "255.255.255.255"), 0));
  EXPECT_EQ(Out{1}, GatesOf(m, Udp4(kAll, "192.0.1.1"), 0));
  EXPECT_EQ(Out{}, GatesOf(m, Udp4(kAll, "10.0.0.1"), 0));
  Bytes lldp = PacketBuilder().Ether("01:80:c2:00:00:0e", kPeer, 0x88cc).Payload(Bytes(40)).Build();
  EXPECT_EQ((Out{1, 2}), GatesOf(m, lldp, 0));
}

TEST_F(HostPuntTest, TheHostLearnsNeighborsAndAnswersOnlyWhenTold) {
  for (const bool requests : {false, true}) {
    SCOPED_TRACE(requests);
    Arg arg = Everything();
    arg.set_neighbor_requests(requests);
    HostPunt *m = Create(arg);
    ASSERT_NE(nullptr, m);
    EXPECT_EQ(Out{1}, GatesOf(m, Arp(kMac[1], 2, "192.0.1.2", "192.0.1.1")));
    EXPECT_EQ((Out{1, 2}), GatesOf(m, Arp(kAll, 2, "192.0.1.2", "192.0.1.2")));
    EXPECT_EQ((Out{1, 2}), GatesOf(m, Arp(kAll, 1, "192.0.1.2", "192.0.1.2"))) << "an announcement";
    EXPECT_EQ(Out{1}, GatesOf(m, Nd(kMac[1], "2001:db8:1::1", 136, "2001:db8:1::2")));
    EXPECT_EQ((Out{1, 2}), GatesOf(m, Nd("33:33:00:00:00:01", "ff02::1", 136, "fe80::99")));
    EXPECT_EQ(Out{}, GatesOf(m, Arp(kAll, 1, "192.0.1.2", "192.0.1.9")));
    EXPECT_EQ(Out{}, GatesOf(m, Nd("33:33:ff:00:00:09", "ff02::1:ff00:9", 135, "2001:db8:1::9")));
    // Nobody in the graph knows the address the host gave itself.
    EXPECT_EQ((Out{1, 2}), GatesOf(m, Nd("33:33:ff:00:00:01", "ff02::1:ff00:1", 135, "fe80::1")));

    const Out answered = requests ? Out{1} : Out{};
    EXPECT_EQ(answered, GatesOf(m, Arp(kAll, 1, "192.0.1.2", "192.0.1.1")));
    EXPECT_EQ(answered, GatesOf(m, Arp(kMac[1], 1, "192.0.1.2", "192.0.1.1")));
    EXPECT_EQ(answered, GatesOf(m, Nd("33:33:ff:00:00:01", "ff02::1:ff00:1", 135, "2001:db8:1::1")));
    EXPECT_EQ(answered, GatesOf(m, Nd(kMac[1], "2001:db8:1::1", 135, "2001:db8:1::1")));
    EXPECT_EQ(Out{}, GatesOf(m, Arp(kMac[1], 1, "192.0.1.2", "192.0.2.1"))) << "another's address";
    // The target is found behind an extension header.
    Bytes behind = Nd(kMac[1], "2001:db8:1::1", 135, "2001:db8:1::1");
    behind[20] = 60;  // destination options: 8 bytes, padding
    behind[19] += 8;
    const Bytes options{58, 0, 1, 4, 0, 0, 0, 0};
    behind.insert(behind.begin() + 54, options.begin(), options.end());
    EXPECT_EQ(answered, GatesOf(m, behind));
  }
}

TEST_F(HostPuntTest, TheFirstRuleThatMatchesDecides) {
  Arg arg = Interfaces();
  const auto drop = [&](const std::string &name) {
    Arg::Rule *rule = arg.add_rules();
    rule->set_name(name);
    rule->set_drop(true);
    return rule;
  };
  auto *gtpu = drop("gtpu");
  gtpu->set_protocol(17);
  gtpu->set_dst_port(2152);
  auto *fragments = drop("fragments");
  fragments->set_protocol(17);
  fragments->set_fragment(true);
  auto *bfd = AddRule(arg, "bfd");
  bfd->set_protocol(17);
  bfd->set_dst_port(3784);
  bfd->set_hop_limit(255);
  AddRule(arg, "bgp_in")->set_dst_port(179);
  AddRule(arg, "bgp_out")->set_src_port(179);
  AddRule(arg, "arp")->set_ethertype(0x0806);
  AddRule(arg, "icmp")->set_protocol(1);
  HostPunt *m = Create(arg);
  ASSERT_NE(nullptr, m);

  const auto expect = [&](const std::string &counter, const Bytes &frame) {
    const uint64_t before = m->Count(counter);
    const Out want = counter.starts_with("handed_") ? Out{1} : Out{};
    EXPECT_EQ(want, GatesOf(m, frame)) << counter;
    EXPECT_EQ(before + 1, m->Count(counter)) << counter;
  };
  const auto with = [](Bytes frame, size_t at, uint8_t value) {
    frame[at] = value;
    return frame;
  };
  const Bytes udp = Udp4(kMac[1], "192.0.1.1");
  expect("dropped_gtpu", Udp4(kMac[1], "192.0.1.1", 2152));
  expect("dropped_fragments", with(udp, 20, 0x20));  // the first: it has its ports
  expect("dropped_fragments", with(udp, 21, 2));     // a later one: it has none
  expect("handed_bfd", with(udp, 22, 255));
  expect("no_rule", udp);  // routed here: its TTL is 64
  expect("handed_bgp_in", PacketBuilder().Ether(kMac[1], kPeer).IPv4("192.0.1.2", "192.0.1.1").Tcp(4000, 179).Build());
  expect("handed_bgp_out", PacketBuilder().Ether(kMac[1], kPeer).IPv4("192.0.1.2", "192.0.1.1").Tcp(179, 4000).Build());
  expect("no_rule", PacketBuilder().Ether(kMac[1], kPeer).IPv4("192.0.1.2", "192.0.1.1").Tcp(4000, 22).Build());
  expect("handed_arp", Arp(kMac[1], 2, "192.0.1.2", "192.0.1.1"));
  expect("handed_icmp", PacketBuilder().Ether(kMac[1], kPeer).IPv4("192.0.1.2", "192.0.1.1").Icmp().Build());
}

TEST_F(HostPuntTest, ARuleNamesASourcePrefix) {
  const auto matches = [&](const std::string &prefix, const Bytes &frame) {
    Arg arg = Interfaces();
    AddRule(arg, "peer")->set_source(prefix);
    AddRule(arg, "rest");
    HostPunt *m = Create(arg);
    EXPECT_NE(nullptr, m);
    EXPECT_EQ(Out{1}, GatesOf(m, frame));
    return m->Count("handed_peer") == 1;
  };
  const Bytes v4 = Udp4(kMac[1], "192.0.1.1");       // from 192.0.1.2
  const Bytes v6 = Udp6(kMac[1], "2001:db8:1::1");  // from 2001:db8:1::2
  for (const char *in : {"192.0.1.0/24", "192.0.1.2/32", "192.0.1.77/24", "192.0.0.0/23", "0.0.0.0/0"}) {
    EXPECT_TRUE(matches(in, v4)) << in;
    EXPECT_FALSE(matches(in, v6)) << in;
  }
  for (const char *in : {"2001:db8:1::/48", "2001:db8:1::2/128", "2001:db8::/47", "::/0"}) {
    EXPECT_TRUE(matches(in, v6)) << in;
    EXPECT_FALSE(matches(in, v4)) << in;
  }
  for (const char *out : {"192.0.1.3/32", "192.0.2.0/24", "192.0.1.0/31"}) {
    EXPECT_FALSE(matches(out, v4)) << out;
  }
  EXPECT_FALSE(matches("2001:db8:1::3/128", v6));
  EXPECT_FALSE(matches("2001:db8:2::/48", v6));
  EXPECT_FALSE(matches("0.0.0.0/0", Arp(kMac[1], 2, "192.0.1.2", "192.0.1.1")));
}

// A flood of one kind at one interface takes neither another kind's room nor
// another interface's.
TEST_F(HostPuntTest, ARateIsPerInterfaceAndRule) {
  Arg arg = Interfaces();
  auto *bfd = AddRule(arg, "bfd", 1, 5);
  bfd->set_dst_port(3784);
  AddRule(arg, "rest", 1, 20);
  HostPunt *m = Create(arg);
  ASSERT_NE(nullptr, m);
  const std::vector<Bytes> flood(500, Udp4(kMac[1], "192.0.1.1", 9));
  EXPECT_EQ(20u, h_.Run(m, 0, flood, {1})[1].size());
  EXPECT_EQ(480u, m->Count("limited_rest"));
  EXPECT_EQ(5u, h_.Run(m, 0, std::vector<Bytes>(8, Udp4(kMac[1], "192.0.1.1")), {1})[1].size());
  EXPECT_EQ(20u, h_.Run(m, 0, std::vector<Bytes>(30, Udp4(kMac[2], "192.0.2.1", 9)), {2})[2].size());
}

// One interface at its limit takes no copy from another of the link.
TEST_F(HostPuntTest, AGroupFrameReachesTheInterfacesStillUnderTheirRate) {
  for (const int limited : {1, 2}) {
    SCOPED_TRACE(limited);
    Arg arg = Interfaces();
    AddRule(arg, "all", 1, 4);
    HostPunt *m = Create(arg);
    ASSERT_NE(nullptr, m);
    h_.Run(m, 0, std::vector<Bytes>(4, Udp4(kMac[limited], "192.0.1.1")), {1, 2});
    EXPECT_EQ(Out{static_cast<gate_idx_t>(3 - limited)},
              GatesOf(m, Udp4("01:00:5e:00:00:05", "224.0.0.5")));
    EXPECT_EQ(5u, m->Count("handed_all"));
    EXPECT_EQ(1u, m->Count("limited_all"));
  }
}

// One worker's packets use up the rate another has. (They run in turn here.)
TEST_F(HostPuntTest, WorkersShareARate) {
  Arg arg = Interfaces();
  AddRule(arg, "all", 1, 40);
  HostPunt *m = Create(arg);
  ASSERT_NE(nullptr, m);
  size_t handed = 0;
  for (const uint16_t worker : {0, 1}) {
    h_.SetWorker(bess::dataplane::WorkerId(worker));
    handed += h_.Run(m, 0, std::vector<Bytes>(32, Udp4(kMac[1], "192.0.1.1")), {1})[1].size();
  }
  EXPECT_EQ(40u, handed);
}

// Every length, whole and as a chain: what is cut inside a header is dropped,
// nothing past the first segment is read, and each frame is counted once.
TEST_F(HostPuntTest, ShortAndChainedFrames) {
  Arg arg = Everything();
  arg.set_neighbor_requests(true);
  const std::pair<Bytes, size_t> frames[] = {
      {Udp4(kMac[1], "192.0.1.1"), 42},
      {Udp6(kMac[1], "2001:db8:1::1"), 62},
      {Arp(kMac[1], 1, "192.0.1.2", "192.0.1.1"), 42},
      {Nd(kMac[1], "2001:db8:1::1", 135, "2001:db8:1::1"), 78}};
  for (const auto &[frame, headers] : frames) {
    HostPunt *m = Create(arg);
    ASSERT_NE(nullptr, m);
    for (size_t n = 1; n < headers; n++) {
      EXPECT_EQ(Out{}, GatesOf(m, Bytes(frame.begin(), frame.begin() + static_cast<long>(n)))) << n;
      auto out = h_.RunPackets(m, 0, {MakePacket(frame, n)}, m, {1});
      EXPECT_TRUE(out[1].empty()) << "split at " << n;
    }
    EXPECT_EQ(2 * (headers - 1), m->Count("not_for_us"));
    if (headers < frame.size()) {
      auto out = h_.RunPackets(m, 0, {MakePacket(frame, headers)}, m, {1});
      ASSERT_EQ(1u, out[1].size());
      EXPECT_EQ(frame, out[1][0]);
    }
  }
}

TEST_F(HostPuntTest, TaggedAndMalformedFramesAreDropped) {
  HostPunt *m = Create(Everything());
  ASSERT_NE(nullptr, m);
  EXPECT_EQ(Out{}, GatesOf(m, PacketBuilder().Ether(kMac[1], kPeer).Dot1Q(5)
                                  .IPv4("192.0.1.2", "192.0.1.1").Udp(1, 2).Build()));
  Bytes longer = Udp4(kMac[1], "192.0.1.1");
  longer[17]++;  // its IP length passes its end
  EXPECT_EQ(Out{}, GatesOf(m, longer));
  Bytes disguised = Udp6(kMac[1], "2001:db8:1::1");
  disguised[12] = 0x08;  // an IPv6 packet under IPv4's EtherType
  disguised[13] = 0x00;
  EXPECT_EQ(Out{}, GatesOf(m, disguised));
  disguised[20] = 44;  // and as a later fragment
  disguised[54] = 17;
  disguised[57] = 8;
  EXPECT_EQ(Out{}, GatesOf(m, disguised));
  EXPECT_EQ(4u, m->Count("not_for_us"));
  // The same fragment under its own EtherType is one a rule can see.
  disguised[12] = 0x86;
  disguised[13] = 0xdd;
  EXPECT_EQ(Out{1}, GatesOf(m, disguised));
}

TEST_F(HostPuntTest, RulesThatOnlyDropNeedNoRate) {
  Arg arg = Interfaces();
  auto *none = arg.add_rules();
  none->set_name("none");
  none->set_drop(true);
  HostPunt *m = Create(arg);
  ASSERT_NE(nullptr, m);
  EXPECT_EQ(Out{}, GatesOf(m, Udp4(kMac[1], "192.0.1.1")));
  EXPECT_EQ(1u, m->Count("dropped_none"));
}

TEST_F(HostPuntTest, TakesWhatTheHostTakes) {
  HostPunt *m = Create(Everything());
  ASSERT_NE(nullptr, m);
  Bytes options = Udp4(kMac[1], "192.0.1.1");  // four bytes of IPv4 options
  options[14] = 0x46;
  options[17] += 4;
  options.insert(options.begin() + 34, 4, 1);
  EXPECT_EQ(Out{1}, GatesOf(m, options));
}

TEST_F(HostPuntTest, RefusesWhatItCannotDo) {
  const auto refused = [&](const std::string &why, auto &&change) {
    Arg arg = Everything();
    change(arg);
    EXPECT_NE(std::string::npos, h_.CreateError("HostPunt", arg).find(why)) << why;
  };
  refused("interfaces: 1 to", [](Arg &a) { a.clear_interfaces(); });
  refused("rules: 1 to", [](Arg &a) { a.clear_rules(); });
  refused("not an interface's MAC", [](Arg &a) { a.mutable_interfaces(0)->set_mac_addr(kAll); });
  refused("two interfaces have", [](Arg &a) { a.mutable_interfaces(0)->set_mac_addr(kMac[2]); });
  refused("invalid gate", [](Arg &a) { a.mutable_interfaces(0)->set_gate(MAX_GATES); });
  refused("invalid gate", [](Arg &a) { a.mutable_interfaces(0)->set_input(uint64_t{0x1'0000'0000}); });
  refused("not an IP address", [](Arg &a) { a.mutable_interfaces(0)->add_addresses("2001:db8::1/64"); });
  refused("a name is", [](Arg &a) { a.mutable_rules(0)->set_name("BFD!"); });
  refused("two rules", [](Arg &a) { AddRule(a, "all"); });
  for (const char *prefix : {"192.0.2.1", "192.0.2.0/", "192.0.2.0/33", "192.0.2.0/2x", "::/129", "::/", "x/8", "1/-1",
                             "10.0.0.1 192.0.2.0/24", "10.0.0.0.0/8", "10.0.0.0junk/8"}) {
    refused("is not an IP prefix", [&](Arg &a) { a.mutable_rules(0)->set_source(prefix); });
  }
  refused("too large", [](Arg &a) { a.mutable_rules(0)->set_dst_port(65536); });
  refused("packets_per_second", [](Arg &a) { a.mutable_rules(0)->set_packets_per_second(0); });
  refused("has no rate", [](Arg &a) { a.mutable_rules(0)->set_drop(true); });
}

}  // namespace
