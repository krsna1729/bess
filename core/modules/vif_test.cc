// SPDX-License-Identifier: BSD-3-Clause

#include <gtest/gtest.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <map>
#include <string>
#include <tuple>
#include <utility>
#include <vector>

#include "dataplane/transaction_engine.h"
#include "framework/resource_bindings.h"
#include "framework/resource_codec.h"
#include "module.h"
#include "module_graph.h"
#include "modules/vif.h"
#include "packet.h"
#include "task.h"
#include "packet_pool.h"
#include "pb/module_msg.pb.h"
#include "route/l3_packet.h"
#include "runtime/runtime_state.h"
#include "testing/module_harness.h"
#include "testing/packet_builder.h"
#include "utils/arp.h"
#include "utils/endian.h"
#include "utils/ether.h"

namespace {

using bess::PacketBatch;
using bess::PacketRef;
using bess::PlainPacketPool;
using bess::pb::VifArg;
using bess::pb::VifCommandAddArg;
using bess::pb::VifInterfaceKey;
using bess::pb::VifInterfaceValue;
using bess::testing::Bytes;
using bess::testing::MakePacket;
using bess::testing::ModuleHarness;
using bess::testing::PacketBuilder;
using bess::testing::PacketBytes;
using bess::utils::Arp;
using bess::utils::be16_t;
using bess::utils::be32_t;
using bess::utils::Ethernet;
using bess::utils::Ipv6Address;
using bess::utils::ParseIpv6Address;

Ipv6Address ParsedIpv6(const char *text) {
  const auto parsed = ParseIpv6Address(text);
  EXPECT_TRUE(parsed.has_value()) << text;
  return parsed.value_or(Ipv6Address{});
}

bess::route::NdMessage ParsedNd(
    std::optional<bess::route::NdMessage> message) {
  EXPECT_TRUE(message.has_value());
  return message.value_or(
      bess::route::NdMessage{bess::route::NdType::kNeighborAdvertisement});
}

class VifTest : public ::testing::Test {
 protected:
  void TearDown() override { ModuleGraph::DestroyAllModules(); }

  Vif *CreateVif(const VifArg &arg, const std::string &name = "vif0") {
    const auto &builders = ModuleBuilder::all_module_builders();
    const auto it = builders.find("Vif");
    EXPECT_NE(it, builders.end());
    if (it == builders.end()) {
      return nullptr;
    }
    google::protobuf::Any packed;
    EXPECT_TRUE(packed.PackFrom(arg));
    pb_error_t perr;
    Module *m = ModuleGraph::CreateModule(it->second, name, packed, &perr);
    EXPECT_EQ(0, perr.code()) << perr.errmsg();
    return dynamic_cast<Vif *>(m);
  }
};

TEST_F(VifTest, VlanDemuxAndTagStripping) {
  VifArg arg;
  arg.set_default_gate(5);

  auto *iface1 = arg.add_interfaces();
  iface1->set_id(1);
  iface1->set_vlan(100);
  iface1->set_mac_addr("02:00:00:00:01:01");
  iface1->set_route_domain(10);
  iface1->set_gate(1);

  auto *iface2 = arg.add_interfaces();
  iface2->set_id(2);
  iface2->set_vlan(200);
  iface2->set_mac_addr("02:00:00:00:02:02");
  iface2->set_route_domain(20);
  iface2->set_gate(2);

  Vif *vif = CreateVif(arg);
  ASSERT_NE(nullptr, vif);

  const auto &builders = ModuleBuilder::all_module_builders();
  Module *sink1 = ModuleGraph::CreateModule(builders.find("Sink")->second, "sink1", {}, nullptr);
  Module *sink2 = ModuleGraph::CreateModule(builders.find("Sink")->second, "sink2", {}, nullptr);
  Module *sink_def = ModuleGraph::CreateModule(builders.find("Sink")->second, "sink_def", {}, nullptr);
  ASSERT_EQ(0, ModuleGraph::ConnectModules(vif, 1, sink1, 0));
  ASSERT_EQ(0, ModuleGraph::ConnectModules(vif, 2, sink2, 0));
  ASSERT_EQ(0, ModuleGraph::ConnectModules(vif, 5, sink_def, 0));
  bess::metadata::default_pipeline.ComputeMetadataOffsets();
  PlainPacketPool pool(16);
  bess::PacketHandle pkt1 = pool.Alloc();
  ASSERT_NE(nullptr, pkt1);
  PacketRef ref1(pkt1);

  // Construct VLAN 100 tagged packet: [Dst MAC (6)] [Src MAC (6)] [0x8100 (2)] [TCI (2)] [0x0800 (2)] [Payload (20)]
  uint8_t tagged_pkt[40];
  std::memset(tagged_pkt, 0, sizeof(tagged_pkt));
  Ethernet::Address dst1;
  dst1.FromString("02:00:00:00:01:01");
  Ethernet::Address src;
  src.FromString("02:11:22:33:44:55");
  std::memcpy(tagged_pkt, dst1.bytes, 6);
  std::memcpy(tagged_pkt + 6, src.bytes, 6);
  tagged_pkt[12] = 0x81;
  tagged_pkt[13] = 0x00;
  tagged_pkt[14] = 0x00;
  tagged_pkt[15] = 100;  // VLAN 100
  tagged_pkt[16] = 0x08;
  tagged_pkt[17] = 0x00;  // IPv4

  std::memcpy(ref1.append(sizeof(tagged_pkt)), tagged_pkt, sizeof(tagged_pkt));

  PacketBatch batch;
  batch.clear();
  batch.add(ref1);
  Task task(vif, nullptr);
  Context ctx;
  ctx.task = &task;
  vif->ProcessBatch(&ctx, &batch);

  // Verify that the 4-byte 802.1Q header was stripped!
  EXPECT_EQ(sizeof(tagged_pkt) - 4, ref1.total_len());
  const Ethernet *eth = ref1.head_data<const Ethernet *>();
  EXPECT_EQ(be16_t(Ethernet::Type::kIpv4), eth->ether_type);

  bess::PacketFree(pkt1);
}

TEST_F(VifTest, LocalArpResponder) {
  VifArg arg;
  arg.set_default_gate(5);

  auto *iface = arg.add_interfaces();
  iface->set_id(1);
  iface->set_vlan(100);
  iface->set_mac_addr("02:00:00:00:01:01");
  iface->set_ip_addr("192.168.1.1");
  iface->set_route_domain(10);
  iface->set_gate(1);

  Vif *vif = CreateVif(arg);
  ASSERT_NE(nullptr, vif);

  const auto &builders = ModuleBuilder::all_module_builders();
  Module *sink1 = ModuleGraph::CreateModule(builders.find("Sink")->second, "sink_arp", {}, nullptr);
  ASSERT_EQ(0, ModuleGraph::ConnectModules(vif, 1, sink1, 0));
  bess::metadata::default_pipeline.ComputeMetadataOffsets();
  PlainPacketPool pool(16);
  bess::PacketHandle pkt = pool.Alloc();
  ASSERT_NE(nullptr, pkt);
  PacketRef ref(pkt);

  // Construct tagged ARP Request on VLAN 100 asking for 192.168.1.1
  const size_t arp_pkt_len = sizeof(Ethernet) + 4 + sizeof(Arp);
  uint8_t raw[128];
  std::memset(raw, 0, sizeof(raw));

  Ethernet::Address broadcast;
  broadcast.FromString("ff:ff:ff:ff:ff:ff");
  Ethernet::Address sender_mac;
  sender_mac.FromString("02:aa:bb:cc:dd:ee");

  std::memcpy(raw, broadcast.bytes, 6);
  std::memcpy(raw + 6, sender_mac.bytes, 6);
  raw[12] = 0x81;
  raw[13] = 0x00;
  raw[14] = 0x00;
  raw[15] = 100;  // VLAN 100
  raw[16] = 0x08;
  raw[17] = 0x06;  // ARP

  Arp *arp = reinterpret_cast<Arp *>(raw + 18);
  arp->hw_addr = be16_t(Arp::HardwareAddress::kEthernet);
  arp->proto_addr = be16_t(Ethernet::Type::kIpv4);
  arp->hw_addr_length = 6;
  arp->proto_addr_length = 4;
  arp->opcode = be16_t(Arp::Opcode::kRequest);
  arp->sender_hw_addr = sender_mac;
  bess::utils::ParseIpv4Address("192.168.1.100", &arp->sender_ip_addr);
  arp->target_hw_addr = broadcast;
  bess::utils::ParseIpv4Address("192.168.1.1", &arp->target_ip_addr);

  std::memcpy(ref.append(arp_pkt_len), raw, arp_pkt_len);

  PacketBatch batch;
  batch.clear();
  batch.add(ref);
  Task task(vif, nullptr);
  Context ctx;
  ctx.task = &task;
  vif->ProcessBatch(&ctx, &batch);

  // Verify that the ARP Request was transformed into an ARP Reply in-place!
  const Ethernet *eth = ref.head_data<const Ethernet *>();
  const Arp *reply = reinterpret_cast<const Arp *>(eth + 1);

  EXPECT_EQ(be16_t(Arp::Opcode::kReply), reply->opcode);
  Ethernet::Address expected_vif_mac;
  expected_vif_mac.FromString("02:00:00:00:01:01");
  EXPECT_EQ(expected_vif_mac, reply->sender_hw_addr);
  EXPECT_EQ(sender_mac, reply->target_hw_addr);

  be32_t expected_vif_ip;
  bess::utils::ParseIpv4Address("192.168.1.1", &expected_vif_ip);
  EXPECT_EQ(expected_vif_ip, reply->sender_ip_addr);

  bess::PacketFree(pkt);
}

TEST_F(VifTest, LocalNeighborSolicitationResponder) {
  VifArg arg;
  arg.set_default_gate(5);

  auto *iface = arg.add_interfaces();
  iface->set_id(1);
  iface->set_vlan(100);
  iface->set_mac_addr("02:00:00:00:01:01");
  iface->set_ipv6_addr("fe80::1");
  iface->set_route_domain(10);
  iface->set_gate(1);

  Vif *vif = CreateVif(arg);
  ASSERT_NE(nullptr, vif);

  const auto &builders = ModuleBuilder::all_module_builders();
  Module *sink =
      ModuleGraph::CreateModule(builders.find("Sink")->second, "sink_nd", {},
                                nullptr);
  ASSERT_EQ(0, ModuleGraph::ConnectModules(vif, 1, sink, 0));
  bess::metadata::default_pipeline.ComputeMetadataOffsets();
  PlainPacketPool pool(16);
  bess::PacketHandle pkt = pool.Alloc();
  ASSERT_NE(nullptr, pkt);
  PacketRef ref(pkt);

  const Ipv6Address my_ip = ParsedIpv6("fe80::1");
  const Ipv6Address peer_ip = ParsedIpv6("fe80::2");
  Ethernet::Address peer_mac;
  peer_mac.FromString("02:aa:bb:cc:dd:ee");
  std::array<uint8_t, bess::route::kNdFrameSize> ns{};
  ASSERT_EQ(bess::route::kNdFrameSize,
            bess::route::BuildNeighborSolicitation(peer_mac, peer_ip, my_ip,
                                                   ns));

  // Tag the solicitation for VLAN 100; Vif strips the tag, answers, and sends
  // the advertisement out its gate.
  uint8_t raw[128] = {};
  std::memcpy(raw, ns.data(), 12);
  raw[12] = 0x81;
  raw[13] = 0x00;
  raw[14] = 0x00;
  raw[15] = 100;
  std::memcpy(raw + 16, ns.data() + 12, ns.size() - 12);
  const size_t tagged_len = ns.size() + 4;
  std::memcpy(ref.append(tagged_len), raw, tagged_len);

  PacketBatch batch;
  batch.clear();
  batch.add(ref);
  Task task(vif, nullptr);
  Context ctx;
  ctx.task = &task;
  vif->ProcessBatch(&ctx, &batch);

  const auto *eth = ref.head_data<const Ethernet *>();
  const bess::route::NdMessage advertisement = ParsedNd(
      bess::route::ParseNeighborDiscovery(std::span<const uint8_t>(
          ref.head_data<const uint8_t *>(), ref.data_len())));
  EXPECT_EQ(bess::route::NdType::kNeighborAdvertisement, advertisement.type);
  EXPECT_EQ(my_ip, advertisement.source_ip);
  EXPECT_EQ(peer_ip, advertisement.destination_ip);
  EXPECT_EQ(my_ip, advertisement.target_ip);
  EXPECT_TRUE(advertisement.solicited);
  EXPECT_TRUE(advertisement.override);
  Ethernet::Address vif_mac;
  vif_mac.FromString("02:00:00:00:01:01");
  EXPECT_EQ(vif_mac, advertisement.source_mac);
  EXPECT_EQ(peer_mac, eth->dst_addr);
  EXPECT_EQ(vif_mac, eth->src_addr);
  ASSERT_TRUE(advertisement.target_ll.has_value());
  EXPECT_EQ(vif_mac,
            advertisement.target_ll.value_or(Ethernet::Address{}));

  // A duplicate-address-detection solicitation (source ::, no source
  // link-layer option) is 78 bytes. The answer still carries the target
  // link-layer option (RFC 4861 7.2.4: the solicitation's destination is
  // multicast), so Vif grows the packet to the 86-byte ND frame before it
  // emits it to all-nodes with the Solicited flag clear.
  constexpr size_t kDadLen = sizeof(Ethernet) +
                             bess::route::kIpv6HeaderSize +
                             bess::route::kNdMessageSize;
  std::array<uint8_t, kDadLen> dad{};
  ASSERT_EQ(kDadLen, bess::route::internal::WriteIpv6Nd(
                         dad, bess::route::SolicitedNodeMac(my_ip), peer_mac,
                         Ipv6Address{},
                         bess::route::SolicitedNodeAddress(my_ip),
                         bess::route::kNdMessageSize));
  uint8_t *dad_payload =
      dad.data() + sizeof(Ethernet) + bess::route::kIpv6HeaderSize;
  dad_payload[0] =
      static_cast<uint8_t>(bess::route::NdType::kNeighborSolicitation);
  std::memcpy(dad_payload + 8, my_ip.bytes, 16);
  const uint16_t dad_checksum = bess::route::internal::Icmpv6ChecksumSum(
      Ipv6Address{}, bess::route::SolicitedNodeAddress(my_ip),
      std::span<const uint8_t>(dad_payload, bess::route::kNdMessageSize));
  dad_payload[2] = static_cast<uint8_t>(dad_checksum & 0xffu);
  dad_payload[3] = static_cast<uint8_t>(dad_checksum >> 8u);

  bess::PacketHandle dad_pkt = pool.Alloc();
  ASSERT_NE(nullptr, dad_pkt);
  PacketRef dad_ref(dad_pkt);
  uint8_t tagged_dad[128] = {};
  std::memcpy(tagged_dad, dad.data(), 12);
  tagged_dad[12] = 0x81;
  tagged_dad[13] = 0x00;
  tagged_dad[14] = 0x00;
  tagged_dad[15] = 100;
  std::memcpy(tagged_dad + 16, dad.data() + 12, dad.size() - 12);
  std::memcpy(dad_ref.append(dad.size() + 4), tagged_dad, dad.size() + 4);

  PacketBatch dad_batch;
  dad_batch.clear();
  dad_batch.add(dad_ref);
  vif->ProcessBatch(&ctx, &dad_batch);

  EXPECT_EQ(bess::route::kNdFrameSize, dad_ref.data_len());
  const bess::route::NdMessage dad_answer = ParsedNd(
      bess::route::ParseNeighborDiscovery(std::span<const uint8_t>(
          dad_ref.head_data<const uint8_t *>(), dad_ref.data_len())));
  EXPECT_EQ(bess::route::NdType::kNeighborAdvertisement, dad_answer.type);
  EXPECT_FALSE(dad_answer.solicited);
  EXPECT_TRUE(dad_answer.override);
  EXPECT_EQ(bess::route::AllNodesAddress(), dad_answer.destination_ip);
  EXPECT_EQ(bess::route::AllNodesMac(),
            dad_ref.head_data<const Ethernet *>()->dst_addr);
  EXPECT_EQ(vif_mac, dad_answer.source_mac);
  EXPECT_EQ(my_ip, dad_answer.target_ip);
  ASSERT_TRUE(dad_answer.target_ll.has_value());
  EXPECT_EQ(vif_mac, dad_answer.target_ll.value_or(Ethernet::Address{}));

  bess::PacketFree(dad_pkt);
  bess::PacketFree(pkt);
}

// Whether `resource`'s codec says it requires paused workers.
bool RequiresPausedWorkers(const std::string &resource) {
  const bess::dataplane::Resource *r =
      bess::runtime::runtime().transactions().FindResource(resource);
  const bess::framework::ResourceCodec *codec =
      r == nullptr ? nullptr
                   : bess::framework::ResourceBindings::ProcessDefault().Find(*r);
  return codec != nullptr && codec->requires_paused_workers();
}

VifInterfaceKey IfaceKey(uint32_t id) {
  VifInterfaceKey key;
  key.set_id(id);
  return key;
}

// Canonical: lower-case MAC, dotted-decimal address.
VifInterfaceValue IfaceValue() {
  VifInterfaceValue value;
  value.set_vlan(5);
  value.set_mac_addr("02:00:00:00:00:10");
  value.set_ip_addr("10.0.0.10");
  value.set_route_domain(7);
  value.set_gate(1);
  return value;
}

Bytes ToIface() {
  return PacketBuilder()
      .Ether("02:00:00:00:00:10", "02:00:00:00:00:01")
      .Dot1Q(5)
      .IPv4("10.0.0.1", "10.0.0.10")
      .Build();
}

// The interfaces resource (D-129) steers traffic: a frame to the interface's
// (VLAN, MAC) leaves on its gate; erased, it falls back to the default gate.
TEST(VifResourceTest, InterfacesSteerTrafficAndReadBack) {
  ModuleHarness h;
  VifArg arg;
  arg.set_default_gate(0);
  Module *vif = h.Create("Vif", arg);
  ASSERT_NE(nullptr, vif);
  const std::string interfaces = vif->name() + "/interfaces";
  EXPECT_TRUE(RequiresPausedWorkers(interfaces));

  auto out = h.Run(vif, 0, {ToIface()}, {0, 1});
  EXPECT_EQ(1u, out[0].size());
  EXPECT_TRUE(out[1].empty());

  const VifInterfaceKey key = IfaceKey(3);
  const VifInterfaceValue value = IfaceValue();
  ASSERT_EQ("", h.UpsertResource(interfaces, key, value));
  out = h.Run(vif, 0, {ToIface()}, {0, 1});
  EXPECT_TRUE(out[0].empty());
  EXPECT_EQ(1u, out[1].size());
  EXPECT_EQ("", h.ReadBackDiffers(interfaces, {{&key, &value}}));

  // The interface's address is answered for on its VLAN.
  const Bytes request = PacketBuilder()
                            .Ether("ff:ff:ff:ff:ff:ff", "02:00:00:00:00:01")
                            .Dot1Q(5)
                            .Arp(1, "02:00:00:00:00:01", "10.0.0.1",
                                 "00:00:00:00:00:00", "10.0.0.10")
                            .Build();
  out = h.Run(vif, 0, {request}, {0, 1});
  ASSERT_EQ(1u, out[1].size());

  ASSERT_EQ("", h.EraseResource(interfaces, key));
  out = h.Run(vif, 0, {ToIface()}, {0, 1});
  EXPECT_EQ(1u, out[0].size());
  EXPECT_TRUE(out[1].empty());
  EXPECT_EQ("", h.ReadBackDiffers(interfaces, {}));
  EXPECT_NE("", h.EraseResource(interfaces, key));  // not found
}

// What no interface takes leaves with its tag, all of it: a module behind the
// default gate could not tell the VLANs apart without.
TEST(VifResourceTest, AFrameOfNoInterfaceKeepsItsTag) {
  ModuleHarness h;
  VifArg arg;
  arg.set_default_gate(0);
  auto *interface = arg.add_interfaces();
  interface->set_id(1);
  interface->set_vlan(5);
  interface->set_mac_addr("02:00:00:00:00:10");
  interface->set_gate(1);
  Module *vif = h.Create("Vif", arg);
  ASSERT_NE(nullptr, vif);
  const auto frame = [](const char *mac, std::initializer_list<uint16_t> vlans) {
    PacketBuilder b;
    b.Ether(mac, "02:00:00:00:00:01");
    for (const uint16_t vlan : vlans) {
      b.Dot1Q(vlan);
    }
    return b.IPv4("10.0.0.1", "10.0.0.10").Udp(1, 2).Payload("payload").Build();
  };
  const std::vector<Bytes> others = {
      frame("02:00:00:00:00:10", {6}),           // its MAC on another VLAN
      frame("01:00:5e:00:00:05", {5}),           // multicast on its own
      frame("02:00:00:00:00:10", {0x6007}),  // with a priority
      frame("02:00:00:00:00:10", {6, 5}),        // two tags
      frame("02:00:00:00:00:10", {})};           // none
  auto out = h.Run(vif, 0, others, {0, 1});
  EXPECT_TRUE(out[1].empty());
  EXPECT_EQ(others, out[0]);

  // VLAN 0 is a priority on an untagged frame.
  out = h.Run(vif, 0, {frame("ff:ff:ff:ff:ff:ff", {0x6000})}, {0, 1});
  EXPECT_EQ((std::vector<Bytes>{frame("ff:ff:ff:ff:ff:ff", {})}), out[0]);
}

// Zero addresses read back omitted, as a client leaves them out; an upper-case
// MAC reads back in lower case.
TEST(VifResourceTest, InterfacesReadBackCanonically) {
  ModuleHarness h;
  Module *vif = h.Create("Vif", VifArg());
  ASSERT_NE(nullptr, vif);
  const std::string interfaces = vif->name() + "/interfaces";
  VifInterfaceValue bare;
  bare.set_gate(2);
  const VifInterfaceKey bare_key = IfaceKey(1);
  ASSERT_EQ("", h.UpsertResource(interfaces, bare_key, bare));
  VifInterfaceValue upper = IfaceValue();
  upper.set_mac_addr("02:AA:BB:CC:DD:EE");
  upper.set_ipv6_addr("2001:0DB8:0000:0000:0000:0000:0000:0001");
  const VifInterfaceKey upper_key = IfaceKey(2);
  ASSERT_EQ("", h.UpsertResource(interfaces, upper_key, upper));
  VifInterfaceValue lower = upper;
  lower.set_mac_addr("02:aa:bb:cc:dd:ee");
  lower.set_ipv6_addr("2001:db8::1");
  EXPECT_EQ("", h.ReadBackDiffers(interfaces, {{&bare_key, &bare}, {&upper_key, &lower}}));
}

TEST(VifResourceTest, InterfacesRefuseBadKeysAndValues) {
  ModuleHarness h;
  Module *vif = h.Create("Vif", VifArg());
  ASSERT_NE(nullptr, vif);
  const std::string interfaces = vif->name() + "/interfaces";
  EXPECT_NE("", h.UpsertResource(interfaces, IfaceKey(0), IfaceValue()));
  VifInterfaceValue bad = IfaceValue();
  bad.set_vlan(4096);
  EXPECT_NE("", h.UpsertResource(interfaces, IfaceKey(1), bad));
  bad = IfaceValue();
  bad.set_mac_addr("zz:00:00:00:00:00");
  EXPECT_NE("", h.UpsertResource(interfaces, IfaceKey(1), bad));
  bad = IfaceValue();
  bad.set_ip_addr("10.0.0");
  EXPECT_NE("", h.UpsertResource(interfaces, IfaceKey(1), bad));
  bad = IfaceValue();
  bad.set_ipv6_addr("2001:db8::1::2");
  EXPECT_NE("", h.UpsertResource(interfaces, IfaceKey(1), bad));
  bad = IfaceValue();
  bad.set_ipv6_addr("fe80::1%eth0");
  EXPECT_NE("", h.UpsertResource(interfaces, IfaceKey(1), bad));
  bad = IfaceValue();
  bad.set_gate(DROP_GATE + 1);
  EXPECT_NE("", h.UpsertResource(interfaces, IfaceKey(1), bad));
  EXPECT_EQ("", h.ReadBackDiffers(interfaces, {}));
}

// The init argument's interfaces are what the resource reads back.
// The init path is the resource path: a VLAN the codec refuses is refused at
// creation too, not silently masked to another id.
TEST(VifResourceTest, InitRefusesAVlanTheResourceRefuses) {
  VifArg arg;
  auto *iface = arg.add_interfaces();
  iface->set_id(1);
  iface->set_mac_addr("02:00:00:00:00:01");
  iface->set_vlan(4096);
  ModuleHarness h;
  EXPECT_NE("", h.CreateError("Vif", arg));

  iface->set_vlan(4095);  // the largest valid VLAN
  EXPECT_EQ("", h.CreateError("Vif", arg));
}

TEST(VifResourceTest, InitInterfacesAreTheResource) {
  ModuleHarness h;
  VifArg arg;
  VifArg::Interface *init = arg.add_interfaces();
  init->set_id(1);
  init->set_mac_addr("02:00:00:00:00:01");
  init->set_gate(1);
  Module *vif = h.Create("Vif", arg);
  ASSERT_NE(nullptr, vif);
  const std::string interfaces = vif->name() + "/interfaces";

  const VifInterfaceKey init_key = IfaceKey(1);
  VifInterfaceValue init_value;
  init_value.set_mac_addr("02:00:00:00:00:01");
  init_value.set_gate(1);
  EXPECT_EQ("", h.ReadBackDiffers(interfaces, {{&init_key, &init_value}}));
}

// neighbor_gate reads back where it differs from gate, and is checked as gate is.
TEST(VifResourceTest, TheNeighborGateReadsBackWhereItDiffers) {
  ModuleHarness h;
  VifArg arg;
  auto *init = arg.add_interfaces();
  init->set_id(1);
  init->set_gate(1);
  init->set_neighbor_gate(0);  // zero is a gate, not "not given"
  Module *vif = h.Create("Vif", arg);
  ASSERT_NE(nullptr, vif);
  const std::string interfaces = vif->name() + "/interfaces";
  const VifInterfaceKey first_key = IfaceKey(1);
  VifInterfaceValue first;
  first.set_gate(1);
  first.set_neighbor_gate(0);
  EXPECT_EQ("", h.ReadBackDiffers(interfaces, {{&first_key, &first}}));

  const VifInterfaceKey second_key = IfaceKey(2);
  VifInterfaceValue second = IfaceValue();
  second.set_neighbor_gate(second.gate());
  ASSERT_EQ("", h.UpsertResource(interfaces, second_key, second));
  second.clear_neighbor_gate();
  EXPECT_EQ("", h.ReadBackDiffers(interfaces, {{&first_key, &first}, {&second_key, &second}}));

  second.set_neighbor_gate(DROP_GATE);
  EXPECT_EQ("", h.UpsertResource(interfaces, second_key, second));
  second.set_neighbor_gate(DROP_GATE + 1);
  EXPECT_NE("", h.UpsertResource(interfaces, second_key, second));
  init->set_neighbor_gate(DROP_GATE + 1);
  EXPECT_NE("", h.CreateError("Vif", arg));
}

// The metadata names a VIF writes are configuration, so a graph can give its
// VIF and its router matching names without an adapter between them.
TEST_F(VifTest, TheMetadataNamesAreConfiguration) {
  VifArg arg;
  arg.set_vif_id_attr("port_id");
  arg.set_route_domain_attr("vrf");
  Vif *vif = CreateVif(arg);
  ASSERT_NE(nullptr, vif);

  bool wrote_id = false;
  bool wrote_domain = false;
  for (const auto &attr : vif->all_attrs()) {
    if (attr.name == "port_id") {
      wrote_id = true;
      EXPECT_EQ(bess::metadata::Attribute::AccessMode::kWrite, attr.mode);
    }
    if (attr.name == "vrf") {
      wrote_domain = true;
      EXPECT_EQ(bess::metadata::Attribute::AccessMode::kWrite, attr.mode);
    }
    EXPECT_NE("vif_id", attr.name) << "the default name was not registered";
    EXPECT_NE("route_domain", attr.name) << "the default name was not registered";
  }
  EXPECT_TRUE(wrote_id);
  EXPECT_TRUE(wrote_domain);
}

// Interfaces for the shared and truncated-tag tests: id 1 on VLAN 5 (gate 1)
// and id 2 untagged with the same MAC (gate 2), both answering ARP and ND.
// The default gate is 0.
VifArg TwoInterfaces() {
  VifArg arg;
  arg.set_default_gate(0);
  for (const auto &[id, vlan, gate] : {std::tuple{1U, 5U, 1U}, std::tuple{2U, 0U, 2U}}) {
    auto *iface = arg.add_interfaces();
    iface->set_id(id);
    iface->set_vlan(vlan);
    iface->set_mac_addr("02:00:00:00:00:10");
    iface->set_ip_addr("10.0.0.10");
    iface->set_ipv6_addr("fe80::10");
    iface->set_route_domain(7);
    iface->set_gate(gate);
  }
  return arg;
}

Bytes Untagged() {
  return PacketBuilder()
      .Ether("02:00:00:00:00:10", "02:00:00:00:00:01")
      .IPv4("10.0.0.1", "10.0.0.10")
      .Build();
}

// An IPv6 frame to the interface whose next header is `next` and whose first
// payload byte is `type`, `len` bytes in all.
Bytes Ipv6To(const char *dmac, uint8_t next, uint8_t type, size_t len = 86) {
  Bytes frame(len, 0);
  Ethernet::Address mac;
  mac.FromString(dmac);
  std::memcpy(frame.data(), mac.bytes, 6);
  frame[12] = 0x86;
  frame[13] = 0xdd;
  frame[14] = 0x60;
  frame[19] = static_cast<uint8_t>(len - 54);
  frame[20] = next;
  frame[21] = 255;
  if (len > 54) {
    frame[54] = type;
  }
  return frame;
}

Bytes Tagged(const Bytes &frame, uint8_t vlan) {
  Bytes out(frame.begin(), frame.begin() + 12);
  out.insert(out.end(), {0x81, 0x00, 0x00, vlan});
  out.insert(out.end(), frame.begin() + 12, frame.end());
  return out;
}

// The neighbor gate takes the interface's own answers and the ARP and ND
// frames sent to its MAC, tagged or not; everything else of the interface
// leaves on its gate, and an unanswered broadcast is no interface's. Without a
// neighbor gate all of the interface's frames leave on its gate.
TEST(VifSharedTest, TheNeighborGateTakesArpAndNdOffTheTraffic) {
  constexpr const char *kMac = "02:00:00:00:00:10";
  const auto arp = [&](const char *dmac, uint8_t op, uint8_t target) {
    Bytes frame = Ipv6To(dmac, 0, 0, 60);
    std::fill(frame.begin() + 12, frame.end(), 0);
    const uint8_t fixed[] = {0x08, 0x06, 0, 1, 8, 0, 6, 4, 0, op};
    std::copy(std::begin(fixed), std::end(fixed), frame.begin() + 12);
    frame[22] = 2;  // a unicast sender MAC
    frame[27] = 1;
    frame[28] = 10;
    frame[31] = 1;
    frame[38] = 10;
    frame[41] = target;
    return frame;
  };
  std::array<uint8_t, bess::route::kNdFrameSize> ns{};
  Ethernet::Address peer;
  peer.FromString("02:00:00:00:00:01");
  ASSERT_EQ(bess::route::kNdFrameSize,
            bess::route::BuildNeighborSolicitation(peer, ParsedIpv6("fe80::1"),
                                                   ParsedIpv6("fe80::10"), ns));
  enum Where { kTraffic, kNeighbor, kDefault };
  const struct {
    const char *what;
    Bytes frame;
    Where where;
  } cases[] = {
      {"IPv4", Untagged(), kTraffic},
      {"ARP reply from a peer", arp(kMac, 2, 10), kNeighbor},
      {"ARP request to the MAC, another address", arp(kMac, 1, 99), kNeighbor},
      {"ARP request the Vif answers", arp("ff:ff:ff:ff:ff:ff", 1, 10), kNeighbor},
      {"ARP request nobody answers", arp("ff:ff:ff:ff:ff:ff", 1, 99), kDefault},
      {"NS the Vif answers", Bytes(ns.begin(), ns.end()), kNeighbor},
      {"NS, malformed", Ipv6To(kMac, 58, 135), kNeighbor},
      {"NA", Ipv6To(kMac, 58, 136), kNeighbor},
      {"ICMPv6 echo", Ipv6To(kMac, 58, 128), kTraffic},
      {"router advertisement", Ipv6To(kMac, 58, 134), kTraffic},
      {"UDP with an NS type byte", Ipv6To(kMac, 17, 135), kTraffic},
      {"IPv6 that ends before the type", Ipv6To(kMac, 58, 0, 54), kTraffic},
      {"IPv6 that ends at the type", Ipv6To(kMac, 58, 136, 55), kNeighbor},
      {"ARP, cut short", [&] { Bytes f = arp(kMac, 2, 10); f.resize(20); return f; }(), kNeighbor},
      {"NA to another MAC", Ipv6To("02:00:00:00:00:77", 58, 136), kDefault},
  };
  for (const bool given : {true, false}) {
    VifArg arg = TwoInterfaces();  // VLAN 5: gate 1; untagged: gate 2; default 0
    if (given) {
      arg.mutable_interfaces(0)->set_neighbor_gate(3);
      arg.mutable_interfaces(1)->set_neighbor_gate(4);
    }
    ModuleHarness h;
    Module *vif = h.Create("Vif", arg);
    ASSERT_NE(nullptr, vif);
    for (const auto &c : cases) {
      for (const bool tagged : {true, false}) {
        SCOPED_TRACE(std::string(c.what) + (tagged ? ", tagged" : "") +
                     (given ? "" : ", no neighbor gate"));
        gate_idx_t want = 0;
        if (c.where != kDefault) {
          want = tagged ? 1 : 2;
          if (given && c.where == kNeighbor) {
            want += 2;
          }
        }
        auto out = h.Run(vif, 0, {tagged ? Tagged(c.frame, 5) : c.frame}, {0, 1, 2, 3, 4});
        for (gate_idx_t g = 0; g <= 4; g++) {
          EXPECT_EQ(g == want ? 1u : 0u, out[g].size()) << "gate " << g;
        }
      }
    }
  }
}

// One burst, its frames for different interfaces: no frame takes the
// interface of the one before it.
TEST(VifSharedTest, AMixedBurstIsSteeredFrameByFrame) {
  VifArg arg = TwoInterfaces();  // one MAC; VLAN 5: gate 1; untagged: gate 2
  auto *third = arg.add_interfaces();
  third->set_id(3);
  third->set_mac_addr("02:00:00:00:00:11");
  third->set_gate(3);
  ModuleHarness h;
  Module *vif = h.Create("Vif", arg);
  ASSERT_NE(nullptr, vif);

  Bytes other = Untagged(), nobody = Untagged();
  other[5] = 0x11;
  nobody[5] = 0x77;
  const std::pair<Bytes, gate_idx_t> kinds[] = {
      {Tagged(Untagged(), 5), 1}, {Untagged(), 2}, {other, 3},
      {nobody, 0}, {Tagged(Untagged(), 6), 0}, {Tagged(other, 5), 0}};
  // Every ordered pair of kinds occurs, each frame numbered in its last byte.
  std::vector<Bytes> burst;
  std::map<gate_idx_t, std::vector<uint8_t>> want;
  const auto send = [&](const std::pair<Bytes, gate_idx_t> &kind) {
    Bytes frame = kind.first;
    frame.back() = static_cast<uint8_t>(burst.size());
    want[kind.second].push_back(frame.back());
    burst.push_back(std::move(frame));
  };
  const auto run = [&] {
    auto out = h.Run(vif, 0, burst, {0, 1, 2, 3});
    for (gate_idx_t g = 0; g <= 3; g++) {
      std::vector<uint8_t> got;
      for (const auto &frame : out[g]) got.push_back(frame.back());
      EXPECT_EQ(want[g], got) << "gate " << g;
    }
    burst.clear();
    want.clear();
  };
  for (size_t i = 0; i < std::size(kinds); i++) {
    for (size_t j = 0; j < std::size(kinds); j++) {
      if (burst.size() + 2 > bess::PacketBatch::kMaxBurst) {
        run();
      }
      send(kinds[i]);
      send(kinds[j]);
    }
  }
  run();
}

// The type is read in the first segment: a chain that ends before it is
// traffic. A clone goes where its original would.
TEST(VifSharedTest, TheNeighborGateReadsTheFirstSegment) {
  VifArg arg = TwoInterfaces();
  arg.mutable_interfaces(1)->set_neighbor_gate(4);
  ModuleHarness h;
  Module *vif = h.Create("Vif", arg);
  ASSERT_NE(nullptr, vif);
  const Bytes na = Ipv6To("02:00:00:00:00:10", 58, 136);
  for (const auto &[split, gate] : {std::pair{size_t{54}, gate_idx_t{2}},
                                    std::pair{size_t{55}, gate_idx_t{4}}}) {
    auto out = h.RunPackets(vif, 0, {MakePacket(na, split)}, vif, {2, 4});
    EXPECT_EQ(1U, out[gate].size()) << "split " << split;
  }
  bess::PacketHandle original = MakePacket(na);
  auto out = h.RunPackets(vif, 0, {bess::PacketClone(original)}, vif, {2, 4});
  EXPECT_EQ(1U, out[4].size());
  bess::PacketFree(original);
}

// A clone of a frame Vif rewrites in place -- a tagged frame (the strip), an
// ARP request and a Neighbor Solicitation for a local address (the answers)
// -- is copied first; the payload's other holder still reads the frame it
// had (D-153). The old code rewrote the shared bytes.
TEST(VifSharedTest, ASharedFrameIsCopiedBeforeAnInPlaceWrite) {
  ModuleHarness h;
  Module *vif = h.Create("Vif", TwoInterfaces());
  ASSERT_NE(nullptr, vif);

  std::array<uint8_t, bess::route::kNdFrameSize> ns{};
  Ethernet::Address peer_mac;
  peer_mac.FromString("02:00:00:00:00:01");
  ASSERT_EQ(bess::route::kNdFrameSize,
            bess::route::BuildNeighborSolicitation(peer_mac, ParsedIpv6("fe80::1"),
                                                   ParsedIpv6("fe80::10"), ns));
  // Each answer reads the whole request from the first segment, so only the
  // strip is also tried on a chain.
  const struct {
    const char *what;
    Bytes frame;
    gate_idx_t gate;
    std::vector<size_t> splits;
  } cases[] = {
      {"tagged", ToIface(), 1, {0, 30}},
      {"ARP request",
       PacketBuilder()
           .Ether("ff:ff:ff:ff:ff:ff", "02:00:00:00:00:01")
           .Arp(1, "02:00:00:00:00:01", "10.0.0.1", "00:00:00:00:00:00", "10.0.0.10")
           .Build(),
       2,
       {0}},
      {"Neighbor Solicitation", Bytes(ns.begin(), ns.end()), 2, {0}},
  };
  for (const auto &c : cases) {
    for (size_t split : c.splits) {
      bess::PacketHandle original = MakePacket(c.frame, split);
      ASSERT_NE(nullptr, original);
      bess::PacketHandle clone = bess::PacketClone(original);
      ASSERT_NE(nullptr, clone);
      auto out = h.RunPackets(vif, 0, {clone}, vif, {0, 1, 2});
      ASSERT_EQ(1U, out[c.gate].size()) << c.what << ", split " << split;
      EXPECT_NE(c.frame, out[c.gate][0]) << c.what << ", split " << split << ": rewritten";
      EXPECT_EQ(c.frame, PacketBytes(original))
          << c.what << ", split " << split << ": the original is untouched";
      bess::PacketFree(original);
    }
  }
  const Bytes untagged = Untagged();
  auto out = h.Run(vif, 0, {ToIface()}, {1});
  ASSERT_EQ(1U, out[1].size());
  EXPECT_EQ(untagged, out[1][0]) << "the strip itself";
}

// A tagged frame whose first segment ends before the tag and the EtherType
// after it (14-17 bytes, or a chain split there) has no VLAN to steer by: it
// leaves on the default gate as it came. The old code steered it as VLAN 0
// (here interface 2, same MAC, gate 2) with the tag still on.
TEST(VifSharedTest, ATruncatedTagGoesToTheDefaultGate) {
  ModuleHarness h;
  Module *vif = h.Create("Vif", TwoInterfaces());
  ASSERT_NE(nullptr, vif);
  const Bytes tagged = ToIface();

  for (size_t n = 14; n < 18; n++) {
    const Bytes runt(tagged.begin(), tagged.begin() + static_cast<ptrdiff_t>(n));
    auto out = h.Run(vif, 0, {runt}, {0, 1, 2});
    ASSERT_EQ(1U, out[0].size()) << n << " bytes";
    EXPECT_EQ(runt, out[0][0]) << n << " bytes";
  }
  for (size_t split = 14; split < 18; split++) {
    auto out = h.RunPackets(vif, 0, {MakePacket(tagged, split)}, vif, {0, 1, 2});
    ASSERT_EQ(1U, out[0].size()) << "first segment of " << split << " bytes";
    EXPECT_EQ(tagged, out[0][0]) << "first segment of " << split << " bytes";
  }
  auto out = h.RunPackets(vif, 0, {MakePacket(tagged, 18)}, vif, {0, 1, 2});
  ASSERT_EQ(1U, out[1].size()) << "a first segment of 18 bytes is stripped";
  EXPECT_EQ(Untagged(), out[1][0]);
}

}  // namespace
