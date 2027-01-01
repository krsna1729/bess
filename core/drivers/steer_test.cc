// SPDX-License-Identifier: BSD-3-Clause

#include "drivers/steer.h"

#include <gtest/gtest.h>

#include <netinet/in.h>

#include <array>
#include <cstring>
#include <new>
#include <optional>
#include <string>
#include <vector>

namespace bess::drivers {
namespace {

struct Fields {
  uint32_t ethertype = 0;
  std::optional<uint32_t> protocol = std::nullopt, src = std::nullopt, dst = std::nullopt;
};

pb::PMDPortArg Arg(const std::vector<Fields> &rules) {
  pb::PMDPortArg arg;
  for (const Fields &f : rules) {
    auto *r = arg.add_steer();
    r->set_ethertype(f.ethertype);
    if (f.protocol) r->set_protocol(*f.protocol);
    if (f.src) r->set_src_port(*f.src);
    if (f.dst) r->set_dst_port(*f.dst);
  }
  return arg;
}

TEST(SteerTest, AProtocolWithoutAnEthertypeIsARuleForEachIpVersion) {
  const auto got = CompileSteer(Arg({{.ethertype = 0x0806}, {.protocol = 17, .dst = 3784}, {.protocol = 58}}));
  ASSERT_TRUE(got.has_value()) << got.error();
  const std::vector<SteerMatch> want = {
      {.ethertype = 0x0806},
      {.ethertype = 0x0800, .ip = true, .protocol = 17, .dst_port = 3784, .dst_mask = 0xffff},
      {.ethertype = 0x86dd, .ip = true, .protocol = 17, .dst_port = 3784, .dst_mask = 0xffff},
      {.ethertype = 0x86dd, .ip = true, .protocol = 58},
  };
  EXPECT_EQ(want, *got);
}

// A rule that says less than its author meant would take ordinary traffic.
TEST(SteerTest, ARuleThatCannotBeMeantIsRefused) {
  for (const Fields &f : std::vector<Fields>{{},
                                             {.dst = 179},
                                             {.ethertype = 0x0800, .dst = 179},
                                             {.protocol = 58, .dst = 179},
                                             {.ethertype = 0x0806, .protocol = 17},
                                             {.ethertype = 0x10000},
                                             {.protocol = 0},
                                             {.protocol = 89},
                                             {.protocol = 256},
                                             {.ethertype = 0x0800, .protocol = 58},
                                             {.protocol = 6, .src = 65536}}) {
    EXPECT_FALSE(CompileSteer(Arg({f})).has_value())
        << f.ethertype << " " << f.protocol.value_or(0) << " " << f.dst.value_or(0);
  }
  EXPECT_TRUE(CompileSteer(Arg(std::vector<Fields>(kMaxSteerRules, {.ethertype = 0x0806}))).has_value());
  EXPECT_FALSE(CompileSteer(Arg(std::vector<Fields>(kMaxSteerRules + 1, {.ethertype = 0x0806}))).has_value());
}

TEST(SteerTest, APatternNamesOnlyTheFieldsGiven) {
  const SteerPattern bgp({.ethertype = 0x86dd, .ip = true, .protocol = 6, .src_port = 179, .src_mask = 0xffff});
  const rte_flow_item *i = bgp.items();
  EXPECT_EQ(RTE_FLOW_ITEM_TYPE_ETH, i[0].type);
  EXPECT_EQ(RTE_FLOW_ITEM_TYPE_IPV6, i[1].type);
  EXPECT_EQ(nullptr, i[1].spec);
  ASSERT_EQ(RTE_FLOW_ITEM_TYPE_TCP, i[2].type);
  const auto *mask = static_cast<const rte_flow_item_tcp *>(i[2].mask);
  EXPECT_EQ(rte_cpu_to_be_16(179), static_cast<const rte_flow_item_tcp *>(i[2].spec)->hdr.src_port);
  EXPECT_EQ(0xffff, mask->hdr.src_port);
  EXPECT_EQ(0, mask->hdr.dst_port);
  EXPECT_EQ(RTE_FLOW_ITEM_TYPE_END, i[3].type);

  const SteerPattern nd({.ethertype = 0x86dd, .ip = true, .protocol = 58});
  i = nd.items();
  ASSERT_EQ(RTE_FLOW_ITEM_TYPE_IPV6, i[1].type);
  EXPECT_EQ(58, static_cast<const rte_flow_item_ipv6 *>(i[1].spec)->hdr.proto);
  EXPECT_EQ(0xff, static_cast<const rte_flow_item_ipv6 *>(i[1].mask)->hdr.proto);
  EXPECT_EQ(RTE_FLOW_ITEM_TYPE_END, i[2].type);
}

// net_tap refuses a mask with any other bit set, padding and reserved bits too.
TEST(SteerTest, AnItemHasNoStrayBits) {
  alignas(SteerPattern) std::array<unsigned char, sizeof(SteerPattern)> memory;
  memory.fill(0xaa);
  auto *arp = new (memory.data()) SteerPattern({.ethertype = 0x0806});
  std::array<unsigned char, sizeof(rte_flow_item_eth)> want{}, got;
  want[12] = want[13] = 0xff;
  std::memcpy(got.data(), arp->items()[0].mask, got.size());
  EXPECT_EQ(want, got);
  want[12] = 0x08;
  want[13] = 0x06;
  std::memcpy(got.data(), arp->items()[0].spec, got.size());
  EXPECT_EQ(want, got);
  arp->~SteerPattern();
}

}  // namespace
}  // namespace bess::drivers
