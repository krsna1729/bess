// SPDX-License-Identifier: BSD-3-Clause
// The flow rules that put chosen frames on a receive queue of their own
// (PMDPortArg.steer, D-234).

#ifndef BESS_DRIVERS_STEER_H_
#define BESS_DRIVERS_STEER_H_

#include <rte_byteorder.h>
#include <rte_ether.h>
#include <rte_flow.h>

#include <netinet/in.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <expected>
#include <string>
#include <vector>

#include "pb/port_msg.pb.h"

namespace bess::drivers {

inline constexpr size_t kMaxSteerRules = 64;  // PMDPortArg.steer; scale: bounded by configuration

// What one rte_flow rule matches. A rule for both IP versions is two.
struct SteerMatch {
  uint16_t ethertype = 0;
  bool ip = false;        // ethertype is IPv4 or IPv6, and `protocol` counts
  uint8_t protocol = 0;
  uint16_t src_port = 0, src_mask = 0;
  uint16_t dst_port = 0, dst_mask = 0;
  friend bool operator==(const SteerMatch &, const SteerMatch &) = default;
};

inline std::expected<std::vector<SteerMatch>, std::string> CompileSteer(const pb::PMDPortArg &arg) {
  if (static_cast<size_t>(arg.steer_size()) > kMaxSteerRules) {
    return std::unexpected("steer: at most " + std::to_string(kMaxSteerRules) + " rules");
  }
  std::vector<SteerMatch> out;
  for (const pb::PMDPortArg::Steer &rule : arg.steer()) {
    const bool ports = rule.has_src_port() || rule.has_dst_port();
    if (rule.ethertype() > 0xffff || rule.src_port() > 0xffff || rule.dst_port() > 0xffff) {
      return std::unexpected("steer: a field is out of range");
    }
    if (rule.ethertype() == 0 && !rule.has_protocol()) {
      return std::unexpected("steer: a rule needs an ethertype or a protocol");
    }
    // Not any protocol: ixgbe takes an IPv4 rule for another one and matches
    // every protocol it has no name for, and net_tap matches all IP for 0.
    if (rule.has_protocol() && rule.protocol() != IPPROTO_TCP && rule.protocol() != IPPROTO_UDP &&
        rule.protocol() != IPPROTO_ICMPV6) {
      return std::unexpected("steer: the protocol must be 6, 17 or 58");
    }
    if (ports && rule.protocol() != IPPROTO_TCP && rule.protocol() != IPPROTO_UDP) {
      return std::unexpected("steer: a port needs protocol 6 or 17");
    }
    SteerMatch m{.ethertype = static_cast<uint16_t>(rule.ethertype()),
                 .ip = rule.has_protocol(),
                 .protocol = static_cast<uint8_t>(rule.protocol()),
                 .src_port = static_cast<uint16_t>(rule.src_port()),
                 .src_mask = static_cast<uint16_t>(rule.has_src_port() ? 0xffff : 0),
                 .dst_port = static_cast<uint16_t>(rule.dst_port()),
                 .dst_mask = static_cast<uint16_t>(rule.has_dst_port() ? 0xffff : 0)};
    if (!m.ip) {
      out.push_back(m);
      continue;
    }
    if (m.ethertype != 0 && m.ethertype != RTE_ETHER_TYPE_IPV4 && m.ethertype != RTE_ETHER_TYPE_IPV6) {
      return std::unexpected("steer: a protocol needs an IP ethertype, or none");
    }
    if (m.protocol == IPPROTO_ICMPV6) {
      if (m.ethertype == RTE_ETHER_TYPE_IPV4) {
        return std::unexpected("steer: protocol 58 is IPv6's");
      }
      m.ethertype = RTE_ETHER_TYPE_IPV6;
    }
    for (const uint16_t version : {RTE_ETHER_TYPE_IPV4, RTE_ETHER_TYPE_IPV6}) {
      if (m.ethertype == 0 || m.ethertype == version) {
        SteerMatch one = m;
        one.ethertype = version;
        out.push_back(one);
      }
    }
  }
  return out;
}

// `m` as an rte_flow pattern. The items point into this object.
class SteerPattern {
 public:
  explicit SteerPattern(const SteerMatch &m) {
    // Every byte: drivers compare whole items, and clang's {} leaves the
    // Ethernet item's padding and reserved bits as they were.
    for (rte_flow_item_eth *i : {&eth_, &eth_mask_}) std::memset(i, 0, sizeof(*i));
    for (rte_flow_item_ipv6 *i : {&ip6_, &ip6_mask_}) std::memset(i, 0, sizeof(*i));
    for (rte_flow_item_udp *i : {&udp_, &udp_mask_}) std::memset(i, 0, sizeof(*i));
    for (rte_flow_item_tcp *i : {&tcp_, &tcp_mask_}) std::memset(i, 0, sizeof(*i));
    size_t n = 0;
    if (!m.ip) {
      eth_.hdr.ether_type = rte_cpu_to_be_16(m.ethertype);
      eth_mask_.hdr.ether_type = 0xffff;
      items_[n++] = {.type = RTE_FLOW_ITEM_TYPE_ETH, .spec = &eth_, .last = nullptr, .mask = &eth_mask_};
      items_[n] = {.type = RTE_FLOW_ITEM_TYPE_END, .spec = nullptr, .last = nullptr, .mask = nullptr};
      return;
    }
    items_[n++] = {.type = RTE_FLOW_ITEM_TYPE_ETH, .spec = nullptr, .last = nullptr, .mask = nullptr};
    // The transport's own item says the protocol; for ICMPv6 the IP item does.
    const bool tcp = m.protocol == IPPROTO_TCP, udp = m.protocol == IPPROTO_UDP;
    const bool named = tcp || udp;
    if (m.ethertype == RTE_ETHER_TYPE_IPV4) {
      items_[n++] = {.type = RTE_FLOW_ITEM_TYPE_IPV4, .spec = nullptr, .last = nullptr, .mask = nullptr};
    } else {
      ip6_.hdr.proto = m.protocol;
      ip6_mask_.hdr.proto = 0xff;
      items_[n++] = {.type = RTE_FLOW_ITEM_TYPE_IPV6, .spec = named ? nullptr : &ip6_, .last = nullptr,
                     .mask = named ? nullptr : &ip6_mask_};
    }
    const bool any_port = m.src_mask == 0 && m.dst_mask == 0;
    if (udp) {
      udp_.hdr.src_port = rte_cpu_to_be_16(m.src_port);
      udp_.hdr.dst_port = rte_cpu_to_be_16(m.dst_port);
      udp_mask_.hdr.src_port = m.src_mask;
      udp_mask_.hdr.dst_port = m.dst_mask;
      items_[n++] = {.type = RTE_FLOW_ITEM_TYPE_UDP, .spec = any_port ? nullptr : &udp_, .last = nullptr,
                     .mask = any_port ? nullptr : &udp_mask_};
    } else if (tcp) {
      tcp_.hdr.src_port = rte_cpu_to_be_16(m.src_port);
      tcp_.hdr.dst_port = rte_cpu_to_be_16(m.dst_port);
      tcp_mask_.hdr.src_port = m.src_mask;
      tcp_mask_.hdr.dst_port = m.dst_mask;
      items_[n++] = {.type = RTE_FLOW_ITEM_TYPE_TCP, .spec = any_port ? nullptr : &tcp_, .last = nullptr,
                     .mask = any_port ? nullptr : &tcp_mask_};
    }
    items_[n] = {.type = RTE_FLOW_ITEM_TYPE_END, .spec = nullptr, .last = nullptr, .mask = nullptr};
  }
  SteerPattern(const SteerPattern &) = delete;
  SteerPattern &operator=(const SteerPattern &) = delete;

  const rte_flow_item *items() const noexcept { return items_.data(); }

 private:
  rte_flow_item_eth eth_, eth_mask_;
  rte_flow_item_ipv6 ip6_, ip6_mask_;
  rte_flow_item_udp udp_, udp_mask_;
  rte_flow_item_tcp tcp_, tcp_mask_;
  std::array<rte_flow_item, 4> items_{};
};

}  // namespace bess::drivers

#endif  // BESS_DRIVERS_STEER_H_
