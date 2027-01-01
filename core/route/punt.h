// SPDX-License-Identifier: BSD-3-Clause

#ifndef BESS_ROUTE_PUNT_H_
#define BESS_ROUTE_PUNT_H_

#include <algorithm>
#include <array>
#include <charconv>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <optional>
#include <span>
#include <string>
#include <system_error>
#include <vector>

#include "packet_parse.h"
#include "route/l3_packet.h"
#include "utils/arp.h"
#include "utils/ether.h"
#include "utils/ip.h"

namespace bess::route {

// Which frames a node hands to its host's stack (D-232): those for its own
// interfaces, by address, and of those the ones a rule names. It runs on
// frames the fast path has already refused (a Router's punt gates, a frame no
// Vif admits), never in front of it.
//
// A rule is a conjunction of header fields and a source prefix, the form a
// NIC's flow rules take. What becomes of a frame (a gate, a rate, a counter) is the caller's.

// One interface of the node, as its host sees it.
struct PuntInterface {
  utils::Ethernet::Address mac{};
  std::vector<utils::be32_t> ipv4;
  std::vector<utils::Ipv6Address> ipv6;  // not the link-local one: always its own
};

// What a frame is, read once.
struct PuntFrame {
  uint16_t ethertype = 0;
  // Of an IP frame. `parsed` has no ports for a later fragment.
  bool ip = false;
  bool fragment = false;  // the first or a later one
  uint8_t hop_limit = 0;  // the TTL or the hop limit
  packet::ParsedFrame parsed;
};

// A frame a rule can name: untagged (the VLAN is the Vif's to remove) and, if
// IP or ARP, well-formed. `frame` is the first segment, `total` the length.
inline std::optional<PuntFrame> ReadPuntFrame(std::span<const uint8_t> frame,
                                              size_t total) noexcept {
  constexpr size_t kEth = sizeof(utils::Ethernet);
  PuntFrame out;
  const packet::ParseStatus status = packet::ParseFrame(frame, out.parsed, total);
  if (frame.size() < kEth || status == packet::ParseStatus::kMalformed) {
    return std::nullopt;
  }
  out.ethertype = reinterpret_cast<const utils::Ethernet *>(frame.data())->ether_type.value();
  if (out.ethertype == utils::Ethernet::kVlan || out.ethertype == utils::Ethernet::kQinQ) {
    return std::nullopt;
  }
  if (status == packet::ParseStatus::kNotIp) {
    if (out.ethertype == utils::Ethernet::kArp && frame.size() < kEth + sizeof(utils::Arp)) {
      return std::nullopt;
    }
    return out;
  }
  const bool ipv6 = out.parsed.l3 == packet::L3Kind::kIpv6;
  out.ip = true;
  out.fragment = status == packet::ParseStatus::kFragment || out.parsed.first_fragment;
  out.hop_limit = frame[kEth + (ipv6 ? 7 : 8)];
  return out;
}

// Whether the frame, read as `read`, is that of interface `k` of `node`. A frame
// to another station is not. A packet to this station may be for any of the
// node's addresses, as a host takes it: a peer reaches a loopback so. Of ARP
// and Neighbor Discovery:
//
//   - a reply, and an ARP request that announces its sender (RFC 5227 2.3),
//     are: the host keeps neighbors of its own;
//   - a request for an address in `ipv4` or `ipv6` is only with
//     `requests`, when no responder in the graph answers it;
//   - a solicitation of a link-local address is: the host made that address.
//
// A group frame (broadcast or multicast) may be several interfaces', so a
// caller asks about each interface of the link it arrived on.
inline bool IsForInterface(std::span<const uint8_t> frame, const PuntFrame &read,
                           std::span<const PuntInterface> node, size_t k,
                           bool requests) noexcept {
  const PuntInterface &interface = node[k];
  constexpr size_t kEth = sizeof(utils::Ethernet);
  const auto &eth = *reinterpret_cast<const utils::Ethernet *>(frame.data());
  const bool group = (eth.dst_addr.bytes[0] & 1u) != 0;
  if (!group && eth.dst_addr != interface.mac) {
    return false;
  }
  const auto has4 = [](const PuntInterface &i, const void *address) {
    return std::ranges::any_of(i.ipv4, [&](const utils::be32_t &own) {
      return std::memcmp(&own, address, sizeof(own)) == 0;
    });
  };
  const auto has6 = [](const PuntInterface &i, const utils::Ipv6Address &address) {
    return std::ranges::find(i.ipv6, address) != i.ipv6.end();
  };
  if (read.ethertype == utils::Ethernet::kArp) {
    const auto &arp = *reinterpret_cast<const utils::Arp *>(frame.data() + kEth);
    if (arp.opcode.value() == utils::Arp::kReply) {
      return true;
    }
    return arp.opcode.value() == utils::Arp::kRequest &&
           (arp.sender_ip_addr == arp.target_ip_addr ||
            (requests && has4(interface, &arp.target_ip_addr)));
  }
  if (!read.ip) {
    return true;  // LLDP, IS-IS: no address to check but the MAC
  }
  if (read.parsed.l3 == packet::L3Kind::kIpv4) {
    const uint8_t *dst = read.parsed.dst.data();
    constexpr uint8_t kBroadcast[4] = {255, 255, 255, 255};
    if (group) {
      return has4(interface, dst) || (dst[0] & 0xf0u) == 0xe0u ||
             std::memcmp(dst, kBroadcast, sizeof(kBroadcast)) == 0;
    }
    return std::ranges::any_of(node, [&](const PuntInterface &i) { return has4(i, dst); });
  }
  utils::Ipv6Address dst;
  std::memcpy(dst.bytes, read.parsed.dst.data(), sizeof(dst.bytes));
  if (read.parsed.protocol == kIpv6NextHeaderIcmpv6 && read.hop_limit == kNdHopLimit &&
      read.parsed.icmp_type == static_cast<uint8_t>(NdType::kNeighborSolicitation)) {
    constexpr size_t kTarget = 8;  // after the type, code, checksum and reserved bytes
    const size_t at = read.parsed.l4_offset + kTarget;
    utils::Ipv6Address target;
    if (read.fragment || at + sizeof(target.bytes) > frame.size()) {
      return false;
    }
    std::memcpy(target.bytes, frame.data() + at, sizeof(target.bytes));
    return target.IsLinkLocal() || (requests && has6(interface, target));
  }
  if (group) {
    return has6(interface, dst) || dst.IsLinkLocal() || dst.IsMulticast();
  }
  return dst.IsLinkLocal() ||
         std::ranges::any_of(node, [&](const PuntInterface &i) { return has6(i, dst); });
}

// An IPv4 or IPv6 prefix, as the addresses of a ParsedFrame are stored.
struct PuntPrefix {
  // "192.0.2.0/24" or "2001:db8::/32"; what lies past the length is ignored.
  static std::optional<PuntPrefix> Parse(const std::string &text) {
    PuntPrefix out;
    const size_t slash = text.find('/');
    unsigned length = 0;
    const char *end = text.data() + text.size();
    if (slash == std::string::npos || slash + 1 == text.size()) {
      return std::nullopt;
    }
    const auto [stop, error] = std::from_chars(text.data() + slash + 1, end, length);
    if (error != std::errc{} || stop != end) {
      return std::nullopt;
    }
    utils::be32_t v4;
    if (const auto v6 = utils::ParseIpv6Address(text.substr(0, slash))) {
      out.l3 = packet::L3Kind::kIpv6;
      std::memcpy(out.address.data(), v6->bytes, sizeof(v6->bytes));
    } else if (utils::ParseIpv4Address(text.substr(0, slash), &v4)) {
      out.l3 = packet::L3Kind::kIpv4;
      std::memcpy(out.address.data(), &v4, sizeof(v4));
    } else {
      return std::nullopt;
    }
    if (length > (out.l3 == packet::L3Kind::kIpv6 ? 128u : 32u)) {
      return std::nullopt;
    }
    for (size_t i = 0; i < out.mask.size(); i++) {
      const unsigned bits = std::min(length, 8u);
      out.mask[i] = static_cast<uint8_t>(0xff00u >> bits);
      out.address[i] &= out.mask[i];
      length -= bits;
    }
    return out;
  }

  bool Holds(packet::L3Kind kind, std::span<const uint8_t, 16> ip) const noexcept {
    bool same = kind == l3;
    for (size_t i = 0; i < mask.size(); i++) {
      same &= (ip[i] & mask[i]) == address[i];
    }
    return same;
  }

  packet::L3Kind l3{};
  std::array<uint8_t, 16> address{};
  std::array<uint8_t, 16> mask{};
};

// The fields a rule names; an absent one (0 for `ethertype`) matches anything.
struct PuntMatch {
  uint16_t ethertype = 0;
  std::optional<uint8_t> protocol;
  std::optional<PuntPrefix> source;
  // TCP or UDP. A later fragment has no ports: no rule that names one matches.
  std::optional<uint16_t> src_port;
  std::optional<uint16_t> dst_port;
  std::optional<uint8_t> hop_limit;
  bool fragment = false;  // only fragments
};

inline bool Matches(const PuntMatch &match, const PuntFrame &frame) noexcept {
  const bool ports = frame.parsed.l4 == packet::L4Kind::kTcp ||
                     frame.parsed.l4 == packet::L4Kind::kUdp;
  return (match.ethertype == 0 || match.ethertype == frame.ethertype) &&
         (!match.protocol || (frame.ip && *match.protocol == frame.parsed.protocol)) &&
         (!match.source ||
          (frame.ip && match.source->Holds(frame.parsed.l3, frame.parsed.src))) &&
         (!match.src_port || (ports && *match.src_port == frame.parsed.src_port)) &&
         (!match.dst_port || (ports && *match.dst_port == frame.parsed.dst_port)) &&
         (!match.hop_limit || (frame.ip && *match.hop_limit == frame.hop_limit)) &&
         (!match.fragment || frame.fragment);
}

}  // namespace bess::route

#endif  // BESS_ROUTE_PUNT_H_
