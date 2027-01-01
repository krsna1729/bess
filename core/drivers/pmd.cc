// Copyright (c) 2014-2016, The Regents of the University of California.
// Copyright (c) 2016-2017, Nefeli Networks, Inc.
// SPDX-License-Identifier: BSD-3-Clause

#include "pmd.h"

#include <algorithm>
#include <cstdint>
#include <functional>
#include <string>
#include <string_view>
#include <vector>

#include <rte_bus.h>
#include <rte_bus_pci.h>
#include <rte_ethdev.h>

#include "packet_pool.h"
#include "runtime/numa_placement.h"
#include "utils/dpdk_memory.h"
#include "utils/ether.h"
#include "utils/format.h"
#include "utils/netdev.h"

PmdCapabilities PmdCapabilities::FromDeviceInfo(
    const rte_eth_dev_info &dev_info) {
  PmdCapabilities ret;
  ret.rx_scatter =
      (dev_info.rx_offload_capa & RTE_ETH_RX_OFFLOAD_SCATTER) != 0;
  ret.min_mtu =
      dev_info.min_mtu != 0 ? dev_info.min_mtu : RTE_ETHER_MIN_MTU;
  ret.max_mtu = dev_info.max_mtu != 0 ? dev_info.max_mtu
                                     : RTE_ETHER_MAX_JUMBO_FRAME_LEN;
  if (dev_info.max_mtu != UINT16_MAX &&
      dev_info.max_rx_pktlen > dev_info.max_mtu) {
    ret.rx_frame_overhead = dev_info.max_rx_pktlen - dev_info.max_mtu;
  }
  ret.rx_offload_capa = dev_info.rx_offload_capa;
  ret.tx_offload_capa = dev_info.tx_offload_capa;
  ret.tx_queue_offload_capa = dev_info.tx_queue_offload_capa;
  ret.dev_capa = dev_info.dev_capa;
  ret.driver_name = dev_info.driver_name ? dev_info.driver_name : "";
  return ret;
}

bess::packet::TxOffloadCapabilities
PmdCapabilities::ToTxOffloadCapabilities(uint64_t device_tx_offloads,
                                         uint64_t queue_tx_offloads) const {
  const uint64_t device_enabled =
      tx_offload_capa & ~tx_queue_offload_capa & device_tx_offloads;
  const uint64_t queue_enabled =
      tx_offload_capa & tx_queue_offload_capa & queue_tx_offloads;
  const uint64_t effective = device_enabled | queue_enabled;
  const bool gtp_supported = driver_name == "net_ice" ||
                             driver_name == "net_i40e" ||
                             driver_name == "net_iavf";
  return {
      .checksums =
          {
              .ipv4_header =
                  (effective & RTE_ETH_TX_OFFLOAD_IPV4_CKSUM) != 0,
              .udp = (effective & RTE_ETH_TX_OFFLOAD_UDP_CKSUM) != 0,
              .tcp = (effective & RTE_ETH_TX_OFFLOAD_TCP_CKSUM) != 0,
              .outer_ipv4_header =
                  (effective & RTE_ETH_TX_OFFLOAD_OUTER_IPV4_CKSUM) != 0,
              .outer_udp =
                  (effective & RTE_ETH_TX_OFFLOAD_OUTER_UDP_CKSUM) != 0,
          },
      .tunnel_encodings =
          {
              .generic_ip =
                  (device_enabled & RTE_ETH_TX_OFFLOAD_IP_TNL_TSO) != 0,
              .generic_udp =
                  (device_enabled & RTE_ETH_TX_OFFLOAD_UDP_TNL_TSO) != 0,
              .gtp = gtp_supported,
          },
      .multi_segment_tx =
          (effective & RTE_ETH_TX_OFFLOAD_MULTI_SEGS) != 0,
  };
}

uint64_t PmdCapabilities::ConfiguredTxOffloads() const {
  constexpr uint64_t kTxOffloads =
      RTE_ETH_TX_OFFLOAD_IPV4_CKSUM | RTE_ETH_TX_OFFLOAD_UDP_CKSUM |
      RTE_ETH_TX_OFFLOAD_TCP_CKSUM | RTE_ETH_TX_OFFLOAD_OUTER_IPV4_CKSUM |
      RTE_ETH_TX_OFFLOAD_OUTER_UDP_CKSUM | RTE_ETH_TX_OFFLOAD_MULTI_SEGS |
      RTE_ETH_TX_OFFLOAD_IP_TNL_TSO | RTE_ETH_TX_OFFLOAD_UDP_TNL_TSO;
  return tx_offload_capa & ~tx_queue_offload_capa & kTxOffloads;
}


uint64_t PmdCapabilities::EffectiveQueueOffloads(
    bool introspection_succeeded, uint64_t queue_tx_offloads) const {
  if (!introspection_succeeded) {
    return 0;
  }
  return queue_tx_offloads & tx_queue_offload_capa;
}

size_t PmdCapabilities::RxFrameLengthFor(uint32_t mtu) const {
  return static_cast<size_t>(mtu) + rx_frame_overhead;
}

PmdCapabilities::RxMtuSupport PmdCapabilities::RxMtuSupportFor(
    uint32_t mtu, size_t usable_single_mbuf_bytes) const {
  if (mtu < min_mtu) {
    return RxMtuSupport::kBelowDeviceMinMtu;
  }
  if (mtu > max_mtu) {
    return RxMtuSupport::kExceedsDeviceMtu;
  }
  if (RxFrameLengthFor(mtu) <= usable_single_mbuf_bytes) {
    return RxMtuSupport::kSingleMbuf;
  }
  return rx_scatter ? RxMtuSupport::kScatter
                    : RxMtuSupport::kScatterUnsupported;
}

static size_t single_mbuf_rx_capacity(const bess::PacketPool &pool) {
  const size_t data_room = pool.mbuf_data_room_size();
  return data_room > RTE_PKTMBUF_HEADROOM
             ? data_room - RTE_PKTMBUF_HEADROOM
             : 0;
}

// The Toeplitz key that makes the hash symmetric (Woo and Park, "Scalable TCP
// session monitoring with symmetric receive-side scaling", 2012): 0x6d5a
// repeated, so swapping source and destination address and port gives the same
// hash. As long as the device's key.
static uint8_t kSymmetricRssKey[64];

static uint64_t DefaultRssHf(const rte_eth_dev_info &dev_info) {
  return (RTE_ETH_RSS_IP | RTE_ETH_RSS_UDP | RTE_ETH_RSS_TCP |
          RTE_ETH_RSS_SCTP) &
         dev_info.flow_type_rss_offloads;
}

rte_eth_hash_function PMDPort::RssAlgorithm(const rte_eth_dev_info &dev_info,
                                            const RssSettings &rss,
                                            SymmetricRss symmetric) {
  if (!rss.key.empty()) {
    if (dev_info.rss_algo_capa & RTE_ETH_HASH_ALGO_CAPA_MASK(TOEPLITZ)) {
      return RTE_ETH_HASH_FUNCTION_TOEPLITZ;
    }
    return RTE_ETH_HASH_FUNCTION_DEFAULT;
  }
  if (symmetric == SymmetricRss::kFunction) {
    return RTE_ETH_HASH_FUNCTION_SYMMETRIC_TOEPLITZ;
  }
  if (symmetric == SymmetricRss::kKey) {
    return RTE_ETH_HASH_FUNCTION_TOEPLITZ;
  }
  return RTE_ETH_HASH_FUNCTION_DEFAULT;
}

rte_eth_conf PMDPort::DefaultEthConf(const rte_eth_dev_info &dev_info,
                                     int nb_rxq, bool enable_rx_scatter,
                                     SymmetricRss symmetric,
                                     const RssSettings &rss) {
  rte_eth_conf ret = {};

  // RSS spreads several Rx queues, on a device that has it: since DPDK 26.11
  // configure refuses RSS mode with several queues when
  // flow_type_rss_offloads is 0 (vhost, net_ring, af_packet, af_xdp).
  ret.rxmode.mq_mode =
      (nb_rxq > 1 && dev_info.flow_type_rss_offloads != 0) ? RTE_ETH_MQ_RX_RSS
                                                           : RTE_ETH_MQ_RX_NONE;
  ret.rxmode.offloads = 0;
  ret.txmode.offloads =
      PmdCapabilities::FromDeviceInfo(dev_info).ConfiguredTxOffloads();
  if (enable_rx_scatter) {
    ret.rxmode.offloads |= RTE_ETH_RX_OFFLOAD_SCATTER;
  }
  const uint64_t default_hf = DefaultRssHf(dev_info);
  ret.rx_adv_conf.rss_conf = {
      .rss_key = nullptr,
      .rss_key_len = 0,
      .rss_hf = rss.hf != 0 ? rss.hf : default_hf,
      // rte_eth_rss_conf gained this field upstream; DEFAULT (0) preserves
      // prior behavior (drivers picked their own hash algorithm).
      .algorithm = RTE_ETH_HASH_FUNCTION_DEFAULT,
  };
  if (!rss.key.empty()) {
    // The caller owns the key vector; it lives for the port's lifetime, and a
    // driver may read this pointer again when the device restarts.
    ret.rx_adv_conf.rss_conf.rss_key = const_cast<uint8_t *>(rss.key.data());
    ret.rx_adv_conf.rss_conf.rss_key_len = static_cast<uint8_t>(rss.key.size());
    // Pin Toeplitz only where the device advertises it; otherwise keep the
    // driver default and report that fact through applied RSS state.
    ret.rx_adv_conf.rss_conf.algorithm =
        RssAlgorithm(dev_info, rss, symmetric);
  } else if (symmetric != SymmetricRss::kNone) {
    // The key is pinned in both modes, so two ports of one driver hash alike
    // (a driver's default key may differ per port).
    for (size_t i = 0; i < sizeof(kSymmetricRssKey); i += 2) {
      kSymmetricRssKey[i] = 0x6d;
      kSymmetricRssKey[i + 1] = 0x5a;
    }
    ret.rx_adv_conf.rss_conf.rss_key = kSymmetricRssKey;
    ret.rx_adv_conf.rss_conf.rss_key_len = dev_info.hash_key_size;
    ret.rx_adv_conf.rss_conf.algorithm =
        RssAlgorithm(dev_info, rss, symmetric);
  }

  return ret;
}

std::expected<PMDPort::RssSettings, std::string> PMDPort::ParseRssConfig(
    const bess::pb::PMDPortArg &arg, const rte_eth_dev_info &dev_info,
    int num_rxq) {
  RssSettings out;
  if (arg.symmetric_rss() && (!arg.rss_key().empty() || arg.rss_hf() != 0)) {
    return std::unexpected(
        "rss_key/rss_hf cannot be combined with symmetric_rss");
  }
  const bool has_explicit =
      !arg.rss_key().empty() || arg.rss_hf() != 0 || !arg.rss_reta().empty();
  if (has_explicit && num_rxq <= 1) {
    return std::unexpected(
        "explicit RSS configuration requires at least two receive queues");
  }
  if (has_explicit && dev_info.flow_type_rss_offloads == 0) {
    return std::unexpected("the device advertises no RSS hash fields");
  }
  if (!arg.rss_key().empty()) {
    if (dev_info.hash_key_size == 0) {
      return std::unexpected("the device has no settable RSS hash key");
    }
    if (arg.rss_key().size() != dev_info.hash_key_size) {
      return std::unexpected(
          "rss_key has " + std::to_string(arg.rss_key().size()) +
          " bytes; the device needs " + std::to_string(dev_info.hash_key_size));
    }
    out.key.assign(arg.rss_key().begin(), arg.rss_key().end());
  }
  if (arg.rss_hf() != 0) {
    if ((arg.rss_hf() & ~dev_info.flow_type_rss_offloads) != 0) {
      return std::unexpected("rss_hf has bits the device does not advertise");
    }
    out.hf = arg.rss_hf();
  }
  if (!arg.rss_reta().empty()) {
    out.reta.reserve(arg.rss_reta().size());
    for (uint32_t q : arg.rss_reta()) {
      if (q >= static_cast<uint32_t>(num_rxq)) {
        return std::unexpected("rss_reta names queue " + std::to_string(q) +
                               "; only " + std::to_string(num_rxq) +
                               " receive queues exist");
      }
      out.reta.push_back(static_cast<uint16_t>(q));
    }
  }
  return out;
}

// What the device can do for a symmetric hash: a settable key is required in
// both modes (the key is pinned so ports hash alike).
static PMDPort::SymmetricRss SymmetricRssOf(const rte_eth_dev_info &dev_info) {
  if (dev_info.hash_key_size == 0 || dev_info.hash_key_size > sizeof(kSymmetricRssKey)) {
    return PMDPort::SymmetricRss::kNone;
  }
  if (dev_info.rss_algo_capa & RTE_ETH_HASH_ALGO_CAPA_MASK(SYMMETRIC_TOEPLITZ)) {
    return PMDPort::SymmetricRss::kFunction;
  }
  if (dev_info.rss_algo_capa & RTE_ETH_HASH_ALGO_CAPA_MASK(TOEPLITZ)) {
    return PMDPort::SymmetricRss::kKey;
  }
  return PMDPort::SymmetricRss::kNone;
}

static bool SetReta(dpdk_port_t port_id, const rte_eth_dev_info &dev_info,
                    const std::vector<uint16_t> &queues) {
  const uint16_t size = dev_info.reta_size;
  if (size == 0 || queues.size() != size) {
    return false;
  }
  const size_t groups =
      (size + RTE_ETH_RETA_GROUP_SIZE - 1) / RTE_ETH_RETA_GROUP_SIZE;
  std::vector<rte_eth_rss_reta_entry64> reta(groups);
  for (uint16_t i = 0; i < size; i++) {
    rte_eth_rss_reta_entry64 &group = reta[i / RTE_ETH_RETA_GROUP_SIZE];
    group.mask |= uint64_t{1} << (i % RTE_ETH_RETA_GROUP_SIZE);
    group.reta[i % RTE_ETH_RETA_GROUP_SIZE] = queues[i];
  }
  return rte_eth_dev_rss_reta_update(port_id, reta.data(), size) == 0;
}

// Builds the redirection table queue = entry % queues (drivers fill their
// default differently).
static std::vector<uint16_t> RoundRobinReta(const rte_eth_dev_info &dev_info,
                                            int num_rxq) {
  std::vector<uint16_t> queues(dev_info.reta_size);
  for (size_t i = 0; i < queues.size(); i++) {
    queues[i] = static_cast<uint16_t>(i % num_rxq);
  }
  return queues;
}
Port::RssConfig PMDPort::AppliedRssConfig(
    const RssSettings &rss, bool symmetric_rss, SymmetricRss mode, int num_rxq,
    const rte_eth_dev_info &dev_info, uint64_t default_hf,
    uint32_t algorithm, bool pinned) {
  Port::RssConfig out;
  out.key = rss.key;
  if (out.key.empty() && symmetric_rss && mode != SymmetricRss::kNone &&
      dev_info.hash_key_size <= sizeof(kSymmetricRssKey)) {
    out.key.assign(kSymmetricRssKey,
                   kSymmetricRssKey + dev_info.hash_key_size);
  }
  out.hf = num_rxq > 1 && dev_info.flow_type_rss_offloads != 0
               ? (rss.hf != 0 ? rss.hf : default_hf)
               : 0;
  out.algorithm = algorithm;
  if (!rss.reta.empty()) {
    out.reta = rss.reta;
  } else if (pinned) {
    out.reta = RoundRobinReta(dev_info, num_rxq);
  }
  return out;
}
CommandResponse PMDPort::SettleRss() {
  rss_signature_ = 0;
  applied_rss_ = {};
  const int num_rxq = num_queues[PACKET_DIR_INC];
  rte_eth_dev_info dev_info;
  if (rte_eth_dev_info_get(dpdk_port_id_, &dev_info) != 0) {
    if (!rss_.reta.empty()) {
      return CommandFailure(
          EIO, "rte_eth_dev_info_get() failed while applying rss_reta");
    }
    if (num_rxq > 1 && (symmetric_rss_ || rss_.custom())) {
      return CommandFailure(
          EIO, "rte_eth_dev_info_get() failed while checking RSS layout");
    }
    return CommandSuccess();
  }
  const uint64_t default_hf = DefaultRssHf(dev_info);
  if (!symmetric_rss_ && !rss_.custom() && steer_.empty()) {
    applied_rss_.hf =
        num_rxq > 1 && dev_info.flow_type_rss_offloads != 0 ? default_hf : 0;
    return CommandSuccess();
  }
  const PMDPort::SymmetricRss mode =
      symmetric_rss_ && num_rxq > 1 ? SymmetricRssOf(dev_info)
                                    : SymmetricRss::kNone;
  const rte_eth_hash_function algorithm = RssAlgorithm(dev_info, rss_, mode);
  bool pinned = false;
  if (!rss_.reta.empty()) {
    if (dev_info.reta_size == 0 || rss_.reta.size() != dev_info.reta_size) {
      return CommandFailure(
          EINVAL, "rss_reta has %zu entries; the device has %u",
          rss_.reta.size(), static_cast<unsigned>(dev_info.reta_size));
    }
    if (!SetReta(dpdk_port_id_, dev_info, rss_.reta)) {
      return CommandFailure(
          EIO, "rss_reta: the device refused the redirection table");
    }
    pinned = true;
  } else if ((symmetric_rss_ || !steer_.empty()) && num_rxq > 1) {
    const std::vector<uint16_t> queues = RoundRobinReta(dev_info, HashedQueues());
    pinned = SetReta(dpdk_port_id_, dev_info, queues);
    if (!pinned) {
      LOG(WARNING) << "PMDPort " << name()
                   << ": no redirection table could be set;"
                   << (symmetric_rss_ ? " per-worker state across ports will be refused" : "")
                   << (steer_.empty() ? "" : " ordinary traffic also reaches the steered queue");
    }
  }
  applied_rss_ = AppliedRssConfig(rss_, symmetric_rss_, mode, num_rxq,
                                  dev_info, default_hf,
                                  static_cast<uint32_t>(algorithm), pinned);
  if (!steer_.empty() && pinned && rss_.reta.empty()) {
    applied_rss_.reta = RoundRobinReta(dev_info, HashedQueues());
    if (dev_info.reta_size < 8 * HashedQueues() && dev_info.reta_size % HashedQueues() != 0) {
      LOG(WARNING) << "PMDPort " << name() << ": a redirection table of " << dev_info.reta_size
                   << " entries spreads ordinary traffic unevenly over " << HashedQueues()
                   << " queues; mlx5 makes a larger one for a number of receive queues that is not a power of two";
    }
  }
  if (num_rxq <= 1) {
    return CommandSuccess();
  }
  // Two ports agree when everything that picks the queue agrees; an unpinned
  // redirection table is the driver's own, so it only agrees with itself.
  const uint64_t hf = applied_rss_.hf;
  std::string facts =
      std::string(dev_info.driver_name ? dev_info.driver_name : "?") + "/" +
      std::to_string(static_cast<int>(mode)) + "/" +
      std::to_string(dev_info.hash_key_size) + "/" + std::to_string(hf) + "/" +
      std::to_string(HashedQueues()) + "/" +
      (pinned ? "reta" + std::to_string(dev_info.reta_size)
              : "own" + std::to_string(dpdk_port_id_));
  if (!symmetric_rss_ && rss_.key.empty()) {
    // The driver's default key can differ per port; no other port can claim
    // the same signature.
    facts += "/ownkey" + std::to_string(dpdk_port_id_);
  }
  if (!rss_.key.empty()) {
    facts += "/key";
    facts.append(reinterpret_cast<const char *>(rss_.key.data()),
                 rss_.key.size());
    facts += "/algo" + std::to_string(static_cast<uint32_t>(algorithm));
  }
  if (!rss_.reta.empty()) {
    facts += "/map";
    for (uint16_t q : rss_.reta) {
      facts.push_back(static_cast<char>(q & 0xff));
      facts.push_back(static_cast<char>(q >> 8));
    }
  }
  for (const bess::drivers::SteerMatch &m : steer_) {
    facts += bess::utils::Format("/steer%x:%u:%u:%u:%u:%u", m.ethertype, m.protocol, m.src_port,
                                 m.src_mask, m.dst_port, m.dst_mask);
  }
  rss_signature_ = std::hash<std::string>{}(facts) | 1;  // never 0
  return CommandSuccess();
}

void PMDPort::InstallSteer() {
  if (steer_.empty()) {
    return;
  }
  const rte_flow_attr ingress{.ingress = 1};
  const rte_flow_action_queue queue{.index = static_cast<uint16_t>(num_queues[PACKET_DIR_INC] - 1)};
  const rte_flow_action actions[] = {{.type = RTE_FLOW_ACTION_TYPE_QUEUE, .conf = &queue},
                                     {.type = RTE_FLOW_ACTION_TYPE_END, .conf = nullptr}};
  for (const bess::drivers::SteerMatch &m : steer_) {
    rte_flow_error error{};
    rte_flow *flow = rte_flow_create(dpdk_port_id_, &ingress, bess::drivers::SteerPattern(m).items(),
                                     actions, &error);
    if (flow != nullptr) {
      steered_.push_back(flow);
      continue;
    }
    LOG(WARNING) << bess::utils::Format(
        "PMDPort %s: the device does not steer ethertype 0x%04x protocol %u source port %u "
        "destination port %u: %s",
        name().c_str(), m.ethertype, m.protocol, m.src_port, m.dst_port,
        error.message != nullptr ? error.message : rte_strerror(rte_errno));
  }
  LOG(INFO) << "PMDPort " << name() << ": the device steers " << steered_.size() << " of "
            << steer_.size() << " rules to queue " << queue.index;
}

void PMDPort::RemoveSteer() {
  for (rte_flow *flow : steered_) {
    rte_flow_error error{};
    if (rte_flow_destroy(dpdk_port_id_, flow, &error) != 0) {
      LOG(WARNING) << "PMDPort " << name() << ": a steering rule stays: "
                   << (error.message != nullptr ? error.message : rte_strerror(rte_errno));
    }
  }
  steered_.clear();
}

CommandResponse PMDPort::ConfigureDevice(dpdk_port_t port_id,
                                          const rte_eth_dev_info &dev_info,
                                          bool enable_rx_scatter) {
  std::array<uint64_t, MAX_QUEUES_PER_DIR> configured_queue_offloads{};
  const int num_rxq = num_queues[PACKET_DIR_INC];
  const int num_txq = num_queues[PACKET_DIR_OUT];

  // Descriptor rings and buffers live on the memory node whatever node the
  // device is on (D-123): there is one packet pool, and it is there.
  const int sid = bess::utils::MemoryNode();
  bess::PacketPool *pool = bess::PacketPool::GetDefaultPool();
  if (!pool) {
    return CommandFailure(ENODEV, "No default packet pool");
  }

  const SymmetricRss symmetric =
      symmetric_rss_ && num_rxq > 1 ? SymmetricRssOf(dev_info) : SymmetricRss::kNone;
  rte_eth_conf eth_conf =
      DefaultEthConf(dev_info, num_rxq, enable_rx_scatter, symmetric, rss_);
  eth_conf.lpbk_mode = loopback_ ? 1 : 0;

  int ret = rte_eth_dev_configure(port_id, num_rxq, num_txq, &eth_conf);
  if (ret != 0) {
    return CommandFailure(-ret, "rte_eth_dev_configure() failed");
  }
  const uint64_t configured_device_offloads = eth_conf.txmode.offloads;

  rte_eth_rxconf eth_rxconf = dev_info.default_rxconf;
  eth_rxconf.rx_drop_en = 1;

  for (int i = 0; i < num_rxq; i++) {
    ret = rte_eth_rx_queue_setup(port_id, i, queue_size[PACKET_DIR_INC], sid,
                                 &eth_rxconf, pool->pool());
    if (ret != 0) {
      return CommandFailure(-ret, "rte_eth_rx_queue_setup() failed");
    }
  }

  for (int i = 0; i < num_txq; i++) {
    ret = rte_eth_tx_queue_setup(port_id, i, queue_size[PACKET_DIR_OUT], sid,
                                 nullptr);
    if (ret != 0) {
      return CommandFailure(-ret, "rte_eth_tx_queue_setup() failed");
    }
    rte_eth_txq_info queue_info{};
    const int queue_info_ret = rte_eth_tx_queue_info_get(port_id, i,
                                                         &queue_info);
    configured_queue_offloads[i] = capabilities_.EffectiveQueueOffloads(
        queue_info_ret == 0,
        queue_info_ret == 0 ? queue_info.conf.offloads : 0);
    configured_queue_offloads[i] &= ~configured_device_offloads;
  }

  rte_eth_promiscuous_enable(port_id);
  if (vlan_offload_mask_) {
    ret = rte_eth_dev_set_vlan_offload(port_id, vlan_offload_mask_);
    if (ret != 0) {
      return CommandFailure(-ret, "rte_eth_dev_set_vlan_offload() failed");
    }
  }

  tx_device_offloads_enabled_ = configured_device_offloads;
  tx_queue_offloads_enabled_ = configured_queue_offloads;
  rx_scatter_enabled_ = enable_rx_scatter;
  return CommandSuccess();
}

void PMDPort::InitDriver() {
  dpdk_port_t num_dpdk_ports = rte_eth_dev_count_avail();

  LOG(INFO) << static_cast<int>(num_dpdk_ports)
            << " DPDK PMD ports have been recognized:";

  for (dpdk_port_t i = 0; i < num_dpdk_ports; i++) {
    rte_eth_dev_info dev_info;
    if (rte_eth_dev_info_get(i, &dev_info) != 0) {
      LOG(WARNING) << "rte_eth_dev_info_get(" << static_cast<int>(i)
                   << ") failed";
      continue;
    }

    bess::utils::Ethernet::Address lladdr;
    rte_eth_macaddr_get(i, reinterpret_cast<rte_ether_addr *>(lladdr.bytes));

    int numa_node = rte_eth_dev_socket_id(static_cast<int>(i));

    std::string pci_info;
    if (dev_info.device) {
      const rte_bus *bus = rte_bus_find_by_device(dev_info.device);
      if (bus && !strcmp(rte_bus_name(bus), "pci")) {
        // struct rte_pci_device is opaque in the public API now (only
        // exposed to driver-SDK builds), so vendor/device IDs aren't
        // reachable here anymore. The device's name string is already
        // the PCI address for PCI devices (e.g. "0000:03:00.0"), which
        // covers what this log line actually needs.
        pci_info = bess::utils::Format("%s  ", rte_dev_name(dev_info.device));
      }
    }

    LOG(INFO) << "DPDK port_id " << static_cast<int>(i) << " ("
              << dev_info.driver_name << ")   RXQ " << dev_info.max_rx_queues
              << " TXQ " << dev_info.max_tx_queues << "  " << lladdr.ToString()
              << "  " << pci_info << " numa_node " << numa_node;
  }
}

// Find a port attached to DPDK by its integral id.
// returns 0 and sets *ret_port_id to "port_id" if the port is valid and
// available.
// returns > 0 on error.
static CommandResponse find_dpdk_port_by_id(dpdk_port_t port_id,
                                            dpdk_port_t *ret_port_id) {
  if (port_id >= RTE_MAX_ETHPORTS) {
    return CommandFailure(EINVAL, "Invalid port id %d", port_id);
  }
  // rte_eth_devices[] is no longer part of the public API (struct rte_bus /
  // rte_pci_device are opaque now; direct port-state array indexing went
  // with it) -- rte_eth_dev_is_valid_port() is the current public
  // equivalent of the old ATTACHED check.
  if (!rte_eth_dev_is_valid_port(port_id)) {
    return CommandFailure(ENODEV, "Port id %d is not available", port_id);
  }

  *ret_port_id = port_id;
  return CommandSuccess();
}

// Find a port attached to DPDK by its PCI address.
// returns 0 and sets *ret_port_id to the port_id of the port at PCI address
// "pci" if it is valid and available. *ret_hot_plugged is set to true if the
// device was attached to DPDK as a result of calling this function.
// returns > 0 on error.
static CommandResponse find_dpdk_port_by_pci_addr(const std::string &pci,
                                                  dpdk_port_t *ret_port_id,
                                                  bool *ret_hot_plugged) {
  dpdk_port_t port_id = DPDK_PORT_UNKNOWN;

  if (pci.length() == 0) {
    return CommandFailure(EINVAL, "No PCI address specified");
  }

  rte_pci_addr addr;
  if (rte_pci_addr_parse(pci.c_str(), &addr) != 0) {
    return CommandFailure(EINVAL,
                          "PCI address must be like "
                          "dddd:bb:dd.ff or bb:dd.ff");
  }

  const rte_bus *bus = nullptr;

  // struct rte_pci_device is opaque in the public API now, so its ->addr
  // field isn't reachable for rte_pci_addr_cmp() here. Use DPDK's own
  // canonical PCI-name formatter (PCI_PRI_FMT: "%.4x:%.2x:%.2x.%x", NOT
  // "%08x:%02x:%02x.%02x" -- domain is 4 hex digits and function is
  // unpadded) and compare against rte_dev_name() instead, which returns
  char target_name[RTE_ETH_NAME_MAX_LEN];
  rte_pci_device_name(&addr, target_name, sizeof(target_name));

  dpdk_port_t num_dpdk_ports = rte_eth_dev_count_avail();
  for (dpdk_port_t i = 0; i < num_dpdk_ports; i++) {
    rte_eth_dev_info dev_info;
    if (rte_eth_dev_info_get(i, &dev_info) != 0) {
      continue;
    }

    if (dev_info.device) {
      bus = rte_bus_find_by_device(dev_info.device);
      if (bus && !strcmp(rte_bus_name(bus), "pci")) {
        if (strcmp(target_name, rte_dev_name(dev_info.device)) == 0) {
          port_id = i;
          break;
        }
      }
    }
  }

  // If still not found, maybe the device has not been attached yet
  if (port_id == DPDK_PORT_UNKNOWN) {
    int ret;
    char name[RTE_ETH_NAME_MAX_LEN];
    // Use the same canonical formatter as target_name above.
    // rte_eth_dev_get_port_by_name() below does an exact string match
    // against the port's real (canonically-formatted) name, so this must
    // match precisely, not just be something rte_pci_addr_parse() accepts.
    rte_pci_device_name(&addr, name, sizeof(name));

    ret = rte_eal_hotplug_add("pci", name, "");
    if (ret < 0) {
      return CommandFailure(ENODEV, "Cannot attach PCI device %s", name);
    }
    ret = rte_eth_dev_get_port_by_name(name, &port_id);
    if (ret < 0) {
      return CommandFailure(ENODEV, "Cannot find port id for PCI device %s",
                            name);
    }
    *ret_hot_plugged = true;
  }

  *ret_port_id = port_id;
  return CommandSuccess();
}

// Find a DPDK vdev by name.
// returns 0 and sets *ret_port_id to the port_id of "vdev" if it is valid and
// available. *ret_hot_plugged is set to true if the device was attached to
// DPDK as a result of calling this function.
// returns > 0 on error.
static CommandResponse find_dpdk_vdev(const std::string &vdev,
                                      dpdk_port_t *ret_port_id,
                                      bool *ret_hot_plugged) {
  dpdk_port_t port_id = DPDK_PORT_UNKNOWN;

  if (vdev.length() == 0) {
    return CommandFailure(EINVAL, "No vdev specified");
  }

  int ret = rte_dev_probe(vdev.c_str());
  if (ret < 0) {
    return CommandFailure(ENODEV, "Cannot attach vdev %s", vdev.c_str());
  }

  rte_dev_iterator iterator;
  RTE_ETH_FOREACH_MATCHING_DEV(port_id, vdev.c_str(), &iterator) {
    LOG(INFO) << "port id: " << port_id << "matches vdev: " << vdev;
    rte_eth_iterator_cleanup(&iterator);
    break;
  }

  *ret_hot_plugged = true;
  *ret_port_id = port_id;
  return CommandSuccess();
}

RxMarkNegotiation ClassifyRxMarkNegotiation(int ret, uint64_t features) {
  if (ret == -ENOTSUP) {
    return RxMarkNegotiation::kAssumed;
  }
  if (ret != 0) {
    return RxMarkNegotiation::kFailed;
  }
  return (features & kRxMetadataUserMark) != 0 ? RxMarkNegotiation::kGranted
                                               : RxMarkNegotiation::kRefused;
}

CommandResponse PMDPort::Init(const bess::pb::PMDPortArg &arg) {
  dpdk_port_t ret_port_id = DPDK_PORT_UNKNOWN;
  rte_eth_dev_info dev_info;

  int ret;

  CommandResponse err;
  switch (arg.port_case()) {
    case bess::pb::PMDPortArg::kPortId: {
      err = find_dpdk_port_by_id(arg.port_id(), &ret_port_id);
      break;
    }
    case bess::pb::PMDPortArg::kPci: {
      err = find_dpdk_port_by_pci_addr(arg.pci(), &ret_port_id, &hot_plugged_);
      break;
    }
    case bess::pb::PMDPortArg::kVdev: {
      err = find_dpdk_vdev(arg.vdev(), &ret_port_id, &hot_plugged_);
      break;
    }
    default:
      return CommandFailure(EINVAL, "No port specified");
  }

  if (err.error().code() != 0) {
    return err;
  }

  if (ret_port_id == DPDK_PORT_UNKNOWN) {
    return CommandFailure(ENOENT, "Port not found");
  }

  /* Use defaut rx/tx configuration as provided by PMD drivers,
   * with minor tweaks */
  ret = rte_eth_dev_info_get(ret_port_id, &dev_info);
  if (ret != 0) {
    return CommandFailure(-ret, "rte_eth_dev_info_get() failed");
  }

  capabilities_ = PmdCapabilities::FromDeviceInfo(dev_info);
  loopback_ = arg.loopback();
  auto steer = bess::drivers::CompileSteer(arg);
  if (!steer) {
    return CommandFailure(EINVAL, "%s", steer.error().c_str());
  }
  steer_ = std::move(*steer);
  if (!steer_.empty() && num_queues[PACKET_DIR_INC] < 2) {
    return CommandFailure(EINVAL, "steer: needs at least two receive queues");
  }
  if (!steer_.empty() && arg.symmetric_rss()) {
    return CommandFailure(EINVAL,
                          "steer: not with symmetric_rss: a rule may match one direction of a "
                          "connection, and the other then reaches another queue");
  }
  if (!arg.link_from().empty()) {
    if (std::string_view(dev_info.driver_name ?: "") != "net_tap") {
      return CommandFailure(EINVAL, "link_from: only a net_tap vdev can follow a link");
    }
    if (arg.link_from() == name()) {
      return CommandFailure(EINVAL, "link_from: a port cannot follow its own link");
    }
    link_from_ = arg.link_from();
    if_index_ = static_cast<int>(dev_info.if_index);
  }
  symmetric_rss_ = arg.symmetric_rss();
  auto parsed_rss = ParseRssConfig(arg, dev_info, num_queues[PACKET_DIR_INC]);
  if (!parsed_rss) {
    return CommandFailure(EINVAL, "%s", parsed_rss.error().c_str());
  }
  rss_ = std::move(*parsed_rss);
  if (symmetric_rss_ && num_queues[PACKET_DIR_INC] > 1 &&
      SymmetricRssOf(dev_info) == SymmetricRss::kNone) {
    return CommandFailure(ENOTSUP,
                          "symmetric_rss: the device offers neither a symmetric Toeplitz "
                          "hash nor a Toeplitz hash with a settable key");
  }
  // D-185: the negotiated result takes effect at configure, so it precedes
  // the first rte_eth_dev_configure() (DPDK refuses it afterwards, -EBUSY).
  if (arg.rx_mark()) {
    const char *driver = dev_info.driver_name ?: "unknown";
    uint64_t features = kRxMetadataUserMark;
    ret = rte_eth_rx_metadata_negotiate(ret_port_id, &features);
    switch (ClassifyRxMarkNegotiation(ret, features)) {
      case RxMarkNegotiation::kGranted:
        break;
      case RxMarkNegotiation::kAssumed:
        LOG(INFO) << "PMDPort " << name() << ": rx_mark: " << driver
                  << " does not negotiate RX metadata (ENOTSUP); MARK delivery "
                     "is assumed, as DPDK specifies";
        break;
      case RxMarkNegotiation::kRefused:
        return CommandFailure(ENOTSUP,
                              "rx_mark: the device cannot deliver MARK (%s cleared "
                              "RTE_ETH_RX_METADATA_USER_MARK)",
                              driver);
      case RxMarkNegotiation::kFailed:
        return CommandFailure(-ret, "rx_mark: rte_eth_rx_metadata_negotiate() failed%s",
                              ret == -EBUSY ? ": the device was configured before, and "
                                              "negotiation must precede the first configure"
                                            : "");
    }
  }
  vlan_offload_mask_ =
      (arg.vlan_offload_rx_strip() ? RTE_ETH_VLAN_STRIP_OFFLOAD : 0) |
      (arg.vlan_offload_rx_filter() ? RTE_ETH_VLAN_FILTER_OFFLOAD : 0) |
      (arg.vlan_offload_rx_qinq() ? RTE_ETH_VLAN_EXTEND_OFFLOAD : 0);

  bess::PacketPool *pool = bess::PacketPool::GetDefaultPool();
  if (!pool) {
    return CommandFailure(ENODEV, "No default packet pool");
  }

  const size_t usable_single_mbuf_bytes = single_mbuf_rx_capacity(*pool);
  const auto rx_mtu_support = capabilities_.RxMtuSupportFor(
      conf_.mtu, usable_single_mbuf_bytes);
  if (rx_mtu_support ==
      PmdCapabilities::RxMtuSupport::kBelowDeviceMinMtu) {
    return CommandFailure(EINVAL, "mtu %u is below PMD min_mtu %u", conf_.mtu,
                          capabilities_.min_mtu);
  }
  if (rx_mtu_support ==
      PmdCapabilities::RxMtuSupport::kExceedsDeviceMtu) {
    return CommandFailure(EINVAL, "mtu %u exceeds PMD max_mtu %u", conf_.mtu,
                          capabilities_.max_mtu);
  }
  if (rx_mtu_support ==
      PmdCapabilities::RxMtuSupport::kScatterUnsupported) {
    return CommandFailure(
        EINVAL,
        "mtu %u requires RX frame length %zu, exceeds usable single-mbuf "
        "RX capacity %zu and PMD does not support RX scatter",
        conf_.mtu, capabilities_.RxFrameLengthFor(conf_.mtu),
        usable_single_mbuf_bytes);
  }
  const bool enable_rx_scatter =
      rx_mtu_support == PmdCapabilities::RxMtuSupport::kScatter;

  // Let DPDK clamp the requested descriptor counts to each PMD's
  // min/max/align limits in one call. The old hand-rolled code here only
  // handled min/max and ignored nb_align, which several PMDs enforce (a
  // later queue_setup() failure rather than a silent adjustment).
  // queue_size is size_t but the ethdev API is uint16_t throughout
  // (queue_setup takes uint16_t too), so clamp to UINT16_MAX first to
  // avoid truncation on the narrowing conversion.
  uint16_t nb_rx_desc = static_cast<uint16_t>(
      std::min(queue_size[PACKET_DIR_INC], static_cast<size_t>(UINT16_MAX)));
  uint16_t nb_tx_desc = static_cast<uint16_t>(
      std::min(queue_size[PACKET_DIR_OUT], static_cast<size_t>(UINT16_MAX)));
  const uint16_t old_rx_desc = nb_rx_desc;
  const uint16_t old_tx_desc = nb_tx_desc;

  ret = rte_eth_dev_adjust_nb_rx_tx_desc(ret_port_id, &nb_rx_desc, &nb_tx_desc);
  if (ret != 0) {
    return CommandFailure(-ret, "rte_eth_dev_adjust_nb_rx_tx_desc() failed");
  }

  if (nb_rx_desc != old_rx_desc) {
    LOG(WARNING) << "adjusting RX queue size from " << old_rx_desc << " to "
                 << nb_rx_desc;
  }
  if (nb_tx_desc != old_tx_desc) {
    LOG(WARNING) << "adjusting TX queue size from " << old_tx_desc << " to "
                 << nb_tx_desc;
  }
  queue_size[PACKET_DIR_INC] = nb_rx_desc;
  queue_size[PACKET_DIR_OUT] = nb_tx_desc;

  err = ConfigureDevice(ret_port_id, dev_info, enable_rx_scatter);
  if (err.error().code() != 0) {
    return err;
  }

  ret = rte_eth_dev_start(ret_port_id);
  if (ret != 0) {
    return CommandFailure(-ret, "rte_eth_dev_start() failed");
  }
  dpdk_port_id_ = ret_port_id;
  CommandResponse status = SettleRss();
  if (status.error().code() != 0) {
    const int stop_ret = rte_eth_dev_stop(ret_port_id);
    if (stop_ret != 0) {
      LOG(WARNING) << "PMDPort " << name()
                   << ": rte_eth_dev_stop() failed after RSS setup failure: "
                   << rte_strerror(-stop_ret);
    }
    dpdk_port_id_ = DPDK_PORT_UNKNOWN;
    return status;
  }
  InstallSteer();

  // A device on another node works; its DMA and descriptor traffic cross the
  // interconnect. Diagnosed once, here, and visible on the port (D-123).
  const int device_node = rte_eth_dev_socket_id(ret_port_id);
  const int memory_node = bess::runtime::MemoryNode();
  numa_node_ = device_node < 0 ? -1 : device_node;
  cross_numa_ = bess::runtime::ClassifyDevice(device_node, memory_node) ==
                bess::runtime::DeviceNuma::kCross;
  if (cross_numa_) {
    LOG(WARNING) << "PMDPort " << name() << " ("
                 << (dev_info.device ? rte_dev_name(dev_info.device) : "no device")
                 << ") is on NUMA node " << device_node
                 << ", bessd's memory node is " << memory_node
                 << ": cross-NUMA: DMA and descriptor traffic cross the "
                    "interconnect. Run bessd with --numa_node="
                 << device_node << ", or one bessd per node.";
  }

  rte_eth_macaddr_get(dpdk_port_id_,
                      reinterpret_cast<rte_ether_addr *>(conf_.mac_addr.bytes));

  // Reset hardware stat counters, as they may still contain previous data
  CollectStats(true);

  conf_state_degraded_ = false;
  driver_ = dev_info.driver_name ?: "unknown";

  return CommandSuccess();
}

bool PMDPort::HasActiveOutputUsers() const {
  for (queue_t qid = 0; qid < num_queues[PACKET_DIR_OUT]; qid++) {
    if (users[PACKET_DIR_OUT][qid] != nullptr) {
      return true;
    }
  }
  return false;
}

CommandResponse PMDPort::UpdateConfWithOps(const Conf &conf,
                                            bool need_rx_reconfigure,
                                            bool enable_rx_scatter,
                                            const UpdateConfOps &ops) {
  const Conf old_conf = conf_;
  const bool old_rx_scatter_enabled = rx_scatter_enabled_;
  const uint64_t old_rss_signature = rss_signature_;
  const Port::RssConfig old_applied_rss = applied_rss_;
  const bool mtu_requested = old_conf.mtu != conf.mtu && conf.mtu != 0;
  const bool mac_requested = old_conf.mac_addr != conf.mac_addr &&
                             !conf.mac_addr.IsZero();
  bool rx_reconfigure_attempted = false;
  bool rx_reconfigure_applied = false;
  bool mtu_update_attempted = false;
  bool mtu_update_applied = false;
  bool mac_update_attempted = false;
  bool mac_update_applied = false;
  bool mtu_restore_ok = true;
  bool mac_restore_ok = true;
  bool rx_restore_ok = true;

  int ret = ops.stop();
  if (ret != 0) {
    return CommandFailure(-ret, "rte_eth_dev_stop() failed");
  }

  CommandResponse resp = CommandSuccess();
  if (need_rx_reconfigure) {
    rx_reconfigure_attempted = true;
    resp = ops.configure_rx(enable_rx_scatter);
    if (resp.error().code() != 0) {
      goto restart;
    }
    rx_reconfigure_applied = true;
  }

  if (mtu_requested) {
    mtu_update_attempted = true;
    ret = ops.set_mtu(conf.mtu);
    if (ret != 0) {
      resp = CommandFailure(-ret, "rte_eth_dev_set_mtu() failed");
      goto restart;
    }
    mtu_update_applied = true;
  }

  if (mac_requested) {
    mac_update_attempted = true;
    rte_ether_addr tmp;
    rte_ether_addr_copy(
        reinterpret_cast<const rte_ether_addr *>(&conf.mac_addr.bytes), &tmp);
    ret = ops.set_mac(&tmp);
    if (ret != 0) {
      resp = CommandFailure(-ret, "rte_eth_dev_default_mac_addr_set() failed");
      goto restart;
    }
    mac_update_applied = true;
  }

  if (conf.admin_up) {
    ret = ops.start();
    if (ret != 0) {
      resp = CommandFailure(-ret, "rte_eth_dev_start() failed");
      goto restart;
    }
    resp = ops.settle_rss();
    if (resp.error().code() != 0) {
      const int stop_ret = ops.stop();
      if (stop_ret != 0) {
        conf_ = old_conf;
        conf_.admin_up = false;
        if (rx_reconfigure_applied) {
          rx_scatter_enabled_ = enable_rx_scatter;
        }
        if (mtu_update_applied) {
          conf_.mtu = conf.mtu;
        }
        if (mac_update_applied) {
          conf_.mac_addr = conf.mac_addr;
        }
        conf_state_degraded_ = true;
        rss_signature_ = 0;
        applied_rss_ = {};
        return CommandFailure(EIO, "RSS update failed and device stop failed");
      }
      goto restart;
    }
  }

  conf_ = old_conf;
  if (mtu_requested) {
    conf_.mtu = conf.mtu;
  }
  if (mac_requested) {
    conf_.mac_addr = conf.mac_addr;
  }
  conf_.admin_up = conf.admin_up;
  if (need_rx_reconfigure) {
    rx_scatter_enabled_ = enable_rx_scatter;
  }
  conf_state_degraded_ = false;
  return CommandSuccess();

restart:
  if (rx_reconfigure_attempted) {
    CommandResponse restore = ops.configure_rx(old_rx_scatter_enabled);
    rx_restore_ok = restore.error().code() == 0;
  }

  if (mtu_update_attempted) {
    ret = ops.set_mtu(old_conf.mtu);
    mtu_restore_ok = ret == 0;
  }

  if (mac_update_attempted) {
    if (old_conf.mac_addr.IsZero()) {
      mac_restore_ok = false;
    } else {
      rte_ether_addr old_mac;
      rte_ether_addr_copy(
          reinterpret_cast<const rte_ether_addr *>(&old_conf.mac_addr.bytes),
          &old_mac);
      ret = ops.set_mac(&old_mac);
      mac_restore_ok = ret == 0;
    }
  }

  bool admin_restore_ok = true;
  bool settle_restore_ok = true;
  if (old_conf.admin_up) {
    ret = ops.start();
    admin_restore_ok = ret == 0;
    if (admin_restore_ok) {
      CommandResponse settle = ops.settle_rss();
      settle_restore_ok = settle.error().code() == 0;
    }
  }

  const bool rss_restored_fresh =
      old_conf.admin_up && admin_restore_ok && settle_restore_ok;
  const uint64_t recovered_rss_signature =
      old_conf.admin_up ? (rss_restored_fresh ? rss_signature_ : 0)
                        : old_rss_signature;
  if (!rx_restore_ok || !mtu_restore_ok || !mac_restore_ok ||
      !admin_restore_ok || !settle_restore_ok) {
    conf_ = old_conf;
    conf_.admin_up = false;
    if (rx_reconfigure_attempted) {
      if (rx_restore_ok) {
        rx_scatter_enabled_ = old_rx_scatter_enabled;
      } else if (rx_reconfigure_applied) {
        rx_scatter_enabled_ = enable_rx_scatter;
      }
    }
    if (mtu_update_applied && !mtu_restore_ok) {
      conf_.mtu = conf.mtu;
    }
    if (mac_update_applied && !mac_restore_ok) {
      conf_.mac_addr = conf.mac_addr;
    }
    conf_state_degraded_ = true;
    rss_signature_ = recovered_rss_signature;
    if (!old_conf.admin_up) {
      applied_rss_ = old_applied_rss;
    } else if (!rss_restored_fresh) {
      applied_rss_ = {};
    }
    return CommandFailure(EIO, "PMD update failed and state recovery failed");
  }

  conf_ = old_conf;
  rx_scatter_enabled_ = old_rx_scatter_enabled;
  conf_state_degraded_ = false;
  rss_signature_ = recovered_rss_signature;
  if (!old_conf.admin_up) {
    applied_rss_ = old_applied_rss;
  }
  return resp;
}

CommandResponse PMDPort::UpdateConf(const Conf &conf) {
  if (conf_state_degraded_) {
    return CommandFailure(EIO,
                          "PMD configuration state is degraded; reinitialize "
                          "the port before updating it");
  }

  bool need_rx_reconfigure = false;
  bool enable_rx_scatter = rx_scatter_enabled_;
  rte_eth_dev_info dev_info = {};

  // Validate all configuration that can be rejected before stopping the
  // device. A rejected request must not interrupt an otherwise running port.
  if (conf_.mtu != conf.mtu && conf.mtu != 0) {
    bess::PacketPool *pool = bess::PacketPool::GetDefaultPool();
    if (!pool) {
      return CommandFailure(ENODEV, "No default packet pool");
    }

    const size_t usable_single_mbuf_bytes = single_mbuf_rx_capacity(*pool);
    const auto rx_mtu_support = capabilities_.RxMtuSupportFor(
        conf.mtu, usable_single_mbuf_bytes);
    if (rx_mtu_support ==
        PmdCapabilities::RxMtuSupport::kBelowDeviceMinMtu) {
      return CommandFailure(EINVAL, "mtu %u is below PMD min_mtu %u", conf.mtu,
                            capabilities_.min_mtu);
    }
    if (rx_mtu_support ==
        PmdCapabilities::RxMtuSupport::kExceedsDeviceMtu) {
      return CommandFailure(EINVAL, "mtu %u exceeds PMD max_mtu %u", conf.mtu,
                            capabilities_.max_mtu);
    }
    if (rx_mtu_support ==
        PmdCapabilities::RxMtuSupport::kScatterUnsupported) {
      return CommandFailure(
          EINVAL,
          "mtu %u requires RX frame length %zu, exceeds usable single-mbuf "
          "RX capacity %zu and PMD does not support RX scatter",
          conf.mtu, capabilities_.RxFrameLengthFor(conf.mtu),
          usable_single_mbuf_bytes);
    }

    enable_rx_scatter =
        rx_mtu_support == PmdCapabilities::RxMtuSupport::kScatter;
    if (enable_rx_scatter != rx_scatter_enabled_) {
      if (HasActiveOutputUsers()) {
        return CommandFailure(
            EBUSY,
            "cannot change RX scatter while an output module owns a TX queue");
      }
      int ret = rte_eth_dev_info_get(dpdk_port_id_, &dev_info);
      if (ret != 0) {
        return CommandFailure(-ret, "rte_eth_dev_info_get() failed");
      }
      need_rx_reconfigure = true;
    }
  }

  UpdateConfOps ops;
  ops.stop = [this] {
    RemoveSteer();
    const int stopped = rte_eth_dev_stop(dpdk_port_id_);
    if (stopped != 0) {
      InstallSteer();  // it still runs
    }
    return stopped;
  };
  ops.start = [this] { return rte_eth_dev_start(dpdk_port_id_); };
  ops.set_mtu = [this](uint32_t mtu) {
    return rte_eth_dev_set_mtu(dpdk_port_id_, mtu);
  };
  ops.set_mac = [this](rte_ether_addr *mac) {
    return rte_eth_dev_default_mac_addr_set(dpdk_port_id_, mac);
  };
  ops.configure_rx = [this, &dev_info](bool enable) {
    return ConfigureDevice(dpdk_port_id_, dev_info, enable);
  };
  ops.settle_rss = [this] {
    CommandResponse settled = SettleRss();
    if (settled.error().code() == 0) {
      InstallSteer();
    }
    return settled;
  };
  return UpdateConfWithOps(conf, need_rx_reconfigure, enable_rx_scatter, ops);
}

void PMDPort::DeInit() {
  RemoveSteer();
  rte_eth_dev_stop(dpdk_port_id_);

  if (hot_plugged_) {
    rte_eth_dev_info dev_info = {};
    if (rte_eth_dev_info_get(dpdk_port_id_, &dev_info) != 0) {
      LOG(WARNING) << "rte_eth_dev_info_get("
                   << static_cast<int>(dpdk_port_id_) << ") failed";
      // fall through: dev_info.device is left null, so the existing
      // "no device" handling below still runs rte_eth_dev_close().
    }

    char name[RTE_ETH_NAME_MAX_LEN];
    int ret;

    if (dev_info.device) {
      const rte_bus *bus = rte_bus_find_by_device(dev_info.device);
      if (rte_eth_dev_get_name_by_port(dpdk_port_id_, name, sizeof(name)) == 0) {
        rte_eth_dev_close(dpdk_port_id_);
        ret = rte_eal_hotplug_remove(rte_bus_name(bus), name);
        if (ret < 0) {
          LOG(WARNING) << "rte_eal_hotplug_remove("
                       << static_cast<int>(dpdk_port_id_)
                       << ") failed: " << rte_strerror(-ret);
        }
        return;
      } else {
        LOG(WARNING) << "rte_eth_dev_get_name failed for port"
                     << static_cast<int>(dpdk_port_id_);
      }
    } else {
      LOG(WARNING) << "rte_eth_def_info_get failed for port"
                   << static_cast<int>(dpdk_port_id_);
    }

    rte_eth_dev_close(dpdk_port_id_);
  }
}

void PMDPort::CollectStats(bool reset) {
  if (reset) {
    rte_eth_stats_reset(dpdk_port_id_);
    return;
  }

  rte_eth_stats stats;
  int ret = rte_eth_stats_get(dpdk_port_id_, &stats);
  if (ret < 0) {
    LOG(ERROR) << "rte_eth_stats_get(" << static_cast<int>(dpdk_port_id_)
               << ") failed: " << rte_strerror(-ret);
    return;
  }

  VLOG(1) << bess::utils::Format(
      "PMD port %d: ipackets %" PRIu64 " opackets %" PRIu64 " ibytes %" PRIu64
      " obytes %" PRIu64 " imissed %" PRIu64 " ierrors %" PRIu64
      " oerrors %" PRIu64 " rx_nombuf %" PRIu64,
      dpdk_port_id_, stats.ipackets, stats.opackets, stats.ibytes, stats.obytes,
      stats.imissed, stats.ierrors, stats.oerrors, stats.rx_nombuf);

  port_stats_.inc.dropped = stats.imissed;

  // NOTE:
  // - if link is down, tx bytes won't increase
  // - if destination MAC address is incorrect, rx pkts won't increase
  port_stats_.inc.packets = stats.ipackets;
  port_stats_.inc.bytes = stats.ibytes;
  port_stats_.out.packets = stats.opackets;
  port_stats_.out.bytes = stats.obytes;

  // Per-queue software stats (rte_eth_stats::q_ipackets/q_ibytes/q_errors/
  // q_opackets/q_obytes) were removed from DPDK's generic stats struct
  // upstream -- they were never supported by all PMDs to begin with (see
  // the driver exclusion list this replaced). Per-queue counters are still
  // available per-PMD through rte_eth_xstats_get() with driver-specific
  // named counters (e.g. "rx_q0_packets"), but that needs a real
  // xstats-name-to-id lookup and cache, not a mechanical field rename, so
  // it's left as follow-up work; queue_stats[][] simply stays at zero for
  // now, same as it already did for the drivers above.
}

int PMDPort::RecvPackets(queue_t qid, bess::PacketHandle *pkts, int cnt) {
  return rte_eth_rx_burst(dpdk_port_id_, qid, pkts, cnt);
}

int PMDPort::SendPackets(queue_t qid, bess::PacketHandle *pkts, int cnt) {
  int sent = rte_eth_tx_burst(dpdk_port_id_, qid, pkts, cnt);
  auto &stats = queue_stats[PACKET_DIR_OUT][qid];
  int dropped = cnt - sent;
  stats.dropped += dropped;
  stats.requested_hist[cnt]++;
  stats.actual_hist[sent]++;
  stats.diff_hist[dropped]++;
  return sent;
}

bess::packet::TxOffloadCapabilities PMDPort::GetTxOffloadCapabilities()
    const {
  const size_t queue_count = num_queues[PACKET_DIR_OUT];
  if (queue_count == 0 || queue_count > MAX_QUEUES_PER_DIR) {
    return {};
  }
  auto common = GetTxOffloadCapabilities(0);
  for (size_t index = 1; index < queue_count; index++) {
    const auto queue =
        GetTxOffloadCapabilities(static_cast<queue_t>(index));
    common.checksums.ipv4_header &= queue.checksums.ipv4_header;
    common.checksums.udp &= queue.checksums.udp;
    common.checksums.tcp &= queue.checksums.tcp;
    common.checksums.outer_ipv4_header &= queue.checksums.outer_ipv4_header;
    common.checksums.outer_udp &= queue.checksums.outer_udp;
    common.tunnel_encodings.generic_ip &= queue.tunnel_encodings.generic_ip;
    common.tunnel_encodings.generic_udp &= queue.tunnel_encodings.generic_udp;
    common.tunnel_encodings.gtp &= queue.tunnel_encodings.gtp;
    common.multi_segment_tx &= queue.multi_segment_tx;
  }
  return common;
}

bess::packet::TxOffloadCapabilities PMDPort::GetTxOffloadCapabilities(
    queue_t qid) const {
  if (qid >= num_queues[PACKET_DIR_OUT] || qid >= MAX_QUEUES_PER_DIR) {
    return {};
  }
  return capabilities_.ToTxOffloadCapabilities(
      tx_device_offloads_enabled_, tx_queue_offloads_enabled_[qid]);
}

Port::LinkStatus PMDPort::GetLinkStatus() {
  rte_eth_link status = {};
  // rte_eth_link_get() may block up to 9 seconds, so use _nowait() variant.
  int ret = rte_eth_link_get_nowait(dpdk_port_id_, &status);
  if (ret != 0) {
    LOG(WARNING) << "rte_eth_link_get_nowait("
                 << static_cast<int>(dpdk_port_id_)
                 << ") failed: " << rte_strerror(-ret);
  }

  return LinkStatus{.speed = status.link_speed,
                    .full_duplex = static_cast<bool>(status.link_duplex),
                    .autoneg = static_cast<bool>(status.link_autoneg),
                    .link_up = static_cast<bool>(status.link_status)};
}

// The carrier, not rte_eth_dev_set_link_down(): that takes the interface down,
// and Linux then forgets its IPv6 addresses and its routes.
void PMDPort::SetCarrier(bool up) {
  if (carrier_ == up) {
    return;
  }
  const int ret = bess::utils::SetCarrier(if_index_, up);
  if (ret != 0) {
    LOG(WARNING) << "PMDPort " << name() << ": carrier " << (up ? "on" : "off")
                 << " failed: " << rte_strerror(-ret);
  }
  carrier_ = up;  // also when it failed: once per change, not ten a second
}

ADD_DRIVER(PMDPort, "pmd_port", "DPDK poll mode driver")
