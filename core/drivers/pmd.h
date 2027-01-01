// Copyright (c) 2014-2016, The Regents of the University of California.
// Copyright (c) 2016-2017, Nefeli Networks, Inc.
// SPDX-License-Identifier: BSD-3-Clause

#ifndef BESS_DRIVERS_PMD_H_
#define BESS_DRIVERS_PMD_H_

#include <array>
#include <cstddef>
#include <cstdint>

#include <expected>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include <rte_config.h>
#include <rte_errno.h>
#include <rte_ethdev.h>

#include "packet_checksum.h"
#include "module.h"
#include "drivers/steer.h"
#include "port.h"

typedef uint16_t dpdk_port_t;

#define DPDK_PORT_UNKNOWN RTE_MAX_ETHPORTS
// Semantic PMD capabilities consumed by BESS. This intentionally does not
// mirror rte_eth_dev_info wholesale.
struct PmdCapabilities {
  enum class RxMtuSupport {
    kBelowDeviceMinMtu,
    kSingleMbuf,
    kScatter,
    kExceedsDeviceMtu,
    kScatterUnsupported,
  };

  static PmdCapabilities FromDeviceInfo(
      const rte_eth_dev_info &dev_info);

  size_t RxFrameLengthFor(uint32_t mtu) const;

  // usable_single_mbuf_bytes excludes RTE_PKTMBUF_HEADROOM.
  RxMtuSupport RxMtuSupportFor(
      uint32_t mtu, size_t usable_single_mbuf_bytes) const;
  // Advertised device capabilities, configured device defaults, and
  // queue-scoped defaults are kept separate until effective capabilities are
  // derived for a specific queue.
  uint64_t ConfiguredTxOffloads() const;
  uint64_t EffectiveQueueOffloads(bool introspection_succeeded,
                                  uint64_t queue_tx_offloads) const;
  bess::packet::TxOffloadCapabilities ToTxOffloadCapabilities(
      uint64_t device_tx_offloads, uint64_t queue_tx_offloads) const;

  bool rx_scatter = false;
  uint32_t min_mtu = RTE_ETHER_MIN_MTU;
  uint32_t max_mtu = RTE_ETHER_MAX_JUMBO_FRAME_LEN;
  uint32_t rx_frame_overhead = RTE_ETHER_HDR_LEN + RTE_ETHER_CRC_LEN;
  uint64_t rx_offload_capa = 0;
  uint64_t tx_offload_capa = 0;
  uint64_t tx_queue_offload_capa = 0;
  uint64_t dev_capa = 0;
  std::string driver_name;
};

// PMDPortArg.rx_mark (D-185): what rte_eth_rx_metadata_negotiate()'s return
// value and the features it hands back for RTE_ETH_RX_METADATA_USER_MARK mean.
enum class RxMarkNegotiation : uint8_t {
  kGranted,  // 0 with the bit kept: the PMD guarantees MARK delivery
  kAssumed,  // -ENOTSUP: the PMD does not negotiate; DPDK says assume it works
  kRefused,  // 0 with the bit cleared: the device cannot deliver MARK
  kFailed,   // any other error (-EBUSY: the device was configured before)
};
RxMarkNegotiation ClassifyRxMarkNegotiation(int ret, uint64_t features);
// RTE_ETH_RX_METADATA_USER_MARK. RTE_BIT64 shifts by an int literal, which
// clang-tidy's bugprone-signed-bitwise reports wherever the macro expands.
inline constexpr uint64_t kRxMetadataUserMark =
    RTE_ETH_RX_METADATA_USER_MARK;  // NOLINT(bugprone-signed-bitwise)

/*!
 * This driver binds a port to a device using DPDK.
 * This is the recommended driver for performance.
 */
class PMDPort final : public Port {
 public:
  // How a symmetric hash is configured: the device's symmetric Toeplitz
  // function, a symmetric key for its Toeplitz function, or not at all.
  enum class SymmetricRss : uint8_t { kNone, kFunction, kKey };

  // Explicit RSS configuration (PMDPortArg.rss_key/rss_hf/rss_reta). Empty
  // means the port keeps its existing default or symmetric hash.
  struct RssSettings {
    std::vector<uint8_t> key;
    uint64_t hf = 0;
    std::vector<uint16_t> reta;
    bool custom() const { return !key.empty() || hf != 0 || !reta.empty(); }
  };

  PMDPort()
      : Port(),
        dpdk_port_id_(DPDK_PORT_UNKNOWN),
        hot_plugged_(false),
        capabilities_(),
        rx_scatter_enabled_(false),
        conf_state_degraded_(false),
        loopback_(false),
        vlan_offload_mask_(0) {}

  void InitDriver() override;

  /*!
   * Initialize the port. Doesn't actually bind to the device, just grabs all
   * the parameters. InitDriver() does the binding.
   *
   * PARAMETERS:
   * * bool loopback : Is this a loopback device?
   * * uint32 port_id : The DPDK port ID for the device to bind to.
   * * string pci : The PCI address of the port to bind to.
   * * string vdev : If a virtual device, the virtual device address (e.g.
   * tun/tap)
   *
   * EXPECTS:
   * * Must specify exactly one of port_id or PCI or vdev.
   */
  CommandResponse Init(const bess::pb::PMDPortArg &arg);

  /*!
   * Release the device.
   */
  void DeInit() override;

  /*!
   * Copies rte port statistics into queue_stats datastructure (see port.h).
   *
   * PARAMETERS:
   * * bool reset : if true, reset DPDK local statistics and return (do not
   * collect stats).
   */
  void CollectStats(bool reset) override;

  // One receive queue, or a symmetric hash configured (PMDPortArg.symmetric_rss).
  bool symmetric_rss() const override {
    return num_queues[PACKET_DIR_INC] <= 1 || symmetric_rss_;
  }
  RssConfig rss_config() const override { return applied_rss_; }
  uint64_t rss_signature() const override { return rss_signature_; }
  int numa_node() const override { return numa_node_; }
  bool cross_numa() const override { return cross_numa_; }

  /*!
   * Receives packets from the device.
   *
   * PARAMETERS:
   * * queue_t quid : NIC queue to receive from.
   * * bess::PacketHandle *pkts : buffer to store received packets in to.
   * * int cnt  : max number of packets to pull.
   *
   * EXPECTS:
   * * Only call this after calling Init with a device.
   * * Don't call this after calling DeInit().
   *
   * RETURNS:
   * * Total number of packets received (<=cnt)
   */
  int RecvPackets(queue_t qid, bess::PacketHandle *pkts, int cnt) override;

  /*!
   * Sends packets out on the device.
   *
   * PARAMETERS:
   * * queue_t quid : NIC queue to transmit on.
   * * bess::PacketHandle *pkts : packets to transmit.
   *
   * EXPECTS:
   * * Only call this after calling Init with a device.
   * * Don't call this after calling DeInit().
   *
   * RETURNS:
   * * Total number of packets sent (<=cnt).
   */
  int SendPackets(queue_t qid, bess::PacketHandle *pkts, int cnt) override;

  uint64_t GetFlags() const override {
    return DRIVER_FLAG_SELF_INC_STATS | DRIVER_FLAG_SELF_OUT_STATS;
  }

  bess::packet::TxOffloadCapabilities GetTxOffloadCapabilities()
      const override;
  bess::packet::TxOffloadCapabilities GetTxOffloadCapabilities(
      queue_t qid) const override;

  LinkStatus GetLinkStatus() override;

  std::string_view link_from() const override { return link_from_; }
  void SetCarrier(bool up) override;

  CommandResponse UpdateConf(const Conf &conf) override;
  bool HasActiveOutputUsers() const;

 private:
  friend class PMDPortTestAccess;

  static std::expected<RssSettings, std::string> ParseRssConfig(
      const bess::pb::PMDPortArg &arg, const rte_eth_dev_info &dev_info,
      int num_rxq);
  static rte_eth_conf DefaultEthConf(const rte_eth_dev_info &dev_info,
                                     int nb_rxq, bool enable_rx_scatter,
                                     SymmetricRss symmetric,
                                     const RssSettings &rss);
  static rte_eth_hash_function RssAlgorithm(const rte_eth_dev_info &dev_info,
                                            const RssSettings &rss,
                                            SymmetricRss symmetric);
  static Port::RssConfig AppliedRssConfig(
      const RssSettings &rss, bool symmetric_rss, SymmetricRss mode,
      int num_rxq, const rte_eth_dev_info &dev_info, uint64_t default_hf,
      uint32_t algorithm, bool pinned);

  struct UpdateConfOps {
    std::function<int()> stop;
    std::function<int()> start;
    std::function<int(uint32_t)> set_mtu;
    std::function<int(rte_ether_addr *)> set_mac;
    std::function<CommandResponse(bool)> configure_rx;
    std::function<CommandResponse()> settle_rss;
  };

  CommandResponse UpdateConfWithOps(const Conf &conf,
                                    bool need_rx_reconfigure,
                                    bool enable_rx_scatter,
                                    const UpdateConfOps &ops);

  // After a start: applies an explicit redirection table, or pins the
  // symmetric one, and records rss_signature_.
  CommandResponse SettleRss();

  // After that: gives the device the steer_ rules. Those it refuses are logged.
  void InstallSteer();
  // Takes them back, before the device stops: a stop may free them.
  void RemoveSteer();
  // The receive queues ordinary traffic is spread over.
  int HashedQueues() const { return num_queues[PACKET_DIR_INC] - (steer_.empty() ? 0 : 1); }

  CommandResponse ConfigureDevice(dpdk_port_t port_id,
                                  const rte_eth_dev_info &dev_info,
                                  bool enable_rx_scatter);

  /*!
   * The DPDK port ID number (set after binding).
   */

  dpdk_port_t dpdk_port_id_;

  /*!
   * True if device did not exist when bessd started and was later patched in.
   */
  bool hot_plugged_;

  // The device's NUMA node (-1: unknown) and whether it is other than bessd's
  // memory node: diagnosed at Init, never a placement constraint (D-123).
  int numa_node_ = -1;
  bool cross_numa_ = false;
  PmdCapabilities capabilities_;
  uint64_t tx_device_offloads_enabled_ = 0;
  std::array<uint64_t, MAX_QUEUES_PER_DIR> tx_queue_offloads_enabled_{};
  bool rx_scatter_enabled_;
  bool conf_state_degraded_;
  bool loopback_;
  std::vector<bess::drivers::SteerMatch> steer_;  // PMDPortArg.steer
  std::vector<rte_flow *> steered_;               // those the device took
  std::string link_from_;        // PMDPortArg.link_from
  int if_index_ = 0;             // the TAP's in Linux, with link_from_
  std::optional<bool> carrier_;  // as last set
  bool symmetric_rss_ = false;  // configured a symmetric RSS hash
  RssSettings rss_;
  Port::RssConfig applied_rss_;
  uint64_t rss_signature_ = 0;  // see Port::rss_signature()
  int vlan_offload_mask_;

  std::string driver_;  // ixgbe, i40e, ...
};

#endif  // BESS_DRIVERS_PMD_H_
