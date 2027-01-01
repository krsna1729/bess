// SPDX-License-Identifier: BSD-3-Clause

#include "pmd.h"

#include <gtest/gtest.h>

#include <cerrno>
#include <string>
#include <utility>

#include <rte_dev.h>

#include "packet_pool.h"

namespace {

rte_eth_dev_info MakeDeviceInfo(uint16_t min_mtu, uint16_t max_mtu,
                                bool rx_scatter, uint32_t max_rx_pktlen) {
  rte_eth_dev_info info = {};
  info.min_mtu = min_mtu;
  info.max_mtu = max_mtu;
  info.max_rx_pktlen = max_rx_pktlen;
  info.rx_offload_capa =
      (rx_scatter ? RTE_ETH_RX_OFFLOAD_SCATTER : 0) | 0x400000000ULL;
  info.tx_offload_capa = 0x55;
  info.dev_capa = 0xaa;
  return info;
}

constexpr size_t kEtherOverhead = RTE_ETHER_HDR_LEN + RTE_ETHER_CRC_LEN;
constexpr size_t kPayloadRoom = 2048;
constexpr size_t kMbufDataRoom = kPayloadRoom + RTE_PKTMBUF_HEADROOM;
constexpr size_t kUsableSingleMbufBytes =
    kMbufDataRoom - RTE_PKTMBUF_HEADROOM;

using RxMtuSupport = PmdCapabilities::RxMtuSupport;

}  // namespace

class PMDPortTestAccess {
 public:
  static void ConfigureDifferentQueueCapabilities(PMDPort &port) {
    rte_eth_dev_info info = {};
    info.driver_name = "net_ice";
    info.tx_offload_capa = RTE_ETH_TX_OFFLOAD_TCP_CKSUM |
                           RTE_ETH_TX_OFFLOAD_UDP_CKSUM |
                           RTE_ETH_TX_OFFLOAD_OUTER_UDP_CKSUM;
    info.tx_queue_offload_capa = RTE_ETH_TX_OFFLOAD_UDP_CKSUM |
                                 RTE_ETH_TX_OFFLOAD_OUTER_UDP_CKSUM;
    port.capabilities_ = PmdCapabilities::FromDeviceInfo(info);
    port.num_queues[PACKET_DIR_OUT] = 2;
    port.tx_device_offloads_enabled_ = RTE_ETH_TX_OFFLOAD_TCP_CKSUM;
    port.tx_queue_offloads_enabled_[0] = RTE_ETH_TX_OFFLOAD_UDP_CKSUM;
    port.tx_queue_offloads_enabled_[1] = RTE_ETH_TX_OFFLOAD_OUTER_UDP_CKSUM;
  }

  static bool RxScatterEnabled(const PMDPort &port) {
    return port.rx_scatter_enabled_;
  }

  static void SetRxScatterEnabled(PMDPort &port, bool enabled) {
    port.rx_scatter_enabled_ = enabled;
  }

  static void SetConf(PMDPort &port, const Port::Conf &conf) {
    port.conf_ = conf;
  }

  static Port::Conf GetConf(const PMDPort &port) { return port.conf_; }

  static bool ConfStateDegraded(const PMDPort &port) {
    return port.conf_state_degraded_;
  }

  static void SetConfStateDegraded(PMDPort &port, bool degraded) {
    port.conf_state_degraded_ = degraded;
  }

  static void SetRssSignature(PMDPort &port, uint64_t signature) {
    port.rss_signature_ = signature;
  }

  static uint64_t RssSignature(const PMDPort &port) {
    return port.rss_signature_;
  }

  static void SetAppliedRss(PMDPort &port, Port::RssConfig config) {
    port.applied_rss_ = std::move(config);
  }

  static Port::RssConfig AppliedRssOf(const PMDPort &port) {
    return port.rss_config();
  }

  static std::expected<PMDPort::RssSettings, std::string> ParseRss(
      const bess::pb::PMDPortArg &arg, const rte_eth_dev_info &info,
      int num_rxq) {
    return PMDPort::ParseRssConfig(arg, info, num_rxq);
  }

  static rte_eth_conf EthConf(const rte_eth_dev_info &info, int num_rxq,
                              PMDPort::SymmetricRss symmetric,
                              const PMDPort::RssSettings &rss) {
    return PMDPort::DefaultEthConf(info, num_rxq, false, symmetric, rss);
  }

  static Port::RssConfig AppliedRss(const PMDPort::RssSettings &rss,
                                    bool symmetric_rss,
                                    PMDPort::SymmetricRss mode, int num_rxq,
                                    const rte_eth_dev_info &info,
                                    uint64_t default_hf, uint32_t algorithm,
                                    bool pinned) {
    return PMDPort::AppliedRssConfig(rss, symmetric_rss, mode, num_rxq, info,
                                     default_hf, algorithm, pinned);
  }

  static CommandResponse RunUpdateConf(
      PMDPort &port, const Port::Conf &conf, bool need_rx_reconfigure,
      bool enable_rx_scatter, std::function<int()> stop,
      std::function<int()> start, std::function<int(uint32_t)> set_mtu,
      std::function<int(rte_ether_addr *)> set_mac,
      std::function<CommandResponse(bool)> configure_rx,
      std::function<CommandResponse()> settle_rss = {}) {
    if (!settle_rss) {
      settle_rss = [&port] { return port.SettleRss(); };
    }
    PMDPort::UpdateConfOps ops{std::move(stop),         std::move(start),
                               std::move(set_mtu),      std::move(set_mac),
                               std::move(configure_rx), std::move(settle_rss)};
    return port.UpdateConfWithOps(conf, need_rx_reconfigure,
                                  enable_rx_scatter, ops);
  }
};

TEST(PMDPortRssConfigTest, ExplicitKeyFieldsReachEthConfAndRetaParses) {
  rte_eth_dev_info info = {};
  info.hash_key_size = 4;
  info.flow_type_rss_offloads =
      RTE_ETH_RSS_IP | RTE_ETH_RSS_UDP | RTE_ETH_RSS_L3_DST_ONLY;
  info.reta_size = 64;
  info.rss_algo_capa = RTE_ETH_HASH_ALGO_CAPA_MASK(TOEPLITZ);
  bess::pb::PMDPortArg arg;
  arg.set_rss_key(std::string("\x01\x02\x03\x04", 4));
  arg.set_rss_hf(RTE_ETH_RSS_IP | RTE_ETH_RSS_L3_DST_ONLY);
  for (uint32_t i = 0; i < 64; i++)
    arg.add_rss_reta(i % 2);

  auto parsed = PMDPortTestAccess::ParseRss(arg, info, 2);
  ASSERT_TRUE(parsed.has_value()) << parsed.error();
  EXPECT_TRUE(parsed->custom());
  const auto conf = PMDPortTestAccess::EthConf(
      info, 2, PMDPort::SymmetricRss::kNone, *parsed);
  EXPECT_EQ(RTE_ETH_MQ_RX_RSS, conf.rxmode.mq_mode);
  EXPECT_EQ(arg.rss_hf(), conf.rx_adv_conf.rss_conf.rss_hf);
  EXPECT_EQ(parsed->key.data(), conf.rx_adv_conf.rss_conf.rss_key);
  EXPECT_EQ(4, conf.rx_adv_conf.rss_conf.rss_key_len);
  EXPECT_EQ(RTE_ETH_HASH_FUNCTION_TOEPLITZ,
            conf.rx_adv_conf.rss_conf.algorithm);

  info.rss_algo_capa = RTE_ETH_HASH_ALGO_CAPA_MASK(DEFAULT);
  const auto fallback = PMDPortTestAccess::EthConf(
      info, 2, PMDPort::SymmetricRss::kNone, *parsed);
  EXPECT_EQ(RTE_ETH_HASH_FUNCTION_DEFAULT,
            fallback.rx_adv_conf.rss_conf.algorithm);
}

TEST(PMDPortRssConfigTest, RejectsInvalidAndCombinedRssOptions) {
  rte_eth_dev_info info = {};
  info.hash_key_size = 4;
  info.flow_type_rss_offloads = RTE_ETH_RSS_IP;
  info.reta_size = 64;
  {
    bess::pb::PMDPortArg arg;
    arg.set_symmetric_rss(true);
    arg.set_rss_key("abcd");
    EXPECT_FALSE(PMDPortTestAccess::ParseRss(arg, info, 2).has_value());
  }
  {
    bess::pb::PMDPortArg arg;
    arg.set_symmetric_rss(true);
    arg.set_rss_hf(RTE_ETH_RSS_IP);
    EXPECT_FALSE(PMDPortTestAccess::ParseRss(arg, info, 2).has_value());
  }
  {
    bess::pb::PMDPortArg arg;
    arg.set_rss_key("abc");
    EXPECT_FALSE(PMDPortTestAccess::ParseRss(arg, info, 2).has_value());
  }
  {
    bess::pb::PMDPortArg arg;
    arg.set_rss_hf(RTE_ETH_RSS_IP);
    rte_eth_dev_info no_rss = info;
    no_rss.flow_type_rss_offloads = 0;
    EXPECT_FALSE(PMDPortTestAccess::ParseRss(arg, no_rss, 2).has_value());
  }
  {
    bess::pb::PMDPortArg arg;
    arg.set_rss_hf(RTE_ETH_RSS_IP | RTE_ETH_RSS_UDP);
    rte_eth_dev_info ip_only = info;
    ip_only.flow_type_rss_offloads = RTE_ETH_RSS_IP;
    EXPECT_FALSE(PMDPortTestAccess::ParseRss(arg, ip_only, 2).has_value());
  }
  {
    bess::pb::PMDPortArg arg;
    arg.set_rss_key("abcd");
    EXPECT_FALSE(PMDPortTestAccess::ParseRss(arg, info, 1).has_value());
  }
  {
    bess::pb::PMDPortArg arg;
    for (uint32_t i = 0; i < 64; i++)
      arg.add_rss_reta(i % 2);
    EXPECT_FALSE(PMDPortTestAccess::ParseRss(arg, info, 1).has_value());
  }
  {
    bess::pb::PMDPortArg arg;
    arg.add_rss_reta(2);
    EXPECT_FALSE(PMDPortTestAccess::ParseRss(arg, info, 2).has_value());
  }
  {
    bess::pb::PMDPortArg arg;
    for (uint32_t i = 0; i < 64; i++)
      arg.add_rss_reta(i % 2);
    arg.mutable_rss_reta()->Set(1, 2);
    EXPECT_FALSE(PMDPortTestAccess::ParseRss(arg, info, 2).has_value());
  }
  {
    bess::pb::PMDPortArg arg;
    arg.set_symmetric_rss(true);
    arg.add_rss_reta(2);
    EXPECT_FALSE(PMDPortTestAccess::ParseRss(arg, info, 2).has_value());
  }
  {
    bess::pb::PMDPortArg arg;
    arg.add_rss_reta(0);
    arg.add_rss_reta(1);
    auto parsed = PMDPortTestAccess::ParseRss(arg, info, 2);
    ASSERT_TRUE(parsed.has_value()) << parsed.error();
    EXPECT_EQ(2u, parsed->reta.size());
  }
  {
    bess::pb::PMDPortArg arg;
    rte_eth_dev_info no_key = info;
    no_key.hash_key_size = 0;
    arg.set_rss_key("abcd");
    EXPECT_FALSE(PMDPortTestAccess::ParseRss(arg, no_key, 2).has_value());
  }
}

TEST(PMDPortRssConfigTest, SymmetricRssAcceptsExplicitReta) {
  rte_eth_dev_info info = {};
  info.hash_key_size = 4;
  info.flow_type_rss_offloads = RTE_ETH_RSS_IP;
  info.reta_size = 64;
  bess::pb::PMDPortArg arg;
  arg.set_symmetric_rss(true);
  for (uint32_t i = 0; i < 64; i++)
    arg.add_rss_reta(i % 2);
  auto parsed = PMDPortTestAccess::ParseRss(arg, info, 2);
  ASSERT_TRUE(parsed.has_value()) << parsed.error();
  EXPECT_EQ(64u, parsed->reta.size());
  EXPECT_TRUE(parsed->key.empty());
  EXPECT_EQ(0, parsed->hf);
  const auto conf =
      PMDPortTestAccess::EthConf(info, 2, PMDPort::SymmetricRss::kKey, *parsed);
  EXPECT_EQ(1, parsed->reta[1]);
  EXPECT_NE(nullptr, conf.rx_adv_conf.rss_conf.rss_key);
  EXPECT_EQ(RTE_ETH_HASH_FUNCTION_TOEPLITZ,
            conf.rx_adv_conf.rss_conf.algorithm);
}

TEST(PMDPortRssConfigTest, AppliedSettingsNameExplicitAndSymmetricValues) {
  rte_eth_dev_info info = {};
  info.hash_key_size = 4;
  info.flow_type_rss_offloads =
      RTE_ETH_RSS_IP | RTE_ETH_RSS_UDP | RTE_ETH_RSS_L3_DST_ONLY;
  info.reta_size = 64;
  info.rss_algo_capa = RTE_ETH_HASH_ALGO_CAPA_MASK(TOEPLITZ);
  {
    bess::pb::PMDPortArg arg;
    arg.set_rss_key(std::string("\x01\x02\x03\x04", 4));
    arg.set_rss_hf(RTE_ETH_RSS_IP | RTE_ETH_RSS_L3_DST_ONLY);
    for (uint32_t i = 0; i < 64; i++)
      arg.add_rss_reta(i % 2);
    auto parsed = PMDPortTestAccess::ParseRss(arg, info, 2);
    ASSERT_TRUE(parsed.has_value()) << parsed.error();
    const auto conf = PMDPortTestAccess::EthConf(
        info, 2, PMDPort::SymmetricRss::kNone, *parsed);
    const Port::RssConfig applied = PMDPortTestAccess::AppliedRss(
        *parsed, false, PMDPort::SymmetricRss::kNone, 2, info,
        conf.rx_adv_conf.rss_conf.rss_hf, RTE_ETH_HASH_FUNCTION_TOEPLITZ,
        true);
    EXPECT_EQ(std::vector<uint8_t>({1, 2, 3, 4}), applied.key);
    EXPECT_EQ(arg.rss_hf(), applied.hf);
    EXPECT_EQ(RTE_ETH_HASH_FUNCTION_TOEPLITZ, applied.algorithm);
    ASSERT_EQ(64u, applied.reta.size());
    EXPECT_EQ(0, applied.reta[0]);
    EXPECT_EQ(1, applied.reta[1]);
  }
  {
    bess::pb::PMDPortArg arg;
    arg.set_symmetric_rss(true);
    auto parsed = PMDPortTestAccess::ParseRss(arg, info, 2);
    ASSERT_TRUE(parsed.has_value()) << parsed.error();
    const auto conf = PMDPortTestAccess::EthConf(
        info, 2, PMDPort::SymmetricRss::kKey, *parsed);
    const Port::RssConfig applied = PMDPortTestAccess::AppliedRss(
        *parsed, true, PMDPort::SymmetricRss::kKey, 2, info,
        conf.rx_adv_conf.rss_conf.rss_hf, RTE_ETH_HASH_FUNCTION_TOEPLITZ,
        true);
    EXPECT_EQ(std::vector<uint8_t>({0x6d, 0x5a, 0x6d, 0x5a}), applied.key);
    EXPECT_EQ(conf.rx_adv_conf.rss_conf.rss_hf, applied.hf);
    EXPECT_EQ(RTE_ETH_HASH_FUNCTION_TOEPLITZ, applied.algorithm);
    ASSERT_EQ(64u, applied.reta.size());
    EXPECT_EQ(0, applied.reta[0]);
    EXPECT_EQ(1, applied.reta[1]);
  }
}

TEST(PMDPortRssConfigTest, EmptyConfigKeepsDefaultHash) {
  rte_eth_dev_info info = {};
  info.hash_key_size = 4;
  info.flow_type_rss_offloads = RTE_ETH_RSS_IP | RTE_ETH_RSS_UDP;
  bess::pb::PMDPortArg arg;
  auto parsed = PMDPortTestAccess::ParseRss(arg, info, 2);
  ASSERT_TRUE(parsed.has_value());
  EXPECT_FALSE(parsed->custom());
  const auto conf = PMDPortTestAccess::EthConf(
      info, 2, PMDPort::SymmetricRss::kNone, *parsed);
  EXPECT_EQ(info.flow_type_rss_offloads, conf.rx_adv_conf.rss_conf.rss_hf);
  EXPECT_EQ(nullptr, conf.rx_adv_conf.rss_conf.rss_key);
  EXPECT_EQ(0, conf.rx_adv_conf.rss_conf.rss_key_len);
  const Port::RssConfig applied = PMDPortTestAccess::AppliedRss(
      *parsed, false, PMDPort::SymmetricRss::kNone, 1, info,
      conf.rx_adv_conf.rss_conf.rss_hf, RTE_ETH_HASH_FUNCTION_DEFAULT, false);
  EXPECT_EQ(0u, applied.hf);
  EXPECT_TRUE(applied.reta.empty());
}

TEST(PMDPortUpdateConfTest,
     RestartsAndRestoresSignatureWhenRssApplyFailsWhileRunning) {
  PMDPort port;
  Port::Conf old_conf = PMDPortTestAccess::GetConf(port);
  old_conf.admin_up = true;
  PMDPortTestAccess::SetConf(port, old_conf);
  PMDPortTestAccess::SetRssSignature(port, 0x1234);
  Port::RssConfig old_rss;
  old_rss.key = {9};
  old_rss.hf = 0x55;
  old_rss.reta = {1};
  old_rss.algorithm = RTE_ETH_HASH_FUNCTION_TOEPLITZ;
  PMDPortTestAccess::SetAppliedRss(port, old_rss);
  Port::Conf requested = old_conf;
  int stop_calls = 0;
  int start_calls = 0;
  int settle_calls = 0;

  const auto response = PMDPortTestAccess::RunUpdateConf(
      port, requested, false, false,
      [&] {
        ++stop_calls;
        return 0;
      },
      [&] {
        ++start_calls;
        return 0;
      },
      [](uint32_t) { return 0; }, [](rte_ether_addr *) { return 0; },
      [](bool) { return CommandSuccess(); },
      [&] {
        ++settle_calls;
        if (settle_calls == 1) {
          Port::RssConfig clobber;
          clobber.key = {8};
          clobber.hf = 0x66;
          clobber.reta = {0};
          clobber.algorithm = RTE_ETH_HASH_FUNCTION_DEFAULT;
          PMDPortTestAccess::SetAppliedRss(port, clobber);
          return CommandFailure(EIO, "rss_reta refused");
        }
        PMDPortTestAccess::SetAppliedRss(port, old_rss);
        return CommandSuccess();
      });

  EXPECT_EQ(EIO, response.error().code());
  EXPECT_EQ(2, stop_calls);
  EXPECT_EQ(2, start_calls);
  EXPECT_EQ(2, settle_calls);
  EXPECT_TRUE(PMDPortTestAccess::GetConf(port).admin_up);
  EXPECT_EQ(0x1234u, PMDPortTestAccess::RssSignature(port));
  const Port::RssConfig applied = PMDPortTestAccess::AppliedRssOf(port);
  EXPECT_EQ(old_rss.key, applied.key);
  EXPECT_EQ(old_rss.hf, applied.hf);
  EXPECT_EQ(old_rss.reta, applied.reta);
  EXPECT_EQ(old_rss.algorithm, applied.algorithm);
  EXPECT_FALSE(PMDPortTestAccess::ConfStateDegraded(port));
}

TEST(PMDPortUpdateConfTest, RestartRssFailureMarksPortDegraded) {
  PMDPort port;
  Port::Conf old_conf = PMDPortTestAccess::GetConf(port);
  old_conf.admin_up = true;
  PMDPortTestAccess::SetConf(port, old_conf);
  PMDPortTestAccess::SetRssSignature(port, 0x1234);
  Port::Conf requested = old_conf;
  int stop_calls = 0;
  int start_calls = 0;

  const auto response = PMDPortTestAccess::RunUpdateConf(
      port, requested, false, false,
      [&] {
        ++stop_calls;
        return 0;
      },
      [&] {
        ++start_calls;
        return 0;
      },
      [](uint32_t) { return 0; }, [](rte_ether_addr *) { return 0; },
      [](bool) { return CommandSuccess(); },
      [&] {
        Port::RssConfig clobber;
        clobber.key = {8};
        clobber.hf = 0x66;
        clobber.reta = {0};
        clobber.algorithm = RTE_ETH_HASH_FUNCTION_DEFAULT;
        PMDPortTestAccess::SetAppliedRss(port, clobber);
        return CommandFailure(EIO, "rss_reta refused");
      });

  EXPECT_EQ(EIO, response.error().code());
  EXPECT_EQ(2, stop_calls);
  EXPECT_EQ(2, start_calls);
  EXPECT_FALSE(PMDPortTestAccess::GetConf(port).admin_up);
  EXPECT_EQ(0u, PMDPortTestAccess::RssSignature(port));
  const Port::RssConfig applied = PMDPortTestAccess::AppliedRssOf(port);
  EXPECT_TRUE(applied.key.empty());
  EXPECT_EQ(0u, applied.hf);
  EXPECT_TRUE(applied.reta.empty());
  EXPECT_TRUE(PMDPortTestAccess::ConfStateDegraded(port));
}

TEST(PMDPortUpdateConfTest, PreservesAppliedMtuAndMacWhenRssStopFails) {
  PMDPort port;
  Port::Conf old_conf = PMDPortTestAccess::GetConf(port);
  old_conf.mtu = 1500;
  old_conf.mac_addr = bess::utils::Ethernet::Address("02:00:00:00:00:01");
  old_conf.admin_up = true;
  PMDPortTestAccess::SetConf(port, old_conf);
  PMDPortTestAccess::SetRssSignature(port, 0x1234);
  Port::Conf requested = old_conf;
  requested.mtu = 9000;
  requested.mac_addr = bess::utils::Ethernet::Address("02:00:00:00:00:02");
  int stop_calls = 0;

  const auto response = PMDPortTestAccess::RunUpdateConf(
      port, requested, false, false,
      [&] {
        ++stop_calls;
        return stop_calls == 1 ? 0 : -EIO;
      },
      [] { return 0; },
      [](uint32_t) { return 0; }, [](rte_ether_addr *) { return 0; },
      [](bool) { return CommandSuccess(); },
      [&] {
        Port::RssConfig clobber;
        clobber.key = {8};
        clobber.hf = 0x66;
        clobber.reta = {0};
        clobber.algorithm = RTE_ETH_HASH_FUNCTION_DEFAULT;
        PMDPortTestAccess::SetAppliedRss(port, clobber);
        return CommandFailure(EIO, "rss_reta refused");
      });

  EXPECT_EQ(EIO, response.error().code());
  EXPECT_EQ(9000u, PMDPortTestAccess::GetConf(port).mtu);
  EXPECT_EQ(requested.mac_addr, PMDPortTestAccess::GetConf(port).mac_addr);
  EXPECT_FALSE(PMDPortTestAccess::GetConf(port).admin_up);
  EXPECT_EQ(0u, PMDPortTestAccess::RssSignature(port));
  EXPECT_TRUE(PMDPortTestAccess::AppliedRssOf(port).reta.empty());
  EXPECT_TRUE(PMDPortTestAccess::ConfStateDegraded(port));
}

TEST(PMDPortUpdateConfTest, StopsAndRestoresWhenRssApplyFails) {
  PMDPort port;
  Port::Conf old_conf = PMDPortTestAccess::GetConf(port);
  old_conf.admin_up = false;
  PMDPortTestAccess::SetConf(port, old_conf);
  Port::Conf requested = old_conf;
  requested.admin_up = true;
  int stop_calls = 0;
  int start_calls = 0;

  const auto response = PMDPortTestAccess::RunUpdateConf(
      port, requested, false, false,
      [&] {
        ++stop_calls;
        return 0;
      },
      [&] {
        ++start_calls;
        return 0;
      },
      [](uint32_t) { return 0; }, [](rte_ether_addr *) { return 0; },
      [](bool) { return CommandSuccess(); },
      [] { return CommandFailure(EIO, "rss_reta refused"); });

  EXPECT_EQ(EIO, response.error().code());
  EXPECT_EQ(2, stop_calls);
  EXPECT_EQ(1, start_calls);
  EXPECT_FALSE(PMDPortTestAccess::GetConf(port).admin_up);
  EXPECT_FALSE(PMDPortTestAccess::ConfStateDegraded(port));
}

TEST(PMDPortUpdateConfTest, RollsBackMtuWhenMacUpdateFails) {
  PMDPort port;
  Port::Conf old_conf = PMDPortTestAccess::GetConf(port);
  old_conf.mtu = 1500;
  old_conf.admin_up = true;
  old_conf.mac_addr = bess::utils::Ethernet::Address("02:00:00:00:00:01");
  PMDPortTestAccess::SetConf(port, old_conf);

  Port::Conf requested = old_conf;
  requested.mtu = 9000;
  requested.mac_addr = bess::utils::Ethernet::Address("02:00:00:00:00:02");
  uint32_t hardware_mtu = old_conf.mtu;
  auto hardware_mac = old_conf.mac_addr;
  int stop_calls = 0;
  int start_calls = 0;
  int mac_calls = 0;

  const auto response = PMDPortTestAccess::RunUpdateConf(
      port, requested, false, false,
      [&] { ++stop_calls; return 0; },
      [&] { ++start_calls; return 0; },
      [&](uint32_t mtu) {
        hardware_mtu = mtu;
        return 0;
      },
      [&](rte_ether_addr *) {
        ++mac_calls;
        return mac_calls == 1 ? -EIO : 0;
      },
      [](bool) { return CommandSuccess(); });

  EXPECT_NE(0, response.error().code());
  EXPECT_EQ(1, stop_calls);
  EXPECT_EQ(1, start_calls);
  EXPECT_EQ(old_conf.mtu, hardware_mtu);
  EXPECT_EQ(old_conf.mac_addr, hardware_mac);
  EXPECT_EQ(old_conf.mtu, PMDPortTestAccess::GetConf(port).mtu);
  EXPECT_EQ(old_conf.mac_addr, PMDPortTestAccess::GetConf(port).mac_addr);
  EXPECT_EQ(old_conf.admin_up, PMDPortTestAccess::GetConf(port).admin_up);
}

TEST(PMDPortUpdateConfTest, RollsBackScatterAndConfigWhenStartFails) {
  PMDPort port;
  Port::Conf old_conf = PMDPortTestAccess::GetConf(port);
  old_conf.mtu = 1500;
  old_conf.admin_up = true;
  old_conf.mac_addr = bess::utils::Ethernet::Address("02:00:00:00:00:01");
  PMDPortTestAccess::SetConf(port, old_conf);
  PMDPortTestAccess::SetRxScatterEnabled(port, false);

  Port::Conf requested = old_conf;
  requested.mtu = 9000;
  requested.mac_addr = bess::utils::Ethernet::Address("02:00:00:00:00:02");
  uint32_t hardware_mtu = old_conf.mtu;
  auto hardware_mac = old_conf.mac_addr;
  bool hardware_scatter = false;
  int start_calls = 0;
  int configure_calls = 0;

  const auto response = PMDPortTestAccess::RunUpdateConf(
      port, requested, true, true,
      [] { return 0; },
      [&] {
        ++start_calls;
        return start_calls == 1 ? -EIO : 0;
      },
      [&](uint32_t mtu) {
        hardware_mtu = mtu;
        return 0;
      },
      [&](rte_ether_addr *mac) {
        hardware_mac = bess::utils::Ethernet::Address(mac->addr_bytes);
        return 0;
      },
      [&](bool enable) {
        ++configure_calls;
        hardware_scatter = enable;
        return CommandSuccess();
      });

  EXPECT_NE(0, response.error().code());
  EXPECT_EQ(2, start_calls);
  EXPECT_EQ(2, configure_calls);
  EXPECT_EQ(old_conf.mtu, hardware_mtu);
  EXPECT_EQ(old_conf.mac_addr, hardware_mac);
  EXPECT_FALSE(hardware_scatter);
  EXPECT_FALSE(PMDPortTestAccess::RxScatterEnabled(port));
  EXPECT_EQ(old_conf.mtu, PMDPortTestAccess::GetConf(port).mtu);
  EXPECT_EQ(old_conf.mac_addr, PMDPortTestAccess::GetConf(port).mac_addr);
  EXPECT_TRUE(PMDPortTestAccess::GetConf(port).admin_up);
}

TEST(PMDPortUpdateConfTest, TracksAppliedMtuWhenMtuRollbackFails) {
  PMDPort port;
  Port::Conf old_conf = PMDPortTestAccess::GetConf(port);
  old_conf.mtu = 1500;
  old_conf.admin_up = true;
  old_conf.mac_addr = bess::utils::Ethernet::Address("02:00:00:00:00:01");
  PMDPortTestAccess::SetConf(port, old_conf);

  Port::Conf requested = old_conf;
  requested.mtu = 9000;
  requested.mac_addr = bess::utils::Ethernet::Address("02:00:00:00:00:02");
  uint32_t hardware_mtu = old_conf.mtu;
  int set_mtu_calls = 0;
  int set_mac_calls = 0;

  const auto response = PMDPortTestAccess::RunUpdateConf(
      port, requested, false, false, [] { return 0; }, [] { return 0; },
      [&](uint32_t mtu) {
        ++set_mtu_calls;
        if (set_mtu_calls == 1) {
          hardware_mtu = mtu;
          return 0;
        }
        return -EIO;
      },
      [&](rte_ether_addr *) {
        return ++set_mac_calls == 1 ? -EIO : 0;
      },
      [](bool) { return CommandSuccess(); });

  EXPECT_EQ(EIO, response.error().code());
  EXPECT_EQ(9000u, hardware_mtu);
  EXPECT_EQ(9000u, PMDPortTestAccess::GetConf(port).mtu);
  EXPECT_FALSE(PMDPortTestAccess::GetConf(port).admin_up);
  EXPECT_TRUE(PMDPortTestAccess::ConfStateDegraded(port));
}

TEST(PMDPortUpdateConfTest, TracksAppliedMacWhenMacRollbackFails) {
  PMDPort port;
  Port::Conf old_conf = PMDPortTestAccess::GetConf(port);
  old_conf.admin_up = true;
  old_conf.mac_addr = bess::utils::Ethernet::Address("02:00:00:00:00:01");
  PMDPortTestAccess::SetConf(port, old_conf);

  Port::Conf requested = old_conf;
  requested.mac_addr = bess::utils::Ethernet::Address("02:00:00:00:00:02");
  auto hardware_mac = old_conf.mac_addr;
  int set_mac_calls = 0;
  int start_calls = 0;

  const auto response = PMDPortTestAccess::RunUpdateConf(
      port, requested, false, false, [] { return 0; },
      [&] { return ++start_calls == 1 ? -EIO : 0; },
      [](uint32_t) { return 0; },
      [&](rte_ether_addr *mac) {
        ++set_mac_calls;
        if (set_mac_calls == 2) {
          return -EIO;
        }
        hardware_mac = bess::utils::Ethernet::Address(mac->addr_bytes);
        return 0;
      },
      [](bool) { return CommandSuccess(); });

  EXPECT_EQ(EIO, response.error().code());
  EXPECT_EQ(requested.mac_addr, hardware_mac);
  EXPECT_EQ(requested.mac_addr, PMDPortTestAccess::GetConf(port).mac_addr);
  EXPECT_FALSE(PMDPortTestAccess::GetConf(port).admin_up);
  EXPECT_TRUE(PMDPortTestAccess::ConfStateDegraded(port));
}

TEST(PMDPortUpdateConfTest, RejectsUpdatesWhenConfigurationIsDegraded) {
  PMDPort port;
  PMDPortTestAccess::SetConfStateDegraded(port, true);

  const auto response = port.UpdateConf(PMDPortTestAccess::GetConf(port));

  EXPECT_EQ(EIO, response.error().code());
}

TEST(PMDPortUpdateConfTest, RecoveryStartFailureMarksPortDown) {
  PMDPort port;
  Port::Conf old_conf = PMDPortTestAccess::GetConf(port);
  old_conf.admin_up = true;
  PMDPortTestAccess::SetConf(port, old_conf);
  int start_calls = 0;

  const auto response = PMDPortTestAccess::RunUpdateConf(
      port, old_conf, false, false,
      [] { return 0; },
      [&] {
        ++start_calls;
        return -EIO;
      },
      [](uint32_t) { return 0; },
      [](rte_ether_addr *) { return 0; },
      [](bool) { return CommandSuccess(); });

  EXPECT_NE(0, response.error().code());
  EXPECT_EQ(2, start_calls);
  EXPECT_FALSE(PMDPortTestAccess::GetConf(port).admin_up);
}

TEST(PmdCapabilitiesTest, CopiesDeviceCapabilitiesAndRxGeometry) {
  rte_eth_dev_info info = MakeDeviceInfo(576, 9000, true, 9018);
  info.tx_queue_offload_capa = 0x20;
  info.driver_name = "net_ice";
  const PmdCapabilities capabilities = PmdCapabilities::FromDeviceInfo(info);

  EXPECT_TRUE(capabilities.rx_scatter);
  EXPECT_EQ(576u, capabilities.min_mtu);
  EXPECT_EQ(9000u, capabilities.max_mtu);
  EXPECT_EQ(kEtherOverhead, capabilities.rx_frame_overhead);
  EXPECT_EQ(info.rx_offload_capa, capabilities.rx_offload_capa);
  EXPECT_EQ(info.tx_offload_capa, capabilities.tx_offload_capa);
  EXPECT_EQ(info.tx_queue_offload_capa, capabilities.tx_queue_offload_capa);
  EXPECT_EQ(info.dev_capa, capabilities.dev_capa);
  EXPECT_EQ("net_ice", capabilities.driver_name);
}

TEST(PmdCapabilitiesTest,
     SeparatesAdvertisedConfiguredAndEffectiveTxOffloads) {
  rte_eth_dev_info info = {};
  info.tx_offload_capa =
      RTE_ETH_TX_OFFLOAD_IPV4_CKSUM | RTE_ETH_TX_OFFLOAD_UDP_CKSUM |
      RTE_ETH_TX_OFFLOAD_TCP_CKSUM | RTE_ETH_TX_OFFLOAD_OUTER_IPV4_CKSUM |
      RTE_ETH_TX_OFFLOAD_OUTER_UDP_CKSUM | RTE_ETH_TX_OFFLOAD_MULTI_SEGS |
      RTE_ETH_TX_OFFLOAD_IP_TNL_TSO | RTE_ETH_TX_OFFLOAD_UDP_TNL_TSO;
  const auto advertised = PmdCapabilities::FromDeviceInfo(info);
  const auto disabled = advertised.ToTxOffloadCapabilities(0, 0);
  EXPECT_FALSE(disabled.checksums.ipv4_header);
  EXPECT_FALSE(disabled.checksums.udp);
  EXPECT_FALSE(disabled.checksums.tcp);
  EXPECT_FALSE(disabled.checksums.outer_ipv4_header);
  EXPECT_FALSE(disabled.checksums.outer_udp);
  EXPECT_FALSE(disabled.tunnel_encodings.generic_ip);
  EXPECT_FALSE(disabled.tunnel_encodings.generic_udp);
  EXPECT_FALSE(disabled.multi_segment_tx);

  const uint64_t configured =
      RTE_ETH_TX_OFFLOAD_IPV4_CKSUM | RTE_ETH_TX_OFFLOAD_UDP_CKSUM |
      RTE_ETH_TX_OFFLOAD_IP_TNL_TSO;
  const auto effective =
      advertised.ToTxOffloadCapabilities(configured, 0);
  EXPECT_TRUE(effective.checksums.ipv4_header);
  EXPECT_TRUE(effective.checksums.udp);
  EXPECT_FALSE(effective.checksums.tcp);
  EXPECT_FALSE(effective.checksums.outer_ipv4_header);
  EXPECT_FALSE(effective.checksums.outer_udp);
  EXPECT_TRUE(effective.tunnel_encodings.generic_ip);
  EXPECT_FALSE(effective.tunnel_encodings.generic_udp);
  EXPECT_FALSE(effective.multi_segment_tx);
}

TEST(PmdCapabilitiesTest, UnknownQueueConfigurationDisablesQueueOffloads) {
  rte_eth_dev_info info = {};
  info.tx_offload_capa = RTE_ETH_TX_OFFLOAD_UDP_CKSUM |
                         RTE_ETH_TX_OFFLOAD_OUTER_UDP_CKSUM;
  info.tx_queue_offload_capa = RTE_ETH_TX_OFFLOAD_UDP_CKSUM |
                               RTE_ETH_TX_OFFLOAD_OUTER_UDP_CKSUM;
  const auto capabilities = PmdCapabilities::FromDeviceInfo(info);

  EXPECT_EQ(0u, capabilities.EffectiveQueueOffloads(
                    false, info.tx_queue_offload_capa));
  EXPECT_EQ(info.tx_queue_offload_capa,
            capabilities.EffectiveQueueOffloads(
                true, info.tx_queue_offload_capa));
  EXPECT_EQ(RTE_ETH_TX_OFFLOAD_UDP_CKSUM,
            capabilities.EffectiveQueueOffloads(
                true, RTE_ETH_TX_OFFLOAD_UDP_CKSUM |
                          RTE_ETH_TX_OFFLOAD_TCP_CKSUM));
}

TEST(PmdCapabilitiesTest, UsesConfiguredQueueDefaultsOnlyForAdvertisedQueueBits) {
  rte_eth_dev_info info = {};
  info.tx_offload_capa = RTE_ETH_TX_OFFLOAD_UDP_CKSUM |
                         RTE_ETH_TX_OFFLOAD_TCP_CKSUM |
                         RTE_ETH_TX_OFFLOAD_OUTER_UDP_CKSUM;
  info.tx_queue_offload_capa = RTE_ETH_TX_OFFLOAD_UDP_CKSUM |
                               RTE_ETH_TX_OFFLOAD_OUTER_UDP_CKSUM;
  const auto capabilities = PmdCapabilities::FromDeviceInfo(info);
  EXPECT_EQ(RTE_ETH_TX_OFFLOAD_TCP_CKSUM,
            capabilities.ConfiguredTxOffloads());

  const auto effective = capabilities.ToTxOffloadCapabilities(
      0,
      RTE_ETH_TX_OFFLOAD_UDP_CKSUM | RTE_ETH_TX_OFFLOAD_OUTER_UDP_CKSUM);
  EXPECT_FALSE(effective.checksums.tcp);
  EXPECT_TRUE(effective.checksums.udp);
  EXPECT_TRUE(effective.checksums.outer_udp);
}
TEST(PMDPortCapabilitiesTest,
     PortUsesCommonCapabilitiesAndQueueOutUsesExactQueue) {
  PMDPort port;
  PMDPortTestAccess::ConfigureDifferentQueueCapabilities(port);

  const auto queue_zero = port.GetTxOffloadCapabilities(0);
  const auto queue_one = port.GetTxOffloadCapabilities(1);
  const auto common = port.GetTxOffloadCapabilities();
  EXPECT_TRUE(queue_zero.checksums.tcp);
  EXPECT_TRUE(queue_zero.checksums.udp);
  EXPECT_FALSE(queue_zero.checksums.outer_udp);
  EXPECT_TRUE(queue_one.checksums.tcp);
  EXPECT_FALSE(queue_one.checksums.udp);
  EXPECT_TRUE(queue_one.checksums.outer_udp);
  EXPECT_TRUE(common.checksums.tcp);
  EXPECT_FALSE(common.checksums.udp);
  EXPECT_FALSE(common.checksums.outer_udp);
  EXPECT_FALSE(port.GetTxOffloadCapabilities(2).checksums.tcp);
}


TEST(PMDPortCapabilitiesTest, DetectsActiveOutputUsers) {
  PMDPort port;
  port.num_queues[PACKET_DIR_OUT] = 2;
  EXPECT_FALSE(port.HasActiveOutputUsers());

  port.users[PACKET_DIR_OUT][1] = reinterpret_cast<const module *>(1);
  EXPECT_TRUE(port.HasActiveOutputUsers());
}

TEST(PmdCapabilitiesTest, MapsGtpOnlyForSourceVerifiedIntelDrivers) {
  rte_eth_dev_info info = {};
  info.tx_offload_capa = RTE_ETH_TX_OFFLOAD_TCP_CKSUM;
  for (const char *driver : {"net_ice", "net_i40e", "net_iavf"}) {
    info.driver_name = driver;
    const auto effective =
        PmdCapabilities::FromDeviceInfo(info).ToTxOffloadCapabilities(
            RTE_ETH_TX_OFFLOAD_TCP_CKSUM, 0);
    EXPECT_TRUE(effective.tunnel_encodings.gtp);
    EXPECT_TRUE(effective.checksums.tcp);
  }
  info.driver_name = "net_unknown";
  const auto unknown =
      PmdCapabilities::FromDeviceInfo(info).ToTxOffloadCapabilities(
          RTE_ETH_TX_OFFLOAD_TCP_CKSUM, 0);
  EXPECT_FALSE(unknown.tunnel_encodings.gtp);
}

TEST(PmdCapabilitiesTest,
     UsesAdvertisedI40eOuterUdpBitOnlyForSupportedDeviceVariant) {
  rte_eth_dev_info info = {};
  info.driver_name = "net_i40e";
  info.tx_offload_capa = RTE_ETH_TX_OFFLOAD_OUTER_UDP_CKSUM;
  auto effective =
      PmdCapabilities::FromDeviceInfo(info).ToTxOffloadCapabilities(
          RTE_ETH_TX_OFFLOAD_OUTER_UDP_CKSUM, 0);
  EXPECT_TRUE(effective.checksums.outer_udp);

  info.tx_offload_capa = 0;
  effective = PmdCapabilities::FromDeviceInfo(info).ToTxOffloadCapabilities(
      RTE_ETH_TX_OFFLOAD_OUTER_UDP_CKSUM, 0);
  EXPECT_FALSE(effective.checksums.outer_udp);
}

TEST(PmdCapabilitiesTest, ConfiguresOnlySupportedChecksumAndGenericTunnelFlags) {
  rte_eth_dev_info info = {};
  info.tx_offload_capa =
      RTE_ETH_TX_OFFLOAD_IPV4_CKSUM | RTE_ETH_TX_OFFLOAD_OUTER_UDP_CKSUM |
      RTE_ETH_TX_OFFLOAD_IP_TNL_TSO | RTE_ETH_TX_OFFLOAD_UDP_TNL_TSO |
      RTE_ETH_TX_OFFLOAD_TCP_TSO | RTE_ETH_TX_OFFLOAD_VXLAN_TNL_TSO |
      RTE_ETH_TX_OFFLOAD_MBUF_FAST_FREE;
  const auto capabilities = PmdCapabilities::FromDeviceInfo(info);
  EXPECT_EQ(RTE_ETH_TX_OFFLOAD_IPV4_CKSUM |
                RTE_ETH_TX_OFFLOAD_OUTER_UDP_CKSUM |
                RTE_ETH_TX_OFFLOAD_IP_TNL_TSO |
                RTE_ETH_TX_OFFLOAD_UDP_TNL_TSO,
            capabilities.ConfiguredTxOffloads());
}

TEST(PmdCapabilitiesTest, MtuAtFrameCapacityFitsSingleMbuf) {
  const PmdCapabilities capabilities =
      PmdCapabilities::FromDeviceInfo(MakeDeviceInfo(576, 9000, true, 9018));
  const uint32_t mtu = kUsableSingleMbufBytes - kEtherOverhead;

  EXPECT_EQ(kUsableSingleMbufBytes,
            capabilities.RxFrameLengthFor(mtu));
  EXPECT_EQ(RxMtuSupport::kSingleMbuf,
            capabilities.RxMtuSupportFor(mtu, kUsableSingleMbufBytes));
}

TEST(PmdCapabilitiesTest, MtuOneByteOverFrameCapacityUsesScatter) {
  const PmdCapabilities capabilities =
      PmdCapabilities::FromDeviceInfo(MakeDeviceInfo(576, 9000, true, 9018));
  const uint32_t mtu = kUsableSingleMbufBytes - kEtherOverhead + 1;

  EXPECT_EQ(kUsableSingleMbufBytes + 1,
            capabilities.RxFrameLengthFor(mtu));
  EXPECT_EQ(RxMtuSupport::kScatter,
            capabilities.RxMtuSupportFor(mtu, kUsableSingleMbufBytes));
}

TEST(PmdCapabilitiesTest, MtuOverFrameCapacityWithoutScatterIsRejected) {
  const PmdCapabilities capabilities =
      PmdCapabilities::FromDeviceInfo(MakeDeviceInfo(576, 9000, false, 9018));
  const uint32_t mtu = kUsableSingleMbufBytes - kEtherOverhead + 1;

  EXPECT_EQ(RxMtuSupport::kScatterUnsupported,
            capabilities.RxMtuSupportFor(mtu, kUsableSingleMbufBytes));
}

TEST(PmdCapabilitiesTest, MtuBelowDeviceMinimumIsRejected) {
  const PmdCapabilities capabilities =
      PmdCapabilities::FromDeviceInfo(MakeDeviceInfo(576, 9000, true, 9018));

  EXPECT_EQ(RxMtuSupport::kBelowDeviceMinMtu,
            capabilities.RxMtuSupportFor(575, kUsableSingleMbufBytes));
}

TEST(PmdCapabilitiesTest, MtuAboveDeviceMaximumIsRejected) {
  const PmdCapabilities capabilities =
      PmdCapabilities::FromDeviceInfo(MakeDeviceInfo(576, 1500, true, 1518));

  EXPECT_EQ(RxMtuSupport::kExceedsDeviceMtu,
            capabilities.RxMtuSupportFor(1501, kUsableSingleMbufBytes));
}

TEST(PmdCapabilitiesTest, JumboMbufRoomIncludesEthernetOverhead) {
  const PmdCapabilities capabilities =
      PmdCapabilities::FromDeviceInfo(MakeDeviceInfo(576, 9000, true, 9018));

  EXPECT_EQ(RxMtuSupport::kSingleMbuf,
            capabilities.RxMtuSupportFor(9000, 9000 + kEtherOverhead));
}

TEST(PmdCapabilitiesTest, UnknownDeviceOverheadUsesEthernetFallback) {
  const PmdCapabilities capabilities = PmdCapabilities::FromDeviceInfo(
      MakeDeviceInfo(576, UINT16_MAX, true, UINT32_MAX));

  EXPECT_EQ(kEtherOverhead, capabilities.rx_frame_overhead);
}

// D-185: rte_eth_rx_metadata_negotiate()'s answer. -ENOTSUP means the PMD has
// no negotiation, which DPDK says to treat as usable; a success that clears
// USER_MARK is a refusal; any other error fails.
TEST(RxMarkNegotiationTest, ClassifiesTheAnswer) {
  constexpr uint64_t kMark = kRxMetadataUserMark;
  constexpr uint64_t kFlag = RTE_ETH_RX_METADATA_USER_FLAG;  // NOLINT(bugprone-signed-bitwise)
  EXPECT_EQ(RxMarkNegotiation::kGranted, ClassifyRxMarkNegotiation(0, kMark));
  EXPECT_EQ(RxMarkNegotiation::kGranted, ClassifyRxMarkNegotiation(0, kMark | kFlag));
  EXPECT_EQ(RxMarkNegotiation::kRefused, ClassifyRxMarkNegotiation(0, 0));
  EXPECT_EQ(RxMarkNegotiation::kRefused, ClassifyRxMarkNegotiation(0, kFlag));
  EXPECT_EQ(RxMarkNegotiation::kAssumed, ClassifyRxMarkNegotiation(-ENOTSUP, 0));
  EXPECT_EQ(RxMarkNegotiation::kAssumed, ClassifyRxMarkNegotiation(-ENOTSUP, kMark));
  EXPECT_EQ(RxMarkNegotiation::kFailed, ClassifyRxMarkNegotiation(-EBUSY, kMark));
  EXPECT_EQ(RxMarkNegotiation::kFailed, ClassifyRxMarkNegotiation(-EIO, kMark));
}

namespace {

// EAL as `bessd --mem_backing=normal` brings it up (--no-huge, malloc-backed
// pools: the library default, D-198), once per process.
void InitEalOnce() {
  static const bool initialized = [] {
    bess::PacketPool::CreateDefaultPools(32767);
    return true;
  }();
  (void)initialized;
}

void OneQueueEachWay(PMDPort &port) {
  port.num_queues[PACKET_DIR_INC] = 1;
  port.num_queues[PACKET_DIR_OUT] = 1;
  port.queue_size[PACKET_DIR_INC] = 1024;
  port.queue_size[PACKET_DIR_OUT] = 1024;
}

}  // namespace

// D-233: another device's carrier is not BESS's to set (a veth's driver would
// even let it).
TEST(PMDPortLinkFromTest, OnlyATapFollowsALink) {
  InitEalOnce();
  PMDPort port;
  OneQueueEachWay(port);
  bess::pb::PMDPortArg arg;
  arg.set_vdev("net_null_link_from0");
  arg.set_link_from("eth0");
  const CommandResponse resp = port.Init(arg);
  EXPECT_EQ(EINVAL, resp.error().code());
  EXPECT_EQ("link_from: only a net_tap vdev can follow a link", resp.error().errmsg());
}

// D-234: net_null has a redirection table and no flow rules. The port starts,
// and ordinary traffic is spread over every queue but the steered one.
TEST(PMDPortSteerTest, OrdinaryTrafficStaysOffTheSteeredQueue) {
  InitEalOnce();
  bess::pb::PMDPortArg arg;
  arg.set_vdev("net_null_steer0");
  arg.add_steer()->set_ethertype(0x0806);
  {
    PMDPort port;
    OneQueueEachWay(port);
    EXPECT_EQ("steer: needs at least two receive queues", port.Init(arg).error().errmsg());
  }
  {
    PMDPort port;  // ConnTrack trusts symmetric_rss with a connection's both directions
    OneQueueEachWay(port);
    port.num_queues[PACKET_DIR_INC] = 3;
    bess::pb::PMDPortArg both = arg;
    both.set_symmetric_rss(true);
    EXPECT_EQ(EINVAL, port.Init(both).error().code());
  }
  PMDPort port;
  OneQueueEachWay(port);
  port.num_queues[PACKET_DIR_INC] = 3;
  port.num_queues[PACKET_DIR_OUT] = 3;
  const CommandResponse resp = port.Init(arg);
  ASSERT_EQ(0, resp.error().code()) << resp.error().errmsg();
  const std::vector<uint16_t> reta = port.rss_config().reta;
  ASSERT_FALSE(reta.empty());
  for (size_t i = 0; i < reta.size(); i++) {
    EXPECT_EQ(i % 2, reta[i]);
  }
  EXPECT_NE(0u, port.rss_config().hf);
  EXPECT_FALSE(port.symmetric_rss());
  port.DeInit();
}

// D-185 on a vdev: net_null has no rx_metadata_negotiate, so DPDK answers
// -ENOTSUP and a port with rx_mark starts. Once the device is configured,
// negotiation is -EBUSY, and a port asking for rx_mark on it is refused with
// the reason; one without rx_mark still starts.
TEST(PMDPortRxMarkTest, NullVdevAnswersEnotsupAndThePortStarts) {
  InitEalOnce();
  const char *kVdev = "net_null_rx_mark0";
  ASSERT_EQ(0, rte_dev_probe(kVdev));
  uint16_t port_id = 0;
  ASSERT_EQ(0, rte_eth_dev_get_port_by_name(kVdev, &port_id));
  uint64_t features = kRxMetadataUserMark;
  EXPECT_EQ(-ENOTSUP, rte_eth_rx_metadata_negotiate(port_id, &features));

  bess::pb::PMDPortArg arg;
  arg.set_port_id(port_id);
  arg.set_rx_mark(true);
  {
    PMDPort port;
    OneQueueEachWay(port);
    const CommandResponse resp = port.Init(arg);
    EXPECT_EQ(0, resp.error().code()) << resp.error().errmsg();
    port.DeInit();
  }
  {
    PMDPort port;
    OneQueueEachWay(port);
    const CommandResponse resp = port.Init(arg);
    EXPECT_EQ(EBUSY, resp.error().code());
    EXPECT_NE(std::string::npos, resp.error().errmsg().find("configured before"))
        << resp.error().errmsg();
  }
  arg.set_rx_mark(false);
  {
    PMDPort port;
    OneQueueEachWay(port);
    const CommandResponse resp = port.Init(arg);
    EXPECT_EQ(0, resp.error().code()) << resp.error().errmsg();
    port.DeInit();
  }
  EXPECT_EQ(0, rte_eal_hotplug_remove("vdev", kVdev));
}

// A device without RSS (net_ring: flow_type_rss_offloads is 0) takes more
// than one Rx queue: since DPDK 26.11 (bd77d52b53) rte_eth_dev_configure
// refuses RSS mode with several Rx queues on such a device, so the port asks
// for none.
TEST(PMDPortRssTest, MultiQueueDeviceWithoutRssStarts) {
  InitEalOnce();
  const char *kVdev = "net_ring_rss0";
  ASSERT_EQ(0, rte_dev_probe(kVdev));
  uint16_t port_id = 0;
  ASSERT_EQ(0, rte_eth_dev_get_port_by_name(kVdev, &port_id));
  rte_eth_dev_info dev_info{};
  ASSERT_EQ(0, rte_eth_dev_info_get(port_id, &dev_info));
  ASSERT_EQ(0u, dev_info.flow_type_rss_offloads);

  bess::pb::PMDPortArg arg;
  arg.set_port_id(port_id);
  {
    PMDPort port;
    OneQueueEachWay(port);
    port.num_queues[PACKET_DIR_INC] = 2;
    port.num_queues[PACKET_DIR_OUT] = 2;
    const CommandResponse resp = port.Init(arg);
    EXPECT_EQ(0, resp.error().code()) << resp.error().errmsg();
    port.DeInit();
  }
  EXPECT_EQ(0, rte_eal_hotplug_remove("vdev", kVdev));
}
