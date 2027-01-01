// SPDX-License-Identifier: BSD-3-Clause

#include "control/link_follow.h"

#include <gtest/gtest.h>

#include <memory>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "port.h"

namespace bess::control {
namespace {

class LinkPort final : public Port {
 public:
  CommandResponse Init(const google::protobuf::Any &) { return CommandSuccess(); }
  void DeInit() override {}
  int RecvPackets(queue_t, PacketHandle *, int) override { return 0; }
  int SendPackets(queue_t, PacketHandle *, int) override { return 0; }
  LinkStatus GetLinkStatus() override {
    return {.speed = 0, .full_duplex = true, .autoneg = true, .link_up = up};
  }
  std::string_view link_from() const override { return from; }
  void SetCarrier(bool on) override { carrier.push_back(on); }

  bool up = true;
  void set_admin_up(bool on) { conf_.admin_up = on; }

  std::string from;
  std::vector<bool> carrier;
};

ADD_DRIVER(LinkPort, "link", "a port with a link the test sets")

LinkPort *Add(runtime::PortRegistry &ports, const std::string &name, std::string from = {}) {
  std::unique_ptr<Port> port(PortBuilder::all_port_builders().at("LinkPort").CreatePort(name));
  auto *raw = static_cast<LinkPort *>(port.get());
  raw->from = std::move(from);
  EXPECT_TRUE(ports.Add(std::move(port)));
  return raw;
}

TEST(LinkFollowTest, APortFollowsTheLinkItNamesAlone) {
  runtime::PortRegistry ports;
  LinkPort *tap = Add(ports, "eth0_host", "eth0");
  FollowLinks(ports);  // no eth0 yet
  LinkPort *nic = Add(ports, "eth0");
  LinkPort *other = Add(ports, "eth1");
  other->up = false;
  FollowLinks(ports);
  nic->up = false;
  FollowLinks(ports);
  nic->up = true;
  FollowLinks(ports);
  nic->set_admin_up(false);
  FollowLinks(ports);
  nic->set_admin_up(true);
  FollowLinks(ports);
  EXPECT_EQ(0, ports.Destroy("eth0"));
  FollowLinks(ports);
  EXPECT_EQ((std::vector<bool>{false, true, false, true, false, true, false}), tap->carrier);
  EXPECT_TRUE(other->carrier.empty());
}

}  // namespace
}  // namespace bess::control
