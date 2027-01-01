// SPDX-License-Identifier: BSD-3-Clause

#include "utils/netdev.h"

#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cerrno>
#include <cstdint>

namespace bess::utils {

int SetCarrier(int if_index, bool up) {
  struct {
    nlmsghdr header;
    ifinfomsg info;
    rtattr attribute;
    uint32_t carrier;  // one byte, and padding
  } request = {};
  request.header.nlmsg_len = sizeof(request);
  request.header.nlmsg_type = RTM_NEWLINK;
  request.header.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
  request.info.ifi_family = AF_UNSPEC;
  request.info.ifi_index = if_index;
  request.attribute.rta_type = IFLA_CARRIER;
  request.attribute.rta_len = RTA_LENGTH(sizeof(uint8_t));
  *static_cast<uint8_t *>(RTA_DATA(&request.attribute)) = up ? 1 : 0;

  const int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
  if (fd < 0) {
    return -errno;
  }
  // The kernel handles the request within send(), so its answer is there.
  struct {
    nlmsghdr header;
    nlmsgerr error;
    char rest[512];
  } reply = {};
  int result = 0;
  if (send(fd, &request, sizeof(request), 0) < 0 || recv(fd, &reply, sizeof(reply), MSG_DONTWAIT) < 0) {
    result = -errno;
  } else if (reply.header.nlmsg_type == NLMSG_ERROR) {
    result = reply.error.error;
  }
  close(fd);
  return result;
}

}  // namespace bess::utils
