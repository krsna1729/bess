// SPDX-License-Identifier: BSD-3-Clause
// Linux network interfaces, by rtnetlink, in bessd's network namespace.

#ifndef BESS_UTILS_NETDEV_H_
#define BESS_UTILS_NETDEV_H_

namespace bess::utils {

// Turns an interface's carrier on or off (`ip link set <if> carrier on|off`).
// Its driver must allow it: TAP, veth and dummy do. 0, or -errno.
int SetCarrier(int if_index, bool up);

}  // namespace bess::utils

#endif  // BESS_UTILS_NETDEV_H_
