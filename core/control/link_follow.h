// SPDX-License-Identifier: BSD-3-Clause
// Ports that show another port's link as their own (Port::link_from), such as
// the TAP that is the host's end of a NIC (D-233).

#ifndef BESS_CONTROL_LINK_FOLLOW_H_
#define BESS_CONTROL_LINK_FOLLOW_H_

#include <chrono>

#include "runtime/runtime_state.h"

namespace bess::control {

inline constexpr std::chrono::milliseconds kLinkFollowPeriod{100};

// Gives each such port the state of the link it names: up when that port
// exists, is administratively up and has a link. The caller holds the
// control-plane lock. scale: bounded by ports.
void FollowLinks(const runtime::PortRegistry &ports);

}  // namespace bess::control

#endif  // BESS_CONTROL_LINK_FOLLOW_H_
