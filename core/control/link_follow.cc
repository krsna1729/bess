// SPDX-License-Identifier: BSD-3-Clause

#include "control/link_follow.h"

#include <string>

#include "port.h"

namespace bess::control {

void FollowLinks(const runtime::PortRegistry &ports) {
  for (const auto &[name, port] : ports.All()) {
    if (port->link_from().empty()) {
      continue;
    }
    Port *const from = ports.Find(std::string(port->link_from()));
    port->SetCarrier(from != nullptr && from->conf().admin_up && from->GetLinkStatus().link_up);
  }
}

}  // namespace bess::control
