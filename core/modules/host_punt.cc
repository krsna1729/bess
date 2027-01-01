// SPDX-License-Identifier: BSD-3-Clause

#include "modules/host_punt.h"

#include <algorithm>
#include <cerrno>
#include <memory>
#include <optional>
#include <span>
#include <utility>

#include "utils/format.h"

namespace route = bess::route;
namespace meter = bess::meter;

namespace {
std::span<const uint8_t> Head(bess::PacketRef pkt) {
  return {pkt.head_data<const uint8_t *>(), static_cast<size_t>(pkt.head_len())};
}
}  // namespace

HostPunt::Limits::Limits(size_t interfaces, std::vector<meter::MeterProfile> profiles)
    : profiles_(std::move(profiles)), storage_(interfaces * profiles_.size()) {
  for (size_t i = 0; i < storage_.size(); i++) {
    // Cannot fail: the storage is aligned and the profile valid.
    CHECK(meter::MeterState::ConstructAt(&storage_[i], profiles_[i % profiles_.size()],
                                         meter::MeterSharing::kShared));
  }
}

HostPunt::Limits::~Limits() {
  std::destroy_n(states(), storage_.size());
}

size_t HostPunt::Limits::Bytes(size_t interfaces,
                               const std::vector<meter::MeterProfile> &profiles) noexcept {
  return bess::utils::DpdkArray<Storage>::Bytes(interfaces * profiles.size()) +
         GlibcBytes(interfaces, profiles);
}

size_t HostPunt::Limits::GlibcBytes(size_t /*interfaces*/,
                                    const std::vector<meter::MeterProfile> &profiles) noexcept {
  return profiles.size() * sizeof(meter::MeterProfile);
}

size_t HostPunt::Limits::bytes() const noexcept {
  return storage_.bytes() + profiles_.size() * sizeof(meter::MeterProfile);
}

CommandResponse HostPunt::AddInterface(const bess::pb::HostPuntArg::Interface &arg) {
  route::PuntInterface out;
  Gates gates;
  if (!out.mac.FromString(arg.mac_addr()) || out.mac.IsZero() ||
      (out.mac.bytes[0] & 1u) != 0) {
    return CommandFailure(EINVAL, "'%s' is not an interface's MAC address",
                          arg.mac_addr().c_str());
  }
  for (const auto &other : interfaces_) {
    if (other.mac == out.mac) {
      return CommandFailure(EINVAL, "two interfaces have the MAC %s", arg.mac_addr().c_str());
    }
  }
  if (arg.input() >= kNumIGates || arg.gate() >= kNumOGates) {
    return CommandFailure(EINVAL, "interface %s: invalid gate", arg.mac_addr().c_str());
  }
  gates.input = static_cast<gate_idx_t>(arg.input());
  gates.gate = static_cast<gate_idx_t>(arg.gate());
  for (const std::string &text : arg.addresses()) {
    bess::utils::be32_t v4;
    if (const auto v6 = bess::utils::ParseIpv6Address(text)) {
      out.ipv6.push_back(*v6);
    } else if (bess::utils::ParseIpv4Address(text, &v4)) {
      out.ipv4.push_back(v4);
    } else {
      return CommandFailure(EINVAL, "'%s' is not an IP address", text.c_str());
    }
  }
  interfaces_.push_back(std::move(out));
  gates_.push_back(gates);
  return CommandSuccess();
}

CommandResponse HostPunt::AddRule(const bess::pb::HostPuntArg::Rule &arg,
                                  std::vector<meter::MeterProfile> &profiles) {
  const char *name = arg.name().c_str();
  // It is part of a counter's name.
  if (arg.name().empty() || !std::ranges::all_of(arg.name(), [](char c) {
        return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_';
      })) {
    return CommandFailure(EINVAL, "rule '%s': a name is lower-case letters, digits and '_'", name);
  }
  if (std::ranges::any_of(rules_, [&](const Rule &other) { return other.name == arg.name(); })) {
    return CommandFailure(EINVAL, "two rules are named '%s'", name);
  }
  if (arg.ethertype() > UINT16_MAX || arg.protocol() > UINT8_MAX || arg.src_port() > UINT16_MAX ||
      arg.dst_port() > UINT16_MAX || arg.hop_limit() > UINT8_MAX) {
    return CommandFailure(EINVAL, "rule '%s': a field's value is too large", name);
  }
  Rule out;
  out.name = arg.name();
  out.drop = arg.drop();
  out.match.ethertype = static_cast<uint16_t>(arg.ethertype());
  out.match.fragment = arg.fragment();
  if (arg.has_protocol()) {
    out.match.protocol = static_cast<uint8_t>(arg.protocol());
  }
  if (!arg.source().empty()) {
    out.match.source = route::PuntPrefix::Parse(arg.source());
    if (!out.match.source) {
      return CommandFailure(EINVAL, "rule '%s': '%s' is not an IP prefix", name,
                            arg.source().c_str());
    }
  }
  if (arg.has_src_port()) {
    out.match.src_port = static_cast<uint16_t>(arg.src_port());
  }
  if (arg.has_dst_port()) {
    out.match.dst_port = static_cast<uint16_t>(arg.dst_port());
  }
  if (arg.has_hop_limit()) {
    out.match.hop_limit = static_cast<uint8_t>(arg.hop_limit());
  }
  if (arg.drop()) {
    if (arg.packets_per_second() != 0 || arg.burst() != 0) {
      return CommandFailure(EINVAL, "rule '%s' drops: it has no rate", name);
    }
  } else {
    if (arg.packets_per_second() == 0 || arg.packets_per_second() > kMaxRate ||
        arg.burst() > kMaxRate) {
      return CommandFailure(EINVAL, "rule '%s': packets_per_second must be in [1, %llu]", name,
                            static_cast<unsigned long long>(kMaxRate));
    }
    auto profile = meter::MeterProfile::Create(meter::SrTcmSpec{
        .committed_rate = arg.packets_per_second(),
        .committed_burst = arg.burst() == 0 ? kDefaultBurst : arg.burst()});
    if (!profile) {
      return CommandFailure(EINVAL, "rule '%s': %s", name, meter::MeterErrorName(profile.error()));
    }
    profiles.push_back(*profile);
  }
  profile_of_.push_back(arg.drop() ? 0 : profiles.size() - 1);
  rules_.push_back(std::move(out));
  return CommandSuccess();
}

CommandResponse HostPunt::Init(const bess::pb::HostPuntArg &arg) {
  if (arg.interfaces_size() == 0 || arg.interfaces_size() > kMaxInterfaces) {
    return CommandFailure(EINVAL, "interfaces: 1 to %d", kMaxInterfaces);
  }
  if (arg.rules_size() == 0 || arg.rules_size() > kMaxRules) {
    return CommandFailure(EINVAL, "rules: 1 to %d", kMaxRules);
  }
  requests_ = arg.neighbor_requests();
  for (const auto &interface : arg.interfaces()) {
    if (CommandResponse err = AddInterface(interface); err.error().code() != 0) {
      return err;
    }
  }
  std::vector<meter::MeterProfile> profiles;
  profiles.reserve(static_cast<size_t>(arg.rules_size()));
  std::vector<std::string> names{"not_for_us", "no_rule", "copy_failed"};
  for (const auto &rule : arg.rules()) {
    if (CommandResponse err = AddRule(rule, profiles); err.error().code() != 0) {
      return err;
    }
    // Two per rule, so that a rule's are found by its position.
    names.push_back((rule.drop() ? "dropped_" : "handed_") + rule.name());
    names.push_back("limited_" + rule.name());
  }
  limits_ = init_context().memory().Create<Limits>("limits", interfaces_.size(),
                                                   std::move(profiles));
  counters_ = init_context().memory().Create<bess::stats::CounterSet>("counters", names);
  observations_ = init_context().metrics().Register([this](bess::stats::MetricWriter &writer) {
    const auto snapshot = counters_->Snapshot();
    for (size_t i = 0; i < snapshot.totals.size(); i++) {
      const bool limit_of_a_drop =
          i >= kFixedCounters && (i - kFixedCounters) % 2 == 1 && rules_[(i - kFixedCounters) / 2].drop;
      if (!limit_of_a_drop) {
        WriteObservation(writer, counters_->names()[i], snapshot.totals[i]);
      }
    }
  });
  return CommandSuccess();
}

void HostPunt::DeInit() {
  observations_.Reset();
  counters_.reset();
  limits_.reset();
}

std::optional<size_t> HostPunt::Decide(const route::PuntFrame &frame, size_t interface,
                                       uint64_t now,
                                       const bess::stats::CounterSet::Update &count) noexcept {
  for (size_t r = 0; r < rules_.size(); r++) {
    if (!route::Matches(rules_[r].match, frame)) {
      continue;
    }
    if (rules_[r].drop) {
      count.Add(kFixedCounters + 2 * r, 1);
      return std::nullopt;
    }
    if (!limits_->Allow(interface, profile_of_[r], now)) {
      count.Add(kFixedCounters + 2 * r + 1, 1);
      return std::nullopt;
    }
    return r;
  }
  count.Add(kNoRule, 1);
  return std::nullopt;
}

void HostPunt::ProcessBatch(Context *ctx, bess::PacketBatch *batch) {
  const uint64_t now = meter::MeterNow();
  const gate_idx_t input = ctx->current_igate;
  gate_idx_t gates[bess::PacketBatch::kMaxBurst];
  // An interface's own input takes no other's frames: they came by another link.
  const bool link = std::ranges::any_of(gates_, [&](const Gates &g) { return g.input == input; });
  auto count = counters_->Updating(ctx->wid);
  for (int i = 0; i < batch->cnt(); i++) {
    bess::PacketRef pkt = batch->packet(i);
    gates[i] = DROP_GATE;
    const auto head = Head(pkt);
    const auto frame = route::ReadPuntFrame(head, pkt.total_len());
    if (!frame) {
      count.Add(kNotForUs, 1);
      continue;
    }
    // A group frame is every interface's on the link it came from, so each
    // gets one: the first the frame itself, the others copies.
    const bool group = (head[0] & 1u) != 0;
    bool any = false;
    for (size_t k = 0; k < interfaces_.size(); k++) {
      if (((group || link) && gates_[k].input != input) ||
          !route::IsForInterface(head, *frame, interfaces_, k, requests_)) {
        continue;
      }
      any = true;
      if (const auto rule = Decide(*frame, k, now, count)) {
        if (gates[i] == DROP_GATE) {
          gates[i] = gates_[k].gate;
        } else if (bess::PacketHandle copy = bess::PacketCopyWithMetadata(pkt.handle())) {
          EmitPacket(ctx, bess::PacketRef(copy), gates_[k].gate);
        } else {
          count.Add(kCopyFailed, 1);
          continue;
        }
        count.Add(kFixedCounters + 2 * *rule, 1);
      }
      if (!group) {
        break;
      }
    }
    if (!any) {
      count.Add(kNotForUs, 1);
    }
  }
  EmitBatch(ctx, batch, gates);
}

uint64_t HostPunt::Count(const std::string &counter) const {
  const auto &names = counters_->names();
  const auto at = std::ranges::find(names, counter);
  return at == names.end() ? 0 : counters_->Snapshot().totals[static_cast<size_t>(at - names.begin())];
}

std::string HostPunt::GetDesc() const {
  const auto snapshot = counters_->Snapshot();
  uint64_t handed = 0;
  for (size_t r = 0; r < rules_.size(); r++) {
    handed += rules_[r].drop ? 0 : snapshot.totals[kFixedCounters + 2 * r];
  }
  return bess::utils::Format("%zu interfaces, %zu rules, %llu handed over", interfaces_.size(),
                             rules_.size(), static_cast<unsigned long long>(handed));
}

ADD_MODULE(HostPunt, "host_punt",
           "hands frames for this node's own addresses to its host's stack, by rule and rate")
