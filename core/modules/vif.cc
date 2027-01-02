// SPDX-License-Identifier: BSD-3-Clause

#include "vif.h"

#include <any>
#include <cstdint>
#include <cstring>
#include <expected>
#include <optional>
#include <span>
#include <string>

#include "dataplane/transaction_engine.h"
#include "framework/resource_codec.h"
#include "modules/vlan_kernels.h"
#include "packet_mutation.h"
#include "packet_reshape.h"
#include "route/l3_packet.h"
#include "utils/format.h"
#include "utils/logging.h"

namespace {

namespace dataplane = bess::dataplane;
using bess::utils::Arp;
using bess::utils::be16_t;
using bess::utils::be32_t;
using bess::utils::Ethernet;
using bess::utils::Ipv6Address;
using bess::utils::Vlan;

uint64_t MacToUint64(const Ethernet::Address &addr) {
  // Two loads joined in a register: a six-byte copy into a zeroed word is read
  // back before its stores settle, a stall on every packet.
  uint32_t low;
  uint16_t high;
  std::memcpy(&low, addr.bytes, sizeof(low));
  std::memcpy(&high, addr.bytes + sizeof(low), sizeof(high));
  return low | (uint64_t{high} << 32);
}

// An untagged IPv6 frame that carries a Neighbor Solicitation or Advertisement
// directly after its IPv6 header. By its type bytes alone: a malformed one is
// neighbor resolution's to refuse, not traffic.
bool IsNeighborDiscovery(bess::PacketRef pkt) {
  constexpr size_t kNextHeader = sizeof(Ethernet) + 6;
  constexpr size_t kIcmpType = sizeof(Ethernet) + bess::route::kIpv6HeaderSize;
  if (pkt.head_len() <= kIcmpType) {
    return false;
  }
  const auto *frame = pkt.head_data<const uint8_t *>();
  const uint8_t type = frame[kIcmpType];
  return frame[kNextHeader] == bess::route::kIpv6NextHeaderIcmpv6 &&
         (type == static_cast<uint8_t>(bess::route::NdType::kNeighborSolicitation) ||
          type == static_cast<uint8_t>(bess::route::NdType::kNeighborAdvertisement));
}

}  // namespace

// The interfaces are the "<module>/interfaces" resource (D-129); the class
// has no actions.
const Commands Vif::cmds = {};

const ResourceTables Vif::resource_tables = {
    ResourceTable::Map<bess::pb::VifInterfaceKey, bess::pb::VifInterfaceValue>(
        "interfaces", /*requires_paused_workers=*/true)
        .Rebuilds()};

// "<module>/interfaces": key EncodeKey(id), value an Interface (its id
// unset). Workers read the tables without synchronization, so this runs with
// them paused (the codec says so; Reserve refuses otherwise too). Every
// reservation edits the transaction's copy of the tables and rebuilds its
// indexes; the first publish swaps the copy in, which allocates nothing.
class Vif::InterfacesResource final : public dataplane::Resource {
 public:
  explicit InterfacesResource(Vif &owner)
      : Resource(owner.name() + "/interfaces"), owner_(owner) {}

  size_t LiveCount() const override { return owner_.interfaces_by_id_.size(); }

  bool Contains(const dataplane::ResourceKey &key) const override {
    uint32_t id;
    return dataplane::DecodeKey(key, &id) &&
           owner_.interfaces_by_id_.contains(id);
  }

  std::expected<Reservation, std::string> Reserve(
      const dataplane::Op &op) override {
    if (owner_.HasRunningWorker()) {
      return std::unexpected(
          "a worker runs the module (interfaces require paused workers)");
    }
    uint32_t id;
    if (!dataplane::DecodeKey(op.key, &id) || id == 0) {
      return std::unexpected("invalid interface id");
    }
    const bool existed = owner_.interfaces_by_id_.contains(id);
    Interface iface;
    if (op.kind == dataplane::OpKind::kErase) {
      if (!existed) {
        return std::unexpected("not found");
      }
    } else {
      const Interface *value = std::any_cast<Interface>(&op.value);
      if (value == nullptr) {
        return std::unexpected("wrong value type (want a Vif interface)");
      }
      iface = *value;
      iface.id = id;
    }

    Staged &staged = owner_.BeginTransaction();
    if (op.kind == dataplane::OpKind::kErase) {
      staged.interfaces_by_id.erase(id);
    } else {
      staged.interfaces_by_id[id] = iface;
    }
    BuildIndexes(staged.interfaces_by_id, &staged.mac_table, &staged.arp_table,
                 &staged.nd_table);
    Reservation reservation{std::make_unique<PublishOp>(owner_), {}, {}};
    reservation.existed = existed;
    return reservation;
  }

  void EndTransaction() noexcept override { owner_.EndTransaction(); }

 private:
  class PublishOp final : public dataplane::StagedOp {
   public:
    explicit PublishOp(Vif &owner) : owner_(owner) {}
    void Publish(dataplane::Retirer &) noexcept override {
      owner_.PublishStaged();
    }

   private:
    Vif &owner_;
  };

  Vif &owner_;
};

void Vif::BuildIndexes(const InterfaceMap &interfaces, MacIndex *mac_table,
                       ArpIndex *arp_table, NdIndex *nd_table) {
  mac_table->clear();
  arp_table->clear();
  nd_table->clear();
  for (const auto &[id, iface] : interfaces) {
    (*mac_table)[{iface.vlan, MacToUint64(iface.mac_addr)}] = &iface;
    if (iface.ip_addr.value() != 0) {
      (*arp_table)[{iface.vlan, iface.ip_addr.value()}] = &iface;
    }
    if (!iface.ipv6_addr.IsUnspecified()) {
      (*nd_table)[{iface.vlan, iface.ipv6_addr}] = &iface;
    }
  }
}

void Vif::RebuildTables() {
  BuildIndexes(interfaces_by_id_, &mac_table_, &arp_table_, &nd_table_);
}

Vif::Staged &Vif::BeginTransaction() {
  if (staged_ == nullptr) {
    staged_ = std::make_unique<Staged>();
    staged_->interfaces_by_id = interfaces_by_id_;
    published_staged_ = false;
  }
  return *staged_;
}

void Vif::PublishStaged() noexcept {
  // Every reservation of the transaction edited the same copy: the first
  // publish makes all of it live (map swaps keep the indexes' node pointers
  // valid), the rest find it done.
  if (!published_staged_) {
    interfaces_by_id_.swap(staged_->interfaces_by_id);
    mac_table_.swap(staged_->mac_table);
    arp_table_.swap(staged_->arp_table);
    nd_table_.swap(staged_->nd_table);
    published_staged_ = true;
  }
}

void Vif::EndTransaction() noexcept {
  staged_.reset();
  published_staged_ = false;
}

const Vif::Interface *Vif::Lookup(
    uint16_t vlan, const bess::utils::Ethernet::Address &dmac) const {
  auto it = mac_table_.find({vlan, MacToUint64(dmac)});
  if (it != mac_table_.end()) {
    return it->second;
  }
  return nullptr;
}

const Vif::Interface *Vif::LookupByIp(uint16_t vlan,
                                      bess::utils::be32_t ip) const {
  auto it = arp_table_.find({vlan, ip.value()});
  if (it != arp_table_.end()) {
    return it->second;
  }
  return nullptr;
}

const Vif::Interface *Vif::LookupByIpv6(uint16_t vlan,
                                        const Ipv6Address &ip) const {
  auto it = nd_table_.find({vlan, ip});
  if (it != nd_table_.end()) {
    return it->second;
  }
  return nullptr;
}

CommandResponse Vif::Init(const bess::pb::VifArg &arg) {
  using AccessMode = bess::metadata::Attribute::AccessMode;

  vif_id_attr_configured_ = !arg.vif_id_attr().empty();
  domain_attr_configured_ = !arg.route_domain_attr().empty();
  vif_id_attr_name_ = arg.vif_id_attr().empty() ? "vif_id" : arg.vif_id_attr();
  domain_attr_name_ =
      arg.route_domain_attr().empty() ? "route_domain" : arg.route_domain_attr();
  vif_id_attr_ =
      AddMetadataAttr(vif_id_attr_name_, sizeof(be32_t), AccessMode::kWrite);
  route_domain_attr_ =
      AddMetadataAttr(domain_attr_name_, sizeof(be32_t), AccessMode::kWrite);
  if (vif_id_attr_ < 0 || route_domain_attr_ < 0) {
    return CommandFailure(EINVAL,
                          "add_metadata_attr() failed for '%s' or '%s'",
                          vif_id_attr_name_.c_str(),
                          domain_attr_name_.c_str());
  }

  default_gate_ = static_cast<gate_idx_t>(arg.default_gate());

  for (const auto &iface_pb : arg.interfaces()) {
    bess::pb::VifCommandAddArg add_arg;
    add_arg.set_id(iface_pb.id());
    add_arg.set_vlan(iface_pb.vlan());
    add_arg.set_mac_addr(iface_pb.mac_addr());
    add_arg.set_ip_addr(iface_pb.ip_addr());
    add_arg.set_ipv6_addr(iface_pb.ipv6_addr());
    add_arg.set_route_domain(iface_pb.route_domain());
    add_arg.set_gate(iface_pb.gate());
    if (iface_pb.has_neighbor_gate()) {
      add_arg.set_neighbor_gate(iface_pb.neighbor_gate());
    }

    CommandResponse ret = Add(add_arg);
    if (ret.error().code() != 0) {
      return ret;
    }
  }

  resource_ = std::make_unique<InterfacesResource>(*this);
  binding_ = init_context().codecs().Bind(
      *resource_,
      std::make_shared<bess::framework::TypedCodec<bess::pb::VifInterfaceKey,
                                                   bess::pb::VifInterfaceValue>>(
          [](const bess::pb::VifInterfaceKey &key)
              -> std::expected<dataplane::ResourceKey, std::string> {
            if (key.id() == 0) {
              return std::unexpected("interface 'id' must be non-zero");
            }
            return dataplane::EncodeKey(key.id());
          },
          [](const bess::pb::VifInterfaceValue &value)
              -> std::expected<std::any, std::string> {
            if (!bess::IsValidGateValue(value.gate())) {
              return std::unexpected("invalid output gate: " +
                                     std::to_string(value.gate()));
            }
            if (value.has_neighbor_gate() &&
                !bess::IsValidGateValue(value.neighbor_gate())) {
              return std::unexpected("invalid neighbor gate: " +
                                     std::to_string(value.neighbor_gate()));
            }
            // add masks the VLAN; a value must read back as written.
            if (value.vlan() > 0x0FFF) {
              return std::unexpected("invalid VLAN: " +
                                     std::to_string(value.vlan()));
            }
            Interface iface;
            iface.vlan = static_cast<uint16_t>(value.vlan());
            iface.route_domain = value.route_domain();
            iface.gate = static_cast<gate_idx_t>(value.gate());
            iface.neighbor_gate =
                value.has_neighbor_gate()
                    ? static_cast<gate_idx_t>(value.neighbor_gate())
                    : iface.gate;
            if (!value.mac_addr().empty() &&
                !iface.mac_addr.FromString(value.mac_addr())) {
              return std::unexpected("invalid MAC address: '" +
                                     value.mac_addr() + "'");
            }
            if (!value.ip_addr().empty() &&
                !bess::utils::ParseIpv4Address(value.ip_addr(), &iface.ip_addr)) {
              return std::unexpected("invalid IPv4 address: '" +
                                     value.ip_addr() + "'");
            }
            if (!value.ipv6_addr().empty()) {
              const auto parsed =
                  bess::utils::ParseIpv6Address(value.ipv6_addr());
              if (!parsed) {
                return std::unexpected("invalid IPv6 address: '" +
                                       value.ipv6_addr() + "'");
              }
              iface.ipv6_addr = *parsed;
            }
            return std::any(iface);
          },
          // Read back as a client sends an interface: the MAC in lower case
          // and the address in dotted decimal, each omitted when zero (what
          // an omitted one means).
          [this](const auto &visit) {
            for (const auto &[id, iface] : interfaces_by_id_) {
              bess::pb::VifInterfaceKey key;
              key.set_id(id);
              bess::pb::VifInterfaceValue value;
              value.set_vlan(iface.vlan);
              if (MacToUint64(iface.mac_addr) != 0) {
                value.set_mac_addr(iface.mac_addr.ToString());
              }
              if (iface.ip_addr.value() != 0) {
                value.set_ip_addr(bess::utils::ToIpv4Address(iface.ip_addr));
              }
              if (!iface.ipv6_addr.IsUnspecified()) {
                value.set_ipv6_addr(bess::utils::ToIpv6Address(iface.ipv6_addr));
              }
              value.set_route_domain(iface.route_domain);
              value.set_gate(iface.gate);
              if (iface.neighbor_gate != iface.gate) {
                value.set_neighbor_gate(iface.neighbor_gate);
              }
              visit(key, value);
            }
          },
          [this] { return HasRunningWorker(); }));
  if (auto registered = init_context().resources().Register(resource_.get());
      !registered) {
    binding_.Reset();
    resource_.reset();
    return CommandFailure(EEXIST, "%s", registered.error().c_str());
  }
  return CommandSuccess();
}

void Vif::DeInit() {
  if (resource_ == nullptr) {
    return;
  }
  // The interfaces may still be live: the module leaves with them.
  const std::string name = resource_->name();
  auto released = init_context().resources().ReleaseForTeardown(
      std::span<const std::string>(&name, 1));
  CHECK(released) << released.error();
  binding_.Reset();
  resource_.reset();
}

// The init argument's interfaces, validated before anything is installed.
CommandResponse Vif::Add(const bess::pb::VifCommandAddArg &arg) {
  if (arg.id() == 0) {
    return CommandFailure(EINVAL, "interface 'id' must be non-zero");
  }
  if (!bess::IsValidGateValue(arg.gate())) {
    return CommandFailure(EINVAL, "invalid output gate: %u", arg.gate());
  }
  if (arg.has_neighbor_gate() && !bess::IsValidGateValue(arg.neighbor_gate())) {
    return CommandFailure(EINVAL, "invalid neighbor gate: %u",
                          arg.neighbor_gate());
  }

  Interface iface;
  iface.id = arg.id();
  // The resource codec refuses a VLAN above 12 bits; the init path is the
  // same configuration and must refuse it too, not silently mask it to 0.
  if (arg.vlan() > 0x0FFF) {
    return CommandFailure(EINVAL, "invalid VLAN id: %u", arg.vlan());
  }
  iface.vlan = static_cast<uint16_t>(arg.vlan());
  iface.route_domain = arg.route_domain();
  iface.gate = static_cast<gate_idx_t>(arg.gate());
  iface.neighbor_gate = arg.has_neighbor_gate()
                            ? static_cast<gate_idx_t>(arg.neighbor_gate())
                            : iface.gate;

  if (!arg.mac_addr().empty()) {
    if (!iface.mac_addr.FromString(arg.mac_addr())) {
      return CommandFailure(EINVAL, "invalid MAC address: '%s'",
                            arg.mac_addr().c_str());
    }
  }

  if (!arg.ip_addr().empty()) {
    if (!bess::utils::ParseIpv4Address(arg.ip_addr(), &iface.ip_addr)) {
      return CommandFailure(EINVAL, "invalid IPv4 address: '%s'",
                            arg.ip_addr().c_str());
    }
  }

  if (!arg.ipv6_addr().empty()) {
    const auto parsed = bess::utils::ParseIpv6Address(arg.ipv6_addr());
    if (!parsed) {
      return CommandFailure(EINVAL, "invalid IPv6 address: '%s'",
                            arg.ipv6_addr().c_str());
    }
    iface.ipv6_addr = *parsed;
  }

  interfaces_by_id_[iface.id] = iface;
  RebuildTables();
  return CommandSuccess();
}

int Vif::OnEvent(bess::Event event) {
  if (event != bess::Event::PreResume) {
    return -ENOTSUP;
  }
  // Metadata offsets are assigned just before this. A Vif in a graph that
  // consumes neither name is valid and quiet; a configured name promises a
  // reader, and its absence is a misconfiguration.
  const auto report = [this](bool configured, const std::string &attr,
                             const char *what) {
    if (configured) {
      LOG(WARNING) << "Vif '" << name() << "': nothing reads '" << attr
                   << "'; packets carry no " << what;
    } else {
      VLOG(1) << "Vif '" << name() << "': nothing reads '" << attr << "'";
    }
  };
  if (!bess::metadata::IsValidOffset(attr_offset(vif_id_attr_))) {
    report(vif_id_attr_configured_, vif_id_attr_name_, "vif id");
  }
  if (!bess::metadata::IsValidOffset(attr_offset(route_domain_attr_))) {
    report(domain_attr_configured_, domain_attr_name_, "route domain");
  }
  return 0;
}

void Vif::ProcessBatch(Context *ctx, bess::PacketBatch *batch) {
  const auto vif_offset = attr_offset(vif_id_attr_);
  const auto domain_offset = attr_offset(route_domain_attr_);
  // Each write has its own offset: a name nothing reads skips only that
  // write, never the other one (a PacketStore downstream keys on the vif id).
  const bool write_vif = bess::metadata::IsValidOffset(vif_offset);
  const bool write_domain = bess::metadata::IsValidOffset(domain_offset);

  // Every in-place write here -- the tag strip and the ARP and ND answers --
  // needs the payload to be this packet's alone: a clone's bytes are seen by
  // every holder. A shared one is copied first (D-153); the copy may replace
  // the mbuf (`send` puts the one `pkt` names in the batch) and resegment it, so
  // each caller re-reads the frame from the copy. False: the copy failed and
  // the packet is unchanged.
  const auto own = [](bess::PacketRef &pkt) {
    if (likely(bess::packet::PayloadWriteabilityOf(pkt) ==
               bess::packet::PayloadWriteability::kWritable)) {
      return true;
    }
    bess::PacketHandle copy = pkt.handle();
    if (!bess::packet::EnsureWritable(copy)) {
      return false;
    }
    pkt = bess::PacketRef(copy);
    return true;
  };

  const int cnt = batch->cnt();
  gate_idx_t ogates[bess::PacketBatch::kMaxBurst];
  // A burst is mostly for one interface: the last match, tried first.
  const Interface *last = nullptr;
  for (int i = 0; i < cnt; i++) {
    bess::PacketRef pkt = batch->packet(i);
    const auto send = [&](gate_idx_t ogate) {
      batch->handles()[i] = pkt.handle();  // own() may have replaced it
      ogates[i] = ogate;
    };
    if (unlikely(pkt.head_len() < sizeof(Ethernet))) {
      send(default_gate_);
      continue;
    }

    uint16_t vlan = 0;
    uint32_t tag = 0;  // as stored, to put back
    // Check for an 802.1Q / 802.1ad VLAN tag.
    const be16_t tpid = pkt.head_data<const Ethernet *>()->ether_type;

    bool tagged = (tpid == be16_t(Ethernet::Type::kVlan)) ||
                  (tpid == be16_t(Ethernet::Type::kQinQ));

    if (tagged) {
      // The strip's 16-byte move needs the tag and the EtherType after it in
      // the first segment. A frame without them (a truncated tag, or a chain
      // split inside it) has no VLAN to steer by: it goes to the default
      // gate as it came, as a frame without an Ethernet header does, never
      // steered as VLAN 0 with its tag still on.
      constexpr size_t kTagged = sizeof(Ethernet) + sizeof(Vlan);
      if (unlikely(pkt.head_len() < kTagged)) {
        send(default_gate_);
        continue;
      }
      if (unlikely(!own(pkt) || pkt.head_len() < kTagged)) {
        send(DROP_GATE);
        continue;
      }
      char *head = pkt.head_data<char *>();
      const be16_t tci =
          reinterpret_cast<const Vlan *>(head + sizeof(Ethernet))->tci;
      vlan = static_cast<uint16_t>(static_cast<uint32_t>(tci.value()) & 0x0FFFU);

      std::memcpy(&tag, head + 12, sizeof(tag));

      // Strip the VLAN tag in place. Cannot fail: the first segment holds at
      // least kTagged bytes.
      pkt.adj(4);
      bess::arch::RemoveVlanTag(head);
    }

    const be16_t ether_type = pkt.head_data<const Ethernet *>()->ether_type;

    // An ARP or ND frame: it leaves its interface by the neighbor gate.
    bool neighbor = false;

    // Handle ARP requests for local VIF addresses: the resolution library's
    // local responder rewrites the frame into the reply (l3_packet.h,
    // AnswerArpRequest); the fields, the in-place packet and the gate are
    // unchanged.
    if (ether_type == be16_t(Ethernet::Type::kArp)) {
      neighbor = true;
      const std::optional<bess::route::ArpMessage> arp =
          bess::route::ParseArp(std::span<const uint8_t>(
              pkt.head_data<const uint8_t *>(), pkt.head_len()));
      if (arp && arp->opcode == bess::utils::Arp::kRequest) {
        const Interface *iface = LookupByIp(vlan, arp->target_ip);
        if (iface != nullptr) {
          if (unlikely(!own(pkt))) {
            send(DROP_GATE);
            continue;
          }
          const std::span<uint8_t> frame(pkt.head_data<uint8_t *>(),
                                         pkt.head_len());
          if (bess::route::AnswerArpRequest(frame, iface->mac_addr,
                                            iface->ip_addr)) {
            if (write_vif) {
              _set_attr_with_offset<be32_t>(vif_offset, pkt,
                                            be32_t(iface->id));
            }
            if (write_domain) {
              _set_attr_with_offset<be32_t>(domain_offset, pkt,
                                            be32_t(iface->route_domain));
            }
            send(iface->neighbor_gate);
            continue;
          }
        }
      }
    }

    // Answer a Neighbor Solicitation for a local IPv6 address. The ARP path
    // above is unchanged; this is the same local-responder split for ND. The
    // answer always carries the target link-layer option (RFC 4861 7.2.4),
    // so it is kNdFrameSize even for a DAD solicitation that had no option:
    // the packet grows into its tailroom.
    if (ether_type == be16_t(Ethernet::Type::kIpv6) && IsNeighborDiscovery(pkt)) {
      neighbor = true;
      const std::optional<bess::route::NdMessage> nd =
          bess::route::ParseNeighborDiscovery(std::span<const uint8_t>(
              pkt.head_data<const uint8_t *>(), pkt.head_len()));
      if (nd && nd->type == bess::route::NdType::kNeighborSolicitation) {
        const Interface *iface = LookupByIpv6(vlan, nd->target_ip);
        if (iface != nullptr && unlikely(!own(pkt))) {
          send(DROP_GATE);
          continue;
        }
        // The answer is always kNdFrameSize. A linear packet grows into its
        // tailroom (or shrinks) with both lengths updated; a chained packet's
        // later segments are not ours to rewrite, so only a first segment of
        // exactly the answer's size is replaced, leaving every segment length
        // (and pkt_len) unchanged.
        const bool linear = pkt.is_linear();
        if (iface != nullptr &&
            (linear || pkt.head_len() == bess::route::kNdFrameSize)) {
          uint8_t *bytes = pkt.head_data<uint8_t *>();
          const std::span<const uint8_t> frame(bytes, pkt.head_len());
          const size_t capacity =
              pkt.head_len() + (linear ? pkt.tailroom() : 0);
          const std::span<uint8_t> out(bytes, capacity);
          const size_t answered = bess::route::AnswerNeighborSolicitation(
              frame, iface->mac_addr, iface->ipv6_addr, out);
          if (answered != 0) {
            if (write_vif) {
              _set_attr_with_offset<be32_t>(vif_offset, pkt,
                                            be32_t(iface->id));
            }
            if (write_domain) {
              _set_attr_with_offset<be32_t>(domain_offset, pkt,
                                            be32_t(iface->route_domain));
            }
            if (linear) {
              pkt.set_data_len(static_cast<uint16_t>(answered));
              pkt.set_total_len(static_cast<uint32_t>(answered));
            }
            send(iface->neighbor_gate);
            continue;
          }
        }
      }
    }

    // Read after the answers: a copy for an answer not given may have
    // replaced the mbuf.
    const Ethernet *eth = pkt.head_data<const Ethernet *>();

    // Lookup destination VIF by (vlan, dmac)
    const Interface *iface = last;
    if (iface == nullptr || iface->vlan != vlan ||
        std::memcmp(&iface->mac_addr, &eth->dst_addr, sizeof(eth->dst_addr)) != 0) {
      iface = Lookup(vlan, eth->dst_addr);
    }
    if (iface != nullptr) {
      last = iface;
      if (write_vif) {
        _set_attr_with_offset<be32_t>(vif_offset, pkt, be32_t(iface->id));
      }
      if (write_domain) {
        _set_attr_with_offset<be32_t>(domain_offset, pkt,
                                      be32_t(iface->route_domain));
      }
      send(neighbor ? iface->neighbor_gate : iface->gate);
    } else {
      // No interface's: it leaves as it came. Without its tag, a frame of one
      // VLAN would pass for another's. The strip left the room it needs. VLAN 0
      // is no VLAN, only a priority: untagged, as an interface's is.
      if (vlan != 0) {
        bess::arch::InsertVlanTag(pkt.prepend(sizeof(tag)), tag);
      }
      send(default_gate_);
    }
  }
  EmitBatch(ctx, batch, ogates);
}

std::string Vif::GetDesc() const {
  return bess::utils::Format("%zu interfaces", interfaces_by_id_.size());
}

ADD_MODULE(Vif, "vif",
           "Virtual interface multiplexer, VLAN tag stripper, and local ARP "
           "responder")
