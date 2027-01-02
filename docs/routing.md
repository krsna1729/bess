# Routing in BESS

The router library (`core/route/`) provides per-domain dual-stack longest-prefix FIBs, next hops with
neighbor state and link addresses, ECMP groups, and IPv4/IPv6 packet mechanics. `NeighborResolver` supplies
ARP and ND state transitions. The reference appliance R1 (`examples/appliances/router/`, an application) and
the `Router` module (`core/modules/router.cc`, a graph adapter) use the route library. The Router module also
drives the resolver through its maintenance and task paths.

## The machine, in five steps

1. **A frame arrives.** The interface it arrived on decides the routing context: a **route domain** (a VRF; in
   3GPP terms a network instance). A packet carries it as the `route_domain` metadata a VIF writes, or the
   caller passes it (an interface's VRF).
2. **Look the destination up** in that domain's IPv4 or IPv6 FIB: longest prefix match. The most-specific
   matching prefix wins.
3. **The entry names a next hop.** The next hop's egress interface, neighbor state and link addresses are the
   **adjacency**: "write these MACs, send out this interface."
4. **Per-hop duties**: decrement the IPv4 TTL (and fix its header checksum), or decrement the IPv6 hop limit;
   a graph that enforces an MTU checks it here (`CheckMtu` is the library's helper for IPv4 only).
5. **Egress.** If the neighbor's MAC is not known, the policy decides: drop, queue (which triggers the
   resolution), or punt to a slow path. BESS leaves that choice to the application.

## RIB and FIB: BESS has the FIB

A **RIB** is what routes exist and which one is best — built by a control plane from connected interfaces,
static configuration and protocols (OSPF/BGP/IS-IS), with preference and metrics breaking ties, and recursion
resolving a next hop that is itself reached by another route. A **FIB** is the distilled lookup the dataplane
consults per packet: prefix → next hop(s), only for usable entries, as an LPM structure (DPDK `rte_lpm` /
`rte_fib`; Linux `fib_trie`; VPP's mtrie).

BESS has no RIB. `LpmRouteTable` *is* the FIB, and whoever programs it — a controller through a transaction, an
application, a netlink mirror — is playing the RIB's role. That is the same position VPP and Linux-with-FRR
take, except that they at least offer a protocol daemon as a client. There is no best-path selection, no
preference, no recursion: a route names what it means.

## Route → next hop → adjacency

The three-layer decomposition is the part worth internalizing:

| layer | question | content | changes when |
|---|---|---|---|
| FIB entry | which prefix? | prefix → next-hop id or group id | a route changes |
| next hop | who do I send to? | egress interface, neighbor address, neighbor state | a route or a neighbor is added |
| adjacency | what bytes go on the wire? | source MAC, destination MAC | the neighbor's MAC changes |

BESS has exactly this split: `RouteKey{domain, prefix}` → a next-hop id, and
`NextHop{egress, neighbor, dst_mac, src_mac}`. When a neighbor resolves, `NeighborTable::Update` returns the
next hops to republish and the application calls `Router::SetNextHop`; **routes never move**. An ARP reply is
one object store, not a route update, so there is no churn and no transient hole. A route to a next-hop group
is the same shape one level up: the FIB names the group, and the group's member is chosen by the frame's own
flow hash (`route::FlowHash`), so a flow keeps one member (D-156); which fields that hash reads is the graph's
choice -- the whole flow by default, the address pair alone with `FLOW_HASH_L3` (D-163).

A group's members are **active** or **standby**, and each next hop has an **availability** input
(`<router>/next_hop_state`, or `Router::SetNextHopDown` directly; D-184), a static next hop and one bound to a
neighbor alike. Availability belongs to the next hop: a path is down once, and every group holding it follows,
behind IPv4 and IPv6 routes alike. A group selects among its available actives; with every
active down, among its available standbys; with everything down, among all its actives (fail open, so the neighbor
state decides, as it does with no availability input). A member that goes down loses only its own flows, spread
over the others, and gets them back when it comes up. Deciding availability is not the Router's job: BFD, ICMP or
application probes, or a controller, write it.

A next hop whose egress interface is absent (`kInvalidInterfaceId`; on the module's wire, `egress_gate =
DROP_GATE`) forwards nowhere: the chain reports `kNoEgress` and the packet ends there. That is the blackhole
shape -- `0.0.0.0/0` to such a hop is the domain's default that drops, and a local `/32` uses it for the
node's own address -- and the module counts what it drops as `blackholed`, apart from `no route`, because the
route exists and chose that hop (D-160).

## The pieces

| file | what it is |
|---|---|
| `route/route_table.h` | the FIB: `LpmRouteTable` (rte_lpm or rte_fib, D-132) for IPv4 and `Ipv6RouteTable` (rte_fib6, two instances, D-183) for IPv6, lock-free lookups, the `/0` route kept beside the structure |
| `route/router.h` | the router: route domains, per-domain dual-stack FIBs, next hops, next-hop groups, `Resolve`/`ResolveBatch`, the direct setters and the transactional resource (`Enroll`) |
| `route/neighbor_table.h` | neighbor state keyed by (interface, address family, address); `Bind`/`Update` return the next hops to republish |
| `route/neighbor_resolver.h` | the IPv4/IPv6 neighbor state machine: ARP or ND solicitation, retries/backoff, aging, MAC change, failure/recovery, interface identity; returns frames and neighbor updates (`docs/neighbor-resolution.md`) |
| `route/l3_packet.h` | packet mechanics: IPv4 TTL/checksum, IPv6 hop limit, `FlowHash`, MTU, ICMPv4 errors, ARP and IPv6 ND build/parse |
| `route/forward.h` | the dual-stack forwarding chain both callers share (D-157, D-183): `ResolveFrame(s)` (read) and `WriteForwarded` (write), IPv4 and IPv6 through one implementation; `ResolveWrittenIpv4` reads an IPv4 header the caller has just written, for a router without next-hop groups; link-local/multicast IPv6 is never routed |
| `route/connected_routes.h` | the routes an interface address implies (D-178): `DerivedRoutes::Derive` for connected + local, deterministic order and stable keys, `InstallationOps`/`EraseOps` for the controller's transaction |
| `route/lpm_resource.h` | one IPv4 `LpmRouteTable` as a transaction resource (D-111): prefix → an opaque value whose meaning is the module's |
| `packet_parse.h` | the checked parse the chain starts from (`packet::ParseFrame`) |

## Two recipes

**Recipe A — policy forwarding (per-flow next hops).** A classifier picks the next hop, writes it as
`next_hop_id` metadata, and the Router resolves it and leaves on that hop's egress gate:

```
ports/vifs -> classifier (next_hop_id) -> Router -> ports
```

The Router decrements the IPv4 TTL and fixes its checksum, or decrements the
IPv6 hop limit, before the L2 rewrite, exactly as destination mode does (D-153,
D-183); a frame arriving with a hop count of 0 or 1 is dropped and counted as
TTL expired. No FIB routes are needed: the classifier selects a hop, and the
Router resolves it to an egress gate.

**Recipe B — a routed network.** Ports and VIFs feed the Router, which looks each packet's own destination up
in its route domain and forwards it:

```
ports/vifs -> Router (domains, routes, groups, next hops) -> ports
```

The chain decrements the IPv4 TTL and fixes its checksum, or decrements the IPv6 hop limit, in this mode
(D-155). The Router module's configured NeighborResolver processes ARP/ND input and timers on its control
maintenance path, publishes whole next-hop objects through transactions, and emits solicitation frames from
its task on the configured output gate. An unresolved neighbor remains fail-closed until a valid reply or
advertisement updates it. Routes, next hops, neighbor bindings, next-hop availability and groups use the
module resources (`<router>/routes`, `/next_hops`, `/neighbors`, `/next_hop_state`, `/groups`) in
transactions, or direct library APIs.
For IPv4, `route::ConnectedRouteFor(address, length, egress)` returns an
interface prefix with an unresolved next hop (D-164). IPv6 routes are
configured with `RouterRouteKey.ipv6` and an `Ipv6Prefix`; they share the
same route domain and next-hop resources. The Router does not synthesize
connected IPv6 routes.

`RouterArg.domain_attr` defaults to `route_domain`; several Routers can read
different domain attributes, e.g. an overlay and an underlay FIB. A
`RouterRouteKey` sets exactly one of `ipv4` or `ipv6` (with `prefix_length`
and `domain`), so an IPv6 route is written as `{ipv6: "2001:db8::",
prefix_length: 32}`. The ingress interface attribute (`ingress_interface_attr`,
default `vif_id`, what Vif writes) is independent of the route domain. A
binding in `<router>/neighbors` owns its next-hop id: routes and groups name
it, a static `<router>/next_hops` entry for the same id is refused, and an
unbind is refused while anything names it: a route, a group, or another
module's value naming it through `<router>/next_hops` (a classifier result
field, D-187). The interface id is
the Router's logical `InterfaceId` (`egress_gate + 1`), not a queue id or any
other ingress tag; the graph must tag ARP/ND input with that id.
docs/neighbor-resolution.md has the resource's rules, `get_neighbors`, and
IPv4-only, IPv6-only and dual-stack configuration examples.

## Address families and sizing

The family rules depend on the mode (D-183).

**Next-hop-id mode (`ROUTE_MODE_NEXT_HOP_ID`, the default).** The packet's
next-hop id is the decision, so the Router has no FIB: it allocates none in
any family, takes no family setting, and forwards IPv4 and IPv6 alike,
decrementing each packet's TTL or hop limit by the packet's own family. Init
refuses every field only a FIB would read, each with "a
ROUTE_MODE_NEXT_HOP_ID router has no FIB": the four FIB sizing fields below,
a non-default `backend`, a nonzero `max_groups` (only a route names a group),
`max_domains` above 1, a non-default `flow_hash`, `domain_attr`, and
`punt_miss_gate` or `punt_unresolved_gate` (even an explicit 8192). Every
`<router>/routes` and `<router>/groups` write is refused with an error that
names the mode. `max_next_hops` is bounded by the 32-bit id rather than the
FIB's 24-bit route value. Interface addresses and neighbor bindings of either
family are accepted. An empty `RouterArg` is a valid next-hop-id Router.

**Destination mode (`ROUTE_MODE_DESTINATION`).** `RouterArg` enables each
family on its own: a family is on exactly when its route capacity is set.

| field | meaning | default |
|---|---|---|
| `max_ipv4_routes` | IPv4 routes per domain; setting it enables IPv4 | unset: IPv4 off |
| `max_ipv4_tbl8s` | IPv4 tbl8 groups per domain, one per /24 holding a longer route | 256 |
| `max_ipv6_routes` | IPv6 routes per domain; setting it enables IPv6 | unset: IPv6 off |
| `max_ipv6_tbl8s` | IPv6 (rte_fib6) tbl8 groups per domain; a route reserves one per byte between its length and its covering route's, counted from /24 | 8192 |

Init refuses: no family enabled ("ROUTE_MODE_DESTINATION needs
max_ipv4_routes, max_ipv6_routes or both"); an explicit 0 for any of the
four; a `max_*_tbl8s` whose family's route capacity is unset; a capacity past
32 bits; a non-default `backend` (which selects the IPv4 table) without IPv4;
and an interface address of a disabled family. A disabled family has no FIB in
any domain and costs nothing. Its frames are dropped and counted as
`family_disabled_frames` (GetDesc: `family disabled`), and its routes and
neighbor bindings are refused.

In both modes the neighbor protocols the Router reads are those of its
configured interface addresses: ARP when an interface has an IPv4 address,
Neighbor Discovery when one has an IPv6 address. Frames of a protocol no
interface address calls for are not diverted to the resolver.

**IPv6 on rte_fib6, two instances per domain.** rte_fib6's trie cannot change
a rule in place without possibly allocating: rewriting a rule takes a
transient tbl8 group and folds it back, and a rule added with its parent's
value takes its groups on a later change, when the pool may be empty while
freed groups wait for a grace period. A change or delete at publication could
then fail half written. So each domain's IPv6 table owns a `live` instance,
which readers use through RCU and nobody edits, and a `spare` that a
transaction edits (every allocation and capacity check happens there).
Commit is one pointer exchange; the old live becomes the spare after a grace
period and replays the prefixes it lags by. An aborted transaction changes
nothing, and publication allocates nothing. A spare that was built and never
published needs no grace period: an aborted transaction leaves it editable,
and the next one replays it rather than building a new instance.

Memory per domain follows from that. A family's DPDK structures are built by
the domain's first route of that family other than the default (/0, ::/0),
admitted then: the default is kept beside them, so a domain routed by its
defaults alone, like domain 0 when nothing routes it, holds none and answers
from the default. IPv4 is one rte_lpm (64 MiB tbl24, 1 KiB per
`max_ipv4_tbl8s`, 8 B per `max_ipv4_routes`) or rte_fib. One IPv6 instance is
the 2^24-entry tbl24 plus `max_ipv6_tbl8s` × 256 entries plus the rib's 2 ×
`max_ipv6_routes` nodes.
Entries are 2 bytes while `max_next_hops + max_groups` and `max_ipv6_tbl8s`
both fit in 32,767, else 4 bytes. At 2-byte entries an instance is 32 MiB +
512 B × `max_ipv6_tbl8s` (36 MiB at the default 8192). A domain's first IPv6
route other than ::/0 builds one; the next change builds the second, so a
routed domain holds about 2 × (32 MiB + 512 B × `max_ipv6_tbl8s`) plus the
rib, double that at 4-byte entries. Lower `max_ipv6_tbl8s` to what the route
set needs when many domains carry IPv6.

An interface address also implies a **local route** (D-178): the address itself is this node's, so a packet to
it is delivered here and never forwarded. `route::DerivedRoutes::Derive(interfaces)` returns both routes per
address -- the connected subnet and the local `/32` -- in a deterministic order with a stable key
`(domain, prefix)`, collapsing duplicate inputs. A `/32` address derives only the local route: the connected
subnet and the address's own host route would be the same key, and the local meaning is the honest one. Two
interfaces deriving the same key in one domain is refused as a conflict; overlapping (but different) prefixes
are both derived and the FIB's longest-prefix match decides. `InstallationOps(router, entries, hop_ids)` builds
the next-hop and route upserts for one transaction, and `StaleRouteKeys(previous, next)` plus `EraseOps` name
what an address move or removal leaves behind. The library never writes a table: the controller assigns the ids
and applies the transaction, so a refused transaction leaves no partial derived state and the same derivation
can be retried.

A local hop (`route::LocalNextHop()`) has kind `kLocal`, no egress interface and no addresses. The forwarding
chain reports `kLocalDelivery` for it before it consults either the egress or the neighbor; a caller decides
where a local packet goes. The Router module's destination mode sends it to `punt_local_gate` (default: drop)
and counts it as `local`, apart from a miss, an unresolved neighbor and a blackhole. That is the local
delivery path in a dataplane graph: there is no kernel stack to hand the packet to, so the graph names the slow
path (the host's own stack, for one: below). A local hop behind a `next_hop_id` is not forwarded either; the id mode has no punt gates for forwarded
traffic (D-162), and refuses `punt_miss_gate` and `punt_unresolved_gate`. The one gate it uses is
`punt_neighbor_gate`: a resolving router sends the ARP requests and Neighbor Solicitations it receives there in
either mode (0, the default, follows `punt_local_gate`; 8192 drops them).

The two recipes meet in one module. Which one runs is **configuration**, not a per-packet test: the `mode` arg
(`ROUTE_MODE_NEXT_HOP_ID`, the default, or `ROUTE_MODE_DESTINATION`, D-155). A module decides; it does not
change what it decides from because a graph's wiring changed underneath it. In destination mode the
`next_hop_id` attribute is ignored.

## What the module decides, and what stays with the application

The module owns: the mode, the gate map (`modules/router_gate_map.h` — a hop's egress interface to an output
gate), the counters (one per outcome of the chain: not IP, family disabled, link-scoped IPv6, malformed,
non-initial fragment that is not for this node, no route, unresolved neighbor, TTL expired, a hop that forwards nowhere (D-160), a local
address (D-178), header-write failure), and the copy a shared payload needs before its header is written.

The application owns everything that is policy: which domain a packet is in (an interface, a VIF, a port), where
the TTL is decremented (`UpdateTTL` in the graph, or the chain when the module routes by destination), and
ICMP/uRPF (not the Router's business). A packet whose destination has no route and a packet whose neighbor is
unresolved are distinct, counted outcomes; the module drops both by default, and it can send either to a gate
instead (`punt_miss_gate`, `punt_unresolved_gate`, D-162) -- the frame is counted either way, so the counters
stay the record of what happened. A packet to a local route is a third outcome: it is delivered, not dropped,
and `punt_local_gate` says where the graph's local path is (D-178); dropping is the default because a graph
that names no local path has nowhere to deliver, and the `local` counter still records the traffic.

## Domains are cheap: `max_domains` is a bound

`max_domains` bounds the domain ids; it does not allocate them. A domain's FIB is created when it is first
needed — explicitly (`CreateDomain`), or by the first route a transaction writes into it (D-158). A router
configured for four network instances pays for the instances that hold routes, not for the configuration.
That first write pays the table's build: `rte_lpm_create`/`rte_fib_create` (and, for IPv6, `rte_fib6`'s
first instance) runs synchronously, under the engine's lock and the router's, sized by the module's
`max_ipv4_routes`/`max_ipv4_tbl8s` and `max_ipv6_routes`/`max_ipv6_tbl8s`, so one transaction can block control
operations for the length of that create — the cost table's rebuild column prices create plus every add at a
given size, an upper bound for it (`docs/dataplane-tables.md`); later writes are ordinary live updates.
`RemoveDomain` takes an empty domain away; removal is frozen once the router is enrolled, because the engine's
resource holds raw FIB pointers (D-046).

## The host's stack (D-232)

Routing daemons, ping and SSH need an operating system's stack, and a NIC that BESS owns gives Linux nothing.
`HostPunt` hands it what is the node's own, through a TAP per interface that BESS makes, with the interface's MAC
and addresses. Linux sends by the same TAP, straight to the wire. Linux forwards nothing (`ip_forward=0`).

```
 wire --> Vif --> Router --> wire           TAP --> wire
           |        | punt_local_gate, copy_neighbor_reply_gate
           |default v
           +---> HostPunt --> TAP
```

```yaml
ports:
  - {name: eth0_host, driver: PMDPort, num_rx_queues: 1, num_tx_queues: 1,
     arg: {vdev: "net_tap0,iface=eth0h,mac=02:00:00:00:0a:01", link_from: eth0}}
modules:
  - name: host
    mclass: HostPunt
    arg:
      neighbor_requests: true    # Linux answers ARP and ND
      interfaces:
        - {mac_addr: "02:00:00:00:0a:01", addresses: [192.0.2.1, "2001:db8:1::1"], input: 0, gate: 0}
      rules:                     # the first that matches decides
        - {name: arp, ethertype: 0x0806, packets_per_second: 500}
        - {name: nd, protocol: 58, hop_limit: 255, packets_per_second: 500}
        - {name: bfd, protocol: 17, dst_port: 3784, hop_limit: 255, packets_per_second: 2000}
        - {name: bgp_in, protocol: 6, dst_port: 179, source: 192.0.2.0/24, packets_per_second: 2000}
        - {name: bgp_out, protocol: 6, src_port: 179, source: 192.0.2.0/24, packets_per_second: 2000}
        # ... and the same two for 2001:db8:1::/64: a rule names one prefix
        - {name: rest, packets_per_second: 1000}
```

`tests/routing/host.py` has the whole graph. What it needs:

- **Only what the graph would drop goes to `HostPunt`**, so forwarded traffic pays nothing for it.
- **The Router must know its own addresses**: a `/32` or `/128` route each, to a next hop of kind `LOCAL`
  (`route::DerivedRoutes` derives them; `routebridge` does not write them). Without one a default route sends what
  is for the router away.
- **Give each protocol that must survive a flood its own rule.** A rate is per interface and rule. What no rule
  names is dropped and counted as `no_rule`. All senders share a rule's rate, so say who may use it: `hop_limit: 255`
  for what only a neighbor sends (BFD, ND, and BGP where the peers use RFC 5082), else `source`. A source can be
  forged: drop packets from outside that claim one on the link, at the edge.
- **One input gate per link, and per VLAN.** A broadcast or multicast frame goes to every interface whose `input`
  it came in on. An interface's own input takes no other interface's frames. An input no interface names takes
  unicast frames for all: connect the Router's gates to one. `HostPunt`
  drops tagged frames, and a `Vif`'s default gate leaves the tag on. So on a tagged link, for broadcast and
  multicast to arrive, split the VLANs first (`VLANSplit`), with a `Vif` and an input gate for each.
- **A packet to an interface's MAC may be for any address listed**, as Linux takes it: list a loopback address on
  one interface and peers reach it over all of them.
- **One responder per address.** With `neighbor_requests` Linux answers; without it the graph must
  (`ArpResponder`, `Vif`). Linux answers for its own link-local address either way. Linux keeps neighbors of its
  own, so `copy_neighbor_reply_gate` gives it a copy of each reply the Router's resolver takes.
- **Each packet handed over is a system call on the worker.** The rates bound that too.

**A receive queue for the host's frames (D-234).** `HostPunt` protects Linux from a flood. It cannot help a BFD packet
the NIC dropped because its receive queue was full. With `steer` on the NIC's port, the NIC puts chosen frames on the
port's last receive queue, and its RSS table keeps ordinary traffic off it:

```yaml
  - name: eth0
    driver: PMDPort
    num_rx_queues: 3             # two for traffic, the last for these
    num_tx_queues: 3
    arg:
      pci: "0000:17:00.0"
      steer:
        - {ethertype: 0x0806}
        - {protocol: 58}                 # ICMPv6, ND with it
        - {protocol: 17, dst_port: 3784}
        - {protocol: 6, dst_port: 179}
        - {protocol: 6, src_port: 179}
```

- Connect the last queue (`QueueInc`, `qid: 2`) as the others are. The frames take the same path through the graph, and
  `HostPunt` decides on them as before.
- A rule picks a queue and nothing else. One the NIC cannot take is a warning in bessd's log, and its frames arrive on
  the other queues. The log also says how many it took. A rule for both IP versions counts as two.
- Drivers differ, by their source: i40e takes one set of fields per packet type, so one of the two BGP rules; ixgbe
  takes few of these. mlx5 spreads traffic evenly only if the number of receive queues is not a power of two (3, 5, 9).
- Not with `symmetric_rss`, which promises that both directions of a connection reach one queue.
- `rss_reta` replaces the table that keeps ordinary traffic away: leave the last queue out of it. A device without a
  table (`net_tap`) puts ordinary traffic there too.
- It has run on `net_tap` only, whose rules the kernel carries out. No physical NIC has been tried.

The TAPs go when bessd exits, and their addresses and routes with them. With `link_from: eth0` in a TAP port's
`arg`, its carrier follows that port's link (D-233): within about 100 ms of the driver reporting it, Linux and its
daemons see the link go, and the interface keeps its addresses and routes. The TAP must stay in bessd's
network namespace, or its carrier stays as it was; and two ports that follow each other stay down. A source whose
driver cannot read its link keeps the last state (`net_af_packet`, when its interface is deleted). Without
`link_from` the carrier is always on. No
address or route is copied between BESS and Linux. Neither is an MTU: a BESS port's is 1,500, as a TAP's is, and
nothing in the API sets another. IPv4 broadcasts to a subnet's own
broadcast address are not handed over.

## IPLookup is retired

`IPLookup` was the legacy shape: one table per module, gate-valued routes, no domains, no next hops, no
addresses. Everything it could express, the Router expresses with more (D-155, D-156), so the module, its
resource table and its three protobuf messages are gone; a manifest that names `mclass: IPLookup` no longer
applies, and `docs/compatibility.md` carries the entry a user reads (D-161). The library class its routes used
(`route/lpm_resource.h`, D-111) stays: a prefix table a transaction can change is the shape a subscriber
lookup needs when framed routes and IPv6 prefixes arrive (prefix → session id), and it is cheaper to reuse
than to grow a second prefix table.

## Programming routes from Go (D-227)

A route that a routing daemon learns at run time is the application's, not the graph's. Two Go packages in
the SDK module write such routes into a running router without changing its graph:

- `sdk/go/router` installs a desired set of `(domain, prefix) → neighbor` routes. It binds each gateway to a
  next-hop id from a range the caller owns (`<module>/neighbors`), points the route at it (`<module>/routes`),
  and unbinds a gateway when no route needs it. A route may name several weighted neighbors (`Route.Paths`);
  it then forwards through a next-hop group (`<module>/groups`, D-231). `Discover` describes a `Router` module from its Init argument;
  a plugin's router is described by its host as a `router.Target` (its module, table prefix, limits and
  interfaces), because table names cannot tell its conventions apart.
- `sdk/go/routebridge` mirrors one Linux routing table into one domain through that controller, and
  `sdk/go/cmd/routebridge` runs it as a program next to FRR or another daemon.

### What routebridge installs

Per prefix, the route Linux would use: the lowest metric. It installs a route with one gateway, or an on-link
host route (`/32`, `/128`), on a mapped interface that has an address of the route's family in the router, and a
multipath route when every live next hop is such a gateway (below).
Otherwise it withdraws the prefix, so the router falls back to a covering route:

- multipath routes when the bridge owns no group ids, or with a next hop it cannot express;
- two separate IPv4 routes of one metric (Linux uses only one of them);
- blackhole, unreachable and other non-unicast routes;
- connected prefixes without a gateway (the router binds one neighbor per route, not a whole subnet);
- interfaces absent from the mapping.

Routes with a nonzero TOS, routes in other tables, rules and VRF policy are not mirrored.

```sh
routebridge -bess /run/bessd/control.sock -router rt -domain 1 \
  -first-id 1024 -last-id 2047 -first-group 1 -last-group 64 -iface eth0=1 -iface eth1=2
```

### Equal-cost multipath

With a range of group ids (`-first-group`, `-last-group`; `Ownership.FirstGroup`, `LastGroup`; within the Router's
`max_groups`) a multipath route is installed as a group of its live next hops, for both families, whether Linux
holds the next hops in the route or in a nexthop object. Without a range it is withdrawn.

- **Weights** are divided by their greatest common divisor and may then total 64, the slots of a group. A route
  above that is withdrawn. Linux cuts the weights of a nexthop object above 256: 257 is reported as 1.
- **Groups are shared** by every route with the same next hops and weights, and never edited: a changed set is
  written as another group, its routes move, and the old group is erased. Own one group id more than there are
  distinct sets; without the spare a changed set falls back to its covering route while its group is replaced.
- **A flow stays on one next hop.** The Router hashes the flow (`flow_hash`), not as Linux does, so it may choose
  another path than Linux would. Members are kept in a fixed order: when a withdrawn next hop returns, its flows
  return to it and the others stay.
- **A changed set waits** like a changed gateway (below), until every one of its next hops is resolved.
- **The bridge follows routes, not neighbors.** A next hop that stops answering keeps its share, as in Linux by
  default, until the route changes or `<router>/next_hop_state` marks it down (D-184).

### New gateways

A new gateway drops packets until ARP or ND answers. `Controller.HoldUnresolved` makes a route that still has
another way (its old gateway, or a covering route) wait for that, for a bounded time, while every other change
is written; the caller calls `Settle` while `Result.Waiting` is not zero. routebridge does this for up to 2 s
(D-228).

The router solicits a new gateway at once and then every second for 8 s (D-230), so the wait covers a gateway
that answers the first or second time. Where a route cannot wait (no other way, no room for both gateways, or a
target that names no neighbor action), it drops packets until the gateway answers.

### No room

When the group ids, the next-hop ids, the resolver or the route table run out, a route that needs more keeps its old path, or stays
withdrawn if it had none, and delays no other route. The status names how many routes starve and what is missing. They
are written when the controller releases something they can use; room that another writer releases is found by a reread,
100 ms to 10 s later. The bridge's `Ready` does not wait for them.

A full route table refuses the new route by name, and the controller writes the rest without it. The
refusal does not say whether rules or tbl8 groups are short, and only a prefix longer than /24 (IPv4) needs a group, so
after 8 refusals every new route at least as long as the shortest one refused waits untried. A withdrawal lets one
waiting route in, in the same call, if one of a few tried fits; otherwise the next reread offers the room to all. Which
route gets in is not defined, so size the table for the routes you need. A route that is in the table keeps its place.

After a restart with a smaller range of group ids, or none, the groups outside it stay, with their bindings and
their routes. A prefix routed to such a group is a collision until the range is owned again.

### Ownership

Ownership is the deployment's promise, because the router stores no owner: the id range is used by nobody
else in any domain, and the controller is the only dynamic writer of its domains. Any other route there is
foreign. A desired route on a foreign key is withheld and reported as a collision, never overwritten; a more
specific route still wins by longest-prefix match, so a static default can stay in the graph. A restarted
controller reads the three tables back and withdraws only what its new desired set lacks. A graph reapply
converges listed resources to the manifest and can remove dynamic routes without changing the pipeline
generation; periodic `Resync` repairs that, and a topology change makes the target stale and needs
discovery again. The reverse is not caught at once: a static route that an apply adds at a key the controller
holds is seen at the next readback, and until then the controller may replace or erase it, so stop the
controller before an apply that adds routes to its domains. A neighbor binding the graph makes inside the
range is adopted as the controller's; keep the graph's bindings outside it.

### What is tested

`tests/routing` (suite `live`, D-229) runs the bridge and the Router as a router on veths, with packets:

- `live_routing_veth` compares every forwarded frame with the Linux forwarder's on the same interfaces and
  routes. Routes replaced, withdrawn, restored and moved to an unresolved gateway lose no packet. Its output
  lists what the Router does unlike Linux: it sends no ICMP errors, drops later fragments of what it forwards, does not route to a
  connected host no route names, and does not check the MTU, the IPv4 header checksum, or loopback and multicast
  sources.
- `live_routing_frr` does the same with FRR choosing the routes by BGP, the IPv6 ones through link-local
  gateways: paths and prefixes come and go, a peer crashes and returns, the router's FRR crashes and restarts.
  A prefix with two equal paths is spread over both, each flow on one, and loses nothing while one path is
  withdrawn and returns.
- `live_routing_host` gives the links to BESS alone and puts Linux behind `HostPunt`: ping, TCP and BFD each way,
  what reaches Linux and what does not, routes moved under traffic, a flood beside BFD and forwarding, and a TAP's
  carrier when its wire loses its link.
- `live_routing_host_frr` runs FRR on those TAPs: BGP and BFD with two neighbors, a prefix announced each way.
  With BFD at 100 ms x 3, a neighbor whose BFD stops, while it still forwards, is left within a second (317 to
  386 ms in five runs), and the move itself loses nothing. A neighbor or link that really fails loses what is sent
  to it until then. A flood at the router takes no session down.
- `live_routing_steer` sends 896 frames through a device that takes `steer` rules and one that takes none: all arrive,
  and on the first each frame a rule names is on the last queue.
- `live_routing_bridge` checks the tables: collisions with the graph's defaults, a graph reapply, a restart.
- `live_routing_sdk` runs the Go packages' live tests.

## Where to look next

- `docs/neighbor-resolution.md` — the resolver: state machine, identity, publication and what Vif keeps.
- `docs/dataplane-tables.md` — the tables themselves, their capacities and their update costs.
- `docs/decisions.md` — D-046 (domains), D-111 (the LPM resource), D-132 (the FIB backends), D-153 (address
  writes), D-155 (routing by destination), D-156 (groups, written from Go: D-231), D-157 (the shared chain), D-158 (lazy domains),
  D-160 (a hop that forwards nowhere), D-175 (IPv4 neighbor resolution), D-176 (IPv6 ND on the same resolver),
  D-178 (connected/local route derivation and local delivery), D-183 (IPv6 routing, families, the Router's own
  neighbor resolution), D-184 (path health: availability, active/standby), D-232 (the host's stack).
- `examples/appliances/router/router_app.h` — R1, the reference application, and `examples/static_router` for
  the same code as a program without `bessd`.
