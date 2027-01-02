# Limits

Every fixed limit and default a configuration can reach, in one place. A
change to one of these constants changes this page in the same commit.

Columns:
- **Configurable:** the init argument, command or flag that sets it. "No" means
  a source change is needed.
- **When exceeded:** what the caller sees. EINVAL/ENOSPC are the `error.code`
  of the legacy command, or of the control-v2 error.

## Daemon and runtime

| Limit | Value | Where | Configurable | When exceeded |
|---|---|---|---|---|
| Workers | 64 | `Worker::kMaxWorkers` (`worker.h`), `dataplane::kMaxWorkers` (`dataplane/worker_id.h`), `EventHub::kMaxWorkers` | No | EINVAL "Invalid worker id" |
| Sockets in a placement mask | 16 | `MAX_NUMA_NODE` (`module.h`, builds `UNCONSTRAINED_SOCKET`) | No | not checked; higher sockets cannot be expressed in the mask (no in-tree port sets a mask since D-123: a NIC's node is diagnosed, not a constraint) |
| CPU or node id in a placement CPU list | 65,536 | `kMaxListValue` (`runtime/numa_placement.cc`) | No | the list is malformed: `--control_cpus` refuses start-up; a sysfs list beyond it is ignored (the CPU is then node 0 / its own core) |
| NUMA nodes in the memory policy masks | 1,024 | `MemsAllowed`, `ApplyProcessPlacement` (`runtime/numa_placement.cc`) | No | a higher memory node is not seen as allowed; preferring one is skipped with a warning |
| SIMD width (DPDK paths and BESS kernels, D-126) | `auto`: DPDK's default, 256 bits on x86 (no AVX-512), unlimited on arm64; never above the CPU's | `arch::kDpdkDefaultSimdWidth` (`arch/dpdk_simd.h`, DPDK's `RTE_VECT_DEFAULT_SIMD_BITWIDTH`) | `--simd_width` (`auto`, `256`, `512`) | wider than the CPU: a WARNING, and the CPU's width; any other value refuses start-up |
| Packet buffers | 262,144 | `--buffers` (`runtime/opts.cc`) | `--buffers` | allocation fails at start-up |
| Packet data room | 2,048 B (`SNBUF_DATA`) | `--packet_data_room` | 1 to 65,535 − headroom (`kMaxPacketDataSize`, `packet.h`) | start-up refused |
| Packet metadata area | 128 B | `SNBUF_METADATA` (`snbuf_layout.h`) | No | attributes that do not fit get no offset; their readers fail closed |
| Metadata attributes per module | 16 | `kMaxAttrsPerModule` (`metadata.h`) | No | ENOSPC from `AddMetadataAttr` (module init fails) |
| Metadata attribute size | 32 B | `kMetadataAttrMaxSize` (`metadata.h`) | No | EINVAL from `AddMetadataAttr` (module init fails) |
| Metadata default sentinel | `kMetadataOffsetDefault` (−4) | `metadata.h` | No | a provider-less reader with the default contract reads its declared value; `kMetadataOffsetNoRead` (−2) is the best-effort case, `kMetadataOffsetNoWrite` (−1) a skipped write nothing reads, `kMetadataOffsetInvalidScope` (−5) a skipped write whose reader is also reached by a path with no writer, `kMetadataOffsetNoSpace` (−3) a full metadata area |
| Plugin load passes (module inheritance depth) | 10 | `kInheritanceLimit` (`framework/plugin_loader.h`) | No | plugins still unresolved after 10 `dlopen` passes are logged "Failed to load plugin" and the load reports failure |
| Packet pool default capacity | 65,535 | `PacketPool::kDefaultCapacity` (`packet_pool.h`) | pool creation argument | — |
| Packet pool per-core cache | 512 (pools > 1,024 packets) | `PacketPool::kMaxCacheSize` | No | — |
| Burst size | 32 packets | `PacketBatch::kMaxBurst` (`pktbatch.h`) | No | ABI-wide constant |
| Batches per task run | 256 | `MAX_PBATCH_CNT` (`task.h`) | No | `CHECK` abort (a graph that fans out past it is a bug, D-061) |
| gRPC message size, each way | 64 MiB | `kMaxMessageBytes` (`control/api_v2.h`) | No | RESOURCE_EXHAUSTED; a `GetPipeline` with resources larger than this is refused (`RESOURCE_EXHAUSTED`, `EMSGSIZE`): ask for fewer resources by name (D-129), or read one large table with `ReadResource` (D-170), which pages it instead of building one message. `ReadResource` defaults to 4096 entries per page (capped at 65536) and bounds a page at 3 MiB; an entry above about 64 MiB is still `RESOURCE_EXHAUSTED`, so one entry remains one message |
| Idle synchronous gRPC pollers per completion queue | minimum 1, maximum 16 | `ConfigureControlServer` (`control/api_v2.cc`), shared by TCP and Unix listeners | No | This bounds idle retention, not active handlers or streams. Threads start on demand; retaining a bounded burst avoids repeatedly creating and retiring handlers under pipelined control traffic. Long-lived `WatchEvents` does not exclude administration |
| Resource page entries (ReadResource) | 4096 default, 65536 maximum | `kMaxPageEntries` (`control/api_v2.cc`), `ReadResourceRequest.max_entries` | Per request | The request's value is clamped to the maximum; a page is also bounded at 3 MiB of serialized message (about 70 MiB of entries was tested), a larger single entry travelling alone |
| Post-reset reader fence | 5 s | `kMaxResetReaderFence` (`control/api_v2.cc`) | No; an earlier RPC deadline still applies | DEADLINE_EXCEEDED; published erases are not rolled back |
| Default gRPC port | 10514 | `kDefaultPort` (`runtime/opts.cc`) | `--grpc_url` (or the deprecated `-p`) | — |
| Default bind address | 127.0.0.1 | `kDefaultBindAddr` (`runtime/opts.cc`) | `-b` | — |
| HTTP adapter (JSON API, events, `/metrics`, page; D-125) | off | `FLAGS_http_addr` (`runtime/opts.cc`) | `--http_addr HOST:PORT` (the host is required; a host that is not a loopback literal needs `--allow_insecure_remote_control`, D-214) | bessd refuses to start |
| gRPC TLS certificate refresh (D-214) | 60 s | `kCertificateRefreshSeconds` (`control/control_security.cc`) | No | A renewed certificate, key or client CA takes effect for handshakes after the next read; open connections keep their session |
| HTTP request headers / body / concurrent connections / time to send a request | 64 KiB and 64 headers / 64 MiB / 64 / 10 s from accept | `kMaxHeaderBytes`, `kMaxHeaders`, `kMaxBodyBytes`, `kMaxConnections`, `kIoTimeout` (`control/http_server.cc`) | No | 431 (400 past 64 headers) / 413 / 503 / 408 |
| Scheduler quiescent interval | 10 µs | `kDefaultQuiescentIntervalUs` (`scheduler.h`) | `BESS_QUIESCENT_INTERVAL_US` (µs, or `rounds`), read when a worker starts | — |
| Steering rules per port (D-234) | 64 | `kMaxSteerRules` (`drivers/steer.h`) | No | EINVAL when the port is created |
| Link follow period (D-233) | 100 ms | `kLinkFollowPeriod` (`control/link_follow.h`) | No | A link that goes down and comes back between two readings is not shown on the TAP that follows it. |
| RCU retire high water | 4,096 pending retirements | `RcuDomain::kDefaultRetireHighWater`; ceiling `kMaxRetireHighWater` (`runtime/opts.cc`) | Startup `--rcu_retire_high_water`, 2 to 1,048,576 | the control thread reclaims, waiting for a grace period if needed; the packet path never waits. A larger value allows more memory to remain pending reclamation, makes each resource-clear batch (half the value, reserved up front) larger and longer under the engine lock, and lets ApplyBatched batches grow back to the same size. bessd refuses to start outside the range. |
| Transaction retirement budget | Half the RCU retire high water (2,048 by default) | `TransactionEngine::retire_budget()` | Via `--rcu_retire_high_water` | a transaction exceeding its budget is rejected; one that would exceed it only with pending retirements returns BUSY. A D-213 scope replacement is never split. |

## Graph

| Limit | Value | Where | Configurable | When exceeded |
|---|---|---|---|---|
| Gates per module (each direction) | 8,192 | `MAX_GATES` (`gate.h`, `worker.h`) | No | EINVAL at connect / rule add |
| Tasks per module | 32 | `MAX_TASKS_PER_MODULE` (`module.h`) | No | EINVAL "'taskid' must be between 0 and 31" |
| Port queues per direction | 128 | `MAX_QUEUES_PER_DIR` (`port.h`) | No | EINVAL "Invalid number of queues" |
| Port queue size | 4,096 | `MAX_QUEUE_SIZE` (`port.h`) | No | EINVAL "Invalid queue size" |
| Port queue size default | 1,024 RX and TX | `Port::kDefaultIncQueueSize`, `kDefaultOutQueueSize` | port argument | — |
| Port MTU default | 1,500 | `Port::kDefaultMtu` | port argument | — |

## Control plane

| Limit | Value | Where | Configurable | When exceeded |
|---|---|---|---|---|
| Transaction history kept | 4,096 records | `DataplaneTransactions::kMaxRecords` | No | oldest record dropped |
| Transaction history bytes | 4 MiB (`bessd/transaction_records`) | `DataplaneTransactions::kMaxRecordBytes` | No | oldest record dropped (the newest is always kept) |
| Pending reference cascades | 4,096 | `TransactionEngine::kMaxPendingCascades` | No | transaction answered BUSY (retry) |
| Transactions in one `TransactionChannel` frame | 64 | `kMaxChannelTransactions` (`control/api_v2.h`) | No | the frame is refused with INVALID_ARGUMENT (field `transactions`); nothing in it is applied |
| Event log capacity | 16,384 events (about 8 MiB when full) | `EventHub::kDefaultLogCapacity` (`stats/event_hub.h`) | `EventHub` constructor argument | a memory-refused observation consumes its sequence and reaches readers as a gap; `memory_lost()` counts it |
| Worker event ring capacity | 256 events per worker | `EventHub::kDefaultRingCapacity` (`stats/event_hub.h`) | `EventHub` constructor argument | `Post` returns false and the refusal is counted; with the maintenance loop off, a worker's 257th event is refused |
| Operations in one Go router controller transaction | 256 | `router.MaxOps` (`sdk/go/router`) | No | more are sent as further transactions, in order (D-227) |
| Wait of a route for its new gateway to resolve | 2 s | `routebridge.ResolveWait` (`sdk/go/routebridge`) | No (a `router.Controller` caller chooses its own) | the route moves anyway and drops packets until the gateway answers (D-228) |
| Notifications held while routebridge reads a dump | 65,536 | `routebridge.MaxPending` (`sdk/go/routebridge`) | No | the dump is discarded and read again |
| Notifications in one routebridge update | 4,096 | `routebridge.MaxBatch` (`sdk/go/routebridge`) | No | the rest go in the next update |

## Modules

| Module | Limit | Value | Where | Configurable | When exceeded |
|---|---|---|---|---|---|
| ExactMatch | fields; bytes per field | 8; 8 | `ExactMatch::kMaxFields`, `kMaxFieldSize` | No | EINVAL at init |
| ExactMatch | rules | grows by doubling; memory only | `EnsureCapacity` (D-010) | — | ENOSPC only if a table cannot be built |
| WildcardMatch | fields; bytes per field | 8; 8 | `WildcardMatch::kMaxFields`, `kMaxFieldSize` | No | EINVAL at init |
| WildcardMatch | distinct masks in use | 8 (master's `MAX_TUPLES`) | `WildcardMatchArg.max_tuples`, 1–1,024 (`kMaxTuplesLimit`) | yes, at init | ENOSPC "too many distinct masks"; a mask is freed when its last rule goes |
| WildcardMatch | rules | 16M (`RecordArena::kMaxChunks` × 1,024) | No | ENOSPC "rule table is full" |
| WildcardMatch | rule record size | 4,096 B | `RecordArena::kMaxRecordSize` (`classifier/record_arena.h`) | No | the arena's constructor `CHECK`s; a rule record is far smaller |
| GenericEncap | fields; bytes per field | 8; 8 | `MAX_FIELDS`, `MAX_FIELD_SIZE` (`generic_encap.h`) | No | EINVAL "at most 8 fields" |
| Update | fields | 16 | `Update::kMaxFields` | No | EINVAL |
| RandomUpdate | fields; field size; offset + size | 16; 1, 2 or 4 B; the packet data room (2,048 B by default) | `kMaxVariable` (`random_update.h`), `PacketPool::DefaultDataRoomSize()` | `--packet_data_room` (the room) | EINVAL at init or on a `fields` set; a packet whose first segment is shorter than the largest offset + size is dropped |
| Rewrite / FlowGen | template | 1,536 B; Rewrite also at most the packet data room | `Rewrite::kMaxTemplateSize`, `MAX_TEMPLATE_SIZE` (`flowgen.h`); the default pool's data room (`--packet_data_room`) | No | EINVAL "template is too big" / "template is larger than the N-byte packet data room"; a packet whose own buffer cannot hold its template is dropped |
| Replicate | gates | 32 | `Replicate::kMaxGates` | No | EINVAL |
| HashLB | gates | 16,384 | `HashLB::kMaxGates` | No | EINVAL |
| HashLB | custom-tuple fields; bytes per field; packet offset | 8; 8; 0-1,024 | `HashLB::kMaxFields`, `kMaxFieldSize`, `kMaxFieldOffset` | No | EINVAL |
| RandomSplit / RoundRobin | gates | 16,384 | `MAX_SPLIT_GATES`, `MAX_RR_GATES` | No | EINVAL |
| Split | value size; packet offset | 1-8 B; 0-1,024, and `offset` + `size` at most the packet data room | `Split::Init` (`split.cc`), the default pool's data room (`--packet_data_room`) | No | EINVAL; a packet whose first segment ends before `offset` + `size` is dropped |
| VLANSplit | gates | 4,096 (one per VID) | `kNumOGates` | No | — |
| WorkerSplit | gates | 64 (one per worker) | `kNumOGates` | No | — |
| L2Forward | table size; bucket | 64M (default 1,024); 4 | `kMaxTableSize`, `kDefaultTableSize`, `kMaxBucketSize` (`l2_forward.cc`) | `size`, `bucket` | EINVAL |
| Bridge | dynamic MACs | default 1,024 | `BridgeArg.size` | yes | ENOSPC "FDB full" |
| Bridge | flood group members | 64 | `Fdb::kMaxFloodGroup` | No | refused |
| Bridge | domains; interface ids | 65,535; 65,535 | `MacTable::kMaxDomains`, `kMaxValue` | `max_domains` up to the bound | refused |
| Meter | meters | default 1,024 | `MeterArg.capacity` | yes (up to the id width) | EINVAL |
| Meter | bytes added per packet | -255 to 255 | `Meter::Init` (`meter.cc`) | `MeterArg.byte_adjust` | EINVAL |
| Meter | meter ids per packet (levels) | 8 | `kMetadataAttrMaxSize / 4` | `MeterArg.levels` 1–8 | EINVAL |
| Meter | index depth (D-199) | 64 ids per leaf, 256 children per inner node, at most 4 inner levels (2 up to 4M ids, 3 up to 2^30): every 32-bit id | `detail::kMeterMaxLevels` (`meter/meter_set.h`) | No (follows from the capacity) | — |
| PacketStore | flow ids with limits of their own (`<module>/flows` entries) | default 65,536 (ids 1–65,536; 9 bytes each, admitted at init) | `PacketStore::kDefaultFlowCapacity` (`modules/packet_store.h`), `PacketStoreArg.flow_capacity` | yes (up to the id width) | an upsert past it refuses the transaction; an erase past it is a no-op |
| PacketStore | expiry work per pass (one pass per full-on-entry store call or periodic sweep) | 256 held flows examined; 256 expired packet handles freed | `PacketStore::kExpireFlowsPerRun`, `PacketStore::kExpirePacketsPerRun` (`dataplane/packet_store.h`) | No | expiry resumes at the next held flow on a later pass; if the store still has no room, arrivals that do not fit are evicted |
| Router | address families | destination mode: IPv4, IPv6 or both, at least one; next-hop-id mode: no FIB, both families forwarded | `RouterArg.max_ipv4_routes`, `max_ipv6_routes` (D-183) | destination mode: a family is enabled by setting its route capacity; next-hop-id mode takes no capacity | EINVAL "no address family is enabled" (destination); an explicit 0 is refused; in next-hop-id mode a capacity, a non-default `backend` or `flow_hash`, a nonzero `max_groups`, `max_domains` above 1, `domain_attr`, `punt_miss_gate` or `punt_unresolved_gate` is EINVAL "has no FIB", and route and group writes are refused |
| Router | IPv4 routes; tbl8 groups per domain | 4G − 1; default 256 | `RouterArg.max_ipv4_routes`, `max_ipv4_tbl8s`, `Router::kDefaultIpv4Tbl8s` (`modules/router.h`) | yes | EINVAL "ipv4 capacity exceeds backend limits"; a full table refuses the route write (`kTableFull`) |
| Router | IPv6 routes; tbl8 groups per domain | 1G − 1 (rte_fib6's rule pool is 2 × routes); default 8,192 | `RouterArg.max_ipv6_routes`, `max_ipv6_tbl8s`, `Router::kDefaultIpv6Tbl8s` (`modules/router.h`) | yes | a full table refuses the route write (`kTableFull`); the transaction changes nothing |
| Router | IPv6 FIB entry width; memory per domain | 2 B while the largest value (`max_next_hops + max_groups`) and `max_ipv6_tbl8s` are at most 32,767, else 4 B; at 2 B one instance is 32 MiB + 516 B × `max_ipv6_tbl8s` + 512 B plus the rib (128 B per route; `Fib6Bytes`, `route/route_table.cc:172-177`) | `kMaxTwoByteValue` (`route/route_table.cc`) | follows from the capacities | — (a domain holds no instance while its IPv6 routes are at most ::/0, one from its first other IPv6 route, and two from the next change, live and spare; double the bytes at 4 B. IPv4 likewise holds no rte_lpm/rte_fib until its first route other than /0) |
| Router | next hops | destination mode: 16M − 1; next-hop-id mode: 4G − 2 | `LpmRouteTable::kMaxValue` (the FIB's 24-bit route value); `Router::kMaxNextHopsWithoutFib` (the 32-bit id) | `max_next_hops` up to the bound | EINVAL "router capacity exceeds backend limits" |
| Router | next-hop groups | destination mode: 16M − 1 − `max_next_hops`; next-hop-id mode: none | `LpmRouteTable::kMaxValue` (shares the bound with `max_next_hops`) | `max_groups` up to the bound in destination mode; 0 (the default) registers the empty resource | EINVAL "router capacity exceeds backend limits"; a nonzero value in next-hop-id mode is EINVAL |
| Router | route domains | destination mode: 16M; next-hop-id mode: 1 | `route::kMaxRouteDomains` | `max_domains` up to the bound in destination mode | EINVAL |
| Router | members per next-hop group | 64, active and standby together (D-184) | `NextHopGroup::kMaxMembers` | No | refused |
| Go route controller | reduced weights of one multipath route | 64 in all (a group's slots) | `MaxWeight` (`sdk/go/router`) | No | `Check` refuses the route; routebridge withdraws the prefix |
| Router | next-hop state entries | one per next hop (`max_next_hops`), static or bound | `<router>/next_hop_state` (D-184) | with `max_next_hops` | refused (an unknown next hop is a missing reference) |
| Router | neighbor solicitation frame | 86 B (ARP 42 B) | `kMaxNeighborFrameSize` (`route/l3_packet.h`) | No | a caller's output buffer must fit the family's frame |
| Router | IPv6 ND hop limit | 255 | `kNdHopLimit` (`route/l3_packet.h`) | No | a solicitation or advertisement with another value is not parsed |
| Router | DPDK table instance name | 20 characters (the module name, cut, plus `_r<N>`) | `kMaxInstanceName` (`route/route_table.cc`) | No | never: the name is cut (DPDK's ring and `rte_fib` RIB mempool names, D-132) |
| NAT | flows | default 65,536 | `NATArg.capacity`, `max_capacity` | yes | the table grows up to `max_capacity`; past it a new flow's packet is dropped and `bess.table_full` is raised |
| NAT | idle timeout | 300 s | `kDefaultNatTimeout` (`nat/nat.h`), `BasicNat::kDefaultTimeout` | No | — |
| Conntrack | flows | default 65,536 | `ConntrackArg.capacity` | yes | a new connection's packet leaves on gate 1 (not tracked) and `bess.table_full` is raised |
| URLFilter | reconstructed bytes per flow | 64 KiB from the SYN's sequence number | `TcpFlowReconstruct::kMaxBufLen` (`utils/tcp_flow_reconstruct.h`) | No | data past it is ignored (a segment straddling it keeps the part inside); a request whose headers do not end inside it is never matched and the flow passes |
| URLFilter | flows tracked | default 4,096; at most 2^24; a flow idle 10 s leaves | `UrlFilter::kDefaultMaxFlows`, `kMaxFlowsLimit` | `max_flows` | EINVAL above 2^24; a SYN that finds the table full is dropped and counted |
| HostPunt | interfaces; rules | 64; 64 | `HostPunt::kMaxInterfaces`, `kMaxRules` | No | EINVAL at init |
| HostPunt | packets to the host, per interface and rule | `packets_per_second`, 1–10,000,000; burst default 64 | `HostPunt::kMaxRate`, `kDefaultBurst` | yes | dropped and counted as `limited_<rule>` |
| ArpResponder | entries | default 1,024; at most 2^20 | `ArpResponder::kDefaultMaxEntries`, `kMaxEntriesLimit` | `max_entries` | EINVAL above 2^20; an entry past the table refuses its transaction |
| Conntrack, NAT, tunnel decaps, Router, Firewall, HashLB (L3/L4), URLFilter | IPv6 extension headers parsed (hop-by-hop, routing, destination options, fragment, AH) | 8 | `kMaxExtensionHeaders` (`packet_parse.h`) | No | packet treated as malformed: Firewall, HashLB and URLFilter drop it (D-188) |
| DRR | flows | default 4,096; max 16M | `DRR::kDefaultNumFlows`, `kMaxNumFlows` | `num_flows` | EINVAL |
| Queue | size | default 1,024; 4–16,384, a power of 2 | `DEFAULT_QUEUE_SIZE` (`queue.cc`); the bounds are literals in `Queue::SetSize` | `size` | EINVAL "must be in [4, 16384]" / "must be a power of 2" |
| Measure | histogram | 100 ns buckets to 100 ms | `kDefaultNsPerBucket`, `kDefaultMaxNs` | `latency_ns_resolution`, `latency_ns_max` | values above the range are counted in the last bucket |
| BPF | snap length | 65,535 | `SNAPLEN` (`bpf.cc`) | No | — |
| WildcardMatch / ExactMatch | key bytes | 64 (fields × bytes) | `kMaxKeyBytes` | No | follows from the field limits |
| WildcardMatch | default `max_tuples` | 8 | `kDefaultMaxTuples` | `max_tuples` | — |
| GenericEncap | header bytes | 64 (fields × bytes) | `MAX_HEADER_SIZE` (`generic_encap.cc`) | No | follows from the field limits |
| HashLB | default hash mode | L4 | `HashLB::kDefaultMode` | `mode` | — |
| DRR | default quantum; per-flow queue | 1,500 B; 8,192 packets | `kDefaultQuantum`, `kFlowQueueMax` | `quantum`, `max_flow_queue_size` | the packet is dropped |
| DRR | packets queued in all flows | min(`num_flows` × 8,192, 262,144), a slab admitted at Init (`<name>/queue`) | `DRR::kMaxQueuedPackets` | No | the packet is dropped |
| Measure | jitter sample probability | 0.05 | `kDefaultIpDvSampleProb` | `jitter_sample_prob` | — |
| Timestamp | in-packet stamp offset | `offset` + 12 B (`Timestamp::kStampSize`) at most the packet data room | `Timestamp::Init` (`timestamp.cc`), the default pool's data room (`--packet_data_room`) | No | EINVAL; a packet the stamp cannot be placed in, in its first segment, is dropped (D-172) |
| Measure | in-packet stamp offset | `offset` + 12 B (`Timestamp::kStampSize`) at most the packet data room | `Measure::Init` (`measure.cc`), the default pool's data room (`--packet_data_room`) | No | EINVAL; a packet whose first segment ends before the stamp's end is forwarded, not measured |
| FlowGen | template headers | UDP: Ethernet, IPv4 (options allowed) and UDP whole, 42 B at least; TCP: 60 B at least (`kMinTcpPacketSize`), no IPv4 or TCP options; the IPv4 total length within the template, the UDP length within the IPv4 payload | `TemplateError` (`flowgen.cc`) | No | EINVAL at init or on an update |
| unix_socket port | idle poll interval | 50 µs | `UnixSocketPort::kDefaultMinRxInterval` | port argument `min_rx_interval_ns` | — |
| VXLANEncap | UDP destination port | 4789 | `VXLANEncap::kDefaultDstPort` | `dstport` | — |
| VXLANEncap | inner frame | 65,519 B (the UDP length, 16 bits, with the 16 header bytes) | `kMaxInner` (`vxlan_encap.cc`) | No | a longer frame is dropped |
| IPEncap | inner packet | 65,515 B (the IPv4 total length, 16 bits, with the 20-byte header) | `kMaxInner` (`ip_encap.cc`) | No | a longer packet is dropped |
| Dump | sampling interval | 1 s | `DEFAULT_INTERVAL_NS` (`dump.cc`) | `interval` | — |
| Router | default route domain | 0 | `kDefaultRouteDomainId` (`route/route_domain.h`) | the route key's `domain` | — |
| Router | neighbor next-hop updates published per tick | 64 | `Router::kMaxNeighborUpdatesPerTick` (`modules/router.h`) | No | the rest stay pending for the next tick (D-183) |
| Router | neighbor interfaces | fixed at Init | `RouterArg.interfaces` | No (recreate the Router) | no runtime change; bindings are the runtime `<router>/neighbors` resource |
| Router | neighbor bindings | default min(1,024, `max_next_hops`) | `RouterArg.max_neighbors` | up to `max_next_hops` | EINVAL above `max_next_hops`; a binding past the bound refuses its transaction |
| Router | on-demand resolution (glean) | none | — | No | a route gateway or connected host resolves only through a bound next-hop id; every neighbor needs a binding (D-183) |
| Router | neighbor input rings | 1,024 replies/advertisements, 256 ARP request copies, 1,024 solicitations | `router.cc` | No | the frame or solicitation is dropped and counted; timers retry |

## Other fixed constants

Not reachable as a configuration error, but each one changes behavior.

| Constant | Value | Where | Meaning |
|---|---|---|---|
| `DEFAULT_PRIORITY` | 0xFFFFFFFF | `traffic_class.h` | priority of a child added to a priority class without one |
| `kMaxWait` | 2^20 cycles | `scheduler.h` | longest back-off for a task that reports no work and blocks |
| `kDefaultIntervalNs` | 1 s | `stats/event_throttle.h` | at most one event per throttle per interval (e.g. `bess.table_full`) |
| `kDefaultPacketDataSize` | 2,048 B | `packet.h` | packet data room when `--packet_data_room` is not given |
| `kMinHeadroom` | 256 slots | `classifier/concurrent_exact.h` | free slots an exact table keeps for deletes in a grace period (D-010); it grows before this runs out |
| `kMaxDeleteBatches`, `kFreeBatch` | 256, 16 | `classifier/concurrent_exact.h` | an exact table's deleted key slots (ExactMatch, WildcardMatch tuples, flow directories, UPF F-TEIDs; D-208): each waits out its own grace period, 256 of them in flight, past which a delete joins the newest's later one (counted); an erase, or an add that finds no free slot, frees at most 16 ready ones. A held slot costs 4 B, fixed at creation; slots held while readers stall are bounded by the key store, and an add past it is refused full (counted), never a wait |
| `kMinChunk`, `kMaxChunk`, `kChunkLists` | 64 MiB, 256 MiB, 64 | `utils/dpdk_memory.cc` | normal-page fallback heap growth (D-198): each chunk at least 64 MiB and twice the previous up to max(`kMaxChunk`, limit / `kChunkLists`), or one allocation's size if larger, admitted against the memory limit before it is mapped. DPDK zeroes a whole chunk as it adds it, under one control call (about 0.6 s per GiB), so the cap bounds that work; the limit term keeps the heap within DPDK's 128 memseg lists |
| `kMaxRules` | 64 | `classifier/small_exact.h` | entries of the small linear exact table (internal callers only) |
| `kMaxNodes` | 256 buckets | `l2/mac_table.h`, `l2/packed_mac_table.h` | cuckoo displacement search width; past it an insert reports full |
| `kMaxRetries` | 64 | `l2/packed_mac_table.h` | reader retries while a writer moves an entry; past it the lookup is a miss (L2Forward: default gate, once) |
| `kMaxBatches` | 256 | `flow/shared_flow_table.h` | retirement batches in flight; past it new retirements share the newest batch's (later) grace period |
| `kMaxTimeout`, `kMaxGranularityShift` | tick range / 4; derived | `dataplane/expiry_wheel.h` | longest expiry a wheel accepts (longer ones are clamped); coarsest tick |
| `kDefaultRingSize` | 256 | `utils/lock_less_queue.h` | default ring of the lock-free queue |
| `kDefaultTarget`, `kDefaultWindow`, `kDefaultSlots` | 5 ms, 100 ms, 4,096 | `utils/codel.h` | CoDel defaults; no module uses CoDel (only `codel_test`) |
| `kMaxPidfileLockTrials` | 5 | `bessd.cc` | attempts to lock the pidfile against a running bessd |
| `MAX_TRACE_DEPTH`, `MAX_TRACE_BUFSIZE` | 32, 4,096 B | `module.cc` | module call tracing, compiled only with `SN_TRACE_MODULES` |
| `kPackedPriorityLow`, `kPackedPriorityHigh` | -32,767, 32,766 | `classifier/concurrent_masked.h` | WildcardMatch priorities in this range are packed into the table value and compared there; outside it the rule's record supplies the rank (same result). 32,767 is outside it: its packed form is the chain tag (D-186) |
| `kMaskedMaxKeyBytes` | 64 B | `classifier/masked_exact.h` | widest masked key; sizes the packet path's stack scratch |

## Internal batch bounds (not reachable from configuration)

These constants size stack scratch on the packet path. Callers pass at most a burst (32), so a
configuration cannot reach them.

| Limit | Value | Where |
|---|---|---|
| Classifier / flow / MAC / meter / route batch | 64 | `kMaxBatch` in `classifier/`, `flow/`, `l2/`, `meter/`, `route/` |
| Packet edit plan | 12 steps, 160 data bytes | `EditPlan::kMaxSteps`, `kMaxData` (`packet_edit_plan.h`) |
| Handoff ring item; capacity | 64 B; 2^30 − 1 | `kMaxItemBytes`, `kMaxCapacity` (`dataplane/handoff.h`) |
| Cuckoo displacement path | 3 | `CuckooMap::kMaxCuckooPath` |
| NAT migration step | 256 slots | `kMaxMigrateSlots` (`nat/nat.h`) |

## Sizing a deployment

What a bessd needs from its memory limit, and how to check a sizing while it
runs. Byte counts are x86-64's (DPDK's 64-byte cache line): each formula is the
code cited next to it, and the test named beside it is what holds the code to
it. Everything a module sizes from its arguments is admitted before it is
allocated and reported per module (D-198, `framework/memory_scope.h:19-38`).

### The budget

A creation is admitted while `used + bytes` (allocated DPDK heap memory not yet
touched counted as used) is at most `limit − reserve`; an erase-only
transaction may use half the reserve (`AllowedBytes`, `AdmitNormalMemory`,
`utils/dpdk_memory.cc:474-537`). Past it the creation or transaction is refused
(RESOURCE_EXHAUSTED) and nothing of it is built. Tests:
`DpdkMemoryTest.AdmitNormalMemoryRefusesPastLimitLessReserve` and `.HeadroomLevels`
(`core/utils/dpdk_memory_test.cc:88`, `:111`); end to end in a 512 MiB cgroup,
`StrictBudgetTest.RefusesInsteadOfBeingKilledAndAccountsEveryByte`
(`tests/live/strict_budget_test.cc:120`). A deployment therefore fits when

    limit ≥ baseline + packet pool + Σ tables + growth + reserve

| Term | What it is | How to get it | Code; test |
|---|---|---|---|
| baseline | the working set when the control server starts that nothing admitted: binary, libraries, EAL, gRPC, thread stacks | `baseline_bytes` of a bessd started with the deployment's flags (recorded once, at that start) | `RecordMemoryBaseline` (`control/api_v2.cc:967-974`, called at `api_server.cc:87`); `StrictBudgetTest` checks it is reported (`strict_budget_test.cc:137`) |
| packet pool | the `--buffers` packets | row `bessd` / `packet_pool`; a normal-page part (hugepages exhausted, D-206) adds up to 2 MiB of rounding and a 2 MiB heap header page (D-218) | what `rte_mempool_op_calc_mem_size_default` gives for the pool, admitted then mapped (`packet_pool.cc:408-413`, `:439-442`); the normal-page part, `kDmaPage` + its 2 MiB-rounded size, admitted at `:549` |
| Σ tables | every module's tables at their entry counts | the formulas below, one per module row | each formula's row below |
| transaction records | the request-id window | at most 4 MiB, row `bessd` / `transaction_records` | `DataplaneTransactions::kMaxRecordBytes` (`control/dataplane_transactions.h:52`); `DataplaneTransactionsWindowTest.TheWindowIsBoundedInBytes` (`core/control/dataplane_transactions_test.cc:489`) |
| growth | a growing table builds its replacement while the old one is still published, and the old one's bytes come back after its grace period: both are held | the formula of the largest table that can grow next, at its next size | ExactMatch (`modules/exact_match.cc:249-253`, `:301`), WildcardMatch mask tables (`classifier/concurrent_masked.cc:145-166`) |
| fallback heap chunk | tables on the normal-page fallback heap (`fallback_heap_bytes` > 0): the heap grows by chunks admitted whole before they are mapped, 64 MiB doubling up to `max(256 MiB, limit / 64)`, or one allocation's size if larger; DPDK writes every page of a chunk as it adds it (DPDK 26.11 `lib/eal/common/malloc_heap.c:1299`, measured in a51e1364) | add `max(256 MiB, limit / 64)` to growth | `utils/dpdk_memory.cc:385-389`, `FallbackChunkCap` `:628-630`; `DpdkMemoryTest.FallbackHeapGrowsByAtMostTheChunkCap`, `.FallbackChunkCapKeepsTheHeapWithinItsMemsegLists` (`dpdk_memory_test.cc:271`, `:297`) |
| reserve | room for what is not admitted (glibc, gRPC, protobuf) | `--mem_reserve_mb`, else `min(max(128 MiB, limit / 16), limit / 2)` | `runtime/startup.cc:525-532`; `StartupTest.MemoryPolicyLimitAndReserve` (`core/runtime/startup_test.cc:255`) |

With hugepage backing, a table is admitted against the hugepage cap
(`--mem_hugepage_mb` or the cgroup's `hugetlb.<size>.max`) instead of the
limit, past the cap on normal pages against the limit, and against the limit as
well when hugepages are charged to `memory.max` (`hugetlb_charged`)
(`framework/memory_scope.h:26-31`; `DpdkMemoryTest.AdmitTableFollowsTheBacking`,
`.ChargedHugepagesAreAdmittedAgainstTheLimit`, `dpdk_memory_test.cc:359`, `:419`).
The rows' `hugepage_bytes` then size the cap and the rest sizes the limit.

### Table formulas

P(n) is n rounded up to a power of two; ⌈x⌉₁₆ is x rounded up to a multiple of
16.

| Structure (who uses it) | Bytes | Code | Test |
|---|---|---|---|
| rte_hash of n keys of K bytes | H(n, K) = 8·P(n) (buckets of 8 entries, 64 B each) + ⌈8 + K⌉₁₆·(n + 1) (key store) + 4·P(n + 1) (free-slot ring) | `detail::RteHashBytes` (`classifier/rte_hash_exact.h:51-56`); the bucket term doubles where DPDK's cache line is 128 B | measured against the DPDK heaps: `RteHashBackendMemoryTest.AllocationFitsTheEstimateOnThisCacheLine` (`core/classifier/rte_hash_exact_test.cc:299`, at most H + 16 KiB) |
| exact table of capacity C (ExactMatch `rules`; each WildcardMatch mask; `SharedExactIndex`; the `SharedFlowTable` directory) | E(K, C) = H(max(C, 8), K) + 4·C (a held position per key slot, D-208) + 4,096 (256 grace periods of 16 B) | `ConcurrentExactTable::Bytes` (`classifier/concurrent_exact.cc:86-91`), `HeldBytes` (`classifier/concurrent_exact.h:415-418`) | measured against the DPDK heaps: `ConcurrentExactTableTest.CreateTakesWhatBytesCountsAndNoDeferQueue` (`core/classifier/concurrent_exact_test.cc:839`: between E and E + 16 KiB, C = 196,608, K = 12) |
| capacity for n keys | C = CapacityFor(n): the smallest ¾·2^k, k ≥ 10, with ¾·2^k − max(¾·2^k / 20, 256) ≥ n + 1; a table that fills grows to CapacityFor(C), the next ¾·2^k | `classifier/concurrent_exact.cc:163-170`, `Headroom` (`classifier/concurrent_exact.h:240-244`) | `ConcurrentExactTableTest.BytesMatchesCreate` (`concurrent_exact_test.cc:819`) creates at CapacityFor sizes |
| `SharedExactIndex` of `keys` keys (flow directories; a plugin's index) | E(K, CapacityFor(keys)), fixed at creation | `flow/shared_exact_index.cc:26-29` | as the exact table |
| WildcardMatch `rules` | 128 KiB (16,384 chunk pointers) + 32 KiB per 1,024 records (one per rule and one for a pending rule; 32 B each: the 24-byte `Rule` rounded to 16; chunks kept while the table lives) + Σ over the masks in use of E(K, CapacityFor(rules with that mask)) + a range chain per ranged key | `RecordArena::Bytes`, `ChunkBytes` (`classifier/record_arena.cc:34-41`, `:56-58`), `Rule` (`classifier/concurrent_masked.h:89-98`), `NewTupleTable` (`classifier/concurrent_masked.cc:117-143`), `Chain::Bytes` (`classifier/concurrent_masked.h:144-147`) | `ConcurrentMaskedTableMemoryTest.GrowthAdmitsTuplesChunksAndChains` (`core/classifier/concurrent_masked_test.cc:1226`): a new mask admits E(K, CapacityFor(1)) and one record chunk |
| WildcardMatch `results` (with `result_fields`) | 128 KiB + ⌈record size⌉₁₆ × 1,024 per 1,024 records: one per rule and the default result's | `ResultFields::Init` (`framework/table_fields.h:281`), a record per staged rule (`classifier/masked_rule_resource.h:206-216`) | `RecordArenaTest.BytesMatchesConstruction` (`core/classifier/record_arena_test.cc:192`), against the arena's own count |
| Router IPv4, `rte_lpm`, per route domain from its first route other than /0 | 64 MiB + 1 KiB × `max_ipv4_tbl8s` + 8 B × `max_ipv4_routes` | `LpmBytes` (`route/route_table.cc:153-157`) | `RouteTableTest.MemoryCostIsWhatCreateAllocates` (`core/route/route_test.cc:313`), against what the table reports holding |
| Router IPv4, `rte_fib` | 64 MiB + 2 MiB + 1 KiB × (T + 1) + T / 8 + 64 B × `max_ipv4_routes`, T = `max_ipv4_tbl8s` + 1 rounded up to 64 | `FibBytes` (`route/route_table.cc:163-167`, configured at `:211-217`) | as `rte_lpm` (the test runs both backends) |
| Router IPv6, `rte_fib6`, per instance (a domain holds one from its first route other than ::/0, two from the next change: live and spare) | 2^24·w + 256·w·(`max_ipv6_tbl8s` + 1) + 4 B × `max_ipv6_tbl8s` + 128 B × `max_ipv6_routes`; w = 2 B or 4 B (row "IPv6 FIB entry width" above) | `Fib6Bytes`, `EntryBytes` (`route/route_table.cc:172-177`, `:568-575`) | `Ipv6RouteTableTest.MemoryCostAndTheTrieAdmissions` (`core/route/route_test.cc:1831`): one instance, then two, against the table's own count |
| `SlotTable` of `capacity` ids (a plugin's per-id records) | (capacity + 1) × 9 B + 1,024 × stride per 1,024 live objects (stride: max(object size, 8 B) rounded up to max(its alignment, 8 B)) | `dataplane/slot_table.h:74-78`, `ObjectSlab::Stride`, `chunk_bytes` (`utils/dpdk_slab.h:80-104`) | `SlotTableTest.BytesMatchesTheConstructor` (`core/dataplane/slot_table_test.cc:42`), `ObjectSlabTest.CreateCostsNothingAndBytesMatches` (`core/utils/dpdk_slab_test.cc:164`), against their own counts |

A structure with no closed form per entry -- a Meter's index and meter states,
which grow per edit (`MeterSet::Bytes` bounds one edit, `meter/meter_set.h:229-239`)
-- is sized from its row: its `admitted_bytes` at two entry counts, and the
difference per entry.

### Checking a sizing at runtime

`GetResourceStatus.memory` (`protobuf/control_v2.proto:811-853`, filled at
`control/api_v2.cc:1114-1159`):

- `modules`: one row per module and resource. `admitted_bytes` is what the
  formula above gives for that table at its size; `hugepage_bytes`,
  `normal_bytes` and `glibc_bytes` say where it landed (D-206), `current_bytes`
  what the objects hold now. A row above its formula is a cost this page does
  not list.
- `admitted_bytes`: the rows' `admitted_bytes` summed (`api_v2.cc:1141-1155`).
- `baseline_bytes`: the baseline term.
- `limit_bytes`, `limit_source`, `reserve_bytes`: the policy the budget uses.
- `used_bytes`: `memory.current` less `inactive_file`, else RSS.
- `available_bytes`: `limit − reserve − used`, floored at 0
  (`api_v2.cc:1124-1126`): room for the next creation, so it must stay above the
  growth term.
- `unattributed_bytes`: `used` less the rows' glibc and normal-page bytes (and
  hugepage bytes when charged) less the baseline (`api_v2.cc:955-963`,
  `:1157-1159`): what no row explains, such as a module that allocates without
  admitting, or the free bytes glibc keeps (trimmed past a quarter of the
  reserve, `runtime/malloc_policy.h:68-74`). `StrictBudgetTest` holds it, less
  the heaps' resident-minus-allocated bytes, below 64 MiB in its 512 MiB cgroup
  (`strict_budget_test.cc:29-47`, `:199`).
- `dpdk_heap_resident_bytes` − `dpdk_heap_alloc_bytes`, and the fallback heap's
  pair: that heap's share of `unattributed_bytes`, positive for freed blocks
  still resident, negative for allocated bytes not touched yet.
- `refusals`: creations refused for memory since startup; each was a
  RESOURCE_EXHAUSTED to its caller.
- `hugepage_cap_bytes`, `hugepage_table_bytes`, `spilled_bytes`: the hugepage
  cap, what is admitted against it, and what landed on normal pages because the
  hugepages ran out before the cap.
