// SPDX-License-Identifier: BSD-3-Clause

package router

import (
	"context"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protodesc"
	pr "google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/descriptorpb"
	"google.golang.org/protobuf/types/dynamicpb"
	"google.golang.org/protobuf/types/known/anypb"

	"github.com/krsna1729/bess/sdk/go/bess"
	pb "github.com/krsna1729/bess/sdk/go/controlv2"
)

// fakeRouter refuses what the Router and the engine refuse (engineering
// guide §12): one operation per key, the retire budget (counted by what may
// retire, as the engine counts it), ids beyond capacity,
// static/bound exclusivity, rebinding a retiring id, resolver capacity,
// per-family route capacity reserved before erases publish, the resolver's
// bind rules (an interface address of the family, never its own, never
// limited broadcast), groups of 1 to 64 members, and references (of routes to
// hops and groups, of groups to hops) checked on the transaction's final
// state. All or nothing.
type fakeRouter struct {
	pb.UnimplementedControlServer
	mu sync.Mutex

	epoch, generation, resourceGen uint64
	files                          *descriptorpb.FileDescriptorSet
	types                          map[string]pr.MessageDescriptor
	arg                            *anypb.Any
	module                         string

	maxHops, maxNeighbors, domains uint32
	maxGroups                      uint32
	v4, v6                         int
	tbl8                           int // /24 blocks with a longer IPv4 route; 0: no limit
	budget                         int

	ifaces   map[uint32][]netip.Prefix
	static   map[uint32]bool
	bound    map[uint32]Neighbor
	routes   map[key]uint32      // value: next hop id, or group id
	groups   map[key]bool        // routes naming a group
	sets     map[uint32][]uint32 // groups: member ids
	retiring map[uint32]time.Time
	leaving  map[uint32]time.Time // groups retiring
	states   map[netip.Addr]int   // RouterNeighborState; absent: incomplete
	journal  map[string]*pb.TransactionRecord

	refused, rewrites int          // transactions refused, retiring ids apart; groups written over
	watch             netip.Prefix // of domain 1
	gaps              int          // transactions that left watch without a route
	applied, ops      int          // committed transactions and their operations
	lose, late, fails int          // next applies: answer lost; held back unjournaled; next GetTransaction calls fail
	spare             int          // next applies answered before those lost
	readFails, reads  int          // next filtered GetPipeline calls fail; filtered reads served
	held              []*pb.ApplyTransactionRequest
	asked             int  // neighbor reads served
	deaf              bool // neighbor reads fail
}

func field(name string, n int32, t descriptorpb.FieldDescriptorProto_Type, repeated bool, typeName string) *descriptorpb.FieldDescriptorProto {
	label := descriptorpb.FieldDescriptorProto_LABEL_OPTIONAL
	if repeated {
		label = descriptorpb.FieldDescriptorProto_LABEL_REPEATED
	}
	f := &descriptorpb.FieldDescriptorProto{Name: proto.String(name), Number: proto.Int32(n), Type: t.Enum(), Label: &label}
	if typeName != "" {
		f.TypeName = proto.String(typeName)
	}
	return f
}

// routerSchema is the subset of bess.pb this package reads, with the
// daemon's field numbers.
func routerSchema() *descriptorpb.FileDescriptorProto {
	u32, u64, str := descriptorpb.FieldDescriptorProto_TYPE_UINT32, descriptorpb.FieldDescriptorProto_TYPE_UINT64, descriptorpb.FieldDescriptorProto_TYPE_STRING
	msg := func(name string, fields ...*descriptorpb.FieldDescriptorProto) *descriptorpb.DescriptorProto {
		return &descriptorpb.DescriptorProto{Name: proto.String(name), Field: fields}
	}
	return &descriptorpb.FileDescriptorProto{
		Name: proto.String("fake_router.proto"), Package: proto.String("bess.pb"), Syntax: proto.String("proto3"),
		EnumType: []*descriptorpb.EnumDescriptorProto{{Name: proto.String("RouteMode"), Value: []*descriptorpb.EnumValueDescriptorProto{
			{Name: proto.String("ROUTE_MODE_NEXT_HOP_ID"), Number: proto.Int32(0)},
			{Name: proto.String("ROUTE_MODE_DESTINATION"), Number: proto.Int32(1)},
		}}, {Name: proto.String("RouterNeighborState"), Value: []*descriptorpb.EnumValueDescriptorProto{
			{Name: proto.String("ROUTER_NEIGHBOR_STATE_UNSPECIFIED"), Number: proto.Int32(0)},
			{Name: proto.String("ROUTER_NEIGHBOR_STATE_RESOLVED"), Number: proto.Int32(1)},
			{Name: proto.String("ROUTER_NEIGHBOR_STATE_INCOMPLETE"), Number: proto.Int32(2)},
			{Name: proto.String("ROUTER_NEIGHBOR_STATE_UNREACHABLE"), Number: proto.Int32(3)},
		}}},
		MessageType: []*descriptorpb.DescriptorProto{
			msg("EmptyArg"),
			msg("RouterNeighborStatus", field("next_hop_id", 1, u32, false, ""),
				field("state", 5, descriptorpb.FieldDescriptorProto_TYPE_ENUM, false, ".bess.pb.RouterNeighborState")),
			msg("RouterCommandGetNeighborsResponse",
				field("neighbors", 1, descriptorpb.FieldDescriptorProto_TYPE_MESSAGE, true, ".bess.pb.RouterNeighborStatus")),
			msg("RouterNextHopIdKey", field("id", 1, u32, false, "")),
			msg("RouterNextHopValue", field("egress_gate", 1, u32, false, "")),
			msg("RouterNeighborBinding", field("interface_id", 1, u32, false, ""), field("ipv4", 2, str, false, ""), field("ipv6", 3, str, false, "")),
			msg("RouterRouteKey", field("ipv4", 1, str, false, ""), field("prefix_length", 2, u32, false, ""), field("domain", 3, u32, false, ""), field("ipv6", 4, str, false, "")),
			msg("RouterRouteValue", field("next_hop_id", 1, u32, false, ""), field("group_id", 2, u32, false, "")),
			msg("RouterGroupIdKey", field("id", 1, u32, false, "")),
			msg("RouterGroupValue", field("member_ids", 1, u32, true, ""), field("standby_member_ids", 2, u32, true, "")),
			msg("RouterInterface", field("id", 1, u32, false, ""), field("egress_gate", 2, u32, false, ""), field("mac_addr", 3, str, false, ""), field("addresses", 4, str, true, "")),
			msg("RouterArg", field("max_next_hops", 3, u64, false, ""), field("max_domains", 4, u64, false, ""),
				field("mode", 6, descriptorpb.FieldDescriptorProto_TYPE_ENUM, false, ".bess.pb.RouteMode"),
				field("max_groups", 7, u64, false, ""), field("max_ipv4_routes", 14, u64, false, ""), field("max_ipv6_routes", 16, u64, false, ""),
				field("interfaces", 20, descriptorpb.FieldDescriptorProto_TYPE_MESSAGE, true, ".bess.pb.RouterInterface"),
				field("max_neighbors", 21, u64, false, "")),
		},
	}
}

// newFake serves a destination Router "rt": hops ids, 2 domains, v4/v6
// route limits, one interface (id 1, gate 0) with both families.
func newFake(t *testing.T, hops, neighbors uint32, v4, v6 int) (*fakeRouter, *bess.Client) {
	t.Helper()
	return newGroupFake(t, hops, neighbors, 0, v4, v6)
}

// newGroupFake is newFake with max_groups.
func newGroupFake(t *testing.T, hops, neighbors, groups uint32, v4, v6 int) (*fakeRouter, *bess.Client) {
	t.Helper()
	file, err := protodesc.NewFile(routerSchema(), nil)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeRouter{epoch: 7, generation: 3, files: &descriptorpb.FileDescriptorSet{File: []*descriptorpb.FileDescriptorProto{routerSchema()}},
		types: map[string]pr.MessageDescriptor{}, module: "rt", maxHops: hops, maxNeighbors: neighbors, maxGroups: groups, domains: 2, v4: v4, v6: v6,
		sets: map[uint32][]uint32{}, leaving: map[uint32]time.Time{},
		budget: 1024, static: map[uint32]bool{}, bound: map[uint32]Neighbor{}, routes: map[key]uint32{}, groups: map[key]bool{},
		retiring: map[uint32]time.Time{}, states: map[netip.Addr]int{}, journal: map[string]*pb.TransactionRecord{},
		ifaces: map[uint32][]netip.Prefix{1: {netip.MustParsePrefix("192.0.2.1/24")}}}
	for i := range file.Messages().Len() {
		md := file.Messages().Get(i)
		f.types[string(md.FullName())] = md
	}
	arg := f.msg("bess.pb.RouterArg", map[string]any{"max_next_hops": uint64(hops), "max_domains": uint64(2), "mode": 1,
		"max_ipv4_routes": uint64(v4), "max_ipv6_routes": uint64(v6), "max_neighbors": uint64(neighbors), "max_groups": uint64(groups)})
	iface := f.msg("bess.pb.RouterInterface", map[string]any{"egress_gate": uint32(0), "mac_addr": "02:00:00:00:00:01"})
	addrs := iface.Mutable(iface.Descriptor().Fields().ByName("addresses")).List()
	addrs.Append(pr.ValueOfString("192.0.2.1/24"))
	if v6 > 0 {
		addrs.Append(pr.ValueOfString("2001:db8::1/64"))
		f.ifaces[1] = append(f.ifaces[1], netip.MustParsePrefix("2001:db8::1/64"))
	}
	arg.Mutable(arg.Descriptor().Fields().ByName("interfaces")).List().Append(pr.ValueOfMessage(iface))
	if f.arg, err = anypb.New(arg); err != nil {
		t.Fatal(err)
	}

	lis := bufconn.Listen(1 << 20)
	srv := grpc.NewServer()
	pb.RegisterControlServer(srv, f)
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)
	c, err := bess.Dial("passthrough:///fake",
		grpc.WithContextDialer(func(context.Context, string) (net.Conn, error) { return lis.Dial() }),
		grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return f, c
}

func (f *fakeRouter) msg(name string, fields map[string]any) *dynamicpb.Message {
	m := dynamicpb.NewMessage(f.types[name])
	for k, v := range fields {
		fd := m.Descriptor().Fields().ByName(pr.Name(k))
		switch x := v.(type) {
		case int:
			m.Set(fd, pr.ValueOfEnum(pr.EnumNumber(x)))
		default:
			m.Set(fd, pr.ValueOf(x))
		}
	}
	return m
}

func (f *fakeRouter) name(table string) string { return f.module + "/" + table }

func (f *fakeRouter) GetSchema(context.Context, *pb.GetSchemaRequest) (*pb.GetSchemaResponse, error) {
	return &pb.GetSchemaResponse{Descriptors: f.files, DaemonEpoch: f.epoch}, nil
}

func (f *fakeRouter) ListTransactionResources(context.Context, *pb.ListTransactionResourcesRequest) (*pb.ListTransactionResourcesResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	res := func(table, k, v string) *pb.TransactionResource {
		return &pb.TransactionResource{Name: f.name(table), KeyType: "bess.pb." + k, ValueType: "bess.pb." + v, Kind: pb.TransactionResource_KIND_MAP}
	}
	list := []*pb.TransactionResource{
		res("next_hops", "RouterNextHopIdKey", "RouterNextHopValue"),
		res("neighbors", "RouterNextHopIdKey", "RouterNeighborBinding"),
		res("routes", "RouterRouteKey", "RouterRouteValue"),
	}
	if f.sets != nil { // a plugin's router may have none
		list = append(list, res("groups", "RouterGroupIdKey", "RouterGroupValue"))
	}
	return &pb.ListTransactionResourcesResponse{DaemonEpoch: f.epoch, Resources: list}, nil
}

func (f *fakeRouter) group(members []uint32) *dynamicpb.Message {
	m := f.msg("bess.pb.RouterGroupValue", nil)
	list := m.Mutable(m.Descriptor().Fields().ByNumber(1)).List()
	for _, id := range members {
		list.Append(pr.ValueOfUint32(id))
	}
	return m
}

func (f *fakeRouter) entry(k, v proto.Message) *pb.ResourceEntry {
	ka, _ := anypb.New(k)
	va, _ := anypb.New(v)
	return &pb.ResourceEntry{Key: ka, Value: va}
}

func (f *fakeRouter) routeKey(k key) *dynamicpb.Message {
	family := "ipv4"
	if k.prefix.Addr().Is6() {
		family = "ipv6"
	}
	return f.msg("bess.pb.RouterRouteKey", map[string]any{family: k.prefix.Addr().String(),
		"prefix_length": uint32(k.prefix.Bits()), "domain": k.domain})
}

func (f *fakeRouter) GetPipeline(_ context.Context, in *pb.GetPipelineRequest) (*pb.GetPipelineResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	p := &pb.Pipeline{Modules: []*pb.Module{{Name: f.module, Mclass: "Router", Arg: f.arg}}}
	if in.GetIncludeResources() {
		if f.readFails > 0 {
			f.readFails--
			return nil, status.Error(codes.Unavailable, "fake: read lost")
		}
		f.reads++
		id := func(n uint32) proto.Message { return f.msg("bess.pb.RouterNextHopIdKey", map[string]any{"id": n}) }
		hops := &pb.ResourceContents{Name: f.name("next_hops")}
		for n := range f.static {
			hops.Entries = append(hops.Entries, f.entry(id(n), f.msg("bess.pb.RouterNextHopValue", nil)))
		}
		nbs := &pb.ResourceContents{Name: f.name("neighbors")}
		for n, nb := range f.bound {
			family := "ipv4"
			if nb.Address.Is6() {
				family = "ipv6"
			}
			nbs.Entries = append(nbs.Entries, f.entry(id(n),
				f.msg("bess.pb.RouterNeighborBinding", map[string]any{"interface_id": nb.Interface, family: nb.Address.String()})))
		}
		rts := &pb.ResourceContents{Name: f.name("routes")}
		for k, n := range f.routes {
			v := map[string]any{"next_hop_id": n}
			if f.groups[k] {
				v = map[string]any{"group_id": n}
			}
			rts.Entries = append(rts.Entries, f.entry(f.routeKey(k), f.msg("bess.pb.RouterRouteValue", v)))
		}
		grs := &pb.ResourceContents{Name: f.name("groups")}
		for n, members := range f.sets {
			grs.Entries = append(grs.Entries, f.entry(f.msg("bess.pb.RouterGroupIdKey", map[string]any{"id": n}), f.group(members)))
		}
		for _, r := range []*pb.ResourceContents{hops, nbs, rts, grs} {
			if len(in.GetResources()) == 0 || containsString(in.GetResources(), r.Name) {
				p.Resources = append(p.Resources, r)
			}
		}
	}
	return &pb.GetPipelineResponse{Pipeline: p, Generation: f.generation, DaemonEpoch: f.epoch, ResourceGeneration: f.resourceGen}, nil
}

// InvokeAction serves get_neighbors.
func (f *fakeRouter) InvokeAction(_ context.Context, in *pb.InvokeActionRequest) (*pb.InvokeActionResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.asked++
	if f.deaf || in.GetModule() != f.module || in.GetAction() != "get_neighbors" {
		return nil, status.Error(codes.InvalidArgument, "fake: no such action")
	}
	m := f.msg("bess.pb.RouterCommandGetNeighborsResponse", nil)
	list := m.Mutable(m.Descriptor().Fields().ByNumber(1)).List()
	for id, n := range f.bound {
		state, ok := f.states[n.Address]
		if !ok {
			state = 2
		}
		list.Append(pr.ValueOfMessage(f.msg("bess.pb.RouterNeighborStatus", map[string]any{"next_hop_id": id, "state": state})))
	}
	a, err := anypb.New(m)
	return &pb.InvokeActionResponse{Result: a, DaemonEpoch: f.epoch}, err
}

// checkBind is NeighborResolver::CheckBind's refusal, "" when it binds.
func (f *fakeRouter) checkBind(n Neighbor) string {
	prefixes, ok := f.ifaces[n.Interface]
	switch a := n.Address; {
	case !ok:
		return "unknown interface"
	case a.IsUnspecified() || a.IsMulticast() || a == netip.AddrFrom4([4]byte{255, 255, 255, 255}):
		return "invalid neighbor address"
	case slices.ContainsFunc(prefixes, func(p netip.Prefix) bool { return p.Addr() == a }):
		return "an interface cannot be its own neighbor"
	case !slices.ContainsFunc(prefixes, func(p netip.Prefix) bool { return p.Addr().Is4() == a.Is4() }):
		return "the interface has no address to solicit from"
	}
	return ""
}

func containsString(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func (f *fakeRouter) GetResourceStatus(context.Context, *pb.GetResourceStatusRequest) (*pb.GetResourceStatusResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return &pb.GetResourceStatusResponse{RcuHighWater: uint64(2 * f.budget), DaemonEpoch: f.epoch}, nil
}

func (f *fakeRouter) GetTransaction(_ context.Context, in *pb.GetTransactionRequest) (*pb.GetTransactionResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fails > 0 {
		f.fails--
		return nil, status.Error(codes.Unavailable, "fake: question lost")
	}
	rec, ok := f.journal[in.GetRequestId()]
	return &pb.GetTransactionResponse{Known: ok, Record: rec, DaemonEpoch: f.epoch}, nil
}

func (f *fakeRouter) ApplyTransaction(_ context.Context, in *pb.ApplyTransactionRequest) (*pb.ApplyTransactionResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.late > 0 {
		f.late--
		f.held = append(f.held, in)
		return nil, status.Error(codes.Unavailable, "fake: held back")
	}
	rec := f.apply(in)
	f.journal[in.GetRequestId()] = rec
	if f.spare > 0 {
		f.spare--
	} else if f.lose > 0 {
		f.lose--
		return nil, status.Error(codes.Unavailable, "fake: answer lost")
	}
	return &pb.ApplyTransactionResponse{Record: rec, DaemonEpoch: f.epoch}, nil
}

// release applies the held-back requests now: a send that arrived late.
func (f *fakeRouter) release() {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, in := range f.held {
		f.journal[in.GetRequestId()] = f.apply(in)
	}
	f.held = nil
}

func (f *fakeRouter) apply(in *pb.ApplyTransactionRequest) *pb.TransactionRecord {
	ops := in.GetOps()
	rec := &pb.TransactionRecord{RequestId: in.GetRequestId(), Ops: make([]*pb.TransactionOpResult, len(ops))}
	for i := range rec.Ops {
		rec.Ops[i] = &pb.TransactionOpResult{}
	}
	reject := func(i int, format string, args ...any) *pb.TransactionRecord {
		if !strings.Contains(format, "still retiring") {
			f.refused++
		}
		rec.Outcome = pb.TransactionRecord_OUTCOME_REJECTED
		rec.Ops[i] = &pb.TransactionOpResult{Status: pb.TransactionOpResult_STATUS_FAILED, Error: fmt.Sprintf(format, args...)}
		return rec
	}
	bound, routes := maps.Clone(f.bound), maps.Clone(f.routes)
	groups, sets := maps.Clone(f.groups), maps.Clone(f.sets)
	inserted := map[[2]uint32]int{}
	seen := map[string]bool{}
	var unbinds, ungroups []int
	rewrites := 0
	retires := 0 // an erase, an unbind or a replaced route; a bind of a free id or a new route none
	now := time.Now()
	for i, op := range ops {
		td := f.types[string(op.GetKey().MessageName())]
		k := dynamicpb.NewMessage(td)
		if err := op.GetKey().UnmarshalTo(k); err != nil {
			return reject(i, "bad key: %v", err)
		}
		raw, _ := proto.MarshalOptions{Deterministic: true}.Marshal(k)
		if sk := op.GetResource() + string(raw); seen[sk] {
			return reject(i, "more than one operation on one key")
		} else {
			seen[sk] = true
		}
		switch op.GetResource() {
		case f.name("neighbors"):
			id := getUint(k, 1)
			if id == 0 || id > f.maxHops {
				return reject(i, "id is zero or beyond the configured capacity")
			}
			if op.GetErase() {
				if _, ok := bound[id]; !ok {
					return reject(i, "neighbor %d not found", id)
				}
				delete(bound, id)
				unbinds = append(unbinds, i)
				retires++
				continue
			}
			v := dynamicpb.NewMessage(f.types["bess.pb.RouterNeighborBinding"])
			if err := op.GetValue().UnmarshalTo(v); err != nil {
				return reject(i, "bad value")
			}
			a, err := getAddr(v, 2, 3)
			if err != nil {
				return reject(i, "%v", err)
			}
			if f.static[id] {
				return reject(i, "next hop %d is static", id)
			}
			nb := Neighbor{getUint(v, 1), a}
			if reason := f.checkBind(nb); reason != "" {
				return reject(i, "%s", reason)
			}
			if until, ok := f.retiring[id]; ok && now.Before(until) {
				return reject(i, "next hop %d is still retiring", id)
			}
			if _, ok := bound[id]; !ok && uint32(len(bound)) >= f.maxNeighbors {
				return reject(i, "neighbor capacity (%d bindings) exhausted", f.maxNeighbors)
			}
			bound[id] = nb
		case f.name("groups"):
			id := getUint(k, 1)
			if id == 0 || id > f.maxGroups {
				return reject(i, "invalid id")
			}
			if op.GetErase() {
				if _, ok := sets[id]; !ok {
					return reject(i, "group %d not found", id)
				}
				delete(sets, id)
				ungroups = append(ungroups, i)
				retires++
				continue
			}
			v := dynamicpb.NewMessage(f.types["bess.pb.RouterGroupValue"])
			if err := op.GetValue().UnmarshalTo(v); err != nil {
				return reject(i, "bad value")
			}
			members := getUints(v, 1)
			if len(members) == 0 || len(members) > 64 || slices.Contains(members, 0) {
				return reject(i, "a group has 1 to 64 members")
			}
			if until, ok := f.leaving[id]; ok && now.Before(until) {
				return reject(i, "id is still retiring (removed less than a grace period ago)")
			}
			if _, ok := sets[id]; ok {
				retires++
				rewrites++
			}
			sets[id] = members
		case f.name("routes"):
			a, err := getAddr(k, 1, 4)
			if err != nil {
				return reject(i, "%v", err)
			}
			rk := key{getUint(k, 3), netip.PrefixFrom(a, int(getUint(k, 2)))}
			if rk.domain >= f.domains {
				return reject(i, "invalid route domain %d", rk.domain)
			}
			if op.GetErase() {
				if _, ok := routes[rk]; !ok {
					return reject(i, "route not found")
				}
				delete(routes, rk)
				delete(groups, rk)
				retires++
				continue
			}
			v := dynamicpb.NewMessage(f.types["bess.pb.RouterRouteValue"])
			if err := op.GetValue().UnmarshalTo(v); err != nil {
				return reject(i, "bad value")
			}
			if _, ok := f.routes[rk]; ok {
				retires++
			} else {
				// Inserts reserve room before this transaction's erases publish.
				fam, limit := uint32(4), f.v4
				if a.Is6() {
					fam, limit = 6, f.v6
				}
				inserted[[2]uint32{rk.domain, fam}]++
				have := 0
				for x := range f.routes {
					if x.domain == rk.domain && x.prefix.Addr().Is4() == a.Is4() {
						have++
					}
				}
				if have+inserted[[2]uint32{rk.domain, fam}] > limit {
					return reject(i, "route table is full (rules or tbl8 groups)")
				}
				if f.tbl8 != 0 && a.Is4() && rk.prefix.Bits() > 24 {
					blocks := map[netip.Prefix]bool{netip.PrefixFrom(a, 24).Masked(): true}
					for _, have := range []map[key]uint32{f.routes, routes} {
						for x := range have {
							if x.domain == rk.domain && x.prefix.Addr().Is4() && x.prefix.Bits() > 24 {
								blocks[netip.PrefixFrom(x.prefix.Addr(), 24).Masked()] = true
							}
						}
					}
					if len(blocks) > f.tbl8 {
						return reject(i, "route table is full (rules or tbl8 groups)")
					}
				}
			}
			hop, group := getUint(v, 1), getUint(v, 2)
			if (hop == 0) == (group == 0) {
				return reject(i, "a route names a next hop or a group")
			}
			routes[rk] = hop + group
			delete(groups, rk)
			if group != 0 {
				groups[rk] = true
			}
		default:
			return reject(i, "unknown resource %s", op.GetResource())
		}
	}
	if retires > f.budget {
		return reject(0, "transaction retires up to %d objects, more than one batch allows (%d); split it", retires, f.budget)
	}
	// References, on the final state.
	refs, groupRefs := map[uint32]int{}, map[uint32]int{}
	for id, members := range sets {
		distinct := map[uint32]bool{}
		for _, m := range members {
			if _, ok := bound[m]; !ok && !f.static[m] {
				return reject(0, "group %d references missing next hop %d", id, m)
			}
			distinct[m] = true
		}
		for m := range distinct {
			refs[m]++
		}
	}
	for rk, id := range routes {
		if groups[rk] {
			if _, ok := sets[id]; !ok {
				return reject(0, "%s references missing group %d", rk.prefix, id)
			}
			groupRefs[id]++
			continue
		}
		if _, ok := bound[id]; !ok && !f.static[id] {
			for i, op := range ops {
				if op.GetResource() == f.name("routes") && !op.GetErase() {
					return reject(i, "references missing next hop %d", id)
				}
			}
			return reject(0, "references missing next hop %d", id)
		}
		refs[id]++
	}
	for _, i := range unbinds {
		k := dynamicpb.NewMessage(f.types["bess.pb.RouterNextHopIdKey"])
		_ = ops[i].GetKey().UnmarshalTo(k)
		if id := getUint(k, 1); refs[id] > 0 {
			return reject(i, "next hop %d is still referenced %d time(s)", id, refs[id])
		}
	}
	for _, i := range ungroups {
		k := dynamicpb.NewMessage(f.types["bess.pb.RouterGroupIdKey"])
		_ = ops[i].GetKey().UnmarshalTo(k)
		if id := getUint(k, 1); groupRefs[id] > 0 {
			return reject(i, "group %d is still referenced %d time(s)", id, groupRefs[id])
		}
	}
	for id := range f.bound {
		if _, ok := bound[id]; !ok {
			f.retiring[id] = now.Add(3 * time.Millisecond)
		}
	}
	for id := range f.sets {
		if _, ok := sets[id]; !ok {
			f.leaving[id] = now.Add(3 * time.Millisecond)
		}
	}
	f.bound, f.routes, f.groups, f.sets = bound, routes, groups, sets
	f.rewrites += rewrites
	if _, ok := routes[key{1, f.watch}]; !ok && f.watch.IsValid() {
		f.gaps++
	}
	f.applied++
	f.ops += len(ops)
	f.resourceGen++
	rec.Outcome = pb.TransactionRecord_OUTCOME_APPLIED
	rec.Generation = f.resourceGen
	for _, r := range rec.Ops {
		r.Status = pb.TransactionOpResult_STATUS_APPLIED
	}
	return rec
}

// seed installs graph-applied entries directly.
func (f *fakeRouter) seed(static []uint32, bound map[uint32]string, routes map[string]uint32) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, id := range static {
		f.static[id] = true
	}
	for id, a := range bound {
		f.bound[id] = Neighbor{1, netip.MustParseAddr(a)}
	}
	for r, id := range routes {
		d, p, _ := strings.Cut(r, ":")
		k := key{map[string]uint32{"0": 0, "1": 1}[d], netip.MustParsePrefix(p)}
		f.routes[k] = id
		if id == 0 { // a group of the graph's, over its static hop
			f.routes[k], f.groups[k], f.sets[1] = 1, true, []uint32{1}
		}
	}
}

// counts is (transactions, operations) applied so far.
func (f *fakeRouter) counts() (int, int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.applied, f.ops
}
