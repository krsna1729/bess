// SPDX-License-Identifier: BSD-3-Clause

//go:build live

// The controller against a live bessd ($BESS_ROUTER_LIVE, host:port, an idle
// daemon this test may reconfigure): the real engine's references, retiring
// ids, resolver and FIB capacity, a graph reapply and a graph change.
//
//	BESS_ROUTER_LIVE=127.0.0.1:10514 go test -tags live -run TestLive ./router
package router

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"math/rand/v2"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"testing"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protodesc"
	pr "google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"
	"google.golang.org/protobuf/types/dynamicpb"

	"github.com/krsna1729/bess/sdk/go/bess"
	pb "github.com/krsna1729/bess/sdk/go/controlv2"
)

type live struct {
	t     *testing.T
	c     *bess.Client
	files *protoregistry.Files
}

func dialLive(t *testing.T) *live {
	addr := os.Getenv("BESS_ROUTER_LIVE")
	if addr == "" {
		t.Skip("BESS_ROUTER_LIVE must name an idle bessd this test may reconfigure")
	}
	c, err := bess.Dial(addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	schema, err := c.Schema(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	files, err := protodesc.NewFiles(schema.GetDescriptors())
	if err != nil {
		t.Fatal(err)
	}
	return &live{t, c, files}
}

func (l *live) msg(name, text string) proto.Message {
	l.t.Helper()
	md, err := descriptor(l.files, pr.FullName("bess.pb."+name))
	if err != nil {
		l.t.Fatal(err)
	}
	m := dynamicpb.NewMessage(md)
	if err := protojson.Unmarshal([]byte(text), m); err != nil {
		l.t.Fatal(name, err)
	}
	return m
}

// apply makes the graph: Router "rt" (destination, 2 domains) with a static
// default in domain 1 and a graph-owned neighbor at id 1.
func (l *live) apply(neighbors, v4 int, extra bool) {
	l.t.Helper()
	arg := l.msg("RouterArg", `{"mode":"ROUTE_MODE_DESTINATION","max_next_hops":"64","max_domains":"2",
		"max_ipv4_routes":"`+strconv.Itoa(v4)+`","max_ipv6_routes":"8","max_neighbors":"`+strconv.Itoa(neighbors)+`",
		"interfaces":[{"egress_gate":0,"mac_addr":"02:00:00:00:00:01","addresses":["192.0.2.1/24","2001:db8::1/64"]}]}`)
	snap, err := l.c.Pipeline(l.t.Context())
	if err != nil {
		l.t.Fatal(err)
	}
	b := bess.NewPipeline(nil).Module("rt", "Router", arg).Module("out", "Sink", nil).Connect("rt", 0, "out", 0)
	if len(snap.Pipeline.GetModules()) != 0 {
		// A reapply keeps the topology and placements the daemon reports.
		base := proto.Clone(snap.Pipeline).(*pb.Pipeline)
		base.Resources = nil
		b = bess.NewPipeline(base)
	}
	b.Entry("rt/next_hops", l.msg("RouterNextHopIdKey", `{"id":2}`), l.msg("RouterNextHopValue", `{"egress_gate":0}`)).
		Entry("rt/neighbors", l.msg("RouterNextHopIdKey", `{"id":1}`), l.msg("RouterNeighborBinding", `{"interface_id":1,"ipv4":"192.0.2.2"}`)).
		Entry("rt/routes", l.msg("RouterRouteKey", `{"ipv4":"0.0.0.0","prefix_length":0,"domain":1}`), l.msg("RouterRouteValue", `{"next_hop_id":2}`))
	if extra {
		b.Module("spare", "Sink", nil)
	}
	_ = arg
	p, err := b.Build()
	if err != nil {
		l.t.Fatal(err)
	}
	if _, err := l.c.ApplyPipeline(l.t.Context(), p); err != nil {
		l.t.Fatal(err)
	}
}

func (l *live) attach(own Ownership) *Controller {
	l.t.Helper()
	target, err := Discover(l.t.Context(), l.c, "rt", nil)
	if err != nil {
		l.t.Fatal(err)
	}
	ctl, err := Attach(l.t.Context(), l.c, target, own)
	if err != nil {
		l.t.Fatal(err)
	}
	return ctl
}

// contents is the router's (routes, bound ids) in domain 1 and overall.
func (l *live) contents() (map[netip.Prefix]uint32, map[uint32]string) {
	l.t.Helper()
	snap, err := l.c.Pipeline(l.t.Context(), bess.WithResources("rt/routes", "rt/neighbors"))
	if err != nil {
		l.t.Fatal(err)
	}
	c, err := loadCodec(l.t.Context(), l.c, Target{Module: "rt", Epoch: snap.Version.DaemonEpoch}, false)
	if err != nil {
		l.t.Fatal(err)
	}
	routes, bound := map[netip.Prefix]uint32{}, map[uint32]string{}
	for _, r := range snap.Pipeline.GetResources() {
		for _, e := range r.GetEntries() {
			if r.GetName() == "rt/routes" {
				k, _ := decode(e.GetKey(), c.key)
				v, _ := decode(e.GetValue(), c.value)
				a, _ := getAddr(k, 1, 4)
				if getUint(k, 3) == 1 {
					routes[netip.PrefixFrom(a, int(getUint(k, 2)))] = getUint(v, 1)
				}
				continue
			}
			k, _ := decode(e.GetKey(), c.id)
			v, _ := decode(e.GetValue(), c.binding)
			a, _ := getAddr(v, 2, 3)
			bound[getUint(k, 1)] = a.String()
		}
	}
	return routes, bound
}

func TestLiveRouterController(t *testing.T) {
	l := dialLive(t)
	ctx := context.Background()
	l.apply(3, 4, false)
	own := Ownership{FirstID: 10, LastID: 12, Domains: []uint32{1}}
	ctl := l.attach(own)
	six := Neighbor{1, netip.MustParseAddr("2001:db8::5")}
	res, err := ctl.Replace(ctx, []Route{
		v4(1, "198.51.100.0/24", gw(1)), v4(1, "0.0.0.0/0", gw(1)), {1, netip.MustParsePrefix("2001:db8:5::/48"), six, nil},
	})
	if err != nil || res.Collisions != 1 || res.Bound != 2 || res.Upserted != 2 {
		t.Fatalf("install: %+v %v", res, err)
	}
	routes, bound := l.contents()
	if routes[netip.MustParsePrefix("0.0.0.0/0")] != 2 || len(routes) != 3 || bound[1] != "192.0.2.2" || len(bound) != 3 {
		t.Fatalf("routes %v bound %v", routes, bound)
	}

	t.Run("churn reuses retired ids and waits them out", func(t *testing.T) {
		for i := range 50 {
			if _, err := ctl.Update(ctx, Change{Route: v4(1, "198.51.100.0/24", gw(2+i%7))}); err != nil {
				t.Fatal(i, err)
			}
		}
	})
	t.Run("a full resolver moves a gateway in one transaction", func(t *testing.T) {
		// 3 bindings: the graph's and two owned. Moving one is an unbind and
		// a bind at capacity.
		res, err := ctl.Update(ctx, Change{Route: Route{1, netip.MustParsePrefix("2001:db8:5::/48"), Neighbor{1, netip.MustParseAddr("2001:db8::6")}, nil}})
		if err != nil || res.Transactions != 1 || res.Bound != 1 || res.Unbound != 1 {
			t.Fatalf("%+v %v", res, err)
		}
	})
	t.Run("a full FIB exchanges a prefix", func(t *testing.T) {
		// Four IPv4 routes per domain: the default, 198.51.100/24, and two.
		if _, err := ctl.Update(ctx, Change{Route: v4(1, "203.0.113.0/24", gw(2))}, Change{Route: v4(1, "203.0.113.128/25", gw(2))}); err != nil {
			t.Fatal(err)
		}
		res, err := ctl.Update(ctx, Change{Route: v4(1, "203.0.113.0/24", gw(2)), Withdraw: true}, Change{Route: v4(1, "192.0.2.128/25", gw(2))})
		if err != nil || res.Transactions != 2 {
			t.Fatalf("%+v %v", res, err)
		}
	})
	t.Run("a restarted controller withdraws only what it no longer wants", func(t *testing.T) {
		again := l.attach(own)
		res, err := again.Replace(ctx, []Route{v4(1, "192.0.2.128/25", gw(2))})
		if err != nil || res.Erased != 3 || res.Upserted != 0 {
			t.Fatalf("%+v %v", res, err)
		}
		routes, bound := l.contents()
		if len(routes) != 2 || routes[netip.MustParsePrefix("0.0.0.0/0")] != 2 || len(bound) != 2 {
			t.Fatalf("routes %v bound %v", routes, bound)
		}
		ctl = again
	})
	t.Run("a graph reapply is repaired by readback", func(t *testing.T) {
		l.apply(3, 4, false) // listed resources converge to the manifest's entries
		if routes, _ := l.contents(); len(routes) != 1 {
			t.Fatalf("reapply kept %v", routes)
		}
		res, err := ctl.Resync(ctx)
		if err != nil || res.Bound != 1 || res.Upserted != 1 {
			t.Fatalf("%+v %v", res, err)
		}
	})
	t.Run("a graph change needs discovery", func(t *testing.T) {
		l.apply(3, 4, true)
		if _, err := ctl.Resync(ctx); !errors.Is(err, ErrStaleTarget) {
			t.Fatal(err)
		}
		ctl = l.attach(own)
		if _, err := ctl.Replace(ctx, nil); err != nil {
			t.Fatal(err)
		}
		if routes, bound := l.contents(); len(routes) != 1 || len(bound) != 1 {
			t.Fatalf("routes %v bound %v", routes, bound)
		}
	})
}

// A full resolver moves more gateways than one transaction holds: each
// transaction stages the unbinds its upserts free before its binds, which
// the daemon checks against capacity in staging order.
func TestLiveFullResolverMovesManyGateways(t *testing.T) {
	l := dialLive(t)
	ctx := context.Background()
	const n = 100 // 300 operations
	snap, err := l.c.Pipeline(ctx)
	if err != nil {
		t.Fatal(err)
	}
	b := bess.NewPipeline(nil).Module("out", "Sink", nil)
	if len(snap.Pipeline.GetModules()) != 0 {
		base := proto.Clone(snap.Pipeline).(*pb.Pipeline)
		base.Resources = nil
		b = bess.NewPipeline(base)
	}
	p, err := b.Module("rt_many", "Router", l.msg("RouterArg", `{"mode":"ROUTE_MODE_DESTINATION","max_next_hops":"512",
		"max_domains":"2","max_ipv4_routes":"128","max_neighbors":"`+strconv.Itoa(n)+`",
		"interfaces":[{"egress_gate":0,"mac_addr":"02:00:00:00:00:02","addresses":["192.0.2.1/24"]}]}`)).
		Connect("rt_many", 0, "out", 0).Build()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := l.c.ApplyPipeline(ctx, p); err != nil {
		t.Fatal(err)
	}
	target, err := Discover(ctx, l.c, "rt_many", nil)
	if err != nil {
		t.Fatal(err)
	}
	ctl, err := Attach(ctx, l.c, target, Ownership{FirstID: 1, LastID: 512, Domains: []uint32{1}})
	if err != nil {
		t.Fatal(err)
	}
	routes := make([]Route, n)
	for i := range n {
		routes[i] = v4(1, fmt.Sprintf("10.%d.0.0/16", i), gw(i))
	}
	if _, err := ctl.Replace(ctx, routes); err != nil {
		t.Fatal(err)
	}
	for i := range routes {
		routes[i].Via = gw(n + i)
	}
	res, err := ctl.Replace(ctx, routes)
	if err != nil || res.Bound != n || res.Unbound != n || res.Upserted != n || res.Transactions != 2 {
		t.Fatalf("%+v %v", res, err)
	}
	if res, err := ctl.Replace(ctx, nil); err != nil || res.Erased != n || res.Unbound != n {
		t.Fatalf("%+v %v", res, err)
	}
}

// Groups on the real engine: a set changes membership in one transaction with
// the resolver full, and with the group range full once its id is free; the
// neighbors groups share are released with the last; a restart writes nothing;
// and 300 random changes between neighbors and sets, with little room, leave
// exactly what was asked for, with no transaction refused.
func TestLiveGroups(t *testing.T) {
	l := dialLive(t)
	ctx := t.Context()
	snap, err := l.c.Pipeline(ctx)
	if err != nil {
		t.Fatal(err)
	}
	b := bess.NewPipeline(nil).Module("out", "Sink", nil)
	if len(snap.Pipeline.GetModules()) != 0 {
		base := proto.Clone(snap.Pipeline).(*pb.Pipeline)
		base.Resources = nil
		b = bess.NewPipeline(base)
	}
	p, err := b.Module("rt_groups", "Router", l.msg("RouterArg", `{"mode":"ROUTE_MODE_DESTINATION","max_next_hops":"64",
		"max_domains":"2","max_ipv4_routes":"512","max_neighbors":"4","max_groups":"4",
		"interfaces":[{"egress_gate":0,"mac_addr":"02:00:00:00:00:03","addresses":["192.0.2.1/24"]}]}`)).
		Connect("rt_groups", 0, "out", 0).Build()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := l.c.ApplyPipeline(ctx, p); err != nil {
		t.Fatal(err)
	}
	target, err := Discover(ctx, l.c, "rt_groups", nil)
	if err != nil {
		t.Fatal(err)
	}
	attach := func(own Ownership) *Controller {
		t.Helper()
		ctl, err := Attach(ctx, l.c, target, own)
		if err != nil {
			t.Fatal(err)
		}
		return ctl
	}
	// holds reads the router back through a new controller's view.
	holds := func(own Ownership, routes ...Route) {
		t.Helper()
		got := attach(own)
		neighbors, sets := map[Neighbor]bool{}, map[string]bool{}
		for _, r := range routes {
			want, err := got.dest(r)
			if err != nil {
				t.Fatal(err)
			}
			id := got.applied[key{1, r.Prefix}]
			if want.s == nil {
				if got.ids[id] != want.n {
					t.Fatalf("%s names %v, want %v", r.Prefix, got.ids[id], want.n)
				}
			} else if g := got.groups[id]; g == nil || g.s.key != want.s.key {
				t.Fatalf("%s names %v, want %v", r.Prefix, g, want.s.members)
			} else {
				sets[want.s.key] = true
			}
			for _, n := range want.neighbors(nil) {
				neighbors[n] = true
			}
		}
		if len(got.applied) != len(routes) || len(got.ids) != len(neighbors) || len(got.groups) != len(sets) {
			t.Fatalf("%d routes, %d bindings, %d groups; want %d, %d, %d", len(got.applied), len(got.ids), len(got.groups),
				len(routes), len(neighbors), len(sets))
		}
	}
	replace := func(ctl *Controller, routes ...Route) Result {
		t.Helper()
		res, err := ctl.Replace(ctx, routes)
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	over := func(p string, ns ...Neighbor) Route {
		r := Route{Domain: 1, Prefix: netip.MustParsePrefix(p)}
		for _, n := range ns {
			r.Paths = append(r.Paths, Path{n, 1})
		}
		return r
	}
	own := Ownership{FirstID: 10, LastID: 40, Domains: []uint32{1}, FirstGroup: 1, LastGroup: 4}
	const x, y = "10.0.0.0/16", "10.1.0.0/16"
	ctl := attach(own)
	replace(ctl, over(x, gw(1), gw(2), gw(3)), over(y, gw(3), gw(4)))
	for i := range 20 { // both sets leave one neighbor for a new one, at a full resolver
		want := []Route{over(x, gw(1), gw(2), gw(5+i)), over(y, gw(4), gw(5+i))}
		if res := replace(ctl, want...); res.Transactions != 1 || res.Bound != 1 || res.Unbound != 1 || res.GroupsWritten != 2 || res.GroupsErased != 2 {
			t.Fatalf("%d: %+v", i, res)
		}
		holds(own, want...)
	}
	want := []Route{over(y, gw(4), gw(24)), over(x, gw(24), gw(2), gw(1))}
	if res := replace(attach(own), want...); res.Transactions != 0 {
		t.Fatalf("a restart wrote %+v", res)
	}
	replace(ctl)
	holds(own)

	one := Ownership{FirstID: 10, LastID: 40, Domains: []uint32{1}, FirstGroup: 4, LastGroup: 4}
	ctl = attach(one)
	replace(ctl, over(x, gw(1), gw(2)))
	for i := range 10 {
		want := over(x, gw(2+i), gw(3+i))
		if res := replace(ctl, want); res.Transactions != 2 {
			t.Fatalf("%+v", res)
		}
		holds(one, want)
	}
	replace(ctl)

	ctl = attach(own)
	r := rand.New(rand.NewPCG(1, 9))
	desired := map[string]Route{}
	shorts := 0
	for step := range 300 {
		var changes []Change
		for range 1 + r.IntN(4) {
			p := fmt.Sprintf("10.%d.0.0/16", r.IntN(8))
			var ns []Neighbor
			for range r.IntN(4) {
				ns = append(ns, gw(r.IntN(5)))
			}
			if len(ns) == 0 {
				delete(desired, p)
				changes = append(changes, Change{Route: v4(1, p, gw(1)), Withdraw: true})
				continue
			}
			desired[p] = over(p, ns...)
			changes = append(changes, Change{Route: desired[p]})
		}
		_, err := ctl.Update(ctx, changes...)
		if short := (*ShortageError)(nil); errors.As(err, &short) {
			shorts++
			continue
		} else if err != nil {
			t.Fatalf("step %d: %v", step, err)
		}
		holds(own, slices.Collect(maps.Values(desired))...)
	}
	if t.Logf("%d of 300 changes did not fit", shorts); shorts > 220 {
		t.Fatal("too few changes were read back")
	}
	replace(ctl)
	holds(own)
}
