// SPDX-License-Identifier: BSD-3-Clause

//go:build live

package routebridge

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"math/rand/v2"
	"net/netip"
	"os"
	"os/exec"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protodesc"
	pr "google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/dynamicpb"
	"google.golang.org/protobuf/types/known/anypb"

	"github.com/krsna1729/bess/sdk/go/bess"
	pb "github.com/krsna1729/bess/sdk/go/controlv2"
	"github.com/krsna1729/bess/sdk/go/router"
)

// twoLinks makes dummies m1 and m2: 192.0.21.1 and 2001:db8:21::1, and .22.
func twoLinks(t *testing.T) {
	t.Helper()
	for i := 1; i <= 2; i++ {
		d := fmt.Sprintf("m%d", i)
		ip(t, "link", "add", d, "type", "dummy")
		t.Cleanup(func() { _ = exec.Command("ip", "link", "del", d).Run() })
		// Both families keep their addresses, and so their routes' gateways,
		// while the link is down.
		if err := os.WriteFile("/proc/sys/net/ipv6/conf/"+d+"/keep_addr_on_down", []byte("1"), 0o600); err != nil {
			t.Fatal(err)
		}
		ip(t, "link", "set", d, "up")
		ip(t, "addr", "add", fmt.Sprintf("192.0.2%d.1/24", i), "dev", d)
		ip(t, "addr", "add", fmt.Sprintf("2001:db8:2%d::1/64", i), "dev", d, "nodad")
	}
}

// liveGroups is a Router with two interfaces, room for 12 neighbors and 8 groups, added to the
// daemon's graph.
type liveGroups struct {
	t     *testing.T
	name  string
	c     *bess.Client
	sent  atomic.Int64 // transactions sent on c, applied or not
	types func(string) *dynamicpb.Message
}

func newLiveGroups(t *testing.T, name string) *liveGroups {
	t.Helper()
	addr := os.Getenv("BESS_ROUTER_LIVE")
	if addr == "" || os.Getenv("ROUTEBRIDGE_NETNS") != "1" {
		t.Skip("needs a disposable network namespace (ROUTEBRIDGE_NETNS=1) and an idle bessd (BESS_ROUTER_LIVE)")
	}
	l := &liveGroups{t: t, name: name}
	c, err := bess.Dial(addr, grpc.WithChainUnaryInterceptor(func(ctx context.Context, method string, req, reply any, cc *grpc.ClientConn, invoke grpc.UnaryInvoker, opts ...grpc.CallOption) error {
		if method == pb.Control_ApplyTransaction_FullMethodName {
			l.sent.Add(1)
		}
		return invoke(ctx, method, req, reply, cc, opts...)
	}))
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
	l.c, l.types = c, func(name string) *dynamicpb.Message {
		d, err := files.FindDescriptorByName(pr.FullName(name))
		if err != nil {
			t.Fatal(err)
		}
		return dynamicpb.NewMessage(d.(pr.MessageDescriptor))
	}
	arg := l.types("bess.pb.RouterArg")
	if err := protojson.Unmarshal([]byte(`{"mode":"ROUTE_MODE_DESTINATION","max_next_hops":"64","max_domains":"2","max_groups":"8","max_neighbors":"12",
		"max_ipv4_routes":"16","max_ipv6_routes":"16","interfaces":[
		{"egress_gate":0,"mac_addr":"02:00:00:00:21:01","addresses":["192.0.21.1/24","2001:db8:21::1/64"]},
		{"egress_gate":1,"mac_addr":"02:00:00:00:22:01","addresses":["192.0.22.1/24","2001:db8:22::1/64"]}]}`), arg); err != nil {
		t.Fatal(err)
	}
	snap, err := c.Pipeline(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	b := bess.NewPipeline(nil)
	if len(snap.Pipeline.GetModules()) != 0 {
		base := proto.Clone(snap.Pipeline).(*pb.Pipeline)
		base.Resources = nil
		b = bess.NewPipeline(base)
	}
	p, err := b.Module(name, "Router", arg).Module(name+"_out", "Sink", nil).
		Connect(name, 0, name+"_out", 0).Connect(name, 1, name+"_out", 0).Build()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.ApplyPipeline(t.Context(), p); err != nil {
		t.Fatal(err)
	}
	return l
}

func (l *liveGroups) attach() (*Bridge, *router.Controller) {
	l.t.Helper()
	return l.attachOwning(router.Ownership{FirstID: 10, LastID: 60, Domains: []uint32{1}, FirstGroup: 2, LastGroup: 7})
}

func (l *liveGroups) attachOwning(own router.Ownership) (*Bridge, *router.Controller) {
	l.t.Helper()
	target, err := router.Discover(l.t.Context(), l.c, l.name, nil)
	if err != nil {
		l.t.Fatal(err)
	}
	ctl, err := router.Attach(l.t.Context(), l.c, target, own)
	if err != nil {
		l.t.Fatal(err)
	}
	b, err := New(ctl, Config{Table: 254, Domain: 1, Interfaces: map[string]uint32{"m1": 1, "m2": 2}})
	if err != nil {
		l.t.Fatal(err)
	}
	return b, ctl
}

// fields decodes a into its set fields.
func (l *liveGroups) fields(a *anypb.Any) map[string]any {
	l.t.Helper()
	m := l.types(string(a.MessageName()))
	if err := a.UnmarshalTo(m); err != nil {
		l.t.Fatal(err)
	}
	raw, err := protojson.MarshalOptions{UseProtoNames: true}.Marshal(m)
	if err != nil {
		l.t.Fatal(err)
	}
	out := map[string]any{}
	if err := json.Unmarshal(raw, &out); err != nil {
		l.t.Fatal(err)
	}
	return out
}

// routes reads the router: prefix -> its gateways in selection order, then the
// ids of groups and of bindings that nothing names.
func (l *liveGroups) routes() (map[string]string, []string) {
	l.t.Helper()
	snap, err := l.c.Pipeline(l.t.Context(), bess.WithResources(l.name+"/routes", l.name+"/neighbors", l.name+"/groups"))
	if err != nil {
		l.t.Fatal(err)
	}
	tables := map[string][]*pb.ResourceEntry{}
	for _, r := range snap.Pipeline.GetResources() {
		tables[r.GetName()] = r.GetEntries()
	}
	bound, groups, orphans := map[any]string{}, map[any][]any{}, map[string]bool{}
	for _, e := range tables[l.name+"/neighbors"] {
		v := l.fields(e.GetValue())
		a, ok := v["ipv4"]
		if !ok {
			a = v["ipv6"]
		}
		id := l.fields(e.GetKey())["id"]
		bound[id] = a.(string)
		orphans[fmt.Sprint("hop ", id)] = true
	}
	for _, e := range tables[l.name+"/groups"] {
		id := l.fields(e.GetKey())["id"]
		groups[id] = l.fields(e.GetValue())["member_ids"].([]any)
		orphans[fmt.Sprint("group ", id)] = true
		for _, m := range groups[id] {
			delete(orphans, fmt.Sprint("hop ", m))
		}
	}
	out := map[string]string{}
	for _, e := range tables[l.name+"/routes"] {
		k, v := l.fields(e.GetKey()), l.fields(e.GetValue())
		a, ok := k["ipv4"]
		if !ok {
			a = k["ipv6"]
		}
		members := []any{v["next_hop_id"]}
		if g, ok := v["group_id"]; ok {
			members = groups[g]
			delete(orphans, fmt.Sprint("group ", g))
		} else {
			delete(orphans, fmt.Sprint("hop ", v["next_hop_id"]))
		}
		var via []string
		for _, m := range members {
			via = append(via, bound[m])
		}
		out[fmt.Sprintf("%v/%v", a, k["prefix_length"])] = strings.Join(via, " ")
	}
	return out, slices.Collect(maps.Keys(orphans))
}

func (l *liveGroups) eventually(what string, b *Bridge, want map[string]string) {
	l.t.Helper()
	var got map[string]string
	var orphans []string
	for deadline := time.Now().Add(6 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		if got, orphans = l.routes(); maps.Equal(got, want) && len(orphans) == 0 {
			return
		}
	}
	l.t.Fatalf("%s: the router holds %v with orphans %v, want %v; bridge %+v", what, got, orphans, want, b.Status())
}

// Multipath routes of both families follow Linux: added, a member removed and
// added, a nexthop object group, a link down and up, and a restart.
func TestLiveMultipathFollowsTheKernel(t *testing.T) {
	l := newLiveGroups(t, "mp")
	twoLinks(t)
	const p4, p6 = "198.18.0.0/24", "2001:db8:55::/48"
	const a4, b4, c4 = "192.0.21.5", "192.0.22.5", "192.0.22.6"
	const a6, b6, c6 = "2001:db8:21::5", "2001:db8:22::5", "2001:db8:22::6"
	hop := func(gw, dev string, more ...string) []string {
		return append([]string{"nexthop", "via", gw, "dev", dev}, more...)
	}
	route := func(do string, p string, hops ...[]string) {
		t.Helper()
		ip(t, append([]string{"route", do, p}, slices.Concat(hops...)...)...)
	}
	b, _ := l.attach()
	start := func(b *Bridge) (stop func()) {
		run, cancel := context.WithCancel(t.Context())
		done := make(chan error, 1)
		go func() { done <- b.Run(run) }()
		return func() {
			cancel()
			if err := <-done; err != nil {
				t.Error("Run:", err)
			}
		}
	}
	route("add", p4, hop(b4, "m2"), hop(a4, "m1"))
	stop := start(b)
	defer func() { stop() }()
	route("add", p6, hop(b6, "m2"), hop(a6, "m1"))
	l.eventually("two paths, one dumped and one announced", b, map[string]string{p4: a4 + " " + b4, p6: a6 + " " + b6})
	route("replace", p4, hop(a4, "m1", "weight", "1"), hop(b4, "m2", "weight", "3"))
	route("replace", p6, hop(a6, "m1", "weight", "2"), hop(b6, "m2", "weight", "6"))
	l.eventually("weights", b, map[string]string{p4: strings.Join([]string{a4, b4, b4, b4}, " "), p6: strings.Join([]string{a6, b6, b6, b6}, " ")})
	for range 2 {
		route("replace", p4, hop(a4, "m1"), hop(b4, "m2"))
		route("replace", p6, hop(a6, "m1"), hop(b6, "m2"))
		route("replace", p4, hop(a4, "m1"), hop(b4, "m2"), hop(c4, "m2"))
		ip(t, "-6", "route", "append", p6, "via", c6, "dev", "m2")
		l.eventually("a member added", b, map[string]string{p4: strings.Join([]string{a4, b4, c4}, " "), p6: strings.Join([]string{a6, b6, c6}, " ")})
		route("replace", p4, hop(b4, "m2"), hop(c4, "m2"))
		ip(t, "-6", "route", "del", p6, "via", a6, "dev", "m1")
		l.eventually("a member removed", b, map[string]string{p4: b4 + " " + c4, p6: b6 + " " + c6})
		route("replace", p4, hop(c4, "m2"), hop(a4, "m1"), hop(b4, "m2"))
		ip(t, "-6", "route", "append", p6, "via", a6, "dev", "m1")
		l.eventually("a member returned, listed last", b, map[string]string{p4: strings.Join([]string{a4, b4, c4}, " "), p6: strings.Join([]string{a6, b6, c6}, " ")})
		ip(t, "route", "replace", p4, "via", a4, "dev", "m1")
		ip(t, "-6", "route", "del", p6, "via", c6, "dev", "m2")
		ip(t, "-6", "route", "del", p6, "via", b6, "dev", "m2")
		l.eventually("one path left", b, map[string]string{p4: a4, p6: a6})
	}
	// Linux marks the next hops of a downed link dead without a route message.
	route("replace", p4, hop(a4, "m1"), hop(b4, "m2"), hop(c4, "m2"))
	route("replace", p6, hop(a6, "m1"), hop(b6, "m2"), hop(c6, "m2"))
	all := map[string]string{p4: strings.Join([]string{a4, b4, c4}, " "), p6: strings.Join([]string{a6, b6, c6}, " ")}
	l.eventually("three paths", b, all)
	for range 2 {
		ip(t, "link", "set", "m2", "down")
		l.eventually("a link down", b, map[string]string{p4: a4, p6: a6})
		ip(t, "link", "set", "m2", "up")
		l.eventually("the link up again", b, all)
	}
	// An appended route of the same metric is an alternative, not a path.
	ip(t, "route", "append", p4, "via", c4, "dev", "m2")
	l.eventually("an appended alternative", b, map[string]string{p6: all[p6]})
	ip(t, "route", "del", p4, "via", c4, "dev", "m2")
	l.eventually("the alternative deleted", b, all)
	// A restarted bridge adopts the groups: the ids stay.
	stop()
	raw := func() string {
		snap, err := l.c.Pipeline(t.Context(), bess.WithResources(l.name+"/routes", l.name+"/groups", l.name+"/neighbors"))
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, r := range snap.Pipeline.GetResources() {
			for _, e := range r.GetEntries() {
				out = append(out, fmt.Sprint(r.GetName(), l.fields(e.GetKey()), l.fields(e.GetValue())))
			}
		}
		slices.Sort(out)
		return strings.Join(out, "\n")
	}
	before := raw()
	b, _ = l.attach()
	stop = start(b)
	select {
	case <-b.Ready():
	case <-time.After(5 * time.Second):
		t.Fatal("not ready")
	}
	if after := raw(); after != before {
		t.Fatalf("a restart changed the router:\n%s\n--\n%s", before, after)
	}
	// Nexthop objects, as FRR writes them.
	ip(t, "route", "del", p4)
	ip(t, "-6", "route", "del", p6)
	for _, n := range [][3]string{{"1", a4, "m1"}, {"2", b4, "m2"}, {"3", c4, "m2"}, {"4", a6, "m1"}, {"5", b6, "m2"}, {"6", c6, "m2"}} {
		ip(t, "nexthop", "add", "id", n[0], "via", n[1], "dev", n[2])
	}
	t.Cleanup(func() { _ = exec.Command("ip", "nexthop", "flush").Run() })
	ip(t, "nexthop", "add", "id", "10", "group", "1,2/2,1")
	ip(t, "nexthop", "add", "id", "11", "group", "4/5")
	ip(t, "route", "add", p4, "nhid", "10")
	ip(t, "-6", "route", "add", p6, "nhid", "11")
	l.eventually("nexthop groups", b, map[string]string{p4: strings.Join([]string{a4, a4, b4}, " "), p6: a6 + " " + b6})
	ip(t, "nexthop", "replace", "id", "10", "group", "1/2/3")
	ip(t, "nexthop", "replace", "id", "11", "group", "5/6")
	l.eventually("changed groups", b, map[string]string{p4: all[p4], p6: b6 + " " + c6})
	ip(t, "nexthop", "del", "id", "2")
	ip(t, "nexthop", "del", "id", "5")
	l.eventually("a deleted member", b, map[string]string{p4: a4 + " " + c4, p6: c6})
	for range 2 {
		ip(t, "link", "set", "m1", "down") // flushes the objects on it
		l.eventually("a downed link's nexthops", b, map[string]string{p4: c4, p6: c6})
		ip(t, "link", "set", "m1", "up")
		ip(t, "nexthop", "add", "id", "1", "via", a4, "dev", "m1")
		ip(t, "nexthop", "replace", "id", "10", "group", "1/3")
		l.eventually("the group whole again", b, map[string]string{p4: a4 + " " + c4, p6: c6})
	}
	ip(t, "nexthop", "flush")
	l.eventually("everything flushed", b, map[string]string{})
	if err := b.Status().LastError; err != "" {
		t.Fatal(err)
	}
}

// What the mirror folds is what a fresh dump holds, after every one of 1500
// random route changes: add, append, prepend, replace and delete, single and
// multipath, two metrics, both families. An IPv4 multipath change asks for a
// dump only where a single gateway's does.
func TestLiveFoldingFollowsLinux(t *testing.T) {
	if os.Getenv("ROUTEBRIDGE_NETNS") != "1" {
		t.Skip("needs a disposable network namespace (ROUTEBRIDGE_NETNS=1)")
	}
	twoLinks(t)
	b := &Bridge{cfg: Config{Table: 254, Domain: 1, Interfaces: map[string]uint32{"m1": 1, "m2": 2}}, ecmp: true,
		check: func(router.Route) error { return nil }}
	dump := func() (*table, *socket) {
		t.Helper()
		for range 100 {
			s, err := openSocket()
			if err != nil {
				t.Fatal(err)
			}
			rib, links, err := b.snapshot(t.Context(), s)
			if err == nil {
				b.links = links
				return rib, s
			}
			_ = s.close()
			time.Sleep(5 * time.Millisecond)
		}
		t.Fatal("no dump completed")
		return nil, nil
	}
	var s *socket
	b.rib, s = dump()
	defer func() { _ = s.close() }()
	r := rand.New(rand.NewPCG(3, 5))
	gw := func(v6 bool) []string {
		link := 1 + r.IntN(2)
		a := fmt.Sprintf("192.0.2%d.%d", link, 5+r.IntN(2))
		if v6 {
			a = fmt.Sprintf("2001:db8:2%d::%d", link, 5+r.IntN(2))
		}
		return []string{"via", a, "dev", fmt.Sprintf("m%d", link)}
	}
	folded, dumped, applied, replaced := [2]int{}, [2]int{}, 0, 0
	for step := range 1500 {
		v6 := r.IntN(2) == 0
		p, family, f := fmt.Sprintf("198.51.%d.0/24", 100+r.IntN(3)), "-4", 0
		if v6 {
			p, family, f = fmt.Sprintf("2001:db8:%d::/48", 65+r.IntN(3)), "-6", 1
		}
		do := []string{"add", "append", "prepend", "replace", "replace", "replace", "replace", "replace", "replace", "del", "del", "del", "del"}[r.IntN(13)]
		args := []string{family, "route", do, p, "metric", fmt.Sprint(10 + r.IntN(2))}
		if n := r.IntN(4); n == 0 && do == "del" {
			// whatever Linux finds first
		} else if n < 2 {
			args = append(args, gw(v6)...)
		} else {
			for range n {
				args = append(append(append(args, "nexthop"), gw(v6)...), "weight", fmt.Sprint(1+r.IntN(3)))
			}
		}
		if exec.Command("ip", args...).Run() == nil {
			applied++
		}
		ambiguous := false
		for {
			data, err := s.read()
			if err != nil {
				t.Fatal(err)
			}
			if data == nil {
				break
			}
			evs, linked, _, err := parse(data, 0)
			if err != nil || linked {
				t.Fatal(err, linked)
			}
			for _, ev := range evs {
				rs := b.rib.routes[ev.route.Prefix]
				others := 0
				for id := range rs {
					if id.priority == ev.route.Priority {
						others++
					}
				}
				if _, amb := b.fold(b.rib, ev); amb {
					ambiguous = true
					// A single gateway's rules: a replace among aliases, or an
					// unknown deletion.
					if !v6 && !(ev.replace && others > 1) && !ev.delete {
						t.Fatalf("step %d: %v: IPv4 asked for a dump: %+v beside %d", step, args, ev, others)
					}
				} else if !v6 && ev.replace && ev.route.Multipath {
					replaced++
				}
			}
		}
		fresh, s2 := dump()
		if ambiguous {
			dumped[f]++
			_ = s.close()
			b.rib, s = fresh, s2
			continue
		}
		folded[f]++
		_ = s2.close()
		held := b.rib
		for p := range maps.Keys(fresh.routes) {
			b.rib = held
			got, ok := b.best(p)
			b.rib = fresh
			want, wok := b.best(p)
			key := func(a, b router.Path) int { return a.Neighbor.Address.Compare(b.Neighbor.Address) }
			slices.SortStableFunc(got.paths, key)
			slices.SortStableFunc(want.paths, key)
			if ok != wok || !got.equal(want) {
				t.Fatalf("step %d %v: %s folded to %v %v, Linux has %v %v", step, args, p, got, ok, want, wok)
			}
		}
		b.rib = held
		if v4 := func(t *table) map[netip.Prefix]map[identity]linuxRoute {
			out := maps.Clone(t.routes)
			maps.DeleteFunc(out, func(p netip.Prefix, _ map[identity]linuxRoute) bool { return p.Addr().Is6() })
			return out
		}; !reflect.DeepEqual(v4(held), v4(fresh)) || len(held.routes) != len(fresh.routes) {
			t.Fatalf("step %d %v: the mirror holds\n%+v\nLinux\n%+v", step, args, v4(held), v4(fresh))
		}
	}
	t.Logf("%d changes applied; IPv4: %d steps folded, %d dumped again; IPv6: %d and %d; %d IPv4 multipath replacements folded", applied, folded[0], dumped[0], folded[1], dumped[1], replaced)
	if replaced < 20 {
		t.Fatal("too few IPv4 multipath replacements to tell")
	}
}

// Linux announces a link before it marks the next hops on it, dead or alive,
// and sends no message for those. A dump asked for as soon as the
// announcement is read still sees them marked: 60 downs and ups, each dumped
// at once and again 30 ms later.
func TestLiveADumpAfterALinkChangeIsCurrent(t *testing.T) {
	if os.Getenv("ROUTEBRIDGE_NETNS") != "1" {
		t.Skip("needs a disposable network namespace (ROUTEBRIDGE_NETNS=1)")
	}
	twoLinks(t)
	const p4, p6 = "198.18.0.0/24", "2001:db8:55::/48"
	ip(t, "route", "add", p4, "nexthop", "via", "192.0.21.5", "dev", "m1", "nexthop", "via", "192.0.22.5", "dev", "m2")
	ip(t, "route", "add", p6, "nexthop", "via", "2001:db8:21::5", "dev", "m1", "nexthop", "via", "2001:db8:22::5", "dev", "m2")
	b := &Bridge{cfg: Config{Table: 254, Domain: 1, Interfaces: map[string]uint32{"m1": 1, "m2": 2}}, ecmp: true,
		check: func(router.Route) error { return nil }}
	live := func() (out [2]int) {
		t.Helper()
		for range 100 {
			s, err := openSocket()
			if err != nil {
				t.Fatal(err)
			}
			rib, _, err := b.snapshot(t.Context(), s)
			_ = s.close()
			if err != nil {
				continue // the change went on during the dump
			}
			for i, p := range []string{p4, p6} {
				for _, r := range rib.routes[netip.MustParsePrefix(p)] {
					out[i] += len(r.Hops)
				}
			}
			return out
		}
		t.Fatal("no dump completed")
		return out
	}
	for i := range 60 {
		s, err := openSocket()
		if err != nil {
			t.Fatal(err)
		}
		state, want := "down", [2]int{1, 1}
		if i%2 == 1 {
			state, want = "up", [2]int{2, 2}
		}
		cmd := exec.Command("ip", "link", "set", "m2", state)
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		for linked := false; !linked; {
			data, err := s.read()
			if err != nil {
				t.Fatal(err)
			}
			if data == nil {
				if err := s.wait(100); err != nil {
					t.Fatal(err)
				}
				continue
			}
			if _, linked, _, err = parse(data, 0); err != nil {
				t.Fatal(err)
			}
		}
		_ = s.close()
		at := live()
		if err := cmd.Wait(); err != nil {
			t.Fatal(err)
		}
		time.Sleep(30 * time.Millisecond)
		if after := live(); at != want || after != want {
			t.Fatalf("change %d (%s): %v live next hops at once, %v later, want %v", i, state, at, after, want)
		}
	}
}
