// SPDX-License-Identifier: BSD-3-Clause

package router

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"math/rand/v2"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/krsna1729/bess/sdk/go/bess"
)

// spread is a route over neighbors of equal weight.
func spread(prefix string, over ...Neighbor) Route {
	r := Route{Domain: 1, Prefix: netip.MustParsePrefix(prefix)}
	for _, n := range over {
		r.Paths = append(r.Paths, Path{n, 1})
	}
	return r
}

func owning(ids, groups uint32) Ownership {
	return Ownership{FirstID: 1, LastID: ids, Domains: []uint32{1}, FirstGroup: 1, LastGroup: groups}
}

func grouped(t *testing.T, neighbors uint32, own Ownership) (*fakeRouter, *bess.Client, *Controller) {
	t.Helper()
	f, c := newGroupFake(t, 512, neighbors, 64, 4096, 64)
	return f, c, attach(t, f, c, own)
}

// shares is how the fake router spreads prefix: the weight of each neighbor.
func (f *fakeRouter) shares(prefix string) map[Neighbor]int {
	f.mu.Lock()
	defer f.mu.Unlock()
	k := key{1, netip.MustParsePrefix(prefix)}
	id, ok := f.routes[k]
	if !ok {
		return nil
	}
	out, members := map[Neighbor]int{}, []uint32{id}
	if f.groups[k] {
		members = f.sets[id]
	}
	for _, m := range members {
		out[f.bound[m]]++
	}
	return out
}

// weights is r's canonical content.
func weights(r Route) map[Neighbor]int {
	if len(r.Paths) == 0 {
		return map[Neighbor]int{r.Via: 1}
	}
	s, err := newSet(r.Paths)
	if err != nil {
		panic(err)
	}
	out := map[Neighbor]int{}
	for _, p := range s.members {
		out[p.Neighbor] = int(p.Weight)
	}
	return out
}

// clean fails unless the router holds exactly routes, with no group and no
// binding they do not name, one group per content, and no group written over.
func (f *fakeRouter) clean(t *testing.T, routes ...Route) {
	t.Helper()
	neighbors, sets := map[Neighbor]bool{}, map[string]bool{}
	for _, r := range routes {
		if got := f.shares(r.Prefix.String()); !maps.Equal(got, weights(r)) {
			t.Fatalf("%s goes to %v, want %v", r.Prefix, got, weights(r))
		}
		for n := range weights(r) {
			neighbors[n] = true
		}
		if len(weights(r)) > 1 {
			s, err := newSet(r.Paths)
			if err != nil {
				t.Fatal(err)
			}
			sets[s.key] = true
		}
	}
	if len(f.routes) != len(routes) || len(f.bound) != len(neighbors) || len(f.sets) != len(sets) || f.rewrites != 0 {
		t.Fatalf("%d routes (want %d), %d bindings (want %d), %d groups (want %d), %d rewritten",
			len(f.routes), len(routes), len(f.bound), len(neighbors), len(f.sets), len(sets), f.rewrites)
	}
}

func replace(t *testing.T, ctl *Controller, routes ...Route) Result {
	t.Helper()
	res, err := ctl.Replace(t.Context(), routes)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

// Order, repetition and a common divisor do not make another group, one
// distinct neighbor needs none, and domains share.
func TestASetIsItsContent(t *testing.T) {
	own := owning(100, 8)
	own.Domains = []uint32{0, 1}
	f, _, ctl := grouped(t, 16, own)
	a, b := gw(1), gw(2)
	other := Route{Domain: 0, Prefix: netip.MustParsePrefix("10.0.0.0/8"), Paths: []Path{{b, 300}, {a, 200}, {a, 400}}}
	res := replace(t, ctl, other,
		Route{Domain: 1, Prefix: netip.MustParsePrefix("10.0.0.0/8"), Paths: []Path{{a, 2}, {b, 1}}},
		Route{Domain: 1, Prefix: netip.MustParsePrefix("10.1.0.0/16"), Paths: []Path{{b, 1}, {a, 1}, {a, 1}}},
		Route{Domain: 1, Prefix: netip.MustParsePrefix("10.2.0.0/16"), Paths: []Path{{a, 3}, {a, 4}}},
		spread("10.3.0.0/16", a, b))
	if res.GroupsWritten != 2 || res.Bound != 2 || res.Upserted != 5 || res.Transactions != 1 {
		t.Fatalf("%+v", res)
	}
	want := map[Neighbor]int{a: 2, b: 1}
	for p, w := range map[string]map[Neighbor]int{"10.0.0.0/8": want, "10.1.0.0/16": want, "10.2.0.0/16": {a: 1}, "10.3.0.0/16": {a: 1, b: 1}} {
		if got := f.shares(p); !maps.Equal(got, w) {
			t.Fatalf("%s goes to %v, want %v", p, got, w)
		}
	}
	// The same content another way changes nothing.
	before, _ := f.counts()
	other.Paths = []Path{{a, 2}, {b, 1}}
	if _, err := ctl.Update(t.Context(), Change{Route: other}); err != nil {
		t.Fatal(err)
	}
	if after, _ := f.counts(); after != before {
		t.Fatal("the same set was written again")
	}
	if replace(t, ctl); len(f.sets)+len(f.bound)+len(f.routes)+len(ctl.sets)+len(ctl.hops) != 0 || f.refused != 0 {
		t.Fatalf("left %v %v %v", f.sets, f.bound, f.routes)
	}
}

// The Router picks a flow's member by position, so a group lists its members
// by interface, then address, a weight as a run, whatever order they came in:
// a flow returns to its first member when a withdrawn path comes back last.
func TestMembersAreListedInAFixedOrder(t *testing.T) {
	f, c := newGroupFake(t, 512, 16, 64, 16, 8)
	target, err := Discover(t.Context(), c, "rt", nil)
	if err != nil {
		t.Fatal(err)
	}
	target.Interfaces[2] = target.Interfaces[1]
	f.ifaces[2] = f.ifaces[1]
	ctl, err := Attach(t.Context(), c, target, owning(100, 8))
	if err != nil {
		t.Fatal(err)
	}
	a, b, d := gw(9), gw(100), Neighbor{2, gw(1).Address}
	const p = "10.0.0.0/8"
	order := func() (out []Neighbor) {
		for _, m := range f.sets[f.routes[key{1, netip.MustParsePrefix(p)}]] {
			out = append(out, f.bound[m])
		}
		return out
	}
	r := spread(p, d, b, a, b) // bound in another order than listed
	replace(t, ctl, v4(1, "10.1.0.0/16", d))
	replace(t, ctl, r)
	first := []Neighbor{a, b, b, d}
	if got := order(); !slices.Equal(got, first) {
		t.Fatalf("listed %v, want %v", got, first)
	}
	replace(t, ctl, spread(p, d, b))
	if got := order(); !slices.Equal(got, []Neighbor{b, d}) {
		t.Fatalf("listed %v", got)
	}
	if replace(t, ctl, spread(p, b, d, b, a)); !slices.Equal(order(), first) {
		t.Fatalf("the path returned as %v, want %v", order(), first)
	}
}

func TestCheckRefusesPaths(t *testing.T) {
	f, c, ctl := grouped(t, 128, owning(100, 8))
	r := func(paths ...Path) Route {
		return Route{Domain: 1, Prefix: netip.MustParsePrefix("10.0.0.0/8"), Paths: paths}
	}
	var many, more []Path
	for i := range 65 {
		if i < 64 {
			many = append(many, Path{gw(i), 7})
		}
		more = append(more, Path{gw(i), 1})
	}
	for name, ok := range map[string]Route{
		"64 neighbors": r(many...), "a common divisor": r(Path{gw(1), 1 << 31}, Path{gw(2), 1 << 30}),
		"repeats past 32 bits": r(Path{gw(1), 1<<32 - 1}, Path{gw(1), 1<<32 - 1}, Path{gw(2), 1<<32 - 1}), "63 to 1": r(Path{gw(1), 63}, Path{gw(2), 1}),
	} {
		if err := ctl.Check(ok); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	both := r(Path{gw(1), 1}, Path{gw(2), 1})
	both.Via = gw(1)
	for name, bad := range map[string]Route{
		"65 neighbors": r(more...), "64 to 1": r(Path{gw(1), 64}, Path{gw(2), 1}), "weight 0": r(Path{gw(1), 1}, Path{gw(2), 0}),
		"a neighbor and paths": both, "neither": r(),
		"a member of another family": r(Path{gw(1), 1}, Path{Neighbor{1, netip.MustParseAddr("2001:db8::2")}, 1}),
		"the interface's own":        r(Path{gw(1), 1}, Path{Neighbor{1, netip.MustParseAddr("192.0.2.1")}, 1}),
		"an unknown interface":       r(Path{gw(1), 1}, Path{Neighbor{7, gw(2).Address}, 1}),
	} {
		if ctl.Check(bad) == nil {
			t.Errorf("accepted %s", name)
		}
	}
	none := attach(t, f, c, Ownership{FirstID: 1, LastID: 9, Domains: []uint32{1}})
	if none.Check(r(Path{gw(1), 1}, Path{gw(2), 1})) == nil {
		t.Error("accepted a set without owned groups")
	}
	if err := none.Check(r(Path{gw(1), 1}, Path{gw(1), 2})); err != nil {
		t.Error("one neighbor needs no group:", err)
	}
}

func TestAttachChecksGroups(t *testing.T) {
	p := key{1, netip.MustParsePrefix("10.0.0.0/8")}
	for name, tc := range map[string]struct {
		first, last uint32
		seed        func(*fakeRouter)
		ok          bool
	}{
		"none owned, a graph's group": {0, 0, func(f *fakeRouter) { f.sets[3], f.routes[p], f.groups[p] = []uint32{1}, 3, true }, true},
		"none owned, no table":        {0, 0, func(f *fakeRouter) { f.sets = nil }, true},
		"owned, no table":             {1, 8, func(f *fakeRouter) { f.sets = nil }, false},
		"past max_groups":             {1, 65, func(*fakeRouter) {}, false},
		"no first":                    {0, 8, func(*fakeRouter) {}, false},
		"backwards":                   {8, 7, func(*fakeRouter) {}, false},
		"a graph's group outside the range": {1, 8, func(f *fakeRouter) {
			f.sets[9], f.routes[p], f.groups[p] = []uint32{1}, 9, true
		}, true},
		"an owned group over the graph's hop": {1, 8, func(f *fakeRouter) { f.sets[3] = []uint32{1} }, false},
		"a graph's group over an owned id": {1, 8, func(f *fakeRouter) {
			f.sets[9], f.bound[10] = []uint32{10}, gw(1)
		}, true},
		"an owned group named elsewhere": {1, 8, func(f *fakeRouter) {
			q := key{0, p.prefix}
			f.sets[3], f.bound[10], f.routes[q], f.groups[q] = []uint32{10}, gw(1), 3, true
		}, false},
		"a route to an unwritten owned group": {1, 8, func(f *fakeRouter) { f.routes[p], f.groups[p] = 3, true }, false},
	} {
		t.Run(name, func(t *testing.T) {
			f, c := newGroupFake(t, 512, 16, 64, 16, 8)
			f.static[1] = true
			tc.seed(f)
			target, err := Discover(t.Context(), c, "rt", nil)
			if err != nil {
				t.Fatal(err)
			}
			ctl, err := Attach(t.Context(), c, target, Ownership{FirstID: 10, LastID: 20, Domains: []uint32{1}, FirstGroup: tc.first, LastGroup: tc.last})
			if (err == nil) != tc.ok {
				t.Fatalf("attach: %v", err)
			}
			if err != nil {
				return
			}
			// What it does not own stays, and collides instead of moving.
			routes, sets := maps.Clone(f.routes), maps.Clone(f.sets)
			res := replace(t, ctl, v4(1, "10.0.0.0/8", gw(1)), v4(1, "10.1.0.0/16", gw(1)))
			if len(routes) != res.Collisions || len(f.routes) != len(routes)+2-res.Collisions || len(f.sets) != len(sets) {
				t.Fatalf("%+v: routes %v groups %v", res, f.routes, f.sets)
			}
		})
	}
	_, c := newGroupFake(t, 512, 16, 0, 16, 8)
	target, err := Discover(t.Context(), c, "rt", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Attach(t.Context(), c, target, owning(9, 1)); err == nil {
		t.Fatal("owned groups of a router with none")
	}
}

// A changed set is another group: written, moved to and the old one erased in
// one transaction, with the route never missing, even when the resolver holds
// only the old members. With no spare group id the route waits out the old
// one's release.
func TestAMembershipChangeMovesAtomically(t *testing.T) {
	const p = "10.0.0.0/8"
	for name, tc := range map[string]struct {
		neighbors, groups uint32
		txs, gaps         int
	}{
		"room": {8, 4, 1, 0}, "a full resolver": {3, 2, 1, 0}, "a full resolver and group range": {3, 1, 2, 1},
	} {
		t.Run(name, func(t *testing.T) {
			f, _, ctl := grouped(t, tc.neighbors, owning(100, tc.groups))
			f.watch = netip.MustParsePrefix(p)
			replace(t, ctl, spread(p, gw(1), gw(2), gw(3)))
			f.gaps = 0
			res := replace(t, ctl, spread(p, gw(1), gw(2), gw(4)))
			if res.Transactions != tc.txs || f.gaps != tc.gaps || res.Bound != 1 || res.Unbound != 1 || res.GroupsWritten != 1 || res.GroupsErased != 1 || f.refused != 0 {
				t.Fatalf("%+v, missing after %d transactions, %d refused", res, f.gaps, f.refused)
			}
			f.clean(t, spread(p, gw(1), gw(2), gw(4)))
		})
	}
	// Between a neighbor and a set, both ways, and to a subset.
	f, _, ctl := grouped(t, 3, owning(100, 2))
	f.watch = netip.MustParsePrefix(p)
	for i, r := range []Route{v4(1, p, gw(1)), spread(p, gw(1), gw(2)), spread(p, gw(1), gw(2), gw(3)), spread(p, gw(3), gw(2)), v4(1, p, gw(4))} {
		if i == 1 {
			f.gaps = 0
		}
		if res := replace(t, ctl, r); res.Transactions != 1 || f.gaps != 0 || f.refused != 0 {
			t.Fatalf("step %d: %+v, %d gaps, %d refused", i, res, f.gaps, f.refused)
		}
		f.clean(t, r)
	}
}

// A neighbor several groups and routes name is released with the last of
// them, and the groups that drop it together make the room for the new one.
func TestSharedNeighborsAreCounted(t *testing.T) {
	f, _, ctl := grouped(t, 3, owning(100, 8))
	a, b, c, d := gw(1), gw(2), gw(3), gw(4)
	replace(t, ctl, spread("10.0.0.0/16", a, c), spread("10.1.0.0/16", b, c), v4(1, "10.2.0.0/16", c))
	res := replace(t, ctl, spread("10.0.0.0/16", a, d), spread("10.1.0.0/16", b, d), v4(1, "10.2.0.0/16", d))
	if res.Transactions != 1 || res.Bound != 1 || res.Unbound != 1 || f.refused != 0 {
		t.Fatalf("%+v, %d refused", res, f.refused)
	}
	f.clean(t, spread("10.0.0.0/16", a, d), spread("10.1.0.0/16", b, d), v4(1, "10.2.0.0/16", d))
	// Each loses it in its own call: only the last releases it.
	for i, r := range []Route{spread("10.0.0.0/16", a, b), spread("10.1.0.0/16", a, b), v4(1, "10.2.0.0/16", a)} {
		res, err := ctl.Update(t.Context(), Change{Route: r})
		if err != nil || (res.Unbound == 1) != (i == 2) || f.refused != 0 {
			t.Fatalf("%d: %+v %v", i, res, err)
		}
	}
	f.clean(t, spread("10.0.0.0/16", a, b), spread("10.1.0.0/16", a, b), v4(1, "10.2.0.0/16", a))
}

// More routes than a transaction holds, and a shared neighbor to replace at a
// full resolver: some are withdrawn for it, and all end where they should.
func TestManyRoutesLeaveASharedNeighborAtAFullResolver(t *testing.T) {
	f, _, ctl := grouped(t, 3, owning(6, 3))
	routes := func(last Neighbor) (out []Route) {
		for i := range 600 {
			p := fmt.Sprintf("10.%d.%d.0/24", i/250, i%250)
			out = append(out, []Route{spread(p, gw(1), last), spread(p, gw(2), last), v4(1, p, last)}[i%3])
		}
		return out
	}
	for i := range 4 {
		want := routes(gw(3 + i))
		res := replace(t, ctl, want...)
		if f.refused != 0 || res.Transactions > 20 {
			t.Fatalf("%+v, %d refused", res, f.refused)
		}
		f.clean(t, want...)
	}
}

// With no group id left, every other change is written, the installed route
// keeps its old path, and the shortage is reported until it ends.
func TestAFullGroupRangeStallsNothingElse(t *testing.T) {
	f, _, ctl := grouped(t, 16, owning(100, 1))
	const p, q, r, s = "10.0.0.0/16", "10.1.0.0/16", "10.2.0.0/16", "10.3.0.0/16"
	replace(t, ctl, spread(p, gw(1), gw(2)), v4(1, q, gw(3)), v4(1, r, gw(3)))
	// q wants a second group; r leaves the same gateway for another.
	res, err := ctl.Replace(t.Context(), []Route{spread(p, gw(1), gw(2)), spread(q, gw(3), gw(4)), v4(1, r, gw(5)), v4(1, s, gw(6))})
	if err == nil || !strings.Contains(err.Error(), "owned groups 1..1 exhausted") || res.Upserted != 2 || f.refused != 0 {
		t.Fatalf("%+v %v", res, err)
	}
	for prefix, n := range map[string]Neighbor{q: gw(3), r: gw(5), s: gw(6)} {
		if got := f.shares(prefix); !maps.Equal(got, map[Neighbor]int{n: 1}) {
			t.Fatalf("%s goes to %v, want %v", prefix, got, n)
		}
	}
	// The set in the way changes by itself: it takes the id it releases.
	res, err = ctl.Update(t.Context(), Change{Route: spread(p, gw(1), gw(7))})
	if err == nil || res.GroupsWritten != 1 || !maps.Equal(f.shares(p), map[Neighbor]int{gw(1): 1, gw(7): 1}) {
		t.Fatalf("%+v %v: %v", res, err, f.shares(p))
	}
	if _, err = ctl.Update(t.Context(), Change{Route: v4(1, p, gw(1))}); err != nil {
		t.Fatal(err)
	}
	f.clean(t, v4(1, p, gw(1)), spread(q, gw(3), gw(4)), v4(1, r, gw(5)), v4(1, s, gw(6)))
}

// Neighbors bound for a group that cannot be written do not keep the resolver
// from the routes that can.
func TestIdleBindingsGiveWay(t *testing.T) {
	f, c := newGroupFake(t, 512, 4, 64, 16, 8)
	for i, n := range []Neighbor{gw(1), gw(2), gw(3), gw(4)} {
		f.bound[uint32(i+1)] = n // an earlier controller's, before its groups
	}
	ctl := attach(t, f, c, owning(100, 1))
	want := []Route{spread("10.0.0.0/16", gw(1), gw(2)), v4(1, "10.2.0.0/16", gw(5))}
	_, err := ctl.Replace(t.Context(), append(want, spread("10.1.0.0/16", gw(3), gw(4))))
	if err == nil || len(f.routes) != 2 || f.refused != 0 {
		t.Fatalf("%v: routes %v bound %v", err, f.routes, f.bound)
	}
	replace(t, ctl, want...)
	f.clean(t, want...)
}

// A restarted controller adopts its groups by content and writes only what
// differs; a group left by a crash before its routes moved is reused.
func TestRestartAdoptsGroups(t *testing.T) {
	own := owning(100, 8)
	f, c, ctl := grouped(t, 16, own)
	replace(t, ctl, spread("10.0.0.0/16", gw(1), gw(2)), spread("10.1.0.0/16", gw(2), gw(3)), v4(1, "10.2.0.0/16", gw(1)))
	again := attach(t, f, c, own)
	if s := again.Status(); s.Groups != 2 || s.Neighbors != 3 || s.Routes != 3 {
		t.Fatalf("%+v", s)
	}
	before, _ := f.counts()
	replace(t, again, spread("10.0.0.0/16", gw(2), gw(1)), spread("10.1.0.0/16", gw(3), gw(2)), v4(1, "10.2.0.0/16", gw(1)))
	if after, _ := f.counts(); after != before {
		t.Fatal("wrote what was there")
	}
	f.sets[7] = []uint32{f.sets[1][0], f.sets[1][0], f.sets[1][1], f.sets[1][1]} // {1,2} again, unreduced, unused
	again = attach(t, f, c, own)
	want := []Route{spread("10.1.0.0/16", gw(1), gw(2)), v4(1, "10.2.0.0/16", gw(3))}
	if res := replace(t, again, want...); res.GroupsWritten != 0 || res.GroupsErased != 2 || res.Bound != 0 {
		t.Fatalf("%+v", res)
	}
	f.clean(t, want...)
	// A graph apply takes the group away: a readback writes it again.
	delete(f.routes, key{1, want[0].Prefix})
	clear(f.groups)
	clear(f.sets)
	if res, err := again.Resync(t.Context()); err != nil || res.GroupsWritten != 1 || res.Bound != 0 || f.refused != 0 {
		t.Fatalf("%+v %v", res, err)
	}
	f.clean(t, want...)
}

// A send whose outcome stays unknown never frees an id it names, of a group or
// of a member, and its late arrival is repaired.
func TestAnUncertainGroupIsQuarantined(t *testing.T) {
	f, _, ctl := grouped(t, 16, owning(100, 8))
	const p = "10.0.0.0/16"
	want := spread(p, gw(1), gw(2))
	f.late = 1
	var uncertain *UncertainError
	if _, err := ctl.Update(t.Context(), Change{Route: want}); !errors.As(err, &uncertain) {
		t.Fatal(err)
	}
	if _, err := ctl.Update(t.Context()); err != nil {
		t.Fatal(err)
	}
	f.clean(t, want)
	if s := ctl.Status(); s.Quarantined != 3 || s.Groups != 1 {
		t.Fatalf("%+v", s)
	}
	for id := range f.sets {
		if ctl.quarantine[groupBit|ref(id)] {
			t.Fatal("reused a quarantined group id")
		}
	}
	f.release() // two bindings of each neighbor, two groups of one content
	if len(f.sets) != 2 || len(f.bound) != 4 {
		t.Fatalf("the late send did not apply: %v %v", f.sets, f.bound)
	}
	if _, err := ctl.Resync(t.Context()); err != nil {
		t.Fatal(err)
	}
	f.clean(t, want)
	// A lost answer the journal has: the withdrawal made meanwhile is planned.
	f.lose, f.fails = 1, 100
	if _, err := ctl.Update(t.Context(), Change{Route: spread(p, gw(3), gw(4))}); err == nil {
		t.Fatal("the outcome was known")
	}
	if _, err := ctl.Update(t.Context(), Change{Route: want, Withdraw: true}); err == nil {
		t.Fatal("the outcome was known")
	}
	f.fails = 0
	if _, err := ctl.Update(t.Context()); err != nil {
		t.Fatal(err)
	}
	f.clean(t)
	if len(ctl.sets)+len(ctl.hops) != 0 {
		t.Fatalf("left %v %v", ctl.sets, ctl.hops)
	}
}

// A route to a set waits until each of its gateways has answered, was found
// unreachable, or has been waited for long enough.
func TestARouteWaitsForEveryMember(t *testing.T) {
	const p, q = "10.0.0.0/16", "10.1.0.0/16"
	f, _, ctl := grouped(t, 16, owning(100, 8))
	ctl.HoldUnresolved(time.Hour)
	f.watch = netip.MustParsePrefix(p)
	old := v4(1, p, gw(1))
	replace(t, ctl, old)
	f.gaps = 0
	settle := func(waiting int, want Route) {
		t.Helper()
		res, err := ctl.Settle(t.Context())
		if err != nil || res.Waiting != waiting || !maps.Equal(f.shares(p), weights(want)) || f.gaps != 0 {
			t.Fatalf("%+v %v: %v, %d gaps", res, err, f.shares(p), f.gaps)
		}
	}
	next := spread(p, gw(2), gw(3), gw(4))
	res, err := ctl.Update(t.Context(), Change{Route: next}, Change{Route: v4(1, q, gw(1))})
	if err != nil || res.Waiting != 1 || res.Upserted != 1 {
		t.Fatalf("%+v %v", res, err)
	}
	f.answer(gw(2), 1)
	settle(1, old)
	f.answer(gw(3), 3)
	settle(1, old)
	if _, err = ctl.Resync(t.Context()); err != nil {
		t.Fatal(err)
	}
	settle(1, old)
	ctl.hops[gw(4)].until = time.Now()
	settle(0, next)
	f.clean(t, next, v4(1, q, gw(1)))

	// Gateways known already are not waited for: a subset, or other weights.
	next = Route{Domain: 1, Prefix: next.Prefix, Paths: []Path{{gw(2), 1}, {gw(4), 3}}}
	if res, err = ctl.Update(t.Context(), Change{Route: next}); err != nil || res.Waiting != 0 || res.Transactions != 1 {
		t.Fatalf("%+v %v", res, err)
	}
	// Withdrawn while it waits: everything it took is released.
	if res, err = ctl.Update(t.Context(), Change{Route: spread(p, gw(5), gw(6))}); err != nil || res.Waiting != 1 || len(f.sets) != 2 {
		t.Fatalf("%+v %v", res, err)
	}
	if res, err = ctl.Update(t.Context(), Change{Route: next, Withdraw: true}); err != nil || res.Waiting != 0 {
		t.Fatalf("%+v %v", res, err)
	}
	f.clean(t, v4(1, q, gw(1)))

	// No room for both groups: no wait.
	f, _, ctl = grouped(t, 16, owning(100, 1))
	ctl.HoldUnresolved(time.Hour)
	replace(t, ctl, spread(p, gw(1), gw(2)))
	if res := replace(t, ctl, spread(p, gw(3), gw(4))); res.Waiting != 0 {
		t.Fatalf("%+v", res)
	}
	f.clean(t, spread(p, gw(3), gw(4)))
}

// A new controller does not take for resolved the gateways only an unused
// group names, and does for those of a group routes use.
func TestAdoptedGroupsAreAsked(t *testing.T) {
	f, c := newGroupFake(t, 512, 16, 64, 16, 8)
	p := key{1, netip.MustParsePrefix("10.0.0.0/16")}
	f.bound = map[uint32]Neighbor{1: gw(1), 2: gw(2), 3: gw(3), 4: gw(4)}
	f.sets = map[uint32][]uint32{1: {1, 2}, 2: {3, 4}}
	f.routes[p], f.groups[p] = 1, true
	ctl := attach(t, f, c, owning(100, 8))
	ctl.HoldUnresolved(time.Hour)
	if res := replace(t, ctl, v4(1, p.prefix.String(), gw(1))); res.Waiting != 0 {
		t.Fatalf("%+v", res)
	}
	f.bound[3], f.bound[4], f.sets[2] = gw(3), gw(4), []uint32{3, 4}
	ctl = attach(t, f, c, owning(100, 8))
	ctl.HoldUnresolved(time.Hour)
	if res := replace(t, ctl, spread(p.prefix.String(), gw(3), gw(4))); res.Waiting != 1 {
		t.Fatalf("%+v", res)
	}
}

// What an update costs does not depend on what is installed: one route joins
// a new set, moves to a set in use and is withdrawn, beside 60 routes on 20
// groups and beside 3,000 on 1,000; so with every other route held.
func TestGroupCostFollowsWhatChanged(t *testing.T) {
	type cost struct{ txs, ops, planned, visited, examined int }
	var costs [][]cost
	for _, n := range []int{20, 1000} {
		f, c := newGroupFake(t, 8192, 4096, 2048, 8192, 16)
		ctl := attach(t, f, c, owning(4096, 2048))
		via := func(i int) Neighbor { return Neighbor{1, netip.AddrFrom4([4]byte{192, 0, 3 + byte(i>>8), byte(i)})} }
		var routes, moved []Route
		for i := range 3 * n {
			p := fmt.Sprintf("10.%d.%d.0/24", i>>8, i&255)
			routes = append(routes, spread(p, via(i%n), via((i%n)+1), via((i%n)+2)))
			moved = append(moved, spread(p, via(i%n), via((i%n)+1)))
		}
		replace(t, ctl, routes...)
		if len(f.sets) != n {
			t.Fatalf("%d groups, want %d", len(f.sets), n)
		}
		var got []cost
		measure := func(ch Change) {
			t.Helper()
			txs, ops := f.counts()
			planned, visited, examined := ctl.planned, ctl.visited, ctl.examined
			if _, err := ctl.Update(t.Context(), ch); err != nil {
				t.Fatal(err)
			}
			t2, o2 := f.counts()
			got = append(got, cost{t2 - txs, o2 - ops, ctl.planned - planned, ctl.visited - visited, ctl.examined - examined})
		}
		const p = "172.16.0.0/16"
		steps := func() {
			t.Helper()
			measure(Change{Route: spread(p, gw(1), gw(2), via(3))})
			measure(Change{Route: spread(p, via(4), via(5), via(6))})
			measure(Change{Route: spread(p, gw(1)), Withdraw: true})
		}
		steps()
		ctl.HoldUnresolved(time.Hour)
		for i := range moved {
			moved[i].Paths = append(moved[i].Paths, Path{via(n + 5), 1})
		}
		if res := replace(t, ctl, moved...); res.Waiting != 3*n {
			t.Fatalf("%+v", res)
		}
		steps()
		costs = append(costs, got)
		if f.refused != 0 {
			t.Fatalf("%d refused", f.refused)
		}
	}
	if !slices.Equal(costs[0], costs[1]) {
		t.Fatalf("costs grow with what is installed:\n%+v\n%+v", costs[0], costs[1])
	}
	t.Logf("%+v", costs[1])
}

// Without sets, a controller that owns groups does exactly what one that owns
// none does.
func TestOwnedGroupsCostNothingUnused(t *testing.T) {
	var costs []string
	for _, own := range []Ownership{{FirstID: 1, LastID: 12, Domains: []uint32{1}}, owning(12, 8)} {
		f, _, ctl := grouped(t, 6, own)
		ctl.HoldUnresolved(time.Hour)
		r := rand.New(rand.NewPCG(1, 2))
		for range 200 {
			var changes []Change
			for range 1 + r.IntN(4) {
				changes = append(changes, Change{Route: v4(1, fmt.Sprintf("10.%d.0.0/16", r.IntN(12)), gw(r.IntN(5))), Withdraw: r.IntN(5) == 0})
			}
			f.answer(gw(r.IntN(5)), 1)
			if _, err := ctl.Update(t.Context(), changes...); err != nil {
				t.Fatal(err)
			}
		}
		txs, ops := f.counts()
		costs = append(costs, fmt.Sprint(txs, ops, ctl.planned, ctl.examined))
	}
	if costs[0] != costs[1] {
		t.Fatalf("%s without groups, %s with", costs[0], costs[1])
	}
}

// Groups in the daemon's smaller budget and in more than one transaction.
func TestGroupsFitTheRetireBudget(t *testing.T) {
	f, c := newGroupFake(t, 512, 200, 64, 512, 8)
	f.budget = 8
	ctl := attach(t, f, c, owning(400, 64))
	var a, b []Route
	for i := range 40 {
		p := fmt.Sprintf("10.%d.0.0/16", i)
		a, b = append(a, spread(p, gw(3*i), gw(3*i+1), gw(3*i+2))), append(b, spread(p, gw(3*i), gw(3*i+1)))
	}
	for _, want := range [][]Route{a, b, a[:7], nil} {
		replace(t, ctl, want...)
		f.clean(t, want...)
	}
	if f.refused != 0 {
		t.Fatalf("%d refused", f.refused)
	}
}

// Random changes between neighbors and sets of any weight, with and without
// room, waits, sends lost or arriving late, and readbacks. No call that succeeds
// or reports a shortage leaves out a route that was installed and is still
// wanted. Without lost sends no transaction is
// refused, a route with a way keeps one after every call, and with room it is
// never missing between calls. Every sequence ends in the desired table with
// no orphan.
func TestRandomSetsConverge(t *testing.T) {
	prefixes := []string{"10.0.0.0/8", "10.1.0.0/16", "10.1.1.0/24", "10.2.0.0/16", "192.168.0.0/16", "192.168.7.0/24", "172.16.0.0/12"}
	shorts, feasibles := 0, 0
	for seed := range uint64(300) {
		r := rand.New(rand.NewPCG(seed, 7))
		neighbors, ids, groups := 2+r.IntN(5), 2+r.IntN(7), 1+r.IntN(4)
		roomy, faulty := seed%3 == 0, seed%3 == 1
		if roomy {
			neighbors, ids, groups = 64, 200, 32
		}
		f, _, ctl := grouped(t, uint32(neighbors), owning(uint32(ids), uint32(groups)))
		if seed%2 == 0 {
			ctl.HoldUnresolved(time.Hour)
		}
		gateways, weight := 5, 3
		if faulty { // few sets, so that a lost send often names an installed one
			gateways, weight = 3, 1
		}
		dest := func(p string) Route {
			if r.IntN(3) == 0 {
				return v4(1, p, gw(r.IntN(gateways)))
			}
			out := Route{Domain: 1, Prefix: netip.MustParsePrefix(p)}
			for range 1 + r.IntN(4) {
				out.Paths = append(out.Paths, Path{gw(r.IntN(gateways)), uint32(1 + r.IntN(weight))})
			}
			return out
		}
		want := map[string]Route{}
		fit := func() bool {
			used, sets := map[Neighbor]bool{}, map[string]bool{}
			for _, x := range want {
				for n := range weights(x) {
					used[n] = true
				}
				if len(weights(x)) > 1 {
					s, _ := newSet(x.Paths)
					sets[s.key] = true
				}
			}
			lost := 0
			for id := range ctl.quarantine {
				if id.group() {
					lost++
				}
			}
			return len(used) <= min(neighbors, ids-(len(ctl.quarantine)-lost)) && len(sets) <= groups-lost
		}
		for step := range 40 {
			if r.IntN(4) == 0 {
				f.release() // at once, or after the controller gave the send up
			}
			lost := faulty && r.IntN(10) == 0
			if lost {
				f.late, f.fails = 1, r.IntN(4)
			}
			had := map[string]bool{}
			for p := range want {
				had[p] = f.shares(p) != nil
			}
			f.gaps = 0
			var err error
			switch r.IntN(8) {
			case 0:
				_, err = ctl.Resync(t.Context())
			case 1:
				f.answer(gw(r.IntN(5)), 1+r.IntN(3))
				_, err = ctl.Settle(t.Context())
			default:
				var changes []Change
				for range 1 + r.IntN(3) {
					p := prefixes[r.IntN(len(prefixes))]
					if r.IntN(4) == 0 {
						delete(want, p)
						delete(had, p)
						changes = append(changes, Change{Route: v4(1, p, gw(0)), Withdraw: true})
						continue
					}
					want[p] = dest(p)
					changes = append(changes, Change{Route: want[p]})
				}
				// Watch one that stays installed throughout.
				f.watch = netip.Prefix{}
				if len(had) != 0 {
					for _, p := range slices.Sorted(maps.Keys(had)) {
						if had[p] {
							f.watch = netip.MustParsePrefix(p)
						}
					}
				}
				_, err = ctl.Update(t.Context(), changes...)
				if err == nil {
					feasibles++
				} else {
					shorts++
				}
				if roomy && f.gaps != 0 {
					t.Fatalf("seed %d step %d: %s went missing", seed, step, f.watch)
				}
				f.watch = netip.Prefix{}
			}
			if lost {
				f.late = 0
			}
			// With lost sends too: a shortage takes no way that it does not give back.
			var short *ShortageError
			if err == nil || errors.As(err, &short) {
				for p, ok := range had {
					if _, still := want[p]; still && ok && f.shares(p) == nil {
						t.Fatalf("seed %d step %d: %s lost its way (%v)", seed, step, p, err)
					}
				}
			}
			if faulty {
				continue
			}
			if err != nil && fit() {
				t.Fatalf("seed %d step %d: %v, and everything fits", seed, step, err)
			}
			if f.refused != 0 {
				t.Fatalf("seed %d step %d: a transaction was refused: %v", seed, step, err)
			}
		}
		// The end: everything answers, and what is desired fits.
		f.late, f.fails = 0, 0
		f.release()
		for i := range 5 {
			f.answer(gw(i), 1)
		}
		for range 3 {
			_, _ = ctl.Resync(t.Context()) // an uncertain send resolves
		}
		for !fit() {
			for p := range want {
				delete(want, p)
				break
			}
		}
		end := slices.Collect(maps.Values(want))
		if _, err := ctl.Replace(t.Context(), end); err != nil {
			t.Fatalf("seed %d: %v (%d neighbors, %d ids, %d groups, quarantine %v) for %v", seed, err, neighbors, ids, groups, ctl.quarantine, want)
		}
		if res, err := ctl.Settle(t.Context()); err != nil || res.Waiting != 0 || len(ctl.heldFor) != 0 {
			t.Fatalf("seed %d: %+v %v", seed, res, err)
		}
		f.clean(t, end...)
		if s := ctl.Status(); s.Groups != len(f.sets) || s.Neighbors != len(f.bound) || len(ctl.sets) != len(f.sets) || len(ctl.hops) != len(f.bound) {
			t.Fatalf("seed %d: the view %+v is not the router's", seed, s)
		}
	}
	t.Logf("%d updates written whole, %d short of room", feasibles, shorts)
}

// Status describes a withheld set as it was asked for.
func TestACollidingSetIsReported(t *testing.T) {
	f, c := newGroupFake(t, 512, 16, 64, 16, 8)
	f.seed([]uint32{200}, nil, map[string]uint32{"1:10.0.0.0/8": 200})
	ctl := attach(t, f, c, owning(100, 8))
	r := spread("10.0.0.0/8", gw(1), gw(2))
	res, err := ctl.Replace(context.Background(), []Route{r})
	if err != nil || res.Collisions != 1 || res.Transactions != 0 || len(ctl.sets) != 0 {
		t.Fatalf("%+v %v", res, err)
	}
	if s := ctl.Status(); len(s.Collisions) != 1 || !slices.Equal(s.Collisions[0].Paths, r.Paths) {
		t.Fatalf("%+v", s)
	}
	f.mu.Lock()
	clear(f.routes)
	f.mu.Unlock()
	if res, err = ctl.Resync(t.Context()); err != nil || res.GroupsWritten != 1 {
		t.Fatalf("%+v %v", res, err)
	}
	delete(f.static, 200)
	f.clean(t, r)
}
