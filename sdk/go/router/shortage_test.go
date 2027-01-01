// SPDX-License-Identifier: BSD-3-Clause

package router

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"math/rand/v2"
	"net/netip"
	"testing"
	"time"
)

// starving fails unless err is a shortage and nothing else.
func starving(t *testing.T, res Result, err error) {
	t.Helper()
	var short *ShortageError
	if !errors.As(err, &short) || short.Routes == 0 || short.Routes != res.Starved || short.Reason == "" {
		t.Fatalf("%+v %v, want a shortage", res, err)
	}
}

// While a route lacks a group, an id or resolver room, every call says so, and
// one beside it plans its own change, with no read of the router; the route is
// written by the call that releases what it lacks.
func TestAShortageCostsNothingBeside(t *testing.T) {
	const x, y, p = "10.0.0.0/16", "10.1.0.0/16", "10.2.0.0/16"
	for name, tc := range map[string]struct {
		neighbors uint32
		own       Ownership
		x, y      Route // y starves beside x
	}{
		"groups":   {16, owning(100, 1), spread(x, gw(1), gw(2)), spread(y, gw(1), gw(3))},
		"ids":      {16, owning(4, 0), v4(1, x, gw(1)), v4(1, y, gw(3))},
		"resolver": {4, owning(100, 0), v4(1, x, gw(1)), v4(1, y, gw(3))},
	} {
		t.Run(name, func(t *testing.T) {
			if tc.own.LastGroup == 0 {
				tc.own.FirstGroup = 0
			}
			f, _, ctl := grouped(t, tc.neighbors, tc.own)
			more := []Route{v4(1, p, gw(4)), v4(1, "10.3.0.0/16", gw(5)), v4(1, "10.4.0.0/16", gw(4)), v4(1, "10.5.0.0/16", gw(6))}
			replace(t, ctl, append(more, tc.x)...)
			res, err := ctl.Update(t.Context(), Change{Route: tc.y})
			starving(t, res, err)
			if s := ctl.Status(); s.Starved != 1 || s.Shortage == "" {
				t.Fatalf("%+v", s)
			}
			reads, planned := f.reads, ctl.planned
			for i := range 20 {
				res, err = ctl.Update(t.Context(), Change{Route: v4(1, p, gw(4+(i+1)%2))})
				starving(t, res, err)
				if res.Upserted != 1 || !maps.Equal(f.shares(p), map[Neighbor]int{gw(4 + (i+1)%2): 1}) {
					t.Fatalf("%d: %+v, %v", i, res, f.shares(p))
				}
				if res, err = ctl.Settle(t.Context()); res.Transactions != 0 {
					t.Fatalf("%+v", res)
				}
				starving(t, res, err)
			}
			if f.reads != reads || ctl.planned-planned != 20 {
				t.Fatalf("20 changes read the router %d times and planned %d keys", f.reads-reads, ctl.planned-planned)
			}
			res, err = ctl.Update(t.Context(), Change{Route: tc.x, Withdraw: true})
			if err != nil || res.Starved != 0 || f.reads != reads || f.refused != 0 {
				t.Fatalf("%+v %v, %d refused", res, err, f.refused)
			}
			if !maps.Equal(f.shares(y), weights(tc.y)) || ctl.Status().Shortage != "" {
				t.Fatalf("%s goes to %v", y, f.shares(y))
			}
		})
	}
}

// Many starved routes are not planned for changes that cannot help them.
func TestStarvedRoutesAreSetAside(t *testing.T) {
	_, _, ctl := grouped(t, 16, owning(100, 1))
	routes := []Route{spread("10.0.0.0/16", gw(1), gw(2)), v4(1, "192.168.0.0/16", gw(5))}
	for i := range 500 {
		routes = append(routes, spread(fmt.Sprintf("10.1.%d.%d/32", i/250, i%250), gw(1), gw(3)))
	}
	res, err := ctl.Replace(t.Context(), routes)
	starving(t, res, err)
	if res.Starved != 500 {
		t.Fatalf("%+v", res)
	}
	planned := ctl.planned
	for i := range 10 {
		res, err = ctl.Update(t.Context(), Change{Route: v4(1, "192.168.0.0/16", gw(6+i%2))})
		starving(t, res, err)
	}
	if n := ctl.planned - planned; n != 10 {
		t.Fatalf("10 changes planned %d keys", n)
	}
}

// A released id that a lost send may still name is not allocated again, so it
// makes no room: the route keeps its way.
func TestAQuarantinedIdIsNoRoom(t *testing.T) {
	const p, q = "10.0.0.0/16", "10.1.0.0/16"
	set := func(prefix string, a, b Neighbor, w uint32) Route {
		r := spread(prefix, a, b)
		r.Paths[0].Weight = w
		return r
	}
	for name, tc := range map[string]struct {
		own  Ownership
		lost Route
	}{
		"a group": {owning(100, 1), set(q, gw(1), gw(2), 1)},
		"ids":     {owning(2, 8), set(q, gw(1), gw(2), 2)},
	} {
		t.Run(name, func(t *testing.T) {
			f, _, ctl := grouped(t, 16, tc.own)
			old := spread(p, gw(1), gw(2))
			replace(t, ctl, old)
			f.late = 1
			if _, err := ctl.Update(t.Context(), Change{Route: tc.lost}); err == nil {
				t.Fatal("a held send was answered")
			}
			if _, err := ctl.Update(t.Context(), Change{Route: tc.lost, Withdraw: true}); err != nil {
				t.Fatal(err)
			}
			for range 3 {
				res, err := ctl.Update(t.Context(), Change{Route: spread(p, gw(1), gw(3))})
				if err == nil {
					t.Fatalf("%+v: found an id", res)
				}
				if got := f.shares(p); !maps.Equal(got, weights(old)) {
					t.Fatalf("%s goes to %v, want its old way", p, got)
				}
				if _, err = ctl.Resync(t.Context()); err == nil {
					t.Fatal("found an id")
				}
			}
			replace(t, ctl, v4(1, p, gw(1)))
			f.clean(t, v4(1, p, gw(1)))
		})
	}
}

// A controller that owns fewer groups than the one before it, or none, leaves
// those it does not own, with the bindings they name, and writes the rest.
// One that owns them again releases them.
func TestGroupsLeftBehindKeepTheirBindings(t *testing.T) {
	const p, q, r = "10.0.0.0/16", "10.1.0.0/16", "10.2.0.0/16"
	for name, tc := range map[string]struct {
		own  Ownership
		left int
	}{"no groups": {Ownership{FirstID: 1, LastID: 100, Domains: []uint32{1}}, 2}, "fewer": {owning(100, 1), 1}} {
		t.Run(name, func(t *testing.T) {
			f, c, first := grouped(t, 5, owning(100, 8))
			replace(t, first, spread(p, gw(5), gw(6)))
			if _, err := first.Update(t.Context(), Change{Route: spread(q, gw(7), gw(8))}); err != nil {
				t.Fatal(err)
			}
			ctl := attach(t, f, c, tc.own)
			if s := ctl.Status(); s.ForeignGroups != tc.left {
				t.Fatalf("%+v", s)
			}
			for i := range 3 {
				n := gw(9 + i)
				res, err := ctl.Replace(t.Context(), []Route{v4(1, r, n)})
				if err != nil || !maps.Equal(f.shares(r), map[Neighbor]int{n: 1}) || f.refused != 0 {
					t.Fatalf("%+v %v: %v, %d refused", res, err, f.shares(r), f.refused)
				}
			}
			if len(f.sets) != tc.left || len(f.bound) != 2*tc.left+1 || f.shares(q) == nil {
				t.Fatalf("groups %v bound %v routes %v", f.sets, f.bound, f.routes)
			}
			// Their room is not there to be made: a route keeps its way.
			free := 5 - len(f.bound)
			var more []Route
			for i := range free {
				more = append(more, v4(1, fmt.Sprintf("10.3.%d.0/24", i), gw(20+i)))
			}
			want := append(more, v4(1, r, gw(11)))
			replace(t, ctl, want...)
			res, err := ctl.Update(t.Context(), Change{Route: v4(1, "10.4.0.0/16", gw(30))})
			starving(t, res, err)
			if len(f.routes) != tc.left+len(want) || f.refused != 0 {
				t.Fatalf("routes %v, %d refused", f.routes, f.refused)
			}
			replace(t, attach(t, f, c, owning(100, 8)), v4(1, r, gw(11)))
			f.clean(t, v4(1, r, gw(11)))
		})
	}
}

// A route that finds no room does not end the wait of those that do.
func TestAShortageDoesNotEndWaits(t *testing.T) {
	const p, q, r = "10.0.0.0/16", "10.1.0.0/16", "10.2.0.0/16"
	for name, tc := range map[string]struct {
		neighbors uint32
		own       Ownership
	}{
		"groups": {16, owning(100, 1)}, "ids": {16, owning(4, 8)}, "resolver": {4, owning(100, 8)},
	} {
		t.Run(name, func(t *testing.T) {
			f, _, ctl := grouped(t, tc.neighbors, tc.own)
			ctl.HoldUnresolved(time.Hour)
			// Bound: 1, 2 and 3; the second set needs two more, or a group.
			replace(t, ctl, spread(p, gw(1), gw(2)), v4(1, r, gw(3)))
			res, err := ctl.Update(t.Context(), Change{Route: spread(q, gw(5), gw(6))})
			starving(t, res, err)
			f.watch = v4(1, r, gw(3)).Prefix
			f.gaps = 0
			for range 2 {
				res, err = ctl.Update(t.Context(), Change{Route: v4(1, r, gw(4))}, Change{Route: spread(q, gw(5), gw(7))})
				starving(t, res, err)
				if res.Waiting != 1 || !maps.Equal(f.shares(r), map[Neighbor]int{gw(3): 1}) {
					t.Fatalf("%+v: %s goes to %v before its gateway answered", res, r, f.shares(r))
				}
				if res, err = ctl.Resync(t.Context()); res.Waiting != 1 {
					t.Fatalf("%+v %v", res, err)
				}
			}
			f.answer(gw(4), 1)
			res, err = ctl.Settle(t.Context())
			starving(t, res, err)
			if res.Waiting != 0 || !maps.Equal(f.shares(r), map[Neighbor]int{gw(4): 1}) || f.gaps != 0 || f.refused != 0 {
				t.Fatalf("%+v: %v, %d gaps, %d refused", res, f.shares(r), f.gaps, f.refused)
			}
		})
	}
}

// With no spare group id each round withdraws one set for the next: n changes
// take n rounds over at most n units, each looked at at most three times.
func TestChangesWithoutASpareGroupAreBounded(t *testing.T) {
	for _, n := range []int{15, 30, 60} {
		f, _, ctl := grouped(t, 400, owning(400, uint32(n)))
		sets := func(second int) (out []Route) {
			for i := range n {
				out = append(out, spread(fmt.Sprintf("10.%d.0.0/16", i), gw(i), gw(second+i)))
			}
			return out
		}
		replace(t, ctl, sets(100)...)
		ctl.examined = 0
		res := replace(t, ctl, sets(170)...)
		if bound := 3 * n * n; ctl.examined > bound || res.Transactions > 2*n || f.refused != 0 {
			t.Fatalf("%d sets: examined %d (bound %d), %+v", n, ctl.examined, bound, res)
		}
		t.Logf("%d sets: examined %d units in %d transactions", n, ctl.examined, res.Transactions)
		f.clean(t, sets(170)...)
	}
}

// A full route table delays nothing: the new route is set aside after one
// refusal, what is beside it costs its own change and no read, and the call
// that withdraws a route writes the new one.
func TestAFullTableCostsNothingBeside(t *testing.T) {
	const x, y, p = "10.0.0.0/16", "10.1.0.0/16", "10.2.0.0/16"
	f, c := newFake(t, 64, 16, 3, 2)
	ctl := attach(t, f, c, Ownership{FirstID: 10, LastID: 40, Domains: []uint32{1}})
	replace(t, ctl, v4(1, x, gw(1)), v4(1, p, gw(4)), v4(1, "10.3.0.0/16", gw(5)))
	// In one call with a change, an IPv6 route, and a gateway of its own.
	six := Route{Domain: 1, Prefix: netip.MustParsePrefix("2001:db8:1::/48"), Via: Neighbor{1, netip.MustParseAddr("2001:db8::9")}}
	res, err := ctl.Update(t.Context(), Change{Route: v4(1, y, gw(3))}, Change{Route: v4(1, p, gw(5))}, Change{Route: six})
	starving(t, res, err)
	if s := ctl.Status(); res.Upserted != 2 || f.refused != 1 || s.Starved != 1 || s.Shortage != "the IPv4 route table of domain 1 is full" {
		t.Fatalf("%+v, %d refused, %+v", res, f.refused, s)
	}
	for _, n := range f.bound {
		if n == gw(3) {
			t.Fatal("the gateway of a route that is not written stays bound")
		}
	}
	reads, planned := f.reads, ctl.planned
	for i := range 20 {
		res, err = ctl.Update(t.Context(), Change{Route: v4(1, p, gw(4+i%2))})
		if starving(t, res, err); res.Upserted != 1 {
			t.Fatalf("%d: %+v", i, res)
		}
	}
	if f.reads != reads || ctl.planned-planned != 20 || f.refused != 1 {
		t.Fatalf("20 changes read the router %d times, planned %d keys, %d refused", f.reads-reads, ctl.planned-planned, f.refused)
	}
	res, err = ctl.Update(t.Context(), Change{Route: v4(1, x, gw(1)), Withdraw: true})
	if err != nil || res.Starved != 0 || f.refused != 1 || f.reads != reads || !maps.Equal(f.shares(y), map[Neighbor]int{gw(3): 1}) {
		t.Fatalf("%+v %v, %d refused, %s goes to %v", res, err, f.refused, y, f.shares(y))
	}
	// One that waits and is withdrawn, or changes, leaves nothing behind.
	res, err = ctl.Update(t.Context(), Change{Route: v4(1, x, gw(1))})
	starving(t, res, err)
	if res, err = ctl.Update(t.Context(), Change{Route: v4(1, x, gw(1)), Withdraw: true}); err != nil || res.Transactions != 0 || ctl.Status().Shortage != "" {
		t.Fatalf("%+v %v %+v", res, err, ctl.Status())
	}
}

// Many routes beyond a table cost a bounded number of refusals, and each
// withdrawal plans one of them, not all.
func TestManyRoutesBeyondAFullTable(t *testing.T) {
	f, c := newFake(t, 64, 16, 300, 0)
	ctl := attach(t, f, c, Ownership{FirstID: 10, LastID: 40, Domains: []uint32{1}})
	var routes []Route
	for i := range 2000 {
		routes = append(routes, v4(1, fmt.Sprintf("10.%d.%d.0/24", i/250, i%250), gw(1+i%8)))
	}
	res, err := ctl.Replace(t.Context(), routes)
	starving(t, res, err)
	if res.Upserted != 300 || res.Starved != 1700 || f.refused > maxRefusals {
		t.Fatalf("%+v, %d refused", res, f.refused)
	}
	for i := range 50 {
		refused, planned := f.refused, ctl.planned
		res, err = ctl.Update(t.Context(), Change{Route: routes[i], Withdraw: true})
		starving(t, res, err)
		if len(f.routes) != 300 || res.Starved != 1699-i || f.refused != refused || ctl.planned-planned > 2 {
			t.Fatalf("%d: %d routes, %+v, %d refused, %d planned", i, len(f.routes), res, f.refused-refused, ctl.planned-planned)
		}
	}
	// Room that another writer makes is found by a reread.
	f.mu.Lock()
	f.v4 = 2000
	f.mu.Unlock()
	if res, err = ctl.Resync(t.Context()); err != nil || res.Starved != 0 || len(f.routes) != 1950 {
		t.Fatalf("%+v %v, %d routes", res, err, len(f.routes))
	}
}

// A longer prefix without a tbl8 group leaves the others their room.
func TestAFullTableTakesWhatFits(t *testing.T) {
	f, c := newFake(t, 64, 16, 100, 0)
	f.tbl8 = 1
	ctl := attach(t, f, c, Ownership{FirstID: 10, LastID: 40, Domains: []uint32{1}})
	res, err := ctl.Replace(t.Context(), []Route{v4(1, "10.0.0.0/25", gw(1)), v4(1, "10.0.0.128/25", gw(2)),
		v4(1, "10.0.1.0/25", gw(3)), v4(1, "10.0.2.0/24", gw(2)), v4(1, "10.0.3.0/24", gw(4))})
	starving(t, res, err)
	if res.Upserted != 4 || res.Starved != 1 || f.shares("10.0.1.0/25") != nil && len(f.shares("10.0.1.0/25")) != 0 {
		t.Fatalf("%+v, %v", res, f.shares("10.0.1.0/25"))
	}
}

// wants fails unless every neighbor and set is wanted by exactly the routes
// that are not set aside, each of those is written or held, and a neighbor bound only if wanted or in use.
func (c *Controller) wants(t *testing.T, what string) {
	t.Helper()
	hops, sets := map[Neighbor]int{}, map[*set]int{}
	for k, d := range c.desired {
		if c.collided[k] || c.starved[k] || c.over[k.table()][k] {
			continue
		}
		if _, waits := c.held[k]; c.applied[k] != c.ref(d) && !waits {
			t.Fatalf("%s: %s is not as desired, and that is not reported", what, k.prefix)
		}
		if d.s == nil {
			hops[d.n]++
		} else if sets[d.s]++; sets[d.s] == 1 {
			for _, m := range d.s.members {
				hops[m.Neighbor]++
			}
		}
	}
	for n, h := range c.hops {
		if h.want != hops[n] || (h.want == 0 && h.id != 0 && c.refs[h.id] == 0) {
			t.Fatalf("%s: %v has id %d and want %d, %d routes want it", what, n, h.id, h.want, hops[n])
		}
	}
	for _, s := range c.sets {
		if s.want != sets[s] {
			t.Fatalf("%s: a set has want %d, %d routes want it", what, s.want, sets[s])
		}
	}
}

// An unknown answer to the release that sets a route aside does not count the
// route twice.
func TestAnUnknownReleaseBesideAFullTable(t *testing.T) {
	const x, y = "10.0.0.0/16", "10.1.0.0/16"
	f, c := newFake(t, 64, 16, 1, 0)
	ctl := attach(t, f, c, Ownership{FirstID: 10, LastID: 40, Domains: []uint32{1}})
	replace(t, ctl, v4(1, x, gw(1)))
	replace(t, ctl, v4(1, "10.0.0.0/8", gw(1)))
	ctl.HoldUnresolved(time.Hour)
	if res, err := ctl.Update(t.Context(), Change{Route: v4(1, y, gw(3))}); err != nil || res.Waiting != 1 {
		t.Fatalf("%+v %v", res, err)
	}
	f.answer(gw(3), 1)
	f.spare, f.lose, f.fails = 1, 1, 100 // the refusal is answered, the unbind is not
	_, err := ctl.Settle(t.Context())
	if uncertain := (*UncertainError)(nil); !errors.As(err, &uncertain) {
		t.Fatalf("%v, want an unknown answer", err)
	}
	f.fails = 0
	res, err := ctl.Settle(t.Context())
	starving(t, res, err)
	ctl.wants(t, "after the unknown answer")
	if res, err = ctl.Update(t.Context(), Change{Route: v4(1, "10.0.0.0/8", gw(1)), Withdraw: true}); err != nil || res.Starved != 0 || f.via(y) != gw(3).Address {
		t.Fatalf("%+v %v", res, err)
	}
	ctl.wants(t, "with room")
}

// A route that a full table refused does not wait for its gateway again at each
// reread: it would seem to have room until then.
func TestARereadDoesNotHoldWhatHasNoRoom(t *testing.T) {
	f, c := newFake(t, 64, 16, 1, 0)
	ctl := attach(t, f, c, Ownership{FirstID: 10, LastID: 40, Domains: []uint32{1}})
	replace(t, ctl, v4(1, "10.0.0.0/8", gw(1)))
	ctl.HoldUnresolved(time.Hour)
	if res, err := ctl.Update(t.Context(), Change{Route: v4(1, "10.1.0.0/16", gw(3))}); err != nil || res.Waiting != 1 {
		t.Fatalf("%+v %v", res, err)
	}
	f.answer(gw(3), 1)
	for i, call := range []func(context.Context) (Result, error){ctl.Settle, ctl.Resync, ctl.Resync, ctl.Resync} {
		f.forget()
		res, err := call(t.Context())
		if starving(t, res, err); res.Waiting != 0 || len(f.bound) != 1 {
			t.Fatalf("%d: %+v, bound %v", i, res, f.bound)
		}
	}
}

// A table and a resolver that are both full cost a bounded number of
// refusals, not one for each route.
func TestAFullTableAndResolverAreBounded(t *testing.T) {
	const n = 80
	f, c := newFake(t, 512, 2, 1, 0)
	ctl := attach(t, f, c, Ownership{FirstID: 10, LastID: 400, Domains: []uint32{1}})
	replace(t, ctl, v4(1, "10.0.0.0/16", gw(0)))
	routes := []Route{v4(1, "10.0.0.0/16", gw(0))}
	for i := range n {
		routes = append(routes, v4(1, fmt.Sprintf("10.1.%d.0/24", i), gw(1+i)))
	}
	planned := ctl.planned
	res, err := ctl.Replace(t.Context(), routes)
	if starving(t, res, err); res.Starved != n || f.refused > maxRefusals || ctl.planned-planned > (maxRefusals+2)*n {
		t.Fatalf("%+v, %d refused, %d planned", res, f.refused, ctl.planned-planned)
	}
}

// Long prefixes without a tbl8 group keep no shorter one out.
func TestLongPrefixesLeaveShorterOnesTheirRoom(t *testing.T) {
	f, c := newFake(t, 64, 16, 1000, 0)
	f.tbl8 = 1
	ctl := attach(t, f, c, Ownership{FirstID: 10, LastID: 40, Domains: []uint32{1}})
	var routes []Route
	for i := range 20 {
		routes = append(routes, v4(1, fmt.Sprintf("10.0.%d.1/32", i), gw(1)))
	}
	for i := range 100 {
		routes = append(routes, v4(1, fmt.Sprintf("11.%d.0.0/16", i), gw(1)))
	}
	res, err := ctl.Replace(t.Context(), routes)
	if starving(t, res, err); res.Upserted != 101 || res.Starved != 19 || f.refused > maxRefusals {
		t.Fatalf("%+v, %d refused", res, f.refused)
	}
}

// A route withdrawn only to free its id comes back, whatever new route took its
// place in a full table meanwhile.
func TestAMovingRouteKeepsItsPlace(t *testing.T) {
	const x, y = "10.0.0.0/24", "10.1.0.0/24"
	for _, z := range []string{"9.0.0.0/8", "10.2.0.0/24", "10.2.0.0/16"} {
		f, c := newFake(t, 64, 16, 2, 0)
		ctl := attach(t, f, c, Ownership{FirstID: 1, LastID: 2, Domains: []uint32{1}})
		replace(t, ctl, v4(1, x, gw(1)), v4(1, y, gw(2)))
		res, err := ctl.Update(t.Context(), Change{Route: v4(1, x, gw(3))}, Change{Route: v4(1, y, gw(4))}, Change{Route: v4(1, z, gw(4))})
		starving(t, res, err)
		if f.via(x) != gw(3).Address || f.via(y) != gw(4).Address || res.Starved != 1 {
			t.Fatalf("%s: %+v, %v", z, res, f.routes)
		}
		ctl.wants(t, z)
	}
}

// A new route by the same gateway, in the same transaction, does not go first.
func TestReturningRoutesGoBeforeNewOnes(t *testing.T) {
	const x1, x2, z = "10.0.0.0/24", "10.1.0.0/24", "10.0.1.0/24"
	f, c := newGroupFake(t, 64, 16, 64, 2, 0)
	ctl := attach(t, f, c, owning(2, 2))
	replace(t, ctl, spread(x1, gw(1), gw(2)), spread(x2, gw(1), gw(2)))
	res, err := ctl.Update(t.Context(), Change{Route: v4(1, x1, gw(3))}, Change{Route: spread(x2, gw(1), gw(3))}, Change{Route: v4(1, z, gw(3))})
	starving(t, res, err)
	if res.Starved != 1 || len(f.shares(x1)) != 1 || len(f.shares(x2)) != 2 {
		t.Fatalf("%+v, %v", res, f.routes)
	}
	ctl.wants(t, "both back")
}

// It comes back too when an answer on the way is lost, and the route that made
// room for it is reported.
func TestAMovingRouteKeepsItsPlaceWithoutAnAnswer(t *testing.T) {
	const x, y, z = "10.0.0.0/24", "10.1.0.0/24", "10.2.0.0/24"
	for _, fails := range []int{0, 100} {
		for spare := range 14 {
			what := fmt.Sprintf("answer %d lost, %d questions", spare, fails)
			f, c := newFake(t, 64, 16, 2, 0)
			ctl := attach(t, f, c, Ownership{FirstID: 1, LastID: 2, Domains: []uint32{1}})
			replace(t, ctl, v4(1, x, gw(1)), v4(1, y, gw(2)))
			f.spare, f.lose, f.fails = spare, 1, fails
			_, err := ctl.Update(t.Context(), Change{Route: v4(1, x, gw(3))}, Change{Route: v4(1, y, gw(4))}, Change{Route: v4(1, z, gw(4))})
			f.spare, f.lose, f.fails = 0, 0, 0
			if uncertain := (*UncertainError)(nil); errors.As(err, &uncertain) {
				_, err = ctl.Settle(t.Context())
			}
			if short := (*ShortageError)(nil); !errors.As(err, &short) {
				t.Fatalf("%s: %v", what, err)
			}
			ctl.wants(t, what)
			if f.via(x) != gw(3).Address || f.via(y) != gw(4).Address {
				t.Fatalf("%s: %v", what, f.routes)
			}
		}
	}
}

// A route that comes back and finds its tbl8 group taken costs the shorter new
// ones at most one rewrite: their rules are no use to it.
func TestAMovingRouteWithoutAGroupLeavesTheOthers(t *testing.T) {
	f, c := newFake(t, 64, 16, 1000, 0)
	ctl := attach(t, f, c, Ownership{FirstID: 1, LastID: 2, Domains: []uint32{1}})
	replace(t, ctl, v4(1, "10.0.0.0/25", gw(1)), v4(1, "10.1.0.0/24", gw(2)))
	f.tbl8 = -1 // another writer has them all
	changes := []Change{{Route: v4(1, "10.0.0.0/25", gw(3))}, {Route: v4(1, "10.1.0.0/24", gw(4))}}
	for i := range 50 {
		changes = append(changes, Change{Route: v4(1, fmt.Sprintf("11.%d.0.0/16", i), gw(4))})
	}
	res, err := ctl.Update(t.Context(), changes...)
	if starving(t, res, err); res.Starved != 1 || len(f.routes) != 51 || res.Erased > 2 || f.refused > maxRefusals {
		t.Fatalf("%+v, %d routes, %d refused", res, len(f.routes), f.refused)
	}
	ctl.wants(t, "with no group")
}

// Random changes beside a small table, resolver and id range, with lost
// answers: the wants stay right, an installed route stays, no rule stays free
// while a route waits for one, and the refusals of a call are bounded.
func TestRandomChangesBesideAFullTable(t *testing.T) {
	const seeds = 300
	prefixes := []string{"10.0.0.0/8", "10.1.0.0/16", "10.1.1.0/24", "10.1.1.128/25", "10.1.2.0/25", "10.2.0.0/16", "192.168.7.1/32", "192.168.0.0/16", "172.16.0.0/12"}
	calls, full, unknown, both := 0, 0, 0, 0
	for seed := range uint64(seeds) {
		r := rand.New(rand.NewPCG(seed, 7))
		neighbors, ids, groups := uint32(64), uint32(200), uint32(32)
		if seed%2 == 0 {
			neighbors, ids, groups = uint32(2+r.IntN(5)), uint32(2+r.IntN(6)), uint32(1+r.IntN(3))
		}
		f, c := newGroupFake(t, 512, neighbors, 64, 2+r.IntN(4), 0)
		if seed%3 == 0 {
			f.tbl8 = 1
		}
		ctl := attach(t, f, c, owning(ids, groups))
		if seed%5 < 2 {
			ctl.HoldUnresolved(time.Hour)
		}
		for step := range 30 {
			what := fmt.Sprintf("seed %d step %d", seed, step)
			before := maps.Clone(f.routes)
			if r.IntN(6) == 0 {
				f.spare, f.lose, f.fails = r.IntN(4), 1, 100*r.IntN(2)
			}
			refused := f.refused
			gone := map[key]bool{}
			var err error
			switch r.IntN(6) {
			case 0:
				_, err = ctl.Resync(t.Context())
			case 1:
				for d := range ctl.heldFor {
					for _, n := range d.neighbors(nil) {
						f.answer(n, 1)
					}
				}
				_, err = ctl.Settle(t.Context())
			default:
				var changes []Change
				for range 1 + r.IntN(4) {
					rt := v4(1, prefixes[r.IntN(len(prefixes))], gw(r.IntN(6)))
					withdraw := r.IntN(3) == 0
					gone[key{1, rt.Prefix}] = withdraw
					if !withdraw && r.IntN(3) == 0 {
						rt = spread(rt.Prefix.String(), gw(r.IntN(3)), gw(3+r.IntN(3)))
					}
					changes = append(changes, Change{Route: rt, Withdraw: withdraw})
				}
				_, err = ctl.Update(t.Context(), changes...)
			}
			f.spare, f.lose = 0, 0
			if uncertain := (*UncertainError)(nil); errors.As(err, &uncertain) {
				unknown++
				f.fails = 0
				_, err = ctl.Settle(t.Context())
			}
			f.fails = 0
			f.forget()
			if short := (*ShortageError)(nil); err != nil && !errors.As(err, &short) {
				t.Fatalf("%s: %v", what, err)
			}
			calls++
			ctl.wants(t, what)
			if n := f.refused - refused; n > 4*maxRefusals {
				t.Fatalf("%s: %d refusals", what, n)
			}
			for k := range before {
				_, on := f.routes[k]
				if !on && !gone[k] {
					t.Fatalf("%s: lost %s; %+v", what, k.prefix, ctl.Status())
				}
			}
			waiting := 0
			for _, keys := range ctl.over {
				waiting += len(keys)
			}
			if waiting != 0 {
				full++
				if len(ctl.starved) != 0 {
					both++
				}
				if f.tbl8 == 0 && len(ctl.held) == 0 && len(f.routes) < f.v4 {
					t.Fatalf("%s: %d routes of %d, %d wait for room", what, len(f.routes), f.v4, waiting)
				}
			}
		}
	}
	t.Logf("%d calls: %d beside a full table, %d of them short of more, %d unknown answers", calls, full, both, unknown)
	if full < calls/10 || unknown == 0 || both == 0 {
		t.Fatal("the sequences do not reach what they are for")
	}
}
