// SPDX-License-Identifier: BSD-3-Clause

package router

import (
	"errors"
	"fmt"
	"maps"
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
