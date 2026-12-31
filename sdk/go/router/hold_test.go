// SPDX-License-Identifier: BSD-3-Clause

package router

import (
	"context"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"testing"
	"time"
)

// via is the gateway the fake router forwards prefix to: none, or one.
func (f *fakeRouter) via(prefix string) netip.Addr {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.bound[f.routes[key{1, netip.MustParsePrefix(prefix)}]].Address
}

func (f *fakeRouter) answer(n Neighbor, state int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.states[n.Address] = state
}

func holding(t *testing.T, neighbors uint32, own Ownership) (*fakeRouter, *Controller) {
	t.Helper()
	f, c := newFake(t, 64, neighbors, 16, 8)
	ctl := attach(t, f, c, own)
	ctl.HoldUnresolved(time.Hour)
	return f, ctl
}

func expect(t *testing.T, f *fakeRouter, res Result, err error, waiting int, routes map[string]Neighbor) {
	t.Helper()
	if err != nil || res.Waiting != waiting {
		t.Fatalf("result %+v, %v; want %d waiting", res, err, waiting)
	}
	for p, n := range routes {
		if got := f.via(p); got != n.Address {
			t.Fatalf("%s goes to %v, want %v", p, got, n.Address)
		}
	}
}

// A moved route keeps its gateway until the new one answers, while the rest
// of the same update is written; then it moves and the old one is released.
func TestAMovedRouteWaitsForItsGateway(t *testing.T) {
	f, ctl := holding(t, 16, Ownership{FirstID: 10, LastID: 30, Domains: []uint32{1}})
	ctx := t.Context()
	const a, b, c = "198.51.100.0/24", "203.0.113.0/24", "192.0.2.128/25"
	// Nothing carries these packets yet: waiting would gain nothing.
	res, err := ctl.Replace(ctx, []Route{v4(1, a, gw(1)), v4(1, b, gw(2))})
	expect(t, f, res, err, 0, map[string]Neighbor{a: gw(1), b: gw(2)})
	f.answer(gw(2), 1)
	res, err = ctl.Update(ctx, Change{Route: v4(1, a, gw(3))}, Change{Route: v4(1, c, gw(2))})
	expect(t, f, res, err, 1, map[string]Neighbor{a: gw(1), c: gw(2)})
	if ctl.Status().Waiting != 1 || len(f.bound) != 3 {
		t.Fatalf("status %+v, bound %v", ctl.Status(), f.bound)
	}
	// Unanswered, each try is one read and no write.
	before, _ := f.counts()
	asked := f.asked
	for range 5 {
		res, err = ctl.Settle(ctx)
		expect(t, f, res, err, 1, map[string]Neighbor{a: gw(1)})
	}
	if after, _ := f.counts(); after != before || f.asked != asked+5 {
		t.Fatalf("%d writes and %d reads for five tries", after-before, f.asked-asked)
	}
	// A readback does not end the wait, nor does an unrelated change.
	res, err = ctl.Resync(ctx)
	expect(t, f, res, err, 1, map[string]Neighbor{a: gw(1)})
	res, err = ctl.Update(ctx, Change{Route: v4(1, c, gw(2)), Withdraw: true})
	expect(t, f, res, err, 1, map[string]Neighbor{a: gw(1), c: {}})
	f.answer(gw(3), 1)
	res, err = ctl.Settle(ctx)
	expect(t, f, res, err, 0, map[string]Neighbor{a: gw(3), b: gw(2)})
	if len(f.bound) != 2 || ctl.Status().Waiting != 0 {
		t.Fatalf("the old gateway stays bound: %v", f.bound)
	}
}

// A new route waits when a shorter prefix carries its packets.
func TestACoveredRouteWaits(t *testing.T) {
	f, ctl := holding(t, 16, Ownership{FirstID: 10, LastID: 30, Domains: []uint32{1}})
	f.seed([]uint32{1}, nil, map[string]uint32{"1:0.0.0.0/0": 1})
	ctx := t.Context()
	if _, err := ctl.Resync(ctx); err != nil {
		t.Fatal(err)
	}
	const wide, narrow = "10.0.0.0/8", "10.1.0.0/16"
	res, err := ctl.Update(ctx, Change{Route: v4(1, narrow, gw(1))})
	expect(t, f, res, err, 1, map[string]Neighbor{narrow: {}}) // the graph's default carries it
	f.answer(gw(1), 1)
	res, err = ctl.Settle(ctx)
	expect(t, f, res, err, 0, map[string]Neighbor{narrow: gw(1)})

	f, ctl = holding(t, 16, Ownership{FirstID: 10, LastID: 30, Domains: []uint32{1}})
	if res, err = ctl.Update(ctx, Change{Route: v4(1, wide, gw(1))}); err != nil || res.Waiting != 0 {
		t.Fatal(res, err)
	}
	res, err = ctl.Update(ctx, Change{Route: v4(1, narrow, gw(2))})
	expect(t, f, res, err, 1, map[string]Neighbor{narrow: {}})
	res, err = ctl.Update(ctx, Change{Route: v4(1, wide, gw(1)), Withdraw: true})
	expect(t, f, res, err, 1, map[string]Neighbor{wide: {}, narrow: {}}) // dropped either way
	f.answer(gw(2), 1)
	res, err = ctl.Settle(ctx)
	expect(t, f, res, err, 0, map[string]Neighbor{narrow: gw(2)})
}

// The wait ends without an answer: on unreachable, on time, and when the
// router cannot be asked. Withdrawing a held route releases both gateways.
func TestAWaitEnds(t *testing.T) {
	const p = "198.51.100.0/24"
	for name, end := range map[string]func(*fakeRouter, *Controller){
		"unreachable": func(f *fakeRouter, _ *Controller) { f.answer(gw(2), 3) },
		"time":        func(_ *fakeRouter, c *Controller) { c.hops[gw(2)].until = time.Now() },
		"no answer":   func(f *fakeRouter, _ *Controller) { f.deaf = true },
	} {
		t.Run(name, func(t *testing.T) {
			f, ctl := holding(t, 16, Ownership{FirstID: 10, LastID: 30, Domains: []uint32{1}})
			if _, err := ctl.Update(t.Context(), Change{Route: v4(1, p, gw(1))}); err != nil {
				t.Fatal(err)
			}
			res, err := ctl.Update(t.Context(), Change{Route: v4(1, p, gw(2))})
			expect(t, f, res, err, 1, map[string]Neighbor{p: gw(1)})
			end(f, ctl)
			res, err = ctl.Settle(t.Context())
			expect(t, f, res, err, 0, map[string]Neighbor{p: gw(2)})
		})
	}
	f, ctl := holding(t, 16, Ownership{FirstID: 10, LastID: 30, Domains: []uint32{1}})
	for i := range 3 { // the second and third change the held route's mind
		if _, err := ctl.Update(t.Context(), Change{Route: v4(1, p, gw(1+i))}); err != nil {
			t.Fatal(err)
		}
	}
	if len(f.bound) != 2 || f.via(p) != gw(1).Address {
		t.Fatalf("bound %v", f.bound)
	}
	res, err := ctl.Update(t.Context(), Change{Route: v4(1, p, gw(3)), Withdraw: true})
	expect(t, f, res, err, 0, map[string]Neighbor{p: {}})
	if len(f.bound) != 0 || len(ctl.hops) != 0 {
		t.Fatalf("a withdrawn wait leaves %v, %v", f.bound, ctl.hops)
	}
}

// With no room for both gateways, the route moves at once, as before.
func TestAFullResolverOrRangeDoesNotWait(t *testing.T) {
	const p = "198.51.100.0/24"
	for name, make := range map[string]func() (*fakeRouter, *Controller){
		"resolver": func() (*fakeRouter, *Controller) {
			return holding(t, 1, Ownership{FirstID: 10, LastID: 30, Domains: []uint32{1}})
		},
		"range": func() (*fakeRouter, *Controller) {
			return holding(t, 16, Ownership{FirstID: 10, LastID: 10, Domains: []uint32{1}})
		},
	} {
		f, ctl := make()
		if _, err := ctl.Update(t.Context(), Change{Route: v4(1, p, gw(1))}); err != nil {
			t.Fatal(name, err)
		}
		res, err := ctl.Update(t.Context(), Change{Route: v4(1, p, gw(2))})
		expect(t, f, res, err, 0, map[string]Neighbor{p: gw(2)})
	}
}

// A lost answer to the bind neither loses the route nor its wait.
func TestAnUncertainBindStillWaits(t *testing.T) {
	const p = "198.51.100.0/24"
	f, ctl := holding(t, 16, Ownership{FirstID: 10, LastID: 30, Domains: []uint32{1}})
	if _, err := ctl.Update(t.Context(), Change{Route: v4(1, p, gw(1))}); err != nil {
		t.Fatal(err)
	}
	f.lose, f.fails = 1, 100
	if _, err := ctl.Update(context.WithoutCancel(t.Context()), Change{Route: v4(1, p, gw(2))}); err == nil {
		t.Fatal("the answer was not lost")
	}
	f.fails = 0
	res, err := ctl.Update(t.Context())
	expect(t, f, res, err, 1, map[string]Neighbor{p: gw(1)})
	f.answer(gw(2), 1)
	res, err = ctl.Settle(t.Context())
	expect(t, f, res, err, 0, map[string]Neighbor{p: gw(2)})
	if len(f.bound) != 1 {
		t.Fatalf("bound %v", f.bound)
	}
}

// An update beside held routes plans its own keys, not theirs.
func TestAnUpdateDoesNotReplanHeldRoutes(t *testing.T) {
	f, c := newFake(t, 64, 16, 1000, 8)
	ctl := attach(t, f, c, Ownership{FirstID: 10, LastID: 30, Domains: []uint32{1}})
	ctl.HoldUnresolved(time.Hour)
	routes := func(n Neighbor) (out []Route) {
		for i := range 500 {
			out = append(out, v4(1, fmt.Sprintf("10.%d.%d.0/24", i/250, i%250), n))
		}
		return out
	}
	if _, err := ctl.Replace(t.Context(), routes(gw(1))); err != nil {
		t.Fatal(err)
	}
	res, err := ctl.Replace(t.Context(), routes(gw(2)))
	expect(t, f, res, err, 500, nil)
	before := ctl.planned
	res, err = ctl.Update(t.Context(), Change{Route: v4(1, "192.168.0.0/24", gw(3))})
	expect(t, f, res, err, 500, map[string]Neighbor{"192.168.0.0/24": gw(3)})
	if n := ctl.planned - before; n != 1 {
		t.Fatalf("planned %d keys for one change beside 500 held", n)
	}
	// Another route to the same gateway, once it resolved, must not strand them.
	f.answer(gw(2), 1)
	res, err = ctl.Update(t.Context(), Change{Route: v4(1, "192.168.0.0/24", gw(2))})
	expect(t, f, res, err, 500, map[string]Neighbor{"192.168.0.0/24": gw(2)})
	res, err = ctl.Settle(t.Context())
	expect(t, f, res, err, 0, map[string]Neighbor{"10.0.7.0/24": gw(2)})
	if len(f.bound) != 1 {
		t.Fatalf("bound %v", f.bound)
	}
}

// A new gateway that needs the room held routes take ends their wait.
func TestHeldRoutesGiveUpTheirRoom(t *testing.T) {
	const a, b = "198.51.100.0/24", "203.0.113.0/24"
	for name, own := range map[string]Ownership{
		"resolver": {FirstID: 10, LastID: 30, Domains: []uint32{1}}, "range": {FirstID: 10, LastID: 11, Domains: []uint32{1}}} {
		neighbors := uint32(16)
		if name == "resolver" {
			neighbors = 2
		}
		f, ctl := holding(t, neighbors, own)
		if _, err := ctl.Update(t.Context(), Change{Route: v4(1, a, gw(1))}); err != nil {
			t.Fatal(name, err)
		}
		res, err := ctl.Update(t.Context(), Change{Route: v4(1, a, gw(2))})
		expect(t, f, res, err, 1, map[string]Neighbor{a: gw(1)})
		res, err = ctl.Update(t.Context(), Change{Route: v4(1, b, gw(3))})
		expect(t, f, res, err, 0, map[string]Neighbor{a: gw(2), b: gw(3)})
	}
}

// A binding found at attach, or after a late send, is not taken for resolved.
func TestAnAdoptedBindingIsAsked(t *testing.T) {
	const p = "198.51.100.0/24"
	f, c := newFake(t, 64, 16, 16, 8)
	f.seed(nil, map[uint32]string{11: "192.0.2.11", 12: "192.0.2.12"}, map[string]uint32{"1:" + p: 11})
	ctl := attach(t, f, c, Ownership{FirstID: 10, LastID: 30, Domains: []uint32{1}})
	ctl.HoldUnresolved(time.Hour)
	res, err := ctl.Replace(t.Context(), []Route{v4(1, p, gw(2))})
	expect(t, f, res, err, 1, map[string]Neighbor{p: gw(1)})
	// Its binding vanishes: the controller rereads and binds it again.
	f.mu.Lock()
	delete(f.bound, 12)
	f.mu.Unlock()
	res, err = ctl.Settle(t.Context())
	expect(t, f, res, err, 1, map[string]Neighbor{p: gw(1)})
	f.answer(gw(2), 1)
	res, err = ctl.Settle(t.Context())
	expect(t, f, res, err, 0, map[string]Neighbor{p: gw(2)})
}

// Random changes, answers, lost sends and readbacks: no route with another
// way moves to an unresolved gateway while there is room, and once every
// gateway has answered the router holds exactly what was asked for.
func TestHoldingConverges(t *testing.T) {
	prefixes := []string{"10.0.0.0/8", "10.1.0.0/16", "10.1.1.0/24", "10.2.0.0/16", "192.168.0.0/16", "192.168.7.0/24"}
	for seed := range uint64(300) {
		r := rand.New(rand.NewPCG(seed, 1))
		roomy := seed%2 == 0
		neighbors, last := uint32(3+r.IntN(4)), uint32(12+r.IntN(6))
		if roomy {
			neighbors, last = 32, 60
		}
		f, ctl := holding(t, neighbors, Ownership{FirstID: 10, LastID: last, Domains: []uint32{1}})
		want := map[string]Neighbor{}
		for range 60 {
			before := map[string]netip.Addr{}
			for _, p := range prefixes {
				before[p] = f.via(p)
			}
			faulty := !roomy && r.IntN(12) == 0
			if faulty {
				f.late, f.fails = 1, r.IntN(6) // the outcome may stay unknown for calls
			}
			var err error
			switch r.IntN(8) {
			case 0:
				_, err = ctl.Resync(t.Context())
			case 1, 2:
				f.answer(gw(r.IntN(6)), 1+r.IntN(2))
				_, err = ctl.Settle(t.Context())
			default:
				var changes []Change
				for range 1 + r.IntN(3) {
					p, n := prefixes[r.IntN(len(prefixes))], gw(r.IntN(3))
					if r.IntN(4) == 0 {
						delete(want, p)
						changes = append(changes, Change{Route: v4(1, p, n), Withdraw: true})
					} else {
						want[p] = n
						changes = append(changes, Change{Route: v4(1, p, n)})
					}
				}
				_, err = ctl.Update(t.Context(), changes...)
			}
			if faulty {
				f.late = 0
				f.release()
			} else if err != nil && roomy {
				t.Fatalf("seed %d: %v", seed, err)
			}
			for _, p := range prefixes {
				if now := f.via(p); roomy && before[p].IsValid() && now.IsValid() && now != before[p] && f.states[now] != 1 {
					// Resolved once is enough: it may be answered incomplete since.
					if h := ctl.hops[Neighbor{1, now}]; h == nil || time.Now().Before(h.until) {
						t.Fatalf("seed %d: %s moved to unresolved %v", seed, p, now)
					}
				}
			}
		}
		for i := range 6 {
			f.answer(gw(i), 1)
		}
		f.late, f.fails = 0, 0
		var err error
		for range 4 { // an uncertain send resolves, then rereads
			_, err = ctl.Resync(t.Context())
		}
		res, serr := ctl.Settle(t.Context())
		if err != nil || serr != nil || res.Waiting != 0 || len(ctl.heldFor) != 0 {
			t.Fatalf("seed %d: %+v, %v, %v", seed, res, err, serr)
		}
		used := map[Neighbor]bool{}
		for _, p := range prefixes {
			if f.via(p) != want[p].Address {
				t.Fatalf("seed %d: %s goes to %v, want %v", seed, p, f.via(p), want[p].Address)
			}
			if n, ok := want[p]; ok {
				used[n] = true
			}
		}
		if len(f.bound) != len(used) {
			t.Fatalf("seed %d: bound %v for %d gateways", seed, f.bound, len(used))
		}
	}
}

// A held route withdrawn while an earlier write's outcome is unknown is
// forgotten, not settled later.
func TestAWithdrawalDuringAnOutageEndsTheWait(t *testing.T) {
	f, ctl := holding(t, 16, Ownership{FirstID: 10, LastID: 30, Domains: []uint32{1}})
	ctx := t.Context()
	const wide, narrow, other = "10.0.0.0/8", "10.1.0.0/16", "192.168.0.0/16"
	if _, err := ctl.Update(ctx, Change{Route: v4(1, wide, gw(1))}); err != nil {
		t.Fatal(err)
	}
	res, err := ctl.Update(ctx, Change{Route: v4(1, narrow, gw(2))})
	expect(t, f, res, err, 1, map[string]Neighbor{wide: gw(1), narrow: {}})
	f.lose, f.fails = 1, 100
	if _, err = ctl.Update(ctx, Change{Route: v4(1, other, gw(3))}); err == nil {
		t.Fatal("the outcome was known")
	}
	left := []Route{v4(1, wide, gw(1)), v4(1, other, gw(3))}
	if _, err = ctl.Replace(ctx, left); err == nil {
		t.Fatal("the outcome was known")
	}
	if res, err = ctl.Resync(ctx); err == nil || res.Waiting != len(ctl.held) {
		t.Fatalf("%+v, %v", res, err)
	}
	f.lose, f.fails = 0, 0
	res, err = ctl.Replace(ctx, left)
	expect(t, f, res, err, 0, map[string]Neighbor{wide: gw(1), narrow: {}, other: gw(3)})
	res, err = ctl.Settle(ctx)
	expect(t, f, res, err, 0, nil)
	if len(f.bound) != 2 {
		t.Fatalf("bound %v", f.bound)
	}
}

// Settle finishes what a failed one released.
func TestSettleFinishesAFailedSettle(t *testing.T) {
	const p = "198.51.100.0/24"
	f, ctl := holding(t, 16, Ownership{FirstID: 10, LastID: 30, Domains: []uint32{1}})
	if _, err := ctl.Update(t.Context(), Change{Route: v4(1, p, gw(1))}); err != nil {
		t.Fatal(err)
	}
	res, err := ctl.Update(t.Context(), Change{Route: v4(1, p, gw(2))})
	expect(t, f, res, err, 1, map[string]Neighbor{p: gw(1)})
	f.answer(gw(2), 1)
	f.late, f.fails = 1, 100
	if _, err = ctl.Settle(t.Context()); err == nil {
		t.Fatal("the outcome was known")
	}
	f.late, f.fails = 0, 0
	res, err = ctl.Settle(t.Context())
	expect(t, f, res, err, 0, map[string]Neighbor{p: gw(2)})
}

// A gateway bound when there was no room to wait is still not resolved.
func TestAGatewayBoundWithoutRoomIsAsked(t *testing.T) {
	const a, b, c = "198.51.100.0/24", "203.0.113.0/24", "192.168.0.0/16"
	f, ctl := holding(t, 3, Ownership{FirstID: 10, LastID: 30, Domains: []uint32{1}})
	if _, err := ctl.Update(t.Context(), Change{Route: v4(1, a, gw(1))}); err != nil {
		t.Fatal(err)
	}
	res, err := ctl.Update(t.Context(), Change{Route: v4(1, a, gw(2))})
	expect(t, f, res, err, 1, map[string]Neighbor{a: gw(1)})
	res, err = ctl.Update(t.Context(), Change{Route: v4(1, b, gw(3))}, Change{Route: v4(1, c, gw(4))})
	expect(t, f, res, err, 0, map[string]Neighbor{a: gw(2), b: gw(3), c: gw(4)})
	res, err = ctl.Update(t.Context(), Change{Route: v4(1, b, gw(4))})
	expect(t, f, res, err, 1, map[string]Neighbor{b: gw(3)})
}

// A flush that finds a binding gone rereads before it writes to it.
func TestALostBindingIsRereadBeforeTheWrite(t *testing.T) {
	const a, b = "198.51.100.0/24", "203.0.113.0/24"
	f, ctl := holding(t, 16, Ownership{FirstID: 10, LastID: 30, Domains: []uint32{1}})
	if _, err := ctl.Replace(t.Context(), []Route{v4(1, a, gw(1)), v4(1, b, gw(1))}); err != nil {
		t.Fatal(err)
	}
	res, err := ctl.Update(t.Context(), Change{Route: v4(1, a, gw(2))})
	expect(t, f, res, err, 1, map[string]Neighbor{a: gw(1)})
	f.mu.Lock()
	for id, n := range f.bound {
		if n.Address == gw(2).Address {
			delete(f.bound, id)
		}
	}
	f.mu.Unlock()
	res, err = ctl.Update(t.Context(), Change{Route: v4(1, b, gw(2))})
	expect(t, f, res, err, 2, map[string]Neighbor{a: gw(1), b: gw(1)})
	f.answer(gw(2), 1)
	res, err = ctl.Settle(t.Context())
	expect(t, f, res, err, 0, map[string]Neighbor{a: gw(2), b: gw(2)})
}
