// SPDX-License-Identifier: BSD-3-Clause

package router

import (
	"context"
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
	f, ctl := holding(t, 16, Ownership{10, 30, []uint32{1}})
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

// A new route waits only while a shorter prefix carries its packets, and no
// longer than that prefix exists.
func TestACoveredRouteWaits(t *testing.T) {
	f, ctl := holding(t, 16, Ownership{10, 30, []uint32{1}})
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

	f, ctl = holding(t, 16, Ownership{10, 30, []uint32{1}})
	if res, err = ctl.Update(ctx, Change{Route: v4(1, wide, gw(1))}); err != nil || res.Waiting != 0 {
		t.Fatal(res, err)
	}
	res, err = ctl.Update(ctx, Change{Route: v4(1, narrow, gw(2))})
	expect(t, f, res, err, 1, map[string]Neighbor{narrow: {}})
	res, err = ctl.Update(ctx, Change{Route: v4(1, wide, gw(1)), Withdraw: true})
	expect(t, f, res, err, 0, map[string]Neighbor{wide: {}, narrow: gw(2)})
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
			f, ctl := holding(t, 16, Ownership{10, 30, []uint32{1}})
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
	f, ctl := holding(t, 16, Ownership{10, 30, []uint32{1}})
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
		"resolver": func() (*fakeRouter, *Controller) { return holding(t, 1, Ownership{10, 30, []uint32{1}}) },
		"range":    func() (*fakeRouter, *Controller) { return holding(t, 16, Ownership{10, 10, []uint32{1}}) },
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
	f, ctl := holding(t, 16, Ownership{10, 30, []uint32{1}})
	if _, err := ctl.Update(t.Context(), Change{Route: v4(1, p, gw(1))}); err != nil {
		t.Fatal(err)
	}
	f.lose, f.fails = 1, 100
	if _, err := ctl.Update(context.WithoutCancel(t.Context()), Change{Route: v4(1, p, gw(2))}); err == nil {
		t.Fatal("the answer was not lost")
	}
	f.fails = 0
	res, err := ctl.Settle(t.Context())
	expect(t, f, res, err, 1, map[string]Neighbor{p: gw(1)})
	f.answer(gw(2), 1)
	res, err = ctl.Settle(t.Context())
	expect(t, f, res, err, 0, map[string]Neighbor{p: gw(2)})
	if len(f.bound) != 1 {
		t.Fatalf("bound %v", f.bound)
	}
}
