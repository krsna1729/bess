// SPDX-License-Identifier: BSD-3-Clause

package router

import (
	"errors"
	"fmt"
	"maps"
	"math/rand/v2"
	"net/netip"
	"slices"
	"testing"
	"time"
)

// state is what a readback must not change: the router, and which routes wait
// and starve.
func (f *fakeRouter) state(c *Controller) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	line := func(m any) string { return fmt.Sprint(m) } // maps print sorted
	routes, held, starved := map[string]string{}, map[string]bool{}, map[string]bool{}
	for k, id := range f.routes {
		routes[fmt.Sprint(k.domain, " ", k.prefix)] = fmt.Sprint(f.groups[k], id)
	}
	for k := range c.held {
		held[k.prefix.String()] = true
	}
	for k := range c.starved {
		starved[k.prefix.String()] = true
	}
	return line(routes) + "\nbound " + line(f.bound) + "\ngroups " + line(f.sets) + "\nheld " + line(held) + "\nstarved " + line(starved)
}

// forget drops what the resolver knew of gateways that are not bound.
func (f *fakeRouter) forget() {
	f.mu.Lock()
	defer f.mu.Unlock()
	bound := map[netip.Addr]bool{}
	for _, n := range f.bound {
		bound[n.Address] = true
	}
	maps.DeleteFunc(f.states, func(a netip.Addr, _ int) bool { return !bound[a] })
}

// settled fails unless the last call left nothing to do: Resync and Settle
// write nothing and change no route, no wait and no shortage.
func settled(t *testing.T, f *fakeRouter, c *Controller, what string) {
	t.Helper()
	before, txs := f.state(c), f.applied
	for i, call := range []func() (Result, error){
		func() (Result, error) { return c.Settle(t.Context()) },
		func() (Result, error) { return c.Resync(t.Context()) },
		func() (Result, error) { return c.Settle(t.Context()) },
		func() (Result, error) { return c.Resync(t.Context()) },
	} {
		_, err := call()
		if short := (*ShortageError)(nil); err != nil && !errors.As(err, &short) {
			t.Fatalf("%s: call %d: %v", what, i, err)
		}
		if after := f.state(c); after != before || f.applied != txs {
			t.Fatalf("%s: call %d wrote %d transactions:\n%s\nbecame\n%s", what, i, f.applied-txs, before, after)
		}
	}
}

// expire ends every wait's time. A route that waited is written by the next
// Settle; only a route that takes its room may wait then. It returns the calls
// it took until none waits.
func expire(t *testing.T, f *fakeRouter, c *Controller, what string) (calls int) {
	t.Helper()
	for len(c.held) != 0 {
		waited := maps.Clone(c.held)
		for _, h := range c.hops {
			h.until = time.Time{}
		}
		_, err := c.Settle(t.Context())
		if short := (*ShortageError)(nil); err != nil && !errors.As(err, &short) {
			t.Fatalf("%s: %v", what, err)
		}
		for k, d := range waited {
			if now, still := c.held[k]; still && now.equal(d) {
				t.Fatalf("%s: %s still waits after its time", what, k.prefix)
			}
		}
		if calls++; calls > 20 {
			t.Fatalf("%s: %d routes still wait", what, len(c.held))
		}
	}
	return calls
}

// uncover lets one readback write the waits that lost their covering route: a
// new route waits only because a shorter prefix carries its packets, and a call
// that withdraws that prefix leaves the wait to its gateway or its time, as it
// did before there were groups. Until either, its packets are dropped with the
// route or without it. Nothing else may change.
func uncover(t *testing.T, f *fakeRouter, c *Controller, what string) (stale int) {
	t.Helper()
	left := map[key]bool{}
	for k := range c.held {
		if _, on := c.applied[k]; !on && !c.covered(k) {
			left[k] = true
		}
	}
	if len(left) == 0 {
		return 0
	}
	applied, held, starved := maps.Clone(c.applied), maps.Clone(c.held), maps.Clone(c.starved)
	if _, err := c.Resync(t.Context()); err != nil && c.shortageError() == nil {
		t.Fatalf("%s: %v", what, err)
	}
	for k := range left {
		delete(held, k)
		applied[k] = c.ref(c.desired[k])
	}
	if !maps.Equal(c.applied, applied) || !maps.Equal(c.starved, starved) || len(c.held) != len(held) {
		t.Fatalf("%s: beside %v, a readback changed\n%v\nto\n%v", what, left, applied, c.applied)
	}
	return len(left)
}

// A call leaves nothing to do for a later one, whatever the shortage: no
// binding, id or group that only starved routes want lies idle, and no route
// that could be written waits for a readback.
func TestACallLeavesNothingToDo(t *testing.T) {
	const seeds = 250
	prefixes := []string{"10.0.0.0/8", "10.1.0.0/16", "10.1.1.0/24", "10.2.0.0/16", "192.168.0.0/16", "192.168.7.0/24", "172.16.0.0/12"}
	calls, shorts, waits, lefts, lost, uncovered := 0, 0, 0, 0, 0, 0
	for i := range uint64(seeds + 2) {
		seed := i
		if i >= seeds { // a lost wakeup of a starved route shows only in these
			seed = []uint64{609, 535}[i-seeds]
		}
		r := rand.New(rand.NewPCG(seed, 11))
		neighbors, ids, groups := uint32(2+r.IntN(5)), uint32(2+r.IntN(7)), uint32(1+r.IntN(4))
		switch seed % 4 { // short of one thing alone, or of any
		case 0:
			ids, groups = 200, 32
		case 1:
			neighbors, groups = 64, 32
		case 2:
			neighbors, ids = 64, 200
		}
		f, c := newGroupFake(t, 512, neighbors, 64, 4096, 64)
		random := func(p string) Route {
			if r.IntN(2) == 0 {
				return v4(1, p, gw(r.IntN(6)))
			}
			out := Route{Domain: 1, Prefix: netip.MustParsePrefix(p)}
			for range 1 + r.IntN(4) {
				out.Paths = append(out.Paths, Path{gw(r.IntN(6)), uint32(1 + r.IntN(2))})
			}
			return out
		}
		if seed%3 == 0 { // groups of an earlier controller, which owned others
			earlier := attach(t, f, c, owning(ids, 64))
			for range 2 {
				_, _ = earlier.Update(t.Context(), Change{Route: random(prefixes[r.IntN(len(prefixes))])})
			}
		}
		own := owning(ids, groups)
		if seed%3 == 0 {
			own.FirstGroup, own.LastGroup = 33, 32+groups
		}
		ctl := attach(t, f, c, own)
		if ctl.foreigners != 0 {
			lefts++
		}
		if r.IntN(3) != 0 {
			ctl.HoldUnresolved(time.Hour)
		}
		replace(t, ctl) // withdraws what it adopted
		want := map[string]Route{}
		for step := range 25 {
			what := fmt.Sprintf("seed %d step %d", seed, step)
			var err error
			if seed%5 == 0 && r.IntN(8) == 0 { // a send that never arrives
				f.late = 1
			}
			switch r.IntN(8) {
			case 0:
				_, err = ctl.Resync(t.Context())
			case 1:
				for d := range ctl.heldFor {
					for _, n := range d.neighbors(nil) {
						if r.IntN(2) == 0 {
							f.answer(n, 1+2*r.IntN(2))
						}
					}
				}
				_, err = ctl.Settle(t.Context())
			case 2:
				f.late = 0
				expire(t, f, ctl, what)
			case 3:
				want = map[string]Route{}
				for range r.IntN(6) {
					p := prefixes[r.IntN(len(prefixes))]
					want[p] = random(p)
				}
				_, err = ctl.Replace(t.Context(), slices.Collect(maps.Values(want)))
			default:
				var changes []Change
				for range 1 + r.IntN(3) {
					p := prefixes[r.IntN(len(prefixes))]
					if r.IntN(3) == 0 {
						delete(want, p)
						changes = append(changes, Change{Route: v4(1, p, gw(0)), Withdraw: true})
						continue
					}
					want[p] = random(p)
					changes = append(changes, Change{Route: want[p]})
				}
				_, err = ctl.Update(t.Context(), changes...)
			}
			f.held, f.late = nil, 0
			f.forget()
			if uncertain := (*UncertainError)(nil); errors.As(err, &uncertain) {
				lost++
				_, err = ctl.Settle(t.Context()) // learns that it is unknown
				f.forget()
			}
			short := (*ShortageError)(nil)
			switch {
			case errors.As(err, &short):
				shorts++
			case err != nil:
				t.Fatalf("%s: %v", what, err)
			}
			calls++
			waits += len(ctl.held)
			if r.IntN(3) == 0 { // not after each: a readback also mends the view
				uncovered += uncover(t, f, ctl, what)
				settled(t, f, ctl, what)
			}
			if f.refused != 0 {
				t.Fatalf("%s: a transaction was refused", what)
			}
		}
		expire(t, f, ctl, fmt.Sprintf("seed %d at the end", seed))
		settled(t, f, ctl, fmt.Sprintf("seed %d at the end", seed))
	}
	t.Logf("%d calls: %d short of room, %d waits (%d without a covering route), %d lost sends, %d starts beside leftover groups", calls, shorts, waits, uncovered, lost, lefts)
	if shorts < calls/10 || waits == 0 || lost == 0 || lefts == 0 {
		t.Fatal("the sequences do not reach what they are for")
	}
}

// A starved set does not release the gateway a held route waits for.
func TestAStarvedSetLeavesAHeldGateway(t *testing.T) {
	const a, b, s = "10.0.0.0/16", "10.1.0.0/16", "10.2.0.0/16"
	f, _, ctl := grouped(t, 3, owning(100, 8))
	ctl.HoldUnresolved(time.Hour)
	replace(t, ctl, v4(1, a, gw(5)), v4(1, b, gw(6)))
	res, err := ctl.Update(t.Context(), Change{Route: spread(s, gw(7), gw(8), gw(9))})
	starving(t, res, err)
	res, err = ctl.Update(t.Context(), Change{Route: v4(1, b, gw(7))})
	starving(t, res, err)
	if res.Waiting != 1 {
		t.Fatalf("%+v", res)
	}
	for range 5 {
		if res, err = ctl.Settle(t.Context()); res.Transactions != 0 || res.Waiting != 1 {
			t.Fatalf("%+v %v while waiting", res, err)
		}
	}
	f.answer(gw(7), 1)
	res, err = ctl.Settle(t.Context())
	starving(t, res, err)
	if res.Waiting != 0 || !maps.Equal(f.shares(b), map[Neighbor]int{gw(7): 1}) {
		t.Fatalf("%+v: %s goes to %v", res, b, f.shares(b))
	}
	settled(t, f, ctl, "after the wait")
}

// A binding that loses its last route while a starved set names it is offered
// to the routes that fit without it.
func TestAnIdleBindingIsOffered(t *testing.T) {
	const a, b, s, r = "10.0.0.0/16", "10.1.0.0/16", "10.2.0.0/16", "10.3.0.0/16"
	f, _, ctl := grouped(t, 2, owning(100, 8))
	replace(t, ctl, v4(1, a, gw(1)), v4(1, b, gw(2)))
	res, err := ctl.Update(t.Context(), Change{Route: spread(s, gw(2), gw(3), gw(4))}, Change{Route: v4(1, r, gw(5))})
	starving(t, res, err)
	res, err = ctl.Update(t.Context(), Change{Route: v4(1, b, gw(2)), Withdraw: true})
	starving(t, res, err)
	if res.Starved != 1 || !maps.Equal(f.shares(r), map[Neighbor]int{gw(5): 1}) {
		t.Fatalf("%+v: %s goes to %v, bound %v", res, r, f.shares(r), f.bound)
	}
	settled(t, f, ctl, "after the withdrawal")
	// The last starved route gone, nothing of the shortage is left.
	if _, err = ctl.Update(t.Context(), Change{Route: v4(1, s, gw(2)), Withdraw: true}); err != nil {
		t.Fatal(err)
	}
	if ctl.short != (shortage{}) || ctl.eased || len(ctl.starved)+len(ctl.sets) != 0 || len(ctl.hops) != 2 {
		t.Fatalf("left %+v %v, sets %v, neighbors %v", ctl.short, ctl.eased, ctl.sets, ctl.hops)
	}
}
