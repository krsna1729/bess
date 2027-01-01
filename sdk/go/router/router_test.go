// SPDX-License-Identifier: BSD-3-Clause

package router

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/krsna1729/bess/sdk/go/bess"
	"google.golang.org/protobuf/reflect/protoreflect"
)

func gw(i int) Neighbor {
	return Neighbor{1, netip.AddrFrom4([4]byte{192, 0, 2, byte(10 + i)})}
}

func v4(domain uint32, s string, via Neighbor) Route {
	return Route{Domain: domain, Prefix: netip.MustParsePrefix(s), Via: via}
}

func attach(t *testing.T, f *fakeRouter, c *bess.Client, own Ownership) *Controller {
	t.Helper()
	target, err := Discover(t.Context(), c, "rt", nil)
	if err != nil {
		t.Fatal(err)
	}
	ctl, err := Attach(t.Context(), c, target, own)
	if err != nil {
		t.Fatal(err)
	}
	return ctl
}

func TestDiscoverDescribesTheNativeRouter(t *testing.T) {
	_, c := newFake(t, 64, 16, 8, 8)
	target, err := Discover(t.Context(), c, "rt", nil)
	if err != nil {
		t.Fatal(err)
	}
	want := []netip.Prefix{netip.MustParsePrefix("192.0.2.1/24"), netip.MustParsePrefix("2001:db8::1/64")}
	if target.Mode != Destination || target.MaxNextHops != 64 || target.MaxNeighbors != 16 || target.MaxDomains != 2 ||
		target.MaxIPv4Routes != 8 || target.Epoch != 7 || target.Generation != 3 || fmt.Sprint(target.Interfaces[1]) != fmt.Sprint(want) {
		t.Fatalf("target %+v", target)
	}
	if _, err := Discover(t.Context(), c, "absent", nil); err == nil {
		t.Fatal("found a module that is not there")
	}
	if _, err := Discover(t.Context(), c, "rt", func(string, protoreflect.Message) (Capabilities, error) {
		return Capabilities{Mode: Destination}, nil
	}); err == nil {
		t.Fatal("accepted an adapter's invalid capacities")
	}
}

func TestAttachRefusesWhatItDoesNotOwn(t *testing.T) {
	for name, seed := range map[string]func(*fakeRouter){
		"static hop in range": func(f *fakeRouter) { f.seed([]uint32{10}, nil, nil) },
		"owned id named from an unowned domain": func(f *fakeRouter) {
			f.seed(nil, map[uint32]string{10: "192.0.2.9"}, map[string]uint32{"0:198.51.100.0/24": 10})
		},
		"route names an unbound owned id": func(f *fakeRouter) {
			f.routes[key{1, netip.MustParsePrefix("198.51.100.0/24")}] = 11
		},
	} {
		t.Run(name, func(t *testing.T) {
			f, c := newFake(t, 64, 16, 8, 8)
			seed(f)
			target, err := Discover(t.Context(), c, "rt", nil)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := Attach(t.Context(), c, target, Ownership{FirstID: 10, LastID: 20, Domains: []uint32{1}}); err == nil {
				t.Fatal("attached")
			}
		})
	}
}

// A restarted controller keeps what is still desired, withdraws what is not,
// keeps the graph's default and reports, never overwrites, a collision.
func TestRestartConvergesWithoutTouchingForeignRoutes(t *testing.T) {
	f, c := newFake(t, 64, 16, 8, 8)
	f.seed([]uint32{1}, map[uint32]string{11: "192.0.2.11", 12: "192.0.2.12", 13: "192.0.2.13"}, map[string]uint32{
		"1:0.0.0.0/0": 1, "1:203.0.113.0/24": 0, "1:198.51.100.0/24": 11, "1:192.0.2.128/25": 12,
	})
	ctl := attach(t, f, c, Ownership{FirstID: 10, LastID: 20, Domains: []uint32{1}})
	before, _ := f.counts()
	res, err := ctl.Replace(t.Context(), []Route{
		v4(1, "198.51.100.0/24", gw(1)), v4(1, "0.0.0.0/0", gw(2)), v4(1, "203.0.113.0/24", gw(2)),
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Collisions != 2 || res.Erased != 1 || res.Upserted != 0 || res.Unbound != 2 || res.Bound != 0 {
		t.Fatalf("result %+v", res)
	}
	if after, _ := f.counts(); after-before != 1 {
		t.Fatalf("%d transactions, want one removal", after-before)
	}
	if f.routes[key{1, netip.MustParsePrefix("0.0.0.0/0")}] != 1 || !f.groups[key{1, netip.MustParsePrefix("203.0.113.0/24")}] ||
		f.routes[key{1, netip.MustParsePrefix("198.51.100.0/24")}] != 11 || len(f.bound) != 1 {
		t.Fatalf("routes %v bound %v", f.routes, f.bound)
	}
	if s := ctl.Status(); len(s.Collisions) != 2 || s.Collisions[0].Prefix.Bits() != 0 {
		t.Fatalf("status %+v", s)
	}
}

// Gateway churn reuses only unbound ids of a three-id range; the cursor
// reaches a just-retired id and waits it out.
func TestGatewayChurnStaysInTheRange(t *testing.T) {
	f, c := newFake(t, 64, 16, 8, 8)
	ctl := attach(t, f, c, Ownership{FirstID: 10, LastID: 12, Domains: []uint32{1}})
	for i := range 100 {
		if _, err := ctl.Update(t.Context(), Change{Route: v4(1, "198.51.100.0/24", gw(i))}); err != nil {
			t.Fatal(i, err)
		}
	}
	if len(f.bound) != 1 || f.routes[key{1, netip.MustParsePrefix("198.51.100.0/24")}] < 10 {
		t.Fatalf("bound %v routes %v", f.bound, f.routes)
	}
}

// At resolver capacity a gateway moves in one transaction: the unbind is
// staged before the bind that takes its place.
func TestFullResolverMovesAGatewayAtomically(t *testing.T) {
	f, c := newFake(t, 64, 2, 8, 8)
	ctl := attach(t, f, c, Ownership{FirstID: 10, LastID: 20, Domains: []uint32{1}})
	if _, err := ctl.Replace(t.Context(), []Route{v4(1, "198.51.100.0/24", gw(1)), v4(1, "203.0.113.0/24", gw(2))}); err != nil {
		t.Fatal(err)
	}
	before, _ := f.counts()
	res, err := ctl.Update(t.Context(), Change{Route: v4(1, "203.0.113.0/24", gw(3))})
	if err != nil {
		t.Fatal(err)
	}
	if after, _ := f.counts(); after-before != 1 || res.Bound != 1 || res.Unbound != 1 || res.Upserted != 1 {
		t.Fatalf("%d transactions, %+v", after-before, res)
	}
}

// A full IPv4 table exchanges a prefix: the withdrawal lands first.
func TestFullTableExchangesAPrefix(t *testing.T) {
	f, c := newFake(t, 64, 16, 2, 2)
	ctl := attach(t, f, c, Ownership{FirstID: 10, LastID: 20, Domains: []uint32{1}})
	if _, err := ctl.Replace(t.Context(), []Route{v4(1, "198.51.100.0/24", gw(1)), v4(1, "203.0.113.0/24", gw(1))}); err != nil {
		t.Fatal(err)
	}
	res, err := ctl.Replace(t.Context(), []Route{v4(1, "198.51.100.0/24", gw(1)), v4(1, "192.0.2.128/25", gw(1))})
	if err != nil || res.Transactions != 2 {
		t.Fatalf("%+v %v", res, err)
	}
}

// Many entries are many bounded batches, and an update costs what it
// changed: one route at 64 and at 1000 installed.
func TestCostFollowsWhatChanged(t *testing.T) {
	for _, n := range []int{64, 1000} {
		f, c := newFake(t, 4096, 2048, 4096, 16)
		f.budget = MaxOps
		ctl := attach(t, f, c, Ownership{FirstID: 1, LastID: 4096, Domains: []uint32{1}})
		routes := make([]Route, n)
		for i := range n {
			routes[i] = Route{1, netip.PrefixFrom(netip.AddrFrom4([4]byte{10, byte(i >> 8), byte(i), 0}), 24),
				Neighbor{1, netip.AddrFrom4([4]byte{192, 0, 2, byte(i%50 + 2)})}, nil}
		}
		if _, err := ctl.Replace(t.Context(), routes); err != nil {
			t.Fatal(n, err)
		}
		txs, ops := f.counts()
		if _, err := ctl.Update(t.Context(), Change{Route: routes[0], Withdraw: true}); err != nil {
			t.Fatal(err)
		}
		if t2, o2 := f.counts(); t2-txs != 1 || o2-ops != 1 {
			t.Fatalf("at %d installed one withdrawal took %d transactions, %d operations", n, t2-txs, o2-ops)
		}
		res, err := ctl.Replace(t.Context(), nil)
		if err != nil || res.Erased != n-1 || res.Unbound != 50 {
			t.Fatalf("at %d: %+v %v", n, res, err)
		}
		if len(f.routes) != 0 || len(f.bound) != 0 || len(ctl.hops) != 0 || len(ctl.ids) != 0 {
			t.Fatal("an erase-only run left state behind")
		}
	}
}

// A lost answer resolves through the journal; a send that has not arrived
// quarantines its ids and rereads; its late arrival is repaired.
func TestUncertainOutcomes(t *testing.T) {
	f, c := newFake(t, 64, 16, 8, 8)
	ctl := attach(t, f, c, Ownership{FirstID: 10, LastID: 20, Domains: []uint32{1}})
	f.lose = 1
	if _, err := ctl.Update(t.Context(), Change{Route: v4(1, "198.51.100.0/24", gw(1))}); err != nil {
		t.Fatal("a lost answer the journal holds:", err)
	}
	f.late = 1
	_, err := ctl.Update(t.Context(), Change{Route: v4(1, "203.0.113.0/24", gw(2))})
	var uncertain *UncertainError
	if !errors.As(err, &uncertain) || ctl.Status().Uncertain == "" {
		t.Fatalf("want an uncertain outcome, got %v", err)
	}
	f.fails = 1
	if _, err := ctl.Update(t.Context()); !errors.As(err, &uncertain) {
		t.Fatalf("an unanswered question resolved: %v", err)
	}
	if _, err := ctl.Update(t.Context()); err != nil {
		t.Fatal(err)
	}
	s := ctl.Status()
	if s.Uncertain != "" || s.Quarantined != 1 || s.Routes != 2 {
		t.Fatalf("status %+v", s)
	}
	quarantined := 0
	for id := range ctl.quarantine {
		quarantined = int(id)
	}
	if _, ok := f.bound[uint32(quarantined)]; ok {
		t.Fatal("reused a quarantined id")
	}
	f.release() // the original send arrives
	if _, err := ctl.Resync(t.Context()); err != nil {
		t.Fatal(err)
	}
	// The late send bound the quarantined id and pointed its route there;
	// the id is adopted and the duplicate binding released.
	via := f.bound[f.routes[key{1, netip.MustParsePrefix("203.0.113.0/24")}]]
	if len(f.bound) != 2 || via != gw(2) || ctl.Status().Neighbors != 2 {
		t.Fatalf("not repaired: bound %v routes %v", f.bound, f.routes)
	}
}

func TestGraphChangeNeedsDiscovery(t *testing.T) {
	f, c := newFake(t, 64, 16, 8, 8)
	ctl := attach(t, f, c, Ownership{FirstID: 10, LastID: 20, Domains: []uint32{1}})
	f.generation++
	if _, err := ctl.Resync(t.Context()); !errors.Is(err, ErrStaleTarget) {
		t.Fatal(err)
	}
}

func TestCheckRefusesWhatTheTargetCannotRoute(t *testing.T) {
	_, c := newFake(t, 64, 16, 8, 0)
	target, err := Discover(t.Context(), c, "rt", nil)
	if err != nil {
		t.Fatal(err)
	}
	target.Interfaces[2] = []netip.Prefix{netip.MustParsePrefix("192.0.2.1/24")}
	ctl, err := Attach(t.Context(), c, target, Ownership{FirstID: 10, LastID: 20, Domains: []uint32{1}})
	if err != nil {
		t.Fatal(err)
	}
	six := Neighbor{1, netip.MustParseAddr("2001:db8::2")}
	for _, r := range []Route{
		v4(0, "198.51.100.0/24", gw(1)),                                               // unowned domain
		v4(1, "198.51.100.1/24", gw(1)),                                               // not masked
		{1, netip.MustParsePrefix("2001:db8:1::/48"), six, nil},                       // family disabled
		v4(1, "198.51.100.0/24", six),                                                 // gateway of another family
		v4(1, "198.51.100.0/24", Neighbor{3, gw(1).Address}),                          // no such interface
		v4(1, "198.51.100.0/24", Neighbor{1, netip.MustParseAddr("192.0.2.1")}),       // the interface's own address
		v4(1, "198.51.100.0/24", Neighbor{1, netip.MustParseAddr("255.255.255.255")}), // limited broadcast
	} {
		if err := ctl.Check(r); err == nil {
			t.Errorf("accepted %+v", r)
		}
	}
	if _, err := ctl.Replace(context.Background(), []Route{v4(1, "198.51.100.0/24", gw(1)), v4(1, "198.51.100.0/24", gw(2))}); err == nil ||
		!strings.Contains(err.Error(), "repeated") {
		t.Fatal(err)
	}
}

// At resolver capacity, more gateway moves than one transaction holds still
// converge: each transaction stages the unbinds its own upserts free before
// its binds.
func TestFullResolverMovesManyGatewaysAcrossTransactions(t *testing.T) {
	const n = 100 // 300 operations: two transactions
	f, c := newFake(t, 512, n, 128, 0)
	ctl := attach(t, f, c, Ownership{FirstID: 1, LastID: 512, Domains: []uint32{1}})
	routes := make([]Route, n)
	for i := range n {
		routes[i] = v4(1, fmt.Sprintf("10.%d.0.0/16", i), gw(i))
	}
	if _, err := ctl.Replace(t.Context(), routes); err != nil {
		t.Fatal(err)
	}
	for i := range routes {
		routes[i].Via = gw(n + i)
	}
	res, err := ctl.Replace(t.Context(), routes)
	if err != nil || res.Bound != n || res.Unbound != n || res.Upserted != n || res.Transactions != 2 {
		t.Fatalf("%+v %v", res, err)
	}
	for _, r := range routes {
		if k := (key{1, r.Prefix}); f.bound[f.routes[k]] != r.Via {
			t.Fatalf("%s via %v", r.Prefix, f.bound[f.routes[k]])
		}
	}
}

// A journal miss for a send that bound a gateway, after the next update
// withdrew its route: the reread view plans without the old dirty state.
func TestJournalMissAfterAWithdrawal(t *testing.T) {
	f, c := newFake(t, 64, 16, 8, 8)
	ctl := attach(t, f, c, Ownership{FirstID: 10, LastID: 20, Domains: []uint32{1}})
	f.late = 1
	if _, err := ctl.Update(t.Context(), Change{Route: v4(1, "198.51.100.0/24", gw(1))}); err == nil {
		t.Fatal("a held send was answered")
	}
	if _, err := ctl.Update(t.Context(), Change{Route: v4(1, "198.51.100.0/24", gw(1)), Withdraw: true}); err != nil {
		t.Fatal(err)
	}
	if s := ctl.Status(); s.Routes != 0 || s.Uncertain != "" || len(ctl.hops) != 0 {
		t.Fatalf("status %+v hops %v", s, ctl.hops)
	}
}

// Every id an unresolved send names stays out of allocation, not only the
// ones it bound: a late upsert through a rebound id would forward to another
// gateway.
func TestJournalMissQuarantinesEveryIdItNames(t *testing.T) {
	f, c := newFake(t, 64, 16, 8, 8)
	ctl := attach(t, f, c, Ownership{FirstID: 10, LastID: 20, Domains: []uint32{1}})
	if _, err := ctl.Update(t.Context(), Change{Route: v4(1, "198.51.100.0/24", gw(1))}); err != nil {
		t.Fatal(err)
	}
	f.late = 1 // bind gw(2), move the route, unbind gw(1)'s id
	if _, err := ctl.Update(t.Context(), Change{Route: v4(1, "198.51.100.0/24", gw(2))}); err == nil {
		t.Fatal("a held send was answered")
	}
	if _, err := ctl.Update(t.Context()); err != nil {
		t.Fatal(err)
	}
	if s := ctl.Status(); s.Quarantined != 2 {
		t.Fatalf("quarantined %d ids, want both the bound and the unbound one", s.Quarantined)
	}
}

// A journal miss whose reread fails leaves nothing written until a reread
// succeeds.
func TestFailedReadbackBlocksWrites(t *testing.T) {
	f, c := newFake(t, 64, 16, 8, 8)
	ctl := attach(t, f, c, Ownership{FirstID: 10, LastID: 20, Domains: []uint32{1}})
	f.late = 1
	if _, err := ctl.Update(t.Context(), Change{Route: v4(1, "198.51.100.0/24", gw(1))}); err == nil {
		t.Fatal("a held send was answered")
	}
	f.readFails = 1
	if _, err := ctl.Update(t.Context()); err == nil {
		t.Fatal("a failed reread was not reported")
	}
	f.release() // the send arrives
	reads, applied := f.reads, f.applied
	if _, err := ctl.Update(t.Context(), Change{Route: v4(1, "203.0.113.0/24", gw(1))}); err != nil {
		t.Fatal(err)
	}
	if f.reads != reads+1 || f.applied != applied+1 || len(f.bound) != 1 || ctl.Status().Routes != 2 {
		t.Fatalf("reads %d->%d, bound %v, status %+v", reads, f.reads, f.bound, ctl.Status())
	}
}

// Refused calls do not accumulate state: 100 refused replacements through
// 100 gateways leave only what the last desired set names.
func TestRefusedCallsKeepNoHistory(t *testing.T) {
	f, c := newFake(t, 256, 16, 1, 0)
	ctl := attach(t, f, c, Ownership{FirstID: 1, LastID: 256, Domains: []uint32{1}})
	for i := range 100 {
		nb := Neighbor{1, netip.AddrFrom4([4]byte{192, 0, 2, byte(2 + i)})}
		res, err := ctl.Replace(t.Context(), []Route{v4(1, "198.51.100.0/24", nb), v4(1, "203.0.113.0/24", nb)})
		if starving(t, res, err); res.Starved != 1 {
			t.Fatalf("%+v: two routes fit a one-route table", res)
		}
	}
	if len(ctl.hops) != 1 || len(ctl.dirty) != 0 || len(ctl.reserved) != 0 || len(ctl.over) != 1 {
		t.Fatalf("%d hops, %d dirty keys, %d reserved ids", len(ctl.hops), len(ctl.dirty), len(ctl.reserved))
	}
}

// Routes that share a gateway move with the unbind that releases it, so a
// transaction never needs more bindings than it frees: two gateways at a
// resolver of two, each with 128 interleaved prefixes, move to two others.
func TestFullResolverMovesSharedGateways(t *testing.T) {
	for name, tc := range map[string]struct{ gateways, each, txs int }{
		"two gateways, 128 routes each": {2, 128, 2},
		"65 gateways, 2 routes each":    {65, 2, 2},
	} {
		t.Run(name, func(t *testing.T) {
			n := tc.gateways * tc.each
			f, c := newFake(t, 512, uint32(tc.gateways), n, 0)
			ctl := attach(t, f, c, Ownership{FirstID: 1, LastID: 512, Domains: []uint32{1}})
			routes := make([]Route, n)
			for i := range n { // sorted keys alternate between gateways
				routes[i] = v4(1, fmt.Sprintf("10.%d.%d.0/24", i>>8, i&255), gw(i%tc.gateways))
			}
			if _, err := ctl.Replace(t.Context(), routes); err != nil {
				t.Fatal(err)
			}
			for i := range routes {
				routes[i].Via = gw(tc.gateways + i%tc.gateways)
			}
			res, err := ctl.Replace(t.Context(), routes)
			if err != nil || res.Bound != tc.gateways || res.Unbound != tc.gateways || res.Upserted != n || res.Transactions != tc.txs {
				t.Fatalf("%+v %v", res, err)
			}
			for _, r := range routes {
				if got := f.bound[f.routes[key{1, r.Prefix}]]; got != r.Via {
					t.Fatalf("%s via %v", r.Prefix, got)
				}
			}
		})
	}
}

// Ids are allocated as transactions release them: three ids, two installed
// gateways, both replaced at once.
func TestMovesWaitForReleasedIds(t *testing.T) {
	f, c := newFake(t, 64, 16, 8, 8)
	ctl := attach(t, f, c, Ownership{FirstID: 10, LastID: 12, Domains: []uint32{1}})
	if _, err := ctl.Replace(t.Context(), []Route{v4(1, "198.51.100.0/24", gw(1)), v4(1, "203.0.113.0/24", gw(2))}); err != nil {
		t.Fatal(err)
	}
	res, err := ctl.Replace(t.Context(), []Route{v4(1, "198.51.100.0/24", gw(3)), v4(1, "203.0.113.0/24", gw(4))})
	if err != nil || res.Bound != 2 || res.Unbound != 2 || res.Transactions != 2 {
		t.Fatalf("%+v %v", res, err)
	}
	if f.bound[f.routes[key{1, netip.MustParsePrefix("203.0.113.0/24")}]] != gw(4) {
		t.Fatalf("bound %v routes %v", f.bound, f.routes)
	}
	// With nothing to release, the range is exhausted.
	if _, err := ctl.Replace(t.Context(), []Route{v4(1, "198.51.100.0/24", gw(3)), v4(1, "203.0.113.0/24", gw(4)),
		v4(1, "192.0.2.128/25", gw(5)), v4(1, "192.0.2.64/26", gw(6))}); err == nil || !strings.Contains(err.Error(), "exhausted") {
		t.Fatal(err)
	}
}

// A daemon with a lower retire budget gets smaller transactions.
func TestTransactionsFitTheRetireBudget(t *testing.T) {
	f, c := newFake(t, 512, 64, 64, 0)
	f.budget = 32
	ctl := attach(t, f, c, Ownership{FirstID: 1, LastID: 512, Domains: []uint32{1}})
	routes := make([]Route, 40)
	for i := range routes {
		routes[i] = v4(1, fmt.Sprintf("10.%d.0.0/16", i), gw(i))
	}
	if _, err := ctl.Replace(t.Context(), routes); err != nil {
		t.Fatal(err)
	}
	if res, err := ctl.Replace(t.Context(), nil); err != nil || res.Erased != 40 || res.Unbound != 40 {
		t.Fatalf("%+v %v", res, err)
	}
}

// A definite refusal rereads before the next write: a graph apply removed
// the installed routes and bindings, and Linux then withdrew one of them.
func TestARefusalRereadsTheRouter(t *testing.T) {
	f, c := newFake(t, 64, 16, 8, 8)
	ctl := attach(t, f, c, Ownership{FirstID: 10, LastID: 20, Domains: []uint32{1}})
	if _, err := ctl.Replace(t.Context(), []Route{v4(1, "198.51.100.0/24", gw(1)), v4(1, "203.0.113.0/24", gw(2))}); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	clear(f.routes)
	clear(f.bound)
	f.mu.Unlock()
	if _, err := ctl.Update(t.Context(), Change{Route: v4(1, "198.51.100.0/24", gw(1)), Withdraw: true}); err == nil {
		t.Fatal("erased an absent route")
	}
	if _, err := ctl.Update(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(f.routes) != 1 || f.bound[f.routes[key{1, netip.MustParsePrefix("203.0.113.0/24")}]] != gw(2) {
		t.Fatalf("not repaired: bound %v routes %v", f.bound, f.routes)
	}
}

// Calls that fail before planning (an unanswerable outcome) keep no history
// either.
func TestUnresolvedCallsKeepNoHistory(t *testing.T) {
	f, c := newFake(t, 256, 16, 8, 0)
	ctl := attach(t, f, c, Ownership{FirstID: 1, LastID: 256, Domains: []uint32{1}})
	f.late = 1
	if _, err := ctl.Update(t.Context(), Change{Route: v4(1, "198.51.100.0/24", gw(1))}); err == nil {
		t.Fatal("a held send was answered")
	}
	f.fails = 100
	for i := range 100 {
		nb := Neighbor{1, netip.AddrFrom4([4]byte{192, 0, 2, byte(2 + i)})}
		if _, err := ctl.Replace(t.Context(), []Route{v4(1, "198.51.100.0/24", nb)}); err == nil {
			t.Fatal("an unanswered question resolved")
		}
	}
	if len(ctl.hops) > 2 || len(ctl.dirty) != 1 {
		t.Fatalf("%d hops, %d dirty keys", len(ctl.hops), len(ctl.dirty))
	}
}

// The controller keeps its own copy of what it was given.
func TestOwnershipIsCopied(t *testing.T) {
	f, c := newFake(t, 64, 16, 8, 8)
	own := Ownership{FirstID: 10, LastID: 20, Domains: []uint32{1}}
	ctl := attach(t, f, c, own)
	own.Domains[0] = 0
	ctl.Target().Interfaces[1][0] = netip.Prefix{}
	if got := ctl.Ownership().Domains; got[0] != 1 || ctl.Target().Interfaces[1][0] != netip.MustParsePrefix("192.0.2.1/24") {
		t.Fatalf("ownership %v target %v", got, ctl.Target().Interfaces)
	}
}

// A send confirmed late is planned again: the withdrawal a call made while
// its outcome was unknown is not lost.
func TestALateConfirmationIsReplanned(t *testing.T) {
	f, c := newFake(t, 64, 16, 8, 8)
	ctl := attach(t, f, c, Ownership{FirstID: 10, LastID: 20, Domains: []uint32{1}})
	f.late = 1
	if _, err := ctl.Update(t.Context(), Change{Route: v4(1, "198.51.100.0/24", gw(1))}); err == nil {
		t.Fatal("a held send was answered")
	}
	f.fails = 1
	if _, err := ctl.Update(t.Context(), Change{Route: v4(1, "198.51.100.0/24", gw(1)), Withdraw: true}); err == nil {
		t.Fatal("an unanswered question resolved")
	}
	f.release() // the send arrives and is journaled
	if _, err := ctl.Update(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(f.routes) != 0 || len(f.bound) != 0 {
		t.Fatalf("the withdrawal was lost: routes %v bound %v", f.routes, f.bound)
	}
}

// Units are taken in order of what they need and when the resolver has room
// for it, whatever their key order.
func TestSchedulingFollowsResolverRoom(t *testing.T) {
	x, y := gw(20), gw(21)
	t.Run("a gateway splitting across two", func(t *testing.T) {
		// A serves 253 prefixes and B one; A's move to X and Y and B's to X.
		f, c := newFake(t, 64, 2, 256, 0)
		ctl := attach(t, f, c, Ownership{FirstID: 1, LastID: 4, Domains: []uint32{1}})
		routes := make([]Route, 254)
		for i := range routes {
			routes[i] = v4(1, fmt.Sprintf("10.0.%d.0/24", i), gw(1))
		}
		routes[253].Via = gw(2)
		if _, err := ctl.Replace(t.Context(), routes); err != nil {
			t.Fatal(err)
		}
		for i := range routes {
			routes[i].Via = []Neighbor{x, y}[i%2]
		}
		routes[253].Via = x
		if res, err := ctl.Replace(t.Context(), routes); err != nil || res.Bound != 2 || res.Unbound != 2 {
			t.Fatalf("%+v %v", res, err)
		}
	})
	t.Run("one prefix of a shared gateway goes elsewhere", func(t *testing.T) {
		// 256 prefixes alternate between A and B at a resolver of two. A's
		// first moves to D and the rest to C; all of B's move to D.
		f, c := newFake(t, 512, 2, 256, 0)
		ctl := attach(t, f, c, Ownership{FirstID: 1, LastID: 512, Domains: []uint32{1}})
		routes := make([]Route, 256)
		for i := range routes {
			routes[i] = v4(1, fmt.Sprintf("10.0.%d.0/24", i), gw(i%2))
		}
		if _, err := ctl.Replace(t.Context(), routes); err != nil {
			t.Fatal(err)
		}
		for i := range routes {
			routes[i].Via = gw(2 + i%2)
		}
		routes[0].Via = gw(3)
		if res, err := ctl.Replace(t.Context(), routes); err != nil || res.Bound != 2 || res.Unbound != 2 {
			t.Fatalf("%+v %v", res, err)
		}
	})
	t.Run("two shared gateways each split over the same two", func(t *testing.T) {
		// A B A B to D D C C at a resolver of two: neither old gateway's
		// routes fit alone, both together do.
		f, c := newFake(t, 64, 2, 8, 0)
		ctl := attach(t, f, c, Ownership{FirstID: 1, LastID: 8, Domains: []uint32{1}})
		routes := make([]Route, 4)
		for i := range routes {
			routes[i] = v4(1, fmt.Sprintf("10.0.%d.0/24", i), gw(i%2))
		}
		if _, err := ctl.Replace(t.Context(), routes); err != nil {
			t.Fatal(err)
		}
		for i, g := range []int{3, 3, 2, 2} {
			routes[i].Via = gw(g)
		}
		if res, err := ctl.Replace(t.Context(), routes); err != nil || res.Bound != 2 || res.Unbound != 2 || res.Transactions != 1 {
			t.Fatalf("%+v %v", res, err)
		}
	})
	// Each case: the gateways of the installed routes, then the desired ones
	// (index into gw), at a resolver of the given size and an owned range
	// of the given size. Every one has a schedule; some need a withdrawal.
	for _, tc := range []struct {
		name          string
		before, after []int
		resolver, ids uint32
	}{
		{"a feasible pair behind the first unit", append(append(slices.Repeat([]int{0}, 247), 1, 1), 2, 2),
			append(append(slices.Repeat([]int{10, 11}, 123), 10), 11, 12, 11, 12), 3, 6},
		{"a first move that fits strands the rest", []int{0, 0, 1, 1, 2, 2}, []int{10, 11, 12, 13, 12, 13}, 4, 5},
		{"three gateways onto three", []int{0, 0, 1, 1, 2, 2}, []int{10, 11, 11, 12, 11, 12}, 3, 5},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, c := newFake(t, 64, tc.resolver, 512, 0)
			ctl := attach(t, f, c, Ownership{FirstID: 1, LastID: tc.ids, Domains: []uint32{1}})
			routes := make([]Route, len(tc.before))
			for i, g := range tc.before {
				routes[i] = v4(1, fmt.Sprintf("10.%d.%d.0/24", i/256, i%256), gw(g))
			}
			if _, err := ctl.Replace(t.Context(), routes); err != nil {
				t.Fatal(err)
			}
			for i, g := range tc.after {
				routes[i].Via = gw(g)
			}
			if _, err := ctl.Replace(t.Context(), routes); err != nil {
				t.Fatal(err)
			}
			for i, g := range tc.after {
				k := key{1, routes[i].Prefix}
				if f.bound[f.routes[k]] != gw(g) {
					t.Fatalf("%s is on %v, want %v", routes[i].Prefix, f.bound[f.routes[k]], gw(g))
				}
			}
		})
	}
	t.Run("a new route waits for the id a move releases", func(t *testing.T) {
		f, c := newFake(t, 64, 2, 8, 0)
		ctl := attach(t, f, c, Ownership{FirstID: 1, LastID: 2, Domains: []uint32{1}})
		if _, err := ctl.Replace(t.Context(), []Route{v4(1, "192.0.2.0/25", gw(1))}); err != nil {
			t.Fatal(err)
		}
		res, err := ctl.Replace(t.Context(), []Route{v4(1, "10.0.0.0/8", x), v4(1, "192.0.2.0/25", y)})
		if err != nil || res.Bound != 2 || res.Unbound != 1 || len(f.routes) != 2 {
			t.Fatalf("%+v %v routes %v", res, err, f.routes)
		}
	})
}

// A shortage of ids rereads the router first: a graph apply may have freed
// the only id the view still holds.
func TestAShortageRereads(t *testing.T) {
	f, c := newFake(t, 64, 16, 8, 8)
	ctl := attach(t, f, c, Ownership{FirstID: 10, LastID: 10, Domains: []uint32{1}})
	if _, err := ctl.Update(t.Context(), Change{Route: v4(1, "198.51.100.0/24", gw(1))}); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	clear(f.routes)
	clear(f.bound)
	f.mu.Unlock()
	if _, err := ctl.Update(t.Context(), Change{Route: v4(1, "198.51.100.0/24", gw(2))}); err == nil {
		t.Fatal("found an id the view holds")
	}
	if _, err := ctl.Update(t.Context()); err != nil {
		t.Fatal(err)
	}
	if f.bound[f.routes[key{1, netip.MustParsePrefix("198.51.100.0/24")}]] != gw(2) {
		t.Fatalf("bound %v routes %v", f.bound, f.routes)
	}
}

// The retire budget bounds retirements, not operations: a full resolver of
// one moves 31 routes in one transaction of 33 operations and 32 retirements.
func TestTheRetireBudgetCountsRetirements(t *testing.T) {
	f, c := newFake(t, 64, 1, 64, 0)
	f.budget = 32
	ctl := attach(t, f, c, Ownership{FirstID: 1, LastID: 2, Domains: []uint32{1}})
	routes := make([]Route, 31)
	for i := range routes {
		routes[i] = v4(1, fmt.Sprintf("10.%d.0.0/16", i), gw(1))
	}
	if _, err := ctl.Replace(t.Context(), routes); err != nil {
		t.Fatal(err)
	}
	for i := range routes {
		routes[i].Via = gw(2)
	}
	if res, err := ctl.Replace(t.Context(), routes); err != nil || res.Transactions != 1 || res.Upserted != 31 {
		t.Fatalf("%+v %v", res, err)
	}
}

// A refusal learned from the journal rereads the router, as one answered at
// once does: a graph apply removed what the late send named.
func TestALateRefusalRereads(t *testing.T) {
	f, c := newFake(t, 64, 2, 8, 0)
	ctl := attach(t, f, c, Ownership{FirstID: 1, LastID: 2, Domains: []uint32{1}})
	p := v4(1, "198.51.100.0/24", gw(1))
	if _, err := ctl.Update(t.Context(), Change{Route: p}); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	clear(f.routes)
	clear(f.bound)
	f.mu.Unlock()
	f.late = 1
	if _, err := ctl.Update(t.Context(), Change{Route: p, Withdraw: true}); err == nil {
		t.Fatal("a held send was answered")
	}
	f.release()
	q := v4(1, "203.0.113.0/24", gw(2))
	if _, err := ctl.Replace(t.Context(), []Route{p, q}); err != nil {
		t.Fatal(err)
	}
	if len(f.routes) != 2 || len(f.bound) != 2 {
		t.Fatalf("routes %v bound %v", f.routes, f.bound)
	}
}

// A quarantined id still bound to a desired neighbor counts as serving it:
// the withdrawal fallback still runs when the rest of the range is short.
func TestAQuarantinedBoundIdStillServes(t *testing.T) {
	f, c := newFake(t, 64, 3, 8, 0)
	ctl := attach(t, f, c, Ownership{FirstID: 1, LastID: 3, Domains: []uint32{1}})
	p, q, r := v4(1, "10.0.0.0/24", gw(1)), v4(1, "10.0.1.0/24", gw(2)), v4(1, "10.0.2.0/24", gw(2))
	if _, err := ctl.Replace(t.Context(), []Route{p, q, r}); err != nil {
		t.Fatal(err)
	}
	s := v4(1, "10.0.3.0/24", gw(1))
	f.late = 1
	if _, err := ctl.Update(t.Context(), Change{Route: s}); err == nil {
		t.Fatal("a held send was answered")
	}
	if _, err := ctl.Update(t.Context()); err != nil { // the miss quarantines A's id
		t.Fatal(err)
	}
	f.release()
	if _, err := ctl.Resync(t.Context()); err != nil {
		t.Fatal(err)
	}
	q.Via, r.Via = gw(3), gw(4)
	if _, err := ctl.Replace(t.Context(), []Route{p, q, r, s}); err != nil {
		t.Fatal(err)
	}
	if f.bound[f.routes[key{1, q.Prefix}]] != gw(3) || f.bound[f.routes[key{1, r.Prefix}]] != gw(4) {
		t.Fatalf("bound %v routes %v", f.bound, f.routes)
	}
}

// Planning work at a full resolver is counted: 1024 gateways move in pairs,
// each pair onto the same two new neighbors, so no unit fits alone and each
// pass schedules one pair. A pass examines each waiting unit once alone and
// the first two together: 1024 units take 512 passes and at most
// sum(1024-2k+2) unit examinations, about units^2/4.
func TestPlanningWorkAtAFullResolverIsBounded(t *testing.T) {
	const units = 1024
	f, c := newFake(t, 4096, units, 0, 4*units)
	ctl := attach(t, f, c, Ownership{FirstID: 1, LastID: 2 * units, Domains: []uint32{1}})
	via := func(i int) Neighbor {
		return Neighbor{1, netip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, 14: byte((i + 2) >> 8), 15: byte(i + 2)})}
	}
	routes := make([]Route, 2*units)
	for i := range routes {
		a := [16]byte{0x20, 0x01, 0x0d, 0xb8, 0, 1, byte(i >> 8), byte(i)}
		routes[i] = Route{1, netip.PrefixFrom(netip.AddrFrom16(a), 64), via(i / 2), nil}
	}
	if _, err := ctl.Replace(t.Context(), routes); err != nil {
		t.Fatal(err)
	}
	for i := range routes { // gateway i/2's two routes go to new neighbors of pair i/4
		routes[i].Via = via(units + 2*(i/4) + i%2)
	}
	ctl.examined = 0
	if _, err := ctl.Replace(t.Context(), routes); err != nil {
		t.Fatal(err)
	}
	bound := 0
	for k := 0; k < units/2; k++ {
		bound += units - 2*k + 2
	}
	if ctl.examined > bound {
		t.Fatalf("examined %d units, bound %d", ctl.examined, bound)
	}
	t.Logf("examined %d units (bound %d) for %d", ctl.examined, bound, units)
	for i, r := range routes {
		if f.bound[f.routes[key{1, r.Prefix}]] != r.Via {
			t.Fatalf("route %d is not on its new neighbor", i)
		}
	}
}
