// SPDX-License-Identifier: BSD-3-Clause

//go:build live

package routebridge

import (
	"context"
	"fmt"
	"maps"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/krsna1729/bess/sdk/go/bess"
	"github.com/krsna1729/bess/sdk/go/router"
)

// run starts b and returns what stops it.
func (l *liveGroups) run(b *Bridge) (stop func()) {
	ctx, cancel := context.WithCancel(l.t.Context())
	done := make(chan error, 1)
	go func() { done <- b.Run(ctx) }()
	return func() {
		cancel()
		if err := <-done; err != nil {
			l.t.Error("Run:", err)
		}
	}
}

// within waits until prefix goes to via, and returns how long it took.
func (l *liveGroups) within(limit time.Duration, prefix, via string) time.Duration {
	l.t.Helper()
	start := time.Now()
	for {
		got, _ := l.routes()
		if took := time.Since(start); got[prefix] == via {
			return took
		} else if took > limit {
			l.t.Fatalf("%s goes to %q after %v, want %q: %v", prefix, got[prefix], took, via, got)
		}
		time.Sleep(time.Millisecond)
	}
}

// other is another writer with n bindings, not yet written.
func (l *liveGroups) other(n uint32) (*router.Controller, []router.Route) {
	l.t.Helper()
	target, err := router.Discover(l.t.Context(), l.c, l.name, nil)
	if err != nil {
		l.t.Fatal(err)
	}
	ctl, err := router.Attach(l.t.Context(), l.c, target, router.Ownership{FirstID: 41, LastID: 60, Domains: []uint32{0}})
	if err != nil {
		l.t.Fatal(err)
	}
	var routes []router.Route
	for i := range n {
		routes = append(routes, router.Route{Prefix: netip.PrefixFrom(netip.AddrFrom4([4]byte{198, 19, byte(i), 0}), 24),
			Via: router.Neighbor{Interface: 1, Address: netip.AddrFrom4([4]byte{192, 0, 21, byte(100 + i)})}})
	}
	return ctl, routes
}

// A route that the router has no group, no id or no resolver room for delays
// no other: 4 s into the shortage, changes of a plain route still arrive at
// once. The starved route is written as soon as Linux withdraws one that has
// what it lacks, and within the reread interval when another writer releases it.
func TestLiveAShortageDelaysNothing(t *testing.T) {
	l := newLiveGroups(t, "short")
	twoLinks(t)
	const plain, holder, starved = "198.18.1.0/24", "198.18.2.0/24", "198.18.3.0/24"
	const a, b, c, d = "192.0.21.5", "192.0.21.6", "192.0.22.5", "192.0.22.6"
	set := func(p, second string) []string {
		return []string{"route", "replace", p, "nexthop", "via", a, "dev", "m1", "nexthop", "via", second, "dev", "m2"}
	}
	one := func(p, gw string) []string { return []string{"route", "replace", p, "via", gw} }
	for _, tc := range []struct {
		name         string
		own          router.Ownership
		holds, wants []string
		via          string
		others       uint32 // bindings of another writer
	}{
		{"owned groups", router.Ownership{FirstID: 10, LastID: 40, FirstGroup: 2, LastGroup: 2}, set(holder, c), set(starved, d), a + " " + d, 0},
		{"owned ids", router.Ownership{FirstID: 10, LastID: 12}, one(holder, c), one(starved, d), d, 0},
		{"resolver", router.Ownership{FirstID: 10, LastID: 40}, one(holder, c), one(starved, d), d, 9},
	} {
		t.Run(tc.name, func(t *testing.T) {
			outer := l.t
			l.t = t
			defer func() { l.t = outer }()
			ctl, routes := l.other(tc.others)
			if _, err := ctl.Replace(t.Context(), routes); err != nil {
				t.Fatal(err)
			}
			// Both gateways of the plain route stay bound: no change waits for one.
			ip(t, one(plain, a)...)
			ip(t, one("198.18.4.0/24", a)...)
			ip(t, one("198.18.5.0/24", b)...)
			ip(t, tc.holds...)
			tc.own.Domains = []uint32{1}
			br, _ := l.attachOwning(tc.own)
			stop := l.run(br)
			defer func() {
				for _, p := range []string{plain, "198.18.4.0/24", "198.18.5.0/24", starved} {
					ip(t, "route", "del", p)
				}
				l.within(5*time.Second, plain, "")
				l.within(5*time.Second, "198.18.4.0/24", "")
				stop()
				if _, err := ctl.Replace(t.Context(), nil); err != nil {
					t.Error(err)
				}
			}()
			<-br.Ready()
			ip(t, tc.wants...)
			time.Sleep(4 * time.Second)
			if s := br.Status(); s.Router.Starved != 1 || !strings.Contains(s.Router.Shortage, tc.name) || s.LastError != "" {
				t.Errorf("status %+v", s)
			}
			var worst time.Duration
			for i := range 8 {
				gw := []string{b, a}[i%2]
				ip(t, one(plain, gw)...)
				worst = max(worst, l.within(20*time.Second, plain, gw))
			}
			if t.Logf("the slowest of 8 changes took %v", worst); worst > 500*time.Millisecond {
				t.Errorf("a change took %v beside a shortage", worst)
			}
			if tc.others != 0 { // another writer's room is found by a reread
				if _, err := ctl.Replace(t.Context(), routes[1:]); err != nil {
					t.Fatal(err)
				}
				t.Logf("room another writer released was used after %v", l.within(starveMax+time.Second, starved, tc.via))
				ip(t, "route", "del", holder)
			} else {
				ip(t, "route", "del", holder)
				if took := l.within(20*time.Second, starved, tc.via); took > 500*time.Millisecond {
					t.Errorf("released room was used after %v", took)
				}
			}
			l.within(5*time.Second, holder, "")
			if s := br.Status(); s.Router.Starved != 0 || s.Router.Shortage != "" {
				t.Errorf("status %+v", s)
			}
		})
	}
}

// A full route table delays no change of a route that is in it: 4 s into the
// shortage they still arrive at once, and the route without room is written as
// soon as Linux withdraws another.
func TestLiveAFullTableDelaysNothing(t *testing.T) {
	l := newLiveGroups(t, "full") // room for 16 IPv4 routes
	twoLinks(t)
	const a, b = "192.0.21.5", "192.0.21.6"
	net := func(i int) string { return fmt.Sprintf("198.18.%d.0/24", i) }
	for i := range 16 {
		ip(t, "route", "add", net(i), "via", []string{a, b}[i%2])
	}
	br, _ := l.attachOwning(router.Ownership{FirstID: 10, LastID: 40, Domains: []uint32{1}})
	defer l.run(br)()
	<-br.Ready()
	ip(t, "route", "add", net(16), "via", a)
	time.Sleep(4 * time.Second)
	if s := br.Status(); s.Router.Starved != 1 || !strings.Contains(s.Router.Shortage, "IPv4 route table") || s.LastError != "" {
		t.Errorf("status %+v", s)
	}
	var worst time.Duration
	for i := range 8 {
		gw := []string{b, a}[i%2]
		ip(t, "route", "replace", net(0), "via", gw)
		worst = max(worst, l.within(20*time.Second, net(0), gw))
	}
	if t.Logf("the slowest of 8 changes took %v", worst); worst > 500*time.Millisecond {
		t.Errorf("a change took %v beside a full table", worst)
	}
	ip(t, "route", "del", net(1))
	if took := l.within(20*time.Second, net(16), a); took > 500*time.Millisecond {
		t.Errorf("released room was used after %v", took)
	}
	if s := br.Status(); s.Router.Starved != 0 || s.Router.Shortage != "" {
		t.Errorf("status %+v", s)
	}
}

// A bridge restarted without its group range leaves the groups, their
// bindings and their routes, and writes every other route; restarted with the
// range, it takes them back.
func TestLiveGroupsLeftBehind(t *testing.T) {
	l := newLiveGroups(t, "left")
	twoLinks(t)
	const p, q = "198.18.0.0/24", "198.18.1.0/24"
	const a, b, c = "192.0.21.5", "192.0.22.5", "192.0.22.6"
	ip(t, "route", "add", p, "nexthop", "via", a, "dev", "m1", "nexthop", "via", b, "dev", "m2")
	br, _ := l.attach()
	stop := l.run(br)
	l.within(5*time.Second, p, a+" "+b)
	stop()

	br, _ = l.attachOwning(router.Ownership{FirstID: 10, LastID: 60, Domains: []uint32{1}})
	stop = l.run(br)
	ip(t, "route", "add", q, "via", c)
	l.within(5*time.Second, q, c)
	ip(t, "route", "replace", q, "via", b)
	l.within(5*time.Second, q, b)
	l.within(0, p, a+" "+b)
	if s := br.Status(); s.Router.ForeignGroups != 1 || s.LastError != "" {
		t.Errorf("status %+v", s)
	}
	stop()

	ip(t, "route", "del", p)
	br, _ = l.attach()
	stop = l.run(br)
	defer stop()
	l.eventually("the range owned again", br, map[string]string{q: b})
}

// quiet checks that for half a second no transaction is sent on l's client and
// the router's tables stay as they are. The daemon's resource generation would
// not do: it counts every Router's writes, and each gateway that does not
// answer, also one an earlier test left bound, is a write of its own Router
// about every 8 s, as it becomes unreachable and is tried again.
func (l *liveGroups) quiet(when string) {
	l.t.Helper()
	before, sent := l.contents(), l.sent.Load()
	time.Sleep(500 * time.Millisecond)
	after, n := l.contents(), l.sent.Load()-sent
	if n == 0 && maps.Equal(before, after) {
		return
	}
	l.t.Errorf("%d transactions sent in half a second %s", n, when)
	for k, v := range before {
		if after[k] != v {
			l.t.Logf("- %s: %s", k, v)
		}
	}
	for k, v := range after {
		if before[k] != v {
			l.t.Logf("+ %s: %s", k, v)
		}
	}
}

// contents is every entry of the router's tables by table and key.
func (l *liveGroups) contents() map[string]string {
	l.t.Helper()
	snap, err := l.c.Pipeline(l.t.Context(), bess.WithResources(l.name+"/routes", l.name+"/neighbors", l.name+"/groups"))
	if err != nil {
		l.t.Fatal(err)
	}
	out := map[string]string{}
	for _, r := range snap.Pipeline.GetResources() {
		for _, e := range r.GetEntries() {
			out[fmt.Sprint(r.GetName(), " ", l.fields(e.GetKey()))] = fmt.Sprint(l.fields(e.GetValue()))
		}
	}
	return out
}

// A multipath route starving over the gateway that another route waits for does
// not take it away: the wait ends with its time, and nothing is written
// meanwhile or after.
func TestLiveAWaitEndsBesideAShortage(t *testing.T) {
	l := newLiveGroups(t, "wait")
	twoLinks(t)
	const p, q, s = "198.18.1.0/24", "198.18.2.0/24", "198.18.3.0/24"
	const five, six, seven = "192.0.21.5", "192.0.21.6", "192.0.21.7"
	other, routes := l.other(9) // of 12 bindings
	if _, err := other.Replace(t.Context(), routes); err != nil {
		t.Fatal(err)
	}
	ip(t, "route", "add", p, "via", five)
	ip(t, "route", "add", q, "via", six)
	br, _ := l.attachOwning(router.Ownership{FirstID: 10, LastID: 40, Domains: []uint32{1}, FirstGroup: 2, LastGroup: 7})
	stop := l.run(br)
	defer stop()
	<-br.Ready()
	ip(t, "route", "add", s, "nexthop", "via", seven, "dev", "m1", "nexthop", "via", "192.0.22.5", "dev", "m2", "nexthop", "via", "192.0.22.6", "dev", "m2")
	for deadline := time.Now().Add(5 * time.Second); br.Status().Router.Starved != 1; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("status %+v", br.Status())
		}
	}
	ip(t, "route", "replace", q, "via", seven)
	for deadline := time.Now().Add(time.Second); br.Status().Router.Waiting != 1; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("status %+v", br.Status())
		}
	}
	time.Sleep(100 * time.Millisecond)
	l.quiet("of waiting")
	t.Logf("the wait ended after %v more", l.within(ResolveWait+time.Second, q, seven))
	time.Sleep(200 * time.Millisecond)
	l.quiet("after the wait")
	if s := br.Status(); s.Router.Waiting != 0 || s.LastError != "" {
		t.Errorf("status %+v", s)
	}
}
