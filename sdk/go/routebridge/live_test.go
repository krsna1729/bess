// SPDX-License-Identifier: BSD-3-Clause

//go:build live

// The bridge between real rtnetlink and a live bessd. It changes the routes
// of the network namespace it runs in, so it runs only in a disposable one
// (ROUTEBRIDGE_NETNS=1, for example under `unshare -Urn`) against an idle
// daemon there ($BESS_ROUTER_LIVE):
//
//	unshare -Urn sh -c 'ip link set lo up; bessd ...; \
//	  ROUTEBRIDGE_NETNS=1 BESS_ROUTER_LIVE=127.0.0.1:10514 go test -tags live ./routebridge'
package routebridge

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protodesc"
	pr "google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/dynamicpb"

	"github.com/krsna1729/bess/sdk/go/bess"
	"github.com/krsna1729/bess/sdk/go/router"
)

func ip(t *testing.T, args ...string) {
	t.Helper()
	if out, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
		t.Fatalf("ip %s: %v: %s", strings.Join(args, " "), err, out)
	}
}

func TestLiveBridgeMirrorsTheKernel(t *testing.T) {
	addr := os.Getenv("BESS_ROUTER_LIVE")
	if addr == "" || os.Getenv("ROUTEBRIDGE_NETNS") != "1" {
		t.Skip("needs a disposable network namespace (ROUTEBRIDGE_NETNS=1) and an idle bessd (BESS_ROUTER_LIVE)")
	}
	ctx := t.Context()
	c, err := bess.Dial(addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	schema, err := c.Schema(ctx)
	if err != nil {
		t.Fatal(err)
	}
	files, err := protodesc.NewFiles(schema.GetDescriptors())
	if err != nil {
		t.Fatal(err)
	}
	msg := func(name, text string) proto.Message {
		d, err := files.FindDescriptorByName(pr.FullName("bess.pb." + name))
		if err != nil {
			t.Fatal(err)
		}
		m := dynamicpb.NewMessage(d.(pr.MessageDescriptor))
		if err := protojson.Unmarshal([]byte(text), m); err != nil {
			t.Fatal(err)
		}
		return m
	}
	p, err := bess.NewPipeline(nil).
		Module("rt", "Router", msg("RouterArg", `{"mode":"ROUTE_MODE_DESTINATION","max_next_hops":"64","max_domains":"2",
			"max_ipv4_routes":"16","max_ipv6_routes":"16",
			"interfaces":[{"egress_gate":0,"mac_addr":"02:00:00:00:00:01","addresses":["192.0.2.1/24","2001:db8::1/64"]}]}`)).
		Module("out", "Sink", nil).Connect("rt", 0, "out", 0).
		Entry("rt/next_hops", msg("RouterNextHopIdKey", `{"id":2}`), msg("RouterNextHopValue", `{"egress_gate":0}`)).
		Entry("rt/routes", msg("RouterRouteKey", `{"ipv4":"0.0.0.0","prefix_length":0,"domain":1}`), msg("RouterRouteValue", `{"next_hop_id":2}`)).
		Build()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.ApplyPipeline(ctx, p); err != nil {
		t.Fatal(err)
	}

	ip(t, "link", "add", "d0", "type", "dummy")
	ip(t, "link", "set", "d0", "up")
	ip(t, "addr", "add", "192.0.2.1/24", "dev", "d0")
	ip(t, "addr", "add", "2001:db8::1/64", "dev", "d0", "nodad")
	ip(t, "route", "add", "198.51.100.0/24", "via", "192.0.2.5", "dev", "d0")
	ip(t, "-6", "route", "add", "2001:db8:5::/48", "via", "2001:db8::5", "dev", "d0")

	target, err := router.Discover(ctx, c, "rt", nil)
	if err != nil {
		t.Fatal(err)
	}
	ctl, err := router.Attach(ctx, c, target, router.Ownership{FirstID: 10, LastID: 20, Domains: []uint32{1}})
	if err != nil {
		t.Fatal(err)
	}
	b, err := New(ctl, Config{Table: 254, Domain: 1, Interfaces: map[string]uint32{"d0": 1}})
	if err != nil {
		t.Fatal(err)
	}
	run, cancel := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() { done <- b.Run(run) }()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Error("Run:", err)
		}
	}()
	select {
	case <-b.Ready():
	case err := <-done:
		done <- err // the deferred receive reports it
		t.FailNow()
	case <-time.After(10 * time.Second):
		t.Fatal("no first sync")
	}

	// routes reads domain 1 as prefix -> gateway ("static" for the graph's).
	routes := func() map[string]string {
		snap, err := c.Pipeline(ctx, bess.WithResources("rt/routes", "rt/neighbors"))
		if err != nil {
			t.Fatal(err)
		}
		via, out := map[uint64]string{2: "static"}, map[string]string{}
		var keys, values []proto.Message
		for _, r := range snap.Pipeline.GetResources() {
			for _, e := range r.GetEntries() {
				var k, v proto.Message
				if r.GetName() == "rt/neighbors" {
					k, v = msg("RouterNextHopIdKey", `{}`), msg("RouterNeighborBinding", `{}`)
				} else {
					k, v = msg("RouterRouteKey", `{}`), msg("RouterRouteValue", `{}`)
				}
				if e.GetKey().UnmarshalTo(k) != nil || e.GetValue().UnmarshalTo(v) != nil {
					t.Fatal("undecodable entry")
				}
				if r.GetName() == "rt/neighbors" {
					f := v.ProtoReflect().Descriptor().Fields()
					a := v.ProtoReflect().Get(f.ByName("ipv4")).String() + v.ProtoReflect().Get(f.ByName("ipv6")).String()
					via[k.ProtoReflect().Get(k.ProtoReflect().Descriptor().Fields().ByName("id")).Uint()] = a
					continue
				}
				keys, values = append(keys, k), append(values, v)
			}
		}
		for i, k := range keys {
			f := k.ProtoReflect().Descriptor().Fields()
			if k.ProtoReflect().Get(f.ByName("domain")).Uint() != 1 {
				continue
			}
			a := k.ProtoReflect().Get(f.ByName("ipv4")).String() + k.ProtoReflect().Get(f.ByName("ipv6")).String()
			prefix := netip.PrefixFrom(netip.MustParseAddr(a), int(k.ProtoReflect().Get(f.ByName("prefix_length")).Uint()))
			id := values[i].ProtoReflect().Get(values[i].ProtoReflect().Descriptor().Fields().ByName("next_hop_id")).Uint()
			out[prefix.String()] = via[id]
		}
		return out
	}
	eventually := func(what string, ok func(map[string]string) bool) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for {
			got := routes()
			if ok(got) {
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("%s: router holds %v; bridge %+v", what, got, b.Status())
			}
			time.Sleep(20 * time.Millisecond)
		}
	}

	eventually("the first dump", func(r map[string]string) bool {
		return r["198.51.100.0/24"] == "192.0.2.5" && r["2001:db8:5::/48"] == "2001:db8::5" && r["0.0.0.0/0"] == "static"
	})
	ip(t, "route", "replace", "198.51.100.0/24", "via", "192.0.2.6", "dev", "d0")
	eventually("a replaced gateway", func(r map[string]string) bool { return r["198.51.100.0/24"] == "192.0.2.6" })
	ip(t, "route", "add", "198.51.100.0/24", "via", "192.0.2.7", "dev", "d0", "metric", "10")
	ip(t, "route", "del", "198.51.100.0/24", "via", "192.0.2.6", "dev", "d0")
	eventually("the next metric", func(r map[string]string) bool { return r["198.51.100.0/24"] == "192.0.2.7" })
	ip(t, "-6", "route", "add", "2001:db8:7::/48", "nexthop", "via", "2001:db8::7", "dev", "d0", "nexthop", "via", "2001:db8::8", "dev", "d0")
	ip(t, "-6", "route", "replace", "2001:db8:5::/48", "via", "2001:db8::9", "dev", "d0")
	eventually("IPv6 and no ECMP", func(r map[string]string) bool {
		_, ecmp := r["2001:db8:7::/48"]
		return r["2001:db8:5::/48"] == "2001:db8::9" && !ecmp
	})
	// Removing one sibling leaves one gateway, whether the kernel reported
	// the group as one route or by siblings.
	ip(t, "-6", "route", "del", "2001:db8:7::/48", "via", "2001:db8::8", "dev", "d0")
	eventually("the last sibling", func(r map[string]string) bool { return r["2001:db8:7::/48"] == "2001:db8::7" })
	ip(t, "route", "add", "0.0.0.0/0", "via", "192.0.2.3", "dev", "d0")
	ip(t, "route", "add", "203.0.113.9/32", "dev", "d0")
	eventually("a collision and an on-link host", func(r map[string]string) bool {
		return r["0.0.0.0/0"] == "static" && r["203.0.113.9/32"] == "203.0.113.9"
	})
	if s := b.Status(); len(s.Router.Collisions) != 1 {
		t.Fatalf("status %+v", s)
	}
	ip(t, "link", "set", "d0", "down") // the kernel drops the link's routes
	eventually("a downed link", func(r map[string]string) bool { return len(r) == 1 && r["0.0.0.0/0"] == "static" })
	ip(t, "link", "set", "d0", "up")
	ip(t, "route", "add", "198.51.100.0/24", "via", "192.0.2.5", "dev", "d0")
	eventually("a link back up", func(r map[string]string) bool { return r["198.51.100.0/24"] == "192.0.2.5" })
}

// Dumps complete under steady deletion churn: only a deletion at the address
// a dump datagram ended at restarts one, and a nexthop object no mirrored
// route names restarts none. 20,000 mirrored routes, and every 10 ms one
// route added and deleted in another table, in the mirrored one, or one
// unused nexthop replaced and deleted; 20 dumps each are counted.
func TestLiveDumpsCompleteUnderChurn(t *testing.T) {
	if os.Getenv("ROUTEBRIDGE_NETNS") != "1" {
		t.Skip("needs a disposable network namespace (ROUTEBRIDGE_NETNS=1)")
	}
	ip(t, "link", "add", "c0", "type", "dummy")
	t.Cleanup(func() { _ = exec.Command("ip", "link", "del", "c0").Run() }) // and its routes
	ip(t, "link", "set", "c0", "up")
	ip(t, "addr", "add", "192.0.2.1/24", "dev", "c0")
	var batch strings.Builder
	for i := range 20000 {
		fmt.Fprintf(&batch, "route add 10.%d.%d.0/24 via 192.0.2.5 dev c0\n", i>>8, i&0xff)
	}
	f := filepath.Join(t.TempDir(), "routes")
	if err := os.WriteFile(f, []byte(batch.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	ip(t, "-batch", f)
	b := &Bridge{cfg: Config{Table: 254, Domain: 1, Interfaces: map[string]uint32{"c0": 1}},
		check: func(router.Route) error { return nil }}
	for _, table := range []string{"100", "254", "nexthop"} {
		ctx, cancel := context.WithCancel(t.Context())
		churned := make(chan int)
		go func() {
			n := 0
			for ctx.Err() == nil {
				add := []string{"route", "add", "203.0.113.0/24", "via", "192.0.2.6", "dev", "c0", "table", table}
				del := []string{"route", "del", "203.0.113.0/24", "table", table}
				if table == "nexthop" {
					id := fmt.Sprint(1000 + n)
					add = []string{"nexthop", "replace", "id", id, "via", "192.0.2.6", "dev", "c0"}
					del = []string{"nexthop", "del", "id", id}
				}
				_ = exec.Command("ip", add...).Run()
				time.Sleep(5 * time.Millisecond)
				_ = exec.Command("ip", del...).Run()
				n++
				time.Sleep(5 * time.Millisecond)
			}
			churned <- n
		}()
		completed, restarted := 0, 0
		for range 20 {
			s, err := openSocket()
			if err != nil {
				t.Fatal(err)
			}
			rib, _, err := b.snapshot(ctx, s)
			s.close()
			switch {
			case err == nil && rib.n >= 20000:
				completed++
			case errors.Is(err, errIncomplete):
				restarted++
			default:
				t.Fatalf("table %s: %v (held %d)", table, err, rib.n)
			}
		}
		cancel()
		deletions := <-churned
		t.Logf("table %s: %d of 20 dumps completed, %d restarted, %d deletions meanwhile", table, completed, restarted, deletions)
		if completed < 18 {
			t.Fatalf("table %s: only %d of 20 dumps completed", table, completed)
		}
	}
}

// An IPv6 deletion of a route a dump already sent, then another change,
// makes Linux walk the tree again past as many routes as it sent, skipping a
// survivor: such a dump is read again, and no accepted one misses an
// untouched route. 20,000 mirrored /32s; one withdrawal and one addition
// during each of 40 dumps; the same churn in another table restarts none.
func TestLiveIPv6DumpsMissNoSurvivor(t *testing.T) {
	if os.Getenv("ROUTEBRIDGE_NETNS") != "1" {
		t.Skip("needs a disposable network namespace (ROUTEBRIDGE_NETNS=1)")
	}
	const n = 20000
	ip(t, "link", "add", "v0", "type", "dummy")
	t.Cleanup(func() { _ = exec.Command("ip", "link", "del", "v0").Run() }) // and its routes
	ip(t, "link", "set", "v0", "up")
	ip(t, "-6", "addr", "add", "2001:db8:ffff::1/64", "dev", "v0", "nodad")
	var batch strings.Builder
	for i := range n {
		fmt.Fprintf(&batch, "route add 2400:%x::/32 via 2001:db8:ffff::5 dev v0\n", i+1)
	}
	f := filepath.Join(t.TempDir(), "routes")
	if err := os.WriteFile(f, []byte(batch.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	ip(t, "-6", "-batch", f)
	feed := exec.Command("ip", "-6", "-batch", "-")
	w, err := feed.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := feed.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = w.Close(); _ = feed.Wait() }()
	b := &Bridge{cfg: Config{Table: 254, Domain: 1, Interfaces: map[string]uint32{"v0": 1}},
		check: func(router.Route) error { return nil }}
	for _, table := range []string{"100", "254"} {
		accepted, restarted := 0, 0
		for round := range 40 {
			s, err := openSocket()
			if err != nil {
				t.Fatal(err)
			}
			done := make(chan struct{})
			go func() {
				defer close(done)
				time.Sleep(time.Duration(2+round%8) * time.Millisecond)
				if table == "254" {
					fmt.Fprintf(w, "route del 2400:%x::/32 via 2001:db8:ffff::5 dev v0\n", round+1)
				} else {
					fmt.Fprintf(w, "route add 2500:%x::/32 via 2001:db8:ffff::5 dev v0 table 100\nroute del 2500:%x::/32 table 100\n", round+1, round+1)
				}
				fmt.Fprintf(w, "route add 2600:%x::/32 via 2001:db8:ffff::5 dev v0 table %s\n", round+1, table)
			}()
			rib, _, err := b.snapshot(t.Context(), s)
			_ = s.close()
			<-done
			time.Sleep(20 * time.Millisecond)
			if errors.Is(err, errIncomplete) {
				restarted++
				continue
			}
			if err != nil {
				t.Fatal(err)
			}
			accepted++
			for i := 40; i < n; i++ { // never touched: the 254 case withdraws 2400:1:: to 2400:28::
				if p := netip.MustParsePrefix(fmt.Sprintf("2400:%x::/32", i+1)); rib.routes[p] == nil {
					t.Fatalf("table %s round %d: the dump missed untouched %s", table, round, p)
				}
			}
		}
		t.Logf("table %s: %d of 40 dumps accepted, %d restarted", table, accepted, restarted)
		if table == "100" && accepted < 36 {
			t.Fatalf("churn in another table restarted %d of 40 dumps", restarted)
		}
	}
}

// A route added behind an IPv6 dump's position and withdrawn before it ends,
// then another change, skips a survivor just the same: Linux counted it.
// 20,000 mirrored /48s; 30 dumps, each with 2001:db7::/48 added, withdrawn
// 3 ms later, and 2001:dba::/48 added.
func TestLiveIPv6TransientRoutesAreCounted(t *testing.T) {
	if os.Getenv("ROUTEBRIDGE_NETNS") != "1" {
		t.Skip("needs a disposable network namespace (ROUTEBRIDGE_NETNS=1)")
	}
	const n = 20000
	ip(t, "link", "add", "t0", "type", "dummy")
	t.Cleanup(func() { _ = exec.Command("ip", "link", "del", "t0").Run() })
	ip(t, "link", "set", "t0", "up")
	ip(t, "addr", "add", "2001:db8:1::1/64", "dev", "t0", "nodad")
	var batch strings.Builder
	for i := range n {
		fmt.Fprintf(&batch, "route add 2001:db9:%x::/48 via 2001:db8:1::5 dev t0\n", i+1)
	}
	f := filepath.Join(t.TempDir(), "routes")
	if err := os.WriteFile(f, []byte(batch.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	ip(t, "-6", "-batch", f)
	b := &Bridge{cfg: Config{Table: 254, Domain: 1, Interfaces: map[string]uint32{"t0": 1}},
		check: func(router.Route) error { return nil }}
	accepted, restarted := 0, 0
	for range 30 {
		s, err := openSocket()
		if err != nil {
			t.Fatal(err)
		}
		done := make(chan struct{})
		go func() {
			defer close(done)
			time.Sleep(3 * time.Millisecond)
			_ = exec.Command("ip", "-6", "route", "add", "2001:db7::/48", "via", "2001:db8:1::5", "dev", "t0").Run()
			time.Sleep(3 * time.Millisecond)
			_ = exec.Command("ip", "-6", "route", "del", "2001:db7::/48").Run()
			_ = exec.Command("ip", "-6", "route", "add", "2001:dba::/48", "via", "2001:db8:1::5", "dev", "t0").Run()
		}()
		rib, _, err := b.snapshot(t.Context(), s)
		<-done
		_ = s.close()
		_ = exec.Command("ip", "-6", "route", "del", "2001:dba::/48").Run()
		if errors.Is(err, errIncomplete) {
			restarted++
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		accepted++
		for i := range n {
			if p := netip.MustParsePrefix(fmt.Sprintf("2001:db9:%x::/48", i+1)); rib.routes[p] == nil {
				t.Fatalf("the dump missed untouched %s", p)
			}
		}
	}
	t.Logf("%d of 30 dumps accepted, %d restarted", accepted, restarted)
}
