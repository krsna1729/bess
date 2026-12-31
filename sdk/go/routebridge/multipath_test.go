// SPDX-License-Identifier: BSD-3-Clause

package routebridge

import (
	"encoding/binary"
	"math/rand/v2"
	"net/netip"
	"slices"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/krsna1729/bess/sdk/go/router"
)

// nh is one rtnexthop: weight, interface, gateway ("" for none) and flags.
type nh struct {
	weight int
	oif    int
	gw     string
	flags  byte
	extra  []byte // more attributes
}

func rtnexthop(h nh) []byte {
	b := make([]byte, rtnexthopLen)
	b[2], b[3] = h.flags, byte(h.weight-1)
	binary.NativeEndian.PutUint32(b[4:], uint32(h.oif))
	if h.gw != "" {
		b = append(b, attr(unix.RTA_GATEWAY, netip.MustParseAddr(h.gw).AsSlice())...)
	}
	b = append(b, h.extra...)
	binary.NativeEndian.PutUint16(b, uint16(len(b)))
	return b
}

func multipath(prefix string, priority uint32, hops ...nh) []byte {
	var list []byte
	for _, h := range hops {
		list = append(list, rtnexthop(h)...)
	}
	return append(rtmsg(spec{prefix: prefix, priority: priority}), attr(unix.RTA_MULTIPATH, list)...)
}

func parsed(t *testing.T, typ, flags uint16, msgs ...[]byte) []event {
	t.Helper()
	var data []byte
	for _, m := range msgs {
		data = append(data, nlmsg(typ, flags, 0, m)...)
	}
	evs, _, _, err := parse(data, 0)
	if err != nil {
		t.Fatal(err)
	}
	return evs
}

func ecmpBridge() *Bridge {
	b := testBridge()
	b.ecmp, b.check = true, func(router.Route) error { return nil }
	return b
}

func path(iface uint32, gw string, weight uint32) router.Path {
	return router.Path{Neighbor: router.Neighbor{Interface: iface, Address: netip.MustParseAddr(gw)}, Weight: weight}
}

// A multipath route is installed with the weights of its live next hops, on
// either family; one live next hop is a plain route; what the router cannot
// do for any live one withdraws the prefix.
func TestMultipathRoutes(t *testing.T) {
	const p4, p6 = "198.51.100.0/24", "2001:db8:5::/48"
	via := attr(unix.RTA_VIA, append([]byte{10, 0}, make([]byte, 16)...))
	for name, tc := range map[string]struct {
		prefix string
		hops   []nh
		want   []router.Path // nil: withdrawn; one: a plain route
	}{
		"IPv4": {p4, []nh{{1, 2, "192.0.2.5", 0, nil}, {1, 3, "192.0.3.5", 0, nil}}, []router.Path{path(1, "192.0.2.5", 1), path(2, "192.0.3.5", 1)}},
		"IPv6": {p6, []nh{{1, 2, "2001:db8::5", 0, nil}, {4, 3, "fe80::5", 0, nil}}, []router.Path{path(1, "2001:db8::5", 1), path(2, "fe80::5", 4)}},
		"the largest weight": {p4, []nh{{256, 2, "192.0.2.5", 0, nil}, {128, 3, "192.0.3.5", 0, nil}},
			[]router.Path{path(1, "192.0.2.5", 256), path(2, "192.0.3.5", 128)}},
		"a dead next hop": {p4, []nh{{1, 2, "192.0.2.5", 0, nil}, {9, 9, "192.0.3.5", unix.RTNH_F_DEAD | unix.RTNH_F_LINKDOWN, nil}, {2, 3, "192.0.3.6", 0, nil}},
			[]router.Path{path(1, "192.0.2.5", 1), path(2, "192.0.3.6", 2)}},
		"one live next hop":          {p6, []nh{{1, 2, "2001:db8::5", unix.RTNH_F_DEAD, nil}, {4, 3, "2001:db8::6", 0, nil}}, []router.Path{path(2, "2001:db8::6", 1)}},
		"no carrier, still used":     {p4, []nh{{1, 2, "192.0.2.5", unix.RTNH_F_LINKDOWN, nil}, {1, 3, "192.0.3.5", 0, nil}}, []router.Path{path(1, "192.0.2.5", 1), path(2, "192.0.3.5", 1)}},
		"an on-link host":            {"203.0.113.9/32", []nh{{1, 2, "", 0, nil}, {1, 3, "", 0, nil}}, []router.Path{path(1, "203.0.113.9", 1), path(2, "203.0.113.9", 1)}},
		"another attribute":          {p4, []nh{{1, 2, "192.0.2.5", 0, attr(unix.RTA_FLOW, u32(7))}, {1, 3, "192.0.3.5", 0, nil}}, []router.Path{path(1, "192.0.2.5", 1), path(2, "192.0.3.5", 1)}},
		"a dead one of another kind": {p4, []nh{{1, 2, "192.0.2.5", 0, nil}, {1, 3, "", unix.RTNH_F_DEAD, via}}, []router.Path{path(1, "192.0.2.5", 1)}},

		"every next hop dead":       {p4, []nh{{1, 2, "192.0.2.5", unix.RTNH_F_DEAD, nil}, {1, 3, "192.0.3.5", unix.RTNH_F_DEAD, nil}}, nil},
		"an unmapped interface":     {p4, []nh{{1, 2, "192.0.2.5", 0, nil}, {1, 9, "192.0.3.5", 0, nil}}, nil},
		"an unmapped one first":     {p4, []nh{{1, 9, "192.0.2.5", 0, nil}, {1, 2, "192.0.3.5", 0, nil}}, nil},
		"a connected subnet":        {p4, []nh{{1, 2, "192.0.2.5", 0, nil}, {1, 3, "", 0, nil}}, nil},
		"a gateway of another kind": {p4, []nh{{1, 2, "192.0.2.5", 0, nil}, {1, 3, "", 0, via}}, nil},
		"an encapsulation":          {p6, []nh{{1, 2, "2001:db8::5", 0, nil}, {1, 3, "2001:db8::6", 0, attr(unix.RTA_ENCAP, make([]byte, 4))}}, nil},
	} {
		t.Run(name, func(t *testing.T) {
			b := ecmpBridge()
			b.must(t, parsed(t, unix.RTM_NEWROUTE, 0, multipath(tc.prefix, 50, tc.hops...)))
			got, ok := b.best(netip.MustParsePrefix(tc.prefix))
			want := target{paths: tc.want}
			if len(tc.want) == 1 {
				want = target{Neighbor: tc.want[0].Neighbor}
			}
			if ok != (tc.want != nil) || (ok && !got.equal(want)) {
				t.Fatalf("%v %v, want %v", got, ok, want)
			}
			b.ecmp = false // no owned groups: a multipath route is withdrawn
			if got, ok := b.best(netip.MustParsePrefix(tc.prefix)); ok {
				t.Fatalf("installed %v without groups", got)
			}
		})
	}
	// The router's refusal, of a set it cannot hold, withdraws.
	b := ecmpBridge()
	b.check = func(r router.Route) error {
		if len(r.Paths) != 0 {
			return unix.EINVAL
		}
		return nil
	}
	b.must(t, parsed(t, unix.RTM_NEWROUTE, 0, multipath(p4, 50, nh{1, 2, "192.0.2.5", 0, nil}, nh{1, 3, "192.0.3.5", 0, nil})))
	if len(b.wanted) != 0 {
		t.Fatalf("wanted %v", b.wanted)
	}
	// A route of only dead next hops gives way to the next metric, as in Linux.
	b = ecmpBridge()
	b.must(t, parsed(t, unix.RTM_NEWROUTE, 0, multipath(p4, 50, nh{1, 2, "192.0.2.5", unix.RTNH_F_DEAD, nil}, nh{1, 3, "192.0.3.5", unix.RTNH_F_DEAD, nil})))
	want(t, b.must(t, events(t, unix.RTM_NEWROUTE, 0, spec{prefix: p4, gateway: "192.0.2.7", oif: 2, priority: 100})), false, "192.0.2.7")
}

// Two routes of one metric are not one multipath route, whatever each is.
func TestAppendedRoutesAreNotMultipath(t *testing.T) {
	const p = "198.51.100.0/24"
	group := multipath(p, 50, nh{1, 2, "192.0.2.5", 0, nil}, nh{1, 3, "192.0.3.5", 0, nil})
	single := rtmsg(spec{prefix: p, gateway: "192.0.2.5", oif: 2, priority: 50})
	other := rtmsg(spec{prefix: p, gateway: "192.0.2.6", oif: 2, priority: 50})
	for _, pair := range [][][]byte{{group, single}, {single, group}, {single, other}} {
		b := ecmpBridge()
		b.must(t, parsed(t, unix.RTM_NEWROUTE, 0, pair[0]))
		if len(b.wanted) != 1 {
			t.Fatal("the first was not installed")
		}
		want(t, b.must(t, parsed(t, unix.RTM_NEWROUTE, 0, pair[1])), true, "")
		if got := b.must(t, parsed(t, unix.RTM_DELROUTE, 0, pair[1])); len(got) != 1 || got[0].Withdraw {
			t.Fatalf("the first did not return: %+v", got)
		}
	}
}

// An IPv4 multipath route is one alias and folds without a dump; IPv6 reports
// siblings apart, so a change beside one still asks for it, and so do both
// without owned groups.
func TestIPv4MultipathChangesFold(t *testing.T) {
	const p = "198.51.100.0/24"
	b := ecmpBridge()
	single := rtmsg(spec{prefix: p, gateway: "192.0.2.5", oif: 2, priority: 50})
	two := multipath(p, 50, nh{1, 2, "192.0.2.5", 0, nil}, nh{1, 3, "192.0.3.5", 0, nil})
	three := multipath(p, 50, nh{1, 2, "192.0.2.5", 0, nil}, nh{1, 3, "192.0.3.5", 0, nil}, nh{1, 3, "192.0.3.6", 0, nil})
	b.must(t, parsed(t, unix.RTM_NEWROUTE, 0, single))
	for _, m := range [][]byte{two, three, two, single, three} {
		got := b.must(t, parsed(t, unix.RTM_NEWROUTE, unix.NLM_F_REPLACE, m))
		if len(got) != 1 || got[0].Withdraw || b.rib.n != 1 {
			t.Fatalf("%+v, %d held", got, b.rib.n)
		}
	}
	if got := b.must(t, parsed(t, unix.RTM_DELROUTE, 0, three)); len(got) != 1 || !got[0].Withdraw || b.rib.n != 0 {
		t.Fatalf("%+v, %d held", got, b.rib.n)
	}
	b = ecmpBridge()
	b.must(t, parsed(t, unix.RTM_NEWROUTE, 0, single))
	b.ecmp = false
	if _, ambiguous := b.changes(parsed(t, unix.RTM_NEWROUTE, unix.NLM_F_REPLACE, two)); !ambiguous {
		t.Fatal("folded without owned groups")
	}
	const p6 = "2001:db8:5::/48"
	b = ecmpBridge()
	b.must(t, parsed(t, unix.RTM_NEWROUTE, 0, rtmsg(spec{prefix: p6, gateway: "2001:db8::5", oif: 2, priority: 50})))
	if _, ambiguous := b.changes(parsed(t, unix.RTM_NEWROUTE, 0, multipath(p6, 50, nh{1, 2, "2001:db8::6", 0, nil}, nh{1, 2, "2001:db8::5", 0, nil}))); !ambiguous {
		t.Fatal("placed an IPv6 sibling")
	}
}

// A route through a nexthop-object group reports the group's members, and is
// read again when the group changes.
func TestNexthopGroupRoutes(t *testing.T) {
	b := ecmpBridge()
	m := append(multipath("198.51.100.0/24", 50, nh{3, 2, "192.0.2.5", 0, nil}, nh{1, 3, "192.0.3.5", 0, nil}), attr(rtaNHID, u32(10))...)
	b.must(t, parsed(t, unix.RTM_NEWROUTE, 0, m))
	if w := b.wanted[netip.MustParsePrefix("198.51.100.0/24")]; !slices.Equal(w.paths, []router.Path{path(1, "192.0.2.5", 3), path(2, "192.0.3.5", 1)}) {
		t.Fatalf("wanted %v", w)
	}
	group := nlmsg(unix.RTM_NEWNEXTHOP, unix.NLM_F_REPLACE, 0, append(make([]byte, 8), attr(unix.NHA_ID, u32(10))...))
	evs, _, _, err := parse(group, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, ambiguous := b.changes(evs); !ambiguous {
		t.Fatal("a changed group did not ask for a dump")
	}
}

// A malformed list withdraws its own prefix and nothing else; no input reads
// out of bounds.
func TestMalformedMultipath(t *testing.T) {
	good := slices.Concat(rtnexthop(nh{1, 2, "192.0.2.5", 0, nil}), rtnexthop(nh{2, 3, "192.0.3.5", 0, nil}))
	length := func(b []byte, at int, n uint16) []byte {
		b = slices.Clone(b)
		binary.NativeEndian.PutUint16(b[at:], n)
		return b
	}
	for name, list := range map[string][]byte{
		"zero length": length(good, 0, 0), "below the header": length(good, 0, 7), "past the end": length(good, 16, 17),
		"a short tail": append(slices.Clone(good), 0, 0, 0, 0), "attribute of length 0": length(good, 8, 0), "attribute of length 3": length(good, 8, 3),
		"attribute past its next hop": length(good, 8, 9), "a short gateway": length(good, 8, 7), "half an attribute": length(good, 0, 10),
		"an IPv6 gateway": rtnexthop(nh{1, 2, "2001:db8::5", 0, nil}),
	} {
		if hops, ok := parseMultipath(list, 4); ok {
			t.Errorf("%s: accepted as %v", name, hops)
		}
		m := append(rtmsg(spec{prefix: "198.51.100.0/24"}), attr(unix.RTA_MULTIPATH, list)...)
		b := ecmpBridge()
		got := b.must(t, parsed(t, unix.RTM_NEWROUTE, 0, m, rtmsg(spec{prefix: "203.0.113.0/24", gateway: "192.0.2.5", oif: 2})))
		if len(got) != 1 || got[0].Withdraw || got[0].Route.Prefix.String() != "203.0.113.0/24" {
			t.Errorf("%s: %+v", name, got)
		}
	}
	if hops, ok := parseMultipath(good, 4); !ok || len(hops) != 2 || hops[1].Weight != 2 || hops[1].OIF != 3 {
		t.Fatalf("%v %v", hops, ok)
	}
	for n := range len(good) { // cut anywhere but between next hops
		if _, ok := parseMultipath(slices.Clone(good[:n:n]), 4); ok != (n == 0 || n == 16) {
			t.Errorf("cut at %d: accepted %v", n, ok)
		}
	}
	r := rand.New(rand.NewPCG(1, 1))
	for range 200000 {
		b := slices.Clone(good)
		for range 1 + r.IntN(4) {
			b[r.IntN(len(b))] = byte(r.IntN(256) >> r.IntN(8))
		}
		n := r.IntN(len(b) + 1)
		hops, ok := parseMultipath(b[:n:n], []int{4, 16}[r.IntN(2)])
		for _, h := range hops {
			if ok && (h.Weight == 0 || h.Weight > 256) {
				t.Fatalf("weight %d", h.Weight)
			}
		}
	}
}
