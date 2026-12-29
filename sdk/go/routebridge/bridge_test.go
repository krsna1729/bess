// SPDX-License-Identifier: BSD-3-Clause

package routebridge

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"slices"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/krsna1729/bess/sdk/go/router"
)

func attr(typ uint16, v []byte) []byte {
	b := make([]byte, (4+len(v)+3)&^3)
	binary.NativeEndian.PutUint16(b, uint16(4+len(v)))
	binary.NativeEndian.PutUint16(b[2:], typ)
	copy(b[4:], v)
	return b
}

func u32(v uint32) []byte { return binary.NativeEndian.AppendUint32(nil, v) }

func nlmsg(typ, flags uint16, seq uint32, payload []byte) []byte {
	b := make([]byte, headerLen, headerLen+len(payload)+3)
	binary.NativeEndian.PutUint32(b, uint32(headerLen+len(payload)))
	binary.NativeEndian.PutUint16(b[4:], typ)
	binary.NativeEndian.PutUint16(b[6:], flags)
	binary.NativeEndian.PutUint32(b[8:], seq)
	b = append(b, payload...)
	for len(b)%4 != 0 {
		b = append(b, 0)
	}
	return b
}

type spec struct {
	prefix, gateway string
	oif             int
	priority        uint32
	typ, tos, proto uint8
	multipath       bool
}

func rtmsg(s spec) []byte {
	p := netip.MustParsePrefix(s.prefix)
	family := byte(unix.AF_INET)
	if p.Addr().Is6() {
		family = unix.AF_INET6
	}
	typ := s.typ
	if typ == 0 {
		typ = unix.RTN_UNICAST
	}
	b := []byte{family, byte(p.Bits()), 0, s.tos, 254, s.proto, 0, typ, 0, 0, 0, 0}
	b = append(b, attr(unix.RTA_DST, p.Addr().AsSlice())...)
	if s.gateway != "" {
		b = append(b, attr(unix.RTA_GATEWAY, netip.MustParseAddr(s.gateway).AsSlice())...)
	}
	b = append(b, attr(unix.RTA_OIF, u32(uint32(s.oif)))...)
	b = append(b, attr(unix.RTA_PRIORITY, u32(s.priority))...)
	if s.multipath {
		b = append(b, attr(unix.RTA_MULTIPATH, make([]byte, 8))...)
	}
	return b
}

func events(t *testing.T, typ, flags uint16, specs ...spec) []event {
	t.Helper()
	var data []byte
	for _, s := range specs {
		data = append(data, nlmsg(typ, flags, 0, rtmsg(s))...)
	}
	evs, _, _, err := parse(data, 0)
	if err != nil {
		t.Fatal(err)
	}
	return evs
}

func TestAnIncompleteDumpIsNeverASnapshot(t *testing.T) {
	route := nlmsg(unix.RTM_NEWROUTE, unix.NLM_F_MULTI, 7, rtmsg(spec{prefix: "198.51.100.0/24", gateway: "192.0.2.2", oif: 2}))
	done := nlmsg(unix.NLMSG_DONE, unix.NLM_F_MULTI, 7, u32(0))
	if evs, _, ok, err := parse(append(route, done...), 7); err != nil || !ok || len(evs) != 1 || evs[0].seq != 7 ||
		evs[0].route.Gateway != netip.MustParseAddr("192.0.2.2") || evs[0].route.Table != 254 {
		t.Fatalf("complete dump: %+v %v %v", evs, ok, err)
	}
	for name, data := range map[string][]byte{
		"interrupted":    append(nlmsg(unix.RTM_NEWROUTE, unix.NLM_F_MULTI|unix.NLM_F_DUMP_INTR, 7, rtmsg(spec{prefix: "10.0.0.0/8", oif: 2})), done...),
		"overrun":        nlmsg(unix.NLMSG_OVERRUN, 0, 7, nil),
		"another dump":   nlmsg(unix.NLMSG_DONE, unix.NLM_F_MULTI, 8, u32(0)),
		"failed dump":    nlmsg(unix.NLMSG_DONE, unix.NLM_F_MULTI, 7, u32(uint32(0xfffffff0))),
		"truncated attr": nlmsg(unix.RTM_NEWROUTE, 0, 7, append(rtmsg(spec{prefix: "10.0.0.0/8"}), 9, 0, 1, 0)),
	} {
		if _, _, _, err := parse(data, 7); err == nil {
			t.Errorf("%s: accepted", name)
		} else if name == "interrupted" && !errors.Is(err, errIncomplete) {
			t.Errorf("interrupted: %v", err)
		}
	}
}

func testBridge() *Bridge {
	return &Bridge{
		cfg: Config{Table: 254, Domain: 1},
		check: func(r router.Route) error {
			if r.Prefix.Addr().Is6() && r.Via.Interface == 2 {
				return errors.New("no IPv6 on interface 2")
			}
			return nil
		},
		rib: &table{routes: map[netip.Prefix]map[identity]linuxRoute{}}, links: map[int]uint32{2: 1, 3: 2},
		wanted: map[netip.Prefix]router.Neighbor{},
	}
}

func (b *Bridge) must(t *testing.T, evs []event) []router.Change {
	t.Helper()
	got, ambiguous := b.changes(evs)
	if ambiguous {
		t.Fatalf("ambiguous: %+v", evs)
	}
	return got
}

func want(t *testing.T, got []router.Change, withdraw bool, via string) {
	t.Helper()
	if len(got) != 1 || got[0].Withdraw != withdraw || (!withdraw && got[0].Route.Via.Address != netip.MustParseAddr(via)) {
		t.Fatalf("changes %+v, want withdraw=%v via %s", got, withdraw, via)
	}
}

// Linux forwards on the lowest metric; so does the mirror, and a route it
// cannot express withdraws the prefix rather than keep a stale gateway.
func TestTheMirrorFollowsTheKernelsChoice(t *testing.T) {
	b := testBridge()
	low := spec{prefix: "198.51.100.0/24", gateway: "192.0.2.5", oif: 2, priority: 50}
	high := spec{prefix: "198.51.100.0/24", gateway: "192.0.2.6", oif: 2, priority: 100}
	want(t, b.must(t, events(t, unix.RTM_NEWROUTE, 0, high)), false, "192.0.2.6")
	want(t, b.must(t, events(t, unix.RTM_NEWROUTE, 0, low)), false, "192.0.2.5")
	want(t, b.must(t, events(t, unix.RTM_DELROUTE, 0, low)), false, "192.0.2.6")
	// Replacing the metric's route drops the old gateway.
	moved := high
	moved.gateway = "192.0.2.7"
	want(t, b.must(t, events(t, unix.RTM_NEWROUTE, unix.NLM_F_REPLACE, moved)), false, "192.0.2.7")
	if len(b.rib.routes[netip.MustParsePrefix("198.51.100.0/24")]) != 1 || b.rib.n != 1 {
		t.Fatal("a replaced route stayed")
	}
	// IPv6 siblings of one metric are ECMP.
	six := spec{prefix: "2001:db8:5::/48", gateway: "2001:db8::5", oif: 2, priority: 1024}
	b.check = func(router.Route) error { return nil }
	want(t, b.must(t, events(t, unix.RTM_NEWROUTE, 0, six)), false, "2001:db8::5")
	sibling := six
	sibling.gateway = "2001:db8::6"
	want(t, b.must(t, events(t, unix.RTM_NEWROUTE, 0, sibling)), true, "")

	for name, s := range map[string]spec{
		"multipath":        {prefix: "203.0.113.0/24", oif: 0, multipath: true},
		"blackhole":        {prefix: "203.0.113.0/24", typ: unix.RTN_BLACKHOLE},
		"unmapped":         {prefix: "203.0.113.0/24", gateway: "192.0.2.9", oif: 9},
		"connected subnet": {prefix: "203.0.113.0/24", oif: 2},
	} {
		fresh := testBridge()
		installed := spec{prefix: "203.0.113.0/24", gateway: "192.0.2.8", oif: 2, priority: 10}
		want(t, fresh.must(t, events(t, unix.RTM_NEWROUTE, 0, installed)), false, "192.0.2.8")
		s.priority = 5
		t.Run(name, func(t *testing.T) { want(t, fresh.must(t, events(t, unix.RTM_NEWROUTE, 0, s)), true, "") })
	}
	// An on-link host route names its destination; another table and a
	// TOS route are not mirrored; the controller's refusal withdraws.
	for name, extra := range map[string][]byte{
		"source-specific": attr(unix.RTA_SRC, netip.MustParseAddr("2001:db8:77::").AsSlice()),
		"encapsulated":    attr(unix.RTA_ENCAP, make([]byte, 4)),
	} {
		fresh := testBridge()
		fresh.check = func(router.Route) error { return nil }
		installed := spec{prefix: "2001:db8:5::/48", gateway: "2001:db8::5", oif: 2, priority: 10}
		want(t, fresh.must(t, events(t, unix.RTM_NEWROUTE, 0, installed)), false, "2001:db8::5")
		msg := append(rtmsg(spec{prefix: "2001:db8:5::/48", gateway: "2001:db8::6", oif: 2, priority: 5}), extra...)
		if name == "source-specific" {
			msg[2] = 48 // rtm_src_len
		}
		evs, _, _, err := parse(nlmsg(unix.RTM_NEWROUTE, 0, 0, msg), 0)
		if err != nil {
			t.Fatal(err)
		}
		t.Run(name, func(t *testing.T) { want(t, fresh.must(t, evs), true, "") })
	}
	b = testBridge()
	want(t, b.must(t, events(t, unix.RTM_NEWROUTE, 0, spec{prefix: "192.0.2.77/32", oif: 2})), false, "192.0.2.77")
	if got := b.must(t, events(t, unix.RTM_NEWROUTE, 0, spec{prefix: "10.1.0.0/16", gateway: "192.0.2.2", oif: 2, tos: 4})); len(got) != 0 {
		t.Fatalf("mirrored a TOS route: %+v", got)
	}
	other := events(t, unix.RTM_NEWROUTE, 0, spec{prefix: "10.2.0.0/16", gateway: "192.0.2.2", oif: 2})
	other[0].route.Table = 100
	if got := b.must(t, other); len(got) != 0 {
		t.Fatalf("mirrored another table: %+v", got)
	}
	if got := b.must(t, events(t, unix.RTM_NEWROUTE, 0, spec{prefix: "2001:db8:9::/48", gateway: "2001:db8::9", oif: 3})); len(got) != 0 {
		t.Fatalf("sent what the controller refuses: %+v", got)
	}
}

// What the mirror cannot place exactly asks for a fresh dump: a replace
// among two equal-metric aliases (Linux replaces the first), the deletion of
// a route it does not hold, and a change beside a multipath route.
func TestAmbiguousChangesAskForADump(t *testing.T) {
	a := spec{prefix: "198.51.100.0/24", gateway: "192.0.2.5", oif: 2, priority: 50}
	b2 := a
	b2.gateway = "192.0.2.6"
	c := a
	c.gateway = "192.0.2.7"
	group := spec{prefix: "2001:db8:5::/48", oif: 0, priority: 1024, multipath: true}
	sibling := spec{prefix: "2001:db8:5::/48", gateway: "2001:db8::6", oif: 2, priority: 1024}
	for name, tc := range map[string]struct {
		seed  []spec
		typ   uint16
		flags uint16
		ev    spec
	}{
		"replace among aliases": {[]spec{a, b2}, unix.RTM_NEWROUTE, unix.NLM_F_REPLACE, c},
		"unknown deletion":      {[]spec{a}, unix.RTM_DELROUTE, 0, b2},
		"sibling of a group":    {[]spec{group}, unix.RTM_DELROUTE, 0, sibling},
		"added beside a group":  {[]spec{group}, unix.RTM_NEWROUTE, 0, sibling},
		// Linux replaces the first alias, which may be either of them.
		"replace of a tied identity": {[]spec{a, b2}, unix.RTM_NEWROUTE, unix.NLM_F_REPLACE, a},
	} {
		t.Run(name, func(t *testing.T) {
			b := testBridge()
			b.must(t, events(t, unix.RTM_NEWROUTE, 0, tc.seed...))
			if _, ambiguous := b.changes(events(t, tc.typ, tc.flags, tc.ev)); !ambiguous {
				t.Fatal("placed an ambiguous change")
			}
		})
	}
	// A deletion of a prefix the mirror never held changes nothing.
	b := testBridge()
	if got, ambiguous := b.changes(events(t, unix.RTM_DELROUTE, 0, a)); ambiguous || len(got) != 0 {
		t.Fatalf("%+v %v", got, ambiguous)
	}
}

// One update folds at most MaxBatch notifications, however the kernel packs
// them into datagrams; the rest wait for the next update.
func TestMaxBatchIsAHardBound(t *testing.T) {
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = unix.Close(fds[0]); _ = unix.Close(fds[1]) }()
	n := 0
	send := func(count int) {
		var data []byte
		for range count {
			// No gateway and no interface: held in the table, sent nowhere.
			m := []byte{unix.AF_INET, 24, 0, 0, 254, 0, 0, unix.RTN_UNICAST, 0, 0, 0, 0}
			m = append(m, attr(unix.RTA_DST, []byte{10, byte(n >> 8), byte(n), 0})...)
			data = append(data, nlmsg(unix.RTM_NEWROUTE, 0, 0, m)...)
			n++
		}
		if _, err := unix.Write(fds[1], data); err != nil {
			t.Fatal(err)
		}
	}
	send(1800)
	send(1800)
	send(MaxBatch - 3600 + 1) // crosses the bound inside one datagram
	b := testBridge()
	s := &socket{fd: fds[0], buf: make([]byte, 1<<16)}
	if dump, _, err := b.drain(t.Context(), s); dump || err != nil || b.rib.n != MaxBatch || len(b.carry) != 1 {
		t.Fatalf("first update: %d folded, %d carried, %v %v", b.rib.n, len(b.carry), dump, err)
	}
	if dump, _, err := b.drain(t.Context(), s); dump || err != nil || b.rib.n != MaxBatch+1 || len(b.carry) != 0 {
		t.Fatalf("second update: %d folded, %d carried, %v %v", b.rib.n, len(b.carry), dump, err)
	}
}

// A dump lists every alternative: a single gateway and a multipath route of
// one metric are a tie, in either order, and withdraw the prefix.
func TestADumpKeepsEveryAlternative(t *testing.T) {
	single := spec{prefix: "198.51.100.0/24", gateway: "192.0.2.5", oif: 2, priority: 50}
	group := spec{prefix: "198.51.100.0/24", oif: 0, priority: 50, multipath: true}
	for _, order := range [][]spec{{single, group}, {group, single}} {
		b := testBridge()
		for _, ev := range events(t, unix.RTM_NEWROUTE, 0, order...) {
			b.insert(b.rib, ev.route)
		}
		if _, ok := b.best(netip.MustParsePrefix("198.51.100.0/24")); ok || b.rib.n != 2 {
			t.Fatalf("order %v: installed a tie (%d held)", order, b.rib.n)
		}
	}
}

// Linux forwards around a dead next hop it keeps: so does the mirror.
func TestADeadNextHopIsSkipped(t *testing.T) {
	b := testBridge()
	healthy := spec{prefix: "198.51.100.0/24", gateway: "192.0.2.6", oif: 2, priority: 100}
	want(t, b.must(t, events(t, unix.RTM_NEWROUTE, 0, healthy)), false, "192.0.2.6")
	dead := rtmsg(spec{prefix: "198.51.100.0/24", gateway: "192.0.2.5", oif: 2, priority: 50})
	binary.NativeEndian.PutUint32(dead[8:], unix.RTNH_F_DEAD)
	evs, _, _, err := parse(nlmsg(unix.RTM_NEWROUTE, 0, 0, dead), 0)
	if err != nil {
		t.Fatal(err)
	}
	if got := b.must(t, evs); len(got) != 0 {
		t.Fatalf("followed a dead next hop: %+v", got)
	}
}

// Two appended multipath groups of one metric are two routes: deleting one
// leaves the other, and the prefix stays withheld.
func TestMultipathGroupsKeepTheirOwnIdentity(t *testing.T) {
	b := testBridge()
	group := func(gw byte) []byte {
		// One rtnexthop (len 16, flags, hops, ifindex 2) with an RTA_GATEWAY.
		nh := make([]byte, 8)
		binary.NativeEndian.PutUint16(nh, 16)
		binary.NativeEndian.PutUint32(nh[4:], 2)
		nh = append(nh, attr(unix.RTA_GATEWAY, []byte{192, 0, 2, gw})...)
		return append(rtmsg(spec{prefix: "198.51.100.0/24", priority: 50}), attr(unix.RTA_MULTIPATH, nh)...)
	}
	parsed := func(typ uint16, m []byte) []event {
		evs, _, _, err := parse(nlmsg(typ, 0, 0, m), 0)
		if err != nil {
			t.Fatal(err)
		}
		return evs
	}
	for _, ev := range append(parsed(unix.RTM_NEWROUTE, group(5)), parsed(unix.RTM_NEWROUTE, group(6))...) {
		b.insert(b.rib, ev.route)
	}
	single := spec{prefix: "198.51.100.0/24", gateway: "192.0.2.7", oif: 2, priority: 100}
	for _, ev := range events(t, unix.RTM_NEWROUTE, 0, single) {
		b.insert(b.rib, ev.route)
	}
	if b.rib.n != 3 {
		t.Fatalf("held %d routes, want 3", b.rib.n)
	}
	if got := b.must(t, parsed(unix.RTM_DELROUTE, group(5))); len(got) != 0 {
		t.Fatalf("installed a gateway behind a multipath route: %+v", got)
	}
	if _, ok := b.best(netip.MustParsePrefix("198.51.100.0/24")); ok {
		t.Fatal("a remaining multipath route was ignored")
	}
}

// A link message inside a dump is reported, so full() reads the table again:
// a carrier change can change what earlier answers said.
func TestALinkChangeInADumpIsReported(t *testing.T) {
	route := nlmsg(unix.RTM_NEWROUTE, unix.NLM_F_MULTI, 7, rtmsg(spec{prefix: "198.51.100.0/24", gateway: "192.0.2.2", oif: 2}))
	done := nlmsg(unix.NLMSG_DONE, unix.NLM_F_MULTI, 7, u32(0))
	for _, typ := range []uint16{unix.RTM_NEWLINK, unix.RTM_DELLINK} {
		data := slices.Concat(route, nlmsg(typ, 0, 0, make([]byte, unix.SizeofIfInfomsg)), done)
		evs, linked, ok, err := parse(data, 7)
		if err != nil || !linked || !ok || len(evs) != 1 {
			t.Fatalf("type %d: events %+v linked %v done %v: %v", typ, evs, linked, ok, err)
		}
	}
}

// Two routes of one metric and gateway that differ by protocol are two
// Linux aliases: deleting one leaves the other in charge.
func TestAliasesDifferingByProtocolStayApart(t *testing.T) {
	b := testBridge()
	static := spec{prefix: "198.51.100.0/24", gateway: "192.0.2.5", oif: 2, priority: 50, proto: unix.RTPROT_STATIC}
	boot := static
	boot.proto = unix.RTPROT_BOOT
	for _, s := range []spec{static, boot, {prefix: "198.51.100.0/24", gateway: "192.0.2.6", oif: 2, priority: 100}} {
		for _, ev := range events(t, unix.RTM_NEWROUTE, 0, s) {
			b.insert(b.rib, ev.route)
		}
	}
	if b.rib.n != 3 {
		t.Fatalf("held %d routes, want 3", b.rib.n)
	}
	b.must(t, events(t, unix.RTM_DELROUTE, 0, boot))
	if n, ok := b.best(netip.MustParsePrefix("198.51.100.0/24")); !ok || n.Address != netip.MustParseAddr("192.0.2.5") {
		t.Fatalf("best %v %v, want the static alias", n, ok)
	}
}

// Cached exceptions (RTM_F_CLONED) are not FIB routes; aliases that differ
// by onlink are two routes.
func TestClonedRoutesAndOnlinkAliases(t *testing.T) {
	m := rtmsg(spec{prefix: "198.51.100.7/32", gateway: "192.0.2.5", oif: 2})
	binary.NativeEndian.PutUint32(m[8:], unix.RTM_F_CLONED)
	if _, ok, err := parseRoute(m); ok || err != nil {
		t.Fatalf("a cached exception was taken: %v", err)
	}
	plain := rtmsg(spec{prefix: "198.51.100.0/24", gateway: "192.0.2.5", oif: 2, priority: 50})
	onlink := slices.Clone(plain)
	binary.NativeEndian.PutUint32(onlink[8:], unix.RTNH_F_ONLINK)
	a, _, _ := parseRoute(plain)
	o, _, _ := parseRoute(onlink)
	if a.id() == o.id() {
		t.Fatal("onlink aliases share an identity")
	}
}

// Linux flushes IPv4 routes through a removed address or nexthop object
// without a route message for each. A removed address asks for a dump; a
// removed or announced nexthop object (a group that lost a member is
// announced again) does only when a mirrored route names it. Adding an
// address does not.
func TestSilentFlushesAskForADump(t *testing.T) {
	for _, tc := range []struct {
		typ, flags uint16
		dump       bool
	}{
		{unix.RTM_DELADDR, 0, true}, {unix.RTM_NEWADDR, 0, false},
	} {
		if _, linked, _, err := parse(nlmsg(tc.typ, tc.flags, 0, make([]byte, 16)), 0); err != nil || linked != tc.dump {
			t.Errorf("type %d flags %#x: dump %v, want %v (%v)", tc.typ, tc.flags, linked, tc.dump, err)
		}
	}
	nh := func(typ uint16, id uint32) []event {
		evs, linked, _, err := parse(nlmsg(typ, unix.NLM_F_CREATE|unix.NLM_F_REPLACE, 0, append(make([]byte, 8), attr(unix.NHA_ID, u32(id))...)), 0)
		if err != nil || linked || len(evs) != 1 || evs[0].nexthop != id {
			t.Fatalf("nexthop message: %+v %v %v", evs, linked, err)
		}
		return evs
	}
	b := testBridge()
	r := rtmsg(spec{prefix: "198.51.100.0/24", gateway: "192.0.2.5", oif: 2})
	r = append(r, attr(rtaNHID, u32(7))...)
	for _, ev := range parsedDump(t, r) {
		b.insert(b.rib, ev.route)
	}
	for _, typ := range []uint16{unix.RTM_NEWNEXTHOP, unix.RTM_DELNEXTHOP} {
		if _, ambiguous := b.changes(nh(typ, 8)); ambiguous {
			t.Fatalf("type %d of an unused nexthop asked for a dump", typ)
		}
		if _, ambiguous := b.changes(nh(typ, 7)); !ambiguous {
			t.Fatalf("type %d of a used nexthop did not ask for a dump", typ)
		}
	}
	del, _, _, err := parse(nlmsg(unix.RTM_DELROUTE, 0, 0, r), 0)
	if err != nil {
		t.Fatal(err)
	}
	b.must(t, del)
	if b.rib.n != 0 || len(b.rib.nhs) != 0 {
		t.Fatalf("held %d, nexthops %v", b.rib.n, b.rib.nhs)
	}
}

func parsedDump(t *testing.T, m []byte) []event {
	t.Helper()
	evs, _, _, err := parse(nlmsg(unix.RTM_NEWROUTE, 0, 0, m), 0)
	if err != nil {
		t.Fatal(err)
	}
	return evs
}
