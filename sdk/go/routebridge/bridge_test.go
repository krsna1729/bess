// SPDX-License-Identifier: BSD-3-Clause

package routebridge

import (
	"encoding/binary"
	"errors"
	"net/netip"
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
	typ, tos        uint8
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
	b := []byte{family, byte(p.Bits()), 0, s.tos, 254, 0, 0, typ, 0, 0, 0, 0}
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
		rib: map[netip.Prefix]map[identity]linuxRoute{}, links: map[int]uint32{2: 1, 3: 2},
		wanted: map[netip.Prefix]router.Neighbor{},
	}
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
	want(t, b.changes(events(t, unix.RTM_NEWROUTE, 0, high)), false, "192.0.2.6")
	want(t, b.changes(events(t, unix.RTM_NEWROUTE, 0, low)), false, "192.0.2.5")
	want(t, b.changes(events(t, unix.RTM_DELROUTE, 0, low)), false, "192.0.2.6")
	// Replacing the metric's route drops the old gateway.
	moved := high
	moved.gateway = "192.0.2.7"
	want(t, b.changes(events(t, unix.RTM_NEWROUTE, unix.NLM_F_REPLACE, moved)), false, "192.0.2.7")
	if len(b.rib[netip.MustParsePrefix("198.51.100.0/24")]) != 1 {
		t.Fatal("a replaced route stayed")
	}
	// IPv6 siblings of one metric are ECMP.
	six := spec{prefix: "2001:db8:5::/48", gateway: "2001:db8::5", oif: 2, priority: 1024}
	b.check = func(router.Route) error { return nil }
	want(t, b.changes(events(t, unix.RTM_NEWROUTE, 0, six)), false, "2001:db8::5")
	sibling := six
	sibling.gateway = "2001:db8::6"
	want(t, b.changes(events(t, unix.RTM_NEWROUTE, 0, sibling)), true, "")

	for name, s := range map[string]spec{
		"multipath":        {prefix: "203.0.113.0/24", oif: 0, multipath: true},
		"blackhole":        {prefix: "203.0.113.0/24", typ: unix.RTN_BLACKHOLE},
		"unmapped":         {prefix: "203.0.113.0/24", gateway: "192.0.2.9", oif: 9},
		"connected subnet": {prefix: "203.0.113.0/24", oif: 2},
	} {
		fresh := testBridge()
		installed := spec{prefix: "203.0.113.0/24", gateway: "192.0.2.8", oif: 2, priority: 10}
		want(t, fresh.changes(events(t, unix.RTM_NEWROUTE, 0, installed)), false, "192.0.2.8")
		s.priority = 5
		t.Run(name, func(t *testing.T) { want(t, fresh.changes(events(t, unix.RTM_NEWROUTE, 0, s)), true, "") })
	}
	// An on-link host route names its destination; another table and a
	// TOS route are not mirrored; the controller's refusal withdraws.
	b = testBridge()
	want(t, b.changes(events(t, unix.RTM_NEWROUTE, 0, spec{prefix: "192.0.2.77/32", oif: 2})), false, "192.0.2.77")
	if got := b.changes(events(t, unix.RTM_NEWROUTE, 0, spec{prefix: "10.1.0.0/16", gateway: "192.0.2.2", oif: 2, tos: 4})); len(got) != 0 {
		t.Fatalf("mirrored a TOS route: %+v", got)
	}
	other := events(t, unix.RTM_NEWROUTE, 0, spec{prefix: "10.2.0.0/16", gateway: "192.0.2.2", oif: 2})
	other[0].route.Table = 100
	if got := b.changes(other); len(got) != 0 {
		t.Fatalf("mirrored another table: %+v", got)
	}
	if got := b.changes(events(t, unix.RTM_NEWROUTE, 0, spec{prefix: "2001:db8:9::/48", gateway: "2001:db8::9", oif: 3})); len(got) != 0 {
		t.Fatalf("sent what the controller refuses: %+v", got)
	}
}
