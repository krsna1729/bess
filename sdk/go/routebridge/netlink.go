// SPDX-License-Identifier: BSD-3-Clause

package routebridge

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"

	"golang.org/x/sys/unix"
)

// linuxRoute is one IPv4 or IPv6 route as rtnetlink reports it. The kernel
// identifies a route by table, destination, TOS and metric; IPv6 siblings of
// one metric also by gateway and output interface.
type linuxRoute struct {
	Prefix    netip.Prefix
	Src       netip.Prefix // IPv6 source-specific routes; invalid: none
	Gateway   netip.Addr   // invalid: none (on-link or multipath)
	Table     uint32
	OIF       int
	Priority  uint32
	Type      uint8
	TOS       uint8
	Multipath bool
	NH        uint32 // RTA_NH_ID: a nexthop object, whose deletion flushes the route silently
	alias     string // what else tells two routes of one metric apart; scale: bounded by one netlink message
	Source    bool   // matches some sources only (rtm_src_len, RTA_SRC)
	Dead      bool   // RTNH_F_DEAD: Linux keeps the route and forwards around it
	// Unrepresentable: a gateway of another family (RTA_VIA), an
	// encapsulation (RTA_ENCAP) or a rewritten destination (RTA_NEWDST).
	Unrepresentable bool
}

type identity struct {
	prefix   netip.Prefix
	src      netip.Prefix
	priority uint32
	gateway  netip.Addr
	oif      int
	// Linux appends a route of one metric when anything of its fib_info
	// differs: tos, protocol, scope, type, preferred source, metrics, next
	// hops. They are kept as sent, so a deletion names its own alias.
	alias string
}

func (r linuxRoute) id() identity {
	return identity{r.Prefix, r.Src, r.Priority, r.Gateway, r.OIF, r.alias}
}

type event struct {
	nexthop         uint32 // an RTM_NEWNEXTHOP or RTM_DELNEXTHOP of this id, not a route
	delete, replace bool
	seq, pid        uint32 // a dump's answer carries its request's sequence and this socket's port
	route           linuxRoute
}

const (
	headerLen = 16
	rtmsgLen  = 12
)

var (
	errIncomplete = errors.New("routebridge: incomplete netlink dump")
	errNoBuffers  = errors.New("routebridge: netlink notifications dropped")
)

// parse decodes one datagram. A dump (seq != 0) must end with its own
// NLMSG_DONE and never be interrupted; a link message only sets links.
func parse(b []byte, seq uint32) (events []event, links, done bool, err error) {
	for off := 0; off < len(b); {
		if len(b)-off < headerLen {
			return nil, false, false, errors.New("routebridge: short netlink header")
		}
		n := int(binary.NativeEndian.Uint32(b[off:]))
		typ := binary.NativeEndian.Uint16(b[off+4:])
		flags := binary.NativeEndian.Uint16(b[off+6:])
		mseq := binary.NativeEndian.Uint32(b[off+8:])
		mpid := binary.NativeEndian.Uint32(b[off+12:])
		if n < headerLen || n > len(b)-off {
			return nil, false, false, fmt.Errorf("routebridge: netlink length %d at %d", n, off)
		}
		if flags&unix.NLM_F_DUMP_INTR != 0 || typ == unix.NLMSG_OVERRUN {
			return nil, false, false, errIncomplete
		}
		payload := b[off+headerLen : off+n]
		off += (n + 3) &^ 3
		switch typ {
		case unix.NLMSG_DONE:
			if seq == 0 || mseq != seq || len(payload) < 4 || binary.NativeEndian.Uint32(payload) != 0 {
				return nil, false, false, errors.New("routebridge: unexpected or failed dump completion")
			}
			done = true
		case unix.NLMSG_ERROR:
			if len(payload) < 4 {
				return nil, false, false, errors.New("routebridge: short netlink error")
			}
			if errno := int32(binary.NativeEndian.Uint32(payload)); errno < 0 {
				return nil, false, false, fmt.Errorf("routebridge: netlink: %w", unix.Errno(-errno))
			}
		case unix.RTM_NEWLINK, unix.RTM_DELLINK, unix.RTM_DELADDR:
			// Linux flushes the IPv4 routes through a removed address
			// without a route message for each.
			links = true
		case unix.RTM_NEWNEXTHOP, unix.RTM_DELNEXTHOP:
			// So for a removed nexthop object, and a group that lost a
			// member is announced again under its own id: either asks for a
			// dump only when a mirrored route names the id.
			if id := nexthopID(payload); id != 0 {
				events = append(events, event{nexthop: id, seq: mseq, pid: mpid})
			}
		case unix.RTM_NEWROUTE, unix.RTM_DELROUTE:
			r, ok, perr := parseRoute(payload)
			if perr != nil {
				return nil, false, false, perr
			}
			if ok {
				events = append(events, event{delete: typ == unix.RTM_DELROUTE,
					replace: flags&unix.NLM_F_REPLACE != 0, seq: mseq, pid: mpid, route: r})
			}
		}
	}
	return events, links, done, nil
}

const rtaNHID = 30 // RTA_NH_ID

// nexthopID reads NHA_ID from an nhmsg (8 bytes) and its attributes.
func nexthopID(b []byte) uint32 {
	for off := 8; off+4 <= len(b); {
		alen := int(binary.NativeEndian.Uint16(b[off:]))
		if alen < 4 || off+alen > len(b) {
			return 0
		}
		if binary.NativeEndian.Uint16(b[off+2:])&0x3fff == unix.NHA_ID && alen == 8 {
			return binary.NativeEndian.Uint32(b[off+4:])
		}
		off += (alen + 3) &^ 3
	}
	return 0
}

func parseRoute(b []byte) (linuxRoute, bool, error) {
	if len(b) < rtmsgLen {
		return linuxRoute{}, false, errors.New("routebridge: short rtmsg")
	}
	family, bits, srcBits := b[0], int(b[1]), int(b[2])
	flags := binary.NativeEndian.Uint32(b[8:])
	if flags&unix.RTM_F_CLONED != 0 {
		return linuxRoute{}, false, nil // a cached exception, not a FIB route
	}
	r := linuxRoute{TOS: b[3], Table: uint32(b[4]), Type: b[7], Source: srcBits != 0,
		Dead: flags&unix.RTNH_F_DEAD != 0}
	// tos, protocol, scope, type and the next-hop flags Linux compares.
	alias := []byte{b[3], b[5], b[6], b[7], byte(flags & (unix.RTNH_F_PERVASIVE | unix.RTNH_F_ONLINK))}
	size := 4
	switch family {
	case unix.AF_INET:
	case unix.AF_INET6:
		size = 16
	default:
		return linuxRoute{}, false, nil
	}
	if bits > size*8 || srcBits > size*8 {
		return linuxRoute{}, false, errors.New("routebridge: prefix length out of range")
	}
	dst, src := make([]byte, size), make([]byte, size)
	for off := rtmsgLen; off+4 <= len(b); {
		alen := int(binary.NativeEndian.Uint16(b[off:]))
		atype := binary.NativeEndian.Uint16(b[off+2:]) & 0x3fff // NLA_TYPE_MASK
		if alen < 4 || off+alen > len(b) {
			return linuxRoute{}, false, errors.New("routebridge: malformed route attribute")
		}
		v := b[off+4 : off+alen]
		off += (alen + 3) &^ 3
		switch atype {
		case unix.RTA_DST:
			if len(v) != size {
				return linuxRoute{}, false, errors.New("routebridge: destination length")
			}
			copy(dst, v)
		case unix.RTA_SRC:
			if len(v) != size {
				return linuxRoute{}, false, errors.New("routebridge: source length")
			}
			copy(src, v)
			r.Source = true
		case unix.RTA_VIA, unix.RTA_ENCAP, unix.RTA_NEWDST:
			r.Unrepresentable = true
		case unix.RTA_GATEWAY:
			if len(v) != size {
				return linuxRoute{}, false, errors.New("routebridge: gateway length")
			}
			r.Gateway, _ = netip.AddrFromSlice(v)
		case unix.RTA_OIF, unix.RTA_TABLE, unix.RTA_PRIORITY:
			if len(v) != 4 {
				return linuxRoute{}, false, errors.New("routebridge: attribute length")
			}
			n := binary.NativeEndian.Uint32(v)
			switch atype {
			case unix.RTA_OIF:
				r.OIF = int(n)
			case unix.RTA_TABLE:
				r.Table = n
			default:
				r.Priority = n
			}
		case rtaNHID:
			if len(v) == 4 {
				r.NH = binary.NativeEndian.Uint32(v)
				alias = binary.NativeEndian.AppendUint32(append(alias, rtaNHID), r.NH)
			}
		case unix.RTA_MULTIPATH, unix.RTA_PREFSRC, unix.RTA_METRICS:
			r.Multipath = r.Multipath || atype == unix.RTA_MULTIPATH
			alias = binary.NativeEndian.AppendUint16(alias, atype)
			alias = binary.NativeEndian.AppendUint16(alias, uint16(len(v)))
			alias = append(alias, v...)
		}
	}
	r.alias = string(alias)
	a, _ := netip.AddrFromSlice(dst)
	r.Prefix = netip.PrefixFrom(a, bits).Masked()
	if r.Source {
		sa, _ := netip.AddrFromSlice(src)
		r.Src = netip.PrefixFrom(sa, srcBits).Masked()
	}
	return r, true, nil
}

type socket struct {
	fd   int
	seq  uint32
	port uint32 // the kernel-assigned port id dump answers are addressed to
	buf  []byte
}

func openSocket() (*socket, error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, unix.NETLINK_ROUTE)
	if err != nil {
		return nil, fmt.Errorf("routebridge: netlink socket: %w", err)
	}
	groups := uint32(unix.RTMGRP_IPV4_ROUTE | unix.RTMGRP_IPV6_ROUTE | unix.RTMGRP_LINK | unix.RTMGRP_IPV4_IFADDR)
	if err = unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK, Groups: groups}); err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("routebridge: netlink bind: %w", err)
	}
	// A kernel without nexthop objects has no such group, and nothing to flush.
	_ = unix.SetsockoptInt(fd, unix.SOL_NETLINK, unix.NETLINK_ADD_MEMBERSHIP, unix.RTNLGRP_NEXTHOP)
	sa, err := unix.Getsockname(fd)
	nl, ok := sa.(*unix.SockaddrNetlink)
	if err != nil || !ok {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("routebridge: netlink port: %v", err)
	}
	return &socket{fd: fd, port: nl.Pid, buf: make([]byte, 1<<16)}, nil
}

func (s *socket) close() error { return unix.Close(s.fd) }

func (s *socket) requestDump() (uint32, error) {
	s.seq++
	req := make([]byte, headerLen+rtmsgLen)
	binary.NativeEndian.PutUint32(req, uint32(len(req)))
	binary.NativeEndian.PutUint16(req[4:], unix.RTM_GETROUTE)
	binary.NativeEndian.PutUint16(req[6:], unix.NLM_F_REQUEST|unix.NLM_F_DUMP)
	binary.NativeEndian.PutUint32(req[8:], s.seq)
	req[headerLen] = unix.AF_UNSPEC // both families
	if err := unix.Sendto(s.fd, req, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return 0, fmt.Errorf("routebridge: netlink dump request: %w", err)
	}
	return s.seq, nil
}

// read returns one datagram; nil without error when none is waiting.
// ENOBUFS means the kernel dropped notifications: only a new dump recovers.
func (s *socket) read() ([]byte, error) {
	for {
		n, _, flags, _, err := unix.Recvmsg(s.fd, s.buf, nil, 0)
		switch {
		case err == unix.EINTR:
			continue
		case err == unix.EAGAIN:
			return nil, nil
		case err == unix.ENOBUFS:
			return nil, errNoBuffers
		case err != nil:
			return nil, fmt.Errorf("routebridge: netlink read: %w", err)
		case flags&unix.MSG_TRUNC != 0:
			return nil, fmt.Errorf("routebridge: netlink read: %w", unix.EMSGSIZE)
		}
		return s.buf[:n], nil
	}
}

// wait blocks up to ms for a datagram.
func (s *socket) wait(ms int) error {
	fds := []unix.PollFd{{Fd: int32(s.fd), Events: unix.POLLIN}}
	_, err := unix.Poll(fds, ms)
	if err == unix.EINTR {
		return nil
	}
	return err
}
