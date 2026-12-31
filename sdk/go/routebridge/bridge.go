// SPDX-License-Identifier: BSD-3-Clause

// Package routebridge mirrors one Linux routing table into a BESS router
// through a router.Controller. Linux, and a routing daemon such as FRR that
// programs it, select the routes; the bridge selects nothing.
//
// Per prefix it mirrors the route with the lowest metric. It installs that
// route when it is one unicast gateway (or an on-link host route) on a mapped
// interface the target can resolve on, or, if the controller owns groups, a
// multipath route whose live next hops all are, with their weights; otherwise
// it withdraws the prefix, so the router falls back to a covering route rather
// than forwarding where Linux would not. A source-specific route withdraws its
// prefix, and so does a winner with a gateway of another family or an
// encapsulation. Two routes of one metric are not a multipath route: Linux
// uses one of them, and the prefix is withdrawn. Routes with a nonzero TOS are
// ignored.
//
// Notifications are folded as they come. One the mirror cannot place
// exactly -- a replace among equal-metric alternatives, a deletion of a
// route it does not hold, a change beside an IPv6 multipath route -- is
// answered with a fresh dump on a fresh socket, as is a dropped notification.
//
// A newly bound gateway forwards once the router resolves it. A route whose
// packets go another way meanwhile (its old gateway, or a covering route)
// moves to it then, or after ResolveWait at the latest, when it drops them
// until the gateway answers.
//
// A route the router has no room for (next-hop ids, group ids, resolver) stays
// as it was, and delays no other: Status.Router names the shortage.
package routebridge

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/krsna1729/bess/sdk/go/router"
	"golang.org/x/sys/unix"
)

// MaxPending bounds notifications held while a dump is read; more requests a
// new dump.
const MaxPending = 1 << 16

// MaxBatch bounds the notifications folded into one controller update.
const MaxBatch = 4096

// ResolveWait is the longest a route keeps its old path while the router
// resolves its new gateway: by default the router solicits it at once and
// again after a second, and an answer to either fits.
const ResolveWait = 2 * time.Second

// starvePoll and starveMax bound how often a shortage makes the bridge read
// the router again, for room that another writer released: the interval doubles
// from the one to the other. What the bridge itself releases is used at once.
const (
	starvePoll = 100 * time.Millisecond
	starveMax  = 10 * time.Second
)

// settlePoll is the interval at which held routes are tried.
const settlePoll = 10 * time.Millisecond

// Config maps one Linux table onto one router domain.
type Config struct {
	Table      uint32            // Linux table; 254 is main
	Domain     uint32            // router domain the controller owns
	Interfaces map[string]uint32 // Linux interface name -> router interface id
	Resync     time.Duration     // interval of controller readback; 0: none
	Logger     *slog.Logger      // nil: slog.Default()
}

// Status is the bridge's last observation.
type Status struct {
	LinuxRoutes int           // routes held from the table
	Installed   int           // prefixes the bridge asked the router for
	Router      router.Status // Starved and Shortage: those it has no room for
	LastError   string
	LastSync    time.Time // last success of the controller
}

// Bridge is one table's mirror. Run it once.
type Bridge struct {
	cfg   Config
	ctl   *router.Controller
	ecmp  bool // the controller owns groups
	check func(router.Route) error
	log   *slog.Logger
	ready chan struct{}

	rib    *table
	links  map[int]uint32 // ifindex -> router interface
	wanted map[netip.Prefix]target
	carry  []event // decoded beyond MaxBatch, for the next update
	held   bool    // the controller holds routes for a gateway: call settle
	settle func(context.Context) (router.Result, error)
	next   time.Time // no settle before
	fails  int       // settles failed in a row
	first  time.Time // the first complete table was written

	shortage string        // what starved routes lack, "" without any
	reread   time.Time     // when to read the router for them again
	every    time.Duration // and then after this

	mu     sync.Mutex
	status Status
}

// target is where the router should forward a prefix: one neighbor, or paths.
type target struct {
	router.Neighbor
	paths []router.Path
}

func (t target) equal(o target) bool {
	return t.Neighbor == o.Neighbor && slices.Equal(t.paths, o.paths)
}

func (b *Bridge) route(p netip.Prefix, t target) router.Route {
	return router.Route{Domain: b.cfg.Domain, Prefix: p, Via: t.Neighbor, Paths: t.paths}
}

// table is the mirrored Linux table: routes by prefix, their count, and how
// many name each nexthop object.
type table struct {
	routes map[netip.Prefix]map[identity]linuxRoute
	n      int
	nhs    map[uint32]int
}

func (t *table) count(r linuxRoute, d int) {
	t.n += d
	if r.NH == 0 {
		return
	}
	if t.nhs == nil {
		t.nhs = map[uint32]int{}
	}
	if t.nhs[r.NH] += d; t.nhs[r.NH] == 0 {
		delete(t.nhs, r.NH)
	}
}

// New returns a bridge feeding ctl, which must own exactly cfg.Domain: a
// full dump replaces everything the controller owns.
func New(ctl *router.Controller, cfg Config) (*Bridge, error) {
	if ctl == nil || len(cfg.Interfaces) == 0 || cfg.Table == 0 {
		return nil, errors.New("routebridge: need a controller, a table and at least one interface")
	}
	own := ctl.Ownership()
	if len(own.Domains) != 1 || own.Domains[0] != cfg.Domain {
		return nil, fmt.Errorf("routebridge: the controller owns domains %v, not only domain %d", own.Domains, cfg.Domain)
	}
	ifaces := ctl.Target().Interfaces
	for name, id := range cfg.Interfaces {
		if name == "" || id == 0 {
			return nil, fmt.Errorf("routebridge: invalid interface mapping %q=%d", name, id)
		}
		if _, ok := ifaces[id]; !ok {
			return nil, fmt.Errorf("routebridge: %s maps to router interface %d, which the router has no resolver interface for", name, id)
		}
	}
	log := cfg.Logger
	if log == nil {
		log = slog.Default()
	}
	ctl.HoldUnresolved(ResolveWait)
	if n := ctl.Status().ForeignGroups; n != 0 {
		log.Warn("routebridge: groups outside the owned range name owned next hops, which stay bound; routes to those groups are left alone. Own their ids to release them", "groups", n)
	}
	return &Bridge{cfg: cfg, ctl: ctl, ecmp: own.FirstGroup != 0, check: ctl.Check, log: log, ready: make(chan struct{}), settle: ctl.Settle}, nil
}

// Ready is closed once the router holds the first complete table, but for
// routes it has no room for: at most ResolveWait after it was written, routes
// held for a gateway included.
func (b *Bridge) Ready() <-chan struct{} { return b.ready }

// Status reports the last observation.
func (b *Bridge) Status() Status {
	b.mu.Lock()
	defer b.mu.Unlock()
	s := b.status
	s.Router = b.ctl.Status()
	return s
}

// Run mirrors the table until ctx ends (nil) or the target goes stale, the
// netlink socket fails, or the router refuses the configuration (an error).
// A failed write is retried with backoff from a fresh dump, so Linux changes
// made meanwhile are seen; the controller keeps what it has not confirmed.
// A shortage is no failure: notifications are folded as before, and the router
// is read again for it at growing intervals. scale: a retry, or a reread, is
// O(table), at most one per backoff (up to 10 s).
func (b *Bridge) Run(ctx context.Context) error {
	var s *socket
	defer func() {
		if s != nil {
			_ = s.close()
		}
	}()
	var tick <-chan time.Time
	if b.cfg.Resync > 0 {
		t := time.NewTicker(b.cfg.Resync)
		defer t.Stop()
		tick = t.C
	}
	dump, backoff, restarts := true, time.Duration(0), 0
	drainFirst := false // after a readback, notifications before the next one
	var retry time.Time
	for ctx.Err() == nil {
		if !retry.IsZero() {
			err := b.pause(ctx, retry)
			retry = time.Time{}
			if ctx.Err() != nil {
				continue
			}
			if err != nil {
				return err
			}
		}
		var err error
		wrote := true
		if dump {
			// A fresh socket per dump: Linux refuses a dump while another is
			// open on a socket, and what the old one queued is superseded.
			if s != nil {
				_ = s.close()
			}
			if s, err = openSocket(); err != nil {
				return fmt.Errorf("%w: %v", errSocket, err)
			}
			if err = b.full(ctx, s); errors.Is(err, errIncomplete) {
				// Read it again: at once the first time, then backing off to
				// a second, so a table changing during every dump does not spin.
				if restarts > 0 {
					retry = time.Now().Add(min(5*time.Millisecond<<min(restarts, 8), time.Second))
				}
				restarts++
				continue
			}
			restarts = 0
			dump = err != nil
		} else if err = b.trySettle(ctx); err == nil {
			fired := false
			if !drainFirst {
				select {
				case <-tick:
					fired = true
				default:
					fired = b.shortage != "" && !time.Now().Before(b.reread)
				}
			}
			drainFirst = fired
			if fired {
				b.every = min(2*b.every, starveMax)
				b.reread = time.Now().Add(b.every)
				err = b.wrote(b.ctl.Resync(ctx))
			} else {
				if len(b.carry) == 0 {
					if werr := s.wait(b.poll()); werr != nil {
						return fmt.Errorf("%w poll: %v", errSocket, werr)
					}
				}
				if dump, wrote, err = b.drain(ctx, s); dump {
					continue
				}
			}
		}
		if err == nil {
			backoff = 0
			if wrote {
				b.succeed()
			}
			continue
		}
		if ctx.Err() != nil {
			break
		}
		if errors.Is(err, router.ErrStaleTarget) || errors.Is(err, errSocket) {
			return err
		}
		dump = true
		backoff = min(max(2*backoff, 100*time.Millisecond), 10*time.Second)
		retry = time.Now().Add(backoff)
		b.fail(err)
	}
	return nil
}

// wrote notes whether the controller has routes to settle after a call: held
// ones, or what a failed call left unwritten. A shortage is noted, logged when
// its reason changes, and no error: everything else was written.
func (b *Bridge) wrote(res router.Result, err error) error {
	var short *router.ShortageError
	switch {
	case errors.As(err, &short):
		if b.shortage == "" {
			b.every, b.reread = starvePoll, time.Now().Add(starvePoll)
		}
		if b.shortage != short.Reason {
			b.log.Warn("routebridge: no room for some routes; they stay as they were", "lacks", short.Reason, "routes", short.Routes)
		}
		b.shortage, err = short.Reason, nil
	case err == nil && b.shortage != "":
		b.log.Info("routebridge: every route has room again")
		b.shortage = ""
	}
	b.held = res.Waiting != 0 || err != nil
	if err == nil {
		b.next, b.fails = time.Time{}, 0 // the failures before are over
	}
	return err
}

// trySettle moves held routes whose wait is over, at most every settlePoll,
// and after a failure backing off from 100 ms to 10 s.
// It needs no current mirror, so a dump that restarts, or a write that backs
// off, does not prolong a wait.
func (b *Bridge) trySettle(ctx context.Context) error {
	if !b.held || time.Now().Before(b.next) {
		return nil
	}
	err := b.wrote(b.settle(ctx))
	if err != nil {
		b.next = time.Now().Add(min(100*time.Millisecond<<min(b.fails, 7), 10*time.Second))
		b.fails++
		return err
	}
	b.next = time.Now().Add(settlePoll)
	b.announce()
	return nil
}

// settleAside is trySettle beside other work, which a failure must not end: a
// dump may bring the table that cures it. It returns only what ends Run.
func (b *Bridge) settleAside(ctx context.Context) error {
	err := b.trySettle(ctx)
	if err == nil || ctx.Err() != nil || errors.Is(err, router.ErrStaleTarget) {
		return err
	}
	b.fail(err)
	return nil
}

// pause waits until t, settling held routes meanwhile.
func (b *Bridge) pause(ctx context.Context, t time.Time) error {
	for ctx.Err() == nil {
		left := time.Until(t)
		if left <= 0 {
			return nil
		}
		if b.held {
			left = min(left, max(time.Until(b.next), settlePoll))
		}
		select {
		case <-ctx.Done():
		case <-time.After(left):
		}
		if err := b.settleAside(ctx); err != nil {
			return err
		}
	}
	return nil
}

// poll is how many milliseconds to wait for a notification.
func (b *Bridge) poll() int {
	if b.held {
		return int(settlePoll / time.Millisecond)
	}
	return 100
}

// announce closes ready when the first table is in the router.
func (b *Bridge) announce() {
	if b.first.IsZero() || (b.held && time.Since(b.first) < ResolveWait) {
		return
	}
	select {
	case <-b.ready:
	default:
		close(b.ready)
	}
}

var errSocket = errors.New("routebridge: netlink")

func (b *Bridge) succeed() {
	b.mu.Lock()
	b.status.LastSync, b.status.LastError = time.Now(), ""
	b.status.Installed = len(b.wanted)
	b.mu.Unlock()
	if b.rib != nil && b.first.IsZero() {
		b.first = time.Now()
	}
	b.announce()
}

func (b *Bridge) fail(err error) {
	b.log.Warn("routebridge: update failed; retrying", "error", err)
	b.mu.Lock()
	b.status.LastError = err.Error()
	b.mu.Unlock()
}

// full replaces the mirror with a fresh dump. scale: O(table); only at start,
// after dropped notifications and after a link change.
func (b *Bridge) full(ctx context.Context, s *socket) error {
	rib, links, err := b.snapshot(ctx, s)
	if err != nil {
		return err
	}
	b.rib, b.links, b.carry = rib, links, nil
	b.wanted = map[netip.Prefix]target{}
	var routes []router.Route
	for p := range rib.routes {
		if t, ok := b.best(p); ok {
			b.wanted[p] = t
			routes = append(routes, b.route(p, t))
		}
	}
	b.setLinux()
	return b.wrote(b.ctl.Replace(ctx, routes))
}

// snapshot reads one complete dump, with the notifications that arrived
// meanwhile folded in. A dump answers in datagrams and can skip a survivor
// after a deletion behind it: IPv4 resumes at an ordinal into the routes of
// the address it stopped at, IPv6 walks its tree again from the root past as
// many routes as it sent. So an IPv4 deletion at that address, or an IPv6
// deletion of a mirrored route already sent, reads it again; other deletions
// are folded in. scale: O(table) per dump; Run backs off between restarts.
func (b *Bridge) snapshot(ctx context.Context, s *socket) (*table, map[int]uint32, error) {
	// Links first, then the dump: in link-down runs with nexthop objects
	// (flushed without a route message), a flush the link change started
	// had always finished by the time the links were listed. Observed, not
	// read in the kernel; keep the order.
	links, err := b.resolveLinks()
	if err != nil {
		return nil, nil, err
	}
	seq, err := s.requestDump()
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %v", errSocket, err)
	}
	rib := &table{routes: map[netip.Prefix]map[identity]linuxRoute{}}
	var pending []event
	var last netip.Addr                  // the address the latest dump datagram ended at
	announced := map[netip.Prefix]bool{} // IPv6 mirrored prefixes added meanwhile
	for done := false; !done; {
		if serr := b.settleAside(ctx); serr != nil {
			return nil, nil, serr
		}
		data, rerr := s.read()
		if errors.Is(rerr, errNoBuffers) {
			return nil, nil, errIncomplete
		}
		if rerr != nil {
			return nil, nil, fmt.Errorf("%w: %v", errSocket, rerr)
		}
		if data == nil {
			if cerr := ctx.Err(); cerr != nil {
				return nil, nil, cerr
			}
			if werr := s.wait(b.poll()); werr != nil {
				return nil, nil, fmt.Errorf("%w: %v", errSocket, werr)
			}
			continue
		}
		events, linked, d, perr := parse(data, seq)
		if perr != nil {
			return nil, nil, perr
		}
		if linked {
			// A carrier or interface change during the dump can change what
			// earlier answers said (a next hop's liveness): read it again.
			return nil, nil, errIncomplete
		}
		done = d
		for _, ev := range events {
			// A notification may carry the sequence of the request that
			// caused it: only one addressed to this socket is the dump's.
			switch {
			case ev.seq == seq && ev.pid == s.port:
				b.insert(rib, ev.route)
				last = ev.route.Prefix.Addr()
			case ev.delete && ev.route.Prefix.Addr() == last:
				return nil, nil, errIncomplete
			case ev.delete && ev.route.Prefix.Addr().Is6() && ev.route.Table == b.cfg.Table &&
				(rib.routes[ev.route.Prefix] != nil || announced[ev.route.Prefix]):
				// Sent already, or added meanwhile: Linux counts it either way.
				return nil, nil, errIncomplete
			default:
				if !ev.delete && ev.route.Prefix.Addr().Is6() && ev.route.Table == b.cfg.Table {
					announced[ev.route.Prefix] = true
				}
				if pending = append(pending, ev); len(pending) > MaxPending {
					return nil, nil, errIncomplete
				}
			}
		}
	}
	for _, ev := range pending {
		if _, ambiguous := b.fold(rib, ev); ambiguous {
			return nil, nil, errIncomplete
		}
	}
	return rib, links, nil
}

// drain folds waiting notifications into the mirror and sends the prefixes
// whose choice changed; wrote is whether it asked the controller. scale:
// O(notifications), MaxBatch at most per update; what a datagram decodes
// beyond it waits for the next one.
func (b *Bridge) drain(ctx context.Context, s *socket) (dump, wrote bool, err error) {
	events := b.carry
	b.carry = nil
	for len(events) < MaxBatch {
		data, rerr := s.read()
		if errors.Is(rerr, errNoBuffers) {
			return true, false, nil
		}
		if rerr != nil {
			return false, false, fmt.Errorf("%w: %v", errSocket, rerr)
		}
		if data == nil {
			break
		}
		evs, linked, _, perr := parse(data, 0)
		if perr != nil {
			return false, false, perr
		}
		if linked {
			return true, false, nil // interface ids may have moved: start over
		}
		events = append(events, evs...)
	}
	if len(events) > MaxBatch {
		b.carry = slices.Clone(events[MaxBatch:])
		events = events[:MaxBatch]
	}
	changes, ambiguous := b.changes(events)
	if ambiguous {
		return true, false, nil
	}
	if len(changes) == 0 {
		return false, false, nil
	}
	return false, true, b.wrote(b.ctl.Update(ctx, changes...))
}

// changes folds events into the mirror and returns what the router must
// change; ambiguous when the mirror needs a fresh dump.
func (b *Bridge) changes(events []event) ([]router.Change, bool) {
	touched := map[netip.Prefix]bool{}
	for _, ev := range events {
		in, ambiguous := b.fold(b.rib, ev)
		if ambiguous {
			return nil, true
		}
		if in {
			touched[ev.route.Prefix] = true
		}
	}
	if len(touched) == 0 {
		return nil, false
	}
	b.setLinux()
	var changes []router.Change
	for p := range touched {
		t, ok := b.best(p)
		old, had := b.wanted[p]
		switch {
		case ok && (!had || !old.equal(t)):
			b.wanted[p] = t
			changes = append(changes, router.Change{Route: b.route(p, t)})
		case !ok && had:
			delete(b.wanted, p)
			changes = append(changes, router.Change{Route: b.route(p, t), Withdraw: true})
		}
	}
	return changes, false
}

func (b *Bridge) setLinux() {
	b.mu.Lock()
	b.status.LinuxRoutes = b.rib.n
	b.mu.Unlock()
}

// fold applies one notification: in is false if it is not in the table;
// ambiguous when the kernel's change cannot be placed exactly. Linux
// replaces the first alias of a metric, and IPv6 deletes one multipath
// sibling by its own identity while a dump reported the group as one route.
// An IPv4 multipath route has no siblings: it is one alias that Linux adds,
// replaces and deletes whole, each with a message that lists all of it, so it
// folds as a single gateway does (TestLiveFoldingFollowsLinux). What changes
// it without one (a link, an address, a nexthop object) asks for a dump.
// scale: O(routes of the prefix).
func (b *Bridge) fold(t *table, ev event) (in, ambiguous bool) {
	if ev.nexthop != 0 {
		// Linux flushed or changed the routes naming it without a message each.
		return false, t.nhs[ev.nexthop] != 0
	}
	r := ev.route
	if r.Table != b.cfg.Table || r.TOS != 0 {
		return false, false
	}
	rs := t.routes[r.Prefix]
	id := r.id()
	if ev.delete {
		old, ok := rs[id]
		if !ok {
			return len(rs) != 0, len(rs) != 0
		}
		delete(rs, id)
		t.count(old, -1)
		if len(rs) == 0 {
			delete(t.routes, r.Prefix)
		}
		return true, false
	}
	// aliases counts the metric's routes, the incoming identity's included:
	// a replace changes the first of them, whichever that is.
	others, aliases, multipath := 0, 0, r.Multipath
	for other, o := range rs {
		if other.priority == r.Priority {
			aliases++
			if other != id {
				others++
				multipath = multipath || o.Multipath
			}
		}
	}
	whole := b.ecmp && r.Prefix.Addr().Is4()
	if (others != 0 && multipath && !whole) || (ev.replace && aliases > 1) {
		return true, true
	}
	if ev.replace {
		for other, o := range rs {
			if other.priority == r.Priority {
				delete(rs, other)
				t.count(o, -1)
			}
		}
	}
	b.insert(t, r)
	return true, false
}

// insert adds r as the kernel reported it; a dump lists every alternative,
// so nothing there is ambiguous.
func (b *Bridge) insert(t *table, r linuxRoute) {
	if r.Table != b.cfg.Table || r.TOS != 0 {
		return
	}
	rs := t.routes[r.Prefix]
	if rs == nil {
		rs = map[identity]linuxRoute{}
		t.routes[r.Prefix] = rs
	}
	if old, ok := rs[r.id()]; ok {
		t.count(old, -1)
	}
	t.count(r, 1)
	rs[r.id()] = r
}

// best is what the router should do for p: false withdraws.
func (b *Bridge) best(p netip.Prefix) (target, bool) {
	var top linuxRoute
	ties := 0
	for _, r := range b.rib.routes[p] {
		if r.Source {
			return target{}, false // destination-only would serve every source
		}
		if r.Dead || (b.ecmp && r.Multipath && len(r.Hops) == 0 && !r.Unrepresentable) {
			continue // Linux skips a dead next hop, and a route of none but dead ones
		}
		switch {
		case ties == 0 || r.Priority < top.Priority:
			top, ties = r, 1
		case r.Priority == top.Priority:
			ties++
		}
	}
	// Two routes of one metric are IPv6 siblings reported one by one or an
	// appended alternative; neither is one route to install.
	if ties != 1 || top.Type != unix.RTN_UNICAST || top.Unrepresentable || (top.Multipath && !b.ecmp) {
		return target{}, false
	}
	var t target
	var ok bool
	if !top.Multipath {
		t.Neighbor, ok = b.neighbor(p, top.Gateway, top.OIF)
	}
	for _, h := range top.Hops {
		var n router.Neighbor
		if n, ok = b.neighbor(p, h.Gateway, h.OIF); !ok {
			break
		}
		if t.Neighbor = n; len(top.Hops) > 1 {
			t.paths = append(t.paths, router.Path{Neighbor: n, Weight: h.Weight})
		}
	}
	if len(t.paths) != 0 {
		t.Neighbor = router.Neighbor{}
	}
	if !ok || b.check(b.route(p, t)) != nil {
		return target{}, false
	}
	return t, true
}

// neighbor is the router's neighbor for one next hop of p.
func (b *Bridge) neighbor(p netip.Prefix, gw netip.Addr, oif int) (router.Neighbor, bool) {
	iface, ok := b.links[oif]
	if !ok {
		return router.Neighbor{}, false
	}
	if !gw.IsValid() {
		if !p.IsSingleIP() {
			return router.Neighbor{}, false // a connected subnet names no neighbor
		}
		gw = p.Addr()
	}
	return router.Neighbor{Interface: iface, Address: gw}, true
}

func (b *Bridge) resolveLinks() (map[int]uint32, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, fmt.Errorf("routebridge: listing interfaces: %w", err)
	}
	links := map[int]uint32{}
	for _, i := range ifaces {
		if id, ok := b.cfg.Interfaces[i.Name]; ok {
			links[i.Index] = id
		}
	}
	return links, nil
}
