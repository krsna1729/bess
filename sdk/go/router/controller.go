// SPDX-License-Identifier: BSD-3-Clause

package router

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/krsna1729/bess/sdk/go/bess"
	pb "github.com/krsna1729/bess/sdk/go/controlv2"
)

// MaxOps bounds one transaction. Every route and neighbor operation may
// retire one object, and the engine refuses a transaction whose retirements
// exceed its budget (2,048 by default); a daemon configured lower bounds it
// further (half its reported RCU high water).
const MaxOps = 256

// Neighbor is a gateway on one of the router's interfaces. The router
// resolves its link-layer address; Address is of the route's family.
type Neighbor struct {
	Interface uint32
	Address   netip.Addr
}

// Route forwards Prefix in Domain to the next hop bound to Via.
type Route struct {
	Domain uint32
	Prefix netip.Prefix
	Via    Neighbor
}

// Change installs Route, or with Withdraw removes the route at its
// (Domain, Prefix), whatever its Via.
type Change struct {
	Route    Route
	Withdraw bool
}

// Ownership is what one controller may write. The deployment guarantees it:
// the router stores no owner, and the engine checks references, not writers.
//
//   - FirstID..LastID (inclusive) are next-hop ids no one else uses, in any
//     domain, statically or bound. A static next hop in the range, or a route
//     elsewhere naming one, refuses Attach.
//   - Domains are route domains where this controller is the only dynamic
//     writer. A route there that names an id outside the range (a static
//     default, a group) is foreign: an exact collision with it is reported
//     and withheld, never overwritten. A more specific route still wins by
//     longest-prefix match.
type Ownership struct {
	FirstID, LastID uint32
	Domains         []uint32
}

// Result counts one call's confirmed writes.
type Result struct {
	Upserted, Erased, Bound, Unbound int
	Transactions                     int
	Collisions                       int // desired routes withheld: a foreign route holds the key
	Waiting                          int // routes held until their gateway resolves (HoldUnresolved): call Settle
}

// Status describes the controller's confirmed view.
type Status struct {
	Routes, Neighbors int     // owned entries as last confirmed
	Collisions        []Route // desired routes a foreign route holds, sorted
	Quarantined       int     // ids of an unresolved transaction, never reused
	Uncertain         string  // the request id awaiting an outcome, if any
	Waiting           int     // routes held until their gateway resolves
}

// UncertainError is a transaction whose outcome is unknown. The next call
// asks for it before writing anything else.
type UncertainError struct {
	RequestID string
	Err       error
}

func (e *UncertainError) Error() string {
	return fmt.Sprintf("router: outcome of %s unknown: %v", e.RequestID, e.Err)
}
func (e *UncertainError) Unwrap() error { return e.Err }

type key struct {
	domain uint32
	prefix netip.Prefix
}

type hop struct {
	id   uint32 // the bound id routes are planned through; 0 while unbound
	want int    // desired, non-colliding routes through this neighbor
	// While set, and until then, the router may not have resolved it: routes
	// that forward some other way are not moved to it (HoldUnresolved).
	until time.Time
}

type opKind uint8

const (
	opErase opKind = iota
	opUnbind
	opBind
	opUpsert
)

type op struct {
	kind opKind
	k    key
	id   uint32
	n    Neighbor
}

type pending struct {
	requestID string
	ops       []op
}

// Controller converges one router's owned routes and neighbor bindings on a
// desired set. Calls are serialized; each one plans only what it changed.
type Controller struct {
	mu      sync.Mutex
	client  *bess.Client
	target  Target
	own     Ownership
	domains map[uint32]bool
	c       *codec

	desired    map[key]Neighbor
	collided   map[key]bool
	applied    map[key]uint32 // owned routes as confirmed
	foreign    map[key]bool   // exact keys in owned domains held by others
	hops       map[Neighbor]*hop
	ids        map[uint32]Neighbor // owned bound ids
	refs       map[uint32]int      // confirmed routes naming each owned id
	strays     map[uint32]bool     // a second id bound to one neighbor (a late send)
	reserved   map[uint32]bool     // allocated, not yet confirmed
	quarantine map[uint32]bool
	cursor     uint32
	dirty      map[key]bool
	dirtyHops  map[Neighbor]bool
	pending    *pending
	reload     bool // the confirmed view is unknown until a load succeeds
	budget     int  // retirements one transaction may declare
	examined   int  // units phase two examined, so tests count planning work
	bound      int  // bindings in the router, owned or not, as last read and confirmed

	hold    time.Duration             // 0: routes never wait for a gateway
	held    map[key]Neighbor          // routes waiting, and for which gateway; not dirty
	heldFor map[Neighbor]map[key]bool // the same, by gateway
	planned int                       // keys flushes planned, so tests count the work
}

// Attach reads the target's tables in one snapshot and adopts the owned
// entries it finds. It writes nothing: the first Replace converges, so a
// restarted controller withdraws only what its new desired set lacks.
func Attach(ctx context.Context, client *bess.Client, t Target, own Ownership) (*Controller, error) {
	if err := t.validate(); err != nil {
		return nil, err
	}
	if t.Mode != Destination {
		return nil, errors.New("router: routes need a destination-mode target")
	}
	if own.FirstID == 0 || own.FirstID > own.LastID || own.LastID > t.MaxNextHops || len(own.Domains) == 0 {
		return nil, fmt.Errorf("router: invalid owned id range %d..%d or no domains", own.FirstID, own.LastID)
	}
	domains := make(map[uint32]bool, len(own.Domains))
	for _, d := range own.Domains {
		if d >= t.MaxDomains || domains[d] {
			return nil, fmt.Errorf("router: invalid or repeated domain %d", d)
		}
		domains[d] = true
	}
	c, err := loadCodec(ctx, client, t)
	if err != nil {
		// A graph without the router lists no tables for it.
		if v, verr := client.Pipeline(ctx); verr == nil && (v.Version.DaemonEpoch != t.Epoch || v.Version.Generation != t.Generation) {
			return nil, ErrStaleTarget
		}
		return nil, staleOr(err)
	}
	// The engine refuses a transaction whose retirements exceed half the
	// retire high water.
	st, err := client.ResourceStatus(ctx)
	if err != nil {
		return nil, staleOr(err)
	}
	budget := MaxOps
	if b := st.GetRcuHighWater() / 2; b > 0 && b < uint64(budget) {
		budget = int(b)
	}
	own.Domains = slices.Clone(own.Domains)
	t.Interfaces = cloneInterfaces(t.Interfaces)
	ctl := &Controller{client: client, target: t, own: own, domains: domains, c: c, budget: budget,
		desired: map[key]Neighbor{}, collided: map[key]bool{}, reserved: map[uint32]bool{},
		quarantine: map[uint32]bool{}, dirty: map[key]bool{}, dirtyHops: map[Neighbor]bool{},
		held: map[key]Neighbor{}, heldFor: map[Neighbor]map[key]bool{}}
	if err := ctl.load(ctx); err != nil {
		return nil, err
	}
	return ctl, nil
}

// HoldUnresolved makes a route wait, for at most d after its gateway is
// bound, until the router has resolved that gateway. Only a route whose
// packets go some other way meanwhile waits: one that moves from another
// gateway, or one a shorter installed prefix covers. A gateway found
// unreachable ends the wait. The gateway is bound at once, and everything
// else is written at once; Result.Waiting counts what is held, and Settle
// writes it. Nothing waits when d is 0 (the default), when the target does
// not report its neighbors (Capabilities.NeighborAction), or when the
// resolver or the id range has no room for the old and the new gateways
// together.
func (c *Controller) HoldUnresolved(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.hold = max(d, 0)
	for _, h := range c.hops {
		c.suspect(h)
	}
}

// Settle writes held routes whose gateway has resolved since, or whose wait
// is over, and finishes what a failed call left. Call it while Result.Waiting
// is not zero; before the first Replace it withdraws every adopted route, as
// Update does. scale: one read of the
// router's neighbors, and O(routes held for a gateway) when it settled.
func (c *Controller) Settle(ctx context.Context) (Result, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.held) != 0 {
		c.ask(ctx, slices.Collect(maps.Keys(c.heldFor)))
	}
	ended, now := false, time.Now()
	for n, keys := range c.heldFor {
		if c.hops[n].unsettled(now) {
			continue
		}
		ended = true
		for k := range keys {
			c.release(k)
		}
	}
	// What an earlier call could not finish is due as well.
	unfinished := c.pending != nil || c.reload || len(c.dirty) != 0 || len(c.dirtyHops) != 0
	if !ended && !unfinished {
		return Result{Waiting: len(c.held), Collisions: len(c.collided)}, nil
	}
	return c.flush(ctx)
}

// holdRoute keeps k out of planning until its gateway settles or its desired
// neighbor changes.
func (c *Controller) holdRoute(k key, n Neighbor) {
	c.held[k] = n
	if c.heldFor[n] == nil {
		c.heldFor[n] = map[key]bool{}
	}
	c.heldFor[n][k] = true
}

// release plans k again, with the gateway it leaves if it moves.
func (c *Controller) release(k key) {
	n, ok := c.held[k]
	if !ok {
		return
	}
	delete(c.held, k)
	if delete(c.heldFor[n], k); len(c.heldFor[n]) == 0 {
		delete(c.heldFor, n)
	}
	c.dirty[k], c.dirtyHops[n] = true, true
	if id, ok := c.applied[k]; ok {
		c.dirtyHops[c.ids[id]] = true
	}
}

// suspect makes routes wait for a binding this controller did not see
// resolve: an adopted one that no route uses.
func (c *Controller) suspect(h *hop) {
	if c.hold != 0 && h.id != 0 && c.refs[h.id] == 0 {
		h.until = time.Now().Add(c.hold)
	}
}

func (c *Controller) owns(id uint32) bool { return id >= c.own.FirstID && id <= c.own.LastID }

// Target is the router this controller writes.
func (c *Controller) Target() Target {
	t := c.target
	t.Interfaces = cloneInterfaces(t.Interfaces)
	return t
}

func cloneInterfaces(m map[uint32][]netip.Prefix) map[uint32][]netip.Prefix {
	if m == nil {
		return nil
	}
	out := make(map[uint32][]netip.Prefix, len(m))
	for id, p := range m {
		out[id] = slices.Clone(p)
	}
	return out
}

// Ownership is what this controller may write.
func (c *Controller) Ownership() Ownership {
	o := c.own
	o.Domains = slices.Clone(o.Domains)
	return o
}

// load replaces the confirmed view with the daemon's and marks everything for
// planning. scale: one filtered GetPipeline, O(entries in the three tables),
// bounded by bess.MaxMessageBytes; never a paged scan, whose gaps would read
// as withdrawals.
func (c *Controller) load(ctx context.Context) error {
	snap, err := c.client.Pipeline(ctx, bess.WithResources(c.c.hops.Name, c.c.neighbors.Name, c.c.routes.Name))
	if err != nil {
		// A graph without the router refuses the filtered read: tell that
		// from a failed read by the topology's version.
		if v, verr := c.client.Pipeline(ctx); verr == nil && (v.Version.DaemonEpoch != c.target.Epoch ||
			v.Version.Generation != c.target.Generation) {
			return ErrStaleTarget
		}
		return staleOr(err)
	}
	if snap.Version.DaemonEpoch != c.target.Epoch || snap.Version.Generation != c.target.Generation {
		return ErrStaleTarget
	}
	contents := map[string][]*pb.ResourceEntry{}
	for _, r := range snap.Pipeline.GetResources() {
		contents[r.GetName()] = r.GetEntries()
	}
	for _, e := range contents[c.c.hops.Name] {
		k, err := decode(e.GetKey(), c.c.id)
		if err != nil {
			return err
		}
		if id := getUint(k, 1); c.owns(id) {
			return fmt.Errorf("router: static next hop %d is inside the owned range", id)
		}
	}
	ids, maxID := map[uint32]Neighbor{}, uint32(0)
	c.bound = len(contents[c.c.neighbors.Name])
	for _, e := range contents[c.c.neighbors.Name] {
		k, err := decode(e.GetKey(), c.c.id)
		if err != nil {
			return err
		}
		id := getUint(k, 1)
		if !c.owns(id) {
			continue
		}
		v, err := decode(e.GetValue(), c.c.binding)
		if err != nil {
			return err
		}
		a, err := getAddr(v, 2, 3)
		if err != nil {
			return err
		}
		n := Neighbor{getUint(v, 1), a}
		if err := c.checkNeighbor(n); err != nil {
			return fmt.Errorf("router: owned id %d: %w", id, err)
		}
		ids[id], maxID = n, max(maxID, id)
	}
	applied, foreign, refs := map[key]uint32{}, map[key]bool{}, map[uint32]int{}
	for _, e := range contents[c.c.routes.Name] {
		km, err := decode(e.GetKey(), c.c.key)
		if err != nil {
			return err
		}
		vm, err := decode(e.GetValue(), c.c.value)
		if err != nil {
			return err
		}
		a, err := getAddr(km, 1, 4)
		if err != nil {
			return err
		}
		k := key{getUint(km, 3), netip.PrefixFrom(a, int(getUint(km, 2)))}
		id := getUint(vm, 1)
		switch {
		case c.owns(id) && (!c.domains[k.domain] || ids[id] == (Neighbor{})):
			return fmt.Errorf("router: route %s in domain %d names owned id %d it may not", k.prefix, k.domain, id)
		case !c.domains[k.domain]:
		case !k.prefix.IsValid() || k.prefix != k.prefix.Masked():
			return fmt.Errorf("router: invalid route key %s", k.prefix)
		case c.owns(id):
			applied[k] = id
			refs[id]++
		default:
			foreign[k] = true
		}
	}
	// One id per neighbor is planned through: the most referenced, then the
	// lowest. Any other was bound by a send that arrived after its outcome
	// was given up; its routes move off it and it is unbound.
	hops, strays := map[Neighbor]*hop{}, map[uint32]bool{}
	for id, n := range ids {
		h := hops[n]
		switch {
		case h == nil:
			hops[n] = &hop{id: id}
		case refs[id] > refs[h.id] || (refs[id] == refs[h.id] && id < h.id):
			strays[h.id], h.id = true, id
		default:
			strays[id] = true
		}
	}
	before := c.hops
	c.applied, c.foreign, c.hops, c.ids, c.refs, c.strays = applied, foreign, hops, ids, refs, strays
	for n, h := range hops {
		if old := before[n]; old != nil && old.id != 0 {
			h.until = old.until // a readback does not end a wait
		} else {
			c.suspect(h)
		}
	}
	clear(c.held) // markAll plans every route
	clear(c.heldFor)
	c.cursor = c.own.FirstID
	if maxID != 0 && maxID < c.own.LastID {
		c.cursor = maxID + 1 // the longest grace before an id is reused
	}
	clear(c.collided)
	for k, n := range c.desired {
		if foreign[k] {
			c.collided[k] = true
		} else {
			c.hop(n).want++
		}
	}
	// What was dirty against the old view is planned against this one.
	clear(c.dirty)
	clear(c.dirtyHops)
	c.markAll()
	c.reload = false
	return nil
}

// staleOr names a refusal that means the target moved on.
func staleOr(err error) error {
	var restarted *bess.DaemonRestartedError
	var stale *bess.StaleResourceError
	if errors.As(err, &restarted) || errors.As(err, &stale) {
		return fmt.Errorf("%w: %v", ErrStaleTarget, err)
	}
	return err
}

func (c *Controller) markAll() {
	for k := range c.desired {
		c.dirty[k] = true
	}
	for k := range c.applied {
		c.dirty[k] = true
	}
	for n := range c.hops {
		c.dirtyHops[n] = true
	}
}

func (c *Controller) hop(n Neighbor) *hop {
	h := c.hops[n]
	if h == nil {
		h = &hop{}
		c.hops[n] = h
	}
	return h
}

// checkNeighbor refuses what the router's resolver refuses to bind
// (NeighborResolver::CheckBind), so one bad gateway never fails a batch.
func (c *Controller) checkNeighbor(n Neighbor) error {
	a := n.Address
	if !a.IsValid() || a.Zone() != "" || a.IsUnspecified() || a.Is4In6() || a.IsMulticast() ||
		a == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
		return fmt.Errorf("router: invalid neighbor address %s", a)
	}
	solicit := false
	for _, p := range c.target.Interfaces[n.Interface] {
		if p.Addr() == a {
			return fmt.Errorf("router: neighbor %s is interface %d's own address", a, n.Interface)
		}
		solicit = solicit || p.Addr().Is4() == a.Is4()
	}
	if !solicit {
		return fmt.Errorf("router: interface %d has no %s address for neighbor %s", n.Interface, family(a), a)
	}
	return nil
}

func family(a netip.Addr) string {
	if a.Is4() {
		return "IPv4"
	}
	return "IPv6"
}

// Check reports whether r is one this controller can install: an owned
// domain, an enabled family, and a gateway of that family on an interface
// with an address of it. A caller that mirrors another source withdraws what
// fails here rather than failing the whole update.
func (c *Controller) Check(r Route) error {
	p := r.Prefix
	if !c.domains[r.Domain] {
		return fmt.Errorf("router: domain %d is not owned", r.Domain)
	}
	if !p.IsValid() || p != p.Masked() || p.Addr().Zone() != "" || p.Addr().Is4In6() {
		return fmt.Errorf("router: invalid prefix %s", p)
	}
	if c.target.routeLimit(p.Addr().Is4()) == 0 {
		return fmt.Errorf("router: %s routes are not enabled", family(p.Addr()))
	}
	if r.Via.Address.Is4() != p.Addr().Is4() {
		return fmt.Errorf("router: %s via a gateway of another family", p)
	}
	return c.checkNeighbor(r.Via)
}

// set records one desired route (ok) or its absence.
func (c *Controller) set(k key, n Neighbor, ok bool) {
	if old, had := c.desired[k]; had {
		if ok && old == n {
			return
		}
		c.release(k) // it waited for old
		if !c.collided[k] {
			c.hop(old).want--
			c.dirtyHops[old] = true
		}
		delete(c.desired, k)
		delete(c.collided, k)
	}
	c.dirty[k] = true
	if !ok {
		return
	}
	c.desired[k] = n
	if c.foreign[k] {
		c.collided[k] = true
		return
	}
	c.hop(n).want++
	c.dirtyHops[n] = true
}

// Replace makes routes the whole desired set. scale: O(desired + owned).
func (c *Controller) Replace(ctx context.Context, routes []Route) (Result, error) {
	next := make(map[key]Neighbor, len(routes))
	for _, r := range routes {
		if err := c.Check(r); err != nil {
			return Result{}, err
		}
		k := key{r.Domain, r.Prefix}
		if _, dup := next[k]; dup {
			return Result{}, fmt.Errorf("router: repeated route %s in domain %d", r.Prefix, r.Domain)
		}
		next[k] = r.Via
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for k := range c.desired {
		if _, ok := next[k]; !ok {
			c.set(k, Neighbor{}, false)
		}
	}
	for k, n := range next {
		c.set(k, n, true)
	}
	c.markAll()
	return c.flush(ctx)
}

// Update applies changes in order. scale: O(changes), not O(routes).
func (c *Controller) Update(ctx context.Context, changes ...Change) (Result, error) {
	for _, ch := range changes {
		if ch.Withdraw {
			if !c.domains[ch.Route.Domain] || !ch.Route.Prefix.IsValid() {
				return Result{}, fmt.Errorf("router: invalid withdrawal of %s in domain %d", ch.Route.Prefix, ch.Route.Domain)
			}
		} else if err := c.Check(ch.Route); err != nil {
			return Result{}, err
		}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, ch := range changes {
		c.set(key{ch.Route.Domain, ch.Route.Prefix.Masked()}, ch.Route.Via, !ch.Withdraw)
	}
	return c.flush(ctx)
}

// Resync rereads the daemon and repairs any drift from the desired set: an
// entry another writer changed, or a late transaction. It returns
// ErrStaleTarget after a graph change, which needs fresh discovery.
func (c *Controller) Resync(ctx context.Context) (Result, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.pending != nil {
		if err := c.resolve(ctx); err != nil {
			return Result{Waiting: len(c.held), Collisions: len(c.collided)}, err
		}
	}
	if err := c.load(ctx); err != nil {
		return Result{Waiting: len(c.held), Collisions: len(c.collided)}, err
	}
	return c.flush(ctx)
}

// Status reports the confirmed view. scale: O(collisions).
func (c *Controller) Status() Status {
	c.mu.Lock()
	defer c.mu.Unlock()
	s := Status{Routes: len(c.applied), Neighbors: len(c.ids), Quarantined: len(c.quarantine), Waiting: len(c.held)}
	if c.pending != nil {
		s.Uncertain = c.pending.requestID
	}
	for k := range c.collided {
		s.Collisions = append(s.Collisions, Route{k.domain, k.prefix, c.desired[k]})
	}
	slices.SortFunc(s.Collisions, func(a, b Route) int { return compareKey(key{a.Domain, a.Prefix}, key{b.Domain, b.Prefix}) })
	return s
}

func compareKey(a, b key) int {
	return cmp.Or(cmp.Compare(a.domain, b.domain), a.prefix.Addr().Compare(b.prefix.Addr()),
		cmp.Compare(a.prefix.Bits(), b.prefix.Bits()))
}

// Cursor order leaves the longest possible grace period before an id is
// bound again. scale: O(range) only when the range is nearly full.
func (c *Controller) allocate() (uint32, error) {
	for range uint64(c.own.LastID-c.own.FirstID) + 1 {
		id := c.cursor
		c.cursor++
		if id == c.own.LastID {
			c.cursor = c.own.FirstID
		}
		if _, bound := c.ids[id]; !bound && !c.reserved[id] && !c.quarantine[id] {
			c.reserved[id] = true
			return id, nil
		}
	}
	return 0, fmt.Errorf("router: owned ids %d..%d exhausted", c.own.FirstID, c.own.LastID)
}

// flush writes what the dirty keys and neighbors need, in two phases: first
// withdrawals and the unbinds they free, so a full table or resolver has room;
// then binds, upserts and the unbinds those leave unreferenced. A route that
// changes gateway moves in one transaction and never falls back. With
// HoldUnresolved, a route whose new gateway is not resolved waits between the
// phases: its gateway is bound, and Settle plans it again.
func (c *Controller) flush(ctx context.Context) (Result, error) {
	return c.plan(ctx, true, true)
}

// plan is one flush. hold lets routes wait for a gateway; reread lets it start
// over, once, when the router turns out to have lost a binding.
func (c *Controller) plan(ctx context.Context, hold, reread bool) (res Result, err error) {
	res.Collisions = len(c.collided)
	defer func() {
		res.Waiting = len(c.held)
		// A refused or unsent establishment frees its ids at once.
		for id := range c.reserved {
			if c.pending == nil || !slices.ContainsFunc(c.pending.ops, func(o op) bool { return o.kind == opBind && o.id == id }) {
				delete(c.reserved, id)
			}
		}
		c.prune()
	}()
	if c.pending != nil {
		if err = c.resolve(ctx); err != nil {
			return res, err
		}
	}
	if c.reload {
		if err = c.load(ctx); err != nil {
			return res, err
		}
	}
	for k := range c.dirty {
		c.release(k) // what it waited for may have changed
	}
	keys := make([]key, 0, len(c.dirty))
	for k := range c.dirty {
		keys = append(keys, k)
	}
	slices.SortFunc(keys, compareKey)
	neighbors := make([]Neighbor, 0, len(c.dirtyHops))
	for n := range c.dirtyHops {
		neighbors = append(neighbors, n)
	}
	slices.SortFunc(neighbors, func(a, b Neighbor) int {
		return cmp.Or(cmp.Compare(a.Interface, b.Interface), a.Address.Compare(b.Address))
	})

	c.planned += len(keys)

	delta := map[uint32]int{}
	var ops []op
	for _, k := range keys {
		if id, ok := c.applied[k]; ok && !c.wanted(k) {
			ops = append(ops, op{kind: opErase, k: k})
			delta[id]--
		}
	}
	// Key order puts a covering prefix before every prefix inside it, so a
	// destination keeps its route until that is withdrawn and then takes
	// the one it ends on.
	ops = c.unbinds(ops, neighbors, delta)
	// Every erase and unbind may retire an object.
	if err = c.commit(ctx, slices.Collect(slices.Chunk(ops, min(MaxOps, c.budget))), &res); err != nil {
		return res, err
	}

	fits := true
	if hold {
		if keys, fits, err = c.holdBack(ctx, keys, &res); err != nil {
			return res, err
		}
	}
	noRoom := !fits && len(c.held) != 0
	if noRoom || (reread && c.reload) {
		if noRoom {
			// Held routes keep two gateways bound each: plan again with none.
			for k := range c.held {
				c.release(k)
			}
		}
		again, ferr := c.plan(ctx, !noRoom, false)
		again.Upserted += res.Upserted
		again.Erased += res.Erased
		again.Bound += res.Bound
		again.Unbound += res.Unbound
		again.Transactions += res.Transactions
		return again, ferr
	}

	// Phase two in rounds. A round schedules what the resolver and the id
	// range allow and commits it; the bindings and ids its unbinds release
	// serve what it deferred (a released id waits out its grace period in
	// send's retry). A round that releases nothing ends the call.
	for remaining := keys; ; {
		clear(delta)
		var moves []move
		for _, k := range remaining {
			if !c.wanted(k) {
				continue
			}
			n := c.desired[k]
			id := c.hops[n].id
			old, ok := c.applied[k]
			if ok && old == id {
				continue
			}
			moves = append(moves, move{k: k, n: n, old: old, moved: ok})
			if ok {
				delta[old]--
			}
		}
		if len(moves) == 0 {
			break
		}
		batches, deferred, serr := c.schedule(moves, c.unbinds(nil, neighbors, delta))
		unbound := res.Unbound
		if err = c.commit(ctx, batches, &res); err != nil {
			return res, err
		}
		if len(deferred) == 0 {
			break
		}
		if res.Unbound == unbound {
			c.reload = true // the shortage may be a stale view: reread first
			return res, serr
		}
		remaining = deferred
	}
	// Sized before the prune shrinks them.
	nk, nh := len(c.dirty), len(c.dirtyHops)
	c.prune()
	c.dirty, c.dirtyHops = reset(c.dirty, nk), reset(c.dirtyHops, nh)
	return res, nil
}

// holdBack splits phase two's keys into those to write now and those held
// for an unresolved gateway, and binds the held ones' gateways. fits is false
// when the resolver or the id range has no room for every new gateway beside
// the old ones: nothing may wait then, since schedule frees as it binds.
// scale: O(keys); a covering prefix is found in at most 128 lookups, only for
// a new route to an unresolved gateway.
func (c *Controller) holdBack(ctx context.Context, keys []key, res *Result) (now []key, fits bool, err error) {
	if c.hold == 0 || c.target.NeighborAction == "" {
		return keys, true, nil
	}
	start := time.Now()
	fresh, known := map[Neighbor]bool{}, map[Neighbor]bool{}
	var binds, bound []Neighbor
	waits := map[key]bool{}
	for _, k := range keys {
		if !c.wanted(k) {
			continue
		}
		n := c.desired[k]
		h := c.hops[n]
		old, moved := c.applied[k]
		if h.id == 0 && !fresh[n] {
			fresh[n] = true
			binds = append(binds, n)
		}
		if (moved && old == h.id) || !h.unsettled(start) || (!moved && !c.covered(k)) {
			continue
		}
		waits[k] = true
		if h.id != 0 && !known[n] {
			known[n] = true
			bound = append(bound, n)
		}
	}
	if len(binds) > int(c.target.MaxNeighbors)-c.bound || len(binds) > c.freeIDs() {
		return keys, false, nil
	}
	if len(waits) == 0 {
		return keys, true, nil
	}
	ops := make([]op, 0, len(binds))
	for _, n := range binds {
		id, aerr := c.allocate()
		if aerr != nil {
			return nil, true, aerr
		}
		ops = append(ops, op{kind: opBind, id: id, n: n})
	}
	if err = c.commit(ctx, slices.Collect(slices.Chunk(ops, MaxOps)), res); err != nil {
		return nil, true, err
	}
	if len(bound) != 0 {
		c.ask(ctx, bound)
	}
	start = time.Now()
	for _, k := range keys {
		if n := c.desired[k]; waits[k] && c.hops[n].unsettled(start) {
			c.holdRoute(k, n)
		} else {
			now = append(now, k)
		}
	}
	return now, true, nil
}

// unsettled: not bound yet, or bound and not known to be resolved.
func (h *hop) unsettled(now time.Time) bool { return h.id == 0 || now.Before(h.until) }

// freeIDs counts the owned ids allocate can still hand out. scale: O(quarantine).
func (c *Controller) freeIDs() int {
	n := int(c.own.LastID-c.own.FirstID) + 1 - len(c.ids) - len(c.reserved)
	for id := range c.quarantine {
		if _, bound := c.ids[id]; !bound {
			n--
		}
	}
	return n
}

// covered reports whether an installed shorter prefix carries k's packets.
func (c *Controller) covered(k key) bool {
	for bits := k.prefix.Bits() - 1; bits >= 0; bits-- {
		p := key{k.domain, netip.PrefixFrom(k.prefix.Addr(), bits).Masked()}
		if _, ok := c.applied[p]; ok || c.foreign[p] {
			return true
		}
	}
	return false
}

// ask ends the wait of each neighbor in on that the router has resolved or
// found unreachable. A failed read ends every wait: the routes are then
// written as without HoldUnresolved, and the write reports what is wrong. A
// binding the router no longer has ends it too, after a reread.
func (c *Controller) ask(ctx context.Context, on []Neighbor) {
	states, err := c.c.neighborStates(ctx, c.client, c.target)
	for _, n := range on {
		h := c.hops[n]
		done, bound := states[h.id]
		if err == nil && !bound {
			c.reload = true
		}
		if err != nil || !bound || done {
			h.until = time.Time{}
		}
	}
}

// reset empties m. A map keeps the buckets of its largest size, and a clear
// or a range walks them all, so one that grew for a full replacement is
// replaced: an update after it costs what it changed. scale: O(1) when small.
func reset[K comparable, V any](m map[K]V, grew int) map[K]V {
	if grew > 64 {
		return map[K]V{}
	}
	clear(m)
	return m
}

// move is one route phase two points at its desired neighbor.
type move struct {
	k     key
	n     Neighbor
	old   uint32 // the id it names now, when moved
	moved bool
}

// unit is routes that move together in phase two: every route moving off
// one id (with the unbind that releases it), or every new route to one
// neighbor.
type unit struct {
	unbind *op
	moves  []move
	needs  []Neighbor // unbound neighbors its routes go to, in order
}

// schedule splits phase two into transactions that each stand alone. The
// daemon checks resolver capacity in staging order and references on the
// final state, so a transaction stages its unbinds, then its binds, then its
// upserts. Every route moving off one id travels with the unbind that
// releases it. Units are taken in order of what they need -- release first,
// fewest new bindings first -- whenever the resolver has room for their new
// bindings (counting their own release) and the range has ids; the rest
// wait for a later pass, or for the next round once ids are released. When
// none fits alone, the shortest run of them that fits together goes in one
// transaction. A unit larger than one transaction binds in its first and
// unbinds in its last, so it needs its bindings spare. Each transaction holds at most MaxOps
// operations and the retire budget's retirements (an erase, an unbind or a
// route replaced; a bind of a free id and a new route retire nothing).
// scale: O(moves) per pass; more than one pass or round only while the
// resolver or the range is full.
func (c *Controller) schedule(moves []move, unbinds []op) (batches [][]op, deferred []key, err error) {
	byOld, byNew := map[uint32]*unit{}, map[Neighbor]*unit{}
	var units []*unit
	seen := map[*unit]map[Neighbor]bool{}
	for _, m := range moves {
		var u *unit
		if m.moved {
			if u = byOld[m.old]; u == nil {
				u = &unit{}
				byOld[m.old] = u
			}
		} else if u = byNew[m.n]; u == nil {
			u = &unit{}
			byNew[m.n] = u
		}
		if seen[u] == nil {
			seen[u] = map[Neighbor]bool{}
			units = append(units, u)
		}
		u.moves = append(u.moves, m)
		if c.hops[m.n].id == 0 && !seen[u][m.n] {
			seen[u][m.n] = true
			u.needs = append(u.needs, m.n)
		}
	}
	var pre []op
	for i := range unbinds {
		if u := byOld[unbinds[i].id]; u != nil {
			u.unbind = &unbinds[i]
		} else {
			pre = append(pre, unbinds[i])
		}
	}
	slices.SortStableFunc(units, func(a, b *unit) int {
		return cmp.Or(cmp.Compare(boolRank(a.unbind == nil), boolRank(b.unbind == nil)), cmp.Compare(len(a.needs), len(b.needs)))
	})

	var ub, bd, up []op
	ops, retires := 0, 0
	cut := func() {
		if ops != 0 {
			batches = append(batches, slices.Concat(ub, bd, up))
			ub, bd, up, ops, retires = nil, nil, nil, 0, 0
		}
	}
	add := func(o op, retire int) {
		if ops+1 > MaxOps || retires+retire > c.budget {
			cut()
		}
		switch o.kind {
		case opUnbind:
			ub = append(ub, o)
		case opBind:
			bd = append(bd, o)
		default:
			up = append(up, o)
		}
		ops, retires = ops+1, retires+retire
	}
	for _, u := range pre {
		add(u, 1)
	}
	released := len(pre)
	room := int(c.target.MaxNeighbors) - c.bound + len(pre)
	ids := map[Neighbor]uint32{} // allocated this round
	// try schedules a group of units in one transaction, or one unit larger
	// than a transaction, when the resolver has room and the range has ids.
	try := func(group []*unit) bool {
		var fresh []Neighbor
		seen := map[Neighbor]bool{}
		size, retire, release := 0, 0, 0
		for _, u := range group {
			for _, n := range u.needs {
				if ids[n] == 0 && c.hops[n].id == 0 && !seen[n] {
					seen[n] = true
					fresh = append(fresh, n)
				}
			}
			for _, m := range u.moves {
				if m.moved {
					retire++
				}
			}
			size += len(u.moves)
			if u.unbind != nil {
				release++
			}
		}
		size += len(fresh) + release
		retire += release
		whole := size <= MaxOps && retire <= c.budget
		credit := release
		if !whole {
			if len(group) > 1 {
				return false
			}
			credit = 0 // its bindings precede its unbind by a transaction
		}
		if len(fresh) > room+credit {
			return false
		}
		got := make([]uint32, 0, len(fresh))
		for range fresh {
			id, aerr := c.allocate()
			if aerr != nil {
				for _, g := range got {
					delete(c.reserved, g)
				}
				err = aerr
				return false
			}
			got = append(got, id)
		}
		if whole && (ops+size > MaxOps || retires+retire > c.budget) {
			cut()
		}
		for _, u := range group {
			if u.unbind != nil && whole {
				add(*u.unbind, 1)
			}
		}
		for i, n := range fresh {
			ids[n] = got[i]
			add(op{kind: opBind, id: got[i], n: n}, 0)
		}
		for _, u := range group {
			for _, m := range u.moves {
				id := c.hops[m.n].id
				if id == 0 {
					id = ids[m.n]
				}
				r := 0
				if m.moved {
					r = 1
				}
				add(op{kind: opUpsert, k: m.k, id: id}, r)
			}
		}
		for _, u := range group {
			if u.unbind != nil && !whole {
				add(*u.unbind, 1)
			}
		}
		room += release - len(fresh)
		released += release
		return true
	}
	for pending := units; len(pending) != 0; {
		var next []*unit
		for _, u := range pending {
			c.examined++
			if !try([]*unit{u}) {
				next = append(next, u)
			}
		}
		if len(next) == len(pending) {
			// No unit fits alone: units that share new neighbors may fit
			// together (two gateways each splitting over the same two). The
			// shortest fitting run from the front is found in one walk.
			// scale: a pass examines each waiting unit at most twice and a
			// round has at most one pass per unit, so a round examines at
			// most 2 x units^2 (1024 gateways moving in pairs at a full
			// resolver: 263,680, TestPlanningWorkAtAFullResolverIsBounded);
			// more than one pass only while the resolver is full.
			joined := 0
			seen := map[Neighbor]bool{}
			fresh, size, retire, release := 0, 0, 0, 0
			for n, u := range next {
				c.examined++
				for _, nb := range u.needs {
					if ids[nb] == 0 && c.hops[nb].id == 0 && !seen[nb] {
						seen[nb] = true
						fresh++
					}
				}
				for _, m := range u.moves {
					if m.moved {
						retire++
					}
				}
				size += len(u.moves)
				if u.unbind != nil {
					release++
				}
				if size+fresh+release > MaxOps || retire+release > c.budget {
					break // a longer run only grows
				}
				if n > 0 && fresh <= room+release {
					if try(next[:n+1]) {
						joined = n + 1
					}
					break
				}
			}
			if joined == 0 && released == 0 && c.feasible() {
				// Nothing this round releases room or an id, and no order of
				// whole units fits: the smallest unit that releases is
				// withdrawn with its unbind and reinstalled by the next round.
				// Its routes follow the covering route in between.
				best := -1
				for i, u := range next {
					if u.unbind != nil && (best < 0 || len(u.moves) < len(next[best].moves)) {
						best = i
					}
				}
				if best >= 0 {
					u := next[best]
					for _, m := range u.moves {
						add(op{kind: opErase, k: m.k}, 1)
						deferred = append(deferred, m.k)
					}
					add(*u.unbind, 1)
					room++
					released++
					pending = slices.Delete(next, best, best+1)
					continue
				}
			}
			if joined == 0 {
				for _, u := range next {
					for _, m := range u.moves {
						deferred = append(deferred, m.k)
					}
				}
				if err == nil {
					err = fmt.Errorf("router: no room to bind %d more neighbors (capacity %d)", len(next), c.target.MaxNeighbors)
				}
				break
			}
			next = next[joined:]
		}
		pending = next
	}
	cut()
	return batches, deferred, err
}

// feasible reports whether the desired neighbors fit the resolver room and
// the range at all, so withdrawing to make room can succeed.
func (c *Controller) feasible() bool {
	n := 0
	for _, h := range c.hops {
		if h.want > 0 {
			n++
		}
	}
	// A quarantined id still bound to a desired neighbor serves it; only
	// the others are lost to the range.
	lost := 0
	for id := range c.quarantine {
		if h := c.hops[c.ids[id]]; h == nil || h.id != id || h.want == 0 {
			lost++
		}
	}
	foreign := c.bound - len(c.ids)
	return n <= int(c.target.MaxNeighbors)-foreign && n <= int(c.own.LastID-c.own.FirstID+1)-lost
}

func boolRank(b bool) int {
	if b {
		return 1
	}
	return 0
}

// prune drops planning state nothing needs: a neighbor with no desired
// route and no binding, a dirty key neither desired nor installed. It runs
// after every flush, so refused calls do not accumulate history.
func (c *Controller) prune() {
	for n := range c.dirtyHops {
		if h := c.hops[n]; h == nil || (h.id == 0 && h.want == 0) {
			delete(c.hops, n)
			delete(c.dirtyHops, n)
		}
	}
	for k := range c.dirty {
		if _, want := c.desired[k]; !want {
			if _, has := c.applied[k]; !has {
				delete(c.dirty, k)
			}
		}
	}
}

func (c *Controller) wanted(k key) bool {
	_, ok := c.desired[k]
	return ok && !c.collided[k]
}

// unbinds appends an unbind for each bound neighbor no desired route names
// and no route will reference once ops apply.
func (c *Controller) unbinds(ops []op, neighbors []Neighbor, delta map[uint32]int) []op {
	for _, n := range neighbors {
		if h := c.hops[n]; h != nil && h.id != 0 && h.want == 0 && c.refs[h.id]+delta[h.id] == 0 {
			ops = append(ops, op{kind: opUnbind, id: h.id, n: n})
		}
	}
	// scale: strays exist only after a late send, at most its batch.
	for id := range c.strays {
		if c.refs[id]+delta[id] == 0 {
			ops = append(ops, op{kind: opUnbind, id: id, n: c.ids[id]})
		}
	}
	return ops
}

// commit sends batches in order; confirmed batches stay confirmed if a later
// one fails.
func (c *Controller) commit(ctx context.Context, batches [][]op, res *Result) error {
	for _, batch := range batches {
		if err := c.send(ctx, batch); err != nil {
			return err
		}
		c.confirm(batch, res)
		res.Transactions++
	}
	return nil
}

// send retries only a definite refusal of binds whose ids are still retiring:
// the cursor wrapped onto an id released less than one grace period ago.
func (c *Controller) send(ctx context.Context, batch []op) error {
	for delay := time.Millisecond; ; delay *= 2 {
		tx := c.client.Transaction(bess.WithoutResendAfterUnknown())
		for _, o := range batch {
			if err := c.c.append(tx, o); err != nil {
				return staleOr(err)
			}
		}
		_, err := tx.Commit(ctx)
		var transport *bess.TransportError
		var restarted *bess.DaemonRestartedError
		var stale *bess.StaleResourceError
		var rejected *bess.RejectedError
		switch {
		case err == nil:
			return nil
		case errors.As(err, &transport):
			c.pending = &pending{requestID: tx.RequestID, ops: slices.Clone(batch)}
			return &UncertainError{RequestID: tx.RequestID, Err: err}
		case errors.As(err, &restarted), errors.As(err, &stale):
			return fmt.Errorf("%w: %v", ErrStaleTarget, err)
		case errors.As(err, &rejected) && delay <= 64*time.Millisecond && retiring(batch, rejected):
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(delay):
			}
		case errors.As(err, &rejected):
			// A definite refusal may mean the view is wrong (a graph apply
			// removed what an erase names): reread before the next write.
			c.reload = true
			return err
		default:
			return err
		}
	}
}

func retiring(batch []op, e *bess.RejectedError) bool {
	for _, f := range e.Failures {
		if f.Index < 0 || f.Index >= len(batch) || batch[f.Index].kind != opBind ||
			!strings.HasSuffix(f.Error, " is still retiring") {
			return false
		}
	}
	return len(e.Failures) != 0
}

// confirm records a batch the daemon applied. The batch is atomic, so its
// effects apply binds first and unbinds last, whatever order it staged.
func (c *Controller) confirm(batch []op, res *Result) {
	for _, o := range batch {
		if o.kind == opBind {
			h := c.hop(o.n)
			h.id, c.ids[o.id] = o.id, o.n
			if c.hold != 0 {
				h.until = time.Now().Add(c.hold)
			}
			delete(c.reserved, o.id)
			c.bound++
			res.Bound++
		}
	}
	for _, o := range batch {
		if o.kind == opUnbind {
			continue
		}
		switch o.kind {
		case opUpsert:
			if old, ok := c.applied[o.k]; ok {
				c.refs[old]--
			}
			c.applied[o.k] = o.id
			c.refs[o.id]++
			res.Upserted++
		case opErase:
			c.refs[c.applied[o.k]]--
			delete(c.applied, o.k)
			res.Erased++
		}
	}
	for _, o := range batch {
		if o.kind == opUnbind {
			if c.strays[o.id] {
				delete(c.strays, o.id)
			} else {
				c.hops[o.n].id, c.hops[o.n].until = 0, time.Time{}
			}
			delete(c.ids, o.id)
			delete(c.refs, o.id)
			c.bound--
			res.Unbound++
		}
	}
}

// resolve asks for an uncertain transaction's outcome. A journal miss may mean
// the send has not arrived yet, so no id it names is ever bound again (a late
// upsert through a rebound id would forward to another gateway), and the
// confirmed view is reread rather than guessed; until a reread succeeds,
// nothing else is written.
func (c *Controller) resolve(ctx context.Context) error {
	p := c.pending
	known, rec, epoch, err := c.client.GetTransaction(ctx, p.requestID)
	if err != nil {
		return &UncertainError{RequestID: p.requestID, Err: err}
	}
	if epoch != c.target.Epoch {
		return ErrStaleTarget
	}
	c.pending = nil
	switch {
	case known && rec.GetOutcome() == pb.TransactionRecord_OUTCOME_APPLIED:
		c.confirm(p.ops, &Result{})
		// What it changed is planned again: a call since may have changed
		// its mind about those keys and pruned them meanwhile.
		for _, o := range p.ops {
			if o.kind == opErase || o.kind == opUpsert {
				c.dirty[o.k] = true
			} else {
				c.dirtyHops[o.n] = true
			}
		}
		return nil
	case known:
		for _, o := range p.ops {
			if o.kind == opBind {
				delete(c.reserved, o.id)
			}
		}
		// A refusal means the view is wrong, as for one answered at once.
		c.reload = true
		return c.load(ctx)
	}
	for _, o := range p.ops {
		if o.kind != opErase {
			delete(c.reserved, o.id)
			c.quarantine[o.id] = true
		}
	}
	c.reload = true
	return c.load(ctx)
}
