// SPDX-License-Identifier: BSD-3-Clause

package router

import (
	"cmp"
	"context"
	"errors"
	"fmt"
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
}

// Status describes the controller's confirmed view.
type Status struct {
	Routes, Neighbors int     // owned entries as last confirmed
	Collisions        []Route // desired routes a foreign route holds, sorted
	Quarantined       int     // ids of an unresolved transaction, never reused
	Uncertain         string  // the request id awaiting an outcome, if any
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
	maxOps     int  // MaxOps, or less within the daemon's retire budget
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
	// Each operation may retire one object, and the engine refuses a
	// transaction above half the retire high water.
	st, err := client.ResourceStatus(ctx)
	if err != nil {
		return nil, staleOr(err)
	}
	maxOps := MaxOps
	if budget := st.GetRcuHighWater() / 2; budget > 0 && budget < uint64(maxOps) {
		maxOps = int(budget)
	}
	own.Domains = slices.Clone(own.Domains)
	t.Interfaces = cloneInterfaces(t.Interfaces)
	ctl := &Controller{client: client, target: t, own: own, domains: domains, c: c, maxOps: maxOps,
		desired: map[key]Neighbor{}, collided: map[key]bool{}, reserved: map[uint32]bool{},
		quarantine: map[uint32]bool{}, dirty: map[key]bool{}, dirtyHops: map[Neighbor]bool{}}
	if err := ctl.load(ctx); err != nil {
		return nil, err
	}
	return ctl, nil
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
	c.applied, c.foreign, c.hops, c.ids, c.refs, c.strays = applied, foreign, hops, ids, refs, strays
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
			return Result{}, err
		}
	}
	if err := c.load(ctx); err != nil {
		return Result{}, err
	}
	return c.flush(ctx)
}

// Status reports the confirmed view. scale: O(collisions).
func (c *Controller) Status() Status {
	c.mu.Lock()
	defer c.mu.Unlock()
	s := Status{Routes: len(c.applied), Neighbors: len(c.ids), Quarantined: len(c.quarantine)}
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
// changes gateway moves in one transaction and never falls back.
func (c *Controller) flush(ctx context.Context) (res Result, err error) {
	res.Collisions = len(c.collided)
	defer func() {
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

	delta := map[uint32]int{}
	var ops []op
	for _, k := range keys {
		if id, ok := c.applied[k]; ok && !c.wanted(k) {
			ops = append(ops, op{kind: opErase, k: k})
			delta[id]--
		}
	}
	ops = c.unbinds(ops, neighbors, delta)
	if err = c.commit(ctx, slices.Collect(slices.Chunk(ops, c.maxOps)), &res); err != nil {
		return res, err
	}

	// Phase two in rounds. A round plans every key it has an id for and
	// commits; the ids its unbinds release serve the keys it deferred (a
	// released id waits out its grace period in send's retry). A round that
	// releases nothing ends the call: the range is exhausted.
	for remaining := keys; len(remaining) != 0; {
		clear(delta)
		var body []op
		var deferred []key
		var exhausted error
		alloc := map[Neighbor]uint32{}
		for _, k := range remaining {
			if !c.wanted(k) {
				continue
			}
			n := c.desired[k]
			id := c.hops[n].id
			if id == 0 {
				if id = alloc[n]; id == 0 {
					if exhausted == nil {
						id, exhausted = c.allocate()
					}
					if exhausted != nil {
						deferred = append(deferred, k)
						continue
					}
					alloc[n] = id
					body = append(body, op{kind: opBind, id: id, n: n})
				}
			}
			if old, ok := c.applied[k]; !ok || old != id {
				body = append(body, op{kind: opUpsert, k: k, id: id})
				if ok {
					delta[old]--
				}
			}
		}
		unbound := res.Unbound
		if err = c.commit(ctx, c.pack(body, c.unbinds(nil, neighbors, delta)), &res); err != nil {
			return res, err
		}
		if len(deferred) != 0 && res.Unbound == unbound {
			return res, exhausted
		}
		remaining = deferred
	}
	c.prune()
	c.dirty, c.dirtyHops = reset(c.dirty), reset(c.dirtyHops)
	return res, nil
}

// reset empties m. A map keeps the buckets of its largest size, and a clear
// or a range walks them all, so one that grew for a full replacement is
// replaced: an update after it costs what it changed. scale: O(1) when small.
func reset[K comparable, V any](m map[K]V) map[K]V {
	if len(m) > 64 {
		return map[K]V{}
	}
	clear(m)
	return m
}

// unit is routes that move together in phase two: every upsert off one id
// (with the unbind that releases it), or every new route to one id.
type unit struct {
	unbind *op
	ups    []op
}

// pack splits phase two into transactions that each stand alone. The daemon
// checks resolver capacity in staging order and references on the final
// state, so a transaction stages its unbinds, then its binds, then its
// upserts. Every upsert moving routes off one id travels with the unbind
// that releases it, so one transaction never needs more bindings than it
// frees; units that release go first. A unit beyond one transaction binds in
// its first and unbinds in its last, and needs one spare binding meanwhile.
// scale: O(ops).
func (c *Controller) pack(body, unbinds []op) [][]op {
	binds := map[uint32]op{} // new id -> its bind
	byOld, byNew := map[uint32]*unit{}, map[uint32]*unit{}
	var units []*unit
	group := func(m map[uint32]*unit, id uint32) *unit {
		u := m[id]
		if u == nil {
			u = &unit{}
			m[id] = u
			units = append(units, u)
		}
		return u
	}
	for _, o := range body {
		switch old, moved := c.applied[o.k]; {
		case o.kind == opBind:
			binds[o.id] = o
		case moved:
			u := group(byOld, old)
			u.ups = append(u.ups, o)
		default:
			u := group(byNew, o.id)
			u.ups = append(u.ups, o)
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
	releases := func(u *unit) int {
		if u.unbind != nil {
			return 0
		}
		return 1
	}
	slices.SortStableFunc(units, func(a, b *unit) int { return cmp.Compare(releases(a), releases(b)) })

	var batches [][]op
	var ub, bd, up []op
	size := func() int { return len(ub) + len(bd) + len(up) }
	cut := func() {
		if size() != 0 {
			batches = append(batches, slices.Concat(ub, bd, up))
			ub, bd, up = nil, nil, nil
		}
	}
	for _, u := range pre {
		if size() == c.maxOps {
			cut()
		}
		ub = append(ub, u)
	}
	emitted := map[uint32]bool{}
	for _, u := range units {
		var need []op
		for _, o := range u.ups {
			if b, ok := binds[o.id]; ok && !emitted[o.id] {
				emitted[o.id] = true
				need = append(need, b)
			}
		}
		n := len(need) + len(u.ups)
		if u.unbind != nil {
			n++
		}
		if size()+n > c.maxOps {
			cut()
		}
		if n <= c.maxOps {
			if u.unbind != nil {
				ub = append(ub, *u.unbind)
			}
			bd, up = append(bd, need...), append(up, u.ups...)
			continue
		}
		for _, o := range slices.Concat(need, u.ups) {
			if size() == c.maxOps {
				cut()
			}
			if o.kind == opBind {
				bd = append(bd, o)
			} else {
				up = append(up, o)
			}
		}
		if u.unbind != nil {
			if size() == c.maxOps {
				cut()
			}
			ub = append(ub, *u.unbind)
		}
	}
	cut()
	return batches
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
			c.hop(o.n).id, c.ids[o.id] = o.id, o.n
			delete(c.reserved, o.id)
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
				c.hops[o.n].id = 0
			}
			delete(c.ids, o.id)
			delete(c.refs, o.id)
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
		return nil
	case known:
		for _, o := range p.ops {
			if o.kind == opBind {
				delete(c.reserved, o.id)
			}
		}
		return nil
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
