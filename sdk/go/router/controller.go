// SPDX-License-Identifier: BSD-3-Clause

package router

import (
	"cmp"
	"context"
	"encoding/binary"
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

// MaxWeight bounds the weights of one route's Paths, summed after they are
// divided by their greatest common divisor: the Router's group has as many
// selection slots (NextHopGroup::kMaxMembers).
const MaxWeight = 64

// Path is one neighbor of a multipath route and its share of the flows.
type Path struct {
	Neighbor Neighbor
	Weight   uint32 // relative to the other paths' weights, not 0
}

// Route forwards Prefix in Domain to Via, or spreads its flows over Paths by
// weight: exactly one of the two is set. The order of Paths means nothing, a
// repeated neighbor adds its weights, and one distinct neighbor is the same as
// Via. More than one needs a controller that owns groups (Ownership).
type Route struct {
	Domain uint32
	Prefix netip.Prefix
	Via    Neighbor
	Paths  []Path
}

// Change installs Route, or with Withdraw removes the route at its
// (Domain, Prefix), whatever its Via or Paths.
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
//     A group outside the range below that names an owned id, as one that an
//     earlier controller left, keeps it bound (Status.ForeignGroups).
//   - FirstGroup..LastGroup (inclusive; 0, 0: none) are next-hop group ids no
//     one else uses, in any domain. Routes with several Paths need one group
//     per distinct set, and one spare: without it, a set that changes is
//     withdrawn while its group's id is released. When the resolver is full as
//     well, a neighbor that several sets lose at once needs a spare for each.
type Ownership struct {
	FirstID, LastID       uint32
	Domains               []uint32
	FirstGroup, LastGroup uint32
}

// Result counts one call's confirmed writes.
type Result struct {
	Upserted, Erased, Bound, Unbound int
	GroupsWritten, GroupsErased      int
	Transactions                     int
	Collisions                       int // desired routes withheld: a foreign route holds the key
	Waiting                          int // routes held until their gateway resolves (HoldUnresolved): call Settle
	Starved                          int // routes left as they were for want of room (ShortageError)
}

// Status describes the controller's confirmed view.
type Status struct {
	Routes, Neighbors, Groups int     // owned entries as last confirmed
	Collisions                []Route // desired routes a foreign route holds, sorted
	Quarantined               int     // ids of an unresolved transaction, never reused
	Uncertain                 string  // the request id awaiting an outcome, if any
	Waiting                   int     // routes held until their gateway resolves
	Starved                   int     // routes left as they were for want of room
	Shortage                  string  // what they lack, "" with none
	// Groups outside the owned range that name owned next-hop ids, as a
	// controller leaves them that owned a larger range. They keep those
	// bindings, and routes to them are foreign; a controller that owns their
	// ids again releases both.
	ForeignGroups int
}

// ShortageError reports that everything was written but Routes, for which the
// owned ranges have no id, or the resolver or the route table no room. An
// installed one keeps its old path. It is no failure to retry: every call plans them again once
// something they could use is released, and returns this until none is left.
// What another writer releases is seen by Resync, by Replace, and by an Update
// without changes, which read the router first.
type ShortageError struct {
	Routes int
	Reason string // which range, the resolver or which route table, without counts that vary
}

func (e *ShortageError) Error() string {
	return fmt.Sprintf("router: %s: %d routes not written", e.Reason, e.Routes)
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

// ref is what a route names: a next-hop id, or a group id with groupBit set.
// Router ids fit 24 bits (Target.validate). 0 names nothing.
type ref uint32

const groupBit ref = 1 << 31

func (r ref) group() bool { return r&groupBit != 0 }
func (r ref) id() uint32  { return uint32(r &^ groupBit) }

// set is the canonical content of a group: distinct neighbors in order, with
// weights that have no common divisor. There is one *set per content
// (Controller.sets), so equal pointers mean equal content.
type set struct {
	key     string
	members []Path
	id      ref // the group routes are planned through; 0 while unwritten
	want    int // desired, non-colliding routes through it
}

// dest is where a desired route goes: a set, or without one a neighbor.
type dest struct {
	n Neighbor
	s *set
}

func (d dest) equal(o dest) bool {
	return d == o || (d.s != nil && o.s != nil && d.s.key == o.s.key)
}

// group is a written, immutable group: its content and the distinct next-hop
// ids it names.
type group struct {
	s    *set
	hops []ref
}

// idRange is one owned range of ids.
type idRange struct {
	first, last, cursor ref
}

func (r idRange) owns(id ref) bool { return id != 0 && id >= r.first && id <= r.last }
func (r idRange) size() int {
	if r.first == 0 {
		return 0
	}
	return int(r.last-r.first) + 1
}

type hop struct {
	id   ref // the bound id routes are planned through; 0 while unbound
	want int // desired, non-colliding routes and desired sets through this neighbor
	// While set, and until then, the router may not have resolved it: routes
	// that forward some other way are not moved to it (HoldUnresolved).
	until time.Time
}

type opKind uint8

// In the order a transaction stages them: the daemon counts resolver capacity
// operation by operation. It checks references on the final state.
const (
	opUnbind opKind = iota
	opBind
	opGroup // write a group
	opErase
	opUpsert
	opUngroup // erase a group
	opKinds
)

type op struct {
	kind opKind
	k    key
	id   ref
	n    Neighbor
	s    *set  // opGroup: its content
	hops []ref // opGroup: the ids of s.members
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

	desired  map[key]dest
	collided map[key]bool
	applied  map[key]ref  // owned routes as confirmed
	foreign  map[key]bool // exact keys in owned domains held by others
	hops     map[Neighbor]*hop
	sets     map[string]*set  // by content: desired, written or being planned
	ids      map[ref]Neighbor // owned bound ids
	groups   map[ref]*group   // owned written groups
	refs     map[ref]int      // confirmed routes naming each owned id, and groups naming each hop
	// Owned entries to move off and release: a second id bound to one neighbor
	// (a late send), a second group of one content, a group naming a stray hop.
	strays     map[ref]bool
	pinned     map[ref]int  // owned hops named by groups that are not owned, counted in refs
	foreigners int          // those groups
	reserved   map[ref]bool // allocated, not yet confirmed
	quarantine map[ref]bool
	hopIDs     idRange
	groupIDs   idRange
	dirty      map[key]bool
	dirtyHops  map[Neighbor]bool
	dirtySets  map[*set]bool
	pending    *pending
	reload     bool // the confirmed view is unknown until a load succeeds
	budget     int  // retirements one transaction may declare
	examined   int  // units phase two examined, so tests count planning work
	bound      int  // bindings in the router, owned or not, as last read and confirmed

	hold    time.Duration         // 0: routes never wait for a gateway
	held    map[key]dest          // routes waiting, and for what; not dirty
	heldFor map[dest]map[key]bool // the same, by destination

	starved map[key]bool // routes without room, as last tried: neither dirty nor in any want
	short   shortage     // why
	eased   bool         // since then, something happened that may let one in

	over    map[table]map[key]bool // new routes a full route table refused: neither dirty nor in any want
	refused map[key]bool           // those of the current plan
	lacked  map[key]bool           // those before the last load or failed release, until they are planned
	tries   map[table]*tries       // the flush's refusals, since the table last lost a route
	freed   map[table]int          // the flush's erased routes, less those added
	picks   map[table]int          // waiting routes the flush planned again, less those erased
	away    map[key]bool           // routes withdrawn only to free what they use, until a flush ends well
	added   []key                  // routes written anew, as long
	yielded map[key]bool           // those that made room for one of away, as long
	yields  map[key]int            // by the one they made room for, in the flush

	planned int // keys flushes planned, so tests count the work
	visited int // neighbors and sets flushes planned, likewise
}

// table is one route table of the router: a domain's, for one family.
type table struct {
	domain uint32
	v6     bool
}

func (k key) table() table { return table{k.domain, k.prefix.Addr().Is6()} }

// maxRefusals bounds the transactions one flush spends on finding which routes
// a full table still takes. A refusal does not say whether rules or tbl8 groups
// are short, and only a longer prefix needs a group, so after that many, every
// new route at least as long as the shortest one refused waits untried.
const maxRefusals = 8

// tries are the refusals of one table.
type tries struct {
	n, shortest int
	keys        map[key]bool
}

// shortage is what starved routes lack, and whose release may help them: a
// binding or a group may also be what makes everything desired fit.
type shortage struct {
	ids, groups, room bool
	onHops, onGroups  bool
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
	groups := own.FirstGroup != 0 || own.LastGroup != 0
	if groups && (own.FirstGroup == 0 || own.FirstGroup > own.LastGroup || own.LastGroup > t.MaxGroups) {
		return nil, fmt.Errorf("router: invalid owned group range %d..%d (the router has %d)", own.FirstGroup, own.LastGroup, t.MaxGroups)
	}
	domains := make(map[uint32]bool, len(own.Domains))
	for _, d := range own.Domains {
		if d >= t.MaxDomains || domains[d] {
			return nil, fmt.Errorf("router: invalid or repeated domain %d", d)
		}
		domains[d] = true
	}
	c, err := loadCodec(ctx, client, t, groups)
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
		hopIDs:  idRange{first: ref(own.FirstID), last: ref(own.LastID)},
		desired: map[key]dest{}, collided: map[key]bool{}, reserved: map[ref]bool{},
		quarantine: map[ref]bool{}, dirty: map[key]bool{}, dirtyHops: map[Neighbor]bool{}, dirtySets: map[*set]bool{},
		held: map[key]dest{}, heldFor: map[dest]map[key]bool{}, starved: map[key]bool{},
		over: map[table]map[key]bool{}, refused: map[key]bool{}, lacked: map[key]bool{},
		tries: map[table]*tries{}, freed: map[table]int{}, picks: map[table]int{}, away: map[key]bool{},
		yielded: map[key]bool{}, yields: map[key]int{}}
	if groups {
		ctl.groupIDs = idRange{first: groupBit | ref(own.FirstGroup), last: groupBit | ref(own.LastGroup)}
	}
	if err := ctl.load(ctx); err != nil {
		return nil, err
	}
	return ctl, nil
}

// HoldUnresolved makes a route wait, for at most d after its gateway is
// bound, until the router has resolved that gateway. Only a route whose
// packets go some other way meanwhile waits: one that moves from another
// gateway, or one a shorter installed prefix covers. A gateway found
// unreachable ends the wait. A route with several Paths waits until none of
// its gateways is waited for. The gateway is bound at once, and everything
// else is written at once; Result.Waiting counts what is held, and Settle
// writes it. Nothing waits when d is 0 (the default) or when the target does
// not report its neighbors (Capabilities.NeighborAction), nor when the resolver,
// the id range or the group range has no room for the old and the new together.
// In a shortage (ShortageError) only the routes without room do not wait.
func (c *Controller) HoldUnresolved(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.hold = max(d, 0)
	idle := c.idleGroups()
	for _, h := range c.hops {
		c.suspect(h, idle)
	}
}

// Settle writes held routes whose gateway has resolved since, or whose wait
// is over, and finishes what a failed call left. Call it while Result.Waiting
// is not zero; before the first Replace it withdraws every adopted route, as
// Update does. It does not reread the router for a shortage. scale: one read of the
// router's neighbors, O(gateways waited for), and O(routes held for a gateway)
// when it settled.
func (c *Controller) Settle(ctx context.Context) (Result, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.held) != 0 {
		var on []Neighbor
		for d := range c.heldFor {
			on = d.neighbors(on)
		}
		c.ask(ctx, on)
	}
	ended, now := false, time.Now()
	for d, keys := range c.heldFor {
		if c.unsettled(d, now) {
			continue
		}
		ended = true
		for k := range keys {
			c.release(k)
		}
	}
	// What an earlier call could not finish is due as well.
	unfinished := c.pending != nil || c.reload || len(c.dirty) != 0 || len(c.dirtyHops) != 0 || len(c.dirtySets) != 0
	if !ended && !unfinished && !c.eased {
		return Result{Waiting: len(c.held), Collisions: len(c.collided), Starved: c.lacking()}, c.shortageError()
	}
	return c.flush(ctx)
}

// shortageError is nil when no route is starved.
func (c *Controller) shortageError() error {
	n := c.lacking()
	if n == 0 {
		return nil
	}
	return &ShortageError{Routes: n, Reason: c.shortageReason()}
}

// lacking is how many routes are set aside for want of any room.
// scale: O(route tables).
func (c *Controller) lacking() int {
	n := len(c.starved)
	for _, keys := range c.over {
		n += len(keys)
	}
	return n
}

func (c *Controller) shortageReason() string {
	var why []string
	for t := range c.over {
		family := "IPv4"
		if t.v6 {
			family = "IPv6"
		}
		why = append(why, fmt.Sprintf("the %s route table of domain %d is full", family, t.domain))
	}
	slices.Sort(why)
	if len(c.starved) == 0 {
		return strings.Join(why, ", ")
	}
	if c.short.ids {
		why = append(why, fmt.Sprintf("owned ids %d..%d exhausted", c.own.FirstID, c.own.LastID))
	}
	if c.short.groups {
		why = append(why, fmt.Sprintf("owned groups %d..%d exhausted", c.own.FirstGroup, c.own.LastGroup))
	}
	if c.short.room || (!c.short.ids && !c.short.groups) {
		why = append(why, fmt.Sprintf("no resolver room (capacity %d)", c.target.MaxNeighbors))
	}
	return strings.Join(why, ", ")
}

// starve sets keys aside after round r, which planned every desired route, found
// no room for them. A starved route wants nothing: a binding or a group that
// only starved routes would use is released here, as one that nobody wants is
// anywhere else, and offered to all of them. They are planned again together
// when something happens that could let one in (ease), or with one of them that
// changes, so an update beside them costs its own changes and no reread.
// scale: O(keys), and O(members) per distinct set.
func (c *Controller) starve(ctx context.Context, keys []key, r *round, res *Result) error {
	hops, groups := c.feasible()
	c.short = shortage{ids: r.short[0] != 0, groups: r.short[1] != 0, room: r.full}
	c.short.onHops = c.short.ids || c.short.room || !hops
	c.short.onGroups = c.short.groups || !groups
	idle := map[Neighbor]bool{}
	for _, k := range keys {
		if c.starved[k] {
			continue
		}
		c.starved[k] = true
		d := c.desired[k]
		if d.s == nil || d.s.want == 1 {
			for _, n := range d.neighbors(nil) {
				idle[n] = true
			}
		}
		c.want(d, -1)
	}
	c.eased = false
	t := c.newRound().trial()
	t.idle(slices.SortedFunc(maps.Keys(idle), compareNeighbor), nil)
	err := c.commit(ctx, slices.Collect(slices.Chunk(t.unbind, min(MaxOps, c.budget))), res)
	if err != nil {
		c.retryStarved() // with the next call
	}
	return err
}

// overflow sets the plan's refused routes aside, as starve does: they want
// nothing, and a binding only they would use is released.
// scale: O(refused), and O(members) per distinct set.
func (c *Controller) overflow(ctx context.Context, res *Result) error {
	if len(c.refused) == 0 {
		return nil
	}
	idle := map[Neighbor]bool{}
	var sets []*set
	keys := slices.Collect(maps.Keys(c.refused))
	for _, k := range keys {
		t := k.table()
		if c.over[t] == nil {
			c.over[t] = map[key]bool{}
		}
		c.over[t][k] = true
		d := c.desired[k]
		c.want(d, -1)
		if d.s == nil {
			idle[d.n] = true
		} else if d.s.want == 0 {
			sets = append(sets, d.s)
			for _, n := range d.neighbors(nil) {
				idle[n] = true
			}
		}
	}
	clear(c.refused)
	t := c.newRound().trial()
	t.idle(slices.SortedFunc(maps.Keys(idle), compareNeighbor), sets)
	err := c.commit(ctx, slices.Collect(slices.Chunk(slices.Concat(t.ungroup, t.unbind), min(MaxOps, c.budget))), res)
	if err != nil {
		for _, k := range keys {
			c.again(k) // with the next call
			c.lacked[k] = true
		}
		c.retryStarved() // those of this plan are still dirty
	}
	return err
}

// again wants and plans a route of over.
func (c *Controller) again(k key) {
	c.unrefuse(k)
	d := c.intern(c.desired[k]) // its set may have been forgotten
	c.desired[k] = d
	c.want(d, 1)
	c.replan(k, d)
}

// refill plans again as many of the routes a full table refused as it lost
// since, and reports whether there are any. Room that one of them cannot use is
// offered to another, maxRefusals times; then it waits for a reread.
// scale: O(routes lost), not O(routes set aside).
func (c *Controller) refill() (any bool) {
	for t, keys := range c.over {
		n := min(c.freed[t], maxRefusals-c.picks[t])
		for k := range keys {
			if n <= 0 {
				break
			}
			if tr := c.tries[t]; tr != nil && tr.keys[k] {
				continue
			}
			n--
			c.picks[t]++
			c.again(k)
			any = true
		}
	}
	return any
}

// barred reports whether k is a new route that maxRefusals leaves untried.
func (c *Controller) barred(k key) bool {
	tr := c.tries[k.table()]
	if tr == nil || tr.n < maxRefusals || k.prefix.Bits() < tr.shortest || c.away[k] {
		return false
	}
	_, old := c.applied[k]
	return !old
}

// yield withdraws a route the flush wrote anew, for k, which was there before
// and was withdrawn only to free what it used: one at least as long if there is
// one, which may hold its tbl8 group, or else one shorter, once: if rules are
// short that is enough, and if not it is no use. It reports whether it did.
func (c *Controller) yield(ctx context.Context, k key, res *Result) (bool, error) {
	if !c.away[k] || c.yields[k] == maxRefusals {
		return false, nil
	}
	last := -1
	for i, a := range slices.Backward(c.added) {
		if _, on := c.applied[a]; !on || a.table() != k.table() {
			continue
		}
		if last < 0 && c.yields[k] == 0 {
			last = i
		}
		if a.prefix.Bits() >= k.prefix.Bits() {
			last = i
			break
		}
	}
	if last < 0 {
		return false, nil
	}
	a := c.added[last]
	c.added = slices.Delete(c.added, last, last+1)
	c.yields[k]++
	c.yielded[a] = true
	c.replan(a, c.desired[a]) // an earlier call may have written it
	if err := c.commit(ctx, [][]op{{{kind: opErase, k: a}}}, res); err != nil {
		return false, err
	}
	c.refused[a] = true
	return true, nil
}

// unrefuse takes k from those set aside, and reports whether it was there.
func (c *Controller) unrefuse(k key) bool {
	t := k.table()
	if !c.over[t][k] {
		return false
	}
	if delete(c.over[t], k); len(c.over[t]) == 0 {
		delete(c.over, t)
	}
	return true
}

// ease notes that a binding or a group was released, that one nobody wants has
// a user less, or that a demand ended: a starved route may take its place, or
// be the one that releases it, or everything may fit now.
func (c *Controller) ease(group bool) {
	if len(c.starved) != 0 && ((group && c.short.onGroups) || (!group && c.short.onHops)) {
		c.eased = true
	}
}

// retryStarved wants and plans every starved route again. scale: O(starved),
// once for each release that it brings about.
func (c *Controller) retryStarved() {
	for k := range c.starved {
		d := c.intern(c.desired[k]) // its set may have been forgotten
		c.desired[k] = d
		c.want(d, 1)
		c.replan(k, d)
	}
	c.unstarve()
}

func (c *Controller) unstarve() {
	clear(c.starved)
	c.short, c.eased = shortage{}, false
}

// holdRoute keeps k out of planning until its gateways settle or its desired
// destination changes.
func (c *Controller) holdRoute(k key, d dest) {
	c.held[k] = d
	if c.heldFor[d] == nil {
		c.heldFor[d] = map[key]bool{}
	}
	c.heldFor[d][k] = true
}

// release plans k again, with what it leaves if it moves.
func (c *Controller) release(k key) {
	d, ok := c.held[k]
	if !ok {
		return
	}
	delete(c.held, k)
	if delete(c.heldFor[d], k); len(c.heldFor[d]) == 0 {
		delete(c.heldFor, d)
	}
	c.replan(k, d)
}

// replan plans k, set aside on its way to d, with what it leaves if it moves.
func (c *Controller) replan(k key, d dest) {
	c.dirty[k] = true
	if d.s == nil {
		c.dirtyHops[d.n] = true
	} else {
		c.dirtySets[d.s] = true
	}
	if id, ok := c.applied[k]; ok {
		c.markRef(id)
	}
}

// markRef plans what id is, and what releasing it could release.
func (c *Controller) markRef(id ref) {
	if !id.group() {
		c.dirtyHops[c.ids[id]] = true
		return
	}
	g := c.groups[id]
	c.dirtySets[g.s] = true
	for _, h := range g.hops {
		c.dirtyHops[c.ids[h]] = true
	}
}

// neighbors appends the gateways of d to to.
func (d dest) neighbors(to []Neighbor) []Neighbor {
	if d.s == nil {
		return append(to, d.n)
	}
	for _, m := range d.s.members {
		to = append(to, m.Neighbor)
	}
	return to
}

// ref is the id routes to d name; 0 while it is unbound or unwritten.
func (c *Controller) ref(d dest) ref {
	if d.s != nil {
		return d.s.id
	}
	return c.hops[d.n].id
}

// unsettled reports whether a gateway of d is still waited for.
func (c *Controller) unsettled(d dest, now time.Time) bool {
	if d.s == nil {
		return c.hops[d.n].unsettled(now)
	}
	return slices.ContainsFunc(d.s.members, func(m Path) bool { return c.hops[m.Neighbor].unsettled(now) })
}

// suspect makes routes wait for a binding this controller did not see
// resolve: an adopted one that no route uses, directly or through a group.
func (c *Controller) suspect(h *hop, idle map[ref]int) {
	if c.hold != 0 && h.id != 0 && c.refs[h.id] == idle[h.id] {
		h.until = time.Now().Add(c.hold)
	}
}

// idleGroups counts, for each hop, the groups naming it that no route of this
// controller names.
// scale: O(owned groups), only at a load and in HoldUnresolved.
func (c *Controller) idleGroups() map[ref]int {
	idle := maps.Clone(c.pinned)
	if idle == nil {
		idle = map[ref]int{}
	}
	for id, g := range c.groups {
		if c.refs[id] != 0 {
			continue
		}
		for _, h := range g.hops {
			idle[h]++
		}
	}
	return idle
}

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
// planning. scale: one filtered GetPipeline, O(entries in the router's
// tables), bounded by bess.MaxMessageBytes; never a paged scan, whose gaps
// would read as withdrawals.
func (c *Controller) load(ctx context.Context) error {
	tables := []string{c.c.hops.Name, c.c.neighbors.Name, c.c.routes.Name}
	if c.c.groups.Name != "" {
		// Not owning any does not mean none names an owned hop.
		tables = append(tables, c.c.groups.Name)
	}
	snap, err := c.client.Pipeline(ctx, bess.WithResources(tables...))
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
		if id := getUint(k, 1); c.hopIDs.owns(ref(id)) {
			return fmt.Errorf("router: static next hop %d is inside the owned range", id)
		}
	}
	ids, maxID := map[ref]Neighbor{}, ref(0)
	c.bound = len(contents[c.c.neighbors.Name])
	for _, e := range contents[c.c.neighbors.Name] {
		k, err := decode(e.GetKey(), c.c.id)
		if err != nil {
			return err
		}
		id := ref(getUint(k, 1))
		if !c.hopIDs.owns(id) {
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
	refs, pinned := map[ref]int{}, map[ref]int{}
	groups, maxGroup, foreigners, gerr := c.loadGroups(contents[c.c.groups.Name], ids, refs, pinned)
	if gerr != nil {
		return gerr
	}
	applied, foreign := map[key]ref{}, map[key]bool{}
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
		id, what := ref(getUint(vm, 1)), "id"
		if g := getUint(vm, 2); id == 0 && g != 0 {
			id, what = groupBit|ref(g), "group"
		}
		owned := c.hopIDs.owns(id) || c.groupIDs.owns(id)
		switch {
		case owned && (!c.domains[k.domain] || (ids[id] == Neighbor{} && groups[id] == nil)):
			return fmt.Errorf("router: route %s in domain %d names owned %s %d it may not", k.prefix, k.domain, what, id.id())
		case !c.domains[k.domain]:
		case !k.prefix.IsValid() || k.prefix != k.prefix.Masked():
			return fmt.Errorf("router: invalid route key %s", k.prefix)
		case owned:
			applied[k] = id
			refs[id]++
		default:
			foreign[k] = true
		}
	}
	// One id per neighbor is planned through: the most referenced, then the
	// lowest. Any other was bound by a send that arrived after its outcome
	// was given up; its routes move off it and it is unbound.
	hops, strays := map[Neighbor]*hop{}, map[ref]bool{}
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
	// So for groups: one per content, and none that keeps a stray hop bound.
	sets := map[string]*set{}
	for id, g := range groups {
		if have := sets[g.s.key]; have != nil {
			g.s = have
		} else {
			sets[g.s.key] = g.s
		}
		switch s := g.s; {
		case slices.ContainsFunc(g.hops, func(h ref) bool { return strays[h] }):
			strays[id] = true
		case s.id == 0:
			s.id = id
		case refs[id] > refs[s.id] || (refs[id] == refs[s.id] && id < s.id):
			strays[s.id], s.id = true, id
		default:
			strays[id] = true
		}
	}
	before := c.hops
	c.applied, c.foreign, c.hops, c.ids, c.refs, c.strays = applied, foreign, hops, ids, refs, strays
	c.groups, c.sets = groups, sets
	c.pinned, c.foreigners = pinned, foreigners
	c.unstarve() // markAll plans every route
	for _, keys := range c.over {
		maps.Copy(c.lacked, keys)
	}
	clear(c.over)
	clear(c.refused)
	idle := c.idleGroups()
	for n, h := range hops {
		if old := before[n]; old != nil && old.id != 0 {
			h.until = old.until // a readback does not end a wait
		} else {
			c.suspect(h, idle)
		}
	}
	clear(c.held) // markAll plans every route
	clear(c.heldFor)
	c.hopIDs.restart(maxID)
	c.groupIDs.restart(maxGroup)
	clear(c.collided)
	for k, d := range c.desired {
		if d.s != nil {
			if have := sets[d.s.key]; have != nil {
				d.s = have
			} else {
				d.s.id, d.s.want = 0, 0
				sets[d.s.key] = d.s
			}
			c.desired[k] = d
		}
		if foreign[k] {
			c.collided[k] = true
		} else {
			c.want(d, 1)
		}
	}
	// What was dirty against the old view is planned against this one.
	clear(c.dirty)
	clear(c.dirtyHops)
	clear(c.dirtySets)
	c.markAll()
	c.reload = false
	return nil
}

// loadGroups reads the owned groups and counts the ids they name into refs. An
// owned id named by another group is counted there and in pinned: the engine
// refuses to unbind it. foreigners is how many such groups there are.
func (c *Controller) loadGroups(entries []*pb.ResourceEntry, ids map[ref]Neighbor, refs, pinned map[ref]int) (
	groups map[ref]*group, last ref, foreigners int, err error) {
	groups = map[ref]*group{}
	for _, e := range entries {
		k, err := decode(e.GetKey(), c.c.groupID)
		if err != nil {
			return nil, 0, 0, err
		}
		v, err := decode(e.GetValue(), c.c.group)
		if err != nil {
			return nil, 0, 0, err
		}
		id, members, standby := groupBit|ref(getUint(k, 1)), getUints(v, 1), getUints(v, 2)
		if !c.groupIDs.owns(id) {
			names := slices.Concat(members, standby)
			slices.Sort(names)
			pins := false
			for _, m := range slices.Compact(names) {
				if c.hopIDs.owns(ref(m)) {
					refs[ref(m)]++
					pinned[ref(m)]++
					pins = true
				}
			}
			if pins {
				foreigners++
			}
			continue
		}
		if len(members) == 0 || len(standby) != 0 {
			return nil, 0, 0, fmt.Errorf("router: owned group %d has no member or a standby one", id.id())
		}
		g, paths := &group{}, make([]Path, len(members))
		for i, m := range members {
			n, ok := ids[ref(m)]
			if !ok {
				return nil, 0, 0, fmt.Errorf("router: owned group %d names id %d, which is not an owned binding", id.id(), m)
			}
			paths[i] = Path{n, 1}
			if !slices.Contains(g.hops, ref(m)) {
				g.hops = append(g.hops, ref(m))
				refs[ref(m)]++
			}
		}
		if g.s, err = newSet(paths); err != nil {
			return nil, 0, 0, fmt.Errorf("router: owned group %d: %w", id.id(), err)
		}
		groups[id], last = g, max(last, id)
	}
	return groups, last, foreigners, nil
}

// restart puts the cursor behind the highest id in use: the longest grace
// before an id is reused.
func (r *idRange) restart(highest ref) {
	r.cursor = r.first
	if highest != 0 && highest < r.last {
		r.cursor = highest + 1
	}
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
	for _, s := range c.sets {
		c.dirtySets[s] = true
	}
}

// newSet is the canonical content of paths. It is not in Controller.sets yet.
func newSet(paths []Path) (*set, error) {
	sorted := slices.Clone(paths)
	slices.SortFunc(sorted, func(a, b Path) int { return compareNeighbor(a.Neighbor, b.Neighbor) })
	type share struct {
		n Neighbor
		w uint64 // a repeated neighbor's weights may add up past 32 bits
	}
	var shares []share
	divisor := uint64(0)
	for i, p := range sorted {
		if p.Weight == 0 {
			return nil, fmt.Errorf("router: neighbor %s has weight 0", p.Neighbor.Address)
		}
		if i == 0 || p.Neighbor != sorted[i-1].Neighbor {
			shares = append(shares, share{n: p.Neighbor})
		}
		shares[len(shares)-1].w += uint64(p.Weight)
	}
	for _, s := range shares {
		a, b := divisor, s.w
		for b != 0 {
			a, b = b, a%b
		}
		divisor = a
	}
	s, total := &set{members: make([]Path, 0, len(shares))}, uint64(0)
	enc := make([]byte, 0, 21*len(shares))
	for _, sh := range shares {
		w := sh.w / divisor
		if total += w; total > MaxWeight {
			return nil, fmt.Errorf("router: the weights of %d neighbors add up to more than %d", len(shares), MaxWeight)
		}
		s.members = append(s.members, Path{sh.n, uint32(w)})
		a := sh.n.Address.As16() // no neighbor is an IPv4-mapped address
		enc = binary.BigEndian.AppendUint32(enc, sh.n.Interface)
		enc = append(append(enc, a[:]...), byte(w))
	}
	s.key = string(enc)
	return s, nil
}

// intern returns d with the one *set of its content.
func (c *Controller) intern(d dest) dest {
	if d.s != nil {
		if have := c.sets[d.s.key]; have != nil {
			d.s = have
		} else {
			c.sets[d.s.key] = d.s
		}
	}
	return d
}

// want counts by desired routes to d, and plans what that can bind, write or
// release.
func (c *Controller) want(d dest, by int) {
	if d.s == nil {
		c.wantHop(d.n, by)
		return
	}
	was := d.s.want
	d.s.want += by
	c.dirtySets[d.s] = true
	if was != 0 && d.s.want != 0 {
		return
	}
	if d.s.want == 0 {
		c.ease(true)
	}
	for _, m := range d.s.members {
		c.wantHop(m.Neighbor, by)
	}
}

func (c *Controller) wantHop(n Neighbor, by int) {
	h := c.hop(n)
	h.want += by
	c.dirtyHops[n] = true
	if h.want == 0 {
		c.ease(false)
	}
}

// unwanted reports whether id may be released once nothing names it.
func (c *Controller) unwanted(id ref) bool {
	switch {
	case c.strays[id]:
		return true
	case id.group():
		return c.groups[id].s.want == 0
	default:
		return c.hops[c.ids[id]].want == 0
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
// domain, an enabled family, and gateways of that family on interfaces with
// an address of it; for several, owned groups and weights that fit one. A
// caller that mirrors another source withdraws what fails here rather than
// failing the whole update.
func (c *Controller) Check(r Route) error {
	_, err := c.dest(r)
	return err
}

// dest is Check, and where r goes.
func (c *Controller) dest(r Route) (dest, error) {
	p := r.Prefix
	if !c.domains[r.Domain] {
		return dest{}, fmt.Errorf("router: domain %d is not owned", r.Domain)
	}
	if !p.IsValid() || p != p.Masked() || p.Addr().Zone() != "" || p.Addr().Is4In6() {
		return dest{}, fmt.Errorf("router: invalid prefix %s", p)
	}
	if c.target.routeLimit(p.Addr().Is4()) == 0 {
		return dest{}, fmt.Errorf("router: %s routes are not enabled", family(p.Addr()))
	}
	via := func(n Neighbor) error {
		if n.Address.Is4() != p.Addr().Is4() {
			return fmt.Errorf("router: %s via a gateway of another family", p)
		}
		return c.checkNeighbor(n)
	}
	if len(r.Paths) == 0 {
		return dest{n: r.Via}, via(r.Via)
	}
	if r.Via != (Neighbor{}) {
		return dest{}, fmt.Errorf("router: %s has both a neighbor and paths", p)
	}
	for _, path := range r.Paths {
		if err := via(path.Neighbor); err != nil {
			return dest{}, err
		}
	}
	s, err := newSet(r.Paths)
	switch {
	case err != nil:
		return dest{}, fmt.Errorf("%w (%s)", err, p)
	case len(s.members) == 1:
		return dest{n: s.members[0].Neighbor}, nil
	case c.groupIDs.first == 0:
		return dest{}, fmt.Errorf("router: %s has several paths, and the controller owns no groups", p)
	}
	return dest{s: s}, nil
}

// set records one desired route (ok) or its absence.
func (c *Controller) set(k key, d dest, ok bool) {
	old, had := c.desired[k]
	if had && ok && old.equal(d) {
		return
	}
	if ok {
		d = c.intern(d)
	}
	if had {
		c.release(k) // it waited for old
		switch {
		case c.starved[k]: // it wanted nothing, but everything else may fit now
			if delete(c.starved, k); len(c.starved) == 0 {
				c.unstarve()
			} else {
				c.eased = true
			}
			if id, on := c.applied[k]; on {
				c.markRef(id)
			}
		case c.unrefuse(k): // it wanted nothing
		case !c.collided[k]:
			c.want(old, -1)
		}
		delete(c.desired, k)
		delete(c.collided, k)
	}
	c.dirty[k] = true
	if !ok {
		return
	}
	c.desired[k] = d
	if c.foreign[k] {
		c.collided[k] = true
		if d.s != nil {
			c.dirtySets[d.s] = true // prune forgets it if nothing else wants it
		}
		return
	}
	c.want(d, 1)
}

// Replace makes routes the whole desired set. scale: O(desired + owned).
func (c *Controller) Replace(ctx context.Context, routes []Route) (Result, error) {
	next := make(map[key]dest, len(routes))
	for _, r := range routes {
		d, err := c.dest(r)
		if err != nil {
			return Result{}, err
		}
		k := key{r.Domain, r.Prefix}
		if _, dup := next[k]; dup {
			return Result{}, fmt.Errorf("router: repeated route %s in domain %d", r.Prefix, r.Domain)
		}
		next[k] = d
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for k := range c.desired {
		if _, ok := next[k]; !ok {
			c.set(k, dest{}, false)
		}
	}
	for k, d := range next {
		c.set(k, d, true)
	}
	c.markAll()
	c.rereadShortage()
	return c.flush(ctx)
}

// rereadShortage makes the next flush read the router and plan everything if a
// route lacks room: the shortage may be a stale view.
func (c *Controller) rereadShortage() {
	c.reload = c.reload || c.lacking() != 0
}

// Update applies changes in order. scale: O(changes), not O(routes); a route
// that takes or leaves a set also costs its members, MaxWeight at most, and
// one that releases what starved routes lack plans those too. Without changes
// it finishes what an earlier call left; in a shortage it rereads the router
// first, O(routes).
func (c *Controller) Update(ctx context.Context, changes ...Change) (Result, error) {
	dests := make([]dest, len(changes))
	for i, ch := range changes {
		if ch.Withdraw {
			if !c.domains[ch.Route.Domain] || !ch.Route.Prefix.IsValid() {
				return Result{}, fmt.Errorf("router: invalid withdrawal of %s in domain %d", ch.Route.Prefix, ch.Route.Domain)
			}
		} else {
			d, err := c.dest(ch.Route)
			if err != nil {
				return Result{}, err
			}
			dests[i] = d
		}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for i, ch := range changes {
		c.set(key{ch.Route.Domain, ch.Route.Prefix.Masked()}, dests[i], !ch.Withdraw)
	}
	if len(changes) == 0 {
		c.rereadShortage()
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
	s := Status{Routes: len(c.applied), Neighbors: len(c.ids), Groups: len(c.groups), Quarantined: len(c.quarantine),
		Waiting: len(c.held), Starved: c.lacking(), Shortage: c.shortageReason(), ForeignGroups: c.foreigners}
	if c.pending != nil {
		s.Uncertain = c.pending.requestID
	}
	for k := range c.collided {
		r := Route{Domain: k.domain, Prefix: k.prefix, Via: c.desired[k].n}
		if d := c.desired[k]; d.s != nil {
			r.Paths = slices.Clone(d.s.members)
		}
		s.Collisions = append(s.Collisions, r)
	}
	slices.SortFunc(s.Collisions, func(a, b Route) int { return compareKey(key{a.Domain, a.Prefix}, key{b.Domain, b.Prefix}) })
	return s
}

func compareKey(a, b key) int {
	return cmp.Or(cmp.Compare(a.domain, b.domain), a.prefix.Addr().Compare(b.prefix.Addr()),
		cmp.Compare(a.prefix.Bits(), b.prefix.Bits()))
}

func compareNeighbor(a, b Neighbor) int {
	return cmp.Or(cmp.Compare(a.Interface, b.Interface), a.Address.Compare(b.Address))
}

// used reports whether the confirmed view holds id.
func (c *Controller) used(id ref) bool {
	if id.group() {
		return c.groups[id] != nil
	}
	_, bound := c.ids[id]
	return bound
}

// Cursor order leaves the longest possible grace period before an id is
// used again. scale: O(range) only when the range is nearly full.
func (c *Controller) allocate(r *idRange) (ref, bool) {
	for range r.size() {
		id := r.cursor
		r.cursor++
		if id == r.last {
			r.cursor = r.first
		}
		if !c.used(id) && !c.reserved[id] && !c.quarantine[id] {
			c.reserved[id] = true
			return id, true
		}
	}
	return 0, false
}

// flush writes what the dirty keys, neighbors and sets need, in two phases:
// first withdrawals and the groups and bindings they free, so a full table or
// resolver has room; then binds, groups, upserts and the releases those leave
// unreferenced. A route that changes gateways moves in one transaction and
// never falls back. A group is never rewritten: a changed set is another one. With
// HoldUnresolved, a route whose new gateway is not resolved waits between the
// phases: its gateway is bound, and Settle plans it again. A route that finds
// no room is starved: it stays as it is, and the rest is written.
func (c *Controller) flush(ctx context.Context) (Result, error) {
	var res Result
	clear(c.tries)
	clear(c.yields)
	for {
		if c.eased {
			c.retryStarved()
		}
		again, err := c.plan(ctx, true, true)
		res = res.plus(again)
		if err != nil {
			return res, err
		}
		if more := c.refill(); !more && !c.eased {
			clear(c.freed)
			clear(c.picks)
			clear(c.away)
			clear(c.yielded)
			c.added = nil
			return res, c.shortageError()
		}
		// Each turn follows a release, and what a starved route has no use
		// for is not bound again, so the turns end.
	}
}

// plus adds the writes of two plans; the rest is the later one's.
func (r Result) plus(later Result) Result {
	later.Upserted += r.Upserted
	later.Erased += r.Erased
	later.Bound += r.Bound
	later.Unbound += r.Unbound
	later.GroupsWritten += r.GroupsWritten
	later.GroupsErased += r.GroupsErased
	later.Transactions += r.Transactions
	return later
}

// plan writes what is dirty. hold lets routes wait for a gateway; reread lets
// it start over, once, when the router turns out to have lost a binding.
func (c *Controller) plan(ctx context.Context, hold, reread bool) (res Result, err error) {
	res.Collisions = len(c.collided)
	clear(c.refused)
	defer func() {
		res.Waiting, res.Starved = len(c.held), c.lacking()
		// A refused or unsent establishment frees its ids at once.
		for id := range c.reserved {
			if c.pending == nil || !slices.ContainsFunc(c.pending.ops, func(o op) bool {
				return (o.kind == opBind || o.kind == opGroup) && o.id == id
			}) {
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
	slices.SortFunc(neighbors, compareNeighbor)
	sets := slices.SortedFunc(maps.Keys(c.dirtySets), func(a, b *set) int { return cmp.Compare(a.key, b.key) })

	c.planned += len(keys)
	c.visited += len(neighbors) + len(sets)

	freed := c.newRound().trial()
	var ops []op
	for _, k := range keys {
		if id, ok := c.applied[k]; ok && !c.wanted(k) {
			ops = append(ops, op{kind: opErase, k: k})
			freed.drop(id, 1)
		}
	}
	// Key order puts a covering prefix before every prefix inside it, so a
	// destination keeps its route until that is withdrawn and then takes
	// the one it ends on.
	freed.idle(neighbors, sets)
	ops = slices.Concat(ops, freed.ungroup, freed.unbind)
	// Every erase, of a route, a group or a binding, may retire an object.
	if err = c.commit(ctx, slices.Collect(slices.Chunk(ops, min(MaxOps, c.budget))), &res); err != nil {
		return res, err
	}

	if len(c.tries) != 0 {
		keys = slices.DeleteFunc(keys, func(k key) bool {
			if !c.wanted(k) || !c.barred(k) {
				return false
			}
			c.refused[k] = true
			return true
		})
	}
	if hold {
		var fits bool
		if keys, fits, err = c.holdBack(ctx, keys, &res); err != nil {
			return res, err
		}
		if !fits && len(c.held) != 0 {
			// Held routes keep two gateways bound each: plan again with none.
			for k := range c.held {
				c.release(k)
			}
			again, ferr := c.plan(ctx, false, false)
			return res.plus(again), ferr
		}
	}
	if reread && c.reload {
		again, ferr := c.plan(ctx, hold, false)
		return res.plus(again), ferr
	}

	// Phase two in rounds. A round schedules what the resolver and the id
	// ranges allow and commits it; the bindings and ids it releases serve what
	// it deferred (a released id waits out its grace period in send's retry).
	// A round that releases nothing ends the call.
	var swapped map[key]bool
	for remaining := keys; ; {
		var moves []move
		for _, k := range remaining {
			if !c.wanted(k) {
				continue
			}
			d, old := c.desired[k], c.applied[k]
			if old != 0 && old == c.ref(d) {
				continue
			}
			moves = append(moves, move{k: k, d: d, old: old, first: swapped[k] || c.away[k]})
		}
		if len(moves) == 0 {
			break
		}
		if len(c.away) != 0 { // those come back before a new route takes their place
			slices.SortStableFunc(moves, func(a, b move) int { return cmp.Compare(boolRank(!c.away[a.k]), boolRank(!c.away[b.k])) })
		}
		r := c.newRound()
		deferred := r.schedule(moves, neighbors, sets)
		released := res.Unbound + res.GroupsErased
		if err = c.commit(ctx, r.batches, &res); err != nil {
			return res, err
		}
		if len(deferred) == 0 {
			break
		}
		if res.Unbound+res.GroupsErased == released {
			retry := false
			if len(c.starved) != 0 {
				// Those starved before may be the ones to move first: plan
				// them all together.
				c.retryStarved()
				retry = true
			}
			if len(c.held) != 0 && fitsAll(c.feasible()) {
				// Held routes keep two gateways bound each, and without that
				// everything fits: plan again with none waiting.
				for k := range c.held {
					c.release(k)
				}
				hold, retry = false, true
			}
			if retry {
				again, ferr := c.plan(ctx, hold, reread)
				return res.plus(again), ferr
			}
			if err = c.starve(ctx, deferred, r, &res); err != nil {
				return res, err
			}
			break
		}
		remaining, swapped = deferred, r.swapped
	}
	if err = c.overflow(ctx, &res); err != nil {
		return res, err
	}
	clear(c.lacked)
	// Sized before the prune shrinks them.
	nk, nh, ns := len(c.dirty), len(c.dirtyHops), len(c.dirtySets)
	c.prune()
	c.dirty, c.dirtyHops, c.dirtySets = reset(c.dirty, nk), reset(c.dirtyHops, nh), reset(c.dirtySets, ns)
	return res, nil
}

// holdBack splits phase two's keys into those to write now and those held
// for an unresolved gateway, and binds the held ones' gateways and writes
// their groups, so that nothing can take the room a held route needs. fits is
// false when there is no room for everything new beside the old, though there
// is without the old: nothing may wait then, since schedule frees as it binds.
// In a shortage that would end every wait for as long as it lasts, so there
// only a destination without room, after those that do not wait, is not held.
// A route that a full table refused before a reread is not held: it would seem
// to have room until its gateway resolved, and bind that for nothing each time.
// Nor is one withdrawn only to free its id: another would take its place.
// scale: O(keys), and O(members) per distinct set; a covering prefix is found
// in at most 128 lookups, only for a new route to an unresolved gateway.
func (c *Controller) holdBack(ctx context.Context, keys []key, res *Result) (now []key, fits bool, err error) {
	if c.hold == 0 || c.target.NeighborAction == "" {
		return keys, true, nil
	}
	start := time.Now()
	fresh := map[Neighbor]bool{}
	var binds []Neighbor
	var writes []*set
	// need notes a gateway to bind, and reports whether it is waited for.
	need := func(n Neighbor) bool {
		h := c.hops[n]
		if h.id == 0 && !fresh[n] {
			fresh[n] = true
			binds = append(binds, n)
		}
		return h.unsettled(start)
	}
	unsettled := map[*set]bool{}
	waits := map[key]bool{}
	on := map[dest]bool{} // what is waited for
	var direct, waited []dest
	for _, k := range keys {
		if !c.wanted(k) {
			continue
		}
		d, old := c.desired[k], c.applied[k]
		var wait bool
		if d.s == nil {
			wait = need(d.n)
		} else if seen, ok := unsettled[d.s]; ok {
			wait = seen
		} else {
			for _, m := range d.s.members {
				wait = need(m.Neighbor) || wait
			}
			unsettled[d.s] = wait
			if d.s.id == 0 {
				writes = append(writes, d.s)
			}
		}
		if !wait || (old != 0 && old == c.ref(d)) || (old == 0 && (c.lacked[k] || c.away[k] || !c.covered(k))) {
			direct = append(direct, d)
			continue
		}
		if waits[k] = true; !on[d] {
			on[d] = true
			waited = append(waited, d)
		}
	}
	hops, groups := min(int(c.target.MaxNeighbors)-c.bound, c.free(&c.hopIDs)), c.free(&c.groupIDs)
	full := len(binds) > hops || len(writes) > groups
	if full && len(c.starved) == 0 && fitsAll(c.feasible()) {
		return keys, false, nil
	}
	if len(waits) == 0 {
		return keys, true, nil
	}
	if full {
		// Keep what fits, those that do not wait first.
		taken, room := map[Neighbor]bool{}, map[dest]bool{}
		for _, d := range slices.Concat(direct, waited) {
			if _, tried := room[d]; tried {
				continue
			}
			var need []Neighbor
			for _, n := range d.neighbors(nil) {
				if fresh[n] && !taken[n] {
					need = append(need, n)
				}
			}
			group := 0
			if d.s != nil && d.s.id == 0 {
				group = 1
			}
			if room[d] = len(need) <= hops && group <= groups; !room[d] {
				continue
			}
			hops, groups = hops-len(need), groups-group
			for _, n := range need {
				taken[n] = true
			}
		}
		for _, d := range waited {
			if !room[d] {
				delete(on, d)
			}
		}
		binds = slices.DeleteFunc(binds, func(n Neighbor) bool { return !taken[n] })
		writes = slices.DeleteFunc(writes, func(s *set) bool { return !room[dest{s: s}] })
		if len(on) == 0 {
			return keys, true, nil
		}
	}
	known := map[Neighbor]bool{}
	var bound []Neighbor
	for d := range on {
		for _, n := range d.neighbors(nil) {
			if h := c.hops[n]; h.id != 0 && h.unsettled(start) && !known[n] {
				known[n] = true
				bound = append(bound, n)
			}
		}
	}
	ops, ids := make([]op, 0, len(binds)+len(writes)), make(map[Neighbor]ref, len(binds))
	for _, n := range binds {
		id, ok := c.allocate(&c.hopIDs)
		if !ok {
			return nil, true, errors.New("router: the id range is not as counted")
		}
		ids[n] = id
		ops = append(ops, op{kind: opBind, id: id, n: n})
	}
	for _, s := range writes {
		id, ok := c.allocate(&c.groupIDs)
		if !ok {
			return nil, true, errors.New("router: the group range is not as counted")
		}
		ops = append(ops, c.write(s, id, ids))
	}
	if err = c.commit(ctx, slices.Collect(slices.Chunk(ops, MaxOps)), res); err != nil {
		return nil, true, err
	}
	if len(bound) != 0 {
		c.ask(ctx, bound)
	}
	start = time.Now()
	for d := range on {
		on[d] = c.unsettled(d, start)
	}
	for _, k := range keys {
		if d := c.desired[k]; waits[k] && on[d] {
			c.holdRoute(k, d)
		} else {
			now = append(now, k)
		}
	}
	return now, true, nil
}

// write is the operation that writes s as group id. ids holds the bindings
// staged before it.
func (c *Controller) write(s *set, id ref, ids map[Neighbor]ref) op {
	hops := make([]ref, len(s.members))
	for i, m := range s.members {
		if hops[i] = c.hops[m.Neighbor].id; hops[i] == 0 {
			hops[i] = ids[m.Neighbor]
		}
	}
	return op{kind: opGroup, id: id, s: s, hops: hops}
}

// unsettled: not bound yet, or bound and not known to be resolved.
func (h *hop) unsettled(now time.Time) bool { return h.id == 0 || now.Before(h.until) }

// free counts the ids of r allocate can still hand out. scale: O(quarantine)
// and O(ids reserved by the call).
func (c *Controller) free(r *idRange) int {
	n := r.size() - len(c.ids)
	if r == &c.groupIDs {
		n = r.size() - len(c.groups)
	}
	for id := range c.reserved {
		if r.owns(id) {
			n--
		}
	}
	for id := range c.quarantine {
		if r.owns(id) && !c.used(id) {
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
		done, bound := states[h.id.id()]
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

// move is one route phase two points at its desired destination.
type move struct {
	k     key
	d     dest
	old   ref  // what it names now; 0: a new route
	first bool // withdrawn by the round before for the id it now takes
}

// unit is routes that move together in phase two: every route moving off one
// id, or every new route to one destination.
type unit struct {
	old   ref
	moves []move
	hops  []Neighbor // unbound neighbors its routes go to, in order
	sets  []*set     // unwritten groups, likewise
	seen  map[dest]bool
	rank  int
	lacks lack // why it did not fit when last tried
}

type lack int

const (
	fits lack = iota
	lacksHops
	lacksGroups
	tooLarge
)

// round is phase two's schedule until released ids are needed: transactions
// that each stand alone, and what they leave.
type round struct {
	c       *Controller
	batches [][]op
	parts   [opKinds][]op // the open transaction, by kind
	ops     int
	retires int

	ids      map[Neighbor]ref // allocated by the round
	groups   map[*set]ref
	left     map[ref]int // references its transactions drop
	room     int         // bindings the resolver still takes
	released int         // bindings and groups
	short    [2]int      // the smallest request a range could not serve, 0: none
	full     bool        // the resolver had no room for a unit
	fit      bool        // withdrawable: everything desired fits at all
	scarce   bool        // withdrawable: it does not
	free     [2]int      // ids and groups, when last counted
	kept     []ref       // of those, what a swap takes in the next round
	swapped  map[key]bool
	scratch  trial
}

func (c *Controller) newRound() *round {
	return &round{c: c, ids: map[Neighbor]ref{}, groups: map[*set]ref{}, left: map[ref]int{},
		room: int(c.target.MaxNeighbors) - c.bound}
}

// trial is what a group of units would need and release in one transaction,
// on top of the round. An entry is released by whichever drops the last
// reference to it: a neighbor may be named by routes and by several groups.
type trial struct {
	r       *round
	units   []*unit
	moves   int
	replace int // moves of installed routes
	hops    map[Neighbor]bool
	sets    map[*set]bool
	bind    []Neighbor
	group   []*set
	left    map[ref]int
	gone    map[ref]bool
	ungroup []op
	unbind  []op
}

// trial starts one; it is the round's only one, so it ends the one before.
func (r *round) trial(units ...*unit) *trial {
	t := &r.scratch
	if t.r == nil {
		*t = trial{r: r, hops: map[Neighbor]bool{}, sets: map[*set]bool{}, left: map[ref]int{}, gone: map[ref]bool{}}
	} else {
		clear(t.hops)
		clear(t.sets)
		clear(t.left)
		clear(t.gone)
		*t = trial{r: r, hops: t.hops, sets: t.sets, left: t.left, gone: t.gone,
			units: t.units[:0], bind: t.bind[:0], group: t.group[:0], ungroup: t.ungroup[:0], unbind: t.unbind[:0]}
	}
	for _, u := range units {
		t.take(u)
	}
	return t
}

func (t *trial) take(u *unit) {
	t.units = append(t.units, u)
	for _, n := range u.hops {
		if t.r.ids[n] == 0 && !t.hops[n] {
			t.hops[n] = true
			t.bind = append(t.bind, n)
		}
	}
	for _, s := range u.sets {
		if t.r.groups[s] == 0 && !t.sets[s] {
			t.sets[s] = true
			t.group = append(t.group, s)
		}
	}
	t.moves += len(u.moves)
	if u.old != 0 {
		t.replace += len(u.moves)
		t.drop(u.old, len(u.moves))
	}
}

// drop removes n references to id and releases it if it was the last and
// nothing desired needs it, with a group the hops only it named.
func (t *trial) drop(id ref, n int) {
	c := t.r.c
	t.left[id] += n
	if t.gone[id] || c.refs[id]-t.r.left[id]-t.left[id] != 0 || !c.unwanted(id) {
		return
	}
	t.gone[id] = true
	if !id.group() {
		t.unbind = append(t.unbind, op{kind: opUnbind, id: id, n: c.ids[id]})
		return
	}
	hops := c.groups[id].hops
	t.ungroup = append(t.ungroup, op{kind: opUngroup, id: id, hops: hops})
	for _, h := range hops {
		t.drop(h, 1)
	}
}

// idle releases what nothing names: of the planned neighbors and sets, and
// every stray. scale: strays exist only after a late send, at most its batch.
func (t *trial) idle(neighbors []Neighbor, sets []*set) {
	c := t.r.c
	for _, s := range sets {
		if s.id != 0 {
			t.drop(s.id, 0)
		}
	}
	for _, groups := range []bool{true, false} { // they name stray bindings
		for id := range c.strays {
			if id.group() == groups {
				t.drop(id, 0)
			}
		}
	}
	for _, n := range neighbors {
		if h := c.hops[n]; h != nil && h.id != 0 {
			t.drop(h.id, 0)
		}
	}
	// By neighbor, strays last: not by which route dropped each.
	slices.SortFunc(t.unbind, func(a, b op) int {
		return cmp.Or(cmp.Compare(boolRank(c.strays[a.id]), boolRank(c.strays[b.id])), compareNeighbor(a.n, b.n), cmp.Compare(a.id, b.id))
	})
}

// size is the transaction's operations and its retirements.
func (t *trial) size() (ops, retires int) {
	erases := len(t.ungroup) + len(t.unbind)
	return t.moves + len(t.bind) + len(t.group) + erases, t.replace + erases
}

func (r *round) cut() {
	if r.ops != 0 {
		if away := r.c.away; len(away) != 0 { // before a new route takes their place
			slices.SortStableFunc(r.parts[opUpsert], func(a, b op) int { return cmp.Compare(boolRank(!away[a.k]), boolRank(!away[b.k])) })
		}
		r.batches = append(r.batches, slices.Concat(r.parts[:]...))
		r.parts, r.ops, r.retires = [opKinds][]op{}, 0, 0
	}
}

func (r *round) add(o op, retires int) {
	if r.ops+1 > MaxOps || r.retires+retires > r.c.budget {
		r.cut()
	}
	part := o.kind
	if part == opErase {
		part = opUpsert // route operations stay in the order they were scheduled
	}
	r.parts[part] = append(r.parts[part], o)
	r.ops, r.retires = r.ops+1, r.retires+retires
}

// addReleases is every erase t frees, groups before the bindings they name.
func (r *round) addReleases(t *trial) {
	for _, o := range slices.Concat(t.ungroup, t.unbind) {
		r.add(o, 1)
	}
}

// settle counts what t released.
func (r *round) settle(t *trial) {
	for id, n := range t.left {
		r.left[id] += n
	}
	r.room += len(t.unbind)
	r.released += len(t.unbind) + len(t.ungroup)
}

// take allocates n ids of a range, or none. A request as large as one it
// refused is refused without another walk of the range.
func (r *round) take(ids *idRange, n int) ([]ref, bool) {
	i := 0
	if ids == &r.c.groupIDs {
		i = 1
	}
	if n == 0 {
		return nil, true
	}
	if r.short[i] != 0 && n >= r.short[i] {
		return nil, false
	}
	got := make([]ref, 0, n)
	for range n {
		id, ok := r.c.allocate(ids)
		if !ok {
			r.give(got)
			r.short[i] = n
			return nil, false
		}
		got = append(got, id)
	}
	return got, true
}

func (r *round) give(ids []ref) {
	for _, id := range ids {
		delete(r.c.reserved, id)
	}
}

// place schedules t's units in one transaction, or one unit larger than a
// transaction, when the resolver has room and the ranges have ids.
func (r *round) place(t *trial) lack {
	size, retires := t.size()
	whole := size <= MaxOps && retires <= r.c.budget
	credit := len(t.unbind)
	if !whole {
		if len(t.units) > 1 {
			return tooLarge
		}
		credit = 0 // its bindings precede its unbinds by a transaction
	}
	if len(t.bind) > r.room+credit {
		r.full = true
		return lacksHops
	}
	ids, ok := r.take(&r.c.hopIDs, len(t.bind))
	if !ok {
		return lacksHops
	}
	groups, ok := r.take(&r.c.groupIDs, len(t.group))
	if !ok {
		r.give(ids)
		return lacksGroups
	}
	if whole {
		if r.ops+size > MaxOps || r.retires+retires > r.c.budget {
			r.cut()
		}
		r.addReleases(t)
	}
	for i, n := range t.bind {
		r.ids[n] = ids[i]
		r.add(op{kind: opBind, id: ids[i], n: n}, 0)
	}
	for i, s := range t.group {
		r.groups[s] = groups[i]
		r.add(r.c.write(s, groups[i], r.ids), 0)
	}
	r.room -= len(t.bind)
	for _, u := range t.units {
		for _, m := range u.moves {
			retire := 0
			if m.old != 0 {
				retire = 1
			}
			r.add(op{kind: opUpsert, k: m.k, id: r.ref(m.d)}, retire)
		}
	}
	if !whole {
		r.addReleases(t)
	}
	r.settle(t)
	return fits
}

// ref is Controller.ref once the round's transactions so far apply.
func (r *round) ref(d dest) ref {
	if id := r.c.ref(d); id != 0 {
		return id
	}
	if d.s != nil {
		return r.groups[d.s]
	}
	return r.ids[d.n]
}

// units groups moves, by what they leave or where new routes go, with those
// of a swap first, then what releases a binding, then what releases a group,
// and in each the fewest new bindings first.
func (r *round) units(moves []move) []*unit {
	byOld, byNew := map[ref]*unit{}, map[dest]*unit{}
	var units []*unit
	for _, m := range moves {
		u := byOld[m.old]
		if m.old == 0 {
			u = byNew[m.d]
		}
		if u == nil {
			u = &unit{old: m.old}
			units = append(units, u)
			if m.old != 0 {
				byOld[m.old] = u
			} else {
				byNew[m.d] = u
			}
		}
		u.add(r.c, m)
	}
	r.sort(units)
	return units
}

func (u *unit) add(c *Controller, m move) {
	u.moves = append(u.moves, m)
	if u.seen == nil {
		u.seen = map[dest]bool{}
	}
	if m.d.s != nil {
		if u.seen[m.d] {
			return
		}
		u.seen[m.d] = true
		if m.d.s.id != 0 {
			return // written: its neighbors are bound
		}
		u.sets = append(u.sets, m.d.s)
	}
	for _, n := range m.d.neighbors(nil) {
		if c.hops[n].id == 0 && !u.seen[dest{n: n}] {
			u.seen[dest{n: n}] = true
			u.hops = append(u.hops, n)
		}
	}
}

func (r *round) sort(units []*unit) {
	for _, u := range units {
		switch t := r.trial(u); {
		case slices.ContainsFunc(u.moves, func(m move) bool { return m.first }):
			u.rank = 0
		case len(t.unbind) != 0:
			u.rank = 1
		case len(t.ungroup) != 0:
			u.rank = 2
		default:
			u.rank = 3
		}
	}
	slices.SortStableFunc(units, func(a, b *unit) int {
		return cmp.Or(cmp.Compare(a.rank, b.rank), cmp.Compare(len(a.hops), len(b.hops)))
	})
}

// schedule splits phase two into transactions that each stand alone, and
// returns the keys that must wait for released ids. The daemon checks resolver
// capacity in staging order and references on the final state, so a
// transaction stages its unbinds, then its binds, groups and routes, then its
// group erases. An entry is released with the last of its references, in the
// transaction that drops it. Units are taken in order of what they need --
// release first, fewest new bindings first -- whenever the resolver has room
// for their new bindings (counting their own release) and the ranges have ids;
// the rest wait for a later pass, or for the next round once ids are released.
// When none fits alone, the shortest run of them that fits together goes in
// one transaction. A unit larger than one transaction binds in its first and
// unbinds in its last, so it needs its bindings spare. Each transaction holds
// at most MaxOps operations and the retire budget's retirements (an erase or a
// route replaced; a new entry retires nothing).
// scale: O(moves) per pass, and O(members) per distinct set; more than one
// pass or round only while the resolver or a range is full.
func (r *round) schedule(moves []move, neighbors []Neighbor, sets []*set) (deferred []key) {
	c := r.c
	pre := r.trial()
	pre.idle(neighbors, sets)
	r.addReleases(pre)
	r.settle(pre)
	for pending := r.units(moves); len(pending) != 0; {
		var next []*unit
		for _, u := range pending {
			c.examined++
			if u.lacks = r.place(r.trial(u)); u.lacks != fits {
				next = append(next, u)
			}
		}
		if len(next) == len(pending) {
			joined := r.join(next)
			if joined == 0 && r.released == 0 {
				// Nothing this round releases room or an id, and no order of
				// whole units fits.
				if i := r.withdrawable(next); i >= 0 {
					deferred = r.withdraw(next[i], deferred)
					pending = slices.Delete(next, i, i+1)
					continue
				}
				if parts := r.split(next); parts != nil {
					pending = parts
					continue
				}
			}
			if joined == 0 {
				for _, u := range next {
					for _, m := range u.moves {
						deferred = append(deferred, m.k)
					}
				}
				break
			}
			next = next[joined:]
		}
		pending = next
	}
	r.cut()
	r.give(r.kept)
	return deferred
}

// join schedules the shortest run from the front of next that fits together,
// and returns its length: no unit fits alone, but units that share new
// neighbors may fit together (two gateways each splitting over the same two),
// and so may the units that together drop the last reference to a neighbor.
// scale: one walk. A pass examines each waiting unit at most twice and a
// round has at most one pass per unit, so a round examines at most
// 2 x units^2 (1024 gateways moving in pairs at a full resolver: 263,680,
// TestPlanningWorkAtAFullResolverIsBounded); more than one pass only while the
// resolver is full.
func (r *round) join(next []*unit) int {
	t := r.trial()
	for n, u := range next {
		r.c.examined++
		t.take(u)
		if size, retires := t.size(); size > MaxOps || retires > r.c.budget {
			break // a longer run only grows
		}
		if n > 0 && len(t.bind) <= r.room+len(t.unbind) {
			if r.place(t) == fits {
				return n + 1
			}
			break
		}
	}
	return 0
}

// split makes one unit per destination of each unit that goes to several, if a
// set is among them or not everything can fit: a destination without room must
// not keep the unit's other routes. nil: nothing to split. Each unit is split at most once.
func (r *round) split(next []*unit) []*unit {
	var out []*unit
	for _, u := range next {
		multi := slices.ContainsFunc(u.moves, func(m move) bool { return m.d != u.moves[0].d })
		if !multi || !(r.scarce || slices.ContainsFunc(u.moves, func(m move) bool { return m.d.s != nil })) {
			out = append(out, u)
			continue
		}
		by := map[dest]*unit{}
		for _, m := range u.moves {
			if by[m.d] == nil {
				by[m.d] = &unit{old: u.old}
				out = append(out, by[m.d])
			}
			by[m.d].add(r.c, m)
		}
	}
	if len(out) == len(next) {
		return nil
	}
	r.sort(out)
	return out
}

// withdrawable is the unit to withdraw so that the next round has what it
// releases, or -1: the smallest one that releases what is short, or else a
// group, whose neighbors another group may still name. Its routes follow the
// covering route in between. Everything desired must fit at all, or the unit
// must release what it needs itself: the next round takes such a swap first.
// While routes are held their old and new neighbors are both bound, so only a
// swap is sure to return; plan releases them if that makes everything fit. So
// it is while routes are starved that this round does not plan.
// scale: O(units) and feasible's per round. A round withdraws one unit, so n
// sets that change with no spare group id take n rounds and O(n^2) units
// (TestChangesWithoutASpareGroupAreBounded).
func (r *round) withdrawable(next []*unit) int {
	r.scarce = !fitsAll(r.c.feasible())
	r.count()
	r.fit = !r.scarce && len(r.c.held) == 0 && len(r.c.starved) == 0
	noHops, noGroups := false, false
	for _, u := range next {
		noHops, noGroups = noHops || u.lacks == lacksHops, noGroups || u.lacks == lacksGroups
	}
	best, bestLevel := -1, 0
	for i, u := range next {
		if u.old == 0 {
			continue
		}
		r.c.examined++
		t, level := r.trial(u), 0
		groups := r.fit && len(t.ungroup) != 0
		switch {
		case r.fit && noHops && len(t.unbind) != 0, len(t.group) != 0 && r.covers(t):
		case groups && noGroups:
		case groups:
			level = 1
		default:
			continue
		}
		if best < 0 || level < bestLevel || (level == bestLevel && len(u.moves) < len(next[best].moves)) {
			best, bestLevel = i, level
		}
	}
	return best
}

// covers reports whether what t releases, with what is free (count), serves all
// it needs. A quarantined id is never allocated again, so releasing it serves
// nothing.
func (r *round) covers(t *trial) bool {
	usable := func(ops []op) (n int) {
		for _, o := range ops {
			if !r.c.quarantine[o.id] {
				n++
			}
		}
		return n
	}
	return len(t.group) <= r.free[1]+usable(t.ungroup) && len(t.bind) <= r.free[0]+usable(t.unbind) &&
		len(t.bind) <= r.room+len(t.unbind)
}

// count notes the ids still free, for covers. scale: Controller.free's.
func (r *round) count() {
	r.free = [2]int{r.c.free(&r.c.hopIDs), r.c.free(&r.c.groupIDs)}
}

// withdraw erases u's routes with what they release, and defers them. Those
// that fit without the release move instead.
func (r *round) withdraw(u *unit, deferred []key) []key {
	sets := len(r.trial(u).group) != 0
	if parts := r.split([]*unit{u}); parts != nil {
		rest := &unit{old: u.old}
		for _, part := range parts {
			r.c.examined++
			if r.place(r.trial(part)) == fits {
				continue
			}
			for _, m := range part.moves {
				rest.add(r.c, m)
			}
		}
		if u = rest; len(u.moves) == 0 {
			return deferred
		}
	}
	r.count()
	t := r.trial(u)
	swap := sets && r.covers(t)
	if !swap && !r.fit {
		for _, m := range u.moves {
			deferred = append(deferred, m.k)
		}
		return deferred
	}
	if swap {
		// The next round's, before anything else of it: this one leaves them.
		r.room -= len(t.bind)
		hops, _ := r.take(&r.c.hopIDs, min(len(t.bind), r.free[0]))
		groups, _ := r.take(&r.c.groupIDs, min(len(t.group), r.free[1]))
		r.kept = append(append(r.kept, hops...), groups...)
	}
	for _, m := range u.moves {
		r.add(op{kind: opErase, k: m.k}, 1)
		deferred = append(deferred, m.k)
		if swap {
			if r.swapped == nil {
				r.swapped = map[key]bool{}
			}
			r.swapped[m.k] = true
		}
	}
	r.addReleases(t)
	r.settle(t)
	return deferred
}

func fitsAll(hops, groups bool) bool { return hops && groups }

// feasible reports whether the desired neighbors fit the resolver room and
// their range at all, and the desired sets theirs, so withdrawing to make room
// can succeed. scale: O(neighbors + sets), only when nothing fits.
func (c *Controller) feasible() (hops, sets bool) {
	n := 0
	for _, h := range c.hops {
		if h.want > 0 {
			n++
		}
	}
	groups := 0
	for _, s := range c.sets {
		if s.want > 0 {
			groups++
		}
	}
	// A quarantined id still bound to a desired neighbor serves it, and so a
	// group's its set; only the others are lost to the range.
	lost, lostGroups := 0, 0
	for id := range c.quarantine {
		if id.group() {
			if g := c.groups[id]; g == nil || g.s.id != id || g.s.want == 0 {
				lostGroups++
			}
		} else if h := c.hops[c.ids[id]]; h == nil || h.id != id || h.want == 0 {
			lost++
		}
	}
	// So is a binding a foreign group keeps, and its resolver room with it.
	foreign := c.bound - len(c.ids)
	for id := range c.pinned {
		if h := c.hops[c.ids[id]]; h == nil || h.id != id || h.want == 0 {
			foreign++
			if !c.quarantine[id] {
				lost++
			}
		}
	}
	return n <= int(c.target.MaxNeighbors)-foreign && n <= c.hopIDs.size()-lost, groups <= c.groupIDs.size()-lostGroups
}

// prune drops planning state nothing needs: a neighbor with no desired
// route and no binding, a set neither desired nor written, a dirty key neither
// desired nor installed. It runs after every flush, so refused calls do not
// accumulate history.
func (c *Controller) prune() {
	for n := range c.dirtyHops {
		if h := c.hops[n]; h == nil || (h.id == 0 && h.want == 0) {
			delete(c.hops, n)
			delete(c.dirtyHops, n)
		}
	}
	for s := range c.dirtySets {
		if s.id == 0 && s.want == 0 {
			delete(c.dirtySets, s)
			if c.sets[s.key] == s {
				delete(c.sets, s.key)
			}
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

// commit sends batches in order; confirmed batches stay confirmed if a later
// one fails. A batch that a full route table refuses is sent again without the
// new route it named: nothing else in it depends on that one.
func (c *Controller) commit(ctx context.Context, batches [][]op, res *Result) error {
	for _, batch := range batches {
		for batch = c.admit(batch, 0); len(batch) != 0; {
			err := c.send(ctx, batch)
			if i, full := c.tableFull(batch, err); full {
				k := batch[i].k
				yielded, failed := c.yield(ctx, k, res)
				if failed != nil {
					return failed
				}
				if yielded {
					continue
				}
				c.refused[k] = true
				tr := c.tries[k.table()]
				if tr == nil {
					tr = &tries{shortest: k.prefix.Bits(), keys: map[key]bool{}}
					c.tries[k.table()] = tr
				}
				tr.n, tr.shortest, tr.keys[k] = tr.n+1, min(tr.shortest, k.prefix.Bits()), true
				batch = c.admit(batch, i) // those before it fit
				continue
			}
			if err != nil {
				return err
			}
			c.confirm(batch, res)
			res.Transactions++
			break
		}
	}
	return nil
}

// admit is batch without the new routes, at from or later, that have no room.
func (c *Controller) admit(batch []op, from int) []op {
	if len(c.tries) == 0 {
		return batch
	}
	kept := make([]op, from, len(batch))
	copy(kept, batch)
	for _, o := range batch[from:] {
		if o.kind == opUpsert {
			if c.barred(o.k) {
				c.refused[o.k] = true
			}
			if c.refused[o.k] {
				continue
			}
		}
		kept = append(kept, o)
	}
	return kept
}

// tableFull reports which operation of batch, a new route, err refuses for want
// of room in its table. A route that is already there takes none.
func (c *Controller) tableFull(batch []op, err error) (int, bool) {
	var rejected *bess.RejectedError
	if !errors.As(err, &rejected) || len(rejected.Failures) != 1 {
		return 0, false
	}
	f := rejected.Failures[0]
	if f.Index < 0 || f.Index >= len(batch) || batch[f.Index].kind != opUpsert || !strings.Contains(f.Error, "route table is full") {
		return 0, false
	}
	_, old := c.applied[batch[f.Index].k]
	return f.Index, !old
}

// send retries only a definite refusal of binds and groups whose ids are still
// retiring: the cursor wrapped onto an id released less than one grace period
// ago.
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
			for _, o := range batch { // a reread would not tell
				_, on := c.applied[o.k]
				if o.kind == opErase && c.wanted(o.k) && !c.yielded[o.k] {
					c.away[o.k] = true
				} else if o.kind == opUpsert && !on && !c.away[o.k] {
					c.added = append(c.added, o.k)
				}
			}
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
			if _, full := c.tableFull(batch, err); full {
				return err // the view is right
			}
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
		if f.Index < 0 || f.Index >= len(batch) || (batch[f.Index].kind != opBind && batch[f.Index].kind != opGroup) ||
			!strings.Contains(f.Error, " is still retiring") {
			return false
		}
	}
	return len(e.Failures) != 0
}

// confirm records a batch the daemon applied. The batch is atomic, so its
// effects apply binds, groups, routes, group erases and unbinds, whatever
// order it staged.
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
		if o.kind == opGroup {
			s := c.intern(dest{s: o.s}).s
			s.id, c.groups[o.id] = o.id, &group{s: s, hops: o.hops}
			for _, h := range o.hops {
				c.refs[h]++
			}
			delete(c.reserved, o.id)
			res.GroupsWritten++
		}
	}
	for _, o := range batch {
		switch o.kind {
		case opUpsert:
			if old, ok := c.applied[o.k]; ok {
				c.unref(old)
			} else {
				if t := o.k.table(); c.freed[t] > 0 {
					c.freed[t]--
				}
				if !c.away[o.k] {
					c.added = append(c.added, o.k)
				}
				delete(c.away, o.k)
			}
			c.applied[o.k] = o.id
			c.refs[o.id]++
			res.Upserted++
		case opErase:
			c.unref(c.applied[o.k])
			delete(c.applied, o.k)
			c.freed[o.k.table()]++
			c.picks[o.k.table()]--
			if !c.wanted(o.k) {
				delete(c.tries, o.k.table()) // there is room again
			} else if !c.yielded[o.k] {
				c.away[o.k] = true
			}
			res.Erased++
		}
	}
	for _, o := range batch {
		if o.kind == opUngroup {
			g := c.groups[o.id]
			for _, h := range g.hops {
				c.unref(h)
			}
			if c.strays[o.id] {
				delete(c.strays, o.id)
			} else {
				g.s.id = 0
			}
			delete(c.groups, o.id)
			delete(c.refs, o.id)
			res.GroupsErased++
			c.ease(true)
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
			c.ease(false)
		}
	}
}

// unref drops one reference to id.
func (c *Controller) unref(id ref) {
	c.refs[id]--
	if c.unwanted(id) {
		c.ease(id.group())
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
			switch o.kind {
			case opErase, opUpsert:
				c.dirty[o.k] = true
			case opGroup:
				c.markRef(o.id)
			case opUngroup:
				for _, h := range o.hops {
					if n, ok := c.ids[h]; ok {
						c.dirtyHops[n] = true
					}
				}
			default:
				c.dirtyHops[o.n] = true
			}
		}
		return nil
	case known:
		for _, o := range p.ops {
			if o.kind == opBind || o.kind == opGroup {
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
		if o.kind == opGroup {
			for _, h := range o.hops {
				c.quarantine[h] = true
			}
		}
	}
	c.reload = true
	return c.load(ctx)
}

func boolRank(b bool) int {
	if b {
		return 1
	}
	return 0
}
