// SPDX-License-Identifier: BSD-3-Clause

// Package router programs forwarding state in an existing BESS router. It
// neither selects best paths nor creates, changes or pauses a pipeline.
package router

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"strings"

	"github.com/krsna1729/bess/sdk/go/bess"
	"google.golang.org/protobuf/reflect/protodesc"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/dynamicpb"
)

// Mode is what selects the next hop in the packet path.
type Mode string

const (
	NextHop     Mode = "next-hop"
	Destination Mode = "destination"
)

// Capabilities describe one logical router. Prefix is the common table
// prefix within the module, not a second module or an arbitrary resource
// map. Limits are effective values, not the zero defaults of an Init proto.
type Capabilities struct {
	Prefix        string                    `json:"prefix"`
	Mode          Mode                      `json:"mode"`
	MaxNextHops   uint32                    `json:"max_next_hops"`
	MaxNeighbors  uint32                    `json:"max_neighbors"`
	MaxDomains    uint32                    `json:"max_domains"`
	MaxIPv4Routes uint32                    `json:"max_ipv4_routes"`
	MaxIPv6Routes uint32                    `json:"max_ipv6_routes"`
	MaxGroups     uint32                    `json:"max_groups"`
	Interfaces    map[uint32][]netip.Prefix `json:"interfaces"`
	// NeighborAction is the module action (EmptyArg) that answers a
	// bess.pb.RouterCommandGetNeighborsResponse for this router. Empty: the
	// router does not report its neighbors, and no route waits for one.
	NeighborAction string `json:"neighbor_action,omitempty"`
}

// Target is a trusted host's description of one router in one applied
// pipeline. It can be passed as JSON to routebridge. Re-export after a
// daemon restart or a graph change. It grants no ownership of its contents.
type Target struct {
	Module     string `json:"module"`
	Class      string `json:"class"`
	Epoch      uint64 `json:"epoch"`
	Generation uint64 `json:"generation"`
	Capabilities
}

// Adapter describes a plugin's logical router from its live Init argument.
// It maps the plugin's own interface conventions and defaults. No plugin
// message type or module name is built into this package.
type Adapter func(class string, arg protoreflect.Message) (Capabilities, error)

// ErrStaleTarget requires fresh discovery, not another write with old IDs.
var ErrStaleTarget = errors.New("router: daemon or pipeline changed; rediscover target")

func (t Target) name(table string) string { return t.Module + "/" + t.Prefix + table }

// Discover uses the native Router adapter when adapter is nil. A plugin
// must supply an adapter explicitly: table names cannot distinguish modes.
func Discover(ctx context.Context, client *bess.Client, module string, adapter Adapter) (Target, error) {
	snap, err := client.Pipeline(ctx)
	if err != nil {
		return Target{}, err
	}
	schema, err := client.Schema(ctx)
	if err != nil {
		return Target{}, err
	}
	if schema.GetDaemonEpoch() != snap.Version.DaemonEpoch {
		return Target{}, ErrStaleTarget
	}
	files, err := protodesc.NewFiles(schema.GetDescriptors())
	if err != nil {
		return Target{}, err
	}
	for _, m := range snap.Pipeline.GetModules() {
		if m.GetName() != module {
			continue
		}
		class := m.GetMclass()
		if adapter == nil {
			if class != "Router" {
				return Target{}, fmt.Errorf("router: %q is %s, not Router; need a host-supplied target", module, class)
			}
			adapter = native
		}
		var arg protoreflect.Message
		if a := m.GetArg(); a != nil {
			md, lookupErr := descriptor(files, a.MessageName())
			if lookupErr != nil {
				return Target{}, lookupErr
			}
			msg := dynamicpb.NewMessage(md)
			if decodeErr := a.UnmarshalTo(msg); decodeErr != nil {
				return Target{}, decodeErr
			}
			arg = msg
		}
		caps, decodeErr := adapter(class, arg)
		if decodeErr != nil {
			return Target{}, fmt.Errorf("router: module %q: %w", module, decodeErr)
		}
		t := Target{Module: module, Class: class, Epoch: snap.Version.DaemonEpoch, Generation: snap.Version.Generation, Capabilities: caps}
		return t, t.validate()
	}
	return Target{}, fmt.Errorf("router: module %q not found", module)
}

func (t Target) validate() error {
	if t.Module == "" || t.Class == "" || t.Epoch == 0 || strings.ContainsAny(t.Module+t.Prefix, "/\x00") || (t.Class == "Router" && t.Prefix != "") {
		return errors.New("router: invalid target identity or table prefix")
	}
	if t.MaxNextHops == 0 || t.MaxNeighbors > t.MaxNextHops || t.MaxDomains == 0 || t.MaxDomains > 1<<24 {
		return errors.New("router: invalid effective capacities")
	}
	switch t.Mode {
	case Destination:
		if t.MaxIPv4Routes == 0 && t.MaxIPv6Routes == 0 || uint64(t.MaxNextHops)+uint64(t.MaxGroups) >= 1<<24 {
			return errors.New("router: invalid destination FIB limits")
		}
	case NextHop:
		if t.MaxDomains != 1 || t.MaxIPv4Routes != 0 || t.MaxIPv6Routes != 0 || t.MaxGroups != 0 {
			return errors.New("router: next-hop mode has no FIB")
		}
	default:
		return fmt.Errorf("router: invalid mode %q", t.Mode)
	}
	if (t.MaxNeighbors == 0) != (len(t.Interfaces) == 0) {
		return errors.New("router: inconsistent resolver capacity and interfaces")
	}
	for id, addrs := range t.Interfaces {
		if id == 0 || id > math.MaxUint16 || len(addrs) == 0 {
			return fmt.Errorf("router: invalid interface %d", id)
		}
		for _, a := range addrs {
			// An address of a disabled family is allowed (a plugin may keep
			// one); Check refuses routes of that family.
			if !a.IsValid() || a.Addr().Is4In6() || a.Addr().Zone() != "" {
				return fmt.Errorf("router: invalid interface %d address %s", id, a)
			}
		}
	}
	return nil
}

func (t Target) routeLimit(v4 bool) uint32 {
	if v4 {
		return t.MaxIPv4Routes
	}
	return t.MaxIPv6Routes
}

func native(_ string, arg protoreflect.Message) (Capabilities, error) {
	c := Capabilities{Mode: NextHop, MaxNextHops: 4096, MaxDomains: 1}
	if arg == nil {
		return c, nil
	}
	if arg.Descriptor().FullName() != "bess.pb.RouterArg" {
		return c, errors.New("expected RouterArg")
	}
	fields := arg.Descriptor().Fields()
	for name, dst := range map[protoreflect.Name]*uint32{
		"max_next_hops": &c.MaxNextHops, "max_domains": &c.MaxDomains, "max_groups": &c.MaxGroups,
		"max_ipv4_routes": &c.MaxIPv4Routes, "max_ipv6_routes": &c.MaxIPv6Routes, "max_neighbors": &c.MaxNeighbors,
	} {
		f := fields.ByName(name)
		if f == nil || f.Kind() != protoreflect.Uint64Kind || f.IsList() {
			return c, fmt.Errorf("incompatible RouterArg.%s", name)
		}
		n := arg.Get(f).Uint()
		if n > math.MaxUint32 {
			return c, fmt.Errorf("RouterArg.%s exceeds uint32", name)
		}
		if n != 0 {
			*dst = uint32(n)
		}
	}
	mf, list := fields.ByName("mode"), fields.ByName("interfaces")
	if mf == nil || mf.Kind() != protoreflect.EnumKind || mf.IsList() || list == nil || !list.IsList() || list.Message() == nil {
		return c, errors.New("incompatible RouterArg mode/interfaces")
	}
	switch arg.Get(mf).Enum() {
	case 0:
	case 1:
		c.Mode = Destination
	default:
		return c, errors.New("unknown RouterArg.mode")
	}
	ifaces := arg.Get(list).List()
	if ifaces.Len() == 0 {
		c.MaxNeighbors = 0
		return c, nil
	}
	if c.MaxNeighbors == 0 {
		c.MaxNeighbors = min(1024, c.MaxNextHops)
	}
	c.NeighborAction = "get_neighbors"
	c.Interfaces = make(map[uint32][]netip.Prefix, ifaces.Len())
	ff := list.Message().Fields()
	gate, addresses := ff.ByName("egress_gate"), ff.ByName("addresses")
	if gate == nil || gate.Kind() != protoreflect.Uint32Kind || gate.IsList() || addresses == nil || !addresses.IsList() || addresses.Kind() != protoreflect.StringKind {
		return c, errors.New("incompatible RouterInterface")
	}
	for i := range ifaces.Len() {
		iface := ifaces.Get(i).Message()
		id := uint32(iface.Get(gate).Uint()) + 1
		addrs := iface.Get(addresses).List()
		for j := range addrs.Len() {
			p, err := netip.ParsePrefix(addrs.Get(j).String())
			if err != nil {
				return c, err
			}
			c.Interfaces[id] = append(c.Interfaces[id], p)
		}
	}
	return c, nil
}
