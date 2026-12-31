// SPDX-License-Identifier: BSD-3-Clause

package router

import (
	"context"
	"errors"
	"fmt"
	"net/netip"

	"github.com/krsna1729/bess/sdk/go/bess"
	pb "github.com/krsna1729/bess/sdk/go/controlv2"
	"google.golang.org/protobuf/reflect/protodesc"
	pr "google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"
	"google.golang.org/protobuf/types/dynamicpb"
	"google.golang.org/protobuf/types/known/anypb"
)

func descriptor(files *protoregistry.Files, name pr.FullName) (pr.MessageDescriptor, error) {
	d, err := files.FindDescriptorByName(name)
	if err != nil {
		return nil, fmt.Errorf("router: schema has no %s: %w", name, err)
	}
	md, ok := d.(pr.MessageDescriptor)
	if !ok {
		return nil, fmt.Errorf("router: %s is not a message", name)
	}
	return md, nil
}

// The tables this package reads and writes, and their schema. Message
// types come from the daemon's schema, so no plugin's generated code is
// linked in; the field numbers below are checked against it once.
type codec struct {
	hops, neighbors, routes bess.Resource
	id, binding, key, value pr.MessageDescriptor
	empty, statuses         pr.MessageDescriptor // the neighbor action's messages; nil without one

	groups         bess.Resource // no name: the router has no such table
	groupID, group pr.MessageDescriptor
}

// loadCodec resolves the tables. A router without one of groups is an error
// only to a caller that owns some.
func loadCodec(ctx context.Context, client *bess.Client, t Target, groups bool) (*codec, error) {
	resources, err := client.Resources(ctx, true)
	if err != nil {
		return nil, err
	}
	schema, err := client.Schema(ctx)
	if err != nil {
		return nil, err
	}
	if schema.GetDaemonEpoch() != t.Epoch {
		return nil, ErrStaleTarget
	}
	files, err := protodesc.NewFiles(schema.GetDescriptors())
	if err != nil {
		return nil, err
	}
	var c codec
	type table struct {
		dst               *bess.Resource
		table, key, value string
	}
	tables := []table{
		{&c.hops, "next_hops", "bess.pb.RouterNextHopIdKey", "bess.pb.RouterNextHopValue"},
		{&c.neighbors, "neighbors", "bess.pb.RouterNextHopIdKey", "bess.pb.RouterNeighborBinding"},
		{&c.routes, "routes", "bess.pb.RouterRouteKey", "bess.pb.RouterRouteValue"},
	}
	const groupKey, groupValue = "bess.pb.RouterGroupIdKey", "bess.pb.RouterGroupValue"
	if r, ok := resources[t.name("groups")]; ok && r.KeyType == groupKey && r.ValueType == groupValue {
		groups = true
	}
	if groups {
		tables = append(tables, table{&c.groups, "groups", groupKey, groupValue})
	}
	for _, s := range tables {
		name := t.name(s.table)
		r, ok := resources[name]
		if !ok || r.KeyType != s.key || r.ValueType != s.value ||
			r.Kind != pb.TransactionResource_KIND_MAP || r.RequiresPausedWorkers {
			return nil, fmt.Errorf("router: %q is not a live %s map", name, s.value)
		}
		if r.DaemonEpoch != t.Epoch {
			return nil, ErrStaleTarget
		}
		*s.dst = r
	}
	type message struct {
		dst    *pr.MessageDescriptor
		typ    string
		fields []pr.Name
	}
	messages := []message{
		{&c.id, c.hops.KeyType, []pr.Name{"id"}},
		{&c.binding, c.neighbors.ValueType, []pr.Name{"interface_id", "ipv4", "ipv6"}},
		{&c.key, c.routes.KeyType, []pr.Name{"ipv4", "prefix_length", "domain", "ipv6"}},
		{&c.value, c.routes.ValueType, []pr.Name{"next_hop_id", "group_id"}},
	}
	if groups {
		messages = append(messages, message{&c.groupID, c.groups.KeyType, []pr.Name{"id"}},
			message{&c.group, c.groups.ValueType, []pr.Name{"member_ids", "standby_member_ids"}})
	}
	for _, s := range messages {
		md, derr := descriptor(files, pr.FullName(s.typ))
		if derr != nil {
			return nil, derr
		}
		for i, name := range s.fields {
			f := md.Fields().ByNumber(pr.FieldNumber(i + 1))
			kind := pr.Uint32Kind
			if name == "ipv4" || name == "ipv6" {
				kind = pr.StringKind
			}
			if f == nil || f.Name() != name || f.Kind() != kind || f.IsList() != (s.dst == &c.group) {
				return nil, fmt.Errorf("router: incompatible %s.%s", s.typ, name)
			}
		}
		*s.dst = md
	}
	if t.NeighborAction == "" {
		return &c, nil
	}
	if c.empty, err = descriptor(files, "bess.pb.EmptyArg"); err != nil {
		return nil, err
	}
	if c.statuses, err = descriptor(files, "bess.pb.RouterCommandGetNeighborsResponse"); err != nil {
		return nil, err
	}
	list := c.statuses.Fields().ByNumber(1)
	if list == nil || !list.IsList() || list.Message() == nil {
		return nil, errors.New("router: incompatible RouterCommandGetNeighborsResponse")
	}
	id, state := list.Message().Fields().ByNumber(1), list.Message().Fields().ByNumber(5)
	if id == nil || id.Name() != "next_hop_id" || id.Kind() != pr.Uint32Kind ||
		state == nil || state.Name() != "state" || state.Kind() != pr.EnumKind {
		return nil, errors.New("router: incompatible RouterNeighborStatus")
	}
	return &c, nil
}

// neighborStates reads every bound id, and whether it needs no more waiting:
// resolved (1) or unreachable (3), not incomplete (2). The router publishes a resolved
// neighbor's hop in the tick that resolves it, unless the engine is busy.
// scale: O(bindings in the router).
func (c *codec) neighborStates(ctx context.Context, client *bess.Client, t Target) (map[uint32]bool, error) {
	a, err := client.InvokeAction(ctx, t.Module, t.NeighborAction, dynamicpb.NewMessage(c.empty))
	if err != nil {
		return nil, err
	}
	m, err := decode(a, c.statuses)
	if err != nil {
		return nil, err
	}
	out := map[uint32]bool{}
	list := m.Get(c.statuses.Fields().ByNumber(1)).List()
	for i := range list.Len() {
		s := list.Get(i).Message()
		f := s.Descriptor().Fields()
		st := s.Get(f.ByNumber(5)).Enum()
		out[uint32(s.Get(f.ByNumber(1)).Uint())] = st == 1 || st == 3
	}
	return out, nil
}

func decode(a *anypb.Any, md pr.MessageDescriptor) (*dynamicpb.Message, error) {
	if a == nil {
		return nil, fmt.Errorf("router: missing %s", md.FullName())
	}
	m := dynamicpb.NewMessage(md)
	if err := a.UnmarshalTo(m); err != nil {
		return nil, err
	}
	return m, nil
}

func getUint(m *dynamicpb.Message, n pr.FieldNumber) uint32 {
	return uint32(m.Get(m.Descriptor().Fields().ByNumber(n)).Uint())
}

func getUints(m *dynamicpb.Message, n pr.FieldNumber) []uint32 {
	list := m.Get(m.Descriptor().Fields().ByNumber(n)).List()
	out := make([]uint32, list.Len())
	for i := range out {
		out[i] = uint32(list.Get(i).Uint())
	}
	return out
}

func setUint(m *dynamicpb.Message, n pr.FieldNumber, v uint32) {
	m.Set(m.Descriptor().Fields().ByNumber(n), pr.ValueOfUint32(v))
}

// getAddr reads a message with exactly one of an IPv4 and an IPv6 field set.
func getAddr(m *dynamicpb.Message, v4, v6 pr.FieldNumber) (netip.Addr, error) {
	fields := m.Descriptor().Fields()
	a, b := m.Get(fields.ByNumber(v4)).String(), m.Get(fields.ByNumber(v6)).String()
	if (a == "") == (b == "") {
		return netip.Addr{}, errors.New("router: expected exactly one address")
	}
	ip, err := netip.ParseAddr(a + b)
	if err != nil || ip.Is4() != (a != "") || ip.Is4In6() || ip.Zone() != "" {
		return netip.Addr{}, fmt.Errorf("router: invalid address %q", a+b)
	}
	return ip, nil
}

func setAddr(m *dynamicpb.Message, v4, v6 pr.FieldNumber, a netip.Addr) {
	n := v4
	if a.Is6() {
		n = v6
	}
	m.Set(m.Descriptor().Fields().ByNumber(n), pr.ValueOfString(a.String()))
}

func (c *codec) routeKey(k key) *dynamicpb.Message {
	m := dynamicpb.NewMessage(c.key)
	setAddr(m, 1, 4, k.prefix.Addr())
	setUint(m, 2, uint32(k.prefix.Bits()))
	setUint(m, 3, k.domain)
	return m
}

func idKey(md pr.MessageDescriptor, id ref) *dynamicpb.Message {
	m := dynamicpb.NewMessage(md)
	setUint(m, 1, id.id())
	return m
}

func (c *codec) append(tx *bess.Transaction, o op) error {
	switch o.kind {
	case opErase:
		return tx.Erase(c.routes, c.routeKey(o.k))
	case opUpsert:
		v := dynamicpb.NewMessage(c.value)
		field := pr.FieldNumber(1)
		if o.id.group() {
			field = 2
		}
		setUint(v, field, o.id.id())
		return tx.Upsert(c.routes, c.routeKey(o.k), v)
	case opGroup:
		// A member repeated is a weight.
		v := dynamicpb.NewMessage(c.group)
		list := v.Mutable(c.group.Fields().ByNumber(1)).List()
		for i, m := range o.s.members {
			for range m.Weight {
				list.Append(pr.ValueOfUint32(o.hops[i].id()))
			}
		}
		return tx.Upsert(c.groups, idKey(c.groupID, o.id), v)
	case opUngroup:
		return tx.Erase(c.groups, idKey(c.groupID, o.id))
	case opBind:
		v := dynamicpb.NewMessage(c.binding)
		setUint(v, 1, o.n.Interface)
		setAddr(v, 2, 3, o.n.Address)
		return tx.Upsert(c.neighbors, idKey(c.id, o.id), v)
	default:
		return tx.Erase(c.neighbors, idKey(c.id, o.id))
	}
}
