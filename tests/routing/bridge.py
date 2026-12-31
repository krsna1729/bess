#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""bridge.sh's graph and router reader.

  bridge.py render <out>             a dual-stack Router "rt" with a default in domain 1
  bridge.py routes <first> <last>    stdin: `bessctl get -o json`; domain 1 as
                                     prefix=gateway@interface (prefix=static<id> for the
                                     graph's), and orphan<id> for each owned binding no
                                     route names
  bridge.py rest <first> <last>      stdin: the same; a digest of every resource but the
                                     owned routes and bindings (ids first..last)
"""

import hashlib
import json
import sys


def render(out):
    interfaces = [
        {'id': 1, 'egress_gate': 0, 'mac_addr': '02:00:00:00:03:01', 'addresses': ['192.0.2.1/24', '2001:db8:1::1/64']},
        {'id': 2, 'egress_gate': 1, 'mac_addr': '02:00:00:00:09:01', 'addresses': ['192.0.2.3/24', '2001:db8:9::1/64']}]
    g = {
        'modules': [
            {'name': 'rt', 'mclass': 'Router', 'arg': {
                'mode': 'ROUTE_MODE_DESTINATION', 'max_domains': 3, 'max_ipv4_routes': 64, 'max_ipv6_routes': 64,
                'interfaces': interfaces}},
            {'name': 'out', 'mclass': 'Sink'}],
        'connections': [{'upstream': 'rt', 'downstream': 'out'}, {'upstream': 'rt', 'ogate': 1, 'downstream': 'out'}],
        'resources': {
            'rt/next_hops': [{'key': {'id': 1}, 'value': {'egress_gate': 0}}],
            'rt/routes': [{'key': {family: addr, 'prefix_length': 0, 'domain': 1}, 'value': {'next_hop_id': 1}}
                          for family, addr in (('ipv4', '0.0.0.0'), ('ipv6', '::'))]}}
    with open(out, 'w') as f:
        json.dump(g, f, indent=1)


def owned(first, last):
    """The manifest, its owned bindings by id, and its owned domain-1 routes."""
    r = json.load(sys.stdin).get('resources', {})
    first, last = int(first), int(last)
    bound = {e['key']['id']: e['value'] for e in r.get('rt/neighbors', [])
             if first <= e['key']['id'] <= last}
    return r, bound, lambda e: e['key'].get('domain', 0) == 1 and e['value'].get('next_hop_id', 0) in bound


def routes(first, last):
    r, bound, mine = owned(first, last)
    out, named = [], set()
    for e in r.get('rt/routes', []):
        k, v = e['key'], e['value']
        if k.get('domain', 0) != 1:
            continue
        hop = v.get('next_hop_id', 0)
        prefix = '%s/%d' % (k.get('ipv4') or k.get('ipv6'), k.get('prefix_length', 0))
        if mine(e):
            b = bound[hop]
            out.append('%s=%s@%d' % (prefix, b.get('ipv4') or b.get('ipv6'), b.get('interface_id', 0)))
            named.add(hop)
        else:
            out.append('%s=static%d' % (prefix, hop))
    out += ['orphan%d' % i for i in sorted(set(bound) - named)]
    print(' '.join(sorted(out)))


def rest(first, last):
    r, bound, mine = owned(first, last)
    kept = dict(r)
    kept['rt/routes'] = [e for e in r.get('rt/routes', []) if not mine(e)]
    kept['rt/neighbors'] = [e for e in r.get('rt/neighbors', []) if e['key']['id'] not in bound]
    print(hashlib.sha256(json.dumps(kept, sort_keys=True).encode()).hexdigest())


if __name__ == '__main__':
    {'render': render, 'routes': routes, 'rest': rest}[sys.argv[1]](*sys.argv[2:])
