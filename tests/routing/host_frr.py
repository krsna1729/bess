#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""host_frr.sh's checks: host_frr.py <hosts> <work>, which holds the FRR instances r, b and c."""

import json
import pathlib
import subprocess
import sys
import time

sys.dont_write_bytecode = True  # beside this file: the source tree stays clean
import host  # noqa: E402
import veth  # noqa: E402
from bgp import frr, kernel_routes  # noqa: E402

FLOWS = [(4, '10.9.0.5'), (6, '2001:db8:9::5')]
BEHIND = ('10.45.0.1', '2001:db8:45::1')  # host a's, in the prefixes the router announces


def show(work, instance, command):
    return json.loads(subprocess.check_output(frr(work, 'vtysh', instance, '-c', f'show {command} json')))


def bfd_up(work):
    """The router's BFD sessions that are up, at the configured rate: each starts
    at a packet a second (RFC 5880 6.8.3), and is as slow to fail until then."""
    return sorted(s['peer'] for s in show(work, 'r', 'bfd peers')
                  if s['status'] == 'up' and s['transmit-interval'] == s['remote-transmit-interval'] == 100)


def within(seconds, test, what):
    end = time.monotonic() + seconds
    while not (got := test()):
        if time.monotonic() > end:
            sys.exit(f'host_frr: not within {seconds} s: {what()}')
        time.sleep(0.1)
    return got


def bgp_up(work):
    """The router's BGP neighbors that are up and have announced a prefix."""
    return sorted(a for family in show(work, 'r', 'bgp summary').values() for a, p in family.get('peers', {}).items()
                  if p['state'] == 'Established' and p['pfxRcd'] > 0)


def by_way_of(h):
    """Whether the prefix both hosts announce goes to `h` in both families; the
    IPv6 gateway is its link-local address."""
    routes, mac = kernel_routes(), host.raw(veth.MAC[h])
    local = f'fe80::ff:fe{mac[3]:02x}:{mac[4]:x}{mac[5]:02x}'
    return routes.get('10.9.0.0/16') == [host.PEER[h][0]] and routes.get('2001:db8:9::/48') == [local]


def main(hosts, work):
    pids = hosts.split(',')
    peers = sorted(a for h in 'bc' for a in host.PEER[h])
    # BGP with both hosts, or there is nowhere to move to. Both at once: bgpd opens
    # a BFD session without a source address, and replaces it when BGP comes up.
    # A session that is not up yet cannot go down.
    within(30, lambda: bgp_up(work) == bfd_up(work) == peers,
           lambda: f'BGP and BFD with {peers}, only {bgp_up(work)} and {bfd_up(work)}')
    within(30, lambda: by_way_of('b'), kernel_routes)
    print(f'ok: BGP and BFD are up with {", ".join(peers)}', flush=True)

    # Each host needs the router's prefix, and b an address in its own.
    b = ['nsenter', '-t', pids[1], '-n']
    for own in ('10.9.0.5/32', '2001:db8:9::5/128'):
        subprocess.check_call([*b, 'ip', 'addr', 'add', own, 'dev', 'lo'])
    for (_, own), to in zip(FLOWS, BEHIND):
        within(15, lambda: subprocess.run([*b, 'ping', '-n', '-c1', '-W1', '-I', own, to],
                                          capture_output=True).returncode == 0, lambda: f'{own} reaches {to}')
    for own in ('10.9.0.5/32', '2001:db8:9::5/128'):
        subprocess.check_call([*b, 'ip', 'addr', 'del', own, 'dev', 'lo'])
    print('ok: a prefix the router announces and one it learned reach each other', flush=True)

    bfdd = pathlib.Path(work, 'b', 'run', 'bfdd.pid').read_text().strip('\0\n ')
    stopped, resumed = 0.5, 3.0
    seen, begun = veth.stream(hosts, FLOWS, [(stopped, [['kill', '-STOP', bfdd]]), (resumed, [['kill', '-CONT', bfdd]])],
                              4, fast=1, until=lambda: by_way_of('b') and bfd_up(work) == bgp_up(work) == peers)
    veth.judge([(v, d, 'bcb') for v, d in FLOWS], seen, begun)
    for (_, dst), flow in zip(FLOWS, seen):
        left = next(t for t, got in flow if got and got[0][0] == 'c') - begun[0]
        if left > 1:
            sys.exit(f'host_frr: {dst} left b {left:.2f} s after its BFD stopped')
        print(f'ok: {dst} left b {left * 1000:.0f} ms after its BFD stopped', flush=True)

    def downs():
        return {s['peer']: s['session-down'] for s in show(work, 'r', 'bfd peers counters')}
    with host.Inside(pids[1]):
        wire = host.packet_socket('hb')
    junk = host.raw(veth.RMAC['b']) + host.raw(veth.MAC['b']) + b'\x08\0' + \
        host.udp4('198.51.100.2', '198.51.100.1', 9, veth.MARK)
    # Nobody floods c's link. When its sessions go down too, the machine probably
    # stood still for longer than BFD waits, which says nothing about the flood.
    for _ in range(3):
        before = downs()  # first, to see a session go down from here on
        within(30, lambda: bfd_up(work) == peers, lambda: f'BFD with {peers}, only {bfd_up(work)}')
        sent, end = 0, time.monotonic() + 3
        while time.monotonic() < end:
            for _ in range(32):
                wire.send(junk)
            sent += 32
            time.sleep(0.0005)
        up = bfd_up(work)
        down = [p for p, n in downs().items() if n != before[p] or p not in up]
        if not down:
            print(f'ok: {sent} packets flooded at the router in 3 s, and no BFD session went down', flush=True)
            return
        if not set(down) & set(host.PEER['c']):
            break
        print(f'the machine probably stalled: BFD with {", ".join(down)} went down; again', flush=True)
    sys.exit(f'host_frr: BFD with {", ".join(down)} went down under the flood')


if __name__ == '__main__':
    main(*sys.argv[1:])
