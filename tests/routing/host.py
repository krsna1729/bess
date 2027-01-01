#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""host.sh's graph and checks.

  host.py graph <out>     the BESS router on wa, wb and wc, its host on ra, rb and rc
  host.py wire <hosts>    the hosts send finished checksums, as a wire carries them
  host.py local <hosts>   what is the router's own reaches Linux, and nothing else
  host.py flood <hosts>   a flood at the router's address, beside BFD and forwarding
"""

import ctypes
import fcntl
import json
import os
import socket
import struct
import subprocess
import sys
import time

import veth
from veth import ADDRS, MAC, MARK, RMAC

LINKS = ('a', 'b', 'c')
PEER = {'a': ('192.0.2.2', '2001:db8:1::2'), 'b': ('198.51.100.2', '2001:db8:2::2'),
        'c': ('203.0.113.2', '2001:db8:3::2')}
OWN = {h: [a.split('/')[0] for a in ADDRS[h]] for h in LINKS}
RATE, BURST = 2000, 256  # of the rule a flood falls to


def fail(what):
    sys.exit('host: ' + what)


def graph(out):
    g = {
        'ports': [], 'connections': [], 'workers': [{'wid': 0, 'core': 0}],
        'modules': [
            {'name': 'rt', 'mclass': 'Router', 'arg': {
                'mode': 'ROUTE_MODE_DESTINATION', 'max_ipv4_routes': 64, 'max_ipv6_routes': 64,
                'punt_local_gate': 10, 'copy_neighbor_reply_gate': 10,
                'interfaces': [{'id': i + 1, 'egress_gate': i, 'mac_addr': RMAC[h], 'addresses': ADDRS[h]}
                               for i, h in enumerate(LINKS)]}},
            {'name': 'host', 'mclass': 'HostPunt', 'arg': {
                'neighbor_requests': True,
                'interfaces': [{'mac_addr': RMAC[h], 'addresses': OWN[h], 'input': i, 'gate': i}
                               for i, h in enumerate(LINKS)],
                'rules': [
                    {'name': 'arp', 'ethertype': 0x0806, 'packets_per_second': 500},
                    {'name': 'nd', 'protocol': 58, 'hop_limit': 255, 'packets_per_second': 500},
                    {'name': 'bfd', 'protocol': 17, 'dst_port': 3784, 'hop_limit': 255, 'packets_per_second': 2000},
                    {'name': 'bgp_in', 'protocol': 6, 'dst_port': 179, 'packets_per_second': 2000},
                    {'name': 'bgp_out', 'protocol': 6, 'src_port': 179, 'packets_per_second': 2000},
                    {'name': 'rest', 'packets_per_second': RATE, 'burst': BURST}]}}],
    }
    # The router's own addresses: routebridge writes none, and a default route
    # would send what is for them away.
    g['resources'] = {
        'rt/next_hops': [{'key': {'id': 100}, 'value': {'kind': 'ROUTER_NEXT_HOP_KIND_LOCAL', 'egress_gate': 8192}}],
        'rt/routes': [{'key': {'ipv6' if ':' in a else 'ipv4': a, 'prefix_length': 128 if ':' in a else 32},
                       'value': {'next_hop_id': 100}} for h in LINKS for a in OWN[h]]}
    # The router's gate carries every interface's frames, so it goes to an
    # input no interface names.
    g['connections'].append({'upstream': 'rt', 'ogate': 10, 'downstream': 'host', 'igate': 10})
    for i, h in enumerate(LINKS):
        vif = {'id': i + 1, 'mac_addr': RMAC[h], 'gate': 0, 'route_domain': 0}
        g['ports'] += [
            {'name': 'w' + h, 'driver': 'PMDPort', 'num_rx_queues': 1, 'num_tx_queues': 1,
             'arg': {'vdev': f'net_af_packet{i},iface=w{h},qpairs=1'}},
            {'name': 'r' + h, 'driver': 'PMDPort', 'num_rx_queues': 1, 'num_tx_queues': 1,
             'arg': {'vdev': f'net_tap{i},iface=r{h},mac={RMAC[h]}', 'link_from': 'w' + h}}]
        g['modules'] += [
            {'name': 'vif_' + h, 'mclass': 'Vif', 'arg': {'default_gate': 1, 'interfaces': [vif]}},
            *({'name': f'{way}_{side}{h}', 'mclass': cls, 'arg': {'port': side + h}}
              for side in 'wr' for way, cls in (('in', 'PortInc'), ('out', 'PortOut')))]
        g['connections'] += [
            {'upstream': 'in_w' + h, 'downstream': 'vif_' + h},
            {'upstream': 'vif_' + h, 'downstream': 'rt'},
            {'upstream': 'vif_' + h, 'ogate': 1, 'downstream': 'host', 'igate': i},
            {'upstream': 'rt', 'ogate': i, 'downstream': 'out_w' + h},
            {'upstream': 'host', 'ogate': i, 'downstream': 'out_r' + h},
            {'upstream': 'in_r' + h, 'downstream': 'out_w' + h}]  # what Linux sends
    with open(out, 'w') as f:
        json.dump(g, f, indent=1)


class Inside:
    """Runs a block in another process's network namespace."""
    def __init__(self, pid):
        self.pid = pid

    def __enter__(self):
        self.own = os.open('/proc/self/ns/net', os.O_RDONLY)
        fd = os.open(f'/proc/{self.pid}/ns/net', os.O_RDONLY)
        os.setns(fd, os.CLONE_NEWNET)
        os.close(fd)

    def __exit__(self, *_):
        os.setns(self.own, os.CLONE_NEWNET)
        os.close(self.own)


def wire(hosts):
    for h, pid in zip(LINKS, hosts.split(',')):
        with Inside(pid), socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            off = ctypes.create_string_buffer(struct.pack('II', 0x17, 0))  # ETHTOOL_STXCSUM
            request = struct.pack('16sP', b'h' + h.encode(), ctypes.addressof(off))
            fcntl.ioctl(s, 0x8946, request.ljust(40, b'\0'))  # SIOCETHTOOL


def family(address):
    return socket.AF_INET6 if ':' in address else socket.AF_INET


def ping(what, enter, args):
    got = subprocess.run([*enter, 'ping', '-n', '-c3', '-i0.2', '-W2', *args], capture_output=True, text=True)
    if ' 3 received' not in got.stdout or 'DUP' in got.stdout or 'duplicates' in got.stdout:
        fail(f'{what}: {got.stdout}{got.stderr}')


def tcp(from_ns, to_ns, source, to, n=1 << 18):
    with to_ns:
        server = socket.create_server((to, 179), family=family(to))
    server.settimeout(10)
    with from_ns:
        client = socket.create_connection((to, 179), 10, (source, 0))
    peer, _ = server.accept()
    peer.settimeout(10)
    if os.fork() == 0:
        client.sendall(b'x' * n)
        os._exit(0)
    left = n
    while left:
        got = len(peer.recv(65536))
        if not got:
            fail(f'TCP from {source} to {to} ended {left} bytes early')
        left -= got
    os.wait()
    for s in (peer, client, server):
        s.close()


def bfd_socket(address, port=3784):
    s = socket.socket(family(address), socket.SOCK_DGRAM)
    v6 = ':' in address
    s.setsockopt(socket.IPPROTO_IPV6 if v6 else socket.IPPROTO_IP, 51 if v6 else 12, 1)  # IPV6_RECVHOPLIMIT, IP_RECVTTL
    s.bind((address, port))
    return s


def bfd(from_ns, to_ns, source, to):
    with to_ns:
        r = bfd_socket(to)
    r.settimeout(5)
    with from_ns:
        s = socket.socket(family(source), socket.SOCK_DGRAM)
        v6 = ':' in source
        s.setsockopt(socket.IPPROTO_IPV6 if v6 else socket.IPPROTO_IP, 16 if v6 else 2, 255)  # *_UNICAST_HOPS, IP_TTL
        s.bind((source, 49152))
    s.sendto(MARK * 6, (to, 3784))
    got, extra, _, _ = r.recvmsg(100, 100)
    if got != MARK * 6 or struct.unpack('i', extra[0][2])[0] != 255:
        fail(f'BFD from {source} to {to}: {got.hex()} {extra}')
    r.close()
    s.close()


def packet_socket(name):
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(veth.ETH_P_ALL))
    s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 22)
    s.bind((name, 0))
    s.setblocking(False)
    return s


def frames(s):
    """Every frame that arrived on `s`; not those its own side sent."""
    out = []
    while True:
        try:
            frame, address = s.recvfrom(65535)
        except BlockingIOError:
            return out
        if address[2] != socket.PACKET_OUTGOING:
            out.append(frame)


def raw(mac):
    return bytes.fromhex(mac.replace(':', ''))


def udp4(src, dst, port, data, ttl=64):
    a, b = socket.inet_aton(src), socket.inet_aton(dst)
    head = struct.pack('!BBHHHBBH', 0x45, 0, 28 + len(data), 1, 0, ttl, 17, 0) + a + b
    return head[:10] + struct.pack('!H', veth.csum(head)) + head[12:] + \
        struct.pack('!4H', 40000, port, 8 + len(data), 0) + data


def local(hosts):
    pids = hosts.split(',')
    here = Inside(os.getpid())
    for h, pid in zip(LINKS, pids):
        enter, there = ['nsenter', '-t', pid, '-n'], Inside(pid)
        for own, peer in zip(OWN[h], PEER[h]):
            ping(f'{h} to {own}', enter, [own])
            ping(f'{h} to {own}, in fragments', enter, ['-s3000', own])
            ping(f'Linux to {peer}', [], ['-I', own, peer])
            for a, a_ns, b, b_ns in ((own, here, peer, there), (peer, there, own, here)):
                tcp(a_ns, b_ns, a, b)
                bfd(a_ns, b_ns, a, b)
        b = raw(RMAC[h])
        ping(f'{h} to the link-local address', enter,
             ['fe80::%x:%xff:fe%02x:%x%%h%s' % ((b[0] ^ 2) << 8 | b[1], b[2] << 8, b[3], b[4] << 8 | b[5], h)])
        print(f'ok: {h}: ping (whole and in fragments), TCP and BFD both ways in both families, and ping to the link-local address', flush=True)

    taps = {h: packet_socket('r' + h) for h in LINKS}
    wires = {}
    for h, pid in zip(LINKS, pids):
        with Inside(pid):
            wires[h] = packet_socket('h' + h)

    def reached():
        time.sleep(0.3)
        return {h: n for h, s in taps.items() if (n := sum(MARK in f for f in frames(s)))}

    everyone, peer = b'\xff' * 6, raw(MAC['a'])
    arp = lambda op, sender, target: b'\x08\x06\0\x01\x08\0\x06\x04' + struct.pack('!H', op) + peer + \
        socket.inet_aton(sender) + bytes(6) + socket.inet_aton(target) + MARK  # noqa: E731
    ospf = udp4('192.0.2.2', '224.0.0.5', 89, MARK, 1)
    for what, to, body, want in (
            ('a multicast packet', raw('01:00:5e:00:00:05'), b'\x08\0' + ospf, {'a': 1}),
            ('an ARP announcement', everyone, arp(1, '192.0.2.9', '192.0.2.9'), {'a': 1}),
            ("an ARP reply to the router", raw(RMAC['a']), arp(2, '192.0.2.9', '192.0.2.1'), {'a': 1}),
            ('an ARP request for another host', everyone, arp(1, '192.0.2.2', '192.0.2.77'), {}),
            ("another station's packet", raw('02:00:00:00:77:77'), b'\x08\0' + udp4('192.0.2.2', '192.0.2.1', 9, MARK), {}),
            ('a packet on another VLAN', raw(RMAC['a']),
             b'\x81\0\0\x64\x08\0' + udp4('192.0.2.2', '192.0.2.1', 9, MARK), {}),
            ('a packet BESS routes', raw(RMAC['a']), b'\x08\0' + udp4('192.0.2.2', '198.51.100.2', 9, MARK), {}),
            ('a packet without a route', raw(RMAC['a']), b'\x08\0' + udp4('192.0.2.2', '10.77.0.1', 9, MARK), {})):
        reached()
        wires['a'].send(to + peer + body)
        if (got := reached()) != want:
            fail(f'{what} reached {got}, not {want}')
    print('ok: what is the router\'s own reaches the TAP of its link alone, once; nothing else does', flush=True)

    for h in 'ac':
        frames(wires[h])
        wires[h].send(everyone + raw(MAC[h]) + b'\x08\x06\0\x01\x08\0\x06\x04\0\x01' + raw(MAC[h]) +
                      socket.inet_aton(PEER[h][0]) + bytes(6) + socket.inet_aton(OWN[h][0]))
        time.sleep(0.3)
        answers = [f for f in frames(wires[h]) if f[12:14] == b'\x08\x06' and f[20:22] == b'\0\x02']
        if len(answers) != 1 or answers[0][22:28] != raw(RMAC[h]):
            fail(f'{h}: {len(answers)} answers to an ARP request: {[f.hex() for f in answers]}')
    print('ok: an ARP request has one answer', flush=True)


def flood(hosts):
    pids = hosts.split(',')
    with Inside(pids[0]):
        wire = packet_socket('ha')
    with Inside(pids[1]):
        out = packet_socket('hb')
    tap = packet_socket('ra')
    beats = bfd_socket(OWN['a'][0])
    beats.setblocking(False)
    head = raw(RMAC['a']) + raw(MAC['a']) + b'\x08\0'
    junk = head + udp4('192.0.2.2', OWN['a'][0], 9, MARK)
    beat = head + udp4('192.0.2.2', OWN['a'][0], 3784, MARK, 255)
    frames(tap)
    frames(out)
    rounds, heard, passed, flooded = 2000, 0, 0, 0
    began = time.monotonic()

    def listen():
        nonlocal heard, flooded
        while True:
            try:
                heard += beats.recv(100) == MARK
            except BlockingIOError:
                break
        flooded += sum(MARK in f and f[36:38] == b'\0\x09' for f in frames(tap))
    for n in range(rounds):
        for _ in range(64):
            wire.send(junk)
        if n % 10 == 0:
            wire.send(beat)
        mark = MARK + struct.pack('!I', n)
        wire.send(head + udp4('192.0.2.2', '10.9.0.5', 9, mark))
        # No more in flight than a port's ring holds.
        end = time.monotonic() + 5
        arrived = 0
        while not arrived and time.monotonic() < end:
            arrived = sum(mark in f for f in frames(out))
        if arrived != 1:
            fail(f'packet {n}, which BESS forwards, arrived {arrived} times beside the flood')
        passed += 1
        listen()
    time.sleep(0.5)
    listen()
    took = time.monotonic() - began
    most = RATE * took * 1.1 + BURST
    if heard != rounds // 10:
        fail(f'{heard} of {rounds // 10} BFD packets reached Linux beside the flood')
    if not BURST <= flooded <= most or most > rounds * 32:
        fail(f'{flooded} of {rounds * 64} flood packets reached Linux in {took:.1f} s; at most {most:.0f} may')
    print(f'ok: of {rounds * 64} packets flooded in {took:.1f} s {flooded} reached Linux, and all {heard} BFD '
          f'packets did; BESS forwarded all {passed} others', flush=True)


if __name__ == '__main__':
    {'graph': graph, 'wire': wire, 'local': local, 'flood': flood}[sys.argv[1]](*sys.argv[2:])
