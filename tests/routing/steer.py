#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""steer.sh's graph and its checks: steer.py graph | check."""

import json
import select
import socket
import struct
import sys
import time

QUEUES = 4
MARK = b'steer-test'
RULES = [{'ethertype': 0x0806}, {'protocol': 17, 'dst_port': 3784}, {'protocol': 6, 'dst_port': 179},
         {'protocol': 6, 'src_port': 179}, {'protocol': 58}]
# BESS's end of each device, and the Linux interface its frames are sent on.
DEVICES = {'tap': ('net_tap0,iface=nic', 'nic'), 'veth': (f'net_af_packet0,iface=v0,qpairs={QUEUES}', 'v1')}


def graph():
    """Each queue's frames leave on a TAP that says which: the last one's on
    <device>_last, the others' on <device>_rest."""
    g = {'ports': [], 'modules': [], 'connections': [], 'workers': [{'wid': 0, 'core': 0}]}
    for n, (dev, (vdev, _)) in enumerate(DEVICES.items()):
        g['ports'].append({'name': dev, 'driver': 'PMDPort', 'num_rx_queues': QUEUES, 'num_tx_queues': QUEUES,
                           'arg': {'vdev': vdev, 'steer': RULES}})
        for k, side in enumerate(('last', 'rest')):
            out = f'{dev}_{side}'
            g['ports'].append({'name': out, 'driver': 'PMDPort', 'num_rx_queues': 1, 'num_tx_queues': 1,
                               'arg': {'vdev': f'net_tap{1 + 2 * n + k},iface={out}'}})
            g['modules'].append({'name': 'to_' + out, 'mclass': 'PortOut', 'arg': {'port': out}})
        for q in range(QUEUES):
            g['modules'].append({'name': f'{dev}_q{q}', 'mclass': 'QueueInc', 'arg': {'port': dev, 'qid': q}})
            g['connections'].append({'upstream': f'{dev}_q{q}', 'ogate': 0, 'igate': 0,
                                     'downstream': f'to_{dev}_' + ('last' if q == QUEUES - 1 else 'rest')})
    return g


def packet_socket(interface):
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
    s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8 << 20)
    s.bind((interface, 0))
    return s


def frames():
    """(steered, frame) of 64 flows of each kind in each family, numbered."""
    def ip(version, proto, flow, l4):
        if version == 4:
            return b'\x08\0' + struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20 + len(l4), 0, 0, 255, proto, 0,
                                           bytes((192, 0, 2, flow)), bytes((192, 0, 2, 254))) + l4
        return b'\x86\xdd' + struct.pack('!IHBB16s16s', 6 << 28, len(l4), proto, 255,
                                         b'\x20\x01\x0d\xb8' + bytes(11) + bytes((flow,)),
                                         b'\x20\x01\x0d\xb8' + bytes(11) + b'\xfe') + l4
    out = []
    for flow in range(1, 65):
        high = 20000 + flow
        for steered, proto, src, dst in ((True, 17, high, 3784), (True, 6, high, 179), (True, 6, 179, high),
                                         (True, 58, 0x8700, 0), (False, 17, high, 2152), (False, 17, 3784, high), (False, 6, high, 443)):
            for version in (4, 6) if proto != 58 else (6,):
                tag = MARK + struct.pack('!I', len(out))
                l4 = struct.pack('!HHHH', src, dst, 8 + len(tag), 0) if proto == 17 else \
                    struct.pack('!HHIIBBHHH', src, dst, 1, 0, 0x50, 0x10, 1024, 0, 0)
                out.append((steered, ip(version, proto, flow, l4 + tag)))
        tag = MARK + struct.pack('!I', len(out))
        out.append((True, b'\x08\x06' + struct.pack('!HHBBH', 1, 0x0800, 6, 4, 1) + bytes(20) + tag))
    return out


def check():
    sent = frames()
    for dev, (_, interface) in DEVICES.items():
        wire = packet_socket(interface)
        sides = {packet_socket(f'{dev}_{side}'): side for side in ('last', 'rest')}
        got = {}
        def take(quiet):
            while ready := select.select(list(sides), [], [], quiet)[0]:
                for s in ready:
                    data, source = s.recvfrom(2048)
                    at = data.find(MARK)
                    if at >= 0 and source[2] != socket.PACKET_OUTGOING:
                        i = struct.unpack_from('!I', data, at + len(MARK))[0]
                        got.setdefault(i, []).append(sides[s])
        for _, body in sent:
            wire.send(b'\x02\0\0\0\0\x02' + b'\x02\0\0\0\0\x01' + body)
            take(0)
            time.sleep(0.0002)
        take(1.0)
        missing = [i for i in range(len(sent)) if len(got.get(i, [])) != 1]
        if missing:
            sys.exit(f'steer: {dev}: {len(missing)} of {len(sent)} frames did not arrive once, first {missing[0]}')
        named = [got[i][0] for i, (steered, _) in enumerate(sent) if steered]
        other = [got[i][0] for i, (steered, _) in enumerate(sent) if not steered]
        if dev == 'tap' and 'rest' in named:
            sys.exit(f'steer: {dev}: {named.count("rest")} of {len(named)} frames the rules name were on another queue')
        if 'rest' not in other:
            sys.exit(f'steer: {dev}: every other frame was on the last queue too')
        print(f'ok: {dev}: all {len(sent)} frames arrived; on the last queue {named.count("last")} of {len(named)} '
              f'that the rules name, and {other.count("last")} of {len(other)} others', flush=True)


if __name__ == '__main__':
    print(json.dumps(graph())) if sys.argv[1] == 'graph' else check()
