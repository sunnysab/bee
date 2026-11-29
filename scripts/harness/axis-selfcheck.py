#!/usr/bin/env python3
"""Verify the requested MAPPING axis is actually live in the userspace NAT.

Sends from ONE socket to two public addresses and two ports, then reads back the
external port STUN reports for each. The pattern identifies the axis:

  EIM : same external port for every destination
  ADM : same port for equal address, different port across addresses
  EDM : different port for every (address, port)

Run inside a client namespace. Exit 0 only if the observed pattern matches
--expect. This exists because a stale NAT with different axes silently
invalidates a whole experiment.
"""
import argparse, os, socket, struct, sys

MAGIC = 0x2112A442


def stun_port(sock, host, port):
    sock.sendto(struct.pack('>HHI', 1, 0, MAGIC) + os.urandom(12), (host, port))
    d, _ = sock.recvfrom(1024)
    i = 20
    while i + 4 <= len(d):
        t, l = struct.unpack('>HH', d[i:i + 4])
        v = d[i + 4:i + 4 + l]
        if t == 0x0020:
            return struct.unpack('>H', v[2:4])[0] ^ (MAGIC >> 16)
        i += 4 + ((l + 3) // 4) * 4
    raise RuntimeError('no XOR-MAPPED-ADDRESS')


ap = argparse.ArgumentParser()
ap.add_argument('--expect', required=True, choices=['EIM', 'ADM', 'EDM'])
ap.add_argument('--host-a', default='192.168.170.10')
ap.add_argument('--host-b', default='192.168.170.11')
ap.add_argument('--stun-port', type=int, default=3478)
a = ap.parse_args()

s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(4)
s.bind(('0.0.0.0', 0))
local = s.getsockname()[1]
p = {
    'same_addr_same_port': stun_port(s, a.host_a, a.stun_port),
    'same_addr_other_port': stun_port(s, a.host_a, a.stun_port + 1),
    'other_addr_same_port': stun_port(s, a.host_b, a.stun_port),
    'other_addr_other_port': stun_port(s, a.host_b, a.stun_port + 1),
}
same_addr = p['same_addr_same_port'] == p['same_addr_other_port']
same_all = len(set(p.values())) == 1
# All four external ports distinct is the EDM signature. Comparing only
# `not same_addr` would read a 1-in-4000 collision between the two address
# groups as ADM, so the check is the same set-cardinality one the fixture's
# `mapping_verdict` uses.
all_distinct = len(set(p.values())) == 4
print(f'local={local} external_ports={p}', file=sys.stderr)

if a.expect == 'EIM':
    ok = same_all
elif a.expect == 'ADM':
    ok = same_addr and not same_all
else:
    ok = all_distinct
print('AXIS OK' if ok else f'AXIS MISMATCH (expected {a.expect})')
sys.exit(0 if ok else 1)
