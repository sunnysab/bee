#!/usr/bin/env python3
"""Punch metrics separated into the three questions that actually matter.

  1. establishment  did a bi-directional path ever come up, and after how long?
  2. survival       once up, what fraction of a FIXED-rate stream is delivered,
                    and what is the worst gap?
  3. recovery       if the path drops, how long until it works again?

The plain punch loop cannot answer these: it is timeout-bound, so its packet
count reflects loop speed, not delivery. This sends at a fixed interval with
non-blocking receive and records timestamps.
"""
import argparse, json, os, socket, struct, sys, time, urllib.request

from punchlib import measure

MAGIC = 0x2112A442


def stun(sock, host, port):
    sock.settimeout(3)
    sock.sendto(struct.pack('>HHI', 1, 0, MAGIC) + os.urandom(12), (host, port))
    d, _ = sock.recvfrom(1024)
    i = 20
    while i + 4 <= len(d):
        t, l = struct.unpack('>HH', d[i:i + 4]); v = d[i + 4:i + 4 + l]
        if t == 0x0020:
            return struct.unpack('>H', v[2:4])[0] ^ (MAGIC >> 16)
        i += 4 + ((l + 3) // 4) * 4
    raise RuntimeError('no XOR-MAPPED-ADDRESS')


ap = argparse.ArgumentParser()
ap.add_argument('--side', required=True)
ap.add_argument('--run', required=True)
ap.add_argument('--rendezvous', required=True)
ap.add_argument('--stun', required=True)
ap.add_argument('--barrier', type=float, default=0)
ap.add_argument('--duration', type=float, default=12)
ap.add_argument('--interval', type=float, default=0.005, help='fixed send interval (survival rate denominator)')
ap.add_argument('--self-ip', required=True)
a = ap.parse_args()

rh, _, rp = a.rendezvous.rpartition(':')
sh, _, sp = a.stun.rpartition(':')

s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(('0.0.0.0', 0))
local = s.getsockname()[1]
ext = stun(s, sh, int(sp))
body = json.dumps({'run': a.run, 'side': a.side, 'ip': a.self_ip, 'port': ext}).encode()
urllib.request.urlopen(urllib.request.Request(
    f'http://{rh}:{rp}/publish', data=body,
    headers={'Content-Type': 'application/json'}), timeout=5).read()

peer = None
dl = time.time() + 20
while time.time() < dl:
    try:
        j = json.loads(urllib.request.urlopen(f'http://{rh}:{rp}/peer/{a.run}/{a.side}', timeout=5).read())
        if j.get('port'):
            peer = j
            break
    except Exception:
        pass
    time.sleep(0.05)
if not peer:
    print(json.dumps({'side': a.side, 'error': 'no_peer_mapping'}))
    sys.exit(2)
tgt = (peer['ip'], peer['port'])

# shared with harness/reference-punch.py so both agree on what "the peer" is
m = measure(s, tgt, a.side.encode(), b'B' if a.side == 'A' else b'A',
            interval=a.interval, duration=a.duration, barrier=a.barrier)
print(json.dumps(dict(
    side=a.side,
    local=local,
    mapped=ext,
    peer=f'{tgt[0]}:{tgt[1]}',
    **m,
)))
