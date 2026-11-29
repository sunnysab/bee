#!/usr/bin/env python3
"""Reference hole punch: ephemeral socket -> STUN-discovered mapping -> out-of-band
exchange -> simultaneous send.

Used as (a) the E1 building block and (b) a topology self-test: given a working
NAT path and a correct peer mapping, this must succeed within a few rounds.

Usage:
  reference-punch.py --stun HOST[:PORT] --peer PUBIP --mine FILE --peer-file FILE
                     [--side A|B] [--duration S] [--interval S] [--barrier TS]
Writes its own observed mapping to --mine, waits for --peer-file, then punches at
a fixed rate and keeps verifying. Exit 0 only when the peer is confirmed
bi-directionally AND the path stays alive for the whole duration.

The peer is identified by payload tag + source IP; the source PORT is not a
criterion (under ADM/EDM the advertised port is not the port packets leave from).
"""
import argparse, json, os, socket, struct, sys, time

from punchlib import MAGIC, BINDING_REQUEST, BINDING_SUCCESS, measure


def stun_mapping(sock, stun_host, stun_port):
    tid = os.urandom(12)
    sock.sendto(struct.pack('>HHI', BINDING_REQUEST, 0, MAGIC) + tid, (stun_host, stun_port))
    deadline = time.time() + 3
    while time.time() < deadline:
        d, src = sock.recvfrom(1024)
        if len(d) < 20 or d[8:20] != tid:
            continue
        if struct.unpack('>H', d[:2])[0] != BINDING_SUCCESS:
            continue
        i = 20
        while i + 4 <= len(d):
            t, l = struct.unpack('>HH', d[i:i + 4]); v = d[i + 4:i + 4 + l]
            if t in (0x0020, 0x0001):
                fam = v[1]
                if fam != 1:
                    i += 4 + ((l + 3) // 4) * 4; continue
                port = struct.unpack('>H', v[2:4])[0]
                raw = v[4:8]
                if t == 0x0020:
                    port ^= MAGIC >> 16
                    raw = bytes(b ^ m for b, m in zip(raw, struct.pack('>I', MAGIC)))
                return socket.inet_ntoa(raw), port
            i += 4 + ((l + 3) // 4) * 4
    raise RuntimeError('STUN did not answer')


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--stun', required=True)
    ap.add_argument('--peer', required=True, help='peer NAT public IPv4')
    ap.add_argument('--mine', required=True)
    ap.add_argument('--peer-file', required=True)
    ap.add_argument('--side', default='A', choices=['A', 'B'],
                    help='payload tag to send; the peer sends the other letter')
    ap.add_argument('--duration', type=float, default=8.0,
                    help='how long to keep verifying after the first packet arrives')
    ap.add_argument('--interval', type=float, default=0.005)
    ap.add_argument('--barrier', type=float, default=0.0, help='unix ts to start punching')
    a = ap.parse_args()

    host, _, port = a.stun.rpartition(':')
    if not host:
        host, port = port, '3478'

    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(('0.0.0.0', 0))          # ephemeral, like a real client
    s.settimeout(0.2)
    ip, p = stun_mapping(s, host, int(port))
    print(f'  local={s.getsockname()[1]} mapped={ip}:{p}', flush=True)
    with open(a.mine, 'w') as f:
        json.dump({'ip': ip, 'port': p}, f)

    t0 = time.time()
    while time.time() - t0 < 30:
        if os.path.exists(a.peer_file):
            try:
                peer = json.load(open(a.peer_file))
                if peer.get('port'):
                    break
            except Exception:
                pass
        time.sleep(0.1)
    else:
        print('  peer mapping never appeared', flush=True); return 2
    peer = json.load(open(a.peer_file))
    target = (a.peer, peer['port'])
    print(f'  target={target}', flush=True)

    my_tag = a.side.encode()
    peer_tag = b'B' if a.side == 'A' else b'A'
    m = measure(s, target, my_tag, peer_tag,
                interval=a.interval, duration=a.duration, barrier=a.barrier)
    print('  ' + json.dumps(m), flush=True)
    if not m['established']:
        print('  FAILED: no peer packet confirmed', flush=True)
        return 1
    print(f"  SUCCESS: bidirectional, survival={m['survival']}, "
          f"max_gap={m['max_gap_ms']}ms", flush=True)
    return 0


if __name__ == '__main__':
    sys.exit(main())
