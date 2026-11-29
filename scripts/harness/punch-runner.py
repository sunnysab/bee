#!/usr/bin/env python3
"""Controlled hole-punch runner for the netns lab.

Runs inside one namespace. Both peers talk to the rendezvous HTTP service on the
public node to exchange their STUN-observed mappings, then punch. The exchange
goes over TCP/HTTP, not ssh, so there is no cross-shell timing race.

A received datagram is only accepted when it carries the peer's side tag and the
peer's published challenge nonce, and comes from the peer's advertised source IP.
The source port is not compared: ADM/EDM NATs may emit from a different port.

Usage: punch-runner.py --side A|B --rendezvous HOST:PORT \
                       --stun HOST:PORT [--local-port N] [--timeout S]
Exit 0 if a verified peer packet was received.
"""
import argparse, json, os, socket, struct, sys, time, urllib.request

from punchlib import challenge, valid_mapping, verified_peer_packet

MAGIC = 0x2112A442
BINDING_REQUEST, BINDING_SUCCESS = 0x0001, 0x0101


def stun_mapping(sock, host, port):
    tid = os.urandom(12)
    sock.sendto(struct.pack('>HHI', BINDING_REQUEST, 0, MAGIC) + tid, (host, port))
    deadline = time.time() + 3
    while time.time() < deadline:
        d, src = sock.recvfrom(1024)
        if len(d) < 20 or d[8:20] != tid:
            continue
        i = 20
        while i + 4 <= len(d):
            t, l = struct.unpack('>HH', d[i:i + 4]); v = d[i + 4:i + 4 + l]
            if t in (0x0020, 0x0001) and v[1] == 1:
                p = struct.unpack('>H', v[2:4])[0]
                raw = v[4:8]
                if t == 0x0020:
                    p ^= MAGIC >> 16
                    raw = bytes(b ^ m for b, m in zip(raw, struct.pack('>I', MAGIC)))
                return socket.inet_ntoa(raw), p
            i += 4 + ((l + 3) // 4) * 4
    raise RuntimeError('stun timeout')


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--side', choices=('A', 'B'), required=True)
    ap.add_argument('--rendezvous', required=True)
    ap.add_argument('--stun', required=True)
    ap.add_argument('--local-port', type=int, default=0)
    ap.add_argument('--timeout', type=float, default=40)
    a = ap.parse_args()

    rhost, _, rport = a.rendezvous.rpartition(':')
    shost, _, sport = a.stun.rpartition(':')

    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(('0.0.0.0', a.local_port))
    s.settimeout(3)
    ip, port = stun_mapping(s, shost, int(sport))
    local_port = s.getsockname()[1]
    nonce = os.urandom(8).hex()
    print(f'[{a.side}] local {local_port} mapped {ip}:{port} nonce {nonce}', flush=True)

    # publish our mapping, fetch the peer's (out-of-band would be a Ticket; here HTTP rendezvous)
    body = json.dumps({'side': a.side, 'ip': ip, 'port': port, 'nonce': nonce}).encode()
    req = urllib.request.Request(f'http://{rhost}:{rport}/publish', data=body,
                                headers={'Content-Type': 'application/json'})
    urllib.request.urlopen(req, timeout=5).read()

    deadline = time.time() + 20
    peer = None
    while time.time() < deadline:
        try:
            r = urllib.request.urlopen(f'http://{rhost}:{rport}/peer/{a.side}', timeout=5).read()
            j = json.loads(r)
            if valid_mapping(j):
                peer = j
                break
        except Exception:
            pass
        time.sleep(0.2)
    if not peer:
        print(f'[{a.side}] peer mapping never appeared', flush=True)
        return 2
    target = (peer['ip'], peer['port'])
    print(f'[{a.side}] target {target}', flush=True)

    payload = challenge(a.side, nonce)
    s.settimeout(0.1)
    got = 0
    t0 = time.time()
    while time.time() - t0 < a.timeout:
        s.sendto(payload, target)
        try:
            d, src = s.recvfrom(2048)
        except socket.timeout:
            continue
        if not verified_peer_packet(d, src, a.side, peer):
            continue
        got += 1
        print(f'[{a.side}] SUCCESS from {src} ({d[:16]!r})', flush=True)
        break
    if not got:
        print(f'[{a.side}] FAILED (no verified peer packet)', flush=True)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
