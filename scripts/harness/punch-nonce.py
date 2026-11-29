#!/usr/bin/env python3
"""Simultaneous punch with nonce verification. Both directions must be confirmed.

Each side publishes a fresh challenge nonce with its mapping. An incoming
datagram only counts when it carries the peer's side tag and the peer's
published nonce AND comes from the peer's advertised source IP. The source port
is not a criterion: under ADM/EDM the port a peer's packets leave from differs
from the port STUN advertised.
"""
import argparse, json, os, socket, struct, sys, time, urllib.request

from punchlib import challenge, valid_mapping, verified_peer_packet

M = 0x2112A442


def stun(sock, host, port):
    tid = os.urandom(12)
    sock.sendto(struct.pack('>HHI',1,0,M)+tid, (host,port))
    d,_ = sock.recvfrom(1024)
    i=20
    while i+4<=len(d):
        t,l = struct.unpack('>HH', d[i:i+4]); v=d[i+4:i+4+l]
        if t==0x0020:
            p = struct.unpack('>H',v[2:4])[0]^(M>>16)
            ip = '.'.join(str(b^m) for b,m in zip(v[4:8], struct.pack('>I',M)))
            return ip,p
        i += 4+((l+3)//4)*4
    raise RuntimeError('stun')


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--side', choices=('A', 'B'), required=True)
    ap.add_argument('--rendezvous', required=True)
    ap.add_argument('--stun', required=True)
    ap.add_argument('--timeout', type=float, default=30, help='punch duration; the verified_received printout is a BOOLEAN connectivity signal, NOT a loss rate (the loop is timeout-bound)')
    ap.add_argument('--barrier', type=float, default=0, help='unix ts to start punching (aligned)')
    ap.add_argument('--run', required=True, help='run id: rendezvous is keyed on it so stale entries cannot leak')
    a = ap.parse_args()
    rh,_,rp = a.rendezvous.rpartition(':')
    sh,_,sp = a.stun.rpartition(':')

    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(3); s.bind(('0.0.0.0',0))
    ip, port = stun(s, sh, int(sp))
    n = os.urandom(8).hex()
    print(f'[{a.side}] local={s.getsockname()[1]} mapped={ip}:{port} nonce={n}', flush=True)

    body = json.dumps({'run':a.run,'side':a.side,'ip':ip,'port':port,'nonce':n}).encode()
    urllib.request.urlopen(urllib.request.Request(f'http://{rh}:{rp}/publish', data=body,
        headers={'Content-Type':'application/json'}), timeout=5).read()
    deadline = time.time()+20; peer=None
    while time.time()<deadline:
        try:
            j = json.loads(urllib.request.urlopen(f'http://{rh}:{rp}/peer/{a.run}/{a.side}', timeout=5).read())
            if valid_mapping(j):
                peer=j; break
        except Exception: pass
        time.sleep(0.1)
    if not peer:
        print(f'[{a.side}] no peer mapping', flush=True); sys.exit(2)
    tgt = (peer['ip'], peer['port'])
    print(f'[{a.side}] target={tgt}', flush=True)

    # align start
    if a.barrier:
        while time.time() < a.barrier: time.sleep(0.001)
    t0=time.time(); got_from_peer=0
    payload = challenge(a.side, n)
    while time.time()-t0 < a.timeout:
        s.sendto(payload, tgt)
        try:
            d,src = s.recvfrom(2048)
            if verified_peer_packet(d, src, a.side, peer):
                got_from_peer += 1
                if got_from_peer==1:
                    print(f'[{a.side}] FIRST RECV {d!r} from {src}', flush=True)
        except socket.timeout: pass
    # verified_received counts loop iterations, not delivered packets: a timeout
    # inside recvfrom cuts the rate. Use >0 as "connected", never as loss/quality.
    print(f'[{a.side}] verified_received={got_from_peer} connected={bool(got_from_peer)}', flush=True)
    return 0 if got_from_peer else 1


if __name__ == '__main__':
    sys.exit(main())
