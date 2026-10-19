#!/usr/bin/env python3
"""Public-side probe node for NAT self-checks.

Serves:
  - STUN binding (so clients learn their external mapping)
  - a UDP 'reply from alternate source' service: when a client sends 'OPEN <marker>'
    to the main port, this node replies from up to N *other* (ip,port) combinations
    that the caller binds. That is how endpoint-independent filtering is detected.

Because the alternate sources must differ in IP, the caller (lab script) adds extra
addresses to this namespace and passes them in.
"""
import socket, struct, sys, threading, time, os

MAGIC = 0x2112A442
REQ, OK = 0x0001, 0x0101


def stun_server(bind, stop):
    host, _, port = bind.rpartition(':')
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((host or '0.0.0.0', int(port)))
    s.settimeout(1.0)
    print(f'stun on {bind}', flush=True)
    while not stop.is_set():
        try:
            d, a = s.recvfrom(1500)
        except socket.timeout:
            continue
        if len(d) < 20:
            continue
        t, _, ck = struct.unpack('>HHI', d[:8])
        if t != REQ or ck != MAGIC:
            continue
        ip, p = a[0], a[1]
        xport = p ^ (MAGIC >> 16)
        xip = bytes(b ^ m for b, m in zip(socket.inet_aton(ip), struct.pack('>I', MAGIC)))
        body = (struct.pack('>HH', 0x0020, 8) + b'\x00\x01' + struct.pack('>H', xport) + xip +
                struct.pack('>HH', 0x0001, 8) + b'\x00\x01' + struct.pack('>H', p) + socket.inet_aton(ip))
        s.sendto(struct.pack('>HHI', OK, len(body), MAGIC) + d[8:20] + body, a)


def reply_service(bind, alt, stop):
    """Main port: on 'OPEN <marker>', reply once from the main socket, then from each alt source."""
    host, _, port = bind.rpartition(':')
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((host or '0.0.0.0', int(port)))
    s.settimeout(1.0)
    alts = []
    for sp in alt:
        ah, _, ap_ = sp.rpartition(':')
        a = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        a.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        a.bind((ah, int(ap_)))
        alts.append(a)
        print(f'alt source bound {sp}', flush=True)
    print(f'reply service on {bind} with {len(alts)} alt sources', flush=True)
    while not stop.is_set():
        try:
            d, a = s.recvfrom(1500)
        except socket.timeout:
            continue
        if d.startswith(b'OPEN '):
            marker = d[5:].decode('latin1', 'ignore')
            s.sendto(f'MAIN {marker}'.encode(), a)
            for i, alt_s in enumerate(alts):
                try:
                    alt_s.sendto(f'ALT{i} {marker}'.encode(), a)
                except OSError:
                    pass


if __name__ == '__main__':
    stop = threading.Event()
    # stun_bind accepts a comma-separated list so one node can answer STUN on
    # several ports; the mapping axis self-check needs that to tell ADM from EDM.
    stun_binds = sys.argv[1].split(',')
    reply_bind = sys.argv[2]
    alts = sys.argv[3:]
    for b in stun_binds:
        threading.Thread(target=stun_server, args=(b, stop), daemon=True).start()
    threading.Thread(target=reply_service, args=(reply_bind, alts, stop), daemon=True).start()
    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        stop.set()
