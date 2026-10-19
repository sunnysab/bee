#!/usr/bin/env python3
"""Empirically measure the NAT behaviour in front of this namespace.

Never trust a label. This probes the two RFC4787 axes directly:

  MAPPING   : does one socket get the same external port to different destinations?
  FILTERING : after we send to destination D, who may send back to our external port?

Filtering needs a third party, so the caller passes the public node's address plus
a set of alternative source addresses/ports that node can send from.

Usage (inside the client namespace):
  nat-selfcheck.py --pub 192.168.170.10 --stun 192.168.170.10:3478 \
                   --alt-src 192.168.170.11 192.168.170.12
Prints machine-readable results.
"""
import argparse, json, os, socket, struct, sys, time

MAGIC = 0x2112A442
REQ, OK = 0x0001, 0x0101


def stun(sock, host, port, timeout=3):
    tid = os.urandom(12)
    sock.sendto(struct.pack('>HHI', REQ, 0, MAGIC) + tid, (host, port))
    sock.settimeout(timeout)
    d, _ = sock.recvfrom(1024)
    if d[8:20] != tid:
        raise RuntimeError('tid mismatch')
    i = 20
    while i + 4 <= len(d):
        t, l = struct.unpack('>HH', d[i:i + 4]); v = d[i + 4:i + 4 + l]
        if t == 0x0020 and v[1] == 1:
            p = struct.unpack('>H', v[2:4])[0] ^ (MAGIC >> 16)
            ip = '.'.join(str(b ^ m) for b, m in zip(v[4:8], struct.pack('>I', MAGIC)))
            return ip, p
        i += 4 + ((l + 3) // 4) * 4
    raise RuntimeError('no xor-mapped-address')


def mapping_probe(stun_host, stun_port, extra_dst):
    """One socket -> several distinct destinations. Same external port => EIM."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(('0.0.0.0', 0))
    local = s.getsockname()[1]
    seen = []
    try:
        ip, p = stun(s, stun_host, stun_port)
        seen.append({'dst': f'{stun_host}:{stun_port}', 'external': f'{ip}:{p}'})
    except Exception as e:
        seen.append({'dst': f'{stun_host}:{stun_port}', 'error': str(e)})
    for d in extra_dst:
        h, _, pt = d.rpartition(':')
        try:
            ip, p = stun(s, h, int(pt))
            seen.append({'dst': d, 'external': f'{ip}:{p}'})
        except Exception as e:
            seen.append({'dst': d, 'error': str(e)})
    s.close()
    ports = {v['external'].rsplit(':', 1)[1] for v in seen if 'external' in v}
    verdict = 'EIM' if len(ports) == 1 else ('ADM/EDM' if len(ports) > 1 else 'unknown')
    return {'local_port': local, 'observations': seen, 'distinct_external_ports': len(ports), 'verdict': verdict}


def filtering_probe(pub_ip, pub_port, alt_srcs, wait=6):
    """Open a mapping toward pub_ip:pub_port, then ask alt sources to reply.
    Receiving from an address/port we never contacted => weaker filtering."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(('0.0.0.0', 0))
    s.settimeout(0.3)
    # open the mapping and tell the pub node our external port via a plain payload
    my_marker = os.urandom(6).hex()
    for _ in range(5):
        s.sendto(b'OPEN ' + my_marker.encode(), (pub_ip, pub_port))
        time.sleep(0.05)
    results = []
    s.settimeout(1.5)
    t0 = time.time()
    while time.time() - t0 < wait:
        try:
            d, a = s.recvfrom(2048)
            results.append({'from': f'{a[0]}:{a[1]}', 'data': d[:40].decode('latin1')})
        except socket.timeout:
            pass
    s.close()
    return {'marker': my_marker, 'received': results,
            'received_count': len(results),
            'verdict': 'EIF(replies from anyone)' if results else 'ADF/APDF(only contacted tuple may reply)'}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--stun', required=True)
    ap.add_argument('--pub', required=True, help='public node ip:port for filtering test')
    ap.add_argument('--extra-dst', nargs='*', default=[], help='more stun servers ip:port')
    ap.add_argument('--alt-src', nargs='*', default=[], help='alt source addrs for filtering test')
    a = ap.parse_args()
    sh, _, sp = a.stun.rpartition(':')
    ph, _, pp = a.pub.rpartition(':')

    print('== MAPPING ==', flush=True)
    m = mapping_probe(sh, int(sp), a.extra_dst)
    print(json.dumps(m, indent=2), flush=True)

    print('== FILTERING ==', flush=True)
    f = filtering_probe(ph, int(pp), a.alt_src)
    print(json.dumps(f, indent=2), flush=True)

    print('== SUMMARY ==', flush=True)
    print(json.dumps({'mapping': m['verdict'], 'filtering': f['verdict']}), flush=True)


if __name__ == '__main__':
    main()
