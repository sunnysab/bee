#!/usr/bin/env python3
"""Faithful userspace NAT for hole-punch experiments.

netfilter could not separate the two axes (any inbound-delivery rule IS the
filtering decision, and raw-table conntrack matches create state that perturbs
SNAT port selection). This process owns both axes independently:

  MAPPING   EIM | ADM | EDM   how the external port is chosen
  FILTERING EIF | ADF | EDF   which inbound sources may pass

Traffic flow: client -> policy route -> TUN -> here -> real UDP on the public
IP. Replies arrive on the per-external-port socket, are checked against
FILTERING, and are re-injected into the TUN.
"""
import argparse
import fcntl
import os
import random
import select
import socket
import struct

TUNSETIFF = 0x400454CA
IFF_TUN, IFF_NO_PI = 0x0001, 0x1000


def csum(data):
    if len(data) % 2:
        data += b'\x00'
    s = sum(struct.unpack(f'>{len(data) // 2}H', data))
    s = (s >> 16) + (s & 0xFFFF)
    s += s >> 16
    return (~s) & 0xFFFF


def build(src, sport, dst, dport, payload):
    udp = struct.pack('>HHHH', sport, dport, 8 + len(payload), 0) + payload
    total = 20 + len(udp)
    sa, da = socket.inet_aton(src), socket.inet_aton(dst)
    hdr = struct.pack('>BBHHHBBH4s4s', 0x45, 0, total, 0, 0, 64, 17, 0, sa, da)
    chk = csum(hdr)
    hdr = struct.pack('>BBHHHBBH4s4s', 0x45, 0, total, 0, 0, 64, 17, chk, sa, da)
    return hdr + udp


class Nat:
    def __init__(self, a):
        self.a = a
        self._next_port = 49152
        self.socks = {}   # ep -> socket
        self.byfd = {}    # fd  -> ep
        self.rec = {}     # ep  -> {'lc', 'peers', 'ips'}
        self.key2ep = {}  # mapping key -> ep
        fd = os.open('/dev/net/tun', os.O_RDWR)
        fcntl.ioctl(fd, TUNSETIFF, struct.pack('16sH', a.tun.encode(), IFF_TUN | IFF_NO_PI))
        self.tun = fd

    def key(self, sip, sport, dip, dport):
        # RFC 4787: the internal (ip,port) is ALWAYS part of the mapping identity;
        # the three modes differ only in what else is folded in.
        base = (sip, sport)
        if self.a.mapping == 'EIM':
            return base
        if self.a.mapping == 'ADM':
            return base + (dip,)
        return base + (dip, dport)

    def alloc(self, lc):
        # Real symmetric NATs commonly allocate ports SEQUENTIALLY, which is what
        # makes port prediction (+20 style guessing) work. Allocating at random
        # would misrepresent that: EasyTier's port-prediction would look useless
        # for reasons that are an artifact of this lab alone.
        if self.a.alloc == 'sequential':
            nxt = getattr(self, '_next_port', 49152)
            cands = [c for c in range(nxt, 60999)]
            if len(cands) < 4000:
                cands += [c for c in range(32768, nxt)]
        else:
            # random mode is really random: the local port is not tried first.
            # Older runs preferred lc first and are not comparable with these.
            cands = random.sample(range(32768, 60999), 4000)
        for cand in cands:
            if cand in self.socks:
                continue
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                s.bind((self.a.public, cand))
            except OSError:
                s.close()
                continue
            self.socks[cand] = s
            self.byfd[s.fileno()] = cand
            self.rec[cand] = {'lc': lc, 'client': None, 'peers': set(), 'ips': set()}
            self._next_port = cand + 1
            return cand
        raise RuntimeError('no free external port')

    def outbound(self, pkt):
        if len(pkt) < 20 or pkt[9] != 17:
            return
        ihl = (pkt[0] & 0x0F) * 4
        saddr = socket.inet_ntoa(pkt[12:16])
        daddr = socket.inet_ntoa(pkt[16:20])
        sport, dport, ulen = struct.unpack('>HHH', pkt[ihl:ihl + 6])
        if ulen < 8:
            return
        payload = pkt[ihl + 8:ihl + ulen]
        k = self.key(saddr, sport, daddr, dport)
        ep = self.key2ep.get(k)
        if ep is None:
            ep = self.alloc(sport)
            self.key2ep[k] = ep
            print(f'NAT {self.a.mapping}/{self.a.filtering} map lc={sport} -> {self.a.public}:{ep} '
                  f'for {daddr}:{dport}', flush=True)
        r = self.rec[ep]
        r['client'] = saddr
        r['peers'].add((daddr, dport))
        r['ips'].add(daddr)
        if self.a.block_udp:
            # Simulates a network that drops all outbound UDP (corporate policy
            # allowing only TCP/443). The TUN only carries UDP here, so this
            # makes every UDP-based transport unusable while TCP is unaffected.
            print(f'NAT {self.a.mapping}/{self.a.filtering} BLOCK udp outbound '
                  f'{daddr}:{dport}', flush=True)
            return
        try:
            self.socks[ep].sendto(payload, (daddr, dport))
        except OSError as e:
            # A real NAT just forwards and lets the packet die. Crashing here
            # would take down the whole NAT for one unreachable destination
            # (e.g. a client DNS query to the host's real gateway), silently
            # invalidating every later measurement.
            print(f'NAT {self.a.mapping}/{self.a.filtering} DROP outbound '
                  f'{daddr}:{dport} ({e.strerror})', flush=True)

    def allowed(self, ep, sip, sport):
        if self.a.filtering == 'EIF':
            return True
        r = self.rec[ep]
        if self.a.filtering == 'ADF':
            return sip in r['ips']
        return (sip, sport) in r['peers']

    def inbound(self, ep, data, src):
        if not self.allowed(ep, src[0], src[1]):
            print(f'NAT {self.a.mapping}/{self.a.filtering} DROP inbound {src} -> ep {ep}', flush=True)
            return
        r = self.rec[ep]
        print(f'NAT {self.a.mapping}/{self.a.filtering} PASS inbound {src} -> ep {ep} lc={r["lc"]}',
              flush=True)
        os.write(self.tun, build(src[0], src[1], r['client'], r['lc'], data))

    def run(self):
        while True:
            ready, _, _ = select.select([self.tun] + list(self.socks.values()), [], [])
            for f in ready:
                if f == self.tun:
                    self.outbound(os.read(self.tun, 65535))
                else:
                    ep = self.byfd[f.fileno()]
                    data, src = f.recvfrom(65535)
                    self.inbound(ep, data, src)


if __name__ == '__main__':
    ap = argparse.ArgumentParser()
    ap.add_argument('--tun', required=True)
    ap.add_argument('--public', required=True)
    ap.add_argument('--clients', default='', help='informational: client CIDR (routing is done by the caller)')
    ap.add_argument('--mapping', default='EIM', choices=['EIM', 'ADM', 'EDM'])
    ap.add_argument('--filtering', default='EDF', choices=['EIF', 'ADF', 'EDF'])
    ap.add_argument('--block-udp', action='store_true',
                    help='drop all outbound UDP, to test TCP/WSS fallback')
    ap.add_argument('--alloc', default='random', choices=['random', 'sequential'],
                    help='external port allocation for new mappings; real symmetric '
                         'NATs are often sequential, which is what port prediction exploits')
    Nat(ap.parse_args()).run()
