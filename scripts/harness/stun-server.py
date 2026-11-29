#!/usr/bin/env python3
"""Minimal RFC5389 STUN binding server for E1.

Reports the source address a request arrived from, so a peer behind a NAT learns its
external ip:port. Only BINDING_REQUEST is handled; everything else is ignored.
"""
import socket, struct, sys

MAGIC = 0x2112A442
BINDING_REQUEST, BINDING_SUCCESS = 0x0001, 0x0101


def attr_xor_mapped(ip, port):
    """XOR-MAPPED-ADDRESS (0x0020), IPv4."""
    xport = port ^ (MAGIC >> 16)
    xip = bytes(b ^ m for b, m in zip(socket.inet_aton(ip), struct.pack('>I', MAGIC)))
    return struct.pack('>HH', 0x0020, 8) + b'\x00\x01' + struct.pack('>H', xport) + xip


def attr_mapped(ip, port):
    """MAPPED-ADDRESS (0x0001), IPv4, for older clients."""
    return struct.pack('>HH', 0x0001, 8) + b'\x00\x01' + struct.pack('>H', port) + socket.inet_aton(ip)


def main():
    bind = sys.argv[1] if len(sys.argv) > 1 else '0.0.0.0:3478'
    host, _, port = bind.rpartition(':')
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((host or '0.0.0.0', int(port)))
    print(f'stun listening on {bind}', flush=True)
    while True:
        data, addr = s.recvfrom(1500)
        if len(data) < 20:
            continue
        mtype, _mlen, cookie = struct.unpack('>HHI', data[:8])
        if mtype != BINDING_REQUEST or cookie != MAGIC:
            continue
        ip, cport = addr[0], addr[1]
        body = attr_xor_mapped(ip, cport) + attr_mapped(ip, cport)
        resp = struct.pack('>HHI', BINDING_SUCCESS, len(body), MAGIC) + data[8:20] + body
        s.sendto(resp, addr)


if __name__ == '__main__':
    main()
