#!/usr/bin/env python3
"""Minimal NAT-PMP (RFC 6886) responder for E1.

Answers UDP port mapping requests on the gateway's 5351. Because the lab NAT is a
1:1 SNAT that preserves ports, the honest answer is "granted, same port": the
mapping already exists and no gateway-side change is needed.

Request (12 bytes): version(0) op(1=UDP,2=TCP) reserved(2) internal_port(2) external_port(2) lifetime(4)
Response (16 bytes): version(0) op(128|op) result(2) epoch(4) internal_port(2) external_port(2) lifetime(4)
"""
import socket, struct, sys

def main():
    bind = sys.argv[1] if len(sys.argv) > 1 else '0.0.0.0:5351'
    host, _, port = bind.rpartition(':')
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((host or '0.0.0.0', int(port)))
    print(f'natpmp listening on {bind}', flush=True)
    epoch = 1
    while True:
        data, addr = s.recvfrom(64)
        if len(data) < 12:
            # 2-byte external-address request (op 0) -> 12-byte response
            if len(data) >= 2 and data[0] == 0 and data[1] == 0:
                s.sendto(struct.pack('!BBH4s', 0, 128, 0, struct.pack('!I', epoch))
                         + socket.inet_aton(addr[0]), addr)
            continue
        ver, op = data[0], data[1]
        iport, eport, lifetime = struct.unpack('!HH I', data[4:12])
        granted = eport if eport else iport          # port-preserving SNAT
        resp = struct.pack('!BBH I HH I', 0, 128 | op, 0, epoch, iport, granted, lifetime)
        s.sendto(resp, addr)

if __name__ == '__main__':
    main()
