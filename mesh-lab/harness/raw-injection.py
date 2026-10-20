#!/usr/bin/env python3
'''Bounded raw-IP UDP injector for isolated loopback lab tests.

Sends a caller-supplied synthetic DATA frame from a chosen loopback source tuple
over a real SOCK_RAW/IP_HDRINCL socket, so a receiving node observes a spoofed
source address exactly as it would on the wire. Loopback endpoints are the only
ones accepted, so this tool can never emit a public packet. Output is limited to
counters: keys and packet bytes are never printed.

Exit codes: 0 sent, 1 invalid input or send failure, 2 raw socket unavailable
(BLOCKED: needs CAP_NET_RAW, e.g. inside an isolated user/net namespace).
'''

import argparse
import ipaddress
import socket
import struct
import sys

MIN_FRAME = 44
MAX_FRAME = 1200
MAX_REPEAT = 16
PROTO_UDP = 17
EXIT_BLOCKED = 2


def fold(data):
    '''RFC 1071 one-complement sum over a big-endian byte string.'''
    if len(data) % 2:
        data += b'\x00'
    total = sum(struct.unpack('>%dH' % (len(data) // 2), data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def ipv4_header(src, dst, payload_len, ttl=64, ident=0, flags=0):
    total = 20 + payload_len
    header = struct.pack(
        '>BBHHHBBH4s4s', 0x45, 0, total, ident, flags, ttl, PROTO_UDP, 0,
        socket.inet_aton(src), socket.inet_aton(dst),
    )
    return header[:10] + struct.pack('>H', fold(header)) + header[12:]


def ipv6_header(src, dst, payload_len, hop_limit=64):
    return struct.pack(
        '>IHBB16s16s', 0x60000000, payload_len, PROTO_UDP, hop_limit,
        socket.inet_pton(socket.AF_INET6, src),
        socket.inet_pton(socket.AF_INET6, dst),
    )


def udp4_pseudo(src, dst, length):
    return (socket.inet_aton(src) + socket.inet_aton(dst)
            + struct.pack('>BBH', 0, PROTO_UDP, length))


def udp6_pseudo(src, dst, length):
    '''RFC 8200 pseudo header: 16B src, 16B dst, 32-bit length, 3 zero bytes, next header.'''
    return (socket.inet_pton(socket.AF_INET6, src)
            + socket.inet_pton(socket.AF_INET6, dst)
            + struct.pack('>I', length)
            + b'\x00\x00\x00'
            + bytes([PROTO_UDP]))


def udp_segment(sport, dport, payload, pseudo):
    segment = struct.pack('>HHHH', sport, dport, 8 + len(payload), 0) + payload
    # A transmitted 0x0000 means "no checksum" for UDPv4 and is illegal for UDPv6.
    checksum = fold(pseudo + segment) or 0xFFFF
    return segment[:6] + struct.pack('>H', checksum) + segment[8:]


def build(src, sport, dst, dport, payload, family):
    '''Complete IP datagram carrying one UDP segment, with a valid UDP checksum.'''
    length = 8 + len(payload)
    if family == 4:
        return (ipv4_header(src, dst, length)
                + udp_segment(sport, dport, payload, udp4_pseudo(src, dst, length)))
    return (ipv6_header(src, dst, length)
            + udp_segment(sport, dport, payload, udp6_pseudo(src, dst, length)))


def parse_endpoint(text):
    '''Parse host:port or [host]:port and refuse anything outside loopback.'''
    if text.startswith('['):
        host, _, rest = text[1:].partition(']')
        if not rest.startswith(':'):
            raise ValueError('missing port')
        port_text = rest[1:]
    else:
        host, _, port_text = text.rpartition(':')
    if not host or not port_text:
        raise ValueError('endpoint must be host:port')
    address = ipaddress.ip_address(host)
    port = int(port_text)
    if not 1 <= port <= 65535:
        raise ValueError('port out of range')
    if not address.is_loopback:
        raise ValueError('non-loopback endpoint refused')
    return str(address), port, address.version


def endpoint_text(host, port):
    return '%s:%d' % (host, port) if ':' not in host else '[%s]:%d' % (host, port)


def inject(family, src, sport, dst, dport, frame, repeat):
    packet = build(src, sport, dst, dport, frame, family)
    try:
        if family == 4:
            raw = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
        else:
            raw = socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_RAW)
    except OSError as error:
        print('BLOCKED raw_socket_unavailable error=%s' % error, flush=True)
        return EXIT_BLOCKED
    try:
        if family == 4:
            raw.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
        else:
            # Linux already treats AF_INET6/IPPROTO_RAW as header-included; ask for
            # IPV6_HDRINCL when the platform exposes it and ignore a refusal.
            hdr_incl = getattr(socket, 'IPV6_HDRINCL', None)
            if hdr_incl is not None:
                try:
                    raw.setsockopt(socket.IPPROTO_IPV6, hdr_incl, 1)
                except OSError:
                    pass
        target = (dst, 0) if family == 4 else (dst, 0, 0, 0)
        for _ in range(repeat):
            if raw.sendto(packet, target) != len(packet):
                print('RAW_INJECTION error=short_send', flush=True)
                return 1
    except OSError as error:
        print('RAW_INJECTION error=send_failed error=%s' % error, flush=True)
        return 1
    finally:
        raw.close()
    print('RAW_INJECTION family=%d src=%s dst=%s sent=%d frame_bytes=%d datagram_bytes=%d'
          % (family, endpoint_text(src, sport), endpoint_text(dst, dport), repeat,
             len(frame), len(packet)), flush=True)
    return 0


def self_test():
    checks = []

    def check(name, condition):
        checks.append((name, condition))

    def refuses(text):
        try:
            parse_endpoint(text)
        except ValueError:
            return True
        return False

    # Published IPv4 header vector (ident 0, DF, TTL 64, UDP, 115B): checksum 0xb861.
    header = ipv4_header('192.168.0.1', '192.168.0.199', 0x73 - 20, flags=0x4000)
    check('ipv4_header_known_vector', struct.unpack('>H', header[10:12])[0] == 0xB861)
    check('ipv4_header_checksum_valid', fold(header) == 0)
    check('ipv4_header_total_length', struct.unpack('>H', header[2:4])[0] == 0x73)

    # UDPv4 checksum: the pseudo header must be included, so a changed source
    # address with identical bytes changes the checksum and a corrupted payload
    # no longer verifies.
    pseudo = udp4_pseudo('127.0.0.1', '127.0.0.2', 11)
    segment = udp_segment(40000, 40001, b'bee', pseudo)
    check('udp4_length_field', struct.unpack('>H', segment[4:6])[0] == 11)
    check('udp4_checksum_valid', fold(pseudo + segment) == 0)
    check('udp4_checksum_nonzero', struct.unpack('>H', segment[6:8])[0] != 0)
    check('udp4_checksum_covers_source',
          udp_segment(40000, 40001, b'bee', udp4_pseudo('127.0.0.3', '127.0.0.2', 11)) != segment)
    check('udp4_checksum_covers_payload',
          udp_segment(40000, 40001, b'bew', pseudo) != segment)
    check('udp4_checksum_covers_port',
          udp_segment(4000, 40001, b'bee', pseudo) != segment)

    frame4 = build('127.0.0.1', 40000, '127.0.0.2', 40001, b'bee', 4)
    check('ipv4_frame_length', len(frame4) == struct.unpack('>H', frame4[2:4])[0])
    check('ipv4_protocol_field', frame4[9] == PROTO_UDP)
    check('ipv4_udp_checksum_valid',
          fold(udp4_pseudo('127.0.0.1', '127.0.0.2', 11) + frame4[20:]) == 0)
    check('frame_carries_payload_verbatim', frame4[28:] == b'bee')

    frame6 = build('::1', 50000, '::1', 50001, b'bee', 6)
    check('ipv6_payload_length', struct.unpack('>H', frame6[4:6])[0] == 11)
    check('ipv6_next_header', frame6[6] == PROTO_UDP)
    check('ipv6_frame_length', len(frame6) == 40 + 11)
    check('ipv6_udp_checksum_nonzero', struct.unpack('>H', frame6[46:48])[0] != 0)
    check('ipv6_udp_checksum_valid',
          fold(udp6_pseudo('::1', '::1', 11) + frame6[40:]) == 0)

    check('parse_loopback_v4', parse_endpoint('127.0.0.2:41000') == ('127.0.0.2', 41000, 4))
    check('parse_loopback_v6', parse_endpoint('[::1]:41000') == ('::1', 41000, 6))
    check('refuse_public_v4', refuses('192.0.2.1:41000'))
    check('refuse_public_v6', refuses('[2001:db8::1]:41000'))
    check('refuse_bad_port', refuses('127.0.0.1:0'))

    failed = [name for name, ok in checks if not ok]
    if failed:
        print('SELF_TEST FAIL %s' % ','.join(failed), flush=True)
        return 1
    print('SELF_TEST PASS checks=%d' % len(checks), flush=True)
    return 0


def main():
    parser = argparse.ArgumentParser(description='bounded loopback-only raw-IP UDP injector')
    parser.add_argument('--self-test', action='store_true',
                        help='verify checksum vectors and frame construction only')
    parser.add_argument('--src', help='spoofed source host:port ([host]:port for IPv6)')
    parser.add_argument('--dst', help='destination host:port ([host]:port for IPv6)')
    parser.add_argument('--repeat', type=int, default=1,
                        help='datagrams to send (1..%d)' % MAX_REPEAT)
    args = parser.parse_args()

    if args.self_test:
        return self_test()
    if not args.src or not args.dst:
        print('RAW_INJECTION error=usage_requires_src_and_dst', flush=True)
        return 1
    if not 1 <= args.repeat <= MAX_REPEAT:
        print('RAW_INJECTION error=repeat_bound expected=1..%d got=%d' % (MAX_REPEAT, args.repeat),
              flush=True)
        return 1
    try:
        src, sport, src_family = parse_endpoint(args.src)
        dst, dport, dst_family = parse_endpoint(args.dst)
        if src_family != dst_family:
            raise ValueError('source and destination families differ')
        frame = bytes.fromhex(sys.stdin.read(2 * MAX_FRAME + 1).strip())
    except ValueError as error:
        print('RAW_INJECTION error=invalid_input error=%s' % error, flush=True)
        return 1
    if not MIN_FRAME <= len(frame) <= MAX_FRAME:
        print('RAW_INJECTION error=frame_bound expected=%d..%d got=%d'
              % (MIN_FRAME, MAX_FRAME, len(frame)), flush=True)
        return 1
    return inject(src_family, src, sport, dst, dport, frame, args.repeat)


if __name__ == '__main__':
    sys.exit(main())
