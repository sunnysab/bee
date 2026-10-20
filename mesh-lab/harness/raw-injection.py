#!/usr/bin/env python3
'''Bounded raw-IP UDP injector for isolated loopback lab tests.

Sends a caller-supplied synthetic DATA frame from a chosen loopback source tuple
over a real SOCK_RAW/IP_HDRINCL socket, so a receiving node observes a spoofed
source address exactly as it would on the wire. Loopback endpoints are the only
ones accepted, so this tool can never emit a public packet. Output is limited to
counters: keys and packet bytes are never printed.

Two bounded modes:
  --src/--dst/--repeat  one frame from argv, repeated 1..16 times.
  --stream             a finite stream of JSON batch lines from stdin
                       {src,dst,frame_hex,repeat}; endpoints come from stdin,
                       never argv, and nothing is sent before a batch validates.
                       Each sent batch prints one flushed count line.

Exit codes: 0 sent, 1 invalid input or send failure, 2 raw socket unavailable
(BLOCKED: needs CAP_NET_RAW, e.g. inside an isolated user/net namespace).
'''

import argparse
import ipaddress
import json
import socket
import struct
import sys

MIN_FRAME = 44
MAX_FRAME = 1200
MAX_REPEAT = 16
# --stream exists to grow past the single-frame CLI without unbounded work; the
# receiving test polls between batches, so 8192 batches stay a finite stream.
MAX_STREAM_REPEAT = 128
MAX_STREAM_BATCHES = 8192
MAX_STREAM_PACKETS = 1 << 20
# Longest accepted --stream line: hex frame text plus the JSON field names.
MAX_BATCH_LINE = 2 * MAX_FRAME + 512
PROTO_UDP = 17
EXIT_BLOCKED = 2


def fold(data):
    '''RFC 1071 one-complement sum over a big-endian byte string.'''
    if len(data) % 2:
        data += b'\x00'
    total = sum(struct.unpack(f'>{len(data) // 2:d}H', data))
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
    return f'{host}:{port:d}' if ':' not in host else f'[{host}]:{port:d}'


def open_raw(family):
    '''Real header-including raw socket, or None after reporting the refusal.'''
    raw = None
    try:
        if family == 4:
            raw = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
            raw.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
        else:
            raw = socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_RAW)
            # Linux already treats AF_INET6/IPPROTO_RAW as header-included; ask for
            # IPV6_HDRINCL when the platform exposes it and ignore a refusal.
            hdr_incl = getattr(socket, 'IPV6_HDRINCL', None)
            if hdr_incl is not None:
                try:
                    raw.setsockopt(socket.IPPROTO_IPV6, hdr_incl, 1)
                except OSError:
                    pass
    except OSError as error:
        if raw is not None:
            raw.close()
        print(f'BLOCKED raw_socket_unavailable error={error}', flush=True)
        return None
    return raw


def send_datagrams(raw, target, packet, count):
    '''Transmits count copies; False on the first short/failed send.'''
    for _ in range(count):
        if raw.sendto(packet, target) != len(packet):
            print('RAW_INJECTION error=short_send', flush=True)
            return False
    return True


def target_for(family, dst):
    return (dst, 0) if family == 4 else (dst, 0, 0, 0)


def inject(family, src, sport, dst, dport, frame, repeat):
    packet = build(src, sport, dst, dport, frame, family)
    raw = open_raw(family)
    if raw is None:
        return EXIT_BLOCKED
    try:
        if not send_datagrams(raw, target_for(family, dst), packet, repeat):
            return 1
    except OSError as error:
        print(f'RAW_INJECTION error=send_failed error={error}', flush=True)
        return 1
    finally:
        raw.close()
    print(f'RAW_INJECTION family={family:d} src={endpoint_text(src, sport)} dst={endpoint_text(dst, dport)} sent={repeat:d} frame_bytes={len(frame):d} datagram_bytes={len(packet):d}', flush=True)
    return 0


def parse_batch(line, number):
    '''Validates one --stream JSON batch; raises ValueError with a stable code.'''
    try:
        batch = json.loads(line)
    except ValueError as error:
        raise ValueError(f'invalid_batch line={number:d} error={error}')
    if not isinstance(batch, dict):
        raise TypeError(f'invalid_batch line={number:d} error=not_an_object')
    try:
        fields = (batch['src'], batch['dst'], batch['frame_hex'])
    except KeyError as error:
        raise ValueError(f'invalid_batch line={number:d} error={error}')
    # Only a real JSON string is an endpoint or hex body: stringifying a number,
    # list or object would invent input the sender never encoded.
    names = ('src', 'dst', 'frame_hex')
    for index in range(len(names)):
        if not isinstance(fields[index], str):
            raise TypeError(f'invalid_batch line={number:d} error={names[index]}_not_a_string')
    try:
        src, sport, src_family = parse_endpoint(fields[0])
        dst, dport, dst_family = parse_endpoint(fields[1])
        text = fields[2]
    except (TypeError, ValueError) as error:
        raise ValueError(f'invalid_batch line={number:d} error={error}')
    if src_family != dst_family:
        raise ValueError(f'family_mismatch line={number:d} src={src_family:d} dst={dst_family:d}')
    # Bound the hex text before decoding so stdin cannot request a large buffer.
    if not 2 * MIN_FRAME <= len(text) <= 2 * MAX_FRAME:
        raise ValueError(f'frame_bound line={number:d} expected={MIN_FRAME:d}..{MAX_FRAME:d} got={len(text) // 2:d}')
    try:
        frame = bytes.fromhex(text)
    except ValueError as error:
        raise ValueError(f'invalid_batch line={number:d} error={error}')
    # bytes.fromhex ignores ASCII whitespace, so the text length above is not proof
    # of the datagram size: re-check the decoded bytes and never build a short frame.
    if not MIN_FRAME <= len(frame) <= MAX_FRAME:
        raise ValueError(f'frame_bound line={number:d} expected={MIN_FRAME:d}..{MAX_FRAME:d} got={len(frame):d}')
    repeat = batch.get('repeat', 1)
    # bool is an int subclass: a JSON true must not read as repeat=1.
    if isinstance(repeat, bool) or not isinstance(repeat, int) \
            or not 1 <= repeat <= MAX_STREAM_REPEAT:
        raise ValueError(f'repeat_bound line={number:d} expected=1..{MAX_STREAM_REPEAT:d}')
    return src, sport, dst, dport, frame, repeat, src_family


def stream():
    '''Finite stdin JSON batches; one flushed count line per actually sent batch.

    The receiving test sends the next batch only after a confirmation, so a
    datagram the kernel drops is never counted as an application-level rejection.
    No frame, key or payload byte is echoed: only endpoints and counts.
    '''
    raw = None
    family = None
    batches = 0
    total = 0
    number = 0
    try:
        while True:
            # One bounded line per batch, so stdin cannot request a large read
            # either. A final line without a newline is still a whole batch.
            line = sys.stdin.readline(MAX_BATCH_LINE + 2)
            if not line:
                break
            number += 1
            if len(line) > MAX_BATCH_LINE + 1:
                print(f'RAW_INJECTION error=line_bound line={number:d} expected<={MAX_BATCH_LINE:d}', flush=True)
                return 1
            line = line.strip()
            if not line:
                continue
            if batches >= MAX_STREAM_BATCHES:
                print(f'RAW_INJECTION error=batch_bound expected={MAX_STREAM_BATCHES:d} got={batches + 1:d}', flush=True)
                return 1
            try:
                src, sport, dst, dport, frame, repeat, src_family = parse_batch(line, number)
            except (TypeError, ValueError) as error:
                print(f'RAW_INJECTION error={error}', flush=True)
                return 1
            if total + repeat > MAX_STREAM_PACKETS:
                print(f'RAW_INJECTION error=packet_bound line={number:d} expected<={MAX_STREAM_PACKETS:d} got={total + repeat:d}', flush=True)
                return 1
            if family is None:
                family = src_family
            elif src_family != family:
                print(f'RAW_INJECTION error=family_changed line={number:d} expected={family:d} got={src_family:d}', flush=True)
                return 1
            if raw is None:
                raw = open_raw(family)
                if raw is None:
                    return EXIT_BLOCKED
            packet = build(src, sport, dst, dport, frame, family)
            try:
                sent = send_datagrams(raw, target_for(family, dst), packet, repeat)
            except OSError as error:
                print(f'RAW_INJECTION error=send_failed error={error}', flush=True)
                return 1
            if not sent:
                return 1
            batches += 1
            total += repeat
            print(f'RAW_INJECTION_STREAM family={family:d} src={endpoint_text(src, sport)} dst={endpoint_text(dst, dport)} batch={batches:d} sent={repeat:d} packets_total={total:d} datagram_bytes={len(packet):d}', flush=True)
    finally:
        if raw is not None:
            raw.close()
    print(f'RAW_INJECTION_STREAM done batches={batches:d} packets={total:d}', flush=True)
    return 0


def stream_checks():
    '''--stream input validation checks; separate from the 23 frame checks.'''
    checks = []

    def check(name, condition):
        checks.append((name, condition))

    def refuses(line, number=1):
        try:
            parse_batch(line, number)
        except (TypeError, ValueError):
            return True
        return False

    frame_hex = (b'\x4d\x43\x4b' + bytes(41)).hex()
    mismatched = json.dumps({'src': '127.0.0.2:41000', 'dst': '[::1]:41001',
                             'frame_hex': frame_hex, 'repeat': 2})
    check('batch_refuses_family_mismatch', refuses(mismatched))
    ok = json.dumps({'src': '127.0.0.2:41000', 'dst': '127.0.0.1:41001',
                     'frame_hex': frame_hex, 'repeat': 2})
    check('batch_accepts_loopback_pair', not refuses(ok))
    check('batch_parses_repeat', parse_batch(ok, 1)[5] == 2)
    check('batch_parses_frame', len(parse_batch(ok, 1)[4]) == 44)
    check('batch_repeat_default_one', parse_batch(
        json.dumps({'src': '127.0.0.2:41000', 'dst': '127.0.0.1:41001',
                    'frame_hex': frame_hex}), 1)[5] == 1)
    for name, line in [
        ('batch_refuses_public_source',
         json.dumps({'src': '192.0.2.1:41000', 'dst': '127.0.0.1:41001',
                     'frame_hex': frame_hex})),
        ('batch_refuses_public_destination',
         json.dumps({'src': '127.0.0.2:41000', 'dst': '192.0.2.1:41001',
                     'frame_hex': frame_hex})),
        ('batch_refuses_short_frame',
         json.dumps({'src': '127.0.0.2:41000', 'dst': '127.0.0.1:41001',
                     'frame_hex': '00' * (MIN_FRAME - 1)})),
        ('batch_refuses_long_frame',
         json.dumps({'src': '127.0.0.2:41000', 'dst': '127.0.0.1:41001',
                     'frame_hex': '00' * (MAX_FRAME + 1)})),
        ('batch_refuses_zero_repeat',
         json.dumps({'src': '127.0.0.2:41000', 'dst': '127.0.0.1:41001',
                     'frame_hex': frame_hex, 'repeat': 0})),
        ('batch_refuses_over_repeat',
         json.dumps({'src': '127.0.0.2:41000', 'dst': '127.0.0.1:41001',
                     'frame_hex': frame_hex, 'repeat': MAX_STREAM_REPEAT + 1})),
        ('batch_refuses_bool_repeat',
         json.dumps({'src': '127.0.0.2:41000', 'dst': '127.0.0.1:41001',
                     'frame_hex': frame_hex, 'repeat': True})),
        ('batch_refuses_missing_field',
         json.dumps({'src': '127.0.0.2:41000', 'dst': '127.0.0.1:41001'})),
        ('batch_refuses_odd_hex',
         json.dumps({'src': '127.0.0.2:41000', 'dst': '127.0.0.1:41001',
                     'frame_hex': frame_hex + '0'})),
        # bytes.fromhex ignores whitespace: 88 blank characters would otherwise
        # decode to zero bytes and leave this 44..1200 check satisfied by the text.
        ('batch_refuses_blank_hex',
         json.dumps({'src': '127.0.0.2:41000', 'dst': '127.0.0.1:41001',
                     'frame_hex': ' ' * (2 * MIN_FRAME)})),
        ('batch_refuses_whitespace_padded_short_hex',
         json.dumps({'src': '127.0.0.2:41000', 'dst': '127.0.0.1:41001',
                     'frame_hex': frame_hex[:40] + ' ' * (2 * MIN_FRAME - 40)})),
        ('batch_refuses_non_string_frame',
         json.dumps({'src': '127.0.0.2:41000', 'dst': '127.0.0.1:41001',
                     'frame_hex': 1234})),
        ('batch_refuses_non_string_source',
         json.dumps({'src': ['127.0.0.2', 41000], 'dst': '127.0.0.1:41001',
                     'frame_hex': frame_hex})),
        ('batch_refuses_non_string_destination',
         json.dumps({'src': '127.0.0.2:41000', 'dst': True,
                     'frame_hex': frame_hex})),
        ('batch_refuses_garbage', 'not json'),
    ]:
        check(name, refuses(line))
    check('stream_packet_bound_is_finite', MAX_STREAM_PACKETS == 1 << 20)
    check('stream_batch_bound_is_finite', MAX_STREAM_BATCHES == 8192)

    failed = [name for name, ok_check in checks if not ok_check]
    if failed:
        print('STREAM_SELF_TEST FAIL {}'.format(','.join(failed)), flush=True)
        return False
    print(f'STREAM_SELF_TEST PASS checks={len(checks):d}', flush=True)
    return True


def self_test():
    checks = []

    def check(name, condition):
        checks.append((name, condition))

    def refuses(text):
        try:
            parse_endpoint(text)
        except (TypeError, ValueError):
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
        print('SELF_TEST FAIL {}'.format(','.join(failed)), flush=True)
        return 1
    print(f'SELF_TEST PASS checks={len(checks):d}', flush=True)
    return 0


def main():
    parser = argparse.ArgumentParser(description='bounded loopback-only raw-IP UDP injector')
    parser.add_argument('--self-test', action='store_true',
                        help='verify checksum vectors and frame construction only')
    parser.add_argument('--self-test-stream', action='store_true',
                        help='verify the --stream batch parser only')
    parser.add_argument('--stream', action='store_true',
                        help='read finite JSON batch lines from stdin instead of argv')
    parser.add_argument('--src', help='spoofed source host:port ([host]:port for IPv6)')
    parser.add_argument('--dst', help='destination host:port ([host]:port for IPv6)')
    parser.add_argument('--repeat', type=int, default=1,
                        help=f'datagrams to send (1..{MAX_REPEAT:d})')
    args = parser.parse_args()

    if args.self_test:
        return self_test()
    if args.self_test_stream:
        return 0 if stream_checks() else 1
    if args.stream:
        if args.src or args.dst:
            print('RAW_INJECTION error=stream_is_exclusive', flush=True)
            return 1
        return stream()
    if not args.src or not args.dst:
        print('RAW_INJECTION error=usage_requires_src_and_dst', flush=True)
        return 1
    if not 1 <= args.repeat <= MAX_REPEAT:
        print(f'RAW_INJECTION error=repeat_bound expected=1..{MAX_REPEAT:d} got={args.repeat:d}',
              flush=True)
        return 1
    try:
        src, sport, src_family = parse_endpoint(args.src)
        dst, dport, dst_family = parse_endpoint(args.dst)
        if src_family != dst_family:
            raise ValueError('source and destination families differ')
        frame = bytes.fromhex(sys.stdin.read(2 * MAX_FRAME + 1).strip())
    except ValueError as error:
        print(f'RAW_INJECTION error=invalid_input error={error}', flush=True)
        return 1
    if not MIN_FRAME <= len(frame) <= MAX_FRAME:
        print(f'RAW_INJECTION error=frame_bound expected={MIN_FRAME:d}..{MAX_FRAME:d} got={len(frame):d}', flush=True)
        return 1
    return inject(src_family, src, sport, dst, dport, frame, args.repeat)


if __name__ == '__main__':
    sys.exit(main())
