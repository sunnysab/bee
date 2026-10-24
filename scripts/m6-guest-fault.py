#!/usr/bin/env python3
"""TEST-only opaque potentialACKloss; not a Relay, NAT, or Native claim."""
import argparse
import errno
import json
import os
import select
import signal
import socket
import struct
import sys
import time
from collections import deque

LISTEN = ('127.0.0.1', 47824)
UPSTREAM = ('127.0.0.1', 47823)
MAX_FRAME = 1472

def require(ok, code):
    if not ok:
        raise RuntimeError(code)

def u16(data, offset):
    return int.from_bytes(data[offset:offset + 2], 'big')

def cap_index(frame):
    """Untrusted public S1 adjunct classification only; never authorization."""
    if not (211 <= len(frame) <= MAX_FRAME and frame[:6] == b'MCTL\x01\x01'
            and 1 <= frame[6] <= 8 and u16(frame, 7) == len(frame) - 25):
        return None
    body = frame[25:]
    if not any(body[64:96]) or len(body) != 186 + u16(body, 120):
        return None
    payload = body[122:-64]
    if not (len(payload) >= 69 and payload[16] == 1
            and u16(payload, 33) == 32 and any(payload[35:67])
            and u16(payload, 67) == len(payload) - 69):
        return None
    pos, last, grant, binding, mode = 69, -1, False, None, False
    while pos < len(payload):
        if pos + 4 > len(payload):
            return None
        tag, size = u16(payload, pos), u16(payload, pos + 2)
        pos += 4
        if tag <= last or pos + size > len(payload):
            return None
        last, value = tag, payload[pos:pos + size]
        pos += size
        if tag == 0x8002:
            if value not in (b'\x01', b'\x02'):
                return None
            mode = True
        elif tag == 0x8007:
            if not (176 <= size <= 800 and value[:4] == b'M6R1'):
                return None
            grant = True
        elif tag == 0x8009:
            if not (size >= 35 and any(value[:32]) and value[32] <= 3):
                return None
            consent = u16(value, 33)
            if consent not in (0, 281) or size != 35 + consent:
                return None
            if consent and value[35:39] != b'M6R1':
                return None
            binding = value[32]
        elif tag & 0x8000:
            return None
    return binding if grant and mode else None

def decide(pair, guest, frame, now):
    data = frame[0] == 0x11
    if pair['cap'] == 0 and not guest and data and len(frame) > 128:
        if pair['arm_at'] is None:
            pair['arm_at'], pair['window_until'] = now, now + 1.2
            return 'arm'
        if now < pair['window_until']:
            pair['candidates'] += 1
    if pair['arm_at'] is not None and guest and data and len(frame) <= 128:
        if now < pair['window_until']:
            pair['drops'] += 1
            return 'drop'
        pair['acks_after'] += 1  # Encrypted small DATA heuristic, not observed TCP flags.
    return 'forward'

def new_pair():
    return {'cap': None, 'arm_at': None, 'window_until': None, 'drops': 0,
            'candidates': 0, 'acks_after': 0, 'finished': False}

def readable_side(side, destination):
    return not side['eof'] and len(destination['queue']) < 64

def event_budget(counts, event):
    critical = event in ('carrier_fault_ready', 'fault_armed', 'fault_drop_window_finished')
    key = 'critical' if critical else 'normal'
    if sum(counts.values()) >= 64 or (not critical and counts['normal'] >= 55):
        return False
    counts[key] += 1
    return True

def self_test():
    def tlv(tag, value):
        return struct.pack('>HH', tag, len(value)) + value
    ext = (tlv(0x8002, b'\x02') + tlv(0x8007, b'M6R1' + bytes(172))
           + tlv(0x8009, b'g' * 32 + b'\x00\x00\x00'))
    payload = b'h' * 16 + b'\x01' + bytes(16) + b'\x00\x20' + b'n' * 32
    payload += struct.pack('>H', len(ext)) + ext
    body = b'b' * 120 + struct.pack('>H', len(payload)) + payload + bytes(64)
    frame = b'MCTL\x01\x01\x01' + struct.pack('>H', len(body)) + bytes(16) + body
    require(cap_index(frame) == 0, 'SELF_TEST_CAP')
    require(all(cap_index(frame[:n]) is None for n in range(len(frame))), 'SELF_TEST_TRUNCATION')
    bad = bytearray(frame)
    bad[25 + 122 + 69 + 2:25 + 122 + 69 + 4] = b'\xff\xff'
    require(cap_index(bad) is None and cap_index(frame + b'x') is None, 'SELF_TEST_LENGTH')
    p = new_pair()
    require(decide(p, False, b'\x11' * 136, 1) == 'forward', 'SELF_TEST_UNKNOWN')
    p['cap'] = 1
    require(decide(p, False, b'\x11' * 136, 1) == 'forward', 'SELF_TEST_CAP_ONE')
    p['cap'] = 0
    require(decide(p, False, b'\x11' * 136, 2) == 'arm', 'SELF_TEST_ARM')
    require(decide(p, True, b'\x11' * 104, 2.1) == 'drop', 'SELF_TEST_DROP')
    for control in (b'MCTL', b'MCK', b'\x12'):
        require(decide(p, True, control, 2.1) == 'forward', 'SELF_TEST_CONTROL')
    require(decide(p, False, b'\x11' * 104, 2.1) == 'forward', 'SELF_TEST_DIRECTION')
    require(decide(p, True, b'\x11' * 104, 3.2) == 'forward', 'SELF_TEST_DEADLINE')
    require(decide(p, False, b'\x11' * 136, 4) == 'forward' and p['arm_at'] == 2,
            'SELF_TEST_ONE_WINDOW')

    counts = {'critical': 0, 'normal': 0}
    require(event_budget(counts, 'carrier_fault_ready'), 'SELF_TEST_READY_BUDGET')
    for _ in range(63):
        event_budget(counts, 'carrier_fault_status')
    for _ in range(4):
        require(event_budget(counts, 'fault_armed'), 'SELF_TEST_RESERVED_ARM')
        require(event_budget(counts, 'fault_drop_window_finished'), 'SELF_TEST_RESERVED_FINISH')
    require(sum(counts.values()) == 64, 'SELF_TEST_EVENT_BOUND')
    destination = {'queue': deque([b'x'] * 64)}
    side = {'eof': False}
    require(not readable_side(side, destination), 'SELF_TEST_BACKPRESSURE_PAUSE')
    destination['queue'].popleft()
    require(readable_side(side, destination), 'SELF_TEST_BACKPRESSURE_RESUME')
    side['eof'] = True
    require(not readable_side(side, destination), 'SELF_TEST_EOF_NO_READ')

def serve():
    with open('/proc/self/uid_map', encoding='ascii') as source:
        mapping = [tuple(map(int, line.split())) for line in source]
    require(mapping and mapping not in ([(0, 0, 4294967295)], [(0, 0, 4294967296)]),
            'NONINITIAL_UID_MAP_REQUIRED')
    require(os.stat('/proc/self/ns/net').st_ino ==
            os.stat(f'/proc/{os.getppid()}/ns/net').st_ino, 'PARENT_HOST_NETNS_REQUIRED')
    pairs, owned, wire, commands = [], [], 0, bytearray()
    event_counts = {'critical': 0, 'normal': 0}
    listener = None
    old_blocking = os.get_blocking(0)
    deadline = time.monotonic() + 180

    def stop(*_):
        raise RuntimeError('STOPPED')

    def emit(event, **fields):
        if event_budget(event_counts, event):
            print(json.dumps(dict(event=event, **fields), separators=(',', ':')), flush=True)

    def finish(p, now):
        if p['arm_at'] is not None and not p['finished'] and now >= p['window_until']:
            p['finished'] = True
            emit('fault_drop_window_finished', targetcap=0, pair=p['id'],
                 arm_at=p['arm_at'], window_until=p['window_until'], drop_count=p['drops'],
                 member_retransmission_candidates=p['candidates'])

    try:
        for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGALRM):
            signal.signal(sig, stop)
        signal.alarm(180)
        os.set_blocking(0, False)
        listener = socket.socket()
        owned.append(listener)
        listener.bind(LISTEN)
        listener.listen(4)
        listener.setblocking(False)
        emit('carrier_fault_ready', listen='127.0.0.1:47824', upstream='127.0.0.1:47823')
        while time.monotonic() < deadline:
            now = time.monotonic()
            readers, writers = [0], []
            if len(pairs) < 4:
                readers.append(listener)
            for p in pairs:
                finish(p, now)
                if not p['live']:
                    continue
                for index, s in enumerate(p['sides']):
                    require(not s['input_at'] or now - s['input_at'] < 5, 'PARTIAL_TIMEOUT')
                    require(not s['output_at'] or now - s['output_at'] < 5, 'WRITE_TIMEOUT')
                    if readable_side(s, p['sides'][1 - index]):
                        readers.append(s['sock'])
                    if s['queue'] or (p['connecting'] and s is p['sides'][1]):
                        writers.append(s['sock'])
                require(now - p['active'] < 15, 'IDLE_TIMEOUT')
                require(not p['connecting'] or now - p['created'] < 2, 'CONNECT_TIMEOUT')
            readable, writable, _ = select.select(readers, writers, [], 0.05)
            if 0 in readable:
                chunk = os.read(0, 256)
                if not chunk:
                    return
                commands.extend(chunk)
                require(len(commands) <= 512, 'COMMAND_LIMIT')
                while b'\n' in commands:
                    raw, _, tail = commands.partition(b'\n')
                    commands[:] = tail
                    try:
                        valid = json.loads(raw) == {'op': 'status'}
                    except (ValueError, UnicodeError):
                        valid = False
                    if valid:
                        emit('carrier_fault_status', aggregatepairs=len(pairs),
                             drop_count=sum(p['drops'] for p in pairs),
                             armed=sum(p['arm_at'] is not None for p in pairs),
                             windows_finished=sum(p['finished'] for p in pairs),
                             member_retransmission_candidates=sum(p['candidates'] for p in pairs),
                             acks_forwarded_after_window=sum(p['acks_after'] for p in pairs),
                             livepairs=sum(p['live'] for p in pairs))
                    else:
                        emit('carrier_fault_error', code='UNKNOWN_COMMAND')
            if listener in readable:
                guest, _ = listener.accept()
                owned.append(guest)
                member = socket.socket()
                owned.append(member)
                guest.setblocking(False)
                member.setblocking(False)
                result = member.connect_ex(UPSTREAM)
                require(result in (0, errno.EINPROGRESS, errno.EWOULDBLOCK), 'UPSTREAM_CONNECT')
                p = new_pair()
                p.update(id=len(pairs), live=True, connecting=result != 0,
                         created=now, active=now, sides=[])
                for sock in (guest, member):
                    p['sides'].append({'sock': sock, 'buf': bytearray(), 'queue': deque(),
                                       'input_at': None, 'output_at': None, 'eof': False, 'shut': False})
                pairs.append(p)
            for p in pairs:
                if not p['live']:
                    continue
                sides = p['sides']
                if p['connecting']:
                    if sides[1]['sock'] not in writable:
                        continue
                    require(sides[1]['sock'].getsockopt(socket.SOL_SOCKET, socket.SO_ERROR) == 0,
                            'UPSTREAM_CONNECT')
                    p['connecting'] = False
                for i, s in enumerate(sides):
                    sock, dest = s['sock'], sides[1 - i]
                    if sock in readable:
                        buf = s['buf']
                        want = 2 if len(buf) < 2 else 2 + u16(buf, 0)
                        chunk = sock.recv(want - len(buf))
                        if not chunk:
                            require(not buf, 'TRUNCATED_FRAME')
                            s['eof'] = True
                        else:
                            wire += len(chunk)
                            require(wire <= 32 * 1024 * 1024, 'WIRE_BUDGET')
                            p['active'] = now
                            if not buf:
                                s['input_at'] = now
                            buf.extend(chunk)
                            if len(buf) >= 2:
                                size = u16(buf, 0)
                                require(28 <= size <= MAX_FRAME, 'FRAME_LENGTH')
                                if len(buf) == size + 2:
                                    frame = bytes(buf[2:])
                                    if i == 0:
                                        cap = cap_index(frame)
                                        if cap is not None:
                                            require(p['cap'] in (None, cap), 'CAP_CONFLICT')
                                            p['cap'] = cap
                                    action = decide(p, i == 0, frame, now)
                                    if action == 'arm':
                                        emit('fault_armed', pair=p['id'], targetcap=0,
                                             heuristic='potentialACKloss', arm_at=now,
                                             window_until=p['window_until'], drop_count=0)
                                    if action != 'drop':
                                        require(len(dest['queue']) < 64, 'QUEUE_LIMIT')
                                        if not dest['queue']:
                                            dest['output_at'] = now
                                        dest['queue'].append(bytes(buf))
                                    buf.clear()
                                    s['input_at'] = None
                    if sock in writable and s['queue']:
                        sent = sock.send(s['queue'][0])
                        require(sent > 0, 'WRITE_CLOSED')
                        wire += sent
                        require(wire <= 32 * 1024 * 1024, 'WIRE_BUDGET')
                        p['active'] = now
                        s['queue'][0] = s['queue'][0][sent:]
                        if not s['queue'][0]:
                            s['queue'].popleft()
                        s['output_at'] = now if s['queue'] else None
                    if dest['eof'] and not s['queue'] and not s['shut']:
                        sock.shutdown(socket.SHUT_WR)
                        s['shut'] = True
                if all(s['eof'] and not s['queue'] for s in sides):
                    for s in sides:
                        s['sock'].close()
                    p['live'] = False
    finally:
        for sock in owned:
            sock.close()
        signal.alarm(0)
        os.set_blocking(0, old_blocking)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--serve', action='store_true')
    mode.add_argument('--self-test', action='store_true')
    args = parser.parse_args()
    try:
        if args.self_test:
            self_test()
        elif args.serve:
            serve()
        else:
            raise RuntimeError('EXPLICIT_SERVE_REQUIRED')
    except (RuntimeError, OSError) as error:
        print(json.dumps({'event': 'carrier_fault_failed', 'reason': str(error)}), file=sys.stderr, flush=True)
        sys.exit(1)
