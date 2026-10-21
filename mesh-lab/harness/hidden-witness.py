#!/usr/bin/env python3
"""Bounded ciphertext witness inside R's private namespace, never a public listener.

The parser and raw-socket opening are shared with the audited routed-R witness.
This geometry has one R interface: incoming packets name A/B's NAT public IP,
outgoing packets name the opposite NAT. Dynamic NAT ports are not credentials.
Only Counter and E2E ciphertext/tag are hashed, never saved as raw bytes.
"""
import argparse
import hashlib
import importlib.util
import json
import select
import signal
import struct
import sys
import time
from pathlib import Path

PATH = Path(__file__).resolve().with_name('relay-witness.py')
SPEC = importlib.util.spec_from_file_location('hidden_witness_base', PATH)
BASE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(BASE)
SCENARIO = 'hidden_relay_witness'
SCOPE = 'private_R_ciphertext_witness'
IFACE = 'cr0'
R = '10.79.0.2'
A, B = '192.168.170.2', '192.168.170.3'
PORT = 47777
LIFETIME = 35
MAX_CAPTURE = 8192


def flow(src, dst, sport, dport):
    if dst == R and dport == PORT:
        return ('A_to_B' if src == A else 'B_to_A', 'ingress') if src in (A, B) else None
    if src == R and sport == PORT:
        return ('A_to_B' if dst == B else 'B_to_A', 'egress') if dst in (A, B) else None
    return None


def record(raw, count):
    try:
        src, dst, sport, dport, payload = BASE.parse_frame(raw)
    except ValueError:
        return None
    direction = flow(src, dst, sport, dport)
    if direction is None or not payload or payload[0] != 0x11:
        return None
    ttl, label, counter, digest = BASE.data_fields(payload)
    if not 0 <= counter < count:
        raise ValueError('DATA_COUNTER_OUTSIDE_SCENARIO')
    return {'direction': direction[0], 'phase': direction[1], 'counter': counter,
            'ttl': ttl, 'label': label, 'wire_len': len(payload), 'sha256': digest}


def judge(records, count):
    errors, paired = [], {}
    for item in records:
        key = (item['direction'], item['phase'], item['counter'])
        if key in paired:
            errors.append('DUPLICATE_DATA_RECORD')
        paired[key] = item
    matched = 0
    for direction in ('A_to_B', 'B_to_A'):
        for counter in range(count):
            before = paired.get((direction, 'ingress', counter))
            after = paired.get((direction, 'egress', counter))
            if before is None or after is None:
                errors.append(f'MISSING_PAIR_{direction}_{counter}')
            elif (before['sha256'] != after['sha256']
                  or before['wire_len'] != after['wire_len']
                  or after['ttl'] != before['ttl'] - 1):
                errors.append(f'PAIR_MISMATCH_{direction}_{counter}')
            else:
                matched += 1
    return matched, BASE.bound(errors)


def result(status, records, matched, errors):
    return {'event': 'result', 'scenario_id': SCENARIO, 'status': status, 'scope': SCOPE,
            'records': records, 'matched_pairs': matched, 'captured_data': len(records),
            'errors': BASE.bound(errors), 'controlled_public_relay_test_allowed': False,
            'public_deployment_allowed': False, 'raw_bytes_logged': False}


def capture(count):
    records, errors, seen = [], [], set()
    taps = {}
    signal.signal(signal.SIGALRM, BASE.alarm_handler)
    signal.alarm(LIFETIME)
    try:
        problems = BASE.context_guard()[1]
        if problems:
            return result('BLOCKED', [], 0, problems)
        taps, error = BASE.open_listeners((IFACE,))
        if taps is None:
            return result('BLOCKED', [], 0, [error])
        print(json.dumps({'event': 'ready', 'scenario_id': SCENARIO, 'status': 'PASS'}), flush=True)
        deadline = time.monotonic() + LIFETIME - 1
        quiet = None
        captured = 0
        while time.monotonic() < deadline:
            now = time.monotonic()
            if quiet is not None and now >= quiet:
                break
            readable, _, _ = select.select(list(taps.values()), [], [],
                                           max(0.0, min(deadline - now, quiet - now if quiet else 0.5)))
            for tap in readable:
                if captured >= MAX_CAPTURE:
                    raise ValueError('CAPTURE_FRAME_LIMIT')
                captured += 1
                try:
                    raw = tap.recv(65535)
                except TimeoutError:
                    continue
                item = record(raw, count)
                if item is None:
                    continue
                key = (item['direction'], item['phase'], item['counter'])
                if key in seen:
                    raise ValueError('DUPLICATE_DATA_RECORD')
                seen.add(key)
                if len(records) >= 4 * count:
                    raise ValueError('CAPTURE_DATA_LIMIT')
                records.append(item)
                if len(records) == 4 * count:
                    quiet = time.monotonic() + 0.25
    except (BASE.Deadline, OSError, ValueError) as exc:
        errors.append(str(exc))
    finally:
        signal.alarm(0)
        for tap in (taps or {}).values():
            tap.close()
    matched, paired_errors = judge(records, count)
    errors = BASE.bound(errors + paired_errors)
    return result('PASS' if not errors and matched == 2 * count else 'FAIL',
                  records, matched, errors)


def self_test():
    for count in (8, 18):
        records = []
        for src, dst, direction in ((A, B, 'A_to_B'), (B, A, 'B_to_A')):
            for counter in range(count):
                prefix = struct.pack('>BBHQ', 0x11, 8, 7, counter)
                payload = prefix + b'x' * 128 + b't' * 16
                outgoing = struct.pack('>BBHQ', 0x11, 7, 9, counter) + b'x' * 128 + b'z' * 16
                before = record(BASE.build_frame(src, 50000, R, PORT, payload), count)
                after = record(BASE.build_frame(R, PORT, dst, 50001, outgoing), count)
                assert before['direction'] == after['direction'] == direction
                assert before['sha256'] == hashlib.sha256(payload[4:-16]).hexdigest()
                records += [before, after]
        assert judge(records, count) == (2 * count, [])
        damaged = [dict(item) for item in records]
        damaged[1]['sha256'] = '0' * 64
        assert judge(damaged, count)[1]
        assert judge(records + [records[0]], count)[1]
        assert judge(records[:-1], count)[1]
    assert flow(R, A, 1, PORT) is None
    assert flow(A, R, 50000, PORT) == ('A_to_B', 'ingress')
    return {'status': 'PASS', 'mode': 'self-test', 'mesh_protocol_tested': False,
            'controlled_public_relay_test_allowed': False, 'public_deployment_allowed': False}


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--self-test', action='store_true')
    mode.add_argument('--capture', action='store_true')
    parser.add_argument('--rebind', action='store_true')
    args = parser.parse_args(argv)
    if args.self_test and args.rebind:
        parser.error('--rebind only applies to --capture')
    report = self_test() if args.self_test else capture(18 if args.rebind else 8)
    print(json.dumps(report), flush=True)
    return {'PASS': 0, 'FAIL': 1, 'BLOCKED': 2}[report['status']]


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
