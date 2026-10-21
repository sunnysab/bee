#!/usr/bin/env python3
"""Private-interface DATA witness for sparse shared Counters and explicit TTL drops.

Only a trusted parent EOF ends a completed capture. This observes packets before
NAT egress: a later NAT blackhole does not erase a Relay's private egress frame.
It never holds keys, transmits, or logs raw DATA. The parent matches the observed
set against the endpoint send_ip metadata and the two Relay Node counters.
"""
import argparse
import importlib.util
import json
import os
import select
import signal
import sys
import time
from pathlib import Path

SPEC = importlib.util.spec_from_file_location('failover_witness_base', Path(__file__).with_name('relay-witness.py'))
BASE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(BASE)
ROLES = {'R1': ('10.79.0.2', 'c1r0', '192.168.170.5'),
         'R2': ('10.80.0.2', 'c2r0', '192.168.170.4')}
A, B, PORT = '192.168.170.2', '192.168.170.3', 47777
LIFETIME, MAX_CAPTURE, MAX_RECORDS = 115, 8192, 1024
SCENARIO = 'failover_witness'


def direction(role, src, dst, sport, dport):
    private, _iface, other = ROLES[role]
    if dst == private and dport == PORT and src in (A, B, other):
        name = ('A_to_B' if src == A else 'B_to_A') if src != other else (
            'B_to_A' if role == 'R1' else 'A_to_B')
        return name, 'ingress'
    if src == private and sport == PORT and dst in (A, B, other):
        name = ('B_to_A' if dst == A else 'A_to_B') if dst != other else (
            'A_to_B' if role == 'R1' else 'B_to_A')
        return name, 'egress'
    return None


def frame_record(raw, role):
    try:
        src, dst, sport, dport, payload = BASE.parse_frame(raw)
    except ValueError:
        return None
    flow = direction(role, src, dst, sport, dport)
    if flow is None or not payload or payload[0] != 0x11:
        return None
    ttl, label, counter, digest = BASE.data_fields(payload)
    if counter >= 2048:
        raise ValueError('SCENARIO_COUNTER_LIMIT')
    return {'direction': flow[0], 'phase': flow[1], 'counter': counter,
            'ttl': ttl, 'label': label, 'wire_len': len(payload), 'sha256': digest}


def pairs(records):
    table, errors = {}, []
    for value in records:
        key = (value['direction'], value['counter'], value['phase'])
        if key in table:
            errors.append('DUPLICATE_DATA_RECORD')
        table[key] = value
    keys = {(r['direction'], r['counter']) for r in records}
    matched, drops = 0, []
    for direction, counter in sorted(keys):
        before = table.get((direction, counter, 'ingress'))
        after = table.get((direction, counter, 'egress'))
        if before is None:
            errors.append('EGRESS_WITHOUT_INGRESS')
        elif after is None:
            if before['ttl'] == 1:
                drops.append({'direction': direction, 'counter': counter})
            else:
                errors.append('MISSING_EGRESS')
        elif (after['ttl'] != before['ttl'] - 1 or after['sha256'] != before['sha256']
              or after['wire_len'] != before['wire_len']):
            errors.append('CHANGED_CIPHERTEXT_OR_HOP_FIELDS')
        else:
            matched += 1
    return matched, drops, BASE.bound(errors)


def result(role, status, records, matched, drops, errors):
    return {'event': 'result', 'scenario_id': SCENARIO, 'role': role,
            'scope': 'private_relay_before_NAT_not_post_NAT_delivery', 'status': status,
            'records': records, 'captured_data': len(records), 'matched_pairs': matched,
            'ttl_drops': drops, 'errors': BASE.bound(errors), 'raw_bytes_logged': False,
            'controlled_public_relay_test_allowed': False, 'public_deployment_allowed': False}


def capture(role):
    records, seen, errors = [], set(), []
    taps = {}
    stopped = False
    signal.signal(signal.SIGALRM, BASE.alarm_handler)
    signal.alarm(LIFETIME)
    try:
        problems = BASE.context_guard()[1]
        if problems:
            return result(role, 'BLOCKED', [], 0, [], problems)
        taps, error = BASE.open_listeners((ROLES[role][1],))
        if taps is None:
            return result(role, 'BLOCKED', [], 0, [], [error])
        print(json.dumps({'event': 'ready', 'scenario_id': SCENARIO, 'role': role, 'status': 'PASS'}), flush=True)
        deadline = time.monotonic() + LIFETIME - 1
        drain_until = None
        total = 0
        while time.monotonic() < deadline:
            now = time.monotonic()
            if drain_until is not None and now >= drain_until:
                break
            inputs = list(taps.values()) + ([] if stopped else [sys.stdin.buffer])
            timeout = max(0, min(0.5, deadline - now,
                                 drain_until - now if drain_until is not None else 0.5))
            ready, _, _ = select.select(inputs, [], [], timeout)
            for item in ready:
                if item is sys.stdin.buffer:
                    data = os.read(sys.stdin.fileno(), 1)
                    if data:
                        raise ValueError('WITNESS_CONTROL_MUST_BE_EOF')
                    stopped = True
                    drain_until = time.monotonic() + 0.25
                    continue
                if total >= MAX_CAPTURE:
                    raise ValueError('CAPTURE_FRAME_LIMIT')
                total += 1
                try:
                    raw = item.recv(65535)
                except TimeoutError:
                    continue
                value = frame_record(raw, role)
                if value is None:
                    continue
                key = (value['direction'], value['counter'], value['phase'])
                if key in seen or len(records) >= MAX_RECORDS:
                    raise ValueError('DUPLICATE_OR_EXCESS_DATA')
                seen.add(key)
                records.append(value)
        if not stopped:
            errors.append('PARENT_STOP_NOT_RECEIVED')
    except (BASE.Deadline, OSError, ValueError) as exc:
        errors.append(str(exc))
    finally:
        signal.alarm(0)
        for tap in (taps or {}).values():
            tap.close()
    matched, drops, pair_errors = pairs(records)
    errors = BASE.bound(errors + pair_errors)
    return result(role, 'PASS' if not errors and records else 'FAIL', records, matched, drops, errors)


def self_test():
    # Sparse per-relay Counters are intentional: only global endpoint Counters are continuous.
    records = []
    for counter in (0, 4, 99):
        before = {'direction': 'A_to_B', 'phase': 'ingress', 'counter': counter,
                  'ttl': 3, 'label': 7, 'wire_len': 172, 'sha256': 'a' * 64}
        after = dict(before, phase='egress', ttl=2, label=9)
        records += [before, after]
    assert pairs(records) == (3, [], [])
    drop = dict(records[0], counter=2, ttl=1)
    assert pairs([*records, drop]) == (3, [{'direction': 'A_to_B', 'counter': 2}], [])
    bad = [dict(value) for value in records]
    bad[1]['sha256'] = 'b' * 64
    assert pairs(bad)[2] and pairs([*records, records[0]])[2]
    assert direction('R1', '192.168.170.5', '10.79.0.2', 50000, PORT) == ('B_to_A', 'ingress')
    assert direction('R2', '10.80.0.2', '192.168.170.4', PORT, 50000) == ('B_to_A', 'egress')
    return {'status': 'PASS', 'mode': 'self-test', 'mesh_protocol_tested': False,
            'controlled_public_relay_test_allowed': False, 'public_deployment_allowed': False}


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--self-test', action='store_true')
    mode.add_argument('--capture', action='store_true')
    parser.add_argument('--role', choices=tuple(ROLES))
    args = parser.parse_args(argv)
    if args.capture and args.role is None:
        parser.error('--capture requires a fixed Relay role')
    report = self_test() if args.self_test else capture(args.role)
    print(json.dumps(report, separators=(',', ':')), flush=True)
    return {'PASS': 0, 'FAIL': 1, 'BLOCKED': 2}[report['status']]


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
