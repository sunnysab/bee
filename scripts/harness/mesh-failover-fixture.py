#!/usr/bin/env python3
"""Four owned NATs and two independently authenticated Relay paths, no public bind.

The fault is an outbound UDP blackhole after the Relay's private packet tap, not
process death. Actor-side echo timeouts detect it; operator notifications cannot
mark a path ready or invalidate one on behalf of the Actor.
"""
import argparse
import hashlib
import importlib.util
import json
import os
import select
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
SPEC = importlib.util.spec_from_file_location('failover_hidden', HERE / 'mesh-hidden-fixture.py')
HIDDEN = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(HIDDEN)
MATRIX, BASE = HIDDEN.MATRIX, HIDDEN.FIXTURE
ROLES = ('A', 'B', 'R1', 'R2')
SIDES = {'A': dict(HIDDEN.SIDES['A']), 'B': dict(HIDDEN.SIDES['B']),
         'R1': {'nat': 'NR1', 'client': '10.79.0.2', 'lan': '10.79.0.1', 'public': '192.168.170.4',
                'servers': ('192.168.170.14', '192.168.170.15'), 'client_if': 'c1r0', 'lan_if': 'n1r0',
                'public_if': 'p1r0', 'wan_if': 'w1r0'},
         'R2': {'nat': 'NR2', 'client': '10.80.0.2', 'lan': '10.80.0.1', 'public': '192.168.170.5',
                'servers': ('192.168.170.16', '192.168.170.17'), 'client_if': 'c2r0', 'lan_if': 'n2r0',
                'public_if': 'p2r0', 'wan_if': 'w2r0'}}
HOLDERS = ('A', 'NA', 'B', 'NB', 'R1', 'NR1', 'R2', 'NR2', 'WAN')
PROFILE = 'ADM-ADF-sequential'
CYCLES = 10
REGISTRATIONS, ENV_PEAK, STUN_PEAK, PEAK = 24, 15, 18, 19
HOLDER_LIFE, WORKER_LIFE, ACTOR_LIFE, REMAINING = 120, 115, 92, 97
worker_client, worker_observer, worker_nat = MATRIX.worker_client, MATRIX.worker_observer, MATRIX.worker_nat


class Fixture:
    def __init__(self):
        self.inner = BASE.Fixture()
        self.peak = 0
        self.live_limit = ENV_PEAK

    @property
    def processes(self):
        return self.inner.processes

    def spawn(self, argv, **kwargs):
        if len(self.processes) >= REGISTRATIONS or sum(p.poll() is None for p in self.processes) >= min(self.live_limit, PEAK):
            raise BASE.Failure('FAILOVER_PROCESS_BUDGET')
        result = self.inner.spawn(argv, **kwargs)
        self.peak = max(self.peak, sum(p.poll() is None for p in self.processes))
        return result


class Trace(MATRIX.TraceReader):
    def __init__(self, stream):
        super().__init__(stream)
        self.events = []
        self.changed = threading.Condition(self._lock)

    def account(self, line):
        super().account(line)
        if not line.startswith('FAULT_EVENT '):
            return
        try:
            value = json.loads(line[len('FAULT_EVENT '):])
            if not isinstance(value, dict) or value.get('event') not in ('drop_state', 'dropped'):
                raise ValueError('FAULT_EVENT_SCHEMA')
        except ValueError:
            with self._lock:
                self._note('FAULT_EVENT_INVALID')
            return
        with self.changed:
            if len(self.events) >= 512:
                self._note('FAULT_EVENT_LIMIT')
            else:
                self.events.append(value)
            self.changed.notify_all()

    def wait_event(self, request_id, name, timeout=3):
        with self.changed:
            predicate = lambda: any(e.get('request_id') == request_id and e.get('event') == name for e in self.events)
            if not self.changed.wait_for(predicate, timeout):
                raise HIDDEN.ProtocolFailure('FAULT_EVENT_TIMEOUT')
            return next(dict(e) for e in self.events if e.get('request_id') == request_id and e.get('event') == name)

    def snapshot(self):
        value = super().snapshot()
        with self._lock:
            value['events'] = [dict(e) for e in self.events]
        return value


def worker_fault_nat(cfg):
    if cfg['public'] not in (SIDES['R1']['public'], SIDES['R2']['public']) or (
            cfg['mapping'], cfg['filtering'], cfg['allocator']) != ('EIM', 'EIF', 'sequential'):
        raise ValueError('FAILOVER_NAT_PROFILE')
    module = HIDDEN.load(Path(cfg['usernat']), 'failover_usernat')
    args = argparse.Namespace(tun=cfg['tun'], public=cfg['public'], clients=cfg['clients'],
                              block_udp=False, mapping=cfg['mapping'], filtering=cfg['filtering'], alloc=cfg['allocator'])
    nat = module.Nat(args)
    request_id = 0
    control = b''
    dropped = 0

    def note(**data):
        print('FAULT_EVENT ' + json.dumps(data, separators=(',', ':')), flush=True)

    print('ready', flush=True)
    try:
        while True:
            ready, _, _ = select.select([nat.tun, sys.stdin.buffer, *nat.socks.values()], [], [], 1)
            for item in ready:
                if item is sys.stdin.buffer:
                    data = os.read(sys.stdin.fileno(), 512)
                    if not data:
                        return
                    control += data
                    if len(control) > 512:
                        raise ValueError('FAULT_CONTROL_LIMIT')
                    while b'\n' in control:
                        line, control = control.split(b'\n', 1)
                        command = json.loads(line)
                        if (not isinstance(command, dict) or set(command) != {'op', 'enabled', 'id'}
                                or command['op'] != 'set_drop' or type(command['enabled']) is not bool
                                or type(command['id']) is not int or not request_id < command['id'] <= 256):
                            raise ValueError('FAULT_CONTROL_SCHEMA_OR_ORDER')
                        request_id = command['id']
                        nat.a.block_udp = command['enabled']
                        note(event='drop_state', request_id=request_id, enabled=nat.a.block_udp,
                             dropped_data=dropped)
                elif item == nat.tun:
                    packet = os.read(nat.tun, 65535)
                    fields = HIDDEN.udp_fields(packet)
                    nat.outbound(packet)
                    if nat.a.block_udp and fields is not None:
                        src, dst, sport, dport, payload = fields
                        if len(payload) >= 44 and payload[0] == 0x11:
                            dropped += 1
                            note(event='dropped', request_id=request_id, counter=int.from_bytes(payload[4:12]),
                                 wire_len=len(payload), sha256=hashlib.sha256(payload[4:-16]).hexdigest(),
                                 destination=[dst, dport], private_source=[src, sport], dropped_data=dropped)
                else:
                    payload, source = item.recvfrom(65535)
                    nat.inbound(nat.byfd[item.fileno()], payload, source)
    finally:
        for sock in nat.socks.values():
            sock.close()
        os.close(nat.tun)


def worker_config(role):
    cfg = HIDDEN.nat_config(role, PROFILE, SIDES)
    cfg.update(driver=str(Path(__file__)), alarm=WORKER_LIFE,
               role='worker_fault_nat' if role in ('R1', 'R2') else 'worker_nat')
    return cfg


def start_environment(fixture, holders, started, traces):
    workers = {}
    for role, side in SIDES.items():
        started[side['nat']] = (time.monotonic(), WORKER_LIFE)
        process = fixture.spawn(HIDDEN.ns_argv(holders[side['nat']], [sys.executable, '-c', MATRIX.WORKER_SOURCE,
                                  json.dumps(worker_config(role))]),
                                  stdin=subprocess.PIPE if role in ('R1', 'R2') else subprocess.DEVNULL)
        workers[role] = process
        MATRIX.wait_ready(process, role + ' NAT', timeout=6)
        HIDDEN.inside(holders[side['nat']], ['ip', 'link', 'set', 'nat0', 'up'])
        HIDDEN.inside(holders[side['nat']], ['ip', 'route', 'add', HIDDEN.WAN, 'dev', 'nat0', 'table', '100'])
        HIDDEN.set_forwarding(holders[side['nat']], True, (side['lan_if'], side['public_if'], 'nat0'))
        traces[role] = Trace(process.stdout).start()
    cfg = HIDDEN.observer_config(SIDES)
    cfg.update(driver=str(Path(__file__)), alarm=WORKER_LIFE)
    started['observer'] = (time.monotonic(), WORKER_LIFE)
    observer = fixture.spawn(HIDDEN.ns_argv(holders['WAN'], [sys.executable, '-c', MATRIX.WORKER_SOURCE,
                                                           json.dumps(cfg)]), stdin=subprocess.PIPE)
    MATRIX.wait_ready(observer, 'observer', timeout=6)
    clients, settled = {}, {}
    for role in ROLES:
        cfg = HIDDEN.client_config(role, PROFILE, SIDES)
        cfg.update(driver=str(Path(__file__)))  # Keep the old ENV client's 19s bound.
        process = fixture.spawn(HIDDEN.ns_argv(holders[role], [sys.executable, '-c', MATRIX.WORKER_SOURCE,
                                                            json.dumps(cfg)]))
        clients[role] = MATRIX.read_result(process, role + ' ENV', MATRIX.RESULT_TIMEOUT)
        settled[role] = MATRIX.trace_settle(traces[role])
    snapshot = MATRIX.observer_snapshot(observer, expected=[a for r in ROLES for a in HIDDEN.destinations(r, SIDES)])
    return {'workers': workers, 'observer': observer, 'clients': clients, 'settled': settled, 'snapshot': snapshot}


def source_hashes():
    paths = [Path(__file__), HERE / 'failover-witness.py', HERE / 'relay-witness.py', HERE / 'mesh-hidden-fixture.py',
             HERE / 'mesh-fixture.py', HERE / 'owned_runtime.py', HERE / 'mesh-nat-fixture.py', HERE / 'usernat.py',
             ROOT / 'crates/bee-node/examples/network-fixture/failover.rs']
    return {str(p.relative_to(ROOT)): hashlib.sha256(p.read_bytes()).hexdigest() if p.is_file() else None for p in paths}



ACTOR_EXEC = (
    'import os,signal,sys\n'
    'binary,role,child,parent=sys.argv[1:5]\n'
    'signal.alarm(92)\n'
    'env=dict(os.environ)\n'
    'env["BEE_LAB_FAILOVER_ROLE"]=role\n'
    'env["BEE_LAB_NODE_NETNS_INODE"]=child\n'
    'env["BEE_LAB_PARENT_NETNS_INODE"]=parent\n'
    'os.execve(binary,[binary,"--json","nat_failover"],env)\n'
)
WITNESS_EXEC = (
    'import os,sys\n'
    'script,role,child,parent=sys.argv[1:5]\n'
    'env=dict(os.environ)\n'
    'env["BEE_LAB_NODE_NETNS_INODE"]=child\n'
    'env["BEE_LAB_PARENT_NETNS_INODE"]=parent\n'
    'os.execve(sys.executable,[sys.executable,script,"--capture","--role",role],env)\n'
)
LINE_MAX = 256 << 10


def event(actor, expected, timeout=5):
    try:
        value = json.loads(MATRIX.read_marker(actor['process'], actor['role'] + ':' + expected, timeout, LINE_MAX))
    except (BASE.Failure, ValueError) as exc:
        raise HIDDEN.ProtocolFailure(f'FAILOVER_EVENT_READ:{expected}:{exc}') from exc
    if not isinstance(value, dict) or value.get('scenario_id') != 'nat_failover' or value.get('role') != actor['role']:
        raise HIDDEN.ProtocolFailure('FAILOVER_EVENT_IDENTITY')
    if value.get('event') == 'result' and expected != 'result':
        actor['result'] = value
        if value.get('status') == 'BLOCKED' and all(value.get(k) is False for k in (
                'controlled_public_relay_test_allowed', 'public_deployment_allowed')):
            raise BASE.Blocked('FAILOVER_ACTOR_CONTEXT')
        raise HIDDEN.ProtocolFailure('FAILOVER_ACTOR_EARLY_EXIT:' + str(value.get('error_code')))
    if value.get('event') != expected:
        raise HIDDEN.ProtocolFailure(f'FAILOVER_EVENT_ORDER:{expected}:{value.get("event")}')
    actor[expected] = value
    return value


def phase(actors, name, expected=None, timeout=5):
    for actor in actors.values():
        HIDDEN.doc(actor['process'], {'phase': name})
    for actor in actors.values():
        event(actor, expected or name, timeout)


def sparse_witness_problems(role, witness, actors):
    errors, expected = [], {}
    if (not isinstance(witness, dict) or witness.get('status') != 'PASS' or witness.get('role') != role
            or witness.get('event') != 'result' or witness.get('scenario_id') != 'failover_witness'
            or witness.get('scope') != 'private_relay_before_NAT_not_post_NAT_delivery'):
        return ['SPARSE_WITNESS_NOT_PASS']
    for flag in ('controlled_public_relay_test_allowed', 'public_deployment_allowed', 'raw_bytes_logged'):
        if witness.get(flag) is not False:
            errors.append('WITNESS_CLOSED_FLAG_CHANGED')
    for source in ('A', 'B'):
        direction = 'A_to_B' if source == 'A' else 'B_to_A'
        value = actors[source]['result']
        frames = value.get('sent_frames')
        if not isinstance(frames, list) or len(frames) > 512:
            errors.append('SOURCE_WIRE_METADATA_MISSING')
            continue
        counters = []
        for frame in frames:
            if (not isinstance(frame, dict) or set(frame) != {'counter', 'route', 'ttl', 'wire_len', 'sha256'}
                    or type(frame['counter']) is not int or frame['counter'] < 0
                    or frame['route'] not in ('P1', 'P2', 'PS')
                    or type(frame['ttl']) is not int or not 1 <= frame['ttl'] <= 255
                    or type(frame['wire_len']) is not int or not 44 <= frame['wire_len'] <= 1200
                    or not MATRIX.pair_hex(frame['sha256'], 64)):
                errors.append('SOURCE_WIRE_METADATA_INVALID')
                continue
            counters.append(frame['counter'])
            relays = (['R1'] if frame['route'] == 'P1' else ['R2'] if frame['route'] == 'P2'
                      else ['R1', 'R2'] if source == 'A' else ['R2', 'R1'])
            ttl = frame['ttl']
            for relay in relays:
                if relay == role:
                    key = (direction, frame['counter'], 'ingress')
                    expected[key] = (ttl, frame['wire_len'], frame['sha256'])
                    if ttl > 1:
                        expected[(direction, frame['counter'], 'egress')] = (ttl - 1, frame['wire_len'], frame['sha256'])
                if ttl == 1:
                    break
                ttl -= 1
        if sorted(counters) != list(range(len(counters))):
            errors.append(source + ':GLOBAL_COUNTERS_NOT_CONTIGUOUS_FROM_ZERO')
    records = witness.get('records')
    if not isinstance(records, list) or len(records) > 1024:
        return errors + ['WITNESS_RECORD_BOUND']
    observed = {}
    for item in records:
        if (not isinstance(item, dict) or set(item) != {'direction', 'phase', 'counter', 'ttl', 'label', 'wire_len', 'sha256'}
                or type(item['counter']) is not int or type(item['ttl']) is not int
                or type(item['label']) is not int or not 1 <= item['label'] <= 65535
                or type(item['wire_len']) is not int or not MATRIX.pair_hex(item['sha256'], 64)):
            errors.append('WITNESS_RECORD_INVALID')
            continue
        key = (item['direction'], item['counter'], item['phase'])
        if key in observed:
            errors.append('WITNESS_DUPLICATE')
        observed[key] = (item['ttl'], item['wire_len'], item['sha256'])
    if observed != expected:
        errors.append('WITNESS_DOES_NOT_MATCH_SOURCE_WIRE_SETS')
    forwarded = sum(phase == 'egress' for _, _, phase in expected)
    result = actors[role]['result']
    stats, resources = result.get('stats') or {}, result.get('resources') or {}
    for key, wanted in {'forwarded': forwarded, 'wire_sent_data': forwarded, 'sent_data': 0, 'delivered': 0}.items():
        if type(stats.get(key)) is not int or stats[key] != wanted:
            errors.append(role + ':FORWARD_STATS_MISMATCH:' + key)
    if result.get('session_count') != 0 or resources.get('sessions') != 0 or resources.get('inbox') != 0:
        errors.append('RELAY_HAS_BUSINESS_STATE')
    reasons = stats.get('drop_reasons')
    if not isinstance(reasons, dict) or type(reasons.get('TTL_EXPIRED')) is not int or reasons['TTL_EXPIRED'] != 1:
        errors.append('RELAY_TTL_DROP_NOT_ACCOUNTED')
    return errors


def percentile(values, rank):
    if not values:
        return None
    return sorted(values)[(len(values) * rank + 99) // 100 - 1]


def session_barrier_ok(actors):
    a, b = (actors[r]['session_ready'] for r in ('A', 'B'))
    return (MATRIX.pair_hex(a.get('session_epoch'), 32) and a['session_epoch'] == b.get('session_epoch')
            and all(type(actors[r]['session_ready'].get('session_count')) is int
                    and actors[r]['session_ready']['session_count'] == int(r in ('A', 'B'))
                    and (r in ('A', 'B') or actors[r]['session_ready'].get('session_epoch') is None)
                    for r in ROLES))


def cycle_problems(index, record, actors):
    request, recovered, restored, dropped = (record.get(k, {}) for k in ('request', 'recovered', 'restored', 'dropped'))
    target = request.get('relay')
    if target not in ('R1', 'R2'):
        return ['FAILOVER_CYCLE_RELAY']
    backup = 'R2' if target == 'R1' else 'R1'
    paths = actors['A']['paths_ready']['paths']
    failed_path, backup_path = (paths['P1' if r == 'R1' else 'P2']['path'] for r in (target, backup))
    errors = []
    for value in (request, recovered, restored):
        if type(value.get('cycle')) is not int or value['cycle'] != index:
            errors.append('FAILOVER_CYCLE_ORDER')
    fault = 7 + 3 * index
    for key, wanted in {'missing_seq': fault, 'missing_counter': fault, 'backup_seq': fault + 1,
                        'backup_counter': fault + 1, 'late': 0}.items():
        if type(recovered.get(key)) is not int or recovered[key] != wanted:
            errors.append('FAILOVER_RECOVERY_COUNTER_OR_LATE:' + key)
    if (index == 0 and target != 'R1') or recovered.get('from') != target or recovered.get('to') != backup:
        errors.append('FAILOVER_WRONG_CURRENT_OR_BACKUP')
    if (request.get('path_id') != failed_path or recovered.get('from_path') != failed_path
            or recovered.get('to_path') != backup_path or restored.get('current', {}).get('path') != failed_path):
        errors.append('FAILOVER_PATH_CONTEXT')
    if (type(dropped.get('request_id')) is not int or dropped['request_id'] != 2 * index + 1
            or type(dropped.get('counter')) is not int or dropped['counter'] != fault
            or dropped.get('private_source') != [SIDES[target]['client'], 47777]
            or type(dropped.get('wire_len')) is not int or not 44 <= dropped['wire_len'] <= 1200
            or not MATRIX.pair_hex(dropped.get('sha256'), 64)):
        errors.append('FAILOVER_NOT_ACTUAL_NAT_DATA_DROP')
    duration, parent = recovered.get('failover_us'), record.get('parent_confirmed_to_echo_us')
    if (type(duration) is not int or not 150_000 <= duration < 5_000_000
            or type(parent) is not int or parent + 1000 < duration):
        errors.append('FAILOVER_TIMING')
    if type(restored.get('cooldown_ms')) is not int or restored['cooldown_ms'] < 200:
        errors.append('FAILOVER_REAL_COOLDOWN')
    if (type(recovered.get('detect_us')) is not int or recovered['detect_us'] < 150_000
            or type(duration) is not int or duration < recovered['detect_us']
            or type(recovered.get('backup_rtt_us')) is not int or recovered['backup_rtt_us'] <= 0
            or type(restored.get('restore_counter')) is not int or restored['restore_counter'] != fault + 2
            or type(restored.get('restore_rtt_us')) is not int or restored['restore_rtt_us'] <= 0):
        errors.append('FAILOVER_DETECTION_OR_RESTORATION_MEASUREMENT')
    if 'result' in actors['A']:
        frames = actors['A']['result'].get('sent_frames', [])
        if len(frames) <= fault + 2:
            errors.append('FAILOVER_SOURCE_FRAMES_MISSING')
        else:
            frame = frames[fault]
            if (frame.get('route') != ('P1' if target == 'R1' else 'P2')
                    or any(frame.get(k) != dropped.get(k) for k in ('counter', 'wire_len', 'sha256'))
                    or frames[fault + 1].get('route') != ('P1' if backup == 'R1' else 'P2')
                    or frames[fault + 2].get('route') != frame.get('route')):
                errors.append('FAILOVER_NAT_DROP_OR_ROUTE_NOT_SOURCE_WIRE')
    return errors


def nat_event_problems(cycles, traces):
    errors = []
    for role in ROLES:
        trace = traces[role]
        if trace.get('complete') is not True or trace.get('errors'):
            errors.append(role + ':FAILOVER_NAT_TRACE_INVALID')
        events = trace.get('events', [])
        expected = []
        for index, record in enumerate(cycles):
            if record['request']['relay'] == role:
                expected += [('drop_state', 2 * index + 1), ('dropped', 2 * index + 1),
                             ('drop_state', 2 * index + 2)]
        if [(e.get('event'), e.get('request_id')) for e in events] != expected:
            errors.append(role + ':FAILOVER_NAT_EXTRA_OR_MISSING_EVENTS')
        dropped_count = 0
        for entry in events:
            if entry.get('event') == 'dropped':
                dropped_count += 1
            if type(entry.get('dropped_data')) is not int or entry['dropped_data'] != dropped_count:
                errors.append(role + ':FAILOVER_NAT_DROP_COUNT')
    return errors


def endpoint_problems(actors):
    errors = []
    sequences = [0, *range(3, 7), *(n for c in range(CYCLES) for n in (8 + 3 * c, 9 + 3 * c))]
    for role in ('A', 'B'):
        value = actors[role]['result']
        sent = 7 + 3 * CYCLES if role == 'A' else 5 + 2 * CYCLES
        for key, wanted in {'sent': sent, 'received': len(sequences), 'payload_verified': len(sequences),
                            'lost': 2 + CYCLES if role == 'A' else 0, 'late': 0, 'duplicate': 0,
                            'session_count': 1, 'cycles_completed': CYCLES if role == 'A' else 0}.items():
            if type(value.get(key)) is not int or value[key] != wanted:
                errors.append(role + ':FAILOVER_ENDPOINT_COUNT:' + key)
        if (value.get('mode') != 'HOP_AUTH' or value.get('received_sequences') != sequences
                or value.get('sent_counters') != list(range(sent)) or value.get('counter_contiguous') is not True
                or len(value.get('sent_frames', [])) != sent):
            errors.append(role + ':FAILOVER_ENDPOINT_SOURCE_OR_SEQUENCE')
        if (value.get('session_epoch') != actors[role]['session_ready']['session_epoch']
                or value.get('node_id') != actors[role]['neighbors_ready']['node_id']):
            errors.append(role + ':FAILOVER_IDENTITY_OR_SESSION_CHANGED')
        if value.get('resources', {}).get('inbox') != 0:
            errors.append(role + ':FAILOVER_PENDING_DELIVERY')
        stats = value.get('stats', {})
        for key, wanted in {'sent_data': sent, 'wire_sent_data': sent, 'delivered': len(sequences)}.items():
            if type(stats.get(key)) is not int or stats[key] != wanted:
                errors.append(role + ':FAILOVER_NODE_COUNT:' + key)
    for role in ROLES:
        if any(actors[role]['result'].get(flag) is not False for flag in (
                'controlled_public_relay_test_allowed', 'public_deployment_allowed')):
            errors.append('FAILOVER_PERMISSION_CHANGED')
    return errors


def run_protocol(fixture, holders, env, report, actors, witnesses, traces):
    fixture.live_limit = STUN_PEAK
    binary = report['binary']
    parent = report['namespaces']['parent_inode']
    for role in ROLES:
        h = holders[role]
        process = fixture.spawn(HIDDEN.ns_argv(h, [sys.executable, '-c', ACTOR_EXEC, binary['path'],
                                role, h['inode'], parent]), stdin=subprocess.PIPE)
        actors[role] = {'role': role, 'process': process}
        ready = event(actors[role], 'ready')
        if not MATRIX.pair_hex(ready.get('public_key_hex'), 64):
            raise HIDDEN.ProtocolFailure('FAILOVER_BOOTSTRAP_KEY')
    keys = {r: a['ready']['public_key_hex'] for r, a in actors.items()}
    if len(set(keys.values())) != 4:
        raise HIDDEN.ProtocolFailure('FAILOVER_IDENTITIES_NOT_DISTINCT')
    network = MATRIX.pair_network_id()
    for role, actor in actors.items():
        HIDDEN.doc(actor['process'], {'peer_public_key_hex': {r: k for r, k in keys.items() if r != role},
                                      'network_id_hex': network})
    hints = {}
    for role, actor in actors.items():
        bound = event(actor, 'bound')
        if bound.get('local_addrs') != [f'{SIDES[role]["client"]}:47777'] \
                or not MATRIX.pair_isolation_verdict(bound, holders[role]['inode'], parent)['ok']:
            raise HIDDEN.ProtocolFailure('FAILOVER_ACTUAL_BIND')
        observed = event(actor, 'observed')
        values = observed.get('observations')
        expected = {f'{h}:{p}' for h, p in HIDDEN.destinations(role, SIDES)}
        if (not isinstance(values, list) or len(values) != 4
                or {o.get('server') for o in values} != expected
                or any(o.get('socket') != 0 or o.get('local_addr') != f'{SIDES[role]["client"]}:47777'
                       or not o.get('external_addr', '').startswith(SIDES[role]['public'] + ':') for o in values)):
            raise HIDDEN.ProtocolFailure('FAILOVER_ACTUAL_STUN')
        hints[role] = next(o['external_addr'] for o in values if o['server'] == f'{SIDES[role]["servers"][0]}:3478')
    snap = MATRIX.observer_snapshot(env['observer'], expected=[a for r in ROLES for a in HIDDEN.destinations(r, SIDES)])
    env['observer'].stdin.close()
    final = MATRIX.read_result(env['observer'], 'observer', 3)
    if snap['stun'] != final.get('stun'):
        raise HIDDEN.ProtocolFailure('FAILOVER_OBSERVER_FINAL_CHANGED')
    for actor in actors.values():
        HIDDEN.doc(actor['process'], {'phase': 'hints', 'endpoints': hints})
    for actor in actors.values():
        event(actor, 'hints')
    phase(actors, 'neighbors', 'neighbors_ready')
    phase(actors, 'sessions', 'session_ready')
    if not session_barrier_ok(actors):
        raise HIDDEN.ProtocolFailure('FAILOVER_SESSION_BARRIER')
    phase(actors, 'paths', 'paths_ready')
    fixture.live_limit = PEAK
    for role in ('R1', 'R2'):
        h = holders[role]
        process = fixture.spawn(HIDDEN.ns_argv(h, [sys.executable, '-c', WITNESS_EXEC,
                                   HERE / 'failover-witness.py', role, h['inode'], parent]), stdin=subprocess.PIPE)
        witnesses[role] = process
        ready = json.loads(MATRIX.read_marker(process, role + ' witness', 5, LINE_MAX))
        if ready != {'event': 'ready', 'scenario_id': 'failover_witness', 'role': role, 'status': 'PASS'}:
            if ready.get('status') == 'BLOCKED':
                raise BASE.Blocked('FAILOVER_WITNESS_CAPABILITY')
            raise HIDDEN.ProtocolFailure('FAILOVER_WITNESS_NOT_READY')
    phase(actors, 'serve', 'serving')
    prelude = event(actors['A'], 'prelude_done')
    report['prelude'] = prelude
    report['cycles'] = []
    for index in range(CYCLES):
        request = event(actors['A'], 'fault_request')
        target = request.get('relay')
        record = {'request': request}
        report['cycles'].append(record)
        if type(request.get('cycle')) is not int or request['cycle'] != index or target not in ('R1', 'R2'):
            raise HIDDEN.ProtocolFailure('FAILOVER_REQUEST_ORDER_OR_RELAY')
        request_id = 2 * index + 1
        HIDDEN.doc(env['workers'][target], {'op': 'set_drop', 'enabled': True, 'id': request_id})
        state = traces[target].wait_event(request_id, 'drop_state')
        if state.get('enabled') is not True:
            raise HIDDEN.ProtocolFailure('FAILOVER_BLACKHOLE_NOT_ENABLED')
        fault_start = time.monotonic()
        HIDDEN.doc(actors['A']['process'], {'phase': 'faulted', 'cycle': index})
        record['recovered'] = event(actors['A'], 'recovered', 5)
        record['parent_confirmed_to_echo_us'] = round((time.monotonic() - fault_start) * 1_000_000)
        record['dropped'] = traces[target].wait_event(request_id, 'dropped')
        HIDDEN.doc(env['workers'][target], {'op': 'set_drop', 'enabled': False, 'id': request_id + 1})
        state = traces[target].wait_event(request_id + 1, 'drop_state')
        if state.get('enabled') is not False:
            raise HIDDEN.ProtocolFailure('FAILOVER_BLACKHOLE_NOT_CLEARED')
        HIDDEN.doc(actors['A']['process'], {'phase': 'restored', 'cycle': index})
        record['restored'] = event(actors['A'], 'cycle_done', 5)
        errors = cycle_problems(index, record, actors)
        if errors:
            raise HIDDEN.ProtocolFailure(';'.join(errors))
        report['cycles_completed'] = index + 1
    summary = event(actors['A'], 'summary_ready')
    if type(summary.get('cycles_completed')) is not int or summary['cycles_completed'] != CYCLES:
        raise HIDDEN.ProtocolFailure('FAILOVER_FIXED_CYCLE_COUNT')
    for process in witnesses.values():
        process.stdin.close()
    records = {}
    for role, process in witnesses.items():
        records[role] = json.loads(MATRIX.read_marker(process, role + ' witness result', 5, LINE_MAX))
        process.wait(timeout=2)
        if process.returncode != 0:
            raise HIDDEN.ProtocolFailure('FAILOVER_WITNESS_EXIT')
    report['witnesses'] = records
    phase(actors, 'finish', 'result')
    for actor in actors.values():
        actor['process'].wait(timeout=2)
        if actor['process'].returncode != 0 or actor['result'].get('status') != 'PASS':
            raise HIDDEN.ProtocolFailure('FAILOVER_ACTOR_FINAL_FAILURE')
    errors = []
    for role in ('R1', 'R2'):
        errors += sparse_witness_problems(role, records[role], actors)
    errors += endpoint_problems(actors)
    errors += nat_event_problems(report['cycles'], {r: t.snapshot() for r, t in traces.items()})
    for index, record in enumerate(report['cycles']):
        errors += cycle_problems(index, record, actors)
    samples = [r['recovered']['failover_us'] for r in report['cycles']]
    report['failover_p50_us'] = percentile(samples, 50)
    report['failover_p95_us'] = percentile(samples, 95)
    report['failover_max_us'] = max(samples)
    result = actors['A']['result']
    if result.get('cycles_target') != CYCLES or result.get('failover_max_us') != report['failover_max_us']:
        errors.append('FAILOVER_TARGET_OR_MAX_MISMATCH')
    for rank in (50, 95):
        field = f'failover_p{rank}_us'
        if type(result.get(field)) is not int or result[field] != report[field]:
            errors.append('FAILOVER_PERCENTILE_MISMATCH')
    actor_cycles = result.get('cycles')
    if not isinstance(actor_cycles, list) or len(actor_cycles) != CYCLES:
        errors.append('FAILOVER_FINAL_CYCLES')
    else:
        for index, measured in enumerate(actor_cycles):
            recovery = report['cycles'][index]['recovered']
            if (type(measured.get('cycle')) is not int or measured['cycle'] != index
                    or any(measured.get(k) != recovery[k] for k in ('from', 'to', 'failover_us', 'missing_counter', 'backup_counter'))):
                errors.append('FAILOVER_FINAL_CYCLE_DISAGREES_WITH_EVENT')
    if errors:
        raise HIDDEN.ProtocolFailure(';'.join(errors))
    report.update(status='PASS', classification=None, reason=None, mesh_protocol_tested=True)
    report['cycles_completed'] = CYCLES


def run():
    fixture = Fixture()
    holders, started, traces, actors, witnesses = {}, {}, {}, {}, {}
    report = {'scenario_id': 'failover', 'status': 'NOT_TESTED', 'classification': 'NOT_RUN',
              'reason': 'fixed 10-cycle failover has not completed', 'cycles_completed': 0, 'cycles_target': CYCLES,
              'acceptance': 'ten_cycle_functional_not_hundred_cycle_stability',
              'percentile_scope': 'descriptive_nearest_rank_p95_equals_sample_max_not_tail_guarantee',
              'mesh_protocol_tested': False, 'cleanup_complete': False, 'source_sha256': source_hashes(),
              'controlled_public_relay_test_allowed': False, 'public_deployment_allowed': False}
    initial_links = None
    try:
        checks, problems = BASE.preflight()
        extra = MATRIX.preflight_extra()
        problems = list(problems) + list(extra['problems'])
        report['preflight'] = {'fixture': checks, 'lab': extra['checks']}
        initial_links = checks.get('interfaces')
        binary = MATRIX.node_binary_check(MATRIX.node_binary_path())
        report['binary'] = binary
        if not binary['ok']:
            problems.append(binary['reason'])
        if problems:
            raise BASE.Blocked('; '.join(problems))
        parent = BASE.netns_inode('self')
        for role in HOLDERS:
            started[role] = (time.monotonic(), HOLDER_LIFE)
            holders[role] = BASE.start_netns(fixture, parent, lifetime=HOLDER_LIFE)
        inodes = {r: h['inode'] for r, h in holders.items()}
        if parent in inodes.values() or len(set(inodes.values())) != 9:
            raise BASE.Blocked('FAILOVER_NAMESPACE_IDENTITY')
        report['namespaces'] = {'parent_inode': parent, 'child_inodes': inodes}
        report['setup'] = HIDDEN.configure(holders, SIDES)
        env = start_environment(fixture, holders, started, traces)
        report['env'] = HIDDEN.environment_verdict(PROFILE, env, SIDES)
        if not report['env']['ok']:
            report.update(status='FAIL', classification='INVALID_LAB', reason='; '.join(report['env']['problems']))
        else:
            report['remaining_secs'] = {r: limit - (time.monotonic() - since) for r, (since, limit) in started.items()}
            if any(value < REMAINING for value in report['remaining_secs'].values()):
                raise BASE.Failure('FAILOVER_ENV_LIFETIME_INSUFFICIENT')
            run_protocol(fixture, holders, env, report, actors, witnesses, traces)
    except HIDDEN.ProtocolFailure as exc:
        report.update(status='FAIL', classification='MESH_FAILOVER_FAILED', reason=str(exc))
    except BASE.Blocked as exc:
        report.update(status='BLOCKED', classification='INSUFFICIENT_PRIVILEGE', reason=str(exc))
    except KeyboardInterrupt:
        report.update(status='NOT_TESTED', classification='INTERRUPTED', reason='operator interrupted')
    except (BASE.Failure, OSError, ValueError, RuntimeError, KeyError, TypeError, subprocess.SubprocessError) as exc:
        report.update(status='FAIL', classification=('MESH_FAILOVER_FAILED' if (report.get('env') or {}).get('ok')
                                                    else 'INVALID_LAB'), reason=str(exc))
    finally:
        if report['status'] != 'PASS':
            for actor in actors.values():
                if 'result' not in actor and actor['process'].poll() is None:
                    try:
                        HIDDEN.doc(actor['process'], {'phase': 'finish'})
                    except (BrokenPipeError, OSError):
                        pass
            for actor in actors.values():
                if 'result' in actor:
                    continue
                try:
                    for _ in range(4):
                        value = json.loads(MATRIX.read_marker(actor['process'], 'shutdown result', 1, LINE_MAX))
                        if not isinstance(value, dict) or value.get('scenario_id') != 'nat_failover' or value.get('role') != actor['role']:
                            break
                        if value.get('event') == 'result':
                            actor['result'] = value
                            break
                        actor.setdefault('shutdown_events', []).append(value)
                except (BASE.Failure, ValueError, OSError):
                    pass
        reader_states = []

        def collect_traces():
            reader_states.extend(reader.stop() for reader in traces.values())

        clean = BASE.cleanup(fixture.inner, None, after_reap=collect_traces)
        if clean.get('interrupted_during_cleanup'):
            report['operator_interrupted'] = True
            original_reason = report.get('reason') or ''
            report['reason'] = (original_reason + '; ' if original_reason else '') + 'operator interrupted during cleanup'
            if report['status'] != 'FAIL':
                report.update(status='NOT_TESTED', classification='INTERRUPTED')
        links = BASE.netns_interfaces()
        complete = bool(clean['reaped'] and clean['error'] is None and all(reader_states)
                        and (BASE.interfaces_isolated(links) or (not fixture.processes and links == initial_links)))
        report['cleanup'] = {'registered': len(fixture.processes), 'peak_concurrent': fixture.peak,
                             'still_running': sum(p.poll() is None for p in fixture.processes),
                             'complete': complete, 'parent_links': links}
        report['cleanup_complete'] = complete
        report['actors'] = {r: {k: v for k, v in a.items() if k not in ('process', 'ready')} for r, a in actors.items()}
        report['mesh_protocol_tested'] = bool((report.get('env') or {}).get('ok') and any(
            'neighbors_ready' in a or (a.get('result') or {}).get('mesh_protocol_tested') is True
            for a in actors.values()))
        report['nat_trace'] = {r: t.snapshot() for r, t in traces.items()}
        for process in fixture.processes:
            MATRIX.take_buffer(process)
        if not complete:
            report.update(status='FAIL', classification='CLEANUP_FAILED',
                          reason=(report.get('reason') or '') + '; cleanup incomplete')
    return report


def witness_checks():
    frames_a = [{'counter': n, 'route': 'PS', 'ttl': 3 - n, 'wire_len': 172,
                 'sha256': 'a' * 64} for n in range(3)]
    frames_b = [{'counter': 0, 'route': 'PS', 'ttl': 8, 'wire_len': 172, 'sha256': 'b' * 64}]
    actors = {'A': {'result': {'sent_frames': frames_a}}, 'B': {'result': {'sent_frames': frames_b}}}
    shape = {'R1': [('A_to_B', 0, 3, 'a'), ('A_to_B', 1, 2, 'a'),
                    ('A_to_B', 2, 1, 'a'), ('B_to_A', 0, 7, 'b')],
             'R2': [('A_to_B', 0, 2, 'a'), ('A_to_B', 1, 1, 'a'), ('B_to_A', 0, 8, 'b')]}
    expected_forwarded = {'R1': 3, 'R2': 2}
    for role, records in shape.items():
        value = []
        for direction, counter, ttl, digest in records:
            value.append({'direction': direction, 'counter': counter, 'phase': 'ingress',
                          'ttl': ttl, 'label': 7, 'wire_len': 172, 'sha256': digest * 64})
            if ttl > 1:
                value.append({'direction': direction, 'counter': counter, 'phase': 'egress',
                              'ttl': ttl - 1, 'label': 9, 'wire_len': 172, 'sha256': digest * 64})
        witness = {'event': 'result', 'scenario_id': 'failover_witness',
                   'scope': 'private_relay_before_NAT_not_post_NAT_delivery',
                   'status': 'PASS', 'role': role, 'records': value, 'raw_bytes_logged': False,
                   'controlled_public_relay_test_allowed': False, 'public_deployment_allowed': False}
        count = expected_forwarded[role]
        actors[role] = {'result': {'session_count': 0,
            'stats': {'forwarded': count, 'wire_sent_data': count, 'sent_data': 0, 'delivered': 0,
                      'drop_reasons': {'TTL_EXPIRED': 1}},
            'resources': {'sessions': 0, 'inbox': 0}}}
        assert not sparse_witness_problems(role, witness, actors)
        for field in ('event', 'scenario_id', 'scope'):
            assert sparse_witness_problems(role, dict(witness, **{field: None}), actors)
            assert sparse_witness_problems(role, dict(witness, **{field: 'wrong'}), actors)
        changed = [dict(r) for r in value]
        changed[1]['sha256'] = '0' * 64
        assert sparse_witness_problems(role, dict(witness, records=changed), actors)
        assert sparse_witness_problems(role, dict(witness, records=value[:-1]), actors)
        actors[role]['result']['stats']['drop_reasons']['TTL_EXPIRED'] = 0
        assert 'RELAY_TTL_DROP_NOT_ACCOUNTED' in sparse_witness_problems(role, witness, actors)
        actors[role]['result']['stats']['drop_reasons']['TTL_EXPIRED'] = 1


def controller_checks():
    import copy
    assert percentile([], 50) is None
    assert percentile([17], 95) == 17
    assert percentile(list(range(100, 0, -1)), 50) == 50
    assert percentile(list(range(100, 0, -1)), 95) == 95
    actors = {r: {'session_ready': {'session_epoch': 'e' * 32 if r in ('A', 'B') else None,
                                    'session_count': int(r in ('A', 'B'))}} for r in ROLES}
    assert session_barrier_ok(actors)
    actors['B']['session_ready']['session_epoch'] = 'f' * 32
    assert not session_barrier_ok(actors)
    actors['B']['session_ready']['session_epoch'] = 'e' * 32
    actors['R1']['session_ready']['session_count'] = False
    assert not session_barrier_ok(actors)
    actors['R1']['session_ready']['session_count'] = 0
    actors['A']['paths_ready'] = {'paths': {'P1': {'path': '1' * 32}, 'P2': {'path': '2' * 32}}}
    frame = {'counter': 7, 'route': 'P1', 'ttl': 8, 'wire_len': 85, 'sha256': 'a' * 64}
    actors['A']['result'] = {'sent_frames': [{}] * 7 + [frame, dict(frame, counter=8, route='P2'), dict(frame, counter=9)]}
    entry = {'request': {'cycle': 0, 'relay': 'R1', 'path_id': '1' * 32},
             'recovered': {'cycle': 0, 'from': 'R1', 'to': 'R2', 'from_path': '1' * 32, 'to_path': '2' * 32,
                           'missing_seq': 7, 'missing_counter': 7, 'backup_seq': 8, 'backup_counter': 8,
                           'late': 0, 'failover_us': 155000, 'detect_us': 150001, 'backup_rtt_us': 4999},
             'restored': {'cycle': 0, 'current': {'path': '1' * 32}, 'cooldown_ms': 201,
                          'restore_counter': 9, 'restore_rtt_us': 4000},
             'dropped': {'request_id': 1, 'counter': 7, 'wire_len': 85, 'sha256': 'a' * 64,
                         'private_source': ['10.79.0.2', 47777]}, 'parent_confirmed_to_echo_us': 156000}
    assert not cycle_problems(0, entry, actors)
    for section, key, wrong in [('request', 'cycle', False), ('request', 'relay', 'R2'),
                                ('recovered', 'missing_counter', 8), ('recovered', 'failover_us', 149999),
                                ('restored', 'cooldown_ms', 199), ('recovered', 'detect_us', 149999),
                                ('restored', 'restore_counter', 8), ('restored', 'restore_rtt_us', 0), ('dropped', 'sha256', 'b' * 64),
                                ('dropped', 'private_source', ['10.80.0.2', 47777])]:
        bad = copy.deepcopy(entry)
        bad[section][key] = wrong
        assert cycle_problems(0, bad, actors), (section, key)
    assert cycle_problems(1, entry, actors)
    traces = {r: {'complete': True, 'errors': [], 'events': []} for r in ROLES}
    traces['R1']['events'] = [{'event': 'drop_state', 'request_id': 1, 'dropped_data': 0},
                              {'event': 'dropped', 'request_id': 1, 'dropped_data': 1},
                              {'event': 'drop_state', 'request_id': 2, 'dropped_data': 1}]
    assert not nat_event_problems([entry], traces)
    traces['R1']['events'].append(dict(traces['R1']['events'][1]))
    assert nat_event_problems([entry], traces)


def self_test():
    controller_checks()
    witness_checks()
    commands = HIDDEN.setup_commands(dict(zip(HOLDERS, range(1, 10), strict=True)), SIDES)
    assert sum('veth' in argv for _, argv in commands) == 8
    assert not any('default' in argv or owner not in HOLDERS for owner, argv in commands)
    assert REGISTRATIONS == 9 + 4 + 1 + 4 + 4 + 2 and PEAK == 9 + 4 + 4 + 2
    for role in ROLES:
        assert HIDDEN.nat_config(role, PROFILE, SIDES)['public'] == SIDES[role]['public']
        assert HIDDEN.role_profile(role, PROFILE) == (PROFILE if role in ('A', 'B') else 'EIM-EIF-sequential')
    assert len(HIDDEN.observer_config(SIDES)['binds']) == 16
    import contextlib
    import io
    from types import SimpleNamespace
    from unittest.mock import Mock, patch
    with (patch.object(BASE, 'preflight', return_value=({'interfaces': ['lo']}, [])),
          patch.object(BASE, 'netns_interfaces', return_value=['lo']),
          patch.object(BASE, 'cleanup', return_value={'reaped': True, 'error': None}),
          patch.object(BASE.Fixture, 'spawn', side_effect=AssertionError('preflight must not spawn')),
          patch.object(MATRIX, 'node_binary_check', return_value={'ok': True}),
          patch.object(MATRIX.os.path, 'exists', return_value=False)):
        unavailable = run()
    assert unavailable['status'] == 'BLOCKED' and unavailable['cleanup']['registered'] == 0
    assert unavailable['cleanup_complete'] and unavailable['mesh_protocol_tested'] is False
    assert unavailable['preflight']['lab']['tun_device'] is False
    assert '/dev/net/tun is missing' in unavailable['reason']
    hashes = source_hashes()
    for name in ('relay-witness.py', 'owned_runtime.py'):
        assert hashes['scripts/harness/' + name] == hashlib.sha256((HERE / name).read_bytes()).hexdigest()
    usernat = HIDDEN.load(HERE / 'usernat.py', 'failover_nat_pure')
    nat = object.__new__(usernat.Nat)
    nat.a = SimpleNamespace(public='192.168.170.4', mapping='EIM', filtering='EIF', block_udp=True)
    nat.key2ep = {('10.79.0.2', 47777): 49152}
    wire = Mock()
    nat.socks = {49152: wire}
    nat.rec = {49152: {'client': None, 'lc': 47777, 'ips': set(), 'peers': set()}}
    packet = usernat.build('10.79.0.2', 47777, '192.168.170.3', 50000, b'known fixture UDP')
    with contextlib.redirect_stdout(io.StringIO()):
        nat.outbound(packet)
    assert not wire.sendto.called
    nat.a.block_udp = False
    nat.outbound(packet)
    wire.sendto.assert_called_once_with(b'known fixture UDP', ('192.168.170.3', 50000))
    return {'status': 'PASS', 'mode': 'self-test', 'mesh_protocol_tested': False,
            'controlled_public_relay_test_allowed': False, 'public_deployment_allowed': False}


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--self-test', action='store_true')
    mode.add_argument('--smoke', action='store_true')
    args = parser.parse_args(argv)
    value = self_test() if args.self_test else run()
    print(json.dumps(value, indent=2, sort_keys=True))
    return {'PASS': 0, 'FAIL': 1, 'BLOCKED': 2, 'NOT_TESTED': 3}[value['status']]


def interrupted(*_args):
    raise KeyboardInterrupt


if __name__ == '__main__':
    signal.signal(signal.SIGTERM, interrupted)
    sys.exit(main(sys.argv[1:]))
