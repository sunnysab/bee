#!/usr/bin/env python3
"""Owned three-NAT fixture. No public bind, default route or host mutation.

The R Node lives behind NR, with only its private UDP socket. A/B's destination-
dependent mappings provide a real direct negative control before authenticated
relay fallback. Every cell first proves all three NAT profiles independently.
"""
import argparse
import hashlib
import importlib.util
import ipaddress
import json
import os
import select
import signal
import struct
import subprocess
import sys
import threading
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent


def load(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError('FIXTURE_MODULE_UNAVAILABLE')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


MATRIX = load(HERE / 'mesh-nat-fixture.py', 'hidden_nat_matrix')
FIXTURE = MATRIX.FIXTURE  # Preserve exception identity, not just source equality.
ROLES = ('A', 'B', 'R')
HOLDERS = ('A', 'NA', 'B', 'NB', 'R', 'NR', 'WAN')
RELAY_PROFILE = 'EIM-EIF-sequential'
DEFAULT_PROFILE = 'ADM-ADF-sequential'
REGISTRATIONS = 18
ENV_PEAK = 12
ACTOR_PEAK = 14
HOLDER_LIFE = 60
WORKER_LIFE = 55
ACTOR_LIFE = 32
REMAINING = 37
LINE_MAX = 64 << 10
PORT = 47777
WAN = '192.168.170.0/24'
BRIDGE = 'm3wan0'
SIDES = {
    'A': {'nat': 'NA', 'client': '10.77.0.2', 'lan': '10.77.0.1',
          'public': '192.168.170.2', 'servers': ('192.168.170.10', '192.168.170.11'),
          'client_if': 'ca0', 'lan_if': 'na0', 'public_if': 'pa0', 'wan_if': 'wa0'},
    'B': {'nat': 'NB', 'client': '10.78.0.2', 'lan': '10.78.0.1',
          'public': '192.168.170.3', 'servers': ('192.168.170.12', '192.168.170.13'),
          'client_if': 'cb0', 'lan_if': 'nb0', 'public_if': 'pb0', 'wan_if': 'wb0'},
    'R': {'nat': 'NR', 'client': '10.79.0.2', 'lan': '10.79.0.1',
          'public': '192.168.170.4', 'servers': ('192.168.170.14', '192.168.170.15'),
          'client_if': 'cr0', 'lan_if': 'nr0', 'public_if': 'pr0', 'wan_if': 'wr0'},
}
worker_client = MATRIX.worker_client
worker_observer = MATRIX.worker_observer
WORKER_SOURCE = MATRIX.WORKER_SOURCE
SOURCE_NAMES = ('mesh-hidden-fixture.py', 'mesh-fixture.py', 'owned_runtime.py', 'mesh-nat-fixture.py',
                'mesh-relay-fixture.py', 'usernat.py', 'axis-selfcheck.py',
                'stun-server.py', 'hidden-witness.py')



class Trace(MATRIX.TraceReader):
    """Keep at most eight bounded public mapping events beside the existing trace counters."""
    def __init__(self, stream):
        super().__init__(stream)
        self.events = []
        self.changed = threading.Condition(self._lock)

    def account(self, line):
        super().account(line)
        if not line.startswith('NAT_EVENT '):
            return
        try:
            value = json.loads(line[len('NAT_EVENT '):])
            if not isinstance(value, dict) or value.get('event') not in (
                    'armed', 'remapped', 'replayed', 'retired_drop'):
                raise ValueError('NAT_EVENT_INVALID')
        except ValueError:
            with self._lock:
                self._note('NAT_EVENT_INVALID')
            return
        with self.changed:
            if len(self.events) >= 8:
                self._note('NAT_EVENT_LIMIT')
            else:
                self.events.append(value)
            self.changed.notify_all()

    def wait_event(self, name, timeout=3):
        with self.changed:
            found = self.changed.wait_for(lambda: any(e['event'] == name for e in self.events), timeout)
            if not found:
                raise FIXTURE.Failure('NAT_EVENT_TIMEOUT:' + name)
            return next(dict(e) for e in self.events if e['event'] == name)

    def snapshot(self):
        result = super().snapshot()
        with self._lock:
            result['events'] = [dict(e) for e in self.events]
        return result


def udp_fields(packet):
    """Only a whole unfragmented kernel IPv4/UDP datagram can arm the private remap."""
    if len(packet) < 28 or packet[0] >> 4 != 4 or packet[9] != 17:
        return None
    ihl = (packet[0] & 15) * 4
    total = int.from_bytes(packet[2:4])
    if ihl < 20 or ihl + 8 > total or total != len(packet) or int.from_bytes(packet[6:8]) & 0x3fff:
        return None
    sport, dport, length = struct.unpack('>HHH', packet[ihl:ihl + 6])
    if length < 8 or ihl + length != total:
        return None
    return (str(ipaddress.IPv4Address(packet[12:16])), str(ipaddress.IPv4Address(packet[16:20])),
            sport, dport, packet[ihl + 8:])


def worker_nat(cfg):
    if cfg['public'] != SIDES['R']['public']:
        return MATRIX.worker_nat(cfg)
    # Only the trusted pipe can arm one remap; there is no network control listener.
    if (cfg['mapping'], cfg['filtering'], cfg['allocator']) != ('EIM', 'EIF', 'sequential'):
        raise ValueError('NR_PROFILE_NOT_FROZEN')
    module = load(Path(cfg['usernat']), 'hidden_usernat')
    args = argparse.Namespace(tun=cfg['tun'], public=cfg['public'], clients=cfg['clients'],
                              block_udp=False, mapping=cfg['mapping'], filtering=cfg['filtering'],
                              alloc=cfg['allocator'])
    nat = module.Nat(args)
    retired = None
    saved = None
    armed = False
    replayed = False
    control = b''

    def note(**value):
        print('NAT_EVENT ' + json.dumps(value, separators=(',', ':')), flush=True)

    print('ready', flush=True)
    try:
        while True:
            sockets = list(nat.socks.values())
            if retired is not None:
                sockets.append(retired[1])
            readable, _, _ = select.select([nat.tun, sys.stdin.buffer, *sockets], [], [], 1)
            for item in readable:
                if item is sys.stdin.buffer:
                    data = os.read(sys.stdin.fileno(), 512)
                    if not data:
                        return
                    control += data
                    if len(control) > 512:
                        raise ValueError('NR_CONTROL_LIMIT')
                    while b'\n' in control:
                        line, control = control.split(b'\n', 1)
                        command = json.loads(line)
                        if not isinstance(command, dict) or set(command) != {'op'}:
                            raise ValueError('NR_CONTROL_SCHEMA')
                        if command['op'] == 'arm_rebind' and not armed and retired is None:
                            armed = True
                            note(event='armed')
                        elif command['op'] == 'replay_retired' and saved is not None and not replayed:
                            payload, destination = saved
                            sent = retired[1].sendto(payload, destination)
                            if sent != len(payload):
                                raise ValueError('NR_REPLAY_PARTIAL_SEND')
                            replayed = True
                            note(event='replayed', source_port=retired[0], destination=destination,
                                 counter=int.from_bytes(payload[4:12]), bytes=sent,
                                 sha256=hashlib.sha256(payload[4:-16]).hexdigest())
                        else:
                            raise ValueError('NR_CONTROL_ORDER')
                elif item == nat.tun:
                    packet = os.read(nat.tun, 65535)
                    fields = udp_fields(packet) if armed else None
                    if fields is not None:
                        src, dst, sport, dport, payload = fields
                        if (src == SIDES['R']['client'] and sport == PORT and dst == SIDES['A']['public']
                                and len(payload) >= 44 and payload[0] == 0x11):
                            if int.from_bytes(payload[4:12]) != 8:
                                raise ValueError('NR_TRIGGER_COUNTER_MISMATCH')
                            key = nat.key(src, sport, dst, dport)
                            old = nat.key2ep.pop(key)
                            old_socket = nat.socks.pop(old)
                            nat.byfd.pop(old_socket.fileno())
                            nat.rec.pop(old)
                            retired = (old, old_socket)
                            new = nat.alloc(sport)
                            nat.key2ep[key] = new
                            if new == old:
                                raise ValueError('NR_MAPPING_DID_NOT_CHANGE')
                            saved = (payload, (dst, dport))
                            armed = False
                            print(f'NAT EIM/EIF map lc={sport} -> {cfg["public"]}:{new} for {dst}:{dport}', flush=True)
                            note(event='remapped', old_port=old, new_port=new,
                                 private_socket=f'{src}:{sport}', counter=8,
                                 sha256=hashlib.sha256(payload[4:-16]).hexdigest())
                    nat.outbound(packet)
                else:
                    payload, source = item.recvfrom(65535)
                    if retired is not None and item is retired[1]:
                        print(f'NAT EIM/EIF DROP inbound retired {source} -> ep {retired[0]}', flush=True)
                        note(event='retired_drop', source_port=source[1], bytes=len(payload))
                    else:
                        nat.inbound(nat.byfd[item.fileno()], payload, source)
    finally:
        for sock in list(nat.socks.values()) + ([retired[1]] if retired else []):
            sock.close()
        os.close(nat.tun)


def source_hashes():
    paths = {name: HERE / name for name in SOURCE_NAMES}
    paths.update({name: ROOT / name for name in (
        'crates/bee-node/examples/network-fixture/main.rs',
        'crates/bee-node/examples/network-fixture/hidden.rs',
        'crates/bee-node/src/lib.rs', 'crates/bee-path/src/lib.rs')})
    return {name: hashlib.sha256(path.read_bytes()).hexdigest() if path.is_file() else None
            for name, path in paths.items()}


def role_profile(role, profile):
    if profile not in MATRIX.CELLS:
        raise ValueError('INVALID_PROFILE')
    return profile if role in ('A', 'B') else RELAY_PROFILE


def destinations(role, sides=None):
    sides = SIDES if sides is None else sides
    return [(host, port) for host in sides[role]['servers'] for port in (3478, 3479)]


def sources(role, sides=None):
    sides = SIDES if sides is None else sides
    a, b = sides[role]['servers']
    return [('same_tuple', (a, 3478)), ('same_ip_other_port', (a, 3479)),
            ('other_ip', (b, 3478))]


class Fixture:
    """Count registered holders/workers; short setup helpers have separate command deadlines."""
    def __init__(self):
        self.inner = FIXTURE.Fixture()
        self.peak = 0
        self.live_limit = ENV_PEAK

    @property
    def processes(self):
        return self.inner.processes

    def spawn(self, argv, **kwargs):
        if len(self.processes) >= REGISTRATIONS:
            raise FIXTURE.Failure('HIDDEN_REGISTRATION_LIMIT')
        if sum(p.poll() is None for p in self.processes) >= min(self.live_limit, ACTOR_PEAK):
            raise FIXTURE.Failure('HIDDEN_CONCURRENT_LIMIT')
        process = self.inner.spawn(argv, **kwargs)
        self.peak = max(self.peak, sum(p.poll() is None for p in self.processes))
        return process


def ns_argv(holder, argv):
    return ['nsenter', '-t', str(holder['pid']), '-n', *map(str, argv)]


def inside(holder, argv):
    if holder['process'].poll() is not None or FIXTURE.netns_inode(holder['pid']) != holder['inode']:
        raise FIXTURE.Blocked('OWNED_NAMESPACE_LOST')
    result = FIXTURE.ns(holder['pid'], list(map(str, argv)))
    if result is None or result.returncode != 0:
        detail = (result.stderr or '')[-160:] if result else 'no result'
        raise FIXTURE.Failure(f'OWNED_SETUP_FAILED: {detail}')
    return result


def setup_commands(pids, sides=None):
    sides = SIDES if sides is None else sides
    commands = [('WAN', ['ip', 'link', 'add', BRIDGE, 'type', 'bridge'])]
    for role, cfg in sides.items():
        nat = cfg['nat']
        commands += [
            (nat, ['ip', 'link', 'add', cfg['lan_if'], 'type', 'veth',
                   'peer', 'name', cfg['client_if']]),
            (nat, ['ip', 'link', 'set', cfg['client_if'], 'netns', str(pids[role])]),
            (nat, ['ip', 'link', 'add', cfg['public_if'], 'type', 'veth',
                   'peer', 'name', cfg['wan_if']]),
            (nat, ['ip', 'link', 'set', cfg['wan_if'], 'netns', str(pids['WAN'])]),
            (nat, ['ip', 'addr', 'add', cfg['lan'] + '/30', 'dev', cfg['lan_if']]),
            (nat, ['ip', 'addr', 'add', cfg['public'] + '/24', 'dev', cfg['public_if']]),
            (role, ['ip', 'addr', 'add', cfg['client'] + '/30', 'dev', cfg['client_if']]),
            ('WAN', ['ip', 'link', 'set', cfg['wan_if'], 'master', BRIDGE]),
            (nat, ['ip', 'rule', 'add', 'iif', cfg['lan_if'], 'ipproto', 'udp',
                   'lookup', '100', 'pref', '100']),
        ]
        for owner, names in ((nat, (cfg['lan_if'], cfg['public_if'])),
                             (role, (cfg['client_if'],)), ('WAN', (cfg['wan_if'],))):
            commands += [(owner, ['ip', 'link', 'set', name, 'up']) for name in names]
        commands.append((role, ['ip', 'route', 'add', WAN, 'via', cfg['lan']]))
        for host in cfg['servers']:
            commands.append(('WAN', ['ip', 'addr', 'add', host + '/24', 'dev', BRIDGE]))
    commands += [('WAN', ['ip', 'link', 'set', BRIDGE, 'up'])]
    commands += [(role, ['ip', 'link', 'set', 'lo', 'up']) for role in pids]
    return commands


def set_forwarding(holder, enabled, interfaces=()):
    paths = [('/proc/sys/net/ipv4/ip_forward', '1' if enabled else '0')]
    if enabled:
        paths += [(f'/proc/sys/net/ipv4/conf/{name}/rp_filter', '0')
                  for name in ('all', 'default', *interfaces)]
    code = ('import json\nitems = ' + repr(paths) + '\nresult = {}\n'
            'for path, value in items:\n'
            ' with open(path, "w") as handle: handle.write(value)\n'
            ' with open(path) as handle: result[path] = handle.read().strip()\n'
            'print(json.dumps(result))\n')
    values = json.loads(inside(holder, [sys.executable, '-c', code]).stdout)
    if any(values.get(path) != value for path, value in paths):
        raise FIXTURE.Failure('OWNED_KERNEL_SETTINGS_NOT_CONFIRMED')
    return values


def configure(holders, sides=None):
    sides = SIDES if sides is None else sides
    roles = tuple(sides)
    for role, argv in setup_commands({r: h['pid'] for r, h in holders.items()}, sides):
        inside(holders[role], argv)
    kernel = {}
    for role, cfg in sides.items():
        kernel[cfg['nat']] = set_forwarding(holders[cfg['nat']], True,
                                           (cfg['lan_if'], cfg['public_if']))
        kernel[role] = set_forwarding(holders[role], False)
    kernel['WAN'] = set_forwarding(holders['WAN'], False)
    links = {}
    for role, holder in holders.items():
        found = FIXTURE.inspect(holder['pid'])
        if found['default_routes']:
            raise FIXTURE.Failure('UNEXPECTED_DEFAULT_ROUTE')
        expected = ['lo', BRIDGE, *(s['wan_if'] for s in sides.values())] if role == 'WAN' else (
            ['lo', sides[role]['client_if']] if role in roles else
            ['lo', *(next(s for s in sides.values() if s['nat'] == role)[key]
                      for key in ('lan_if', 'public_if'))])
        if found['links'] != sorted(expected):
            raise FIXTURE.Failure('UNEXPECTED_CHILD_INTERFACES')
        links[role] = found['links']
    return {'kernel': kernel, 'child_links': links, 'default_routes': False,
            'r_public_bind': False, 'r_kernel_forwarding': False}


def nat_config(role, profile, sides=None):
    sides = SIDES if sides is None else sides
    mapping, filtering, allocator = role_profile(role, profile).split('-')
    cfg = sides[role]
    return {'driver': str(Path(__file__)), 'alarm': WORKER_LIFE, 'role': 'worker_nat',
            'usernat': str(HERE / 'usernat.py'), 'tun': 'nat0', 'public': cfg['public'],
            'clients': cfg['client'] + '/30', 'mapping': mapping, 'filtering': filtering,
            'allocator': allocator}


def observer_config(sides=None):
    sides = SIDES if sides is None else sides
    roles = tuple(sides)
    return {'driver': str(Path(__file__)), 'alarm': WORKER_LIFE, 'role': 'worker_observer',
            'stun': str(HERE / 'stun-server.py'),
            'binds': [list(addr) for role in roles for addr in destinations(role, sides)],
            'filter_sources': [[label, list(addr)] for label, addr in sources('A', sides)],
            'filter_sources_by_side': {r: [[label, list(a)] for label, a in sources(r, sides)] for r in roles},
            'side_by_host': {host: r for r in roles for host in sides[r]['servers']}}


def client_config(role, profile, sides=None):
    sides = SIDES if sides is None else sides
    cfg = nat_config(role, profile, sides)
    cfg.update(role='worker_client', alarm=MATRIX.WORKER_ALARM,
               client_ip=sides[role]['client'], dests=[list(a) for a in destinations(role, sides)],
               filter_sources=[[label, list(a)] for label, a in sources(role, sides)],
               observer_a=sides[role]['servers'][0], observer_b=sides[role]['servers'][1],
               stun_port=3478, allocation_samples=MATRIX.ALLOCATION_SAMPLES,
               budget=MATRIX.CLIENT_BUDGET, axis=str(HERE / 'axis-selfcheck.py'))
    return cfg


def start_environment(fixture, holders, profile, started, traces):
    workers = {}
    for role, cfg in SIDES.items():
        holder = holders[cfg['nat']]
        started[cfg['nat']] = (time.monotonic(), WORKER_LIFE)
        workers[role] = fixture.spawn(ns_argv(holder, [sys.executable, '-c', WORKER_SOURCE,
                                                      json.dumps(nat_config(role, profile))]),
                                     stdin=subprocess.PIPE if role == 'R' else subprocess.DEVNULL)
        MATRIX.wait_ready(workers[role], f'NAT {role}', timeout=6)
        inside(holder, ['ip', 'link', 'set', 'nat0', 'up'])
        inside(holder, ['ip', 'route', 'add', WAN, 'dev', 'nat0', 'table', '100'])
        set_forwarding(holder, True, (cfg['lan_if'], cfg['public_if'], 'nat0'))
        traces[role] = Trace(workers[role].stdout).start()
    started['observer'] = (time.monotonic(), WORKER_LIFE)
    observer = fixture.spawn(ns_argv(holders['WAN'], [sys.executable, '-c', WORKER_SOURCE,
                                                     json.dumps(observer_config())]), stdin=subprocess.PIPE)
    MATRIX.wait_ready(observer, 'observer', timeout=6)
    clients, settled = {}, {}
    for role in ROLES:
        client = fixture.spawn(ns_argv(holders[role], [sys.executable, '-c', WORKER_SOURCE,
                                                     json.dumps(client_config(role, profile))]))
        clients[role] = MATRIX.read_result(client, 'ENV ' + role, MATRIX.RESULT_TIMEOUT)
        settled[role] = MATRIX.trace_settle(traces[role])
    expected = [a for role in ROLES for a in destinations(role)]
    snapshot = MATRIX.observer_snapshot(observer, expected=expected)
    return {'workers': workers, 'observer': observer, 'clients': clients,
            'settled': settled, 'snapshot': snapshot}


def environment_verdict(profile, env, sides=None):
    sides = SIDES if sides is None else sides
    roles = tuple(sides)
    errors, role_results = [], {}
    snapshot = env['snapshot']
    if snapshot.get('complete') is not True:
        errors += ['OBSERVER_SNAPSHOT_INCOMPLETE']
    per_side = (snapshot.get('filtering') or {}).get('sent_by_side') or {}
    for role in roles:
        mapping, filtering, allocator = role_profile(role, profile).split('-')
        client = env['clients'][role]
        problems = MATRIX.environment_problems(client, mapping, filtering, allocator)
        served = {f'{h}:{p}': snapshot['stun'].get(f'{h}:{p}') for h, p in destinations(role, sides)}
        sent = per_side.get(role) or {}
        received = (client.get('filtering') or {}).get('received') or {}
        if any(type(v) is not int or v < 1 for v in served.values()):
            problems += ['STUN_LISTENER_NOT_SERVED']
        if set(sent) != {'same_tuple', 'same_ip_other_port', 'other_ip'} or any(
                type(v) is not int or v != 1 for v in sent.values()):
            problems += ['FILTER_SOURCE_SEND_COUNTS_INVALID']
        trace = MATRIX.filtering_trace(received, sent, served, env['settled'][role]['counts'], filtering)
        if not trace['ok']:
            problems += ['NAT_TRACE_DOES_NOT_CORROBORATE_FILTERING']
        if not env['settled'][role].get('complete') or not env['settled'][role].get('settled'):
            problems += ['NAT_TRACE_INCOMPLETE']
        role_results[role] = {'profile': role_profile(role, profile), 'client': client,
                             'served': served, 'sent': sent, 'received': received,
                             'trace': trace, 'ok': not problems, 'problems': problems}
        errors += [role + ': ' + p for p in problems]
    return {'ok': not errors, 'profiles': {r: role_profile(r, profile) for r in roles},
            'roles': role_results, 'problems': errors}



class ProtocolFailure(FIXTURE.Failure):
    """A valid isolated environment could not complete the Mesh protocol."""


ACTOR_EXEC = (
    'import os,signal,sys\n'
    'binary,role,child,parent=sys.argv[1:5]\n'
    'signal.alarm(32)\n'
    'env=dict(os.environ)\n'
    'env["BEE_LAB_HIDDEN_ROLE"]=role\n'
    'env["BEE_LAB_NODE_NETNS_INODE"]=child\n'
    'env["BEE_LAB_PARENT_NETNS_INODE"]=parent\n'
    'os.execve(binary,[binary,"--json","nat_hidden"],env)\n'
)
WITNESS_EXEC = (
    'import os,sys\n'
    'script,child,parent=sys.argv[1:4]\n'
    'env=dict(os.environ)\n'
    'env["BEE_LAB_NODE_NETNS_INODE"]=child\n'
    'env["BEE_LAB_PARENT_NETNS_INODE"]=parent\n'
    'os.execve(sys.executable,[sys.executable,script,"--capture"]+sys.argv[4:],env)\n'
)


def doc(process, value):
    encoded = json.dumps(value) + '\n'
    if len(encoded.encode()) > 4096:
        raise ProtocolFailure('LOCAL_DOCUMENT_TOO_LARGE')
    process.stdin.write(encoded)
    process.stdin.flush()


def actor_event(actor, expected, timeout=5):
    try:
        text = MATRIX.read_marker(actor['process'], actor['role'] + ':' + expected,
                                  timeout, LINE_MAX)
        value = json.loads(text)
    except (FIXTURE.Failure, ValueError) as exc:
        raise ProtocolFailure(f'ACTOR_OUTPUT_FAILED:{actor["role"]}:{expected}:{exc}') from exc
    if not isinstance(value, dict) or value.get('role') != actor['role'] \
            or value.get('scenario_id') != 'nat_hidden':
        raise ProtocolFailure('ACTOR_EVENT_IDENTITY_MISMATCH')
    if value.get('event') == 'result' and expected != 'result':
        actor['result'] = value
        if value.get('status') == 'BLOCKED' and all(value.get(key) is False for key in (
                'public_deployment_allowed', 'controlled_public_relay_test_allowed')):
            raise FIXTURE.Blocked('ACTOR_CONTEXT_REFUSED:' + actor['role'])
        raise ProtocolFailure('ACTOR_EARLY_FAILURE:' + str(value.get('error_code')))
    if value.get('event') != expected:
        raise ProtocolFailure(f'ACTOR_EVENT_ORDER:{expected}:{value.get("event")}')
    actor[expected] = value
    return value


def phase(actors, name, event=None, timeout=5, **extra):
    for actor in actors.values():
        doc(actor['process'], {'phase': name, **extra})
    for actor in actors.values():
        actor_event(actor, event or name, timeout)


def observed_endpoint(actor, holder, parent):
    record = actor['observed']
    entries = record.get('observations')
    role = actor['role']
    if not isinstance(entries, list) or len(entries) != 4:
        raise ProtocolFailure('NODE_STUN_OBSERVATIONS_MISSING')
    wanted = {f'{h}:{p}' for h, p in destinations(role)}
    if {item.get('server') for item in entries} != wanted:
        raise ProtocolFailure('NODE_STUN_SERVERS_MISMATCH')
    externals = []
    for item in entries:
        if item.get('socket') != 0 or item.get('local_addr') != f'{SIDES[role]["client"]}:{PORT}':
            raise ProtocolFailure('NODE_STUN_SOCKET_MISMATCH')
        host, port = item.get('external_addr', '').rsplit(':', 1)
        if host != SIDES[role]['public'] or not 1 <= int(port) <= 65535:
            raise ProtocolFailure('NODE_STUN_EXTERNAL_MISMATCH')
        if type(item.get('observed_at_ms')) is not int or type(item.get('expires_at_ms')) is not int \
                or item['expires_at_ms'] <= item['observed_at_ms']:
            raise ProtocolFailure('NODE_STUN_CLOCK_MISMATCH')
        externals.append(item['external_addr'])
    ports = [int(item.rsplit(':', 1)[1]) for item in externals]
    profile = role_profile(role, actor['profile']).split('-')[0]
    if not MATRIX.mapping_verdict(ports, profile)['ok']:
        raise ProtocolFailure('NODE_STUN_MAPPING_NOT_CORROBORATED')
    bound = actor['bound']
    if bound.get('local_addrs') != [f'{SIDES[role]["client"]}:{PORT}']:
        raise ProtocolFailure('NODE_BOUND_ADDRESS_MISMATCH')
    isolation = MATRIX.pair_isolation_verdict(bound, holder['inode'], parent)
    if not isolation['ok']:
        raise ProtocolFailure('NODE_BOUND_ISOLATION_MISMATCH')
    return next(item['external_addr'] for item in entries
                if item['server'] == f'{SIDES[role]["servers"][0]}:3478')


def cold_relay_check(holders):
    # Read only this owned NR's UDP bind table; never inspect the host's sockets.
    code = ('import json\n'
            'rows=open("/proc/net/udp").read().splitlines()[1:]\n'
            'print(json.dumps({"public_service_port_bound":any('
            'int(row.split()[1].split(":")[1],16)==47777 for row in rows)}))\n')
    value = json.loads(inside(holders['NR'], [sys.executable, '-c', code]).stdout)
    if value.get('public_service_port_bound') is not False:
        raise FIXTURE.Failure('R_HAS_STATIC_PUBLIC_SERVICE_PORT')
    probe = (
        'import json,os,socket\n'
        's=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)\n'
        's.bind(("192.168.170.14",0));s.settimeout(0.1)\n'
        'sent=received=0\n'
        'for _ in range(3):\n'
        ' try:\n'
        '  sent+=int(s.sendto(b"cold-r"+os.urandom(16),("192.168.170.4",47777))==22)\n'
        '  s.recvfrom(256);received+=1\n'
        ' except (TimeoutError,ConnectionRefusedError): pass\n'
        's.close();print(json.dumps({"sent":sent,"received":received}))\n'
    )
    cold = json.loads(inside(holders['WAN'], [sys.executable, '-c', probe]).stdout)
    if cold != {'sent': 3, 'received': 0}:
        raise FIXTURE.Failure('R_COLD_PUBLIC_PORT_RESPONDED')
    return {**value, 'cold_probe': cold}


def start_actors(fixture, holders, parent, artifact, profile, actors):
    fixture.live_limit = ACTOR_PEAK
    for role in ROLES:
        holder = holders[role]
        process = fixture.spawn(ns_argv(holder, [sys.executable, '-c', ACTOR_EXEC,
                                  artifact['path'], role, holder['inode'], parent]), stdin=subprocess.PIPE)
        actors[role] = {'role': role, 'profile': profile, 'process': process}
        ready = actor_event(actors[role], 'ready')
        if set(ready) != {'event', 'scenario_id', 'role', 'public_key_hex'} \
                or not MATRIX.pair_hex(ready.get('public_key_hex'), 64):
            raise ProtocolFailure('PUBLIC_BOOTSTRAP_INVALID')
    keys = {role: actor['ready']['public_key_hex'] for role, actor in actors.items()}
    if len(set(keys.values())) != 3:
        raise ProtocolFailure('DUPLICATE_NODE_IDENTITIES')
    network = MATRIX.pair_network_id()
    for role, actor in actors.items():
        doc(actor['process'], {'peer_public_key_hex': {r: k for r, k in keys.items() if r != role},
                               'network_id_hex': network})
    for actor in actors.values():
        actor_event(actor, 'bound')
        actor_event(actor, 'observed')
    return {role: observed_endpoint(actor, holders[role], parent) for role, actor in actors.items()}


def cross_neighbors(actors):
    values = {r: a['neighbor_ready'].get('neighbor_epochs') or {} for r, a in actors.items()}
    ar, br = values['A'].get('R'), values['B'].get('R')
    return (MATRIX.pair_hex(ar, 32) and MATRIX.pair_hex(br, 32) and ar != br
            and ar == values['R'].get('A') and br == values['R'].get('B'))


def archive_actor(actor):
    # Bootstrap public keys are not archived; result contains only public ids and measurements.
    result = actor.get('result')
    return {'role': actor['role'], 'ready_ok': 'ready' in actor, 'bound': actor.get('bound'),
            'observed': actor.get('observed'), 'direct': actor.get('direct'),
            'neighbor_ready': actor.get('neighbor_ready'), 'paths_ready': actor.get('paths_ready'),
            **{key: actor.get(key) for key in ('data', 'trigger_a', 'trigger_b', 'post', 'old_source', 'verify')},
            'result': result, 'exit': actor['process'].poll()}


def run_protocol(fixture, holders, env, report, started, traces, actors):
    remaining = {name: limit - (time.monotonic() - since)
                 for name, (since, limit) in started.items()}
    report['environment_remaining_secs'] = remaining
    if any(value < REMAINING for value in remaining.values()):
        raise FIXTURE.Failure('ENVIRONMENT_LIFETIME_INSUFFICIENT')
    parent = report['namespaces']['parent_inode']
    report['cold_relay'] = cold_relay_check(holders)
    hints = start_actors(fixture, holders, parent, report['binary'], report['profile'], actors)
    # Only after all actual Node sockets observed their mapping may the ENV observer exit.
    expected = [a for role in ROLES for a in destinations(role)]
    final_snapshot = MATRIX.observer_snapshot(env['observer'], expected=expected)
    env['observer'].stdin.close()
    observer_final = MATRIX.read_result(env['observer'], 'observer', 3)
    if final_snapshot['stun'] != observer_final.get('stun'):
        raise ProtocolFailure('OBSERVER_CHANGED_AFTER_FINAL_SNAPSHOT')
    report['observer_after_node_stun'] = final_snapshot
    phase(actors, 'hints', endpoints=hints)
    before = {r: MATRIX.trace_settle(traces[r]) for r in ROLES}
    phase(actors, 'open', event='opened')
    began = time.monotonic()
    phase(actors, 'direct', timeout=4)
    direct_ms = round((time.monotonic() - began) * 1000)
    after = {r: MATRIX.trace_settle(traces[r]) for r in ROLES}
    report['direct_wire_trace'] = {r: {'before': before[r]['counts'], 'after': after[r]['counts']}
                                   for r in ROLES}
    direct_ready = all(actors[r]['direct'].get('ready') is True for r in ('A', 'B'))
    report['direct'].update(attempted=True, elapsed_ms=direct_ms,
                            status='NOT_TESTED' if direct_ready else 'FAIL',
                            reason=None if direct_ready else 'BOUNDED_NEIGHBOR_AUTH_FAILED',
                            neighbor_ready=direct_ready, data_sent=0, data_received=0, payload_verified=0)
    if not direct_ready:
        drops = sum(after[r]['counts']['inbound_dropped'] - before[r]['counts']['inbound_dropped']
                    for r in ('A', 'B'))
        report['direct']['wire'] = {'nat_filter_drop_packets': drops}
        report['direct']['reason'] = ('NAT_FILTER_DROP_DURING_CANDIDATE_ATTEMPT' if drops else
                                      'BOUNDED_AUTH_FAILURE_WITHOUT_NAT_FILTER_DROP')
    if report['require_direct_failure'] and direct_ready:
        raise ProtocolFailure('DIRECT_NEGATIVE_CONTROL_SUCCEEDED')
    if report['require_direct_failure'] and not all(
            after[r]['counts']['inbound_dropped'] > before[r]['counts']['inbound_dropped']
            for r in ('A', 'B')):
        raise ProtocolFailure('DIRECT_NEGATIVE_WITHOUT_NAT_DROP_EVIDENCE')
    phase(actors, 'neighbor', event='neighbor_ready')
    if not cross_neighbors(actors):
        raise ProtocolFailure('HOP_EPOCHS_NOT_CROSS_CORROBORATED')
    kind = 'direct' if direct_ready else 'relayed'
    phase(actors, 'paths', event='paths_ready', connection_kind=kind)
    report['connection_established_ms'] = round((time.monotonic() - began) * 1000)
    report['connection_kind'] = kind
    if kind == 'relayed':
        report['relayed'].update(attempted=True)
        witness = fixture.spawn(ns_argv(holders['R'], [sys.executable, '-c', WITNESS_EXEC,
                                   HERE / 'hidden-witness.py', holders['R']['inode'], parent,
                                   *(['--rebind'] if report['exercise_rebind'] else [])]))
        report['_witness_process'] = witness
        text = MATRIX.read_marker(witness, 'private witness ready', 4, LINE_MAX)
        ready = json.loads(text)
        if ready != {'event': 'ready', 'scenario_id': 'hidden_relay_witness', 'status': 'PASS'}:
            if ready.get('event') == 'result' and ready.get('status') == 'BLOCKED':
                report['witness'] = ready
                raise FIXTURE.Blocked('PRIVATE_WITNESS_CAPABILITY_MISSING')
            raise ProtocolFailure('PRIVATE_WITNESS_NOT_READY')
    phase(actors, 'data', timeout=5)
    if report['exercise_rebind']:
        if kind != 'relayed':
            raise ProtocolFailure('REBIND_REQUIRES_RELAYED_PATH')
        rebind_sequence(actors, env['workers']['R'], traces['R'], report)
    phase(actors, 'finish', event='result')
    for actor in actors.values():
        actor['process'].wait(timeout=2)
        if actor['process'].returncode != 0 or actor['result'].get('status') != 'PASS':
            raise ProtocolFailure('ACTOR_FINAL_FAILURE')
    report['actors'] = {r: archive_actor(a) for r, a in actors.items()}
    if kind == 'relayed':
        process = report['_witness_process']
        value = json.loads(MATRIX.read_marker(process, 'private witness result', 5, LINE_MAX))
        process.wait(timeout=2)
        report['witness'] = value
        report['witness_verdict'] = witness_verdict(value, 18 if report['exercise_rebind'] else 8)
        if process.returncode != 0 or not report['witness_verdict']['ok']:
            raise ProtocolFailure('CIPHERTEXT_WITNESS_FAILED')
    actual = {r: a['result'] for r, a in actors.items()}
    problems = results_problems(actual, kind, 18 if report['exercise_rebind'] else 8,
                                17 if report['exercise_rebind'] else 8)
    if report['exercise_rebind']:
        problems += rebind_problems(actors, report)
    if problems:
        raise ProtocolFailure('; '.join(problems))
    selected = report[kind]
    selected.update(status='PASS', elapsed_ms=report['connection_established_ms'],
                    data_sent=sum(actual[r]['sent'] for r in ('A', 'B')),
                    data_received=sum(actual[r]['received'] for r in ('A', 'B')),
                    payload_verified=sum(actual[r]['payload_verified'] for r in ('A', 'B')))
    if kind == 'relayed':
        selected.update(relay_forwarded=actual['R']['stats']['forwarded'],
                        relay_session_count=actual['R']['session_count'])
    report.update(status='PASS', classification=None, reason=None, mesh_protocol_tested=True)



def rebind_sequence(actors, nr, trace, report):
    doc(nr, {'op': 'arm_rebind'})
    trace.wait_event('armed')
    phase(actors, 'trigger_a', timeout=6)
    changed = trace.wait_event('remapped')
    if (type(changed.get('old_port')) is not int or type(changed.get('new_port')) is not int
            or changed['old_port'] == changed['new_port']
            or not 1 <= changed['old_port'] <= 65535 or not 1 <= changed['new_port'] <= 65535
            or changed.get('private_socket') != f'{SIDES["R"]["client"]}:{PORT}'
            or changed.get('counter') != 8 or not MATRIX.pair_hex(changed.get('sha256'), 64)):
        raise ProtocolFailure('ACTUAL_NR_MAPPING_CHANGE_INVALID')
    report['rebind_events'] = {'mapping': changed}
    phase(actors, 'trigger_b', timeout=6)
    phase(actors, 'post', timeout=5)
    # This is a measured fixture fault interval, not an async-subagent wait: cross the real
    # 3000ms cooldown before sending a valid old-tuple packet, then allow the 5s probe to expire.
    window_started = time.monotonic()
    for actor in actors.values():
        doc(actor['process'], {'phase': 'old_source'})
    time.sleep(3.1)
    doc(nr, {'op': 'replay_retired'})
    replayed = trace.wait_event('replayed')
    if (replayed.get('source_port') != changed['old_port'] or replayed.get('counter') != 8
            or replayed.get('sha256') != changed['sha256'] or type(replayed.get('bytes')) is not int
            or not 44 <= replayed['bytes'] <= 1200):
        raise ProtocolFailure('OLD_SOURCE_REPLAY_NOT_THE_CAPTURED_FRAME')
    report['rebind_events']['replay'] = replayed
    for actor in actors.values():
        actor_event(actor, 'old_source', timeout=10)
    window_ms = round((time.monotonic() - window_started) * 1000)
    if window_ms < 9000:
        raise ProtocolFailure('OLD_SOURCE_CONTROLLER_WINDOW_SHORT')
    report['rebind_events']['controller_window_ms'] = window_ms
    for role, actor in actors.items():
        event = actor['old_source']
        if type(event.get('window_ms')) is not int or event['window_ms'] < 9000 \
                or type(event.get('steady_samples')) is not int or event['steady_samples'] < 1:
            raise ProtocolFailure('OLD_SOURCE_ACTOR_WINDOW_SHORT')
        if role != 'R' and (event.get('remote_addr') != f'{SIDES["R"]["public"]}:{changed["new_port"]}'
                            or event.get('commits') != 1):
            raise ProtocolFailure('OLD_SOURCE_STEADY_TUPLE_NOT_PROVEN')
    report['rebind_events']['retired_drop'] = trace.wait_event('retired_drop')
    phase(actors, 'verify', timeout=5)


def rebind_problems(actors, report):
    errors = []
    mapping = (report.get('rebind_events') or {}).get('mapping') or {}
    expected_remote = f'{SIDES["R"]["public"]}:{mapping.get("new_port")}'
    for role in ('A', 'B'):
        actor = actors.get(role) or {}
        value = actor.get('result') or {}
        initial = (actor.get('paths_ready') or {}).get('selected_transport') or {}
        current = value.get('selected_transport') or {}
        if value.get('rebind_exercised') is not True or value.get('rebind_supported') is not True:
            errors.append(role + ':REBIND_NOT_EXERCISED')
        if current.get('remote_addr') != expected_remote or current.get('remote_addr') == initial.get('remote_addr'):
            errors.append(role + ':REBIND_ACTUAL_REMOTE_NOT_CHANGED')
        for key in ('path', 'peer', 'epoch', 'next_hop', 'hop_epoch', 'generation', 'label', 'socket', 'local_addr'):
            if current.get(key) != initial.get(key):
                errors.append(role + ':REBIND_CONTEXT_CHANGED:' + key)
        if value.get('session_epoch') != (actor.get('paths_ready') or {}).get('session_epoch'):
            errors.append(role + ':REBIND_E2E_EPOCH_CHANGED')
        stats, resources = value.get('stats') or {}, value.get('resources') or {}
        if stats.get('rebind_commits') != 1:
            errors.append(role + ':REBIND_COMMIT_NOT_EXACTLY_ONE')
        if any(resources.get(key) != 0 for key in ('rebind_candidates', 'rebind_probes', 'rebind_tuples', 'inbox', 'handshakes')):
            errors.append(role + ':REBIND_TRANSIENT_STATE_NOT_REAPED')
        # Credit comes from real authenticated bytes: one new-tuple trigger per endpoint,
        # plus the controlled old-tuple replay at A. No template input credit is accepted.
        trigger = next((r for r in (report.get('witness') or {}).get('records', [])
                        if r['phase'] == 'egress' and r['counter'] == 8
                        and r['direction'] == ('B_to_A' if role == 'A' else 'A_to_B')), None)
        if trigger is None:
            errors.append(role + ':REBIND_TRIGGER_NOT_WITNESSED')
        else:
            incoming = stats.get('rebind_credited_bytes')
            if (type(incoming) is not int or incoming < trigger['wire_len']
                    or type(stats.get('rebind_probe_bytes')) is not int
                    or stats['rebind_probe_bytes'] > 3 * incoming):
                errors.append(role + ':REBIND_AUTHENTICATED_RX_CREDIT_NOT_PROVEN')
    return errors


def witness_verdict(value, count):
    errors, paired = [], {}
    expected_keys = {'event', 'scenario_id', 'status', 'scope', 'records', 'matched_pairs',
                     'captured_data', 'errors', 'controlled_public_relay_test_allowed',
                     'public_deployment_allowed', 'raw_bytes_logged'}
    if not isinstance(value, dict) or set(value) != expected_keys:
        return {'ok': False, 'pairs': 0, 'problems': ['WITNESS_SCHEMA_MISMATCH']}
    if (value.get('scenario_id') != 'hidden_relay_witness' or value.get('scope') != 'private_R_ciphertext_witness'
            or value.get('event') != 'result' or value.get('status') != 'PASS' or value.get('errors')):
        errors.append('WITNESS_RESULT_NOT_PASS')
    for key in ('controlled_public_relay_test_allowed', 'public_deployment_allowed', 'raw_bytes_logged'):
        if value.get(key) is not False:
            errors.append('WITNESS_CLOSED_FLAG_CHANGED')
    entries = value.get('records')
    if not isinstance(entries, list) or len(entries) != count * 4:
        return {'ok': False, 'pairs': 0, 'problems': errors + ['WITNESS_FRAME_COUNT']}
    keys = {'direction', 'phase', 'counter', 'ttl', 'label', 'wire_len', 'sha256'}
    for item in entries:
        if not isinstance(item, dict) or set(item) != keys:
            errors.append('WITNESS_RECORD_SCHEMA')
            continue
        if (item['direction'] not in ('A_to_B', 'B_to_A') or item['phase'] not in ('ingress', 'egress')
                or type(item['counter']) is not int or not 0 <= item['counter'] < count
                or type(item['ttl']) is not int or not 1 <= item['ttl'] <= 255
                or type(item['label']) is not int or not 1 <= item['label'] <= 65535
                or type(item['wire_len']) is not int or not 44 <= item['wire_len'] <= 1200
                or not MATRIX.pair_hex(item['sha256'], 64)):
            errors.append('WITNESS_RECORD_VALUE')
            continue
        key = (item['direction'], item['phase'], item['counter'])
        if key in paired:
            errors.append('WITNESS_DUPLICATE')
        paired[key] = item
    matched = 0
    for direction in ('A_to_B', 'B_to_A'):
        for counter in range(count):
            a, b = paired.get((direction, 'ingress', counter)), paired.get((direction, 'egress', counter))
            if (a is None or b is None or a['sha256'] != b['sha256']
                    or a['wire_len'] != b['wire_len'] or b['ttl'] != a['ttl'] - 1):
                errors.append('WITNESS_PAIR_MISMATCH')
            else:
                matched += 1
    if value.get('matched_pairs') != count * 2 or value.get('captured_data') != count * 4:
        errors.append('WITNESS_CLAIMED_COUNTS_MISMATCH')
    return {'ok': not errors, 'pairs': matched, 'problems': errors}


def results_problems(actual, kind, count, received_count=None):
    received_count = count if received_count is None else received_count
    problems = []
    for role in ROLES:
        value = actual.get(role) or {}
        if value.get('status') != 'PASS' or value.get('mode') != 'HOP_AUTH':
            problems.append(role + ':RESULT_NOT_PASS')
        if not MATRIX.pair_hex(value.get('node_id'), 64):
            problems.append(role + ':INVALID_NODE_ID')
        for flag in ('public_deployment_allowed', 'controlled_public_relay_test_allowed'):
            if value.get(flag) is not False:
                problems.append(role + ':CLOSED_FLAG_CHANGED')
        stats, resources = value.get('stats') or {}, value.get('resources') or {}
        if role != 'R':
            for key in ('sent', 'received', 'payload_verified', 'unique_sent_counters',
                        'unique_received_sequences'):
                expected = count if key in ('sent', 'unique_sent_counters') else received_count
                if type(value.get(key)) is not int or value[key] != expected:
                    problems.append(role + ':DATA_COUNTS')
            if value.get('counter_contiguous') is not True or value.get('epoch_stable') is not True:
                problems.append(role + ':COUNTER_OR_EPOCH_UNSTABLE')
            if value.get('session_count') != 1 or not MATRIX.pair_hex(value.get('session_epoch'), 32):
                problems.append(role + ':SESSION_COUNT')
            if any(type(stats.get(key)) is not int or stats[key] != (
                    received_count if key == 'delivered' else count)
                   for key in ('sent_data', 'wire_sent_data', 'delivered')):
                problems.append(role + ':ACTUAL_DATA_STATS')
        else:
            expected = {'sent_data': 0, 'delivered': 0,
                        'forwarded': 2 * count if kind == 'relayed' else 0,
                        'wire_sent_data': 2 * count if kind == 'relayed' else 0}
            if any(type(stats.get(k)) is not int or stats[k] != v for k, v in expected.items()):
                problems.append('R:ACTUAL_FORWARD_STATS')
            if value.get('session_count') != 0 or value.get('session_epoch') is not None:
                problems.append('R:BUSINESS_SESSION')
            if any(type(resources.get(k)) is not int or resources[k] != v
                   for k, v in {'neighbors': 2, 'hop_epochs': 2, 'sessions': 0, 'inbox': 0}.items()):
                problems.append('R:RESOURCE_ISOLATION')
    a, b = actual.get('A') or {}, actual.get('B') or {}
    if a.get('session_epoch') != b.get('session_epoch'):
        problems.append('E2E_EPOCH_MISMATCH')
    return problems


def attempt():
    return {'attempted': False, 'status': 'NOT_TESTED', 'reason': None,
            'elapsed_ms': None, 'data_sent': None, 'data_received': None,
            'payload_verified': None}


def base_report(profile):
    role_profile('A', profile)
    return {'scenario_id': 'hidden_relay', 'profile': profile, 'relay_profile': RELAY_PROFILE,
            'status': 'NOT_TESTED', 'classification': None, 'reason': None,
            'connection_kind': None, 'env': None, 'direct': attempt(), 'relayed': attempt(),
            'mesh_protocol_tested': False, 'cleanup_complete': False, 'cleanup': None,
            'source_sha256': source_hashes(), 'binary': None, 'actors': {},
            'namespaces': None, 'setup': None, 'witness_verdict': None,
            'connection_established_ms': None, 'host_network_mutated': False,
            'controlled_public_relay_test_allowed': False, 'public_deployment_allowed': False}


def validate_report(record):
    problems = []
    if not isinstance(record, dict):
        return ['CELL_NOT_AN_OBJECT']
    if record.get('status') not in ('PASS', 'FAIL', 'BLOCKED', 'NOT_TESTED'):
        problems.append('UNKNOWN_STATUS')
    if record.get('scenario_id') != 'hidden_relay' or record.get('profile') not in MATRIX.CELLS:
        problems.append('INVALID_CELL_IDENTITY')
        return problems
    for key in ('host_network_mutated', 'controlled_public_relay_test_allowed', 'public_deployment_allowed'):
        if record.get(key) is not False:
            problems.append('CLOSED_FLAG_CHANGED: ' + key)
    if record.get('status') == 'PASS':
        hashes = record.get('source_sha256')
        if not isinstance(hashes, dict) or not hashes or any(
                not MATRIX.pair_hex(value, 64) for value in hashes.values()):
            problems.append('SOURCE_HASHES_INCOMPLETE')
        sent_count, received_count = (18, 17) if record.get('exercise_rebind') else (8, 8)
        profile = record['profile']
        env = record.get('env') or {}
        if env.get('ok') is not True or env.get('profiles') != {r: role_profile(r, profile) for r in ROLES}:
            problems.append('ENV_NOT_PROVEN_FOR_REQUESTED_PROFILE')
        cleanup = record.get('cleanup') or {}
        if record.get('cleanup_complete') is not True or cleanup.get('complete') is not True \
                or type(cleanup.get('still_running')) is not int or cleanup['still_running'] != 0:
            problems.append('CLEANUP_NOT_COMPLETE')
        if (type(cleanup.get('registered')) is not int or not 0 < cleanup['registered'] <= REGISTRATIONS
                or type(cleanup.get('peak_concurrent')) is not int
                or not 0 < cleanup['peak_concurrent'] <= ACTOR_PEAK):
            problems.append('PROCESS_BUDGET_INVALID')
        if record.get('mesh_protocol_tested') is not True:
            problems.append('NO_PROTOCOL_ATTEMPT')
        kind = record.get('connection_kind')
        if kind not in ('direct', 'relayed'):
            problems.append('CONNECTION_KIND_MISSING')
        else:
            selected = record.get(kind) or {}
            if selected.get('status') != 'PASS' or selected.get('attempted') is not True:
                problems.append('SELECTED_ATTEMPT_NOT_PASS')
            for key in ('data_sent', 'data_received', 'payload_verified'):
                if type(selected.get(key)) is not int or selected[key] != 2 * (
                        sent_count if key == 'data_sent' else received_count):
                    problems.append('SELECTED_DATA_COUNT_INVALID')
            if type(selected.get('elapsed_ms')) is not int or selected['elapsed_ms'] < 0:
                problems.append('ACTUAL_CONNECTION_CLOCK_MISSING')
            actual = {r: (record.get('actors') or {}).get(r, {}).get('result') or {} for r in ROLES}
            problems += results_problems(actual, kind, sent_count, received_count)
            if kind == 'relayed':
                direct = record.get('direct') or {}
                if direct.get('attempted') is not True or direct.get('status') != 'FAIL':
                    problems.append('FALLBACK_WITHOUT_REAL_DIRECT_ATTEMPT')
                if any(direct.get(k) != 0 for k in ('data_sent', 'data_received', 'payload_verified')):
                    problems.append('RELAY_DATA_COUNTED_AS_DIRECT')
                verdict = witness_verdict(record.get('witness'), sent_count)
                if not verdict['ok'] or (record.get('witness_verdict') or {}).get('ok') is not True:
                    problems.append('INDEPENDENT_WITNESS_NOT_PROVEN')
    return problems


def run_cell(profile, *, exercise_rebind=False, require_direct_failure=False):
    report = base_report(profile)
    fixture = Fixture()
    holders, started, traces, actors = {}, {}, {}, {}
    initial_links = None
    try:
        preflight, problems = FIXTURE.preflight()
        initial_links = preflight.get('interfaces')
        report['preflight'] = preflight
        artifact = MATRIX.node_binary_check(MATRIX.node_binary_path())
        report['binary'] = artifact
        if not artifact['ok']:
            problems.append(artifact['reason'])
        if problems:
            raise FIXTURE.Blocked('; '.join(problems))
        if not Path('/dev/net/tun').exists():
            raise FIXTURE.Blocked('TUN_UNAVAILABLE')
        parent = FIXTURE.netns_inode('self')
        for name in HOLDERS:
            started[name] = (time.monotonic(), HOLDER_LIFE)
            holders[name] = FIXTURE.start_netns(fixture, parent, lifetime=HOLDER_LIFE)
        inodes = {r: h['inode'] for r, h in holders.items()}
        if parent in inodes.values() or len(set(inodes.values())) != 7:
            raise FIXTURE.Blocked('NAMESPACE_IDENTITY_MISMATCH')
        report['namespaces'] = {'parent_inode': parent, 'child_inodes': inodes}
        report['setup'] = configure(holders)
        env = start_environment(fixture, holders, profile, started, traces)
        report['env'] = environment_verdict(profile, env)
        if not report['env']['ok']:
            report.update(status='FAIL', classification='INVALID_LAB',
                          reason='; '.join(report['env']['problems']))
        else:
            report['exercise_rebind'] = exercise_rebind
            report['require_direct_failure'] = require_direct_failure
            run_protocol(fixture, holders, env, report, started, traces, actors)
    except ProtocolFailure as exc:
        classification = ('WITNESS_FAILED' if 'WITNESS' in str(exc) else 'MESH_HIDDEN_FAILED')
        report.update(status='FAIL', classification=classification, reason=str(exc))
    except FIXTURE.Blocked as exc:
        report.update(status='BLOCKED', classification='INSUFFICIENT_PRIVILEGE', reason=str(exc))
    except KeyboardInterrupt:
        report.update(status='NOT_TESTED', classification='INTERRUPTED', reason='operator interrupted cell')
    except (FIXTURE.Failure, OSError, ValueError, RuntimeError, KeyError,
            TypeError, subprocess.SubprocessError) as exc:
        classification = 'MESH_HIDDEN_FAILED' if (report.get('env') or {}).get('ok') else 'INVALID_LAB'
        report.update(status='FAIL', classification=classification, reason=str(exc))
    finally:
        reader_states = []

        def collect_traces():
            reader_states.extend(reader.stop() for reader in traces.values())

        cleaned = FIXTURE.cleanup(fixture.inner, None, after_reap=collect_traces)
        if cleaned.get('interrupted_during_cleanup'):
            report['operator_interrupted'] = True
            if report['status'] != 'FAIL':
                report.update(status='NOT_TESTED', classification='INTERRUPTED',
                              reason=((report.get('reason') + '; ') if report.get('reason') else '') + 'operator interrupted during cleanup')
            else:
                report['reason'] = (report.get('reason') or '') + '; operator interrupted during cleanup'
        reader_ok = len(reader_states) == len(traces) and all(reader_states)
        final_links = FIXTURE.netns_interfaces()
        no_children_unchanged = not fixture.processes and final_links == initial_links
        complete = bool(cleaned['reaped'] and cleaned['error'] is None and reader_ok
                        and (FIXTURE.interfaces_isolated(final_links) or no_children_unchanged))
        report['cleanup'] = {'registered': len(fixture.processes), 'peak_concurrent': fixture.peak,
                             'still_running': sum(p.poll() is None for p in fixture.processes),
                             'complete': complete, 'reaped': cleaned['reaped'],
                             'error': cleaned['error'], 'parent_links': final_links}
        report['cleanup_complete'] = complete
        report['actors'] = {r: archive_actor(a) for r, a in actors.items()}
        report['mesh_protocol_tested'] = bool((report.get('env') or {}).get('ok') and any(
            (a.get('result') or {}).get('mesh_protocol_tested') is True
            or 'neighbor_ready' in a or (a.get('direct') or {}).get('attempted') is True
            for a in actors.values()))
        report.pop('_witness_process', None)
        for process in fixture.processes:
            MATRIX.take_buffer(process)
        report['nat_trace'] = {r: reader.snapshot() for r, reader in traces.items()}
        if not complete:
            report.update(status='FAIL', classification='CLEANUP_FAILED',
                          reason=(report.get('reason') or '') + '; cleanup incomplete')
    if report['status'] == 'PASS':
        errors = validate_report(report)
        if errors:
            report.update(status='FAIL', classification='MESH_HIDDEN_FAILED', reason='; '.join(errors))
    return report


def self_test():
    missing = [name for name, digest in source_hashes().items() if digest is None]
    assert not missing, f'missing sources: {missing}'
    assert len(MATRIX.CELLS) == 18 and len(set(MATRIX.CELLS)) == 18
    for profile in MATRIX.CELLS:
        assert role_profile('A', profile) == role_profile('B', profile) == profile
        assert role_profile('R', profile) == RELAY_PROFILE
    commands = setup_commands(dict(zip(HOLDERS, range(1, 8), strict=True)))
    assert sum('veth' in argv for _, argv in commands) == 6
    assert not any('default' in argv or owner not in HOLDERS for owner, argv in commands)
    assert all(owner != 'WAN' for owner, argv in commands if 'veth' in argv)
    assert REGISTRATIONS == 7 + 3 + 1 + 3 + 3 + 1 and ACTOR_PEAK == 7 + 3 + 3 + 1
    assert ENV_PEAK == 7 + 3 + 1 + 1
    assert HOLDER_LIFE == 60 and MATRIX.WORKER_ALARM == 19 and FIXTURE.HOLDER_LIFETIME == 32
    assert MATRIX.mode_process_limits(False, False) == (6, 6)
    assert MATRIX.mode_process_limits(True, False) == (7, 6)
    assert MATRIX.mode_process_limits(False, True) == (8, 7)
    usernat = load(HERE / 'usernat.py', 'hidden_usernat_selftest')
    packet = usernat.build(SIDES['R']['client'], PORT, SIDES['A']['public'], 50000, b'x' * 64)
    assert udp_fields(packet)[2:] == (PORT, 50000, b'x' * 64)
    assert udp_fields(packet[:-1]) is None and udp_fields(packet + b'x') is None
    fragmented = bytearray(packet)
    fragmented[6] |= 0x20
    assert udp_fields(fragmented) is None
    sample = base_report(DEFAULT_PROFILE)
    assert not validate_report(sample)
    assert validate_report(dict(sample, status='PASS'))
    assert validate_report(dict(sample, public_deployment_allowed=True))
    return {'status': 'PASS', 'mode': 'self-test', 'mesh_protocol_tested': False,
            'controlled_public_relay_test_allowed': False, 'public_deployment_allowed': False}


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group(required=True)
    modes.add_argument('--self-test', action='store_true')
    modes.add_argument('--smoke', action='store_true')
    parser.add_argument('--rebind', action='store_true')
    args = parser.parse_args(argv)
    if args.self_test and args.rebind:
        parser.error('--rebind only applies to --smoke')
    report = self_test() if args.self_test else run_cell(
        DEFAULT_PROFILE, exercise_rebind=args.rebind, require_direct_failure=args.rebind)
    print(json.dumps(report, sort_keys=True, indent=2))
    return {'PASS': 0, 'FAIL': 1, 'BLOCKED': 2, 'NOT_TESTED': 3}[report['status']]


def interrupted(*_args):
    raise KeyboardInterrupt


if __name__ == '__main__':
    signal.signal(signal.SIGTERM, interrupted)
    sys.exit(main(sys.argv[1:]))
