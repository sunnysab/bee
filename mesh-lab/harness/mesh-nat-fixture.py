#!/usr/bin/env python3
"""Measured 18-cell NAT axes matrix in three owned anonymous netns.

Each cell measures one MAPPING x FILTERING x allocator combination on real UDP
sockets through the userspace NAT in `usernat.py`:

  MAPPING   EIM | ADM | EDM   observed external port pattern, four destinations
  FILTERING EIF | ADF | EDF   inbound sources really delivered, plus the
                              same-tuple positive control
  allocator sequential | random

This measures the LAB. It is not a mesh-protocol result: `mesh_protocol_tested`
stays false, latency and throughput stay null, and no public network is used.

Topology per cell, all three children anonymous and owned by this process:

  client 10.77.0.2/30 --veth-- 10.77.0.1/30 NAT 192.168.170.2/24 --veth--
  192.168.170.10/24 + .11/24 observer

Both veth pairs are created inside the NAT child and moved out, so the parent
netns keeps only `lo` for the whole run. No default route is installed in any
child, no named namespace is created or deleted, and nothing here talks to a
service manager, netfilter or `sudo`.

Run it only from a fresh user+mount+net namespace:

    unshare --user --map-root-user --mount --net \
      python3 mesh-lab/harness/mesh-nat-fixture.py --matrix [--cell EIM-EIF-sequential]

`--self-test` checks the pure gates, the report schema, the strict STUN/judging
helpers and the allocator against fake sockets. It opens no namespace and no
network. The full matrix is bounded per cell but takes a while; give the outer
call a generous `timeout` (600s is plenty).
"""
import argparse
import contextlib
import hashlib
import importlib.util
import io
import itertools
import json
import os
import runpy
import select
import signal
import socket
import struct
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
DRIVER_PATH = os.path.abspath(__file__)
FIXTURE_PATH = os.path.join(HERE, 'mesh-fixture.py')
USERNAT_PATH = os.path.join(HERE, 'usernat.py')
AXIS_PATH = os.path.join(HERE, 'axis-selfcheck.py')
STUN_PATH = os.path.join(HERE, 'stun-server.py')
NATSELF_PATH = os.path.join(HERE, 'nat-selfcheck.py')
LAB_PATH = os.path.join(HERE, 'usernat-lab.sh')
DOC_PATH = os.path.abspath(os.path.join(HERE, os.pardir, os.pardir, 'docs', 'm3-implementation.md'))


def load_module(path, name):
    """Load one known sibling file by path; nothing is searched for."""
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f'cannot load {path}')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


FIXTURE = load_module(FIXTURE_PATH, 'mesh_nat_fixture')

CLIENT_IP = '10.77.0.2'
CLIENT_CIDR = CLIENT_IP + '/30'
NAT_LAN = '10.77.0.1'
NAT_LAN_CIDR = NAT_LAN + '/30'
NAT_PUBLIC = '192.168.170.2'
OBSERVER_A = '192.168.170.10'
OBSERVER_B = '192.168.170.11'
PUBLIC_CIDR = '192.168.170.0/24'
IF_CLIENT = 'ncli0'
IF_NAT_LAN = 'nlan0'
IF_NAT_PUB = 'npub0'
IF_OBSERVER = 'nobs0'
TUN = 'nat0'
STUN_PORT = 3478
ROUTE_TABLE = 100
MAPPINGS = ('EIM', 'ADM', 'EDM')
FILTERINGS = ('EIF', 'ADF', 'EDF')
ALLOCS = ('sequential', 'random')
CELLS = tuple(f'{m}-{f}-{a}' for m in MAPPINGS for f in FILTERINGS for a in ALLOCS)
DESTS = ((OBSERVER_A, STUN_PORT), (OBSERVER_A, STUN_PORT + 1),
         (OBSERVER_B, STUN_PORT), (OBSERVER_B, STUN_PORT + 1))
# The three inbound sources the observer really sends from: the tuple the client
# contacted, another port of that same address, and the other address. All three
# are ordinary listeners of the four above, so nothing extra has to be bound.
FILTER_SOURCES = (('same_tuple', (OBSERVER_A, STUN_PORT)),
                  ('same_ip_other_port', (OBSERVER_A, STUN_PORT + 1)),
                  ('other_ip', (OBSERVER_B, STUN_PORT)))
ALLOCATION_SAMPLES = 8
PROCESSES_PER_CELL = 6  # three namespace holders plus the NAT, observer and client workers
WORKER_ALARM = 19  # hard lifetime of every worker, so nothing outlives a dead parent
CLIENT_BUDGET = 16.0  # soft budget the client worker plans inside its alarm
STUN_TIMEOUT = 0.6
FILTER_WINDOW = 1.2
OPEN_ATTEMPTS = 3
READY_TIMEOUT = 6
RESULT_TIMEOUT = WORKER_ALARM + 2  # outlives a worker's own alarm, so its partial result arrives
OBSERVER_RESULT_TIMEOUT = 3
AXIS_TIMEOUT = 6
MAGIC = 0x2112A442
BINDING_REQUEST, BINDING_SUCCESS = 0x0001, 0x0101
OPEN_PREFIX = b'OPEN'
FILTER_PREFIX = b'FILTER'
EXIT = {'PASS': 0, 'FAIL': 1, 'BLOCKED': 2, 'NOT_TESTED': 3}
REPORT_KEYS = (
    'status', 'mode', 'scope', 'preflight', 'cells', 'source_sha256',
    'mesh_protocol_tested', 'latency_ms', 'throughput_bytes_per_second',
    'controlled_public_relay_test_allowed', 'public_deployment_allowed',
    'cleanup_complete', 'host_network_mutated', 'reason',
)
CELL_KEYS = (
    'profile', 'mapping', 'filtering', 'allocator', 'status', 'classification',
    'preflight', 'mapping_observation', 'filtering_observation',
    'allocation_observation', 'axis_selfcheck', 'namespaces', 'setup',
    'nat_trace', 'cleanup', 'reason',
)
SOURCE_FILES = (
    'mesh-fixture.py', 'usernat.py', 'usernat-lab.sh', 'axis-selfcheck.py',
    'nat-selfcheck.py', 'stun-server.py', 'mesh-nat-fixture.py',
    'docs/m3-implementation.md',
)
SOURCE_PATHS = {
    'mesh-fixture.py': FIXTURE_PATH,
    'usernat.py': USERNAT_PATH,
    'usernat-lab.sh': LAB_PATH,
    'axis-selfcheck.py': AXIS_PATH,
    'nat-selfcheck.py': NATSELF_PATH,
    'stun-server.py': STUN_PATH,
    'mesh-nat-fixture.py': DRIVER_PATH,
    'docs/m3-implementation.md': DOC_PATH,
}

# One worker entry point runs inside a child netns and calls back into this file,
# so no measurement logic is duplicated per mode and no extra file is needed.
WORKER_SOURCE = (
    'import importlib.util, json, signal, sys\n'
    'cfg = json.loads(sys.argv[1])\n'
    'signal.signal(signal.SIGALRM, lambda *_: sys.exit(0))\n'
    'signal.alarm(int(cfg["alarm"]))\n'
    'spec = importlib.util.spec_from_file_location("mesh_nat_driver", cfg["driver"])\n'
    'mod = importlib.util.module_from_spec(spec)\n'
    'spec.loader.exec_module(mod)\n'
    'getattr(mod, cfg["role"])(cfg)\n'
)

# Kernel settings for the NAT child only. Fixed /proc/sys paths, no CLI tool,
# no write outside the child whose inode was verified as owned a moment ago.
# The TUN device only exists once the NAT process opened it, so its reverse-path
# knob is written separately by TUN_SYSCTL_SOURCE, after the NAT reports ready.
SYSCTL_SOURCE = (
    'import json\n'
    'targets = [\n'
    "    ('ip_forward', '/proc/sys/net/ipv4/ip_forward', '1'),\n"
    "    ('rp_filter_all', '/proc/sys/net/ipv4/conf/all/rp_filter', '0'),\n"
    "    ('rp_filter_default', '/proc/sys/net/ipv4/conf/default/rp_filter', '0'),\n"
    f"    ('rp_filter_lan', '/proc/sys/net/ipv4/conf/{IF_NAT_LAN}/rp_filter', '0'),\n"
    f"    ('rp_filter_public', '/proc/sys/net/ipv4/conf/{IF_NAT_PUB}/rp_filter', '0'),\n"
    ']\n'
    'applied = {}\n'
    'for name, path, value in targets:\n'
    '    with open(path, "w") as handle:\n'
    '        handle.write(value)\n'
    '    with open(path) as handle:\n'
    '        applied[name] = int(handle.read().strip())\n'
    'print(json.dumps(applied))\n'
)

TUN_SYSCTL_SOURCE = (
    'import json\n'
    f'path = "/proc/sys/net/ipv4/conf/{TUN}/rp_filter"\n'
    'with open(path, "w") as handle:\n'
    '    handle.write("0")\n'
    'with open(path) as handle:\n'
    '    value = int(handle.read().strip())\n'
    'print(json.dumps({"rp_filter_tun": value}))\n'
)

_HELD = []
_ALARM = {}
_PROGRESS = {}


def rearm_worker_alarm():
    """Restore the worker's own hard lifetime after a bounded nested call."""
    if _ALARM:
        remaining = _ALARM['started'] + _ALARM['limit'] - time.monotonic()
        signal.alarm(max(int(remaining), 1))


def sha256_file(path):
    try:
        with open(path, 'rb') as handle:
            return hashlib.sha256(handle.read()).hexdigest()
    except OSError:
        return None


def source_hashes():
    return {name: sha256_file(SOURCE_PATHS[name]) for name in SOURCE_FILES}


def parse_stun_reply(data, src, tid, expect_src=None, expect_public=None):
    """Strictly validate a binding success; return (external_ip, external_port).

    Every field a lying or confused server could fake is checked: the source
    tuple, the message type, the magic cookie, the transaction id, the declared
    body length and the reported address family.
    """
    if expect_src is not None and tuple(src[:2]) != tuple(expect_src[:2]):
        raise ValueError(f'reply source {src[:2]!r} is not the destination {tuple(expect_src[:2])!r}')
    if len(data) < 20:
        raise ValueError('binding reply is shorter than its header')
    mtype, mlen, cookie = struct.unpack('>HHI', data[:8])
    if mtype != BINDING_SUCCESS:
        raise ValueError(f'message type {mtype:#06x} is not a binding success')
    if cookie != MAGIC:
        raise ValueError('magic cookie mismatch')
    if data[8:20] != tid:
        raise ValueError('transaction id mismatch')
    if mlen % 4:
        raise ValueError('binding body is not word-aligned')
    if mlen != len(data) - 20:
        raise ValueError(f'declared body {mlen:d} != actual {len(data) - 20:d}')
    ip = port = None
    offset = 20
    while offset < len(data):
        if offset + 4 > len(data):
            raise ValueError('truncated attribute header')
        atype, alen = struct.unpack('>HH', data[offset:offset + 4])
        value = data[offset + 4:offset + 4 + alen]
        if offset + 4 + ((alen + 3) // 4) * 4 > len(data):
            raise ValueError('truncated attribute padding')
        if len(value) != alen:
            raise ValueError('truncated attribute')
        if atype == 0x0020:
            if ip is not None:
                raise ValueError('duplicate XOR-MAPPED-ADDRESS')
            if alen != 8 or value[0] != 0 or value[1] != 1:
                raise ValueError('xor-mapped-address is not an IPv4 address')
            port = struct.unpack('>H', value[2:4])[0] ^ (MAGIC >> 16)
            if port == 0:
                raise ValueError('mapped port is zero')
            mask = struct.pack('>I', MAGIC)
            ip = '.'.join(str(byte ^ m) for byte, m in zip(value[4:8], mask))
        offset += 4 + ((alen + 3) // 4) * 4
    if ip is None:
        raise ValueError('no XOR-MAPPED-ADDRESS attribute')
    if expect_public is not None and ip != expect_public:
        raise ValueError(f'external address {ip} is not the NAT public address')
    return ip, port


def stun_query(sock, dst, deadline, attempts=2, timeout=STUN_TIMEOUT, public=None):
    """Send one binding request until a *valid* reply arrives or the budget ends.

    A reply that fails strict validation is never accepted: the receive loop
    simply spends its remaining window on the next datagram, so a stale answer
    to an earlier destination cannot be mistaken for the current one.
    """
    tid = os.urandom(12)
    request = struct.pack('>HHI', BINDING_REQUEST, 0, MAGIC) + tid
    last = 'no reply'
    for _ in range(attempts):
        if time.monotonic() >= deadline:
            break
        sock.settimeout(timeout)
        sock.sendto(request, tuple(dst))
        while time.monotonic() < deadline:
            try:
                data, src = sock.recvfrom(2048)
            except TimeoutError:
                break
            try:
                return parse_stun_reply(data, src, tid, expect_src=dst, expect_public=public)
            except ValueError as exc:
                last = str(exc)
    raise ValueError(f'no valid binding reply from {dst[0]}:{dst[1]:d} ({last})')


def mapping_verdict(ports, expected):
    """Judge four external ports in DESTS order (.10:3478, .10:3479, .11:3478, .11:3479)."""
    if expected not in MAPPINGS:
        raise ValueError(f'unknown mapping mode {expected!r}')
    if len(ports) != 4 or any(port is None for port in ports):
        return {'ok': False, 'pattern': 'incomplete',
                'reason': 'need four observed external ports'}
    same_addr_a = ports[0] == ports[1]
    same_addr_b = ports[2] == ports[3]
    distinct = len(set(ports))
    if distinct == 1:
        pattern = 'one-port-for-every-destination'
    elif same_addr_a and same_addr_b:
        pattern = 'one-port-per-destination-address'
    elif distinct == 4:
        pattern = 'distinct-port-per-destination'
    else:
        pattern = 'mixed'
    if expected == 'EIM':
        ok = distinct == 1
    elif expected == 'ADM':
        ok = same_addr_a and same_addr_b and ports[0] != ports[2]
    else:
        ok = distinct == 4
    return {'ok': ok, 'pattern': pattern, 'distinct_ports': distinct,
            'same_address_pairs': [same_addr_a, same_addr_b]}


def filtering_expected(expected):
    if expected == 'EIF':
        return ('same_tuple', 'same_ip_other_port', 'other_ip')
    if expected == 'ADF':
        return ('same_tuple', 'same_ip_other_port')
    if expected == 'EDF':
        return ('same_tuple',)
    raise ValueError(f'unknown filtering mode {expected!r}')


def filtering_verdict(received, sent, expected):
    """Compare what the client really received with what the observer really sent."""
    wanted = filtering_expected(expected)
    labels = ('same_tuple', 'same_ip_other_port', 'other_ip')
    delivered_all = all(sent.get(label, 0) >= 1 for label in labels)
    control = received.get('same_tuple', 0) >= 1
    matches = all((received.get(label, 0) >= 1) == (label in wanted) for label in labels)
    return {'ok': matches and control and delivered_all,
            'expected_sources': list(wanted),
            'positive_control': control,
            'observer_sent_all_three': delivered_all}


def filtering_trace(received, sent, served, trace, expected):
    """Correlate absent application replies with actual NAT drop/pass counters."""
    allowed = filtering_expected(expected)
    drops = sum(count for label, count in sent.items() if label not in allowed)
    passes = sum(served.values()) + sum(received.values())
    return {'ok': trace is not None and trace['inbound_dropped'] == drops
            and trace['inbound_passed'] == passes,
            'expected_forbidden_sends': drops, 'expected_delivered': passes,
            'actual_dropped': trace['inbound_dropped'] if trace else None,
            'actual_passed': trace['inbound_passed'] if trace else None}


def allocation_summary(observations, allocator):
    if allocator not in ALLOCS:
        raise ValueError(f'unknown allocator {allocator!r}')
    ports = [entry.get('external_port') for entry in observations]
    seen = [port for port in ports if port is not None]
    complete = len(seen) == len(observations) and bool(seen)
    consecutive = complete and all(second - first == 1
                                   for first, second in itertools.pairwise(seen))
    if allocator == 'sequential':
        ok = consecutive
        policy = 'next port after the previous mapping, from 49152 upward'
    else:
        ok = complete and len(set(seen)) == len(seen) and all(32768 <= port < 60999 for port in seen)
        policy = 'random.sample(range(32768,60999), 4000) draw order, no local-port preference'
    return {'ok': ok, 'policy': policy, 'distinct_external_ports': len(set(seen)),
            'consecutive': consecutive,
            'minimum': min(seen) if seen else None,
            'maximum': max(seen) if seen else None,
            'external_equals_local': sum(1 for entry in observations
                                         if entry.get('external_port') == entry.get('local_port')),
            'note': 'eight samples describe range and uniqueness only, not randomness quality'}


def build_setup(client_pid, nat_pid, observer_pid):
    """Commands applied inside the three children, kept as data so --self-test can scan them."""
    return [
        ('nat', ['ip', 'link', 'add', IF_NAT_LAN, 'type', 'veth', 'peer', 'name', IF_CLIENT]),
        ('nat', ['ip', 'link', 'set', IF_CLIENT, 'netns', str(client_pid)]),
        ('nat', ['ip', 'link', 'add', IF_NAT_PUB, 'type', 'veth', 'peer', 'name', IF_OBSERVER]),
        ('nat', ['ip', 'link', 'set', IF_OBSERVER, 'netns', str(observer_pid)]),
        ('nat', ['ip', 'addr', 'add', NAT_LAN_CIDR, 'dev', IF_NAT_LAN]),
        ('nat', ['ip', 'addr', 'add', NAT_PUBLIC + '/24', 'dev', IF_NAT_PUB]),
        ('client', ['ip', 'addr', 'add', CLIENT_CIDR, 'dev', IF_CLIENT]),
        ('observer', ['ip', 'addr', 'add', OBSERVER_A + '/24', 'dev', IF_OBSERVER]),
        ('observer', ['ip', 'addr', 'add', OBSERVER_B + '/24', 'dev', IF_OBSERVER]),
        ('nat', ['ip', 'link', 'set', 'lo', 'up']),
        ('client', ['ip', 'link', 'set', 'lo', 'up']),
        ('observer', ['ip', 'link', 'set', 'lo', 'up']),
        ('nat', ['ip', 'link', 'set', IF_NAT_LAN, 'up']),
        ('nat', ['ip', 'link', 'set', IF_NAT_PUB, 'up']),
        ('client', ['ip', 'link', 'set', IF_CLIENT, 'up']),
        ('observer', ['ip', 'link', 'set', IF_OBSERVER, 'up']),
        ('client', ['ip', 'route', 'add', PUBLIC_CIDR, 'via', NAT_LAN]),
        ('nat', ['ip', 'rule', 'add', 'iif', IF_NAT_LAN, 'ipproto', 'udp',
                 'lookup', str(ROUTE_TABLE), 'pref', str(ROUTE_TABLE)]),
    ]


def build_tun_activation():
    """Bring the NAT's own TUN device into the policy table.

    The device is created by the NAT process itself (TUNSETIFF inside the child),
    so neither the link nor the table route can exist before that process runs.
    """
    return [
        ('nat', ['ip', 'link', 'set', TUN, 'up']),
        ('nat', ['ip', 'route', 'add', PUBLIC_CIDR, 'dev', TUN,
                 'table', str(ROUTE_TABLE)]),
    ]


def ns_argv(pid, argv):
    return ['nsenter', '-t', str(pid), '-n'] + list(argv)


def mapping_probe(cfg, deadline):
    """One socket to four destinations; the socket is kept open after the call."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((cfg['client_ip'], 0))
    _HELD.append(sock)
    local = sock.getsockname()[1]
    observations = []
    for host, port in cfg['dests']:
        entry = {'destination': f'{host}:{port:d}'}
        try:
            ip, external = stun_query(sock, (host, port), deadline,
                                      attempts=2, timeout=STUN_TIMEOUT, public=cfg['public'])
            entry.update({'external_ip': ip, 'external_port': external})
        except (OSError, ValueError) as exc:
            entry['error'] = str(exc)
        observations.append(entry)
    verdict = mapping_verdict([entry.get('external_port') for entry in observations],
                              cfg['mapping'])
    return {'local_port': local, 'observations': observations,
            'expected': cfg['mapping'], 'verdict': verdict}


def filtering_probe(cfg, deadline):
    """Fresh socket: one OPEN, then count who may answer from a real socket."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((cfg['client_ip'], 0))
    local = sock.getsockname()[1]
    token = os.urandom(16)
    labels = {label: tuple(addr) for label, addr in cfg['filter_sources']}
    target = labels['same_tuple']
    received = {label: 0 for label in labels}
    opens = 0
    sock.settimeout(0.2)
    try:
        for _ in range(OPEN_ATTEMPTS):
            if time.monotonic() > deadline:
                break
            sock.sendto(OPEN_PREFIX + token, target)
            opens += 1
            window = min(time.monotonic() + FILTER_WINDOW, deadline)
            while time.monotonic() < window:
                try:
                    data, src = sock.recvfrom(2048)
                except TimeoutError:
                    continue
                if len(data) != len(FILTER_PREFIX) + len(token):
                    continue
                if not data.startswith(FILTER_PREFIX):
                    continue
                if data[len(FILTER_PREFIX):] != token:
                    continue
                for label, addr in labels.items():
                    if tuple(src[:2]) == tuple(addr):
                        received[label] += 1
            if received['same_tuple']:
                break
    finally:
        # Reserve this tuple until every probe finishes; a reused local port reuses NAT state.
        _HELD.append(sock)
    return {'local_port': local, 'open_packets': opens, 'received': received}


def allocation_probe(cfg, deadline):
    """Eight fresh sockets kept open while measuring, so local ports stay distinct."""
    socks = []
    observations = []
    try:
        for _ in range(cfg['allocation_samples']):
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.bind((cfg['client_ip'], 0))
            socks.append(sock)
            entry = {'local_port': sock.getsockname()[1]}
            try:
                _ip, external = stun_query(sock, (cfg['observer_a'], cfg['stun_port']),
                                           deadline, attempts=1, timeout=STUN_TIMEOUT,
                                           public=cfg['public'])
                entry['external_port'] = external
            except (OSError, ValueError) as exc:
                entry['error'] = str(exc)
            observations.append(entry)
    finally:
        for sock in socks:
            sock.close()
    return {'samples': observations,
            'summary': allocation_summary(observations, cfg['allocator'])}


def axis_selfcheck(cfg, deadline):
    """Run the existing axis-selfcheck in-process; it must not become another child."""
    slice_seconds = min(AXIS_TIMEOUT, deadline - time.monotonic())
    if slice_seconds < 1:
        return {'exit': None, 'ok': None, 'skipped': 'not enough remaining budget'}
    stdout, stderr = io.StringIO(), io.StringIO()
    argv = [cfg['axis'], '--expect', cfg['mapping'], '--host-a', cfg['observer_a'],
            '--host-b', cfg['observer_b'], '--stun-port', str(cfg['stun_port'])]
    saved = sys.argv
    exit_code, error = None, None

    def interrupt(*_args):
        raise TimeoutError('axis self-check exceeded its slice')

    previous = signal.signal(signal.SIGALRM, interrupt)
    signal.alarm(max(round(slice_seconds), 1))
    try:
        sys.argv = argv
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            runpy.run_path(cfg['axis'], run_name='__main__')
        exit_code = 0
    except SystemExit as exc:
        exit_code = exc.code if isinstance(exc.code, int) else (0 if exc.code is None else 1)
    except TimeoutError as exc:
        error = str(exc)
    except (OSError, RuntimeError, ValueError) as exc:
        error = f'{type(exc).__name__}: {exc}'
    finally:
        sys.argv = saved
        signal.alarm(0)
        signal.signal(signal.SIGALRM, previous)
        rearm_worker_alarm()
    return {'exit': exit_code, 'ok': exit_code == 0 and error is None,
            'stdout': stdout.getvalue().strip()[-200:],
            'stderr': stderr.getvalue().strip()[-200:], 'error': error}


def worker_client(cfg):
    _ALARM.update(started=time.monotonic(), limit=cfg['alarm'])
    deadline = time.monotonic() + cfg['budget']
    result = {'role': 'client', 'mapping': None, 'filtering': None,
              'allocation': None, 'axis_selfcheck': None, 'error': None}
    steps = (('mapping', mapping_probe), ('filtering', filtering_probe),
             ('allocation', allocation_probe), ('axis_selfcheck', axis_selfcheck))
    try:
        for name, step in steps:
            try:
                result[name] = step(cfg, deadline)
            except (OSError, ValueError, RuntimeError) as exc:
                result[name] = {'error': f'{type(exc).__name__}: {exc}'}
    finally:
        # The result is printed even when the worker's own alarm fires, so the
        # parent gets the observations already made instead of only a timeout.
        while _HELD:
            try:
                _HELD.pop().close()
            except OSError:
                pass
        print(json.dumps(result), flush=True)


def worker_observer(cfg):
    """Four real STUN listeners, each bound to its own address explicitly."""
    stun = load_module(cfg['stun'], 'mesh_nat_stun')
    sockets, by_addr = {}, {}
    for host, port in cfg['binds']:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((host, port))
        sockets[sock.fileno()] = sock
        by_addr[(host, port)] = sock
    served = {f'{host}:{port:d}': 0 for host, port in cfg['binds']}
    sent = {'same_tuple': 0, 'same_ip_other_port': 0, 'other_ip': 0}
    opens = 0
    try:
        print('ready', flush=True)
        stdin = sys.stdin.buffer
        while True:
            try:
                ready, _, _ = select.select([stdin] + list(sockets.values()), [], [], 0.5)
            except InterruptedError:
                continue
            for item in ready:
                if item is stdin:
                    if not stdin.read(1):
                        raise SystemExit(0)
                    continue
                host, port = item.getsockname()[:2]
                try:
                    data, src = item.recvfrom(2048)
                except OSError:
                    continue
                if len(data) >= 20:
                    mtype, _mlen, cookie = struct.unpack('>HHI', data[:8])
                    if mtype == BINDING_REQUEST and cookie == MAGIC:
                        body = (stun.attr_xor_mapped(src[0], src[1])
                                + stun.attr_mapped(src[0], src[1]))
                        item.sendto(struct.pack('>HHI', BINDING_SUCCESS, len(body), MAGIC)
                                    + data[8:20] + body, src)
                        key = f'{host}:{port:d}'
                        if key in served:
                            served[key] += 1
                        continue
                if not data.startswith(OPEN_PREFIX):
                    continue
                token = data[len(OPEN_PREFIX):]
                if not token:
                    continue
                opens += 1
                for label, address in cfg['filter_sources']:
                    target = by_addr.get(tuple(address))
                    if target is None:
                        continue
                    try:
                        target.sendto(FILTER_PREFIX + token, src)
                    except OSError:
                        continue
                    sent[label] += 1
    finally:
        for sock in sockets.values():
            sock.close()
        print(json.dumps({'role': 'observer', 'stun': served,
                          'filtering': {'opens': opens, 'sent': sent,
                                        'sent_total': sum(sent.values())}}), flush=True)


def worker_nat(cfg):
    usernat = load_module(cfg['usernat'], 'mesh_nat_usernat')
    args = argparse.Namespace(tun=cfg['tun'], public=cfg['public'], clients=cfg['clients'],
                              block_udp=False, mapping=cfg['mapping'],
                              filtering=cfg['filtering'], alloc=cfg['allocator'])
    nat = usernat.Nat(args)
    print('ready', flush=True)
    nat.run()


def base_report(mode):
    return {
        'status': 'FAIL',
        'mode': mode,
        'scope': {
            'cells': len(CELLS),
            'mapping_modes': list(MAPPINGS),
            'filtering_modes': list(FILTERINGS),
            'allocators': list(ALLOCS),
            'child_netns_per_cell': 3,
            'processes_per_cell': PROCESSES_PER_CELL,
            'client_subnet': CLIENT_CIDR,
            'nat_lan': NAT_LAN_CIDR,
            'nat_public': NAT_PUBLIC + '/24',
            'observer_addresses': [OBSERVER_A, OBSERVER_B],
            'stun_ports': [STUN_PORT, STUN_PORT + 1],
            'allocation_samples': ALLOCATION_SAMPLES,
            'default_route_installed': False,
            'netfilter_used': False,
            'named_netns_created': False,
            'mesh_protocol': False,
            'latency_measured': False,
            'throughput_measured': False,
            'public_network_used': False,
            # `random` used to try the local port first (port-preserving first),
            # so results taken before that change describe a different allocator
            # and are not comparable with what this driver measures.
            'allocator_history': 'random drew the local port first before this change; '
                                 'older measurements are not comparable',
        },
        'preflight': {},
        'cells': [],
        'source_sha256': source_hashes(),
        'mesh_protocol_tested': False,
        'latency_ms': None,
        'throughput_bytes_per_second': None,
        'controlled_public_relay_test_allowed': False,
        'public_deployment_allowed': False,
        'cleanup_complete': False,
        'host_network_mutated': False,
        'reason': None,
    }


def empty_cell(profile, status, classification, reason):
    parts = profile.split('-')
    if len(parts) != 3 or parts[0] not in MAPPINGS or parts[1] not in FILTERINGS \
            or parts[2] not in ALLOCS:
        raise ValueError(f'unknown cell profile {profile!r}')
    mapping, filtering, allocator = parts
    cell = dict.fromkeys(CELL_KEYS)
    cell.update({'profile': profile, 'mapping': mapping, 'filtering': filtering,
                 'allocator': allocator, 'status': status,
                 'classification': classification, 'reason': reason,
                 'preflight': {'executed': False}})
    return cell


def validate_report(report):
    errors = []
    for key in REPORT_KEYS:
        if key not in report:
            errors.append(f'missing key {key}')
    if report.get('status') not in EXIT:
        errors.append('status is not one of PASS/FAIL/BLOCKED/NOT_TESTED')
    for key in ('host_network_mutated', 'mesh_protocol_tested',
                'controlled_public_relay_test_allowed', 'public_deployment_allowed'):
        if report.get(key) is not False:
            errors.append(f'{key} must stay false')
    if report.get('latency_ms') is not None:
        errors.append('latency_ms must stay null (never measured here)')
    if report.get('throughput_bytes_per_second') is not None:
        errors.append('throughput_bytes_per_second must stay null (never measured here)')
    if not isinstance(report.get('cleanup_complete'), bool):
        errors.append('cleanup_complete must be a boolean')
    if not isinstance(report.get('scope'), dict):
        errors.append('scope must be an object')
    if not isinstance(report.get('source_sha256'), dict):
        errors.append('source_sha256 must be an object')
    cells = report.get('cells')
    if not isinstance(cells, list):
        errors.append('cells must be a list')
        return errors
    for cell in cells:
        if not isinstance(cell, dict):
            errors.append('every cell must be an object')
            continue
        for key in CELL_KEYS:
            if key not in cell:
                errors.append(f'cell {cell.get("profile")!r} misses {key}')
        if cell.get('status') not in ('PASS', 'FAIL', 'BLOCKED', 'NOT_TESTED'):
            errors.append(f'cell {cell.get("profile")!r} has an unknown status')
        if cell.get('status') == 'PASS' and cell.get('classification') is not None:
            errors.append(f'cell {cell.get("profile")!r} passed with a classification')
        if cell.get('status') == 'FAIL' and cell.get('classification') != 'INVALID_LAB':
            errors.append(f'cell {cell.get("profile")!r} failed without INVALID_LAB')
    return errors


def preflight_extra():
    problems = []
    checks = {'tun_device': os.path.exists('/dev/net/tun'),
              'python_alarm': hasattr(signal, 'alarm')}
    if not checks['tun_device']:
        problems.append('/dev/net/tun is missing, so the userspace NAT cannot open a TUN device')
    if not checks['python_alarm']:
        problems.append('signal.alarm is missing, so workers could not bound their lifetime')
    return {'checks': checks, 'problems': problems}


def wait_ready(process, label, timeout=READY_TIMEOUT):
    deadline = time.monotonic() + timeout
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise FIXTURE.Failure(f'{label} worker did not report readiness in {timeout:d}s')
        ready, _, _ = select.select([process.stdout.fileno()], [], [], remaining)
        if not ready:
            continue
        line = process.stdout.readline()
        if not line:
            raise FIXTURE.Failure(f'{label} worker exited before readiness: {FIXTURE.stderr_tail(process)}')
        if line.strip() == 'ready':
            return


def read_result(process, label, timeout):
    """Wait for the worker to exit within `timeout`, then read its result line.

    Waiting first (instead of polling the pipe) avoids the buffered-read problem
    where a line is already inside Python's buffer and `select` on the raw fd
    would never report it. A worker is bounded by its own alarm, so this wait
    cannot outlive the cell.
    """
    try:
        process.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        raise FIXTURE.Failure(f'{label} worker produced no result within {timeout:.0f}s')
    try:
        text = process.stdout.read() or ''
    except (OSError, ValueError):
        text = ''
    for line in reversed(text.splitlines()):
        if line.lstrip().startswith('{'):
            try:
                return json.loads(line)
            except ValueError:
                raise FIXTURE.Failure(f'{label} worker printed invalid JSON')
    raise FIXTURE.Failure(f'{label} worker exited without a result: {FIXTURE.stderr_tail(process)}')


def configure(holders, report):
    nat = holders['nat']
    if FIXTURE.netns_inode(nat['pid']) != nat['inode']:
        raise FIXTURE.Blocked('the NAT child namespace changed identity before setup')
    for role, argv in build_setup(holders['client']['pid'], holders['nat']['pid'],
                                  holders['observer']['pid']):
        run_setup(role, argv, holders)
    applied = write_sysctls(holders, SYSCTL_SOURCE, 'forwarding and reverse-path')
    if applied.get('ip_forward') != 1:
        raise FIXTURE.Failure(f'IPv4 forwarding inside the NAT child is {applied.get("ip_forward")!r}')
    if any(value != 0 for key, value in applied.items() if key.startswith('rp_filter')):
        raise FIXTURE.Failure(f'reverse-path filtering inside the NAT child is {applied!r}')
    expected = {'client': sorted(['lo', IF_CLIENT]),
                'nat': sorted(['lo', IF_NAT_LAN, IF_NAT_PUB]),
                'observer': sorted(['lo', IF_OBSERVER])}
    seen = {}
    for role, holder in holders.items():
        listing = FIXTURE.inspect(holder['pid'])
        seen[role] = listing
        if listing['links'] != expected[role]:
            raise FIXTURE.Failure(f'{role} child links are {listing["links"]!r}, '
                                  f'expected {expected[role]!r}')
        if listing['default_routes']:
            raise FIXTURE.Failure(f'{role} child has a default route: {listing["default_routes"]!r}')
    report['setup'] = {'kernel': applied,
                       'child_links': {role: listing['links'] for role, listing in seen.items()},
                       'default_routes': {role: listing['default_routes']
                                          for role, listing in seen.items()}}


def run_setup(role, argv, holders):
    result = FIXTURE.ns(holders[role]['pid'], argv)
    if result is None or result.returncode != 0:
        detail = (result.stderr or '').strip() if result is not None else ''
        if 'not permitted' in detail.lower():
            raise FIXTURE.Blocked(f'insufficient permission inside the {role} child: {detail[-160:]}')
        raise FIXTURE.Failure('setup command failed: {} {}'.format(' '.join(argv), detail[-160:]))
    return result


def write_sysctls(holders, source, what):
    nat = holders['nat']
    if FIXTURE.netns_inode(nat['pid']) != nat['inode']:
        raise FIXTURE.Blocked(f'the NAT child changed identity before writing {what}')
    written = FIXTURE.ns(nat['pid'], [sys.executable, '-c', source])
    if written is None or written.returncode != 0:
        detail = (written.stderr or '').strip()[-200:] if written is not None else ''
        raise FIXTURE.Failure(f'cannot set {what} inside the NAT child: ' + detail)
    try:
        return json.loads(written.stdout.strip().splitlines()[-1])
    except (ValueError, IndexError):
        raise FIXTURE.Failure(f'the NAT child did not confirm the {what} it wrote')


def activate_tun(holders, report):
    """Bring the NAT's own TUN interface up and clear its reverse-path knob."""
    for role, argv in build_tun_activation():
        run_setup(role, argv, holders)
    table = FIXTURE.ns(holders['nat']['pid'],
                       ['ip', 'route', 'show', 'table', str(ROUTE_TABLE)])
    if table is None or table.returncode != 0 or PUBLIC_CIDR not in table.stdout:
        detail = (table.stdout or '') + (table.stderr or '') if table is not None else ''
        raise FIXTURE.Failure(f'the NAT policy table does not route {PUBLIC_CIDR} into {TUN}: '
                              + detail.strip()[-160:])
    applied = write_sysctls(holders, TUN_SYSCTL_SOURCE, 'TUN reverse-path')
    if applied.get('rp_filter_tun') != 0:
        raise FIXTURE.Failure(f'reverse-path filtering on the NAT TUN is {applied!r}')
    listing = FIXTURE.inspect(holders['nat']['pid'])
    expected = sorted(['lo', IF_NAT_LAN, IF_NAT_PUB, TUN])
    if listing['links'] != expected:
        raise FIXTURE.Failure(f'the NAT child has {listing["links"]!r} after TUN activation, '
                              f'expected {expected!r}')
    if listing['default_routes']:
        raise FIXTURE.Failure(f'the NAT child has a default route: {listing["default_routes"]!r}')
    report['setup']['kernel'].update(applied)
    report['setup']['child_links']['nat'] = listing['links']
    report['setup']['default_routes']['nat'] = listing['default_routes']
    report['setup']['policy_table'] = table.stdout.splitlines()


def cell_configs(mapping, filtering, allocator):
    common = {'driver': DRIVER_PATH, 'alarm': WORKER_ALARM}
    nat = dict(common, role='worker_nat', usernat=USERNAT_PATH, tun=TUN,
               public=NAT_PUBLIC, clients=CLIENT_CIDR, mapping=mapping,
               filtering=filtering, allocator=allocator)
    observer = dict(common, role='worker_observer', stun=STUN_PATH,
                    binds=[list(addr) for addr in DESTS],
                    filter_sources=[[label, list(addr)] for label, addr in FILTER_SOURCES])
    client = dict(common, role='worker_client', client_ip=CLIENT_IP, public=NAT_PUBLIC,
                  dests=[list(dst) for dst in DESTS],
                  filter_sources=[[label, list(addr)] for label, addr in FILTER_SOURCES],
                  observer_a=OBSERVER_A, observer_b=OBSERVER_B, stun_port=STUN_PORT,
                  mapping=mapping, allocator=allocator,
                  allocation_samples=ALLOCATION_SAMPLES, budget=CLIENT_BUDGET,
                  axis=AXIS_PATH)
    return {'nat': nat, 'observer': observer, 'client': client}


def nat_trace(process):
    """Summarize the NAT's own lines after it exited.

    shortcut: the trace is read only after the worker is reaped, so a very chatty
    NAT could fill its pipe; a cell emits well under a hundred lines, upgrade to a
    bounded reader thread if that ever changes.
    """
    if process is None or process.poll() is None:
        return None
    try:
        text = process.stdout.read() or ''
    except (OSError, ValueError):
        return None
    lines = [line for line in text.splitlines() if line.startswith('NAT ')]
    return {'mapped': sum(' map ' in line for line in lines),
            'inbound_passed': sum(' PASS inbound' in line for line in lines),
            'inbound_dropped': sum(' DROP inbound' in line for line in lines),
            'outbound_dropped': sum(' DROP outbound' in line for line in lines)}


def assess_cell(report, client, observer, mapping, filtering, allocator):
    problems = []
    mapping_data = client.get('mapping') or {}
    observations = mapping_data.get('observations') or []
    verdict = mapping_verdict([entry.get('external_port') for entry in observations], mapping)
    report['mapping_observation'] = {
        'expected': mapping,
        'local_port': mapping_data.get('local_port'),
        'per_destination': observations,
        'external_ports': [entry.get('external_port') for entry in observations],
        'verdict': verdict,
    }
    if not verdict['ok']:
        problems.append(f'mapping {mapping} was not observed ({verdict["pattern"]})')

    filtering_data = client.get('filtering') or {}
    received = filtering_data.get('received') or {}
    sent = ((observer.get('filtering') or {}).get('sent')) or {}
    filter_verdict = filtering_verdict(received, sent, filtering)
    report['filtering_observation'] = {
        'expected': filtering,
        'open_packets': filtering_data.get('open_packets'),
        'received': received,
        'sent_by_observer': sent,
        'stun_served': observer.get('stun'),
        'verdict': filter_verdict,
    }
    if not filter_verdict['ok']:
        problems.append(f'filtering {filtering} was not observed (received {received!r}, observer sent {sent!r})')

    allocation_data = client.get('allocation') or {}
    summary = allocation_data.get('summary') or allocation_summary([], allocator)
    report['allocation_observation'] = {
        'expected': allocator,
        'samples': allocation_data.get('samples') or [],
        'summary': summary,
    }
    if summary.get('ok') is not True:
        problems.append(f'allocator {allocator} does not match its observation')

    axis = client.get('axis_selfcheck') or {}
    report['axis_selfcheck'] = axis
    # The axis self-check is supplementary and never replaces the four-destination
    # mapping or the filtering measurement above, but a cell where it did not run
    # or disagreed is not a pass.
    if axis.get('ok') is not True:
        problems.append('axis-selfcheck did not confirm {} (exit {!r}, skip {!r}, error {!r})'.format(
            mapping, axis.get('exit'), axis.get('skipped'), axis.get('error')))
    for step in ('mapping', 'filtering', 'allocation'):
        detail = (client.get(step) or {}).get('error')
        if detail:
            problems.append(f'{step} probe error: {detail}')
    if client.get('error'):
        problems.append(f'client worker error: {client["error"]}')
    return problems


def run_cell(profile, parent_inode):
    mapping, filtering, allocator = profile.split('-')
    report = empty_cell(profile, 'FAIL', 'INVALID_LAB', None)
    fixture = FIXTURE.Fixture()
    workers = {}
    holders = {}
    status, reason = 'PASS', None
    interrupted = False
    try:
        checks, problems = FIXTURE.preflight()
        extra = preflight_extra()
        report['preflight'] = {'fixture': checks, 'lab': extra['checks'],
                               'parent_links': checks.get('interfaces'), 'executed': True}
        problems = list(problems) + list(extra['problems'])
        if problems:
            raise FIXTURE.Blocked('; '.join(problems))
        for role in ('client', 'nat', 'observer'):
            holders[role] = FIXTURE.start_netns(fixture, parent_inode)
        inodes = {role: holder['inode'] for role, holder in holders.items()}
        if parent_inode in inodes.values() or len(set(inodes.values())) != 3:
            raise FIXTURE.Blocked(f'children are not three distinct anonymous netns: {inodes!r}')
        report['namespaces'] = {'parent_inode': parent_inode, 'child_inodes': inodes}
        configure(holders, report)

        configs = cell_configs(mapping, filtering, allocator)
        workers['nat'] = fixture.spawn(ns_argv(holders['nat']['pid'],
                                               [sys.executable, '-c', WORKER_SOURCE,
                                                json.dumps(configs['nat'])]))
        wait_ready(workers['nat'], 'NAT')
        activate_tun(holders, report)
        workers['observer'] = fixture.spawn(ns_argv(holders['observer']['pid'],
                                                    [sys.executable, '-c', WORKER_SOURCE,
                                                     json.dumps(configs['observer'])]),
                                           stdin=subprocess.PIPE)
        wait_ready(workers['observer'], 'observer')
        workers['client'] = fixture.spawn(ns_argv(holders['client']['pid'],
                                                 [sys.executable, '-c', WORKER_SOURCE,
                                                  json.dumps(configs['client'])]))
        client = read_result(workers['client'], 'client', RESULT_TIMEOUT)
        try:
            workers['observer'].stdin.close()
        except OSError:
            pass
        observer = read_result(workers['observer'], 'observer', OBSERVER_RESULT_TIMEOUT)
        # The observer's own count of what it really sent is what makes the
        # negative controls meaningful, so it is asserted before filtering.
        problems = assess_cell(report, client, observer, mapping, filtering, allocator)
        if problems:
            status, reason = 'FAIL', '; '.join(problems)
    except KeyboardInterrupt:
        status, reason = 'NOT_TESTED', 'cell interrupted by operator'
        interrupted = True
    except FIXTURE.Blocked as exc:
        status, reason = 'BLOCKED', str(exc)
    except FIXTURE.Failure as exc:
        status, reason = 'FAIL', str(exc)
    except OSError as exc:
        status, reason = 'FAIL', f'subprocess or socket error: {exc}'
    except (ValueError, RuntimeError, TypeError, KeyError, IndexError,
            subprocess.SubprocessError) as exc:
        status, reason = 'FAIL', f'unexpected error: {exc!r}'
    finally:
        for process in workers.values():
            if process.stdin is not None:
                try:
                    process.stdin.close()
                except OSError:
                    pass
        cleaned = FIXTURE.cleanup(fixture, None)
        report['nat_trace'] = nat_trace(workers.get('nat'))
        final_links = FIXTURE.netns_interfaces()
        leaked = [name for name in (IF_CLIENT, IF_NAT_LAN, IF_NAT_PUB, IF_OBSERVER, TUN)
                  if name in (final_links or [])]
        complete = bool(cleaned['reaped'] and cleaned['error'] is None
                        and not leaked and FIXTURE.interfaces_isolated(final_links))
        report['cleanup'] = {
            'processes_spawned': len(fixture.processes),
            'still_running': sum(1 for process in fixture.processes
                                 if process.poll() is None),
            'reaped': cleaned['reaped'], 'error': cleaned['error'],
            'parent_links': final_links, 'leaked_names': leaked,
            'parent_isolated': FIXTURE.interfaces_isolated(final_links),
            'complete': complete}
        if not complete and status in ('PASS', 'NOT_TESTED'):
            status, reason = 'FAIL', 'cleanup incomplete'
        elif not complete and reason:
            reason = f'{reason}; cleanup incomplete'
        elif not complete:
            reason = 'cleanup incomplete'

    if status == 'PASS':
        proof = filtering_trace(report['filtering_observation']['received'],
                                report['filtering_observation']['sent_by_observer'],
                                report['filtering_observation']['stun_served'],
                                report['nat_trace'], filtering)
        report['filtering_observation']['nat_trace_verdict'] = proof
        if not proof['ok']:
            status, reason = 'FAIL', 'NAT trace does not corroborate filtering delivery/drop counts'
    report['status'] = status
    report['classification'] = {'PASS': None, 'FAIL': 'INVALID_LAB',
                                'BLOCKED': 'INSUFFICIENT_PRIVILEGE',
                                'NOT_TESTED': 'INTERRUPTED'}[status]
    report['reason'] = reason
    if interrupted:
        _PROGRESS['interrupted_cell'] = report
        raise KeyboardInterrupt
    return report


def aggregate(cells):
    executed = [cell for cell in cells if cell['status'] != 'NOT_TESTED']
    failed = [cell['profile'] for cell in executed if cell['status'] == 'FAIL']
    blocked = [cell['profile'] for cell in executed if cell['status'] == 'BLOCKED']
    passed = [cell['profile'] for cell in executed if cell['status'] == 'PASS']
    missing = [cell['profile'] for cell in cells if cell['status'] == 'NOT_TESTED']
    if failed:
        return 'FAIL', 'cells failed: ' + ', '.join(failed)
    if blocked:
        return 'BLOCKED', 'cells blocked: ' + ', '.join(blocked)
    if missing:
        return 'NOT_TESTED', f'{len(passed):d}/{len(cells):d} cells passed; not run: ' + ', '.join(missing)
    return 'PASS', None


def run_matrix(selected):
    report = base_report('matrix')
    report['scope']['selected_cells'] = list(selected)
    report['scope']['partial_run'] = len(selected) != len(CELLS)
    _PROGRESS['report'] = report
    checks, problems = FIXTURE.preflight()
    extra = preflight_extra()
    report['preflight'] = {'fixture': checks, 'lab': extra['checks']}
    problems = list(problems) + list(extra['problems'])
    if problems:
        report['status'] = 'BLOCKED'
        report['reason'] = '; '.join(problems)
        report['cleanup_complete'] = True
        report['cells'] = [empty_cell(cell, 'NOT_TESTED', 'NOT_RUN',
                                     'not attempted: preflight blocked')
                           for cell in CELLS]
        return report
    parent_inode = FIXTURE.netns_inode('self')
    report['preflight']['parent_inode'] = parent_inode
    results = []
    for cell in CELLS:
        if cell not in selected:
            results.append(empty_cell(cell, 'NOT_TESTED', 'NOT_RUN',
                                      'not requested in this run'))
            continue
        results.append(run_cell(cell, parent_inode))
        # Published after every cell, so an interruption still reports what ran.
        report['cells'] = list(results)
    report['cells'] = results
    report['status'], report['reason'] = aggregate(results)
    executed = [cell for cell in results if cell['status'] != 'NOT_TESTED']
    report['cleanup_complete'] = bool(executed) and all(
        cell['cleanup'] and cell['cleanup']['complete'] for cell in executed)
    return report


def allocator_checks(failures):
    """Sequential vs random on fake sockets: no TUN, no namespace, no network."""
    from unittest.mock import patch
    usernat = load_module(USERNAT_PATH, 'mesh_nat_usernat_selftest')
    counter = {'fd': 100}

    class FakeSocket:
        def __init__(self, family, kind):
            self.family, self.kind = family, kind
            counter['fd'] += 1
            self._fd = counter['fd']

        def setsockopt(self, *args):
            pass

        def bind(self, addr):
            pass

        def fileno(self):
            return self._fd

        def close(self):
            pass

    def fake_nat(allocator):
        nat = usernat.Nat.__new__(usernat.Nat)
        nat.a = argparse.Namespace(alloc=allocator, public=NAT_PUBLIC)
        nat.socks, nat.byfd, nat.rec, nat.key2ep = {}, {}, {}, {}
        nat._next_port = 49152
        return nat

    with patch('socket.socket', FakeSocket):
        nat = fake_nat('sequential')
        try:
            ports = [nat.alloc(40000) for _ in range(3)]
        except RuntimeError as exc:
            failures.append(f'sequential allocator raised {exc!r}')
            ports = []
        if ports != [49152, 49153, 49154]:
            failures.append(f'sequential allocator produced {ports!r}, expected consecutive ports')
        blocked = fake_nat('sequential')
        blocked.socks[49152] = object()
        try:
            if blocked.alloc(40000) != 49153:
                failures.append('sequential allocator did not skip an already mapped port')
        except RuntimeError as exc:
            failures.append(f'sequential allocator gave up on a free port: {exc!r}')

    with patch('socket.socket', FakeSocket), patch('random.sample',
                                                   return_value=[45000, 45001]) as sample:
        nat = fake_nat('random')
        first = nat.alloc(40000)
        args = sample.call_args[0] if sample.call_args else None
    if first != 45000:
        failures.append(f'random allocator returned {first!r} instead of the first sampled candidate')
    if args != (range(32768, 60999), 4000):
        failures.append(f'random allocator sampled {args!r}, expected range(32768,60999) x4000')

    with patch('socket.socket', FakeSocket), patch('random.sample', return_value=[45000]):
        nat = fake_nat('random')
        nat.socks[45000] = object()
        try:
            nat.alloc(40001)
        except RuntimeError:
            pass
        else:
            failures.append('random allocator fell back to the local port when candidates were busy')

    with patch('socket.socket', FakeSocket):
        nat = fake_nat('random')
        port = nat.alloc(40000)
    if not 32768 <= port < 60999:
        failures.append(f'random allocator returned {port!r} outside its candidate range')
    try:
        with open(USERNAT_PATH) as handle:
            text = handle.read()
    except OSError:
        text = ''
    if 'cands = random.sample(range(32768, 60999), 4000)' not in text:
        failures.append('usernat random allocator lost its uniform candidate range')
    if '[lc] + random.sample' in text:
        failures.append('usernat random allocator still prefers the local port')


def stun_checks(failures):
    tid = bytes(range(12))
    mask = struct.pack('>I', MAGIC)
    external = ('192.168.170.2', 33333)
    port = struct.pack('>H', 33333 ^ (MAGIC >> 16))
    ip = bytes(byte ^ other for byte, other in zip(socket.inet_aton(external[0]), mask))
    body = struct.pack('>HH', 0x0020, 8) + b'\x00\x01' + port + ip
    good = struct.pack('>HHI', BINDING_SUCCESS, len(body), MAGIC) + tid + body
    src = (OBSERVER_A, STUN_PORT)
    try:
        if parse_stun_reply(good, src, tid, expect_src=src, expect_public=external[0]) != external:
            failures.append('strict STUN parser did not return the reported address')
    except ValueError as exc:
        failures.append(f'strict STUN parser rejected a valid reply: {exc}')
    bad_cases = {
        'wrong source': (good, (OBSERVER_B, STUN_PORT), tid),
        'short header': (good[:12], src, tid),
        'wrong type': (struct.pack('>HHI', BINDING_REQUEST, len(body), MAGIC) + tid + body, src, tid),
        'wrong cookie': (struct.pack('>HHI', BINDING_SUCCESS, len(body), 0) + tid + body, src, tid),
        'wrong tid': (good, src, b'\x00' * 12),
        'lying length': (struct.pack('>HHI', BINDING_SUCCESS, 99, MAGIC) + tid + body, src, tid),
        'no mapped address': (struct.pack('>HHI', BINDING_SUCCESS, 0, MAGIC) + tid, src, tid),
        'trailing byte': (struct.pack('>HHI', BINDING_SUCCESS, len(body) + 1, MAGIC) + tid + body + b'\x00', src, tid),
        'duplicate mapped address': (struct.pack('>HHI', BINDING_SUCCESS, len(body) * 2, MAGIC) + tid + body * 2, src, tid),
    }
    for name, (data, source, transaction) in bad_cases.items():
        try:
            parse_stun_reply(data, source, transaction, expect_src=src)
        except ValueError:
            continue
        failures.append(f'strict STUN parser accepted a reply with {name}')
    try:
        parse_stun_reply(good, src, tid, expect_public='10.0.0.9')
    except ValueError:
        pass
    else:
        failures.append('strict STUN parser accepted an external address that is not the NAT public one')


def judging_checks(failures):
    eim = [40001, 40001, 40001, 40001]
    adm = [40001, 40001, 40002, 40002]
    edm = [40001, 40002, 40003, 40004]
    mixed = [40001, 40001, 40002, 40003]
    cases = [
        (eim, 'EIM', True), (adm, 'ADM', True), (edm, 'EDM', True),
        (eim, 'ADM', False), (eim, 'EDM', False), (adm, 'EIM', False),
        (edm, 'ADM', False), (mixed, 'EDM', False), (mixed, 'ADM', False),
        ([40001, None, 40001, 40001], 'EIM', False),
    ]
    for ports, expected, want in cases:
        if mapping_verdict(ports, expected)['ok'] != want:
            failures.append(f'mapping verdict misjudged {ports!r} as {expected}')
    try:
        mapping_verdict(eim, 'EIM4')
    except ValueError:
        pass
    else:
        failures.append('mapping verdict accepted an unknown mode')
    all_three = {'same_tuple': 1, 'same_ip_other_port': 1, 'other_ip': 1}
    same_ip = {'same_tuple': 1, 'same_ip_other_port': 1, 'other_ip': 0}
    only_tuple = {'same_tuple': 1, 'same_ip_other_port': 0, 'other_ip': 0}
    sent = {'same_tuple': 1, 'same_ip_other_port': 1, 'other_ip': 1}
    filter_cases = [
        (all_three, 'EIF', True), (all_three, 'ADF', False), (all_three, 'EDF', False),
        (same_ip, 'ADF', True), (same_ip, 'EIF', False), (same_ip, 'EDF', False),
        (only_tuple, 'EDF', True), (only_tuple, 'ADF', False),
        ({'same_tuple': 0, 'same_ip_other_port': 1, 'other_ip': 1}, 'EIF', False),
    ]
    for received, expected, want in filter_cases:
        if filtering_verdict(received, sent, expected)['ok'] != want:
            failures.append(f'filtering verdict misjudged {received!r} as {expected}')
    for bad_mode in ('EIF4', '', 'eif'):
        try:
            filtering_verdict(all_three, sent, bad_mode)
        except ValueError:
            continue
        failures.append(f'filtering verdict accepted the unknown mode {bad_mode!r}')
    for mode, received in [('EIF', all_three), ('ADF', same_ip), ('EDF', only_tuple)]:
        drops = 3 - len(filtering_expected(mode))
        trace = {'inbound_dropped': drops, 'inbound_passed': 4 + sum(received.values())}
        if not filtering_trace(received, sent, {'stun': 4}, trace, mode)['ok']:
            failures.append('filter trace rejected corroborated counts')
        if filtering_trace(received, sent, {'stun': 4}, None, mode)['ok']:
            failures.append('filter trace accepted missing NAT evidence')
        lost = dict(trace, inbound_dropped=drops + 1)
        if filtering_trace(received, sent, {'stun': 4}, lost, mode)['ok']:
            failures.append('filter trace accepted mismatched drops')
        lost = dict(trace, inbound_passed=trace['inbound_passed'] + 1)
        if filtering_trace(received, sent, {'stun': 4}, lost, mode)['ok']:
            failures.append('filter trace accepted loss after NAT forwarding')
    unsent = {'same_tuple': 1, 'same_ip_other_port': 0, 'other_ip': 0}
    if filtering_verdict(only_tuple, unsent, 'EDF')['ok']:
        failures.append('filtering verdict accepted a negative control the observer never sent')
    if filtering_verdict(only_tuple, sent, 'EDF')['positive_control'] is not True:
        failures.append('filtering verdict lost the same-tuple positive control')

    sequential = [{'local_port': 5000 + i, 'external_port': 49152 + i} for i in range(8)]
    if not allocation_summary(sequential, 'sequential')['ok']:
        failures.append('sequential allocation summary rejected consecutive ports')
    skipped = [{'local_port': 5000 + i, 'external_port': 49152 + i + (1 if i > 3 else 0)}
               for i in range(8)]
    if allocation_summary(skipped, 'sequential')['ok']:
        failures.append('sequential allocation summary accepted a non-consecutive run')
    random_ports = [{'local_port': 5000 + i, 'external_port': 40000 + 7 * i} for i in range(8)]
    if not allocation_summary(random_ports, 'random')['ok']:
        failures.append('random allocation summary rejected distinct in-range ports')
    duplicated = [{'local_port': 5000 + i, 'external_port': 40000} for i in range(8)]
    if allocation_summary(duplicated, 'random')['ok']:
        failures.append('random allocation summary accepted one repeated external port')
    out_of_range = [{'local_port': 5000 + i, 'external_port': 12000 + i} for i in range(8)]
    if allocation_summary(out_of_range, 'random')['ok']:
        failures.append('random allocation summary accepted ports outside the candidate range')
    for bad_mode in ('randomish', ''):
        try:
            allocation_summary(sequential, bad_mode)
        except ValueError:
            continue
        failures.append(f'allocation summary accepted the unknown allocator {bad_mode!r}')


def report_checks(failures):
    report = base_report('self-test')
    if validate_report(report):
        failures.append(f'base report is invalid: {validate_report(report)!r}')
    for key, value in (('status', 'OK'), ('mesh_protocol_tested', True),
                       ('latency_ms', 1.0), ('throughput_bytes_per_second', 1.0),
                       ('host_network_mutated', True),
                       ('controlled_public_relay_test_allowed', True),
                       ('public_deployment_allowed', True),
                       ('cleanup_complete', 'yes')):
        if not validate_report(dict(report, **{key: value})):
            failures.append(f'report with {key}={value!r} was accepted')
    if not validate_report({key: report[key] for key in ('status', 'mode')}):
        failures.append('report missing keys was accepted')
    passing = empty_cell(CELLS[0], 'PASS', None, None)
    failing = empty_cell(CELLS[0], 'FAIL', 'INVALID_LAB', 'x')
    if validate_report(dict(report, cells=[passing])):
        failures.append('a valid passing cell was rejected')
    if validate_report(dict(report, cells=[failing])):
        failures.append('a valid failing cell was rejected')
    for bad in (empty_cell(CELLS[0], 'OK', None, None),
                empty_cell(CELLS[0], 'FAIL', None, None),
                empty_cell(CELLS[0], 'PASS', 'INVALID_LAB', None),
                {'profile': CELLS[0], 'status': 'PASS'}):
        if not validate_report(dict(report, cells=[bad])):
            failures.append(f'report with cell {bad!r} was accepted')
    leaked = json.dumps(empty_cell(CELLS[0], 'PASS', None, None))
    for word in ('token', 'payload', 'lc=', 'nonce'):
        if word in leaked:
            failures.append(f'cell report schema exposes {word!r}')
    if sorted(EXIT) != ['BLOCKED', 'FAIL', 'NOT_TESTED', 'PASS']:
        failures.append('exit code map is incomplete')
    if EXIT['PASS'] != 0 or EXIT['FAIL'] == 0 or EXIT['BLOCKED'] == 0 or EXIT['NOT_TESTED'] == 0:
        failures.append('only PASS may exit 0')


def topology_checks(failures):
    if FIXTURE.MAX_PROCESSES < PROCESSES_PER_CELL:
        failures.append(f'the fixture process budget {FIXTURE.MAX_PROCESSES:d} '
                        f'is below the {PROCESSES_PER_CELL:d} a cell needs')
    if len(CELLS) != 18 or len(set(CELLS)) != 18:
        failures.append('the cell matrix must be 18 unique cells')
    for profile in CELLS:
        parts = profile.split('-')
        if parts[0] not in MAPPINGS or parts[1] not in FILTERINGS or parts[2] not in ALLOCS:
            failures.append(f'cell {profile!r} does not parse into three known axes')
    commands = build_setup(0, 0, 0)
    for role, argv in commands:
        if role not in ('client', 'nat', 'observer'):
            failures.append(f'setup command targets unknown role {role!r}')
        joined = ' '.join(argv)
        for token in FIXTURE.BANNED_TOKENS:
            if token in joined:
                failures.append(f'setup command uses banned token {token!r}')
        if 'default' in argv:
            failures.append(f'setup command installs something default: {joined}')
    roles = {role for role, _argv in commands}
    if 'parent' in roles:
        failures.append('setup commands must never target the parent netns')
    for role, argv in commands:
        if 'table' in argv and role != 'nat':
            failures.append('only the NAT child may use the policy table')
        if 'type' in argv and 'veth' in argv and role != 'nat':
            failures.append('both veth pairs must be created inside the NAT child')
    for name, source in (('worker', WORKER_SOURCE), ('kernel', SYSCTL_SOURCE),
                         ('tun-kernel', TUN_SYSCTL_SOURCE)):
        for token in FIXTURE.BANNED_TOKENS:
            if token in source:
                failures.append(f'{name} source uses banned token {token!r}')
    for role, argv in build_tun_activation():
        if role != 'nat':
            failures.append(f'the policy table must only be touched inside the NAT child: {argv!r}')
        joined = ' '.join(argv)
        for token in FIXTURE.BANNED_TOKENS:
            if token in joined:
                failures.append(f'TUN activation uses banned token {token!r}')
    for role in ('worker_nat', 'worker_observer', 'worker_client'):
        if role not in globals():
            failures.append(f'{role} entry point is missing')
    if WORKER_ALARM < CLIENT_BUDGET + 2:
        failures.append('a worker alarm could fire while its own budget is still valid')
    # A cell must finish inside the namespace holders' own lifetime, otherwise the
    # holders would exit under the workers and the cell would only look broken.
    worst_case = WORKER_ALARM + OBSERVER_RESULT_TIMEOUT + 4
    if worst_case > FIXTURE.HOLDER_LIFETIME:
        failures.append(f'a slow cell needs up to {worst_case:d}s but a namespace holder '
                        f'only lives {FIXTURE.HOLDER_LIFETIME:d}s')
    if json.loads(json.dumps(cell_configs('EIM', 'EIF', 'random')))['client']['mapping'] != 'EIM':
        failures.append('worker configuration does not round-trip through JSON')


def build_parser():
    parser = argparse.ArgumentParser(description='isolated 18-cell NAT axes matrix')
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--self-test', action='store_true',
                      help='check the pure gates, judging helpers and report schema only')
    mode.add_argument('--matrix', action='store_true',
                      help='measure every requested cell in three owned anonymous netns')
    parser.add_argument('--cell', action='append', choices=list(CELLS), default=None,
                        help='measure only this cell (repeatable); the rest stay NOT_TESTED')
    return parser


def input_checks(failures):
    """Reject malformed input instead of guessing: bad profiles, cells and flags."""
    for bad in ('EIM-EIF', 'EIM-EIF-sequential-extra', 'eim-EIF-sequential', '', 'EIM-EIF-1'):
        try:
            empty_cell(bad, 'PASS', None, None)
        except ValueError:
            continue
        failures.append(f'cell factory accepted the malformed profile {bad!r}')
    parser = build_parser()
    bad_invocations = ([], ['--matrix', '--cell', 'EIM-EIF'], ['--matrix', '--self-test'],
                       ['--run'], ['--matrix', '--public', '1.2.3.4'])
    rejected = 0
    for bad_argv in bad_invocations:
        try:
            with contextlib.redirect_stderr(io.StringIO()):
                parser.parse_args(bad_argv)
        except SystemExit:
            rejected += 1
    if rejected != len(bad_invocations):
        failures.append(f'the CLI accepted {len(bad_invocations) - rejected:d} malformed invocations')
    accepted = parser.parse_args(['--matrix', '--cell', CELLS[0]])
    if accepted.cell != [CELLS[0]] or accepted.self_test:
        failures.append('the CLI did not accept one valid --cell selection')
    if parser.parse_args(['--matrix']).cell is not None:
        failures.append('the CLI invented a cell selection that was not given')
    if parser.parse_args(['--self-test']).matrix:
        failures.append('--self-test also enabled the matrix')


def interrupt_checks(failures):
    """An interrupted in-flight cell keeps its cleanup proof, never a PASS."""
    from unittest.mock import patch
    cell = empty_cell(CELLS[0], 'NOT_TESTED', 'INTERRUPTED', 'operator stopped cell')
    cell['cleanup'] = {'complete': True}
    progress = {'report': base_report('matrix'), 'interrupted_cell': cell}

    def interrupted(_selected):
        raise KeyboardInterrupt

    output = io.StringIO()
    with patch.dict(globals(), {'run_matrix': interrupted, '_PROGRESS': progress}), \
            contextlib.redirect_stdout(output):
        code = main(['--matrix'])
    report = json.loads(output.getvalue())
    if code != EXIT['NOT_TESTED'] or not report['cleanup_complete']:
        failures.append('interruption lost in-flight cleanup proof or became PASS')
    if report['cells'][0]['classification'] != 'INTERRUPTED':
        failures.append('interruption discarded current cell')


def self_test():
    failures = []
    for name, check in (('stun', stun_checks), ('judging', judging_checks),
                        ('report', report_checks), ('topology', topology_checks),
                        ('input', input_checks), ('allocator', allocator_checks),
                        ('interrupt', interrupt_checks)):
        try:
            check(failures)
        except (OSError, ValueError, RuntimeError, TypeError, KeyError) as exc:
            failures.append(f'{name} self-test raised {exc!r}')
    return failures


def main(argv):
    parser = build_parser()
    args = parser.parse_args(argv)
    interrupted = False

    if args.self_test:
        if args.cell:
            parser.error('--cell only applies to --matrix')
        failures = self_test()
        report = base_report('self-test')
        report['status'] = 'PASS' if not failures else 'FAIL'
        report['reason'] = None if not failures else '; '.join(failures)
        report['cleanup_complete'] = True
    else:
        selected = tuple(args.cell) if args.cell else CELLS
        try:
            report = run_matrix(selected)
        except KeyboardInterrupt:
            # SIGTERM is turned into KeyboardInterrupt, so the per-cell finally
            # already reaped its own children before we get here.
            interrupted = True
            report = _PROGRESS.get('report') or base_report('matrix')
        if interrupted:
            done = {cell['profile']: cell for cell in report.get('cells') or []}
            active = _PROGRESS.get('interrupted_cell')
            if active is not None:
                done[active['profile']] = active
            report['cells'] = [done.get(profile) or empty_cell(
                profile, 'NOT_TESTED', 'NOT_RUN', 'not run: the matrix was interrupted')
                for profile in CELLS]
            status, reason = aggregate(report['cells'])
            report['status'] = 'FAIL' if status == 'FAIL' else 'NOT_TESTED'
            report['reason'] = 'interrupted before the run finished' + (
                f'; {reason}' if reason else '')
            executed = [cell for cell in report['cells'] if cell.get('cleanup') is not None]
            report['cleanup_complete'] = bool(executed) and all(
                cell.get('cleanup') and cell['cleanup']['complete'] for cell in executed)
        problems = validate_report(report)
        if problems:
            report['status'] = 'FAIL'
            report['reason'] = 'report schema invalid: ' + '; '.join(problems)
    print(json.dumps(report, indent=2, sort_keys=True))
    return EXIT[report['status']]


def interrupt_on_signal(*_args):
    """Turn SIGTERM into the same unwind path as Ctrl-C, so finally blocks run."""
    raise KeyboardInterrupt


if __name__ == '__main__':
    signal.signal(signal.SIGTERM, interrupt_on_signal)
    sys.exit(main(sys.argv[1:]))
