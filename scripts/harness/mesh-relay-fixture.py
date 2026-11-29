#!/usr/bin/env python3
"""Single cell: EIM/EIF/sequential dual NAT in front of one routed relay.

Five anonymous, owned holder namespaces carry the whole cell; nothing is named,
nothing has a default route and no host service is touched:

  client A 10.77.0.2/30 --ca0/na0-- NAT_A 10.77.0.1/30 + 192.168.170.2/24
      --pa0/ra0-- R (192.168.170.10/24,.170.11 + 192.168.171.10/24,.171.11)
  client B 10.78.0.2/30 --cb0/nb0-- NAT_B 10.78.0.1/30 + 192.168.171.2/24
      --pb0/rb0-- (the same R)

R never enables IPv4 forwarding, so the two public /24s are not kernel-routed into
each other: an A->B packet has to be relayed by the R Node, and neither NAT may
reach the other's subnet directly. Each client has exactly one route, to its own
NAT's public /24 via its own NAT.

The cell proves its environment first (both NATs are really EIM/EIF/sequential,
each side's four STUN listeners and three filter sources are really served, each
NAT trace corroborates its own side) and reaps the observer. Then three
`network-fixture --json nat_relay` Actors (A and B behind their NATs, R routed with two
bound sockets) and one independent AF_PACKET witness inside R's namespace run
together. The witness never sees a key, a HopTag value or a raw payload; the
harness re-derives every pair from its 32 records and crosses its totals with the
Actors' own counts instead of trusting either side alone.

This is one cell, not the 18-cell dual-NAT matrix: `--self-test` simulates every
judge and creates no namespace and no process, `--smoke` runs the cell once.

    unshare --user --map-root-user --mount --net \
      python3 scripts/harness/mesh-relay-fixture.py --smoke

Give `--smoke` an outer `timeout` (120s is the hard ceiling this cell documents).
"""
import argparse
import contextlib
import hashlib
import importlib.util
import io
import ipaddress
import json
import os
import signal
import stat
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.abspath(os.path.join(HERE, os.pardir, os.pardir))
FIXTURE_PATH = os.path.join(HERE, 'mesh-fixture.py')
NAT_PATH = os.path.join(HERE, 'mesh-nat-fixture.py')
USERNAT_PATH = os.path.join(HERE, 'usernat.py')
AXIS_PATH = os.path.join(HERE, 'axis-selfcheck.py')
STUN_PATH = os.path.join(HERE, 'stun-server.py')
WITNESS_PATH = os.path.join(HERE, 'relay-witness.py')
DRIVER_PATH = os.path.abspath(__file__)


def load_module(path, name):
    """Load one known sibling file by path; nothing is searched for."""
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f'cannot load {path}')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


MATRIX = load_module(NAT_PATH, 'mesh_relay_matrix')
# Share exception identity as well as the already-verified helper implementation.
FIXTURE = MATRIX.FIXTURE
# The ENV workers (NAT, observer, four-axis client) are the already verified ones of
# the single-NAT driver. They read their behaviour from this file's path, so both
# drivers share one worker entry point and no measurement logic is duplicated.
WORKER_SOURCE = MATRIX.WORKER_SOURCE
worker_nat = MATRIX.worker_nat
worker_observer = MATRIX.worker_observer
worker_client = MATRIX.worker_client

SCENARIO = 'nat_relay'
WITNESS_SCENARIO = 'relay_witness'
ROLE_ENV = 'BEE_LAB_RELAY_ROLE'
ROLES = ('A', 'B', 'R')
COUNTS = 8  # synthetic inner packets per direction
RELAY_PORT = 47777
STUN_PORT = 3478
ROUTE_TABLE = 100
TUN = 'nat0'
IF_CLIENT_A, IF_LAN_A, IF_PUB_A, IF_RELAY_A = 'ca0', 'na0', 'pa0', 'ra0'
IF_CLIENT_B, IF_LAN_B, IF_PUB_B, IF_RELAY_B = 'cb0', 'nb0', 'pb0', 'rb0'
HOLDER_ROLES = ('client_a', 'nat_a', 'client_b', 'nat_b', 'relay')
SIDES = {
    'A': {'client_holder': 'client_a', 'nat_holder': 'nat_a',
          'client_ip': '10.77.0.2', 'client_cidr': '10.77.0.2/30',
          'lan': '10.77.0.1', 'lan_cidr': '10.77.0.1/30',
          'public': '192.168.170.2', 'public_cidr': '192.168.170.0/24',
          'other_cidr': '192.168.171.0/24',
          'observers': ('192.168.170.10', '192.168.170.11'),
          'client_if': IF_CLIENT_A, 'lan_if': IF_LAN_A,
          'public_if': IF_PUB_A, 'relay_if': IF_RELAY_A,
          'endpoint': ('192.168.170.10', RELAY_PORT)},
    'B': {'client_holder': 'client_b', 'nat_holder': 'nat_b',
          'client_ip': '10.78.0.2', 'client_cidr': '10.78.0.2/30',
          'lan': '10.78.0.1', 'lan_cidr': '10.78.0.1/30',
          'public': '192.168.171.2', 'public_cidr': '192.168.171.0/24',
          'other_cidr': '192.168.170.0/24',
          'observers': ('192.168.171.10', '192.168.171.11'),
          'client_if': IF_CLIENT_B, 'lan_if': IF_LAN_B,
          'public_if': IF_PUB_B, 'relay_if': IF_RELAY_B,
          'endpoint': ('192.168.171.10', RELAY_PORT)},
}


def side_dests(side):
    """The four STUN destinations of one side, in `mapping_verdict` order."""
    first, second = SIDES[side]['observers']
    return ((first, STUN_PORT), (first, STUN_PORT + 1),
            (second, STUN_PORT), (second, STUN_PORT + 1))


def side_sources(side):
    """The three inbound sources the observer really sends from, per side."""
    first, second = SIDES[side]['observers']
    return (('same_tuple', (first, STUN_PORT)),
            ('same_ip_other_port', (first, STUN_PORT + 1)),
            ('other_ip', (second, STUN_PORT)))


BINDS = tuple(side_dests('A') + side_dests('B'))
BIND_KEYS = tuple(f'{host}:{port:d}' for host, port in BINDS)
SIDE_BY_HOST = {host: side for side in ('A', 'B') for host in SIDES[side]['observers']}
FILTER_LABELS = ('same_tuple', 'same_ip_other_port', 'other_ip')
# Both NATs are the one frozen profile of this cell.
MAPPING, FILTERING, ALLOCATOR = 'EIM', 'EIF', 'sequential'
LOCAL_LINKS = (IF_CLIENT_A, IF_LAN_A, IF_PUB_A, IF_RELAY_A,
               IF_CLIENT_B, IF_LAN_B, IF_PUB_B, IF_RELAY_B, TUN)
# Registration accounting, checked before every spawn: five holders, two NATs, the
# observer, two sequential ENV clients, three Actors and the independent witness.
RELAY_CELL_REGISTRATIONS = len(HOLDER_ROLES) + 2 + 1 + 2 + len(ROLES) + 1  # 14
ENV_PEAK = len(HOLDER_ROLES) + 2 + 1 + 1  # 9: one ENV client at a time
RELAY_CELL_PEAK = len(HOLDER_ROLES) + 2 + len(ROLES) + 1  # 11: both NATs, the witness
RELAY_WORKER_ALARM = 30  # the two NATs and the ENV observer only
RELAY_HOLDER_LIFETIME = FIXTURE.HOLDER_LIFETIME  # 32s: holders outlive the whole cell
RELAY_MIN_REMAINING = 17  # remaining alarm required before any Actor starts
RELAY_ALARM = 14  # Actor exec wrapper; the Actor stops at its own 12s deadline
RELAY_DEADLINE_MS = MATRIX.PAIR_DEADLINE_MS
RELAY_RESULT_TIMEOUT = 15
RELAY_READY_TIMEOUT = 6
RELAY_BOUND_TIMEOUT = 6
RELAY_NEIGHBOR_TIMEOUT = 8
RELAY_CFG_MAX = 4096
RELAY_LINE_MAX = 64 << 10
RELAY_READY_MAX = 512
START_DOC = {'start': True}
# The witness bounds itself to 14s of capture; this wrapper only outlives that bound.
WITNESS_ALARM = 16
WITNESS_READY_TIMEOUT = 6
WITNESS_RESULT_TIMEOUT = 17
WITNESS_SCRIPT_MAX = 1 << 20
WITNESS_PAIRS = 16
WITNESS_RECORDS = 32
WITNESS_SCOPE = 'routed_relay_ciphertext_witness'
WITNESS_DIRECTIONS = ('A_to_B', 'B_to_A')
WITNESS_PHASES = ('ingress', 'egress')
WITNESS_RECORD_KEYS = frozenset(('direction', 'phase', 'counter', 'ttl', 'label',
                                 'wire_len', 'sha256'))
WITNESS_RESULT_KEYS = frozenset(('event', 'scenario_id', 'status', 'scope', 'records',
                                 'matched_pairs', 'captured_data', 'errors',
                                 'controlled_public_relay_test_allowed',
                                 'public_deployment_allowed', 'raw_bytes_logged'))
WITNESS_READY_KEYS = frozenset(('event', 'scenario_id', 'status'))
RELAY_READY_KEYS = frozenset(('event', 'scenario_id', 'role', 'public_key_hex'))
RELAY_BOUND_KEYS = frozenset(('event', 'scenario_id', 'role', 'socket', 'local_addrs',
                              'isolation'))
RELAY_NEIGHBOR_KEYS = frozenset(('event', 'scenario_id', 'role', 'node_id',
                                 'neighbor_epochs'))
RELAY_RESULT_COMMON = ('event', 'scenario_id', 'role', 'status', 'error_code', 'reason',
                       'node_id', 'peer_node_ids', 'neighbor_epochs', 'local_addrs',
                       'isolation', 'elapsed_ms', 'mode', 'mesh_protocol_tested', 'stats',
                       'resources', 'controlled_public_relay_test_allowed',
                       'public_deployment_allowed', 'session_epoch', 'session_count', 'socket')
RELAY_RESULT_ENDPOINT = ('session_epoch', 'session_count', 'path_active', 'sent',
                         'received', 'payload_verified', 'unique_sent_counters',
                         'unique_received_sequences', 'counter_contiguous',
                         'epoch_stable')
EXIT = dict(MATRIX.EXIT)  # PASS 0, FAIL 1, BLOCKED 2, NOT_TESTED 3
SOURCE_FILES = ('mesh-fixture.py', 'owned_runtime.py', 'mesh-nat-fixture.py', 'usernat.py',
                'axis-selfcheck.py', 'stun-server.py', 'relay-witness.py',
                'mesh-relay-fixture.py', 'crates/bee-node/examples/network-fixture/main.rs',
                'crates/bee-node/examples/network-fixture/relay.rs')
SOURCE_PATHS = {'mesh-fixture.py': FIXTURE_PATH, 'mesh-nat-fixture.py': NAT_PATH,
                'owned_runtime.py': os.path.join(HERE, 'owned_runtime.py'),
                'usernat.py': USERNAT_PATH, 'axis-selfcheck.py': AXIS_PATH,
                'stun-server.py': STUN_PATH, 'relay-witness.py': WITNESS_PATH,
                'mesh-relay-fixture.py': DRIVER_PATH,
                'crates/bee-node/examples/network-fixture/main.rs':
                    os.path.join(REPO_ROOT, 'crates/bee-node/examples/network-fixture/main.rs'),
                'crates/bee-node/examples/network-fixture/relay.rs':
                    os.path.join(REPO_ROOT, 'crates/bee-node/examples/network-fixture/relay.rs')}
REPORT_KEYS = ('status', 'mode', 'scenario_id', 'scope', 'preflight', 'source_sha256',
               'binary', 'witness_script', 'namespaces', 'setup', 'env', 'witness',
               'actors', 'cross', 'witness_verdict', 'witness_cross', 'budget',
               'nat_trace', 'nat_trace_business', 'cleanup', 'cleanup_complete',
               'host_network_mutated', 'mesh_protocol_tested',
               'controlled_public_relay_test_allowed', 'public_deployment_allowed',
               'latency_ms', 'throughput_bytes_per_second', 'classification', 'reason')

# One Actor: the role and the two owned inode facts are the only environment this
# wrapper adds, then it `execve`s the fixed artifact. No fork and no shell.
RELAY_SOURCE = (
    'import os, signal, sys\n'
    'binary, alarm, role, child, parent = sys.argv[1:6]\n'
    'signal.signal(signal.SIGALRM, signal.SIG_DFL)\n'
    'signal.alarm(int(alarm))\n'
    'env = dict(os.environ)\n'
    f'env["{ROLE_ENV}"] = role\n'
    'env["BEE_LAB_NODE_NETNS_INODE"] = child\n'
    'env["BEE_LAB_PARENT_NETNS_INODE"] = parent\n'
    'os.execve(binary, [binary, "--json", "nat_relay"], env)\n'
)

# The independent witness is the known adjacent script, started inside the R holder with
# the same two inode facts. It is told no key, endpoint or count it could fabricate.
WITNESS_SOURCE = (
    'import os, signal, sys\n'
    'script, alarm, child, parent = sys.argv[1:5]\n'
    'signal.signal(signal.SIGALRM, signal.SIG_DFL)\n'
    'signal.alarm(int(alarm))\n'
    'env = dict(os.environ)\n'
    'env["BEE_LAB_NODE_NETNS_INODE"] = child\n'
    'env["BEE_LAB_PARENT_NETNS_INODE"] = parent\n'
    'os.execve(sys.executable, [sys.executable, script, "--capture"], env)\n'
)


def sysctl_source(lan, public):
    """Kernel settings for one NAT child only.

    Fixed /proc/sys paths of the already verified owned child, no CLI tool and no write
    outside it. The TUN device exists only after the NAT opened it, so its reverse-path
    knob is written by `tun_sysctl_source` afterwards.
    """
    return (
        'import json\n'
        'targets = [\n'
        '    ("ip_forward", "/proc/sys/net/ipv4/ip_forward", "1"),\n'
        '    ("rp_filter_all", "/proc/sys/net/ipv4/conf/all/rp_filter", "0"),\n'
        '    ("rp_filter_default", "/proc/sys/net/ipv4/conf/default/rp_filter", "0"),\n'
        f'    ("rp_filter_lan", "/proc/sys/net/ipv4/conf/{lan}/rp_filter", "0"),\n'
        f'    ("rp_filter_public", "/proc/sys/net/ipv4/conf/{public}/rp_filter", "0"),\n'
        ']\n'
        'applied = {}\n'
        'for name, path, value in targets:\n'
        '    with open(path, "w") as handle:\n'
        '        handle.write(value)\n'
        '    with open(path) as handle:\n'
        '        applied[name] = int(handle.read().strip())\n'
        'print(json.dumps(applied))\n'
    )


def tun_sysctl_source():
    return (
        'import json\n'
        f'path = "/proc/sys/net/ipv4/conf/{TUN}/rp_filter"\n'
        'with open(path, "w") as handle:\n'
        '    handle.write("0")\n'
        'with open(path) as handle:\n'
        '    print(json.dumps({"rp_filter_tun": int(handle.read().strip())}))\n'
    )


FORWARDING_SOURCE = (
    'import json\n'
    'with open("/proc/sys/net/ipv4/ip_forward") as handle:\n'
    '    print(json.dumps({"ip_forward": int(handle.read().strip())}))\n'
)


# A new netns may inherit forwarding=1; explicitly disable it only in our owned R child.
DISABLE_RELAY_FORWARDING_SOURCE = (
    'with open("/proc/sys/net/ipv4/ip_forward", "w") as handle:\n'
    '    handle.write("0")\n'
) + FORWARDING_SOURCE


def sha256_file(path):
    try:
        with open(path, 'rb') as handle:
            return hashlib.sha256(handle.read()).hexdigest()
    except OSError:
        return None


def source_hashes():
    return {name: sha256_file(SOURCE_PATHS[name]) for name in SOURCE_FILES}


def witness_script_check(path):
    """The witness must be the known adjacent script of this tree, before any child exists."""
    result = {'path': path, 'size': None, 'sha256': None, 'ok': False, 'reason': None}
    try:
        info = os.stat(path)
    except OSError as exc:
        result['reason'] = f'relay witness is missing: {exc.strerror or exc}'
        return result
    result['size'] = info.st_size
    if not stat.S_ISREG(info.st_mode):
        result['reason'] = 'relay witness is not a regular file'
        return result
    if info.st_size <= 0 or info.st_size > WITNESS_SCRIPT_MAX:
        result['reason'] = (f'relay witness size {info.st_size:d} is outside '
                            f'1..{WITNESS_SCRIPT_MAX:d}')
        return result
    result['sha256'] = sha256_file(path)
    if result['sha256'] is None:
        result['reason'] = 'relay witness is unreadable'
        return result
    result['ok'] = True
    return result


def preflight_extra():
    """Lab facts this cell needs beyond the shared fixture gates."""
    problems = []
    checks = {'tun_device': os.path.exists('/dev/net/tun'),
              'python_alarm': hasattr(signal, 'alarm')}
    if not checks['tun_device']:
        problems.append('/dev/net/tun is missing, so the userspace NAT cannot open a TUN')
    if not checks['python_alarm']:
        problems.append('signal.alarm is missing, so workers could not bound their lifetime')
    return {'checks': checks, 'problems': problems}


def build_setup(pids):
    """Commands applied inside the five owned children, kept as data so --self-test scans them.

    Each veth pair is created inside its own NAT child and one end moved out, so the parent
    namespace keeps only `lo`. Every address is explicit; each client gets exactly one route,
    to its own NAT's public /24 via its own NAT. Nothing here enables forwarding on R.
    """
    commands = []
    for side in ('A', 'B'):
        cfg = SIDES[side]
        nat, client = cfg['nat_holder'], cfg['client_holder']
        commands += [
            (nat, ['ip', 'link', 'add', cfg['lan_if'], 'type', 'veth',
                   'peer', 'name', cfg['client_if']]),
            (nat, ['ip', 'link', 'set', cfg['client_if'], 'netns', str(pids[client])]),
            (nat, ['ip', 'link', 'add', cfg['public_if'], 'type', 'veth',
                   'peer', 'name', cfg['relay_if']]),
            (nat, ['ip', 'link', 'set', cfg['relay_if'], 'netns', str(pids['relay'])]),
            (nat, ['ip', 'addr', 'add', cfg['lan_cidr'], 'dev', cfg['lan_if']]),
            (nat, ['ip', 'addr', 'add', cfg['public'] + '/24', 'dev', cfg['public_if']]),
            (client, ['ip', 'addr', 'add', cfg['client_cidr'], 'dev', cfg['client_if']]),
            ('relay', ['ip', 'addr', 'add', cfg['observers'][0] + '/24',
                       'dev', cfg['relay_if']]),
            ('relay', ['ip', 'addr', 'add', cfg['observers'][1] + '/24',
                       'dev', cfg['relay_if']]),
            (nat, ['ip', 'link', 'set', 'lo', 'up']),
            (client, ['ip', 'link', 'set', 'lo', 'up']),
            (nat, ['ip', 'link', 'set', cfg['lan_if'], 'up']),
            (nat, ['ip', 'link', 'set', cfg['public_if'], 'up']),
            (client, ['ip', 'link', 'set', cfg['client_if'], 'up']),
            ('relay', ['ip', 'link', 'set', cfg['relay_if'], 'up']),
            (client, ['ip', 'route', 'add', cfg['public_cidr'], 'via', cfg['lan']]),
            (nat, ['ip', 'rule', 'add', 'iif', cfg['lan_if'], 'ipproto', 'udp',
                   'lookup', str(ROUTE_TABLE), 'pref', str(ROUTE_TABLE)]),
        ]
    commands.append(('relay', ['ip', 'link', 'set', 'lo', 'up']))
    return commands


def build_tun_activation(public_cidr):
    return [
        ('nat', ['ip', 'link', 'set', TUN, 'up']),
        ('nat', ['ip', 'route', 'add', public_cidr, 'dev', TUN, 'table', str(ROUTE_TABLE)]),
    ]


def ns_argv(holder, argv):
    return ['nsenter', '-t', str(holder['pid']), '-n'] + list(argv)


def run_in(holder, what, argv):
    """Run one command inside an owned holder, refusing a namespace that changed identity."""
    if holder['process'].poll() is not None:
        raise FIXTURE.Blocked(f'the {what} namespace holder exited before its command')
    if FIXTURE.netns_inode(holder['pid']) != holder['inode']:
        raise FIXTURE.Blocked(f'the {what} namespace changed identity before its command')
    result = FIXTURE.ns(holder['pid'], argv)
    if result is None or result.returncode != 0:
        detail = (result.stderr or '').strip() if result is not None else ''
        if 'not permitted' in detail.lower():
            raise FIXTURE.Blocked(f'insufficient permission inside the {what} child: '
                                  f'{detail[-160:]}')
        raise FIXTURE.Failure('setup command failed: {} {}'.format(
            ' '.join(argv), detail[-160:]))
    return result


def write_sysctls(holder, what, source):
    written = run_in(holder, what, [sys.executable, '-c', source])
    try:
        return json.loads(written.stdout.strip().splitlines()[-1])
    except (ValueError, IndexError):
        raise FIXTURE.Failure(f'the {what} child did not confirm what it wrote')


def read_forwarding(holder):
    written = run_in(holder, 'relay', [sys.executable, '-c', FORWARDING_SOURCE])
    try:
        return json.loads(written.stdout.strip().splitlines()[-1]).get('ip_forward')
    except (ValueError, IndexError, AttributeError):
        raise FIXTURE.Failure('the relay child did not report its forwarding knob')


def routes(holder, what):
    result = run_in(holder, what, ['ip', 'route', 'show'])
    return [line.split() for line in (result.stdout or '').splitlines() if line.strip()]


def route_present(holder, what, destination, gateway=None):
    for parts in routes(holder, what):
        if not parts or parts[0] != destination:
            continue
        if gateway is None:
            return True
        if 'via' in parts and parts[parts.index('via') + 1] == gateway:
            return True
    return False


def configure(holders, report):
    """Wire the five children and verify every interface, route and knob really took."""
    pids = {role: holder['pid'] for role, holder in holders.items()}
    for role, argv in build_setup(pids):
        run_in(holders[role], role, argv)
    setup = {'kernel': {}, 'child_links': {}, 'default_routes': {},
             'relay_forwarding': None}
    for side in ('A', 'B'):
        cfg = SIDES[side]
        nat = holders[cfg['nat_holder']]
        applied = write_sysctls(nat, f'NAT {side}',
                               sysctl_source(cfg['lan_if'], cfg['public_if']))
        if applied.get('ip_forward') != 1:
            raise FIXTURE.Failure(f'IPv4 forwarding inside NAT {side} is '
                                  f'{applied.get("ip_forward")!r}')
        if any(value != 0 for key, value in applied.items() if key.startswith('rp_filter')):
            raise FIXTURE.Failure(f'reverse-path filtering inside NAT {side} is {applied!r}')
        setup['kernel'][side] = applied
    expected = {'client_a': sorted(['lo', IF_CLIENT_A]),
                'nat_a': sorted(['lo', IF_LAN_A, IF_PUB_A]),
                'client_b': sorted(['lo', IF_CLIENT_B]),
                'nat_b': sorted(['lo', IF_LAN_B, IF_PUB_B]),
                'relay': sorted(['lo', IF_RELAY_A, IF_RELAY_B])}
    for role, holder in holders.items():
        listing = FIXTURE.inspect(holder['pid'])
        if listing['links'] != expected[role]:
            raise FIXTURE.Failure(f'{role} child links are {listing["links"]!r}, '
                                  f'expected {expected[role]!r}')
        if listing['default_routes']:
            raise FIXTURE.Failure(f'{role} child has a default route: '
                                  f'{listing["default_routes"]!r}')
        setup['child_links'][role] = listing['links']
        setup['default_routes'][role] = listing['default_routes']
    for side in ('A', 'B'):
        cfg = SIDES[side]
        client = holders[cfg['client_holder']]
        if not route_present(client, f'client {side}', cfg['public_cidr'], cfg['lan']):
            raise FIXTURE.Failure(f'client {side} has no route to {cfg["public_cidr"]} '
                                  f'via {cfg["lan"]}')
        if route_present(client, f'client {side}', cfg['other_cidr']):
            raise FIXTURE.Failure(f'client {side} can reach the other NAT subnet '
                                  f'{cfg["other_cidr"]} directly')
    setup['relay_forwarding_inherited'] = read_forwarding(holders['relay'])
    write_sysctls(holders['relay'], 'relay forwarding off', DISABLE_RELAY_FORWARDING_SOURCE)
    setup['relay_forwarding'] = read_forwarding(holders['relay'])
    if setup['relay_forwarding'] != 0:
        raise FIXTURE.Failure(f'the relay child has IPv4 forwarding '
                              f'{setup["relay_forwarding"]!r}, the two /24s would be routed')
    report['setup'] = setup


def activate_tun(holder, side, report):
    """Bring this NAT's own TUN device up and into its policy table, then verify it."""
    for _role, argv in build_tun_activation(SIDES[side]['public_cidr']):
        run_in(holder, f'NAT {side}', argv)
    table = run_in(holder, f'NAT {side}',
                   ['ip', 'route', 'show', 'table', str(ROUTE_TABLE)])
    if SIDES[side]['public_cidr'] not in (table.stdout or ''):
        raise FIXTURE.Failure(f'NAT {side} policy table does not route '
                              f'{SIDES[side]["public_cidr"]} into {TUN}')
    applied = write_sysctls(holder, f'NAT {side} TUN', tun_sysctl_source())
    if applied.get('rp_filter_tun') != 0:
        raise FIXTURE.Failure(f'reverse-path filtering on NAT {side} TUN is {applied!r}')
    cfg = SIDES[side]
    listing = FIXTURE.inspect(holder['pid'])
    expected = sorted(['lo', TUN, cfg['lan_if'], cfg['public_if']])
    if listing['links'] != expected:
        raise FIXTURE.Failure(f'NAT {side} has {listing["links"]!r} after TUN activation, '
                              f'expected {expected!r}')
    if listing['default_routes']:
        raise FIXTURE.Failure(f'NAT {side} has a default route: '
                              f'{listing["default_routes"]!r}')
    report['setup']['kernel'][side].update(applied)
    report['setup']['child_links'][cfg['nat_holder']] = listing['links']
    report['setup'].setdefault('policy_tables', {})[side] = (table.stdout or '').splitlines()


def nat_config(side):
    cfg = SIDES[side]
    return {'driver': DRIVER_PATH, 'alarm': RELAY_WORKER_ALARM, 'role': 'worker_nat',
            'usernat': USERNAT_PATH, 'tun': TUN, 'public': cfg['public'],
            'clients': cfg['client_cidr'], 'mapping': MAPPING, 'filtering': FILTERING,
            'allocator': ALLOCATOR}


def observer_config():
    """One observer, eight listeners: four per side, and each OPEN answered from its side."""
    return {'driver': DRIVER_PATH, 'alarm': RELAY_WORKER_ALARM, 'role': 'worker_observer',
            'stun': STUN_PATH, 'binds': [list(addr) for addr in BINDS],
            'filter_sources': [[label, list(addr)] for label, addr in side_sources('A')],
            'filter_sources_by_side': {side: [[label, list(addr)]
                                              for label, addr in side_sources(side)]
                                       for side in ('A', 'B')},
            'side_by_host': dict(SIDE_BY_HOST)}


def client_config(side):
    cfg = SIDES[side]
    return {'driver': DRIVER_PATH, 'alarm': MATRIX.WORKER_ALARM, 'role': 'worker_client',
            'client_ip': cfg['client_ip'], 'public': cfg['public'],
            'dests': [list(dst) for dst in side_dests(side)],
            'filter_sources': [[label, list(addr)] for label, addr in side_sources(side)],
            'observer_a': cfg['observers'][0], 'observer_b': cfg['observers'][1],
            'stun_port': STUN_PORT, 'mapping': MAPPING, 'allocator': ALLOCATOR,
            'allocation_samples': MATRIX.ALLOCATION_SAMPLES, 'budget': MATRIX.CLIENT_BUDGET,
            'axis': AXIS_PATH}


class Fixture:
    """Spawn gate of this one cell: a registration cap and a concurrent peak, both asserted."""

    def __init__(self):
        self.inner = FIXTURE.Fixture()
        self.seen = {'peak': 0}
        self.peak_limit = ENV_PEAK

    @property
    def processes(self):
        return self.inner.processes

    def spawn(self, argv, **kwargs):
        if len(self.processes) >= RELAY_CELL_REGISTRATIONS:
            raise FIXTURE.Failure('the dual-NAT relay cell registration budget is exhausted')
        if sum(item.poll() is None for item in self.processes) >= min(self.peak_limit, RELAY_CELL_PEAK):
            raise FIXTURE.Failure('the dual-NAT relay cell concurrent process budget is '
                                  'exhausted')
        process = self.inner.spawn(argv, **kwargs)
        self.seen['peak'] = max(self.seen['peak'],
                                sum(1 for item in self.processes if item.poll() is None))
        return process


def remaining_gate(started, now):
    """Every holder, both NATs and the observer must outlive a whole Actor stage."""
    problems = []
    detail = {}
    for name, (since, limit) in started.items():
        remaining = limit - (now - since)
        detail[name] = round(remaining, 1)
        if remaining < RELAY_MIN_REMAINING:
            problems.append(f'{name} has {remaining:.1f}s of its {limit:d}s left, under the '
                            f'{RELAY_MIN_REMAINING:d}s a business stage needs')
    return {'ok': not problems, 'problems': problems, 'remaining': detail}


def read_json_line(process, label, timeout, limit=None):
    line = MATRIX.read_marker(process, label, timeout, limit or RELAY_LINE_MAX)
    try:
        return json.loads(line), None
    except ValueError:
        return None, f'{label} is not JSON'


def actor_ready_verdict(line, role):
    """Strictly judge the one bootstrap ready line; the raw document is never archived."""
    if not isinstance(line, str) or len(line) > RELAY_READY_MAX or not line.endswith('\n'):
        return {'ok': False, 'problems': ['ready line is missing or over the length bound'],
                'public_key_hex': None}
    try:
        record = json.loads(line)
    except ValueError:
        return {'ok': False, 'problems': ['ready line is not JSON'], 'public_key_hex': None}
    if not isinstance(record, dict):
        return {'ok': False, 'problems': ['ready line is not an object'],
                'public_key_hex': None}
    problems = []
    if set(record) != RELAY_READY_KEYS:
        problems.append(f'ready keys are {sorted(record)!r}')
    if record.get('event') != 'ready':
        problems.append(f'ready event is {record.get("event")!r}')
    if record.get('scenario_id') != SCENARIO:
        problems.append(f'ready scenario_id is {record.get("scenario_id")!r}')
    if record.get('role') != role:
        problems.append(f'ready role is {record.get("role")!r}, not {role!r}')
    key = record.get('public_key_hex')
    if not MATRIX.pair_hex(key, 64):
        problems.append('public_key_hex is not 64 lowercase hex characters')
    return {'ok': not problems, 'problems': problems,
            'public_key_hex': key if not problems else None}


def parse_addresses(values):
    parsed = []
    for entry in values if isinstance(values, list) else []:
        try:
            host, port = str(entry).rsplit(':', 1)
            parsed.append((str(ipaddress.ip_address(host)), int(port)))
        except (ValueError, TypeError):
            parsed.append(None)
    return parsed


def relay_endpoints():
    return sorted([SIDES['A']['endpoint'], SIDES['B']['endpoint']])


def actor_bound_verdict(record, role, child_inode, parent_inode):
    """The `bound` barrier: R first with both fixed addresses, then each client privately."""
    problems = []
    if not isinstance(record, dict):
        return {'ok': False, 'problems': [f'Actor {role} reported no bound event']}
    if set(record) != RELAY_BOUND_KEYS:
        problems.append(f'Actor {role} bound keys are {sorted(record)!r}')
    if record.get('event') != 'bound':
        problems.append(f'Actor {role} bound event is {record.get("event")!r}')
    if record.get('scenario_id') != SCENARIO:
        problems.append(f'Actor {role} bound scenario_id is {record.get("scenario_id")!r}')
    if record.get('role') != role:
        problems.append(f'Actor {role} bound role is {record.get("role")!r}')
    addresses = parse_addresses(record.get('local_addrs'))
    if not isinstance(record.get('local_addrs'), list) or any(entry is None
                                                              for entry in addresses):
        problems.append(f'Actor {role} bound local_addrs is not an address array')
        addresses = [entry for entry in addresses if entry is not None]
    if role == 'R':
        if record.get('socket') not in (None, 0, 1):
            problems.append(f'R reported socket {record.get("socket")!r}')
        if sorted(addresses) != relay_endpoints():
            problems.append(f'R bound {sorted(addresses)!r}, not both relay endpoints')
    else:
        if record.get('socket') != 0:
            problems.append(f'Actor {role} bound on socket {record.get("socket")!r}, not 0')
        if len(addresses) != 1 or addresses[0][0] != SIDES[role]['client_ip'] \
                or not 1 <= addresses[0][1] <= 65535:
            problems.append(f'Actor {role} bound {addresses!r}, not one socket on '
                            f'{SIDES[role]["client_ip"]}')
    isolation = MATRIX.pair_isolation_verdict(record, child_inode, parent_inode)
    if not isolation['ok']:
        problems.extend(isolation['problems'])
    return {'ok': not problems, 'problems': problems, 'local_addrs': addresses}


def actor_neighbor_verdict(record, role, _child=None, _parent=None):
    """One `neighbor_ready` line: a public node id and the hop epochs of its peers."""
    problems = []
    if not isinstance(record, dict):
        return {'ok': False, 'problems': [f'Actor {role} reported no neighbor_ready event'],
                'node_id': None, 'neighbor_epochs': {}}
    if set(record) != RELAY_NEIGHBOR_KEYS:
        problems.append(f'Actor {role} neighbor_ready keys are {sorted(record)!r}')
    if record.get('event') != 'neighbor_ready':
        problems.append(f'Actor {role} neighbor_ready event is {record.get("event")!r}')
    if record.get('scenario_id') != SCENARIO:
        problems.append(f'Actor {role} neighbor_ready scenario_id is '
                        f'{record.get("scenario_id")!r}')
    if record.get('role') != role:
        problems.append(f'Actor {role} neighbor_ready role is {record.get("role")!r}')
    node_id = record.get('node_id')
    if not MATRIX.pair_hex(node_id, 64):
        problems.append(f'Actor {role} node_id is not 64 lowercase hex characters')
    peers = {'A': ('R',), 'B': ('R',), 'R': ('A', 'B')}[role]
    epochs = record.get('neighbor_epochs')
    if not isinstance(epochs, dict):
        problems.append(f'Actor {role} neighbor_epochs is not an object')
        epochs = {}
    elif set(epochs) != set(peers):
        problems.append(f'Actor {role} neighbor_epochs lists {sorted(epochs)!r}, expected '
                        f'{sorted(peers)!r}')
    for peer in peers:
        if not MATRIX.pair_hex(epochs.get(peer), 32):
            problems.append(f'Actor {role} hop epoch for {peer} is not 32 lowercase hex')
    return {'ok': not problems, 'problems': problems, 'node_id': node_id,
            'neighbor_epochs': epochs}


def neighbor_cross_verdict(a, b, r):
    """The three sides must agree on both hop epochs, and the two hops must differ."""
    problems = []
    a_epochs, b_epochs = a.get('neighbor_epochs') or {}, b.get('neighbor_epochs') or {}
    r_epochs = r.get('neighbor_epochs') or {}
    if a_epochs.get('R') != r_epochs.get('A'):
        problems.append('A and R disagree on the A-R hop epoch')
    if b_epochs.get('R') != r_epochs.get('B'):
        problems.append('B and R disagree on the B-R hop epoch')
    if a_epochs.get('R') == b_epochs.get('R'):
        problems.append('the two hop epochs are the same value')
    ids = (a.get('node_id'), b.get('node_id'), r.get('node_id'))
    if None in ids or len(set(ids)) != len(ids):
        problems.append('the three node ids are not three distinct public ids')
    return {'ok': not problems, 'problems': problems,
            'hop_epochs': {'A_R': a_epochs.get('R'), 'B_R': b_epochs.get('R')}}


def actor_stat(record, key):
    stats = record.get('stats')
    return stats.get(key) if isinstance(stats, dict) else None


def resource(record, key):
    resources = record.get('resources')
    return resources.get(key) if isinstance(resources, dict) else None


def actor_result_verdict(record, role, _child=None, _parent=None):
    """One `nat_relay` result; the cross-role comparisons live in `result_cross_verdict`.

    Every counter is required as a real integer: a missing statistic is a missing fact,
    never a zero. R's frame length is not read at all, so no length equality can stand in
    for the witness' bit-level digest.
    """
    if not isinstance(record, dict):
        return {'ok': False, 'problems': ['result is not a JSON object']}
    problems = []
    required = list(RELAY_RESULT_COMMON) + ([] if role == 'R'
                                            else list(RELAY_RESULT_ENDPOINT))
    missing = [key for key in required if key not in record]
    if missing:
        problems.append(f'result misses {missing!r}')
    if record.get('event') != 'result':
        problems.append(f'result event is {record.get("event")!r}')
    if record.get('scenario_id') != SCENARIO:
        problems.append(f'result scenario_id is {record.get("scenario_id")!r}')
    if record.get('role') != role:
        problems.append(f'result role is {record.get("role")!r}, not {role!r}')
    if record.get('status') != 'PASS':
        problems.append(f'result status is {record.get("status")!r}')
    if record.get('reason') is not None:
        problems.append('a passing Actor reported a failure reason')
    if record.get('error_code') is not None:
        problems.append(f'result error_code is {record.get("error_code")!r}')
    if record.get('mode') != 'HOP_AUTH':
        problems.append(f'result mode is {record.get("mode")!r}')
    if record.get('mesh_protocol_tested') is not True:
        problems.append('Actor PASS contains no actual protocol attempt')
    for key in ('controlled_public_relay_test_allowed', 'public_deployment_allowed'):
        if record.get(key) is not False:
            problems.append(f'Actor changed the closed permission {key}')
    if not MATRIX.pair_hex(record.get('node_id'), 64):
        problems.append('result node_id is not a public hex identifier')
    peers = {'A': ('B', 'R'), 'B': ('A', 'R'), 'R': ('A', 'B')}[role]
    ids = record.get('peer_node_ids')
    if not isinstance(ids, dict) or set(ids) != set(peers):
        problems.append(f'peer_node_ids is {ids!r}, not exactly {sorted(peers)!r}')
        ids = {}
    for peer in peers:
        if not MATRIX.pair_hex(ids.get(peer), 64):
            problems.append(f'peer_node_id for {peer} is not a public hex identifier')
        elif ids.get(peer) == record.get('node_id'):
            problems.append('the result lists its own node id as a peer')
    epochs = record.get('neighbor_epochs')
    if not isinstance(epochs, dict):
        problems.append('result neighbor_epochs is not an object')
        epochs = {}
    neighbors = ('A', 'B') if role == 'R' else ('R',)
    if set(epochs) != set(neighbors):
        problems.append('result neighbor_epochs does not name exactly the actual neighbors')
    for peer in neighbors:
        if not MATRIX.pair_hex(epochs.get(peer), 32):
            problems.append(f'result hop epoch for {peer} is not 32 lowercase hex')
    if 'frame_len' in record:
        problems.append('frame_len is not an Actor measurement')
    addresses = parse_addresses(record.get('local_addrs'))
    if not isinstance(record.get('local_addrs'), list) or any(entry is None
                                                              for entry in addresses):
        problems.append('result local_addrs is not an address array')
    elif role == 'R':
        if sorted(addresses) != relay_endpoints():
            problems.append(f'R reported local_addrs {addresses!r}, not both relay endpoints')
    elif len(addresses) != 1 or addresses[0][0] != SIDES[role]['client_ip']:
        problems.append(f'Actor {role} reported local_addrs {addresses!r}, not its own '
                        'private IP')
    elapsed = record.get('elapsed_ms')
    if type(elapsed) is not int or not 0 <= elapsed <= RELAY_DEADLINE_MS:
        problems.append(f'result elapsed_ms {elapsed!r} is outside the Actor deadline')
    if role == 'R':
        expected = {'sent_data': 0, 'delivered': 0, 'forwarded': 2 * COUNTS,
                    'wire_sent_data': 2 * COUNTS, 'control_errors': 0, 'dropped': 0}
        for key, value in expected.items():
            if type(actor_stat(record, key)) is not int or actor_stat(record, key) != value:
                problems.append(f'R statistic {key} is {actor_stat(record, key)!r}, not {value:d}')
        for key, value in {'neighbors': 2, 'hop_epochs': 2, 'inbox': 0,
                           'sessions': 0}.items():
            if type(resource(record, key)) is not int or resource(record, key) != value:
                problems.append(f'R resource {key} is {resource(record, key)!r}, '
                                f'not {value:d}')
        if record.get('session_epoch') is not None:
            problems.append('R must have no business session epoch')
        if type(record.get('session_count')) is not int or record.get('session_count') != 0:
            problems.append(f'R session_count is {record.get("session_count")!r}, not 0')
        return {'ok': not problems, 'problems': problems}
    for key in ('sent', 'received', 'payload_verified', 'unique_sent_counters',
                'unique_received_sequences'):
        if record.get(key) != COUNTS:
            problems.append(f'Actor {role} {key} is {record.get(key)!r}, not {COUNTS:d}')
    for key in ('counter_contiguous', 'epoch_stable', 'path_active'):
        if record.get(key) is not True:
            problems.append(f'Actor {role} {key} is {record.get(key)!r}')
    expected_direct_error = 'NO_NEIGHBOR' if role == 'A' else None
    if record.get('direct_install_error') != expected_direct_error:
        problems.append('the logical direct negative control was not reported correctly')
    if type(record.get('session_count')) is not int or record.get('session_count') != 1:
        problems.append(f'Actor {role} session_count is {record.get("session_count")!r}, '
                        'not 1')
    if not MATRIX.pair_hex(record.get('session_epoch'), 32):
        problems.append(f'Actor {role} session_epoch is not 32 lowercase hex')
    elif record.get('session_epoch') == epochs.get('R'):
        problems.append('the end-to-end epoch was reused as a hop epoch')
    expected = {'sent_data': COUNTS, 'wire_sent_data': COUNTS, 'delivered': COUNTS,
                'forwarded': 0, 'control_errors': 0, 'dropped': 0}
    for key, value in expected.items():
        if type(actor_stat(record, key)) is not int or actor_stat(record, key) != value:
            problems.append(f'Actor {role} statistic {key} is {actor_stat(record, key)!r}, '
                            f'not {value:d}')
    for key, value in {'sessions': 1, 'neighbors': 1, 'hop_epochs': 1,
                       'inbox': 0}.items():
        if type(resource(record, key)) is not int or resource(record, key) != value:
            problems.append(f'Actor {role} resource {key} is {resource(record, key)!r}, '
                            f'not {value:d}')
    return {'ok': not problems, 'problems': problems}


def result_cross_verdict(a, b, r):
    """The one E2E epoch, the two distinct hop epochs and the three peer identities."""
    problems = []
    session_epoch = a.get('session_epoch')
    if not MATRIX.pair_hex(session_epoch, 32) or session_epoch != b.get('session_epoch'):
        problems.append('the two endpoints disagree on the end-to-end session epoch')
    a_ids = a.get('peer_node_ids') or {}
    b_ids = b.get('peer_node_ids') or {}
    r_ids = r.get('peer_node_ids') or {}
    for name, left, right, other in (('A peer_node_ids[R]', a_ids, r, 'node_id'),
                                     ('B peer_node_ids[R]', b_ids, r, 'node_id'),
                                     ('R peer_node_ids[A]', r_ids, a, 'node_id'),
                                     ('R peer_node_ids[B]', r_ids, b, 'node_id')):
        role = name[name.index('[') + 1] if '[' in name else ''
        if left.get(role) != right.get(other):
            problems.append(f'{name} is not the reported node id')
    if a_ids.get('B') != b.get('node_id') or b_ids.get('A') != a.get('node_id'):
        problems.append('the two endpoints disagree on each other')
    a_epochs, b_epochs = a.get('neighbor_epochs') or {}, b.get('neighbor_epochs') or {}
    r_epochs = r.get('neighbor_epochs') or {}
    if a_epochs.get('R') != r_epochs.get('A'):
        problems.append('A and R disagree on the A-R hop epoch')
    if b_epochs.get('R') != r_epochs.get('B'):
        problems.append('B and R disagree on the B-R hop epoch')
    if a_epochs.get('R') == b_epochs.get('R'):
        problems.append('the two hop epochs are the same value')
    if session_epoch is not None and session_epoch in (a_epochs.get('R'), b_epochs.get('R')):
        problems.append('the end-to-end epoch equals a hop epoch')
    return {'ok': not problems, 'problems': problems, 'session_epoch': session_epoch,
            'hop_epochs': {'A_R': a_epochs.get('R'), 'B_R': b_epochs.get('R')}}


def witness_ready_verdict(line):
    """The one bounded witness readiness line; a missing capability is never a pass."""
    if not isinstance(line, str) or len(line) > RELAY_LINE_MAX or not line.endswith('\n'):
        return {'ok': False, 'problems': ['witness ready line is missing or over the bound']}
    try:
        record = json.loads(line)
    except ValueError:
        return {'ok': False, 'problems': ['witness ready line is not JSON']}
    if isinstance(record, dict) and record.get('event') == 'result':
        blocked = (set(record) == WITNESS_RESULT_KEYS
                   and record.get('scenario_id') == WITNESS_SCENARIO
                   and record.get('scope') == WITNESS_SCOPE
                   and record.get('status') == 'BLOCKED'
                   and record.get('records') == []
                   and record.get('matched_pairs') == 0
                   and record.get('captured_data') == 0
                   and bool(record.get('errors'))
                   and not witness_error_problems(record.get('errors'))
                   and all(record.get(key) is False for key in (
                       'controlled_public_relay_test_allowed',
                       'public_deployment_allowed', 'raw_bytes_logged')))
        return {'ok': False, 'blocked': blocked, 'record': record,
                'problems': ['the witness returned a terminal result before ready']}
    if len(line) > RELAY_READY_MAX:
        return {'ok': False, 'problems': ['witness ready line exceeds its bound']}
    if not isinstance(record, dict) or set(record) != WITNESS_READY_KEYS:
        return {'ok': False, 'problems': [
            (f'witness ready keys are '
             f'{sorted(record) if isinstance(record, dict) else record!r}')]}
    problems = []
    if record.get('event') != 'ready':
        problems.append(f'witness ready event is {record.get("event")!r}')
    if record.get('scenario_id') != WITNESS_SCENARIO:
        problems.append(f'witness scenario_id is {record.get("scenario_id")!r}')
    if record.get('status') != 'PASS':
        problems.append(f'witness ready status is {record.get("status")!r}')
    return {'ok': not problems, 'problems': problems}


def witness_error_problems(errors):
    """Bounded ASCII error codes only; a free-text reason body would be unbounded."""
    if not isinstance(errors, list):
        return ['witness errors is not an array']
    problems = []
    if len(errors) > 8:
        problems.append(f'witness reported {len(errors):d} error codes')
    for error in errors:
        if not isinstance(error, str) or not error or len(error) > 120 \
                or not error.isascii():
            problems.append(f'witness error {error!r} is not a bounded ASCII code')
    return problems


def witness_record_problems(entry):
    """One record must carry exactly the seven frozen keys and a plausible value each."""
    if not isinstance(entry, dict):
        return ['record is not an object']
    problems = []
    if set(entry) != WITNESS_RECORD_KEYS:
        problems.append(f'record keys are {sorted(entry)!r}')
    if entry.get('direction') not in WITNESS_DIRECTIONS:
        problems.append(f'record direction {entry.get("direction")!r}')
    if entry.get('phase') not in WITNESS_PHASES:
        problems.append(f'record phase {entry.get("phase")!r}')
    counter = entry.get('counter')
    if type(counter) is not int or not 0 <= counter < COUNTS:
        problems.append(f'record counter {counter!r}')
    ttl = entry.get('ttl')
    if type(ttl) is not int or not 1 <= ttl <= 255:
        problems.append(f'record ttl {ttl!r}')
    label = entry.get('label')
    if type(label) is not int or not 1 <= label <= 65535:
        problems.append(f'record label {label!r} is not a nonzero label')
    wire_len = entry.get('wire_len')
    if type(wire_len) is not int or not 44 <= wire_len <= 1200:
        problems.append(f'record wire_len {wire_len!r}')
    if not MATRIX.pair_hex(entry.get('sha256'), 64):
        problems.append('record sha256 is not 64 lowercase hex')
    return problems


def witness_result_verdict(record):
    """Judge the independent ciphertext witness; every pair is re-derived here.

    A pair is matched on direction and Counter, and must agree on the digest of
    `payload[4:-16]` (Counter plus the end-to-end ciphertext/AEAD tag) and on the wire
    length, with an egress TTL exactly one below its ingress. Two frames that merely
    share a length can never satisfy this.
    """
    if not isinstance(record, dict):
        return {'ok': False, 'status': None, 'problems': ['the witness printed no object'],
                'pairs': 0, 'directions': {}}
    problems = []
    if set(record) != WITNESS_RESULT_KEYS:
        problems.append(f'witness result keys are {sorted(record)!r}')
    if record.get('event') != 'result':
        problems.append(f'witness result event is {record.get("event")!r}')
    if record.get('scenario_id') != WITNESS_SCENARIO:
        problems.append(f'witness result scenario_id is {record.get("scenario_id")!r}')
    status = record.get('status')
    if status not in ('PASS', 'FAIL', 'BLOCKED'):
        problems.append(f'witness status {status!r} is unknown')
    if record.get('scope') != WITNESS_SCOPE:
        problems.append(f'witness scope is {record.get("scope")!r}')
    for key in ('controlled_public_relay_test_allowed', 'public_deployment_allowed'):
        if record.get(key) is not False:
            problems.append(f'witness changed the closed permission {key}')
    if record.get('raw_bytes_logged') is not False:
        problems.append('the witness claims to have logged raw bytes')
    problems.extend(witness_error_problems(record.get('errors')))
    if record.get('matched_pairs') != WITNESS_PAIRS:
        problems.append(f'witness matched_pairs is {record.get("matched_pairs")!r}, '
                        f'not {WITNESS_PAIRS:d}')
    if record.get('captured_data') != WITNESS_RECORDS:
        problems.append(f'witness captured_data is {record.get("captured_data")!r}, '
                        f'not {WITNESS_RECORDS:d}')
    entries = record.get('records')
    if not isinstance(entries, list):
        return {'ok': False, 'status': status,
                'problems': problems + ['witness records is not an array'],
                'pairs': 0, 'directions': {}}
    if len(entries) != WITNESS_RECORDS:
        problems.append(f'witness stored {len(entries):d} records, not {WITNESS_RECORDS:d}')
    paired = {}
    for entry in entries:
        entry_problems = witness_record_problems(entry)
        if entry_problems:
            problems.extend(entry_problems)
            continue
        key = (entry['direction'], entry['phase'], entry['counter'])
        if key in paired:
            problems.append(f'duplicate record {key!r}')
            continue
        paired[key] = entry
    directions = {}
    for direction in WITNESS_DIRECTIONS:
        seen = []
        for counter in range(COUNTS):
            ingress = paired.get((direction, 'ingress', counter))
            egress = paired.get((direction, 'egress', counter))
            if ingress is None or egress is None:
                problems.append(f'{direction} counter {counter:d} is missing its '
                                f'{"ingress" if ingress is None else "egress"} record')
                continue
            if ingress['sha256'] != egress['sha256']:
                problems.append(f'{direction} counter {counter:d} digests differ')
            if ingress['wire_len'] != egress['wire_len']:
                problems.append(f'{direction} counter {counter:d} wire lengths differ')
            if egress['ttl'] != ingress['ttl'] - 1:
                problems.append(f'{direction} counter {counter:d} TTL did not decrease by one')
            if (ingress['sha256'] == egress['sha256']
                    and ingress['wire_len'] == egress['wire_len']
                    and egress['ttl'] == ingress['ttl'] - 1):
                seen.append(counter)
        directions[direction] = len(seen)
    if status == 'PASS' and record.get('errors'):
        problems.append('a passing witness reported errors')
    return {'ok': not problems and status == 'PASS', 'status': status, 'problems': problems,
            'pairs': sum(directions.values()), 'directions': directions}


def witness_cross_verdict(witness, actors, cross):
    """The witness and the three Actors must agree on what actually crossed the relay."""
    problems = []
    r = actors.get('R') or {}
    a = actors.get('A') or {}
    b = actors.get('B') or {}
    forwarded = actor_stat(r, 'forwarded')
    wire = actor_stat(r, 'wire_sent_data')
    sent = (a.get('sent'), b.get('sent'))
    if type(forwarded) is not int or forwarded != 2 * COUNTS:
        problems.append(f'the relay Actor reported forwarded={forwarded!r}')
    if type(wire) is not int or wire != 2 * COUNTS:
        problems.append(f'the relay Actor reported wire_sent_data={wire!r}')
    if sent != (COUNTS, COUNTS):
        problems.append(f'the endpoints reported {sent!r} synthetic packets')
    if type(forwarded) is int and forwarded != sum(value for value in sent
                                                   if type(value) is int):
        problems.append('the witness/Actor crossing does not add up to the relay count')
    if witness.get('pairs') != WITNESS_PAIRS:
        problems.append(f'the witness matched {witness.get("pairs")!r} pairs, '
                        f'not {WITNESS_PAIRS:d}')
    for direction in WITNESS_DIRECTIONS:
        if witness.get('directions', {}).get(direction) != COUNTS:
            problems.append(f'the witness has {witness.get("directions", {}).get(direction)!r} '
                            f'{direction} counters')
    if cross.get('session_epoch') is None:
        problems.append('the endpoints never reported one end-to-end epoch')
    return {'ok': not problems, 'problems': problems}


def side_served(snapshot, side):
    stun = (snapshot or {}).get('stun') or {}
    return {f'{host}:{port:d}': stun.get(f'{host}:{port:d}') for host, port in side_dests(side)}


def side_sent(snapshot):
    """The observer's own filter-send totals; the per-side proof is what each client got."""
    sent = ((snapshot or {}).get('filtering') or {}).get('sent') or {}
    return {label: sent.get(label, 0) for label in FILTER_LABELS}


def side_trace_verdict(received, trace, served):
    """Before any Actor exists, this side's NAT must pass exactly its observer replies."""
    base = MATRIX.pair_trace_verdict(trace)
    if not base['ok']:
        return {'ok': False, 'problems': list(base['problems']),
                'inbound_passed': base.get('inbound_passed'),
                'inbound_dropped': base.get('inbound_dropped'),
                'minimum_expected': None}
    problems = []
    minimum = (sum(value for value in received.values() if type(value) is int)
               + sum(value for value in served.values() if type(value) is int))
    if base['inbound_dropped'] != 0:
        problems.append(f'EIF dropped {base["inbound_dropped"]!r} inbound datagrams')
    if not isinstance(base['inbound_passed'], int) or base['inbound_passed'] != minimum:
        problems.append(f'the trace passed {base["inbound_passed"]!r} inbound datagrams, '
                        f'not the {minimum:d} STUN/filter replies observed for this side')
    if not isinstance(base['mapped'], int) or base['mapped'] < 1:
        problems.append(f'the trace mapped {base["mapped"]!r} tuples')
    return {'ok': not problems, 'problems': problems,
            'inbound_passed': base['inbound_passed'],
            'inbound_dropped': base['inbound_dropped'],
            'minimum_expected': minimum}


def env_verdict(clients, snapshot, traces):
    """The pre-Actor environment proof, re-derived per side from live evidence.

    Each side keeps its own four STUN listeners, its own three filter sources and its own
    NAT trace, so a merged total can never make one side's failure look like a pass.
    """
    problems = []
    detail = {}
    if not isinstance(snapshot, dict) or snapshot.get('complete') is not True:
        problems.append('no complete live observer snapshot')
        snapshot = {}
    stun = (snapshot or {}).get('stun') or {}
    if set(stun) != set(BIND_KEYS):
        problems.append(f'the observer snapshot lists {sorted(stun)!r}, not all eight '
                        'listeners')
    for side in ('A', 'B'):
        client = clients.get(side) or {}
        served = side_served(snapshot, side)
        sent = side_sent(snapshot)
        received = (client.get('filtering') or {}).get('received') or {}
        side_problems = MATRIX.environment_problems(client, MAPPING, FILTERING, ALLOCATOR)
        if any(type(value) is not int or value < 1 for value in served.values()):
            side_problems.append(f'the observer did not serve all four {side} listeners '
                                 f'({served!r})')
        if any(value < 2 for value in sent.values()):
            side_problems.append('the observer did not send every filter source for both '
                                 f'sides ({sent!r})')
        # EIF must really deliver all three sources to THIS side's client, so neither a
        # merged total nor the other side's traffic can stand in for a failure here.
        filter_verdict = MATRIX.filtering_verdict(received, sent, FILTERING)
        if not filter_verdict['ok']:
            side_problems.append(f'filtering {FILTERING} was not observed for {side} '
                                 f'(received {received!r}, observer sent {sent!r})')
        traced = side_trace_verdict(received, traces.get(side), served)
        if not traced['ok']:
            side_problems.extend(f'NAT {side} trace: {item}' for item in traced['problems'])
        detail[side] = {'served': served, 'sent': sent, 'received': received,
                        'sent_scope': 'observer_global_totals_for_both_sides',
                        'filtering': filter_verdict, 'trace': traced}
        problems.extend(f'{side}: {item}' for item in side_problems)
    return {'ok': not problems, 'problems': problems, 'sides': detail}


def snapshot_matches_final(snapshot, final):
    """No traffic may appear between the live snapshot and the observer's own final total."""
    if not isinstance(snapshot, dict) or not isinstance(final, dict):
        return {'ok': False, 'problems': ['the observer snapshot or final total is missing']}
    problems = []
    if (snapshot.get('stun') or {}) != (final.get('stun') or {}):
        problems.append('the observer served STUN requests after the live snapshot')
    if ((snapshot.get('filtering') or {}).get('sent') or {}) != \
            ((final.get('filtering') or {}).get('sent') or {}):
        problems.append('the observer answered filter probes after the live snapshot')
    return {'ok': not problems, 'problems': problems}


def business_trace_verdict(before, after):
    """Business traffic is only recorded as a monotonic delta of the same NAT process.

    The ENV equation above is never widened by it: this only proves the trace stayed
    readable, never went backwards, and that the business stage is not counted as ENV.
    """
    problems = []
    before = before if isinstance(before, dict) else {}
    after = after if isinstance(after, dict) else {}
    if not after.get('complete'):
        problems.append('the NAT trace did not stay readable across the business stage')
    if after.get('settled') is not True:
        problems.append('the NAT trace did not settle after the business stage')
    counts_before = before.get('counts') or {}
    counts_after = after.get('counts') or {}
    for phase, counts in (('before', counts_before), ('after', counts_after)):
        if not isinstance(counts, dict) or any(
                type(counts.get(key)) is not int or counts[key] < 0
                for key in MATRIX.TRACE_COUNTERS):
            problems.append(f'the {phase} trace lacks complete nonnegative integer counts')
    if problems:
        return {'ok': False, 'problems': problems, 'delta': None, 'total': counts_after}
    shrank = [key for key in MATRIX.TRACE_COUNTERS
              if counts_after[key] < counts_before[key]]
    if shrank:
        problems.append(f'the NAT trace counters went backwards: {shrank!r}')
    return {'ok': not problems, 'problems': problems,
            'delta': {key: counts_after[key] - counts_before[key]
                      for key in MATRIX.TRACE_COUNTERS},
            'total': dict(counts_after)}


def relay_cfg(peers, network_id):
    """The one <=4096B stdin document: the other two public keys and the cell network id."""
    text = json.dumps({'peer_public_key_hex': peers, 'network_id_hex': network_id})
    if len(text.encode()) > RELAY_CFG_MAX:
        raise FIXTURE.Failure('the nat_relay configuration exceeds its stdin bound')
    return text


def start_doc():
    text = json.dumps(START_DOC)
    if len(text.encode()) > RELAY_CFG_MAX:
        raise FIXTURE.Failure('the nat_relay start document exceeds its stdin bound')
    return text


def write_stdin(process, text):
    process.stdin.write(text + '\n')
    process.stdin.flush()


def new_actor(role, holder):
    return {'role': role, 'holder_inode': holder['inode'], 'started': False,
            'public_key_hex': None, 'ready': None, 'bound': None, 'neighbor': None,
            'configured': False, 'started_business': False, 'exit': None, 'result': None,
            'problems': []}


def start_actor(fixture, actor, holder, parent_inode, artifact):
    """Start one Actor in its own owned namespace and read only its ready line."""
    process = fixture.spawn(ns_argv(holder, [
        sys.executable, '-c', RELAY_SOURCE, artifact['path'], str(RELAY_ALARM), actor['role'],
        str(holder['inode']), str(parent_inode)]), stdin=subprocess.PIPE)
    actor['started'] = True
    try:
        line = MATRIX.read_marker(process, f'Actor {actor["role"]} ready',
                                  RELAY_READY_TIMEOUT, RELAY_LINE_MAX)
    except FIXTURE.Failure as exc:
        actor['problems'].append(str(exc))
        actor['exit'] = process.poll()
        return process
    try:
        early = json.loads(line)
    except ValueError:
        early = None
    if isinstance(early, dict) and early.get('event') == 'result' \
            and early.get('scenario_id') == SCENARIO and early.get('role') == actor['role']:
        # A refusal before the bootstrap is a context problem, not a protocol defect.
        actor['result'] = early
        try:
            actor['exit'] = process.wait(timeout=2)
        except subprocess.TimeoutExpired:
            actor['exit'] = process.poll()
        if early.get('status') != 'BLOCKED':
            actor['problems'].append('Actor failed before its public bootstrap')
        return process
    ready = actor_ready_verdict(line, actor['role'])
    actor['ready'] = {'ok': ready['ok'], 'problems': list(ready['problems'])}
    actor['problems'].extend(ready['problems'])
    actor['public_key_hex'] = ready['public_key_hex']
    return process


def read_actor_event(actor, process, event, timeout, judge):
    """Read one fixed event of an Actor and judge it; a timeout is a protocol failure."""
    try:
        record, problem = read_json_line(process, f'Actor {actor["role"]} {event}', timeout)
    except FIXTURE.Failure as exc:
        actor['problems'].append(str(exc))
        return False
    if problem:
        actor['problems'].append(problem)
        return False
    verdict = judge(record, actor['role'])
    actor[event] = {'ok': verdict['ok'], 'problems': list(verdict['problems']),
                    'record': record}
    if not verdict['ok']:
        actor['problems'].extend(verdict['problems'])
        return False
    return True


def actor_blocked(actor):
    """Only a real context-refusal document is capability evidence, not arbitrary exit 2."""
    record = actor.get('result')
    return (actor.get('exit') == 2 and isinstance(record, dict)
            and record.get('event') == 'result' and record.get('scenario_id') == SCENARIO
            and record.get('role') == actor.get('role')
            and record.get('status') == 'BLOCKED'
            and record.get('mesh_protocol_tested') is False
            and record.get('controlled_public_relay_test_allowed') is False
            and record.get('public_deployment_allowed') is False)


def actor_output(process):
    """Exit status and the one bounded JSON result line a finished Actor printed."""
    timed_out = False
    try:
        process.wait(timeout=RELAY_RESULT_TIMEOUT)
    except subprocess.TimeoutExpired:
        timed_out = True
        process.terminate()
        try:
            process.wait(timeout=2)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=2)
    head = MATRIX.take_buffer(process)
    try:
        tail = (process.stdout.read(RELAY_LINE_MAX + 1) or '').encode('utf-8', 'replace')
    except (OSError, ValueError):
        tail = b''
    if timed_out:
        return None, None, True
    text = (head + tail)[:RELAY_LINE_MAX].decode('utf-8', 'replace')
    for line in reversed(text.splitlines()):
        if not line.lstrip().startswith('{'):
            continue
        try:
            record = json.loads(line)
        except ValueError:
            return process.returncode, None, False
        return process.returncode, record if isinstance(record, dict) else None, False
    return process.returncode, None, False


def actor_archive(actor):
    """Archived per-Actor facts: public identifiers and counts, never key material."""
    result = actor.get('result') or {}
    return {'role': actor['role'], 'holder_inode': actor['holder_inode'],
            'started': actor['started'], 'configured': actor['configured'],
            'started_business': actor['started_business'], 'exit': actor['exit'],
            'problems': list(actor['problems']),
            'ready_ok': (actor.get('ready') or {}).get('ok'),
            'bound_ok': (actor.get('bound') or {}).get('ok'),
            'neighbor_ok': (actor.get('neighbor') or {}).get('ok'),
            'public_key_exchanged': actor.get('public_key_hex') is not None,
            'status': result.get('status'), 'error_code': result.get('error_code'),
            'result_ok': (actor.get('verdict') or {}).get('ok'),
            'mesh_protocol_tested': result.get('mesh_protocol_tested') is True,
            'node_id': result.get('node_id'),
            'peer_node_ids': result.get('peer_node_ids'),
            'neighbor_epochs': result.get('neighbor_epochs'),
            'session_epoch': result.get('session_epoch'),
            'session_count': result.get('session_count'),
            'sent': result.get('sent'), 'received': result.get('received'),
            'payload_verified': result.get('payload_verified'),
            'stats': result.get('stats'), 'resources': result.get('resources'),
            'local_addrs': result.get('local_addrs'), 'mode': result.get('mode'),
            'elapsed_ms': result.get('elapsed_ms'),
            'socket': result.get('socket'), 'isolation': result.get('isolation'),
            'unique_sent_counters': result.get('unique_sent_counters'),
            'unique_received_sequences': result.get('unique_received_sequences'),
            'counter_contiguous': result.get('counter_contiguous'),
            'epoch_stable': result.get('epoch_stable'),
            'path_active': result.get('path_active'),
            'direct_install_error': result.get('direct_install_error')}


def run_env_stage(fixture, holders, report, traces):
    """Prove both sides' environment, then reap the observer before any Actor exists."""
    workers, started = {}, {}
    for side in ('A', 'B'):
        cfg = SIDES[side]
        holder = holders[cfg['nat_holder']]
        started[f'nat_{side.lower()}'] = (time.monotonic(), RELAY_WORKER_ALARM)
        workers[side] = fixture.spawn(ns_argv(holder, [
            sys.executable, '-c', WORKER_SOURCE, json.dumps(nat_config(side))]))
        MATRIX.wait_ready(workers[side], f'NAT {side}', timeout=RELAY_READY_TIMEOUT)
        activate_tun(holder, side, report)
        traces[side] = MATRIX.TraceReader(workers[side].stdout).start()
    started['observer'] = (time.monotonic(), RELAY_WORKER_ALARM)
    observer = fixture.spawn(ns_argv(holders['relay'], [
        sys.executable, '-c', WORKER_SOURCE, json.dumps(observer_config())]),
        stdin=subprocess.PIPE)
    MATRIX.wait_ready(observer, 'observer', timeout=RELAY_READY_TIMEOUT)
    clients, settled = {}, {}
    for side in ('A', 'B'):
        cfg = SIDES[side]
        clients[side] = MATRIX.read_result(
            fixture.spawn(ns_argv(holders[cfg['client_holder']], [
                sys.executable, '-c', WORKER_SOURCE, json.dumps(client_config(side))])),
            f'ENV client {side}', MATRIX.RESULT_TIMEOUT)
        # Settled right after that client exited, so each side keeps its own trace equation.
        settled[side] = MATRIX.trace_settle(traces[side])
    snapshot = MATRIX.observer_snapshot(observer, expected=BINDS)
    try:
        observer.stdin.close()
    except OSError:
        pass
    final = MATRIX.read_result(observer, 'observer', MATRIX.OBSERVER_RESULT_TIMEOUT)
    return {'workers': workers, 'traces': traces, 'started': started, 'clients': clients,
            'settled': settled, 'snapshot': snapshot, 'final': final,
            'observer': observer}


def run_relay_stage(fixture, holders, parent_inode, artifact, witness, actors, processes):
    """One witness plus three Actors: ready, R first, then B and A, then one `start`.

    Returns `(stages, actors, processes, stage)`. `stage` is 'guard' when the witness or
    an Actor refused its own context, 'protocol' when a proven lab produced a relay
    failure, and None when the whole barrier sequence held.
    """
    fixture.peak_limit = RELAY_CELL_PEAK
    stages = {'witness_started': False, 'witness_ready': None, 'cross': None,
              'problems': [], 'witness_process': None}
    witness_process = fixture.spawn(ns_argv(holders['relay'], [
        sys.executable, '-c', WITNESS_SOURCE, witness['path'], str(WITNESS_ALARM),
        str(holders['relay']['inode']), str(parent_inode)]))
    stages['witness_process'] = witness_process
    stages['witness_started'] = True
    try:
        line = MATRIX.read_marker(witness_process, 'witness ready', WITNESS_READY_TIMEOUT,
                                  RELAY_LINE_MAX)
    except FIXTURE.Failure as exc:
        stages['witness_ready'] = {'ok': False, 'problems': [str(exc)]}
        return stages, actors, processes, 'guard'
    stages['witness_ready'] = witness_ready_verdict(line)
    if not stages['witness_ready']['ok']:
        return stages, actors, processes, (
            'guard' if stages['witness_ready'].get('blocked') else 'witness')

    for role in ROLES:
        holder = holders['relay'] if role == 'R' else holders[SIDES[role]['client_holder']]
        actors[role] = new_actor(role, holder)
        processes[role] = start_actor(fixture, actors[role], holder, parent_inode, artifact)
    if any(actor_blocked(actor) for actor in actors.values()):
        stages['problems'] = [problem for actor in actors.values()
                              for problem in actor['problems']]
        return stages, actors, processes, 'guard'
    if any(actor['problems'] for actor in actors.values()):
        stages['problems'] = [problem for actor in actors.values()
                              for problem in actor['problems']]
        return stages, actors, processes, 'protocol'

    keys = {role: actors[role]['public_key_hex'] for role in ROLES}
    if None in keys.values() or len(set(keys.values())) != len(keys):
        stages['problems'] = ['the three Actors did not publish three distinct public keys']
        return stages, actors, processes, 'protocol'
    network_id = MATRIX.pair_network_id()
    # R is configured first: its two bound relay sockets must exist before A or B starts a
    # Neighbor handshake, otherwise the later one would look like a routing failure.
    for role in ('R', 'B', 'A'):
        holder = holders['relay'] if role == 'R' \
            else holders[SIDES[role]['client_holder']]
        peers = {peer: keys[peer] for peer in ROLES if peer != role}
        try:
            write_stdin(processes[role], relay_cfg(peers, network_id))
            actors[role]['configured'] = True
        except (OSError, ValueError) as exc:
            actors[role]['problems'].append(
                f'Actor {role} could not be configured: {type(exc).__name__}')
        if actors[role]['problems']:
            stages['problems'] = actors[role]['problems']
            return stages, actors, processes, 'protocol'
        if not read_actor_event(actors[role], processes[role], 'bound',
                                RELAY_BOUND_TIMEOUT,
                                lambda record, name, child=holder['inode']: actor_bound_verdict(
                                    record, name, child, parent_inode)):
            stages['problems'] = actors[role]['problems']
            return stages, actors, processes, 'protocol'
    neighbor_deadline = time.monotonic() + RELAY_NEIGHBOR_TIMEOUT
    for role in ('R', 'B', 'A'):
        if not read_actor_event(actors[role], processes[role], 'neighbor',
                                max(0.001, neighbor_deadline - time.monotonic()),
                                actor_neighbor_verdict):
            stages['problems'] = actors[role]['problems']
            return stages, actors, processes, 'protocol'
    cross = neighbor_cross_verdict(actors['A']['neighbor']['record'],
                                   actors['B']['neighbor']['record'],
                                   actors['R']['neighbor']['record'])
    stages['cross'] = cross
    if not cross['ok']:
        stages['problems'] = cross['problems']
        return stages, actors, processes, 'protocol'
    # The one fixed release: only now are all three neighbors READY.
    for role in ROLES:
        try:
            write_stdin(processes[role], start_doc())
            actors[role]['started_business'] = True
        except (OSError, ValueError) as exc:
            actors[role]['problems'].append(
                f'Actor {role} could not be started: {type(exc).__name__}')
    if any(actor['problems'] for actor in actors.values()):
        stages['problems'] = [problem for actor in actors.values()
                              for problem in actor['problems']]
        return stages, actors, processes, 'protocol'
    return stages, actors, processes, None


def judge_results(actors):
    """Per-Actor result judgements plus the cross-role one."""
    problems = []
    for role in ROLES:
        actor = actors.get(role) or {}
        verdict = actor_result_verdict(actor.get('result'), role)
        actor['verdict'] = verdict
        if not verdict['ok']:
            problems.extend(f'Actor {role}: {item}' for item in verdict['problems'])
        if actor.get('exit') != 0:
            problems.append(f'Actor {role} exited {actor.get("exit")!r}')
    cross = result_cross_verdict(actors.get('A', {}).get('result') or {},
                                 actors.get('B', {}).get('result') or {},
                                 actors.get('R', {}).get('result') or {})
    if not cross['ok']:
        problems.extend(cross['problems'])
    return problems, cross


def base_report(mode):
    return {
        'status': 'FAIL',
        'mode': mode,
        'scenario_id': SCENARIO,
        'scope': {
            'cell': 'EIM-EIF-sequential-dual-nat-routed-relay',
            'cell_count': 1,
            'matrix_cells_not_run': 18,
            'holder_netns': len(HOLDER_ROLES),
            'veth_pairs': 4,
            'relay_kernel_forwarding': False,
            'nat_profiles': [f'{MAPPING}-{FILTERING}-{ALLOCATOR}'] * 2,
            'business_packets_per_direction': COUNTS,
            'independent_witness': True,
            'default_route_installed': False,
            'named_netns_created': False,
            'netfilter_used': False,
            'dual_nat_matrix': False,
            'relay_behind_nat': False,
            'ipv6': False,
            'recovery': False,
            'latency_measured': False,
            'throughput_measured': False,
            'full_nat_suite': 'NOT_TESTED',
            'public_network_used': False,
        },
        'preflight': {},
        'source_sha256': source_hashes(),
        'binary': None,
        'witness_script': None,
        'namespaces': None,
        'setup': None,
        'env': None,
        'witness': None,
        'actors': {},
        'cross': None,
        'witness_verdict': None,
        'witness_cross': None,
        'budget': None,
        'nat_trace': {},
        'nat_trace_business': None,
        'cleanup': None,
        'cleanup_complete': False,
        'host_network_mutated': False,
        'mesh_protocol_tested': False,
        'controlled_public_relay_test_allowed': False,
        'public_deployment_allowed': False,
        'latency_ms': None,
        'throughput_bytes_per_second': None,
        'classification': 'NOT_RUN',
        'reason': None,
    }


def mesh_protocol_attempted(report):
    """A proven lab plus a real protocol attempt, even when DATA or the witness fails."""
    env_ok = (report.get('env') or {}).get('ok') is True
    actors = report.get('actors') or {}
    return env_ok and any(actor.get('mesh_protocol_tested') is True
                          or actor.get('neighbor_ok') is True
                          for actor in actors.values())


def relay_pass_verdict(report):
    """Everything the one cell must show before it may be a PASS."""
    problems = []
    env = report.get('env') or {}
    if env.get('ok') is not True:
        problems.extend(f'ENV: {item}' for item in env.get('problems') or ['not proven'])
    witness = report.get('witness_verdict') or {}
    if witness.get('ok') is not True:
        problems.extend(f'witness: {item}' for item in witness.get('problems')
                        or ['not proven'])
    cross = report.get('witness_cross') or {}
    if cross.get('ok') is not True:
        problems.extend(f'witness/Actor cross: {item}' for item in cross.get('problems')
                        or ['not proven'])
    actors = report.get('actors') or {}
    for role in ROLES:
        actor = actors.get(role) or {}
        if actor.get('status') != 'PASS' or actor.get('result_ok') is not True:
            problems.append(f'Actor {role} did not pass')
    role_cross = report.get('cross') or {}
    if role_cross.get('ok') is not True:
        problems.extend(f'Actor cross: {item}' for item in role_cross.get('problems')
                        or ['not proven'])
    budget = report.get('budget') or {}
    if budget.get('ok') is not True:
        problems.extend(budget.get('problems') or ['budget not verified'])
    business = report.get('nat_trace_business') or {}
    if business.get('ok') is not True:
        problems.extend(business.get('problems') or ['business trace not verified'])
    cleanup = report.get('cleanup') or {}
    if cleanup.get('complete') is not True:
        problems.append('cleanup incomplete')
    return {'ok': not problems, 'problems': problems}


def validate_report(report):
    """Schema and the closed rules a report must satisfy, checked before it is printed."""
    errors = []
    for key in REPORT_KEYS:
        if key not in report:
            errors.append(f'missing key {key}')
    if report.get('status') not in EXIT:
        errors.append('status is not one of PASS/FAIL/BLOCKED/NOT_TESTED')
    if report.get('scenario_id') != SCENARIO:
        errors.append('scenario_id is not nat_relay')
    for key in ('host_network_mutated', 'controlled_public_relay_test_allowed',
                'public_deployment_allowed'):
        if report.get(key) is not False:
            errors.append(f'{key} must stay false')
    if report.get('latency_ms') is not None:
        errors.append('latency_ms must stay null (never measured here)')
    if report.get('throughput_bytes_per_second') is not None:
        errors.append('throughput_bytes_per_second must stay null (never measured here)')
    if not isinstance(report.get('cleanup_complete'), bool):
        errors.append('cleanup_complete must be a boolean')
    scope = report.get('scope')
    if not isinstance(scope, dict):
        errors.append('scope must be an object')
    else:
        if scope.get('cell_count') != 1 or scope.get('matrix_cells_not_run') != 18:
            errors.append('scope does not describe exactly one cell of the 18')
        for key in ('dual_nat_matrix', 'relay_behind_nat', 'ipv6', 'recovery'):
            if scope.get(key) is not False:
                errors.append(f'scope claims {key} was tested')
        if scope.get('relay_kernel_forwarding') is not False:
            errors.append('scope does not record the relay forwarding state')
        if scope.get('full_nat_suite') != 'NOT_TESTED':
            errors.append('scope must leave the full NAT suite NOT_TESTED')
    if not isinstance(report.get('source_sha256'), dict):
        errors.append('source_sha256 must be an object')
    status = report.get('status')
    classification = report.get('classification')
    if status == 'PASS' and classification is not None:
        errors.append('a passing report carries a classification')
    elif status == 'FAIL' and classification == 'NOT_RUN':
        # Only a report that was never finalised may still say NOT_RUN.
        if report.get('cleanup_complete') is not False:
            errors.append('a finalised failing report still says NOT_RUN')
    elif status == 'FAIL' and classification not in ('INVALID_LAB', 'MESH_RELAY_FAILED',
                                                    'WITNESS_FAILED', 'CLEANUP_FAILED'):
        errors.append(f'a failing report has the classification {classification!r}')
    elif status == 'BLOCKED' and classification != 'INSUFFICIENT_PRIVILEGE':
        errors.append('a blocked report must be classified INSUFFICIENT_PRIVILEGE')
    elif status == 'NOT_TESTED' and classification != 'INTERRUPTED':
        errors.append('an unrun report must be classified INTERRUPTED')
    if status in ('PASS', 'BLOCKED', 'NOT_TESTED') and not report.get('cleanup_complete'):
        errors.append('a finalized non-failing report requires complete cleanup')
    if classification == 'CLEANUP_FAILED' and report.get('cleanup_complete') is not False:
        errors.append('CLEANUP_FAILED requires actual incomplete cleanup')
    tested = report.get('mesh_protocol_tested')
    if not isinstance(tested, bool):
        errors.append('mesh_protocol_tested must be a boolean')
    elif tested and not mesh_protocol_attempted(report):
        errors.append('the report claims a protocol test no proven lab started')
    if status == 'PASS':
        verdict = relay_pass_verdict(report)
        if not verdict['ok']:
            errors.append('a passing report misses: ' + '; '.join(verdict['problems']))
        if tested is not True:
            errors.append('a passing report must record the real protocol attempt')
    witness = report.get('witness_verdict')
    if isinstance(witness, dict) and witness.get('status') == 'BLOCKED' \
            and status == 'PASS':
        errors.append('a blocked witness capability cannot be a PASS')
    return errors


def self_check(checks):
    """Boxed form of the report, so --self-test can require every rule without a child."""
    report = base_report('self-test')
    report['cleanup_complete'] = True
    report['env'] = {'ok': True, 'problems': []}
    report['actors'] = {role: {'started': True, 'started_business': True, 'status': 'PASS',
                               'neighbor_ok': True, 'result_ok': True}
                        for role in ROLES}
    report['cross'] = {'ok': True, 'problems': []}
    report['witness_verdict'] = {'ok': True, 'status': 'PASS', 'problems': [], 'pairs': 16,
                                 'directions': {'A_to_B': 8, 'B_to_A': 8}}
    report['witness_cross'] = {'ok': True, 'problems': []}
    report['budget'] = {'ok': True, 'problems': []}
    report['nat_trace_business'] = {'ok': True, 'problems': []}
    report['cleanup'] = {'complete': True}
    report['mesh_protocol_tested'] = True
    report['status'] = 'PASS'
    report['classification'] = None
    if validate_report(report):
        checks.append(f'a corroborated passing report was rejected: '
                      f'{validate_report(report)!r}')
    for what, change in (
            ('a missing witness verdict', {'witness_verdict': None}),
            ('a blocked witness', {'witness_verdict': dict(
                report['witness_verdict'], ok=False, status='BLOCKED')}),
            ('a failing Actor', {'actors': dict(report['actors'],
                                                R={'started': True,
                                                   'started_business': True,
                                                   'status': 'FAIL'})}),
            ('an unproven environment', {'env': {'ok': False, 'problems': ['x']}}),
            ('a cross mismatch', {'witness_cross': {'ok': False, 'problems': ['x']}}),
            ('an incomplete cleanup', {'cleanup': {'complete': False}}),
            ('a public permission', {'public_deployment_allowed': True}),
            ('a protocol claim without an attempt',
             {'mesh_protocol_tested': True, 'actors': {}}),
            ('a scope that claims the matrix', {'scope': dict(
                report['scope'], dual_nat_matrix=True)})):
        if not validate_report(dict(report, **change)):
            checks.append(f'the schema accepted {what}')
    if validate_report(base_report('self-test')):
        checks.append('the base report was rejected')
    for what, broken in (
            ('a passing report with a classification',
             dict(report, classification='MESH_RELAY_FAILED')),
            ('a failing report without a known classification',
             dict(report, status='FAIL', classification='OOPS', mesh_protocol_tested=False)),
            ('a blocked report classified as a failure',
             dict(report, status='BLOCKED', classification='INVALID_LAB',
                  mesh_protocol_tested=False)),
            ('a report with unmeasured latency', dict(report, latency_ms=1.0))):
        if not validate_report(broken):
            checks.append(f'the schema accepted {what}')


def setup_checks(checks):
    """The wiring is data, so every address rule is checkable without a namespace."""
    commands = build_setup({'client_a': 1, 'nat_a': 2, 'client_b': 3, 'nat_b': 4,
                            'relay': 5})
    roles = {role for role, _argv in commands}
    if roles != set(HOLDER_ROLES):
        checks.append(f'the setup commands target {sorted(roles)!r}')
    if 'parent' in roles:
        checks.append('setup commands must never target the parent netns')
    veths = [(role, argv) for role, argv in commands if 'veth' in argv]
    if len(veths) != 4:
        checks.append(f'the cell needs four veth pairs, found {len(veths):d}')
    for role, argv in veths:
        if role not in ('nat_a', 'nat_b'):
            checks.append(f'a veth pair is created outside its NAT child: {role!r}')
    routes = [(role, argv) for role, argv in commands
              if argv[:2] == ['ip', 'route'] and argv[2] == 'add']
    if len(routes) != 2:
        checks.append(f'each client must get exactly one route, found {len(routes):d}')
    for role, argv in routes:
        if role not in ('client_a', 'client_b'):
            checks.append(f'a client route is installed in {role!r}')
        if 'default' in argv:
            checks.append(f'a setup command installs a default route: {argv!r}')
    for role, argv in commands:
        joined = ' '.join(argv)
        for token in FIXTURE.BANNED_TOKENS:
            if token in joined:
                checks.append(f'setup command uses banned token {token!r}')
        if role == 'relay' and ('ip_forward' in joined or 'sysctl' in joined):
            checks.append('the relay child must not enable forwarding')
    for role, argv in build_tun_activation(SIDES['A']['public_cidr']):
        if role != 'nat':
            checks.append(f'the policy table is touched outside a NAT child: {role!r}')
    for side, cfg in SIDES.items():
        if cfg['public_cidr'] == cfg['other_cidr']:
            checks.append(f'side {side} has one public subnet twice')
        if not cfg['public_cidr'].endswith('/24') or not cfg['client_cidr'].endswith('/30'):
            checks.append(f'side {side} subnets are not the fixed ones')
        if not cfg['public'].startswith('192.168.17') or not cfg['client_ip'].startswith('10.7'):
            checks.append(f'side {side} addresses are not the fixed private ones')
    if len({SIDES[side]['public_cidr'] for side in SIDES}) != 2:
        checks.append('both NATs would share one public subnet')
    if len({SIDES[side]['client_cidr'] for side in SIDES}) != 2:
        checks.append('both clients would share one private subnet')
    for name, source in (('relay', RELAY_SOURCE), ('witness', WITNESS_SOURCE),
                         ('relay-forwarding-off', DISABLE_RELAY_FORWARDING_SOURCE),
                         ('sysctl', sysctl_source(IF_LAN_A, IF_PUB_A)),
                         ('tun-sysctl', tun_sysctl_source())):
        for token in FIXTURE.BANNED_TOKENS + ('shell=True', '/bin/sh', 'bash', '-c '):
            if token in source:
                checks.append(f'the {name} source uses banned token {token!r}')
        if 'fork' in source or 'import subprocess' in source:
            checks.append(f'the {name} wrapper must execve directly, never fork')
    if '--json' not in RELAY_SOURCE or SCENARIO not in RELAY_SOURCE:
        checks.append('the Actor wrapper must run the fixed nat_relay mode')
    if ROLE_ENV not in RELAY_SOURCE:
        checks.append('the Actor wrapper must set the role environment fact')
    if 'BEE_LAB_NODE_NETNS_INODE' not in RELAY_SOURCE \
            or 'BEE_LAB_PARENT_NETNS_INODE' not in RELAY_SOURCE:
        checks.append('the Actor wrapper must pass both netns inode facts')
    if '--capture' not in WITNESS_SOURCE or '[sys.executable, script, "--capture"]' not in WITNESS_SOURCE:
        checks.append('the witness wrapper must run the adjacent --capture script')
    if 'BEE_LAB_NODE_NETNS_INODE' not in WITNESS_SOURCE:
        checks.append('the witness wrapper must pass the owned inode fact')
    if RELAY_ALARM <= RELAY_DEADLINE_MS // 1000:
        checks.append('the Actor wrapper alarm must outlive the Actor deadline')
    if MATRIX.PAIR_RESULT_TIMEOUT > RELAY_RESULT_TIMEOUT:
        checks.append('the Actor result wait must outlive the wrapper alarm')
    if RELAY_MIN_REMAINING < RELAY_ALARM + MATRIX.OBSERVER_SNAPSHOT_TIMEOUT \
            + MATRIX.PAIR_TRACE_SETTLE:
        checks.append(f'{RELAY_MIN_REMAINING:d}s cannot cover a {RELAY_ALARM:d}s Actor plus '
                      'its evidence reads')
    if RELAY_MIN_REMAINING >= RELAY_WORKER_ALARM:
        checks.append('the remaining-alarm gate could never pass for a NAT worker')
    if RELAY_HOLDER_LIFETIME < RELAY_MIN_REMAINING + RELAY_ALARM:
        checks.append('a holder would die under a business stage it admitted')
    if WITNESS_ALARM < RELAY_ALARM:
        checks.append('the witness wrapper must outlive the Actor wrapper')


def budget_checks(checks):
    """The shared outer bound never widens an older mode, and this cell counts exactly."""
    if RELAY_CELL_REGISTRATIONS != 14:
        checks.append(f'this cell registers {RELAY_CELL_REGISTRATIONS:d}, not 14')
    if ENV_PEAK != 9:
        checks.append(f'the ENV stage peaks at {ENV_PEAK:d}, not 9')
    if RELAY_CELL_PEAK != 11:
        checks.append(f'the business stage peaks at {RELAY_CELL_PEAK:d}, not 11')
    if len(HOLDER_ROLES) != 5 or len(ROLES) != 3:
        checks.append('this cell is not five holders, two NATs, an observer, two clients, '
                      'three Actors and a witness')
    if FIXTURE.MAX_PROCESSES < RELAY_CELL_REGISTRATIONS:
        checks.append('the shared fixture bound is below this cell\'s registrations')
    for node_mode, mesh_mode, expected in [(False, False, (6, 6)), (True, False, (7, 6)),
                                           (False, True, (8, 7))]:
        if MATRIX.mode_process_limits(node_mode, mesh_mode) != expected:
            checks.append('an older mode lost its own registration/peak budget')
    if MATRIX.mode_budget_verdict(7, 6, *MATRIX.mode_process_limits(False, False))['ok']:
        checks.append('the default mode accepted a seventh registration')
    if MATRIX.mode_budget_verdict(8, 7, *MATRIX.mode_process_limits(True, False))['ok']:
        checks.append('the node-stun mode accepted an eighth registration')
    if MATRIX.mode_budget_verdict(9, 7, *MATRIX.mode_process_limits(False, True))['ok']:
        checks.append('the mesh-pair mode accepted a ninth registration')
    if MATRIX.mode_budget_verdict(8, 8, *MATRIX.mode_process_limits(False, True))['ok']:
        checks.append('the mesh-pair mode accepted a peak of eight')


def gate_checks(checks):
    now = 1000.0
    fresh = {'nat_a': (now, RELAY_WORKER_ALARM), 'relay_holder': (now, RELAY_HOLDER_LIFETIME)}
    if not remaining_gate(fresh, now)['ok']:
        checks.append('the remaining-alarm gate rejected fresh workers')
    at_limit = {'nat_a': (now, RELAY_WORKER_ALARM)}
    if not remaining_gate(at_limit, now + RELAY_WORKER_ALARM - RELAY_MIN_REMAINING)['ok']:
        checks.append('the gate rejected exactly the minimum remaining alarm')
    if remaining_gate(at_limit,
                      now + RELAY_WORKER_ALARM - RELAY_MIN_REMAINING + 0.5)['ok']:
        checks.append('the gate accepted less than the minimum remaining alarm')
    if remaining_gate({'h': (now, RELAY_HOLDER_LIFETIME)},
                      now + RELAY_HOLDER_LIFETIME)['ok']:
        checks.append('the gate accepted an exhausted holder')
    if remaining_gate({}, now)['ok'] is not True:
        checks.append('the gate rejected an empty worker set')


def actor_checks(checks):
    """Ready/bound/neighbor judges, then the result judge and both cross judgements."""
    key = '1' * 64
    ready = json.dumps({'event': 'ready', 'scenario_id': SCENARIO, 'role': 'A',
                        'public_key_hex': key}) + '\n'
    if not actor_ready_verdict(ready, 'A')['ok']:
        checks.append('a valid Actor ready line was rejected')
    for what, broken, role in (
            ('the other role', ready, 'B'),
            ('no newline', ready.rstrip(), 'A'),
            ('an empty line', '', 'A'),
            ('an oversized line', 'x' * (RELAY_READY_MAX + 1) + '\n', 'A'),
            ('another scenario', ready.replace(SCENARIO, 'nat_peer'), 'A'),
            ('an uppercase key', ready.replace(key, 'A' * 64), 'A'),
            ('an extra key', ready.rstrip()[:-1] + ', "secret": "x"}\n', 'A')):
        if actor_ready_verdict(broken, role)['ok']:
            checks.append(f'a ready line with {what} was accepted')
    isolation = {'uid_map_initial': False, 'child_netns_inode': 100,
                 'parent_netns_inode': 7, 'own_netns_inode': 100}

    def bound(role, addresses, socket=0):
        return {'event': 'bound', 'scenario_id': SCENARIO, 'role': role, 'socket': socket,
                'local_addrs': addresses, 'isolation': dict(isolation)}

    if not actor_bound_verdict(bound('R', ['192.168.170.10:47777',
                                          '192.168.171.10:47777'], None), 'R', 100, 7)['ok']:
        checks.append('a valid R bound event was rejected')
    if not actor_bound_verdict(bound('A', ['10.77.0.2:41000']), 'A', 100, 7)['ok']:
        checks.append('a valid A bound event was rejected')
    if not actor_bound_verdict(bound('B', ['10.78.0.2:41000']), 'B', 100, 7)['ok']:
        checks.append('a valid B bound event was rejected')
    for what, record, role, child, parent in (
            ('R with one socket', bound('R', ['192.168.170.10:47777'], None), 'R', 100, 7),
            ('R on another address', bound('R', ['192.168.170.11:47777',
                                                '192.168.171.10:47777'], None), 'R', 100, 7),
            ('A on B private address', bound('A', ['10.78.0.2:41000']), 'A', 100, 7),
            ('A on a zero port', bound('A', ['10.77.0.2:0']), 'A', 100, 7),
            ('A on another socket', bound('A', ['10.77.0.2:41000'], 1), 'A', 100, 7),
            ('an extra bound key', dict(bound('A', ['10.77.0.2:41000']), extra=1), 'A',
             100, 7),
            ('a result event', dict(bound('A', ['10.77.0.2:41000']), event='result'), 'A',
             100, 7),
            ('a missing isolation', dict(bound('A', ['10.77.0.2:41000']), isolation=None),
             'A', 100, 7),
            ('a foreign child inode', bound('A', ['10.77.0.2:41000']), 'A', 101, 7),
            ('no bound event', None, 'A', 100, 7)):
        if actor_bound_verdict(record, role, child, parent)['ok']:
            checks.append(f'a bound event with {what} was accepted')

    def neighbor(role, node_id, epochs):
        return {'event': 'neighbor_ready', 'scenario_id': SCENARIO, 'role': role,
                'node_id': node_id, 'neighbor_epochs': epochs}

    good_a = neighbor('A', 'b' * 64, {'R': '1' * 32})
    good_b = neighbor('B', 'c' * 64, {'R': '2' * 32})
    good_r = neighbor('R', 'a' * 64, {'A': '1' * 32, 'B': '2' * 32})
    for role, record in (('A', good_a), ('B', good_b), ('R', good_r)):
        verdict = actor_neighbor_verdict(record, role)
        if not verdict['ok']:
            checks.append(f'a valid {role} neighbor_ready was rejected: '
                          f'{verdict["problems"]!r}')
    if not neighbor_cross_verdict(actor_neighbor_verdict(good_a, 'A'),
                                  actor_neighbor_verdict(good_b, 'B'),
                                  actor_neighbor_verdict(good_r, 'R'))['ok']:
        checks.append('a valid neighbor cross-check was rejected')
    for what, records in (
            ('the same hop epoch',
             (neighbor('A', 'b' * 64, {'R': '1' * 32}),
              neighbor('B', 'c' * 64, {'R': '1' * 32}),
              neighbor('R', 'a' * 64, {'A': '1' * 32, 'B': '1' * 32}))),
            ('disagreeing sides',
             (neighbor('A', 'b' * 64, {'R': '9' * 32}),
              neighbor('B', 'c' * 64, {'R': '2' * 32}),
              neighbor('R', 'a' * 64, {'A': '1' * 32, 'B': '2' * 32}))),
            ('a repeated node id',
             (neighbor('A', 'a' * 64, {'R': '1' * 32}),
              neighbor('B', 'a' * 64, {'R': '2' * 32}),
              neighbor('R', 'a' * 64, {'A': '1' * 32, 'B': '2' * 32})))):
        verdicts = (actor_neighbor_verdict(records[0], 'A'),
                    actor_neighbor_verdict(records[1], 'B'),
                    actor_neighbor_verdict(records[2], 'R'))
        if neighbor_cross_verdict(*verdicts)['ok']:
            checks.append(f'a neighbor cross-check with {what} was accepted')
    for what, record, role in (
            ('three hop epochs for A', neighbor('A', 'b' * 64, {'R': '1' * 32,
                                                               'B': '2' * 32}), 'A'),
            ('a missing R epoch', neighbor('A', 'b' * 64, {}), 'A'),
            ('a one-epoch R', neighbor('R', 'a' * 64, {'A': '1' * 32}), 'R'),
            ('a short epoch', neighbor('A', 'b' * 64, {'R': '1' * 31}), 'A'),
            ('a bad node id', neighbor('A', 'zz', {'R': '1' * 32}), 'A'),
            ('an extra key', dict(neighbor('A', 'b' * 64, {'R': '1' * 32}), extra=1), 'A')):
        if actor_neighbor_verdict(record, role)['ok']:
            checks.append(f'a neighbor_ready with {what} was accepted')

    a, b, r = relay_record('A'), relay_record('B'), relay_record('R')
    for role, record in (('A', a), ('B', b), ('R', r)):
        verdict = actor_result_verdict(record, role)
        if not verdict['ok']:
            checks.append(f'a valid {role} result was rejected: {verdict["problems"]!r}')
    if not result_cross_verdict(a, b, r)['ok']:
        checks.append('a valid result cross-check was rejected')
    forged = {
        'a FAIL status': {'status': 'FAIL'},
        'an error code': {'error_code': 'PATH_INACTIVE'},
        'the wrong mode': {'mode': 'NOISE'},
        'an unmeasured protocol': {'mesh_protocol_tested': False},
        'a true public permission': {'public_deployment_allowed': True},
        'an elapsed past the deadline': {'elapsed_ms': RELAY_DEADLINE_MS + 1},
        'a missing peer id': {'peer_node_ids': {'B': 'c' * 64}},
        'a self peer id': {'peer_node_ids': {'B': 'b' * 64, 'R': 'a' * 64}},
        'a missing hop epoch': {'neighbor_epochs': {}},
        'a foreign local address': {'local_addrs': ['10.77.0.9:41000']},
        'a missing statistic set': {'stats': None},
        'a nonzero error counter': {'stats': {'sent_data': 8, 'wire_sent_data': 8,
                                             'delivered': 8, 'forwarded': 0,
                                             'control_errors': 1, 'dropped': 0}},
    }
    for what, change in forged.items():
        if actor_result_verdict(dict(a, **change), 'A')['ok']:
            checks.append(f'an A result with {what} was accepted')
    for what, change in (
            ('seven sent packets', {'sent': 7}),
            ('seven received packets', {'received': 7}),
            ('seven verified payloads', {'payload_verified': 7}),
            ('seven unique counters', {'unique_sent_counters': 7}),
            ('seven unique sequences', {'unique_received_sequences': 7}),
            ('a non-contiguous counter run', {'counter_contiguous': False}),
            ('an unstable epoch', {'epoch_stable': False}),
            ('an inactive path', {'path_active': False}),
            ('no session', {'session_count': 0}),
            ('two sessions', {'session_count': 2}),
            ('the hop epoch reused as the session epoch', {'session_epoch': '1' * 32}),
            ('a non-hex session epoch', {'session_epoch': 'zz'}),
            ('a nonzero forwarded count', {'stats': {'sent_data': 8, 'wire_sent_data': 8,
                                                'delivered': 8, 'forwarded': 1,
                                                'control_errors': 0, 'dropped': 0}})):
        if actor_result_verdict(dict(a, **change), 'A')['ok']:
            checks.append(f'an A result with {what} was accepted')
    for what, change in (
            ('a nonzero delivered count', {'stats': dict(r['stats'], delivered=1)}),
            ('a nonzero sent_data count', {'stats': dict(r['stats'], sent_data=8)}),
            ('a forwarded count of 8', {'stats': dict(r['stats'], forwarded=8)}),
            ('a wire count of 15', {'stats': dict(r['stats'], wire_sent_data=15)}),
            ('a missing wire count', {'stats': {key: value for key, value in
                                                r['stats'].items()
                                                if key != 'wire_sent_data'}}),
            ('one neighbor', {'resources': dict(r['resources'], neighbors=1)}),
            ('one hop epoch', {'resources': dict(r['resources'], hop_epochs=1)}),
            ('a session', {'session_count': 1}),
            ('a non-empty inbox', {'resources': dict(r['resources'], inbox=1)}),
            ('a frame length claim', {'frame_len': 120})):
        if actor_result_verdict(dict(r, **change), 'R')['ok']:
            checks.append(f'an R result with {what} was accepted')
    for what, broken_a, broken_b, broken_r in (
            ('different session epochs', {'session_epoch': 'f' * 32}, b, r),
            ('a swapped R identity', a, b, dict(r, node_id='9' * 64)),
            ('a shared hop epoch', a, b, dict(r, neighbor_epochs={'A': '1' * 32,
                                                                 'B': '1' * 32})),
            ('a cross-wired endpoint', a, dict(b, peer_node_ids={'A': 'a' * 64,
                                                                'R': 'a' * 64}), r),
            ('the session epoch as a hop epoch', dict(a, session_epoch='1' * 32), b, r)):
        if result_cross_verdict(dict(a, **broken_a), dict(b, **broken_b),
                                dict(r, **broken_r))['ok']:
            checks.append(f'a result cross-check with {what} was accepted')


def relay_record(role):
    """A minimal synthetic `nat_relay` result in the shape the Actor really prints."""
    ids = {'A': 'b' * 64, 'B': 'c' * 64, 'R': 'a' * 64}
    epochs = {'A': {'R': '1' * 32}, 'B': {'R': '2' * 32},
              'R': {'A': '1' * 32, 'B': '2' * 32}}[role]
    record = {'event': 'result', 'scenario_id': SCENARIO, 'role': role, 'status': 'PASS',
              'error_code': None, 'reason': None, 'node_id': ids[role],
              'peer_node_ids': {peer: ids[peer] for peer in ROLES if peer != role},
              'neighbor_epochs': dict(epochs),
              'local_addrs': ([f'{SIDES["A"]["endpoint"][0]}:{RELAY_PORT:d}',
                               f'{SIDES["B"]["endpoint"][0]}:{RELAY_PORT:d}']
                              if role == 'R'
                              else [f'{SIDES[role]["client_ip"]}:41000']),
              'isolation': {'uid_map_initial': False, 'child_netns_inode': 100,
                            'parent_netns_inode': 7, 'own_netns_inode': 100},
              'elapsed_ms': 900, 'mode': 'HOP_AUTH', 'mesh_protocol_tested': True,
              'socket': None if role == 'R' else 0,
              'controlled_public_relay_test_allowed': False,
              'public_deployment_allowed': False}
    if role == 'R':
        record.update({
            'session_epoch': None, 'session_count': 0,
            'stats': {'sent_data': 0, 'wire_sent_data': 2 * COUNTS,
                      'forwarded': 2 * COUNTS, 'delivered': 0, 'control_errors': 0,
                      'dropped': 0},
            'resources': {'neighbors': 2, 'hop_epochs': 2, 'inbox': 0, 'sessions': 0}})
    else:
        record.update({
            'session_epoch': 'e' * 32, 'session_count': 1, 'path_active': True,
            'direct_install_error': 'NO_NEIGHBOR' if role == 'A' else None,
            'sent': COUNTS, 'received': COUNTS, 'payload_verified': COUNTS,
            'unique_sent_counters': COUNTS, 'unique_received_sequences': COUNTS,
            'counter_contiguous': True, 'epoch_stable': True,
            'stats': {'sent_data': COUNTS, 'wire_sent_data': COUNTS,
                      'delivered': COUNTS, 'forwarded': 0, 'control_errors': 0,
                      'dropped': 0},
            'resources': {'sessions': 1, 'neighbors': 1, 'hop_epochs': 1, 'inbox': 0}})
    return record


def witness_record(direction, phase, counter):
    return {'direction': direction, 'phase': phase, 'counter': counter,
            'ttl': 8 if phase == 'ingress' else 7,
            'label': 17 if direction == 'A_to_B' else 23,
            'wire_len': 200 + counter,
            'sha256': hashlib.sha256(f'{direction}:{counter}'.encode()).hexdigest()}


def witness_record_set():
    return [witness_record(direction, phase, counter)
            for direction in WITNESS_DIRECTIONS
            for counter in range(COUNTS)
            for phase in WITNESS_PHASES]


def witness_document(**overrides):
    record = {'event': 'result', 'scenario_id': WITNESS_SCENARIO, 'status': 'PASS',
              'scope': WITNESS_SCOPE, 'records': witness_record_set(),
              'matched_pairs': WITNESS_PAIRS, 'captured_data': WITNESS_RECORDS,
              'errors': [], 'controlled_public_relay_test_allowed': False,
              'public_deployment_allowed': False, 'raw_bytes_logged': False}
    record.update(overrides)
    return record


def witness_checks(checks):
    """The independent witness judge: 32 records, 16 re-derived pairs, no length shortcut."""
    line = json.dumps({'event': 'ready', 'scenario_id': WITNESS_SCENARIO,
                       'status': 'PASS'}) + '\n'
    if not witness_ready_verdict(line)['ok']:
        checks.append('a valid witness ready line was rejected')
    for what, broken in (
            ('the other scenario', line.replace(WITNESS_SCENARIO, SCENARIO)),
            ('a blocked readiness', line.replace('"PASS"', '"BLOCKED"')),
            ('an extra key', line.rstrip()[:-1] + ', "extra": 1}\n'),
            ('no newline', line.rstrip())):
        if witness_ready_verdict(broken)['ok']:
            checks.append(f'a witness ready line with {what} was accepted')
    good = witness_document()
    verdict = witness_result_verdict(good)
    if not verdict['ok']:
        checks.append(f'a valid witness result was rejected: {verdict["problems"]!r}')
    if verdict['pairs'] != WITNESS_PAIRS or verdict['directions'] != {'A_to_B': COUNTS,
                                                                    'B_to_A': COUNTS}:
        checks.append('the witness judge miscounted its pairs')
    # Equal lengths alone are not evidence: a digest mismatch must still fail.
    same_len = [dict(entry) for entry in witness_record_set()]
    same_len[1]['sha256'] = 'f' * 64
    if witness_result_verdict(witness_document(records=same_len))['ok']:
        checks.append('the witness judge accepted equal lengths with a different digest')
    for what, document in (
            ('a BLOCKED status', witness_document(status='BLOCKED',
                                                  errors=['CAP_NET_RAW_MISSING'])),
            ('a FAIL status', witness_document(status='FAIL', errors=['SHORT_CAPTURE'])),
            ('31 records', witness_document(records=witness_record_set()[:-1])),
            ('a duplicated record', witness_document(
                records=witness_record_set()[:-1] + [witness_record('A_to_B', 'ingress', 0)])),
            ('15 matched pairs', witness_document(matched_pairs=15)),
            ('31 captured frames', witness_document(captured_data=31)),
            ('a raw payload', witness_document(raw_bytes_logged=True)),
            ('a true public permission', witness_document(public_deployment_allowed=True)),
            ('another scope', witness_document(scope='nat_relay')),
            ('an unbounded error body', witness_document(errors=['x' * 400])),
            ('a non-ASCII error', witness_document(errors=['ÜNSUPPORTED'])),
            ('an extra key', dict(good, counts={'captured': 32}))):
        if witness_result_verdict(document)['ok']:
            checks.append(f'the witness judge accepted {what}')
    ttl = [dict(entry) for entry in witness_record_set()]
    for entry in ttl:
        if entry['phase'] == 'egress':
            entry['ttl'] = entry['ttl'] + 1
    if witness_result_verdict(witness_document(records=ttl))['ok']:
        checks.append('the witness judge accepted egress TTL that did not decrease')
    zero_label = [dict(entry) for entry in witness_record_set()]
    zero_label[0]['label'] = 0
    if witness_result_verdict(witness_document(records=zero_label))['ok']:
        checks.append('the witness judge accepted a zero label')
    mutated = [dict(entry) for entry in witness_record_set()]
    for entry in mutated:
        if entry['direction'] == 'B_to_A' and entry['counter'] == 3 \
                and entry['phase'] == 'egress':
            entry['sha256'] = 'e' * 64
    if witness_result_verdict(witness_document(records=mutated))['ok']:
        checks.append('the witness judge accepted one mutated digest')

    actors = {'A': relay_record('A'), 'B': relay_record('B'), 'R': relay_record('R')}
    cross = result_cross_verdict(actors['A'], actors['B'], actors['R'])
    if not witness_cross_verdict(verdict, actors, cross)['ok']:
        checks.append('a corroborated witness/Actor crossing was rejected')
    for what, broken in (
            ('seven forwarded frames',
             {'R': dict(relay_record('R'), stats=dict(relay_record('R')['stats'],
                                                      forwarded=7))}),
            ('an endpoint that sent seven',
             {'A': dict(relay_record('A'), sent=7)})):
        broken_actors = dict(actors, **broken)
        if witness_cross_verdict(verdict, broken_actors, cross)['ok']:
            checks.append(f'the witness crossing accepted {what}')
    if witness_cross_verdict(dict(verdict, pairs=15), actors, cross)['ok']:
        checks.append('the witness crossing accepted a short pair count')


def env_checks(checks):
    """Per-side environment independence and the snapshot/final agreement."""
    stun = {key: 1 for key in BIND_KEYS}

    def snapshot(served=None):
        return {'event': 'snapshot', 'complete': True, 'stun': dict(served or stun),
                'filtering': {'opens': 2, 'sent': dict.fromkeys(FILTER_LABELS, 2),
                              'sent_total': 6}}

    def client():
        return {'mapping': {'observations': [{'external_port': 40001}] * 4},
                'filtering': {'received': dict.fromkeys(FILTER_LABELS, 1)},
                'allocation': {'summary': {'ok': True}},
                'axis_selfcheck': {'ok': True}, 'error': None}

    traces = {side: {'ok': True, 'settled': True, 'complete': True,
                     'counts': {'mapped': 2, 'inbound_dropped': 0, 'inbound_passed': 7}}
              for side in ('A', 'B')}
    clients = {'A': client(), 'B': client()}
    verdict = env_verdict(clients, snapshot(), traces)
    if not verdict['ok']:
        checks.append(f'a valid ENV verdict was rejected: {verdict["problems"]!r}')
    # One side's own client never received a source: the other side cannot carry it.
    filtered = {'A': client(),
                'B': dict(client(), filtering={'received': {'same_tuple': 1,
                                                             'same_ip_other_port': 0,
                                                             'other_ip': 0}})}
    if env_verdict(filtered, snapshot(), traces)['ok']:
        checks.append('one side without three delivered sources was accepted')
    # Each side's NAT trace only sees its own traffic, so a contradiction is local.
    if env_verdict(clients, snapshot(),
                   {'A': traces['A'], 'B': dict(traces['B'], counts=dict(traces['B']['counts'], inbound_passed=2))})['ok']:
        checks.append('the ENV verdict accepted a side whose own trace lost replies')
    served = dict(stun)
    for host, port in side_dests('B'):
        served[f'{host}:{port:d}'] = 0
    if env_verdict(clients, snapshot(served), traces)['ok']:
        checks.append('the ENV verdict accepted an unserved listener')
    if env_verdict(clients, snapshot(),
                   {'A': traces['A'], 'B': dict(traces['B'], counts=dict(traces['B']['counts'], inbound_dropped=5))})['ok']:
        checks.append('the ENV verdict accepted a trace with an EIF drop')
    if env_verdict(clients, snapshot(),
                   {'A': traces['A'], 'B': dict(traces['B'], settled=False)})['ok']:
        checks.append('the ENV verdict accepted an unsettled trace')
    failing_axis = {'A': dict(client(), axis_selfcheck={'ok': False}), 'B': client()}
    if env_verdict(failing_axis, snapshot(), traces)['ok']:
        checks.append('the ENV verdict accepted a failing axis self-check')
    if env_verdict(clients, {'complete': False}, traces)['ok']:
        checks.append('the ENV verdict accepted an incomplete observer snapshot')
    short = dict(stun)
    short.pop(BIND_KEYS[0])
    if env_verdict(clients, snapshot(short), traces)['ok']:
        checks.append('the ENV verdict accepted a snapshot missing a listener')
    if not snapshot_matches_final(snapshot(), snapshot())['ok']:
        checks.append('an unchanged snapshot/final pair was rejected')
    moved = dict(stun)
    moved[BIND_KEYS[0]] = 2
    if snapshot_matches_final(snapshot(), snapshot(moved))['ok']:
        checks.append('traffic after the snapshot went unnoticed')
    if snapshot_matches_final(snapshot(), None)['ok']:
        checks.append('a missing observer final total was accepted')


def trace_checks(checks):
    """Business traffic is a separate monotonic delta, never part of the ENV equation."""
    before = {'ok': True, 'settled': True, 'complete': True,
              'counts': dict.fromkeys(MATRIX.TRACE_COUNTERS, 3)}
    after = dict(before, counts=dict.fromkeys(MATRIX.TRACE_COUNTERS, 9))
    verdict = business_trace_verdict(before, after)
    if not verdict['ok']:
        checks.append(f'a monotonic business delta was rejected: {verdict["problems"]!r}')
    if verdict['delta']['inbound_passed'] != 6:
        checks.append('the business delta is not the difference of the two totals')
    if business_trace_verdict(before, dict(after, complete=False))['ok']:
        checks.append('an unreadable business trace was accepted')
    if business_trace_verdict(before, dict(after, settled=False))['ok']:
        checks.append('an unsettled business trace was accepted')
    backwards = dict(after, counts=dict.fromkeys(MATRIX.TRACE_COUNTERS, 1))
    if business_trace_verdict(before, backwards)['ok']:
        checks.append('a NAT trace that went backwards was accepted')
    for phase in ('before', 'after'):
        for value in ({}, dict.fromkeys(MATRIX.TRACE_COUNTERS, False)):
            broken = dict(before if phase == 'before' else after, counts=value)
            verdict = business_trace_verdict(broken, after) if phase == 'before' else \
                business_trace_verdict(before, broken)
            if verdict['ok'] or verdict['delta'] is not None:
                checks.append(f'{phase} trace missing real counts was invented as zero')



def io_checks(checks):
    """The fixed stdin documents and the binary/witness artifact gates."""
    cfg = relay_cfg({'B': 'b' * 64, 'R': 'a' * 64}, '2' * 64)
    parsed = json.loads(cfg)
    if parsed != {'peer_public_key_hex': {'B': 'b' * 64, 'R': 'a' * 64},
                  'network_id_hex': '2' * 64}:
        checks.append(f'the configuration document is {cfg!r}')
    if len(cfg.encode()) > RELAY_CFG_MAX or len(start_doc().encode()) > RELAY_CFG_MAX:
        checks.append('a fixed stdin document exceeds its bound')
    if json.loads(start_doc()) != START_DOC:
        checks.append('the start document is not exactly {"start": true}')
    network_id = MATRIX.pair_network_id()
    if network_id == MATRIX.pair_network_id():
        checks.append('two cells would share one network id')
    default = MATRIX.node_binary_path({})
    if default != os.path.join(REPO_ROOT, 'target', 'debug', 'examples', 'network-fixture'):
        checks.append(f'the default artifact path is {default!r}')
    if MATRIX.node_binary_path({'CARGO_TARGET_DIR': '/tmp/t'}) \
            != '/tmp/t/debug/examples/network-fixture':
        checks.append('an explicit CARGO_TARGET_DIR was not honoured')
    if MATRIX.node_binary_path({'BEE_LAB_RELAY': '/bin/sh'}) != default:
        checks.append('the artifact path honoured an unrelated environment variable')
    missing = MATRIX.node_binary_check(os.path.join(REPO_ROOT, 'target', 'debug',
                                                   'absent-mesh-lab'))
    if missing['ok'] or 'missing' not in (missing['reason'] or ''):
        checks.append('a missing mesh-lab artifact was not rejected as missing')
    absent = witness_script_check(os.path.join(HERE, 'absent-relay-witness.py'))
    if absent['ok'] or 'missing' not in (absent['reason'] or ''):
        checks.append('a missing witness script was not rejected as missing')
    if witness_script_check(HERE)['reason'] != 'relay witness is not a regular file':
        checks.append('the witness gate accepted a directory')
    if EXIT['PASS'] != 0 or EXIT['FAIL'] == 0 or EXIT['BLOCKED'] == 0 \
            or EXIT['NOT_TESTED'] == 0:
        checks.append('only PASS may exit 0')


def input_checks(checks):
    """The CLI refuses a missing mode, an extra argument and any address or command."""
    parser = build_parser()
    rejected, accepted = 0, 0
    for argv in ([], ['--smoke', '--self-test'], ['--matrix'], ['--run'],
                 ['--smoke', '--cell', 'EIM-EIF-sequential'],
                 ['--smoke', '--public', '1.2.3.4'], ['--smoke', '--program', '/bin/sh']):
        try:
            with contextlib.redirect_stderr(io.StringIO()):
                parser.parse_args(argv)
        except SystemExit:
            rejected += 1
            continue
        accepted += 1
    if rejected != 7 or accepted:
        checks.append(f'the CLI accepted {accepted:d} malformed invocations')
    if not parser.parse_args(['--smoke']).smoke:
        checks.append('the CLI did not enable --smoke when asked')
    if not parser.parse_args(['--self-test']).self_test:
        checks.append('the CLI did not enable --self-test when asked')
    if parser.parse_args(['--smoke']).self_test:
        checks.append('--smoke also enabled --self-test')



def recovery_checks(checks):
    """Guard documents and real pre-spawn branches, using only stub processes."""
    from types import SimpleNamespace
    from unittest.mock import Mock, patch

    early = witness_document(status='BLOCKED', records=[], matched_pairs=0,
                             captured_data=0, errors=['CONTEXT_' + 'x' * 95] * 8)
    line = json.dumps(early) + '\n'
    refused = witness_ready_verdict(line)
    if len(line) <= RELAY_READY_MAX or refused.get('blocked') is not True:
        checks.append('a long valid witness refusal was lost under the ready bound')
    if witness_ready_verdict(json.dumps(dict(early, public_deployment_allowed=True))
                             + '\n').get('blocked'):
        checks.append('a malformed refusal was classified as a capability block')
    actor = new_actor('A', {'inode': 100})
    process = Mock()
    process.wait.return_value = 2
    document = {'event': 'result', 'scenario_id': SCENARIO, 'role': 'A',
                'status': 'BLOCKED', 'mesh_protocol_tested': False,
                'controlled_public_relay_test_allowed': False,
                'public_deployment_allowed': False, 'reason': 'x' * 700}
    owner = Mock()
    owner.spawn.return_value = process
    with patch.object(MATRIX, 'read_marker', return_value=json.dumps(document) + '\n'):
        start_actor(owner, actor, {'pid': 123, 'inode': 100}, 7, {'path': '/fixed/artifact'})
    argv = owner.spawn.call_args.args[0]
    if argv[-5:] != ['/fixed/artifact', str(RELAY_ALARM), 'A', '100', '7']:
        checks.append('the actual Actor wrapper argv lost a role or context fact')
    if not actor_blocked(actor) or actor_blocked({'exit': 2}):
        checks.append('Actor capability evidence was lost or inferred from exit 2 alone')
    report = {'env': {'ok': True}, 'actors': {'A': {'neighbor_ok': True}}, 'status': 'FAIL'}
    if not mesh_protocol_attempted(report):
        checks.append('a real Neighbor attempt was lost when the component failed')
    if mesh_protocol_attempted(dict(report, actors={'A': {'started': True,
                                                         'started_business': True}})):
        checks.append('a mere process launch was counted as a protocol attempt')
    if mesh_protocol_attempted(dict(report, env={'ok': False})):
        checks.append('an invalid lab was counted as a protocol attempt')
    for registered, live, peak_limit in ((14, 0, 11), (9, 9, 9), (11, 11, 11)):
        gate = Fixture()
        gate.peak_limit = peak_limit
        entries = [SimpleNamespace(poll=lambda: None) for _ in range(live)]
        entries += [SimpleNamespace(poll=lambda: 0) for _ in range(registered - live)]
        gate.inner = SimpleNamespace(processes=entries, spawn=Mock())
        try:
            gate.spawn(['never-executed'])
        except FIXTURE.Failure:
            pass
        else:
            checks.append('the actual pre-spawn registration/live gate accepted overflow')
        if gate.inner.spawn.called:
            checks.append('a rejected spawn reached the process factory')


    gate = Fixture()
    gate.peak_limit = RELAY_CELL_PEAK
    entries = [SimpleNamespace(poll=lambda: None) for _ in range(10)]
    def stub_spawn(*_args, **_kwargs):
        process = SimpleNamespace(poll=lambda: None)
        entries.append(process)
        return process
    gate.inner = SimpleNamespace(processes=entries, spawn=stub_spawn)
    gate.spawn(['never-executed'])
    if gate.seen['peak'] != 11:
        checks.append('the business phase rejected or miscounted its valid eleventh process')
    # No actual process exists in these fault tests: verify finalization, not OS cleanup.
    for interrupted in (False, True):
        preflight = (Mock(side_effect=KeyboardInterrupt) if interrupted else
                     Mock(return_value=({'interfaces': ['lo']}, ['INJECTED_CONTEXT'])))
        with patch.object(FIXTURE, 'preflight', preflight), \
                patch.object(FIXTURE, 'netns_interfaces', return_value=['lo']), \
                patch.object(FIXTURE, 'cleanup', return_value={
                    'reaped': False, 'error': 'INJECTED_CLEANUP'}):
            failed = smoke()
        if failed['status'] != 'FAIL' or failed['classification'] != 'CLEANUP_FAILED':
            checks.append('incomplete cleanup hid under BLOCKED or NOT_TESTED')
        if interrupted and 'interrupted by operator' not in failed['reason']:
            checks.append('cleanup failure lost the interruption cause')
        if validate_report(failed):
            checks.append('a cleanup failure produced invalid report schema')


def self_test():
    checks = [f'missing source: {name}' for name, digest in source_hashes().items() if digest is None]
    for name, check in (('report', self_check), ('setup', setup_checks),
                        ('budget', budget_checks), ('gate', gate_checks),
                        ('actor', actor_checks), ('witness', witness_checks),
                        ('env', env_checks), ('trace', trace_checks), ('io', io_checks),
                        ('input', input_checks), ('recovery', recovery_checks)):
        try:
            check(checks)
        except (OSError, ValueError, RuntimeError, TypeError, KeyError, IndexError) as exc:
            checks.append(f'{name} self-test raised {exc!r}')
    return checks


def smoke():
    report = base_report('smoke')
    fixture = Fixture()
    holders = {}
    traces = {}
    env = None
    actors, processes = {}, {}
    status, reason = 'PASS', None
    clean = {}
    try:
        checks, problems = FIXTURE.preflight()
        extra = preflight_extra()
        artifact = MATRIX.node_binary_check(MATRIX.node_binary_path())
        witness = witness_script_check(WITNESS_PATH)
        problems = list(problems) + list(extra['problems'])
        if not artifact['ok']:
            problems.append(artifact['reason'])
        if not witness['ok']:
            problems.append(witness['reason'])
        report['preflight'] = {'fixture': checks, 'lab': extra['checks'],
                               'parent_links': checks.get('interfaces'),
                               'artifact': artifact['ok'], 'witness': witness['ok']}
        report['binary'] = artifact
        report['witness_script'] = witness
        if problems:
            raise FIXTURE.Blocked('; '.join(problems))

        parent_inode = FIXTURE.netns_inode('self')
        report['preflight']['parent_inode'] = parent_inode
        started = {}
        for role in HOLDER_ROLES:
            started[f'holder_{role}'] = (time.monotonic(), RELAY_HOLDER_LIFETIME)
            holders[role] = FIXTURE.start_netns(fixture, parent_inode)
        inodes = {role: holder['inode'] for role, holder in holders.items()}
        if parent_inode in inodes.values() or len(set(inodes.values())) != len(HOLDER_ROLES):
            raise FIXTURE.Blocked(f'the five children are not five distinct anonymous '
                                  f'netns: {inodes!r}')
        report['namespaces'] = {'parent_inode': parent_inode, 'child_inodes': inodes}
        configure(holders, report)

        env = run_env_stage(fixture, holders, report, traces)
        traces = env['traces']
        started.update(env['started'])
        env_value = env_verdict(env['clients'], env['snapshot'], env['settled'])
        env_value['snapshot_final'] = snapshot_matches_final(env['snapshot'], env['final'])
        if not env_value['snapshot_final']['ok']:
            env_value['ok'] = False
            env_value['problems'].extend(env_value['snapshot_final']['problems'])
        gate = remaining_gate(started, time.monotonic())
        env_value['gate'] = gate
        if not gate['ok']:
            # An expired environment is never an Actor failure, so no Actor starts.
            env_value['ok'] = False
            env_value['problems'].extend(gate['problems'])
        report['env'] = env_value
        if not env_value['ok']:
            status, reason = 'FAIL', 'ENV: ' + '; '.join(env_value['problems'])
        else:
            stages, actors, processes, stage = run_relay_stage(
                fixture, holders, parent_inode, artifact, witness, actors, processes)
            report['witness'] = {'started': stages['witness_started'],
                                 'ready': stages['witness_ready']}
            for role in ROLES:
                if role not in processes:
                    continue
                if actors[role].get('result') is not None:
                    continue
                exit_code, record, timed_out = actor_output(processes[role])
                actors[role]['exit'] = exit_code
                actors[role]['result'] = record
                if timed_out:
                    actors[role]['problems'].append(
                        f'Actor {role} produced no result within {RELAY_RESULT_TIMEOUT:d}s')
                elif record is None:
                    actors[role]['problems'].append(f'Actor {role} exited without a result')
            problems, cross = judge_results(actors)
            report['cross'] = cross
            report['actors'] = {role: actor_archive(actors[role])
                                for role in ROLES if role in actors}
            diagnostics = list(stages['problems']) + problems
            if stage == 'guard':
                status = 'BLOCKED'
                reason = ('the independent witness or an Actor refused its context: '
                          + '; '.join(diagnostics or ['capability missing']))
            elif stage is not None or diagnostics:
                status, reason = 'FAIL', '; '.join(
                    diagnostics or [f'the relay stage stopped at {stage}'])
            # The witness is read whatever the Actors did: its own failure is a separate
            # fact, and a missing capture capability is BLOCKED, never a length shortcut.
            witness_value = None
            witness_problem = None
            try:
                witness_value = (stages['witness_ready'] or {}).get('record')
                if witness_value is None:
                    line = MATRIX.read_marker(stages['witness_process'], 'witness result',
                                              WITNESS_RESULT_TIMEOUT, RELAY_LINE_MAX)
                    try:
                        witness_value = json.loads(line)
                    except ValueError:
                        witness_problem = 'the witness result is not JSON'
            except FIXTURE.Failure as exc:
                witness_problem = str(exc)
            report['witness']['result'] = witness_value
            report['witness_verdict'] = (
                {'ok': False, 'status': None, 'problems': [witness_problem], 'pairs': 0,
                 'directions': {}} if witness_problem
                else witness_result_verdict(witness_value))
            try:
                stages['witness_process'].wait(timeout=3)
            except subprocess.TimeoutExpired:
                stages['witness_process'].terminate()
            report['witness_cross'] = (
                witness_cross_verdict(report['witness_verdict'],
                                      {role: actor.get('result') or {}
                                       for role, actor in actors.items()}, cross)
                if stage is None and len(processes) == len(ROLES)
                else {'ok': False, 'problems': ['no corroborated business stage']})
            report['nat_trace_business'] = business_sides(env['settled'], traces)
    except KeyboardInterrupt:
        status, reason = 'NOT_TESTED', 'cell interrupted by operator'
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
        report['actors'] = {role: actor_archive(actor) for role, actor in actors.items()}
        for process in fixture.processes:
            if process.stdin is not None:
                try:
                    process.stdin.close()
                except OSError:
                    pass
        def collect_traces():
            for side, reader in traces.items():
                if not reader.stop():
                    stalled.append(side)
                report['nat_trace'][side] = reader.snapshot()['counts']

        stalled = []
        clean = FIXTURE.cleanup(fixture.inner, None, after_reap=collect_traces)
        if stalled:
            clean['trace_readers'] = stalled
        final_links = FIXTURE.netns_interfaces()
        leaked = [name for name in LOCAL_LINKS if name in (final_links or [])]
        complete = bool(clean['reaped'] and clean['error'] is None and not leaked
                        and (FIXTURE.interfaces_isolated(final_links)
                             or (not fixture.processes and final_links == (
                                 report['preflight'].get('parent_links'))))
                        and not clean.get('trace_readers'))
        report['cleanup'] = {
            'processes_spawned': len(fixture.processes),
            'registered': len(fixture.processes),
            'peak_concurrent': fixture.seen['peak'],
            'still_running': sum(1 for process in fixture.processes
                                 if process.poll() is None),
            'reaped': clean['reaped'], 'error': clean['error'],
            'parent_links': final_links, 'leaked_names': leaked,
            'parent_isolated': FIXTURE.interfaces_isolated(final_links),
            'trace_readers': clean.get('trace_readers') or [], 'complete': complete}
        report['budget'] = MATRIX.mode_budget_verdict(len(fixture.processes),
                                                      fixture.seen['peak'],
                                                      RELAY_CELL_REGISTRATIONS,
                                                      RELAY_CELL_PEAK)
        report['cleanup_complete'] = complete
        if not report['budget']['ok'] and status in ('PASS', 'NOT_TESTED'):
            status, reason = 'FAIL', '; '.join(report['budget']['problems'])
        if not complete:
            status, reason = 'FAIL', ((reason + '; ') if reason else '') + 'cleanup incomplete'

    if status == 'PASS':
        verdict = relay_pass_verdict(report)
        if not verdict['ok']:
            witness_status = (report['witness_verdict'] or {}).get('status')
            if witness_status == 'BLOCKED':
                status = 'BLOCKED'
                reason = ('the independent witness is BLOCKED: '
                          + '; '.join(report['witness_verdict']['problems']))
            elif any(item.startswith('witness') for item in verdict['problems']):
                status = 'FAIL'
                reason = 'WITNESS_FAILED: ' + '; '.join(verdict['problems'])
            else:
                status, reason = 'FAIL', '; '.join(verdict['problems'])

    env_ok = (report.get('env') or {}).get('ok') is True
    report['status'] = status
    report['mesh_protocol_tested'] = bool(mesh_protocol_attempted(report))
    if status == 'PASS':
        report['classification'] = None
    elif status == 'FAIL':
        if not report['cleanup_complete']:
            report['classification'] = 'CLEANUP_FAILED'
        elif not env_ok:
            report['classification'] = 'INVALID_LAB'
        elif ((report.get('witness_verdict') or {}).get('ok') is not True
              or (report.get('witness_cross') or {}).get('ok') is not True) and all(
                (report['actors'].get(role) or {}).get('result_ok') is True
                for role in ROLES):
            report['classification'] = 'WITNESS_FAILED'
        else:
            report['classification'] = 'MESH_RELAY_FAILED'
    elif status == 'BLOCKED':
        report['classification'] = 'INSUFFICIENT_PRIVILEGE'
    else:
        report['classification'] = 'INTERRUPTED'
    report['reason'] = reason
    return report


def business_sides(settled, traces):
    """Per-side business traffic delta, kept strictly apart from the ENV equation."""
    sides = {side: business_trace_verdict(settled.get(side), MATRIX.trace_settle(traces[side]))
             for side in traces}
    return {'ok': bool(sides) and all(value['ok'] for value in sides.values()),
            'problems': [problem for value in sides.values()
                         for problem in value['problems']],
            'sides': {side: {'ok': value['ok'], 'delta': value['delta'],
                             'total': value['total']}
                      for side, value in sides.items()},
            'note': 'business traffic is only a monotonic delta; the ENV equation was '
                    'settled before any Actor existed'}


def build_parser():
    parser = argparse.ArgumentParser(
        description='isolated single-cell dual-NAT relay fixture (one EIM/EIF/sequential '
                    'cell, not the 18-cell matrix)')
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--self-test', action='store_true',
                      help='check every pure gate, judge and the report schema only')
    mode.add_argument('--smoke', action='store_true',
                      help='run the one cell in five owned anonymous netns')
    return parser


def main(argv):
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.self_test:
        failures = self_test()
        report = base_report('self-test')
        report['status'] = 'PASS' if not failures else 'FAIL'
        report['classification'] = None if not failures else 'INVALID_LAB'
        report['reason'] = None if not failures else '; '.join(failures)
        report['cleanup_complete'] = True
    else:
        report = smoke()
        problems = validate_report(report)
        if problems:
            report['status'] = 'FAIL'
            report['classification'] = 'MESH_RELAY_FAILED'
            report['reason'] = 'report schema invalid: ' + '; '.join(problems)
    print(json.dumps(report, indent=2, sort_keys=True))
    return EXIT[report['status']]


def interrupt_on_signal(*_args):
    """Turn SIGTERM into the same unwind path as Ctrl-C, so the finally block runs."""
    raise KeyboardInterrupt


if __name__ == '__main__':
    signal.signal(signal.SIGTERM, interrupt_on_signal)
    sys.exit(main(sys.argv[1:]))
