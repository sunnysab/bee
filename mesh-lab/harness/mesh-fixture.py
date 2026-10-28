#!/usr/bin/env python3
"""Isolated-lab fixture smoke: two anonymous child netns, one veth pair, one UDP round trip.

This proves the plumbing of the M3 isolation fixture only. It does not exercise
the mesh protocol, the NAT axes, latency or throughput; those stay null until the
parent wires the real matrix on top of a trusted fixture.

Run it only from a fresh user+mount+net namespace, for example:

    unshare --user --map-root-user --mount --net -- python3 mesh-lab/harness/mesh-fixture.py --smoke

The preflight exits BLOCKED (2) without touching a single interface when the
current netns is not a non-initial user namespace with lo as its only link. Nothing
here talks to systemd, sudo, netfilter or the host default route, and no named
namespace is deleted: both children are anonymous and die with the processes
started here.

--self-test checks the pure gates (uid map, interface gate), the report schema and
the banned-command scan, and creates no namespace at all.
"""
import argparse
import json
import os
import select
import shutil
import signal
import subprocess
import sys
import threading
import time

ADDR_A = '10.77.0.1'
ADDR_B = '10.77.0.2'
CIDR_A = ADDR_A + '/30'
CIDR_B = ADDR_B + '/30'
IF_A = 'veth-a'
IF_B = 'veth-b'
PORT = 47700
CHALLENGES = 3
ATTEMPTS = 4  # per challenge, so each side is bounded by CHALLENGES * ATTEMPTS datagrams
RECV_TIMEOUT = 0.4  # per recv, so no peer blocks longer than this on a socket
QUIET = 1.5  # the echo side leaves after this much silence
EXCHANGE_LIFETIME = 8  # hard cap for the challenge loop
CMD_TIMEOUT = 10
CLEANUP_WAIT = 3
GRACEFUL_WAIT = 1  # holders exit on stdin EOF long before this
HOLDER_LIFETIME = EXCHANGE_LIFETIME * 4  # holders also self-exit after this
MAX_PROCESSES = 24  # outer bound only: each driver retains its smaller registration/live caps
EXIT = {'PASS': 0, 'FAIL': 1, 'BLOCKED': 2}
INITIAL_UID_MAP = [(0, 0, 4294967295)]
CAP_NET_ADMIN = 12
CAP_SYS_ADMIN = 21
# Substrings that must never appear in the mutating commands or peer sources here.
# The read-only `ip route show default` probes in preflight are deliberately exempt.
BANNED_TOKENS = ('systemctl', 'sudo', 'nft', 'iptables', 'netns del', 'sysctl')
REPORT_KEYS = (
    'status', 'mode', 'scope', 'preflight', 'child_netnamespaces', 'traffic',
    'latency_ms', 'throughput_bytes_per_second', 'cleanup_complete',
    'host_network_mutated', 'mesh_protocol_tested', 'nat_axes_selfchecked', 'reason',
)

# Child that creates its own netns, reports pid + inode, then idles until stdin closes
# (or its own deadline hits, so no holder can outlive the run).
HOLDER_SOURCE = """
import os, select, sys
if sys.argv[1] == 'unshare':
    os.unshare(getattr(os, 'CLONE_NEWNET', 0x40000000))
inode = os.readlink('/proc/self/ns/net')
sys.stdout.write('%d %s\\n' % (os.getpid(), inode))
sys.stdout.flush()
select.select([sys.stdin.buffer], [], [], int(sys.argv[2]))
"""

ECHO_SOURCE = f"\nimport json, socket, time\nsock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)\nsock.bind(('{ADDR_B}', {PORT:d}))\nprint('ready', flush=True)\nsock.settimeout({RECV_TIMEOUT})\ndeadline = time.monotonic() + {EXCHANGE_LIFETIME + QUIET}\nrecv = sent = 0\nlast = time.monotonic()\ntry:\n    while time.monotonic() < deadline:\n        try:\n            data, peer = sock.recvfrom(512)\n        except socket.timeout:\n            # Leave only once the peer went quiet; a live retry cycle keeps us up.\n            if recv and time.monotonic() - last >= {QUIET}:\n                break\n            continue\n        last = time.monotonic()\n        recv += 1\n        sock.sendto(b'echo:' + data, peer)\n        sent += 1\nfinally:\n    sock.close()\nprint(json.dumps({{'role': 'echo', 'sent': sent, 'recv': recv}}))\n"

CHALLENGE_SOURCE = f"\nimport json, os, socket, time\nsock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)\nsock.bind(('{ADDR_A}', 0))  # the child's own address, never a wildcard\nsock.settimeout({RECV_TIMEOUT})\ntarget = ('{ADDR_B}', {PORT:d})\nsent = recv = echoed = 0\ndeadline = time.monotonic() + {EXCHANGE_LIFETIME}\ntry:\n    for _ in range({CHALLENGES:d}):\n        # The token is only compared here; it never leaves this process as text.\n        token = os.urandom(16)\n        data = b'challenge:' + token\n        for _ in range({ATTEMPTS:d}):\n            if time.monotonic() >= deadline:\n                break\n            sock.sendto(data, target)\n            sent += 1\n            try:\n                reply, _peer = sock.recvfrom(512)\n            except socket.timeout:\n                continue\n            recv += 1\n            if reply == b'echo:' + data:\n                echoed += 1\n                break\nfinally:\n    sock.close()\nprint(json.dumps({{'role': 'challenge', 'sent': sent, 'recv': recv, 'echoed': echoed}}))\n"


class Blocked(Exception):
    """Environment is not a safe isolated lab; nothing was mutated."""


class Failure(Exception):
    """The fixture was attempted but did not behave as required."""


def parse_uid_map(text):
    rows = []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) == 3:
            rows.append(tuple(int(part) for part in parts))
    return rows


def uid_map_blocked(rows):
    return not rows or rows == INITIAL_UID_MAP


def interfaces_isolated(interfaces):
    return sorted(interfaces or []) == ['lo']


def effective_caps():
    try:
        with open('/proc/self/status') as handle:
            for line in handle:
                if line.startswith('CapEff:'):
                    return int(line.split()[1], 16)
    except OSError:
        return 0
    return 0


def parse_link_names(output):
    return sorted(
        line.split(':')[1].strip().split('@')[0]
        for line in output.splitlines() if ':' in line
    )


def run(argv, timeout=CMD_TIMEOUT):
    try:
        return subprocess.run(argv, capture_output=True, text=True, timeout=timeout, check=False)
    except (OSError, subprocess.SubprocessError):
        return None


def ns(pid, argv, timeout=CMD_TIMEOUT):
    return run(['nsenter', '-t', str(pid), '-n'] + argv, timeout=timeout)


def netns_inode(pid):
    try:
        link = os.readlink(f'/proc/{pid}/ns/net')
    except OSError:
        return None
    return int(link[link.index('[') + 1:-1])


def netns_interfaces():
    """Links of this process's netns, or None if `ip` cannot tell us.

    Deliberately not read from /sys/class/net: sysfs keeps showing the interfaces
    of the netns it was mounted in, which would hide that we are on the host.
    """
    result = run(['ip', '-o', 'link', 'show'])
    if result is None or result.returncode != 0:
        return None
    return parse_link_names(result.stdout)


def build_setup(peer_pid):
    """Commands applied inside the two children, kept as data so --self-test can scan them."""
    return [
        ('a', ['ip', 'link', 'add', IF_A, 'type', 'veth', 'peer', 'name', IF_B]),
        ('a', ['ip', 'link', 'set', IF_B, 'netns', str(peer_pid)]),
        ('a', ['ip', 'addr', 'add', CIDR_A, 'dev', IF_A]),
        ('b', ['ip', 'addr', 'add', CIDR_B, 'dev', IF_B]),
        ('a', ['ip', 'link', 'set', IF_A, 'up']),
        ('b', ['ip', 'link', 'set', IF_B, 'up']),
        ('a', ['ip', 'link', 'set', 'lo', 'up']),
        ('b', ['ip', 'link', 'set', 'lo', 'up']),
    ]


def preflight():
    checks = {}
    problems = []
    try:
        with open('/proc/self/uid_map') as handle:
            uid_map = parse_uid_map(handle.read())
    except OSError:
        uid_map = []
    checks['uid_map'] = uid_map
    if uid_map_blocked(uid_map):
        problems.append(f'not in a non-initial user namespace (uid_map {uid_map!r})')
    checks['euid'] = os.geteuid()
    if checks['euid'] != 0:
        problems.append('effective uid inside the user namespace is {:d}, not 0'.format(checks['euid']))
    caps = effective_caps()
    checks['cap_net_admin'] = bool(caps >> CAP_NET_ADMIN & 1)
    checks['cap_sys_admin'] = bool(caps >> CAP_SYS_ADMIN & 1)
    if not checks['cap_net_admin']:
        problems.append('CAP_NET_ADMIN missing')
    if not checks['cap_sys_admin']:
        problems.append('CAP_SYS_ADMIN missing (unshare/nsenter would fail)')
    interfaces = netns_interfaces()
    checks['interfaces'] = interfaces
    if interfaces is None:
        problems.append('cannot enumerate the current netns interfaces (ip failed)')
    elif not interfaces_isolated(interfaces):
        problems.append(f'current netns is not loopback-only, refusing to touch it: {interfaces!r}')
    checks['default_routes'] = []
    for argv in (['ip', 'route', 'show', 'default'], ['ip', '-6', 'route', 'show', 'default']):
        result = run(argv)
        if result is not None and result.returncode == 0 and result.stdout.strip():
            checks['default_routes'].append(result.stdout.strip())
    if checks['default_routes']:
        problems.append('current netns already has a default route')
    checks['tools'] = {}
    tools = ['ip', 'nsenter']
    if not hasattr(os, 'unshare'):
        tools.append('unshare')  # only needed as the os.unshare fallback
    for tool in tools:
        checks['tools'][tool] = shutil.which(tool)
        if checks['tools'][tool] is None:
            problems.append(f'{tool} not found in PATH')
    checks['os_unshare'] = hasattr(os, 'unshare')
    return checks, problems


def base_report(mode):
    return {
        'status': 'FAIL',
        'mode': mode,
        'scope': {
            'child_netns_count': 2,
            'subnet': ADDR_A.rsplit('.', 1)[0] + '.0/30',
            'udp_port': PORT,
            'default_route_installed': False,
            'latency_measured': False,
            'throughput_measured': False,
            'mesh_protocol': False,
            'nat_axes': False,
        },
        'preflight': {},
        'child_netnamespaces': [],
        'traffic': None,
        'latency_ms': None,
        'throughput_bytes_per_second': None,
        'cleanup_complete': False,
        'host_network_mutated': False,
        'mesh_protocol_tested': False,
        'nat_axes_selfchecked': False,
        'reason': None,
    }


def validate_report(report):
    errors = []
    for key in REPORT_KEYS:
        if key not in report:
            errors.append(f'missing key {key}')
    if report.get('status') not in EXIT:
        errors.append('status is not one of PASS/FAIL/BLOCKED')
    for key in ('host_network_mutated', 'mesh_protocol_tested', 'nat_axes_selfchecked'):
        if report.get(key) is not False:
            errors.append(f'{key} must stay false')
    if report.get('latency_ms') is not None or report.get('throughput_bytes_per_second') is not None:
        errors.append('unmeasured latency/throughput must be null')
    if not isinstance(report.get('cleanup_complete'), bool):
        errors.append('cleanup_complete must be a boolean')
    if not isinstance(report.get('scope'), dict):
        errors.append('scope must be an object')
    return errors


class Fixture:
    def __init__(self):
        self.processes = []

    def spawn(self, argv, **kwargs):
        if len(self.processes) >= MAX_PROCESSES:
            raise Failure(f'process budget of {MAX_PROCESSES:d} exceeded')
        kwargs.setdefault('stdin', subprocess.DEVNULL)
        kwargs.setdefault('stdout', subprocess.PIPE)
        kwargs.setdefault('stderr', subprocess.PIPE)
        kwargs.setdefault('text', True)
        process = subprocess.Popen(argv, **kwargs)
        self.processes.append(process)
        return process


def stderr_tail(process):
    try:
        process.wait(timeout=2)
    except subprocess.TimeoutExpired:
        return 'still running'
    try:
        lines = (process.stderr.read() or '').strip().splitlines()
    except (OSError, ValueError):
        return 'no stderr'
    return lines[-1] if lines else 'no stderr'


def holder_argv(lifetime=HOLDER_LIFETIME, *, case_budget=None):
    """Prefer stdlib unshare; only the explicit D1 lease case gets a longer bounded holder."""
    if case_budget not in (None, 'd1-port-mapping'):
        raise ValueError('UNKNOWN_HOLDER_CASE_BUDGET')
    maximum = 360 if case_budget == 'd1-port-mapping' else 120
    if type(lifetime) is not int or not 1 <= lifetime <= maximum:
        raise ValueError('HOLDER_LIFETIME_OUT_OF_RANGE')
    if hasattr(os, 'unshare'):
        return [sys.executable, '-c', HOLDER_SOURCE, 'unshare', str(lifetime)]
    return ['unshare', '--net', sys.executable, '-c', HOLDER_SOURCE, 'keep', str(lifetime)]


def start_netns(fixture, own_inode, lifetime=HOLDER_LIFETIME, *, case_budget=None):
    """Start an anonymous netns child; return {process, pid, inode}.

    The child reports its own pid and netns inode, so this works whether or not
    `unshare` execs the payload, and never guesses a pid from outside.
    """
    process = fixture.spawn(holder_argv(lifetime, case_budget=case_budget), stdin=subprocess.PIPE)
    deadline = time.monotonic() + CMD_TIMEOUT
    line = None
    while line is None:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise Blocked(f'anonymous netns did not appear within {CMD_TIMEOUT:d}s')
        ready, _, _ = select.select([process.stdout.fileno()], [], [], remaining)
        if not ready:
            continue
        line = process.stdout.readline()
        if not line:
            raise Blocked(f'cannot create an anonymous netns: {stderr_tail(process)}')
    try:
        pid_text, inode_text = line.split()
        pid, inode = int(pid_text), int(inode_text[inode_text.index('[') + 1:-1])
    except (ValueError, IndexError):
        raise Failure(f'unexpected namespace holder output: {line.strip()!r}')
    if inode == own_inode:
        raise Blocked('unshare stayed in the parent netns, refusing to mutate it')
    return {'process': process, 'pid': pid, 'inode': inode}


def inspect(pid):
    result = ns(pid, ['ip', '-o', 'link', 'show'])
    if result is None or result.returncode != 0:
        raise Failure(f'cannot list interfaces in pid {pid:d}')
    routes = []
    for argv in (['ip', 'route', 'show', 'default'], ['ip', '-6', 'route', 'show', 'default']):
        answer = ns(pid, argv)
        if answer is not None and answer.returncode == 0 and answer.stdout.strip():
            routes.append(answer.stdout.strip())
    return {'links': parse_link_names(result.stdout), 'default_routes': routes}


def setup(holder_a, holder_b):
    for role, argv in build_setup(holder_b['pid']):
        target = holder_a['pid'] if role == 'a' else holder_b['pid']
        result = ns(target, argv)
        if result is None or result.returncode != 0:
            detail = (result.stderr or '').strip() if result is not None else ''
            if 'not permitted' in detail:
                raise Blocked(f'insufficient permission inside the child netns: {detail[-160:]}')
            raise Failure('setup command failed: {} {}'.format(' '.join(argv), detail[-160:]))
    seen_a = inspect(holder_a['pid'])
    seen_b = inspect(holder_b['pid'])
    if seen_a['links'] != sorted(['lo', IF_A]):
        raise Failure('child a has unexpected interfaces: {!r}'.format(seen_a['links']))
    if seen_b['links'] != sorted(['lo', IF_B]):
        raise Failure('child b has unexpected interfaces: {!r}'.format(seen_b['links']))
    if seen_a['default_routes'] or seen_b['default_routes']:
        raise Failure('a child namespace ended up with a default route')
    return seen_a, seen_b


def peer_result(name, process):
    """Read the single JSON result line the peer prints before exiting."""
    while True:
        line = process.stdout.readline()
        if not line:
            raise Failure(f'{name} peer exited without a result: {stderr_tail(process)}')
        if line.startswith('{'):
            try:
                return json.loads(line)
            except ValueError:
                raise Failure(f'{name} peer printed invalid JSON')


def exchange(fixture, holder_a, holder_b, traffic):
    echo = fixture.spawn(['nsenter', '-t', str(holder_b['pid']), '-n',
                          sys.executable, '-c', ECHO_SOURCE])
    if echo.stdout.readline().strip() != 'ready':
        raise Failure(f'the echo peer could not bind {ADDR_B}:{PORT:d}: {stderr_tail(echo)}')
    challenge = fixture.spawn(['nsenter', '-t', str(holder_a['pid']), '-n',
                               sys.executable, '-c', CHALLENGE_SOURCE])
    asked = peer_result('challenge', challenge)
    served = peer_result('echo', echo)
    # Counts are recorded before the assertion so a failing run still reports them.
    traffic.update({
        'challenges': CHALLENGES,
        'a_sent': asked.get('sent'),
        'a_recv': asked.get('recv'),
        'a_echoed': asked.get('echoed'),
        'b_recv': served.get('recv'),
        'b_sent': served.get('sent'),
    })
    if asked.get('echoed') != CHALLENGES:
        raise Failure('only {}/{:d} challenges came back'.format(asked.get('echoed'), CHALLENGES))


def delete_link(holder, name):
    """Delete one link inside a child netns; True only if it is verifiably gone.

    A dead holder means its anonymous netns went away with it, so removing the
    peer end already took the veth down; no other namespace is ever touched.
    """
    if holder['process'].poll() is not None:
        return True
    result = ns(holder['pid'], ['ip', 'link', 'del', name])
    if result is not None and result.returncode == 0:
        return True
    try:
        return name not in inspect(holder['pid'])['links']
    except Failure:
        return True  # the netns vanished between the two calls, and the link with it


def cleanup(fixture, holder_a):
    report = {'veth_deleted': None, 'reaped': True, 'parent_links_leaked': [],
              'final_netns_interfaces': None, 'error': None, 'interrupted_during_cleanup': False}
    handlers = {}

    def defer_interrupt(*_args):
        report['interrupted_during_cleanup'] = True

    # A termination request cannot interrupt the bounded reaping transaction itself.
    if threading.current_thread() is threading.main_thread():
        for sig in (signal.SIGINT, signal.SIGTERM):
            handlers[sig] = signal.getsignal(sig)
            signal.signal(sig, defer_interrupt)
    try:
        teardown(fixture, holder_a, report)
    except (OSError, ValueError, RuntimeError, TypeError, KeyError, subprocess.SubprocessError) as exc:
        report['error'] = repr(exc)
        report['reaped'] = False
    finally:
        for sig, handler in handlers.items():
            signal.signal(sig, handler)
    return report


def teardown(fixture, holder_a, report):
    if holder_a is not None:
        report['veth_deleted'] = delete_link(holder_a, IF_A)

    # Closing stdin lets the namespace holders reach EOF and exit on their own.
    for process in fixture.processes:
        if process.stdin is not None:
            try:
                process.stdin.close()
            except OSError:
                pass
    graceful = time.monotonic() + GRACEFUL_WAIT
    for process in fixture.processes:
        if process.poll() is None:
            try:
                process.wait(timeout=max(0.05, graceful - time.monotonic()))
            except subprocess.TimeoutExpired:
                pass

    # Only what is still alive after that window gets SIGTERM, then SIGKILL.
    for process in fixture.processes:
        if process.poll() is None:
            try:
                process.terminate()
            except OSError:
                pass  # already gone between poll() and terminate()
    deadline = time.monotonic() + CLEANUP_WAIT
    for process in fixture.processes:
        if process.poll() is None:
            try:
                process.wait(timeout=max(0.05, deadline - time.monotonic()))
            except subprocess.TimeoutExpired:
                process.kill()
                try:
                    process.wait(timeout=1)
                except subprocess.TimeoutExpired:
                    pass
        if process.poll() is None:
            report['reaped'] = False

    links = netns_interfaces() or []
    # Only own link names are inspected, and nothing is deleted here: this netns
    # belongs to the caller, so a leak is reported instead of repaired.
    report['parent_links_leaked'] = [name for name in (IF_A, IF_B) if name in links]
    report['final_netns_interfaces'] = links


def smoke():
    report = base_report('smoke')
    checks, problems = preflight()
    report['preflight'] = checks
    if problems:
        report['status'] = 'BLOCKED'
        report['reason'] = '; '.join(problems)
        report['cleanup_complete'] = True
        return report

    fixture = Fixture()
    holder_a = None
    cleaned = None
    status, reason = 'PASS', None
    own_inode = netns_inode('self')
    try:
        holder_a = start_netns(fixture, own_inode)
        holder_b = start_netns(fixture, own_inode)
        if holder_a['inode'] == holder_b['inode']:
            raise Blocked('both children joined the same netns')
        report['child_netnamespaces'] = [
            {'role': 'a', 'pid': holder_a['pid'], 'inode': holder_a['inode'], 'address': CIDR_A},
            {'role': 'b', 'pid': holder_b['pid'], 'inode': holder_b['inode'], 'address': CIDR_B},
        ]
        seen_a, seen_b = setup(holder_a, holder_b)
        report['preflight']['child_a_links'] = seen_a['links']
        report['preflight']['child_b_links'] = seen_b['links']
        report['traffic'] = {}
        exchange(fixture, holder_a, holder_b, report['traffic'])
    except Blocked as exc:
        status, reason = 'BLOCKED', str(exc)
    except Failure as exc:
        status, reason = 'FAIL', str(exc)
    except OSError as exc:
        status, reason = 'FAIL', f'subprocess error: {exc}'
    except (ValueError, RuntimeError, TypeError, KeyError, IndexError, subprocess.SubprocessError) as exc:
        status, reason = 'FAIL', f'unexpected error: {exc!r}'
    finally:
        cleaned = cleanup(fixture, holder_a)
        report['cleanup'] = cleaned
        report['cleanup_complete'] = bool(
            cleaned['reaped']
            and cleaned['veth_deleted'] is not False
            and not cleaned['parent_links_leaked']
            and interfaces_isolated(cleaned['final_netns_interfaces'])
        )

    if cleaned['error']:
        status, reason = 'FAIL', 'cleanup raised {}'.format(cleaned['error'])
    elif cleaned['parent_links_leaked']:
        status = 'FAIL'
        reason = 'fixture link leaked into the parent netns: {!r}'.format(cleaned['parent_links_leaked'])
    if not report['cleanup_complete']:
        status = 'FAIL'
        reason = f'{reason}; cleanup incomplete' if reason else 'cleanup incomplete'
    elif status == 'PASS' and not report['traffic']:
        status, reason = 'FAIL', 'no challenge/echo exchange recorded'
    report['status'] = status
    report['reason'] = reason
    return report


def self_test():
    failures = []
    uid_cases = [
        ('host', '0 0 4294967295\n', True),
        ('nested', '0 1000 1\n', False),
        ('multi', '0 1000 1\n1 200000 65536\n', False),
        ('empty', '', True),
    ]
    for name, text, is_blocked in uid_cases:
        if uid_map_blocked(parse_uid_map(text)) != is_blocked:
            failures.append(f'uid map gate misjudged {name}')
    if interfaces_isolated(['lo']) is not True:
        failures.append('a loopback-only netns must be accepted')
    for bad in (['eth0'], ['lo', 'eth0'], [], None):
        if interfaces_isolated(bad) is not False:
            failures.append(f'interface gate accepted {bad!r}')
    if parse_link_names('1: lo: <LOOPBACK,UP>\n2: veth-a@if3: <UP>\n') != ['lo', 'veth-a']:
        failures.append('link name parsing is wrong')
    if sorted(EXIT) != ['BLOCKED', 'FAIL', 'PASS']:
        failures.append('exit code map is incomplete')
    if EXIT['PASS'] != 0 or EXIT['FAIL'] == 0 or EXIT['BLOCKED'] == 0:
        failures.append('only PASS may exit 0')
    report = base_report('self-test')
    if validate_report(report):
        failures.append(f'base report is invalid: {validate_report(report)!r}')
    for bad_key, bad_value in (('latency_ms', 1.0), ('mesh_protocol_tested', True),
                               ('nat_axes_selfchecked', True), ('host_network_mutated', True),
                               ('status', 'OK')):
        if not validate_report(dict(report, **{bad_key: bad_value})):
            failures.append(f'report with {bad_key}={bad_value!r} was accepted')
    if not validate_report({key: report[key] for key in ('status', 'mode')}):
        failures.append('report missing keys was accepted')
    for _role, argv in build_setup(0):
        for token in BANNED_TOKENS:
            if token in ' '.join(argv):
                failures.append(f'setup command uses banned token {token!r}')
    for token in BANNED_TOKENS:
        if token in ' '.join(holder_argv()):
            failures.append(f'holder command uses banned token {token!r}')
    for name, source in (('holder', HOLDER_SOURCE), ('echo', ECHO_SOURCE),
                         ('challenge', CHALLENGE_SOURCE)):
        for token in BANNED_TOKENS:
            if token in source:
                failures.append(f'{name} source uses banned token {token!r}')
    if 'token' in CHALLENGE_SOURCE.split('finally:')[1]:
        failures.append('challenge peer must print counts only, never the challenge body')
    scope = report['scope']
    if scope['child_netns_count'] != 2 or scope['default_route_installed'] is not False:
        failures.append('scope does not describe the two-child, no-default-route fixture')
    if MAX_PROCESSES < 6 or CHALLENGES < 1 or ATTEMPTS < 1:
        failures.append('bounded quantities are not positive')
    # The largest mode has nine holders, four NATs, one observer, four sequential ENV
    # clients, four Actors and two witnesses. Legacy drivers retain their exact smaller caps.
    if MAX_PROCESSES != 24:
        failures.append('the shared registration ceiling must be 24')
    if holder_argv()[-1] != '32' or holder_argv(60)[-1] != '60':
        failures.append('default and explicit holder lifetimes were not pinned')
    for invalid in (0, 121, True, '60'):
        try:
            holder_argv(invalid)
        except ValueError:
            pass
        else:
            failures.append('an invalid holder lifetime was accepted')
    if holder_argv(360, case_budget='d1-port-mapping')[-1] != '360':
        failures.append('the explicit D1 holder budget was rejected')
    for lifetime, budget in ((361, 'd1-port-mapping'), (360, None), (120, 'other'),
                             (True, 'd1-port-mapping')):
        try:
            holder_argv(lifetime, case_budget=budget)
        except ValueError:
            pass
        else:
            failures.append('an unauthorized or unbounded holder budget was accepted')
    # No process exists: this exercises a real signal only while the teardown is stubbed.
    global teardown
    original = teardown
    prior = signal.getsignal(signal.SIGTERM)
    try:
        def signal_during_cleanup(_fixture, _holder, _report):
            os.kill(os.getpid(), signal.SIGTERM)
        teardown = signal_during_cleanup
        cleaned = cleanup(Fixture(), None)
        if not cleaned['interrupted_during_cleanup'] or not cleaned['reaped']:
            failures.append('a signal interrupted the cleanup transaction')
        if signal.getsignal(signal.SIGTERM) != prior:
            failures.append('the cleanup signal handler was not restored')
    finally:
        teardown = original
    return failures


def main(argv):
    parser = argparse.ArgumentParser(description='isolated-lab fixture smoke')
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--smoke', action='store_true',
                      help='create two anonymous netns and run one bounded UDP round trip')
    mode.add_argument('--self-test', action='store_true',
                      help='validate the pure gates and the report schema only')
    args = parser.parse_args(argv)

    if args.self_test:
        failures = self_test()
        report = base_report('self-test')
        report['status'] = 'PASS' if not failures else 'FAIL'
        report['reason'] = None if not failures else '; '.join(failures)
        report['cleanup_complete'] = True
    else:
        report = smoke()
        problems = validate_report(report)
        if problems:
            report['status'] = 'FAIL'
            report['reason'] = 'report schema invalid: {}'.format('; '.join(problems))
    print(json.dumps(report, indent=2, sort_keys=True))
    return EXIT[report['status']]


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
