#!/usr/bin/env python3
'''Owned three-host UDP smoke driver for M5 (Python standard library only).

Runs the existing `durable_process_actor` entry point of the mesh-lab test
binary on three operator-authorized hosts through ssh/scp. It never changes
routes, firewalls, TUN devices, services or accounts, never reads key
material, and spawns nothing unless --execute is given.
'''
import argparse
import collections
import hashlib
import ipaddress
import json
import os
import re
import secrets
import selectors
import shlex
import signal
import stat
import subprocess
import tempfile
import threading
import time

# The relay becomes ready before both endpoints, so each endpoint can install
# its bootstrap link to r1 before it needs a path to the peer.
ROLES = ('r1', 'a', 'b')
INVENTORY_ROLES = frozenset(ROLES)
SCOPE = 'three_host_udp_smoke'
MAX_STREAM = 16 * 1024
MAX_LINE = 4096
MAX_INVENTORY = 64 * 1024
MAX_BINARY = 64 * 1024 * 1024
MAX_TAIL = 512
# The owned actor gives up after 240 s; this harness never waits that long.
DEADLINE = 180.0
STAGE_TIMEOUT = 20.0
STOP_BUDGET = 5.0
# One cleanup attempt per host gets its own short budget: an early failure must
# not turn cleanup into a 180 s wait per host. The reap tail is bounded too, so
# a wedged cleanup ssh cannot hold the harness.
CLEANUP_BUDGET = 10.0
CLEANUP_REAP = 3.0
CONNECT_TIMEOUT = 5
SEND_ROUNDS = 10
# Actor ABI sizes: node ids are 32 bytes, session epochs are 16.
NODE_ID_BYTES = 32
EPOCH_BYTES = 16
# Exact fixture sizes, checked by stat only.
FIXTURE_BYTES = {'root.pub': 32, 'id': 132, 'ticket': 189}
READ_CHUNK = 4096
REMOTE_PREFIX = '/tmp/bee-m5-ssh-'
COMMANDS = frozenset({'send_two', 'send', 'status', 'stop'})
PRIVATE_NETWORKS = tuple(
    ipaddress.ip_network(network)
    for network in ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', 'fc00::/7'))
SAFE_NAME = re.compile(r'[A-Za-z0-9][A-Za-z0-9._-]{0,63}')
SSH_TARGET = re.compile(
    r'(?:[A-Za-z_][A-Za-z0-9._-]{0,31}@)?[A-Za-z0-9][A-Za-z0-9._-]{0,127}')
# The KVM guest (.5) is not one of the three physical hosts, and the
# workstation has no pinned host key, so neither may be used as an entry point.
DENIED_TARGETS = frozenset({'192.168.2.5', 'workstation'})
BIND_V4 = re.compile(
    r'^(?P<address>\d{1,3}(?:\.\d{1,3}){3}):(?P<port>\d{1,5})$')
BIND_V6 = re.compile(r'^\[(?P<address>[0-9A-Fa-f:.]{2,45})\]:(?P<port>\d{1,5})$')
TOP_FIELDS = frozenset({'network_mutation_allowed', 'hosts'})
HOST_FIELDS = frozenset({'role', 'ssh_target', 'bind'})
HOST_ROW_FIELDS = ('role', 'ssh_target', 'bind', 'remote_dir', 'actor_pid', 'ssh', 'setup', 'upload', 'sha256',
                   'actor', 'actor_exit', 'cleanup', 'stderr_tail')
CLEANUP_FIELDS = ('pid', 'killed', 'removed')
# Pid states of the cleanup script: no pid file, no such process, or a live pid
# whose /proc/<pid>/exe is not our exclusive binary (reported, never killed).
PID_STATES = ('none', 'dead', 'foreign')
# All three mean no owned process of ours is left behind.
PID_CLEARED = ('none', 'dead', 'foreign')
# Every host gets its own private identity; the actor also always decodes the
# ticket of its peer, and the endpoints need the relay seed ticket that arrives
# through MESH_M5_BOOTSTRAPS.
FIXTURE_FILES = {
    'r1': ('root.pub', 'r1.id', 'r1.ticket', 'a.ticket'),
    'a': ('root.pub', 'a.id', 'a.ticket', 'b.ticket', 'r1.ticket'),
    'b': ('root.pub', 'b.id', 'b.ticket', 'a.ticket', 'r1.ticket'),
}
LIMITATIONS = [
    ('Owned UDP smoke only: the existing durable_process_actor ABI on three hosts, '
     'no TUN, no real application traffic and no fault matrix.'),
    ('The underlay is the operator-supplied Tailscale ULA; Tailscale is not native '
     'NAT and is never counted as NAT evidence.'),
    ('physical_mesh_gate stays NOT_TESTED and mesh_protocol_tested stays false; only '
     'the fixed ten-round matrix may change them.'),
    ('No sudo, route, firewall, TUN, service or account change is performed; owned '
     'processes and files live only in one /tmp/bee-m5-ssh-* directory per host.'),
]


class Stage(Exception):
    '''A bounded stage failed; the message is a stable reason code.'''


class Interrupted(Exception):
    '''Raised from SIGINT/SIGTERM so owned child processes are always reaped.'''


def _interrupt(signum, _frame):
    raise Interrupted(f'INTERRUPTED_{signum}')


def _reject_constant(value):
    raise ValueError(f'constant {value}')


def append_bounded(buffer, data, limit=MAX_STREAM):
    '''Append while the per-stream cap holds; never buffer beyond it.'''
    if len(buffer) + len(data) > limit:
        return False
    buffer.extend(data)
    return True


def sanitize(data, limit=MAX_TAIL):
    '''Keep a short printable-ASCII tail; never emit raw control bytes.'''
    text = data[-limit:].decode('ascii', 'replace')
    return ''.join(character if 32 <= ord(character) < 127 else '.'
                   for character in text)


def dedup(items):
    return list(dict.fromkeys(items))


def private_address(address):
    '''Accept only RFC1918 IPv4 and ULA IPv6 literals.

    Deliberately not ipaddress.is_private: that also admits link-local,
    documentation, CGNAT and IPv4-mapped/zone aliases.
    '''
    if type(address) is ipaddress.IPv4Address:
        return any(address in network for network in PRIVATE_NETWORKS
                   if network.version == 4)
    if type(address) is ipaddress.IPv6Address:
        if address.ipv4_mapped is not None or address.scope_id is not None:
            return False
        return any(address in network for network in PRIVATE_NETWORKS
                   if network.version == 6)
    return False


def parse_bind(value):
    '''Return (normalized, address, port, code); literals only, IPv6 bracketed.'''
    if not isinstance(value, str) or not 0 < len(value) <= 64:
        return None, None, None, 'BIND_MALFORMED'
    if any(character.isspace() or not 32 < ord(character) < 127
           for character in value):
        return None, None, None, 'BIND_MALFORMED'
    match = BIND_V6.fullmatch(value) or BIND_V4.fullmatch(value)
    if match is None:
        return None, None, None, 'BIND_MALFORMED'
    text, port_text = match.group('address'), match.group('port')
    if port_text[0] == '0' or not 1 <= int(port_text) <= 65535:
        return None, None, None, 'BIND_PORT_INVALID'
    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        return None, None, None, 'BIND_MALFORMED'
    if not private_address(address):
        return None, None, None, 'BIND_NOT_PRIVATE'
    host = f'[{address}]' if type(address) is ipaddress.IPv6Address else str(address)
    return f'{host}:{int(port_text)}', address, int(port_text), None


def parse_inventory(text):
    '''Validate inventory JSON text; return (config, problems).'''
    try:
        data = json.loads(text, parse_constant=_reject_constant)
    except (TypeError, ValueError):
        return None, ['INVENTORY_NOT_JSON']
    if not isinstance(data, dict):
        return None, ['INVENTORY_NOT_OBJECT']
    problems = []
    if set(data) - TOP_FIELDS:
        problems.append('INVENTORY_UNKNOWN_FIELD')
    mutation = data.get('network_mutation_allowed')
    if type(mutation) is not bool:
        problems.append('NETWORK_MUTATION_UNKNOWN')
    elif mutation is not False:
        problems.append('NETWORK_MUTATION_FORBIDDEN')
    hosts = data.get('hosts')
    if not isinstance(hosts, list):
        return None, problems + ['HOSTS_NOT_LIST']
    if len(hosts) != len(ROLES):
        problems.append('HOST_COUNT')
    entries, roles = [], []
    for index, host in enumerate(hosts, 1):
        if not isinstance(host, dict):
            problems.append('HOST_NOT_OBJECT')
            continue
        role = host.get('role')
        # An untrusted role never reaches a label; only the index is echoed.
        known_role = isinstance(role, str) and role in INVENTORY_ROLES
        label = role if known_role else f'#{index}'
        if set(host) - HOST_FIELDS:
            problems.append(f'HOST_UNKNOWN_FIELD:{label}')
        if not known_role:
            problems.append(f'ROLE_INVALID:#{index}')
        else:
            roles.append(role)
        target = host.get('ssh_target')
        if not isinstance(target, str) or not SSH_TARGET.fullmatch(target):
            problems.append(f'SSH_TARGET_INVALID:{label}')
            target = None
        elif target.split('@')[-1].lower() in DENIED_TARGETS:
            problems.append(f'SSH_TARGET_NOT_AUTHORIZED:{label}')
            target = None
        bind, address, port, code = parse_bind(host.get('bind'))
        if code is not None:
            problems.append(f'{code}:{label}')
        entries.append({'role': role, 'ssh_target': target, 'bind': bind,
                        '_address': address, '_port': port, '_label': label})
    if set(roles) != set(ROLES) or len(roles) != len(ROLES):
        problems.append('ROLES_INVALID')
    seen_target, seen_bind = set(), set()
    for entry in entries:
        if entry['ssh_target'] is not None:
            lowered = entry['ssh_target'].lower()
            if lowered in seen_target:
                problems.append(f'SSH_TARGET_DUPLICATE:{entry["_label"]}')
            seen_target.add(lowered)
        if entry['_address'] is not None:
            key = (str(entry['_address']), entry['_port'])
            if key in seen_bind:
                problems.append(f'BIND_DUPLICATE:{entry["_label"]}')
            seen_bind.add(key)
    # The ssh entry point must stay separate from every Mesh bind address.
    addresses = [entry['_address'] for entry in entries
                 if entry['_address'] is not None]
    for entry in entries:
        if entry['ssh_target'] is None:
            continue
        try:
            literal = ipaddress.ip_address(entry['ssh_target'].split('@')[-1])
        except ValueError:
            continue
        if any(literal == address for address in addresses):
            problems.append(f'SSH_TARGET_USES_MESH_ADDRESS:{entry["_label"]}')
    if problems:
        return None, dedup(problems)
    for entry in entries:
        entry.pop('_address'), entry.pop('_port'), entry.pop('_label')
    entries.sort(key=lambda entry: ROLES.index(entry['role']))
    return {'network_mutation_allowed': False, 'hosts': entries}, []


def load_inventory(path):
    try:
        if os.stat(path).st_size > MAX_INVENTORY:
            return None, ['INVENTORY_TOO_LARGE']
        with open(path, encoding='utf-8') as handle:
            text = handle.read(MAX_INVENTORY)
    except (OSError, UnicodeDecodeError):
        return None, ['INVENTORY_UNREADABLE']
    return parse_inventory(text)


def fixture_size(name):
    if name == 'root.pub':
        return FIXTURE_BYTES['root.pub']
    return FIXTURE_BYTES['id' if name.endswith('.id') else 'ticket']


def check_fixture_file(path, name):
    '''Stat-only fixture check: identity bytes are never opened here.'''
    try:
        info = os.lstat(path)
    except OSError:
        return 'FIXTURE_FILE_MISSING'
    if stat.S_ISLNK(info.st_mode):
        return 'FIXTURE_SYMLINK'
    if not stat.S_ISREG(info.st_mode):
        return 'FIXTURE_NOT_REGULAR'
    if info.st_size != fixture_size(name):
        return 'FIXTURE_SIZE'
    if name.endswith('.id') and info.st_mode & 0o077:
        return 'FIXTURE_MODE'
    return None


def load_fixture(path):
    '''Return ({role: [(local, remote_name)]}, problems) without reading bytes.'''
    if not path:
        return None, ['FIXTURE_NOT_PROVIDED']
    if not os.path.isabs(path):
        return None, ['FIXTURE_NOT_ABSOLUTE']
    if '..' in path.split(os.sep):
        return None, ['FIXTURE_PATH_UNSAFE']
    try:
        info = os.lstat(path)
    except OSError:
        return None, ['FIXTURE_UNREADABLE']
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
        return None, ['FIXTURE_NOT_DIRECTORY']
    if info.st_mode & 0o077:
        return None, ['FIXTURE_DIRECTORY_MODE']
    uploads, problems = {}, []
    for role in ROLES:
        for name in FIXTURE_FILES[role]:
            local = os.path.join(path, name)
            problem = check_fixture_file(local, name)
            if problem is not None:
                problems.append(f'{problem}:{role}/{name}')
                continue
            uploads.setdefault(role, []).append((local, name))
    if problems:
        return None, dedup(problems)
    return uploads, []


def claim_fixture(path):
    """Burn this ephemeral identity set before upload; never reset its remote journals by rerun."""
    marker = os.path.join(path, '.m5-ssh-claimed')
    try:
        descriptor = os.open(marker, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        with os.fdopen(descriptor, 'wb') as handle:
            handle.write(b'claimed\n')
            handle.flush()
            os.fsync(handle.fileno())
        directory = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    except FileExistsError:
        return ['FIXTURE_ALREADY_CLAIMED']
    except OSError:
        return ['FIXTURE_CLAIM_FAILED']
    return []


def check_binary(path):
    if not path:
        return ['BINARY_NOT_PROVIDED']
    if not os.path.isabs(path):
        return ['BINARY_NOT_ABSOLUTE']
    name = os.path.basename(path)
    if '..' in path.split(os.sep) or not SAFE_NAME.fullmatch(name):
        return ['BINARY_PATH_UNSAFE']
    try:
        info = os.lstat(path)
    except OSError:
        return ['BINARY_UNREADABLE']
    if stat.S_ISLNK(info.st_mode):
        return ['BINARY_SYMLINK']
    if not stat.S_ISREG(info.st_mode):
        return ['BINARY_NOT_REGULAR']
    if not 0 < info.st_size <= MAX_BINARY:
        return ['BINARY_SIZE']
    if not info.st_mode & 0o100:
        return ['BINARY_NOT_EXECUTABLE']
    return []


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, 'rb') as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b''):
            digest.update(chunk)
    return digest.hexdigest()


def ssh_argv(target, script):
    '''Fixed ssh argv: batch mode, strict pinned host keys, no key probing.

    The operator's standard configuration and already-loaded agent stay in
    force on purpose: the alias is theirs, and this harness never opens a key.
    '''
    return ['ssh', '-oBatchMode=yes', '-oStrictHostKeyChecking=yes',
            '-oUpdateHostKeys=no', f'-oConnectTimeout={CONNECT_TIMEOUT}',
            target, 'exec /bin/sh -c ' + shlex.quote(script)]


def scp_argv(target, source, destination):
    return ['scp', '-q', '-oBatchMode=yes', '-oStrictHostKeyChecking=yes',
            '-oUpdateHostKeys=no', f'-oConnectTimeout={CONNECT_TIMEOUT}',
            source, f'{target}:{destination}']


def setup_script(remote_dir):
    '''Create the exclusive owned directory; an existing path is never reused.'''
    return f'umask 077 && mkdir -m 700 {shlex.quote(remote_dir)}'


def secure_script(host):
    '''Directory 0700, own identity 0600, shared inputs 0400, binary 0500.'''
    remote_dir = host['_remote_dir']

    def quote(name):
        return shlex.quote(f'{remote_dir}/{name}')

    parts = [f'umask 077 && chmod 700 {shlex.quote(remote_dir)}']
    parts.append(f'chmod 600 {quote(host["role"] + ".id")}')
    for _, name in host['_uploads']:
        if not name.endswith('.id'):
            parts.append(f'chmod 400 {quote(name)}')
    parts.append(f'chmod 500 {shlex.quote(host["_remote_binary"])}')
    return ' && '.join(parts)


def env_item(name, value):
    '''One NAME=value word for the remote env, shell-quoted as a whole.'''
    return f'{name}={shlex.quote(value)}'


def actor_script(host):
    '''Save the owned pid, then exec the existing durable actor entry point.'''
    remote_dir = host['_remote_dir']
    seeds = [] if host['role'] == 'r1' else [['r1', host['_hub_bind']]]
    environment = [
        env_item('MESH_DURABLE_CHILD', host['role']),
        env_item('MESH_DURABLE_DIR', remote_dir),
        env_item('MESH_DURABLE_BIND', host['bind']),
        env_item('MESH_M5_PRIVATE_CELL', '1'),
        env_item('MESH_M5_BOOTSTRAPS', json.dumps(seeds, separators=(',', ':'))),
    ]
    return ' '.join([
        'umask', '077', '&&', 'cd', shlex.quote(remote_dir), '&&',
        'printf', "'%s\\n'", '"$$"', '>',
        shlex.quote(remote_dir + '/actor.pid'), '&&',
        'exec', 'env', '-u', 'MESH_M5_FIXTURE_DIR', '-u', 'MESH_M5_NETNS_PENDING',
        '-u', 'MESH_M5_NAT_CELL', '-u', 'MESH_DURABLE_BOOTSTRAP',
        '-u', 'MESH_M5_PHYSICAL_TEST', '-u', 'MESH_M5_BUSINESS_PID', '-u', 'MESH_M5_BUSINESS_INODE', *environment,
        shlex.quote(host['_remote_binary']),
        '--exact', 'durable_process_actor', '--nocapture', '--test-threads=1'])


def cleanup_script(remote_dir, remote_binary):
    '''Kill only the saved pid when /proc/<pid>/exe is this exclusive binary.

    Success is only claimed when the pid is gone or no longer resolves to our
    exclusive binary; the directory is removed and then re-checked. Both paths
    are quoted literals, so nothing outside the owned directory is touched.
    '''
    directory = shlex.quote(remote_dir)
    pidfile = shlex.quote(remote_dir + '/actor.pid')
    binary = shlex.quote(remote_binary)
    deleted = shlex.quote(remote_binary + ' (deleted)')
    owned = ('our_exe() { exe=$(readlink /proc/"$1"/exe 2>/dev/null); '
             '[ "$exe" = ' + binary + ' ] || [ "$exe" = ' + deleted + ' ]; }')
    return '; '.join([
        'pid=none', 'killed=no', 'removed=no', owned,
        f'if [ -f {pidfile} ]; then read -r pid < {pidfile} || pid=none; fi',
        'case "$pid" in ""|*[!0-9]*) pid=none ;; esac',
        ('if [ "$pid" != none ]; then '
        'if [ ! -e /proc/"$pid" ]; then pid=dead; '
        'elif our_exe "$pid"; then '
        'kill -KILL "$pid" 2>/dev/null; '
        'tries=0; while our_exe "$pid" && [ "$tries" -lt 10 ]; do '
        'tries=$((tries+1)); sleep 0.1; done; '
        'if our_exe "$pid"; then killed=failed; else killed=yes; fi; '
        'else pid=foreign; fi; fi'),
        f'rm -rf -- {directory}',
        'if [ ! -e ' + directory + ' ]; then removed=yes; fi',
        "printf '%s\\n' \"pid=$pid\" \"killed=$killed\" \"removed=$removed\""
    ])


def parse_cleanup(data):
    '''Strict KEY=VALUE parse; a claim of success needs the full evidence.'''
    try:
        text = data.decode('ascii')
    except UnicodeDecodeError:
        return None, ['CLEANUP_OUTPUT_NOT_ASCII']
    fields, problems = {}, []
    for line in text.split('\n'):
        if not line:
            continue
        key, separator, value = line.partition('=')
        if not separator or key not in CLEANUP_FIELDS:
            problems.append('CLEANUP_OUTPUT_MALFORMED')
        elif key in fields:
            problems.append('CLEANUP_OUTPUT_DUPLICATE')
        else:
            fields[key] = value
    if set(fields) != set(CLEANUP_FIELDS):
        problems.append('CLEANUP_OUTPUT_INCOMPLETE')
    pid, killed, removed = (fields.get(name) for name in CLEANUP_FIELDS)
    if pid not in PID_STATES and not re.fullmatch(r'[1-9][0-9]{0,6}', pid or ''):
        problems.append('CLEANUP_PID_INVALID')
    if killed not in ('yes', 'no', 'failed') or removed not in ('yes', 'no'):
        problems.append('CLEANUP_RESULT_INVALID')
    if problems:
        return None, dedup(problems)
    # Only an owned pid that survived the kill, or a directory that is still
    # there, is a failed cleanup; nothing else is claimed as cleaned.
    ok = removed == 'yes' and (pid in PID_CLEARED or killed == 'yes')
    return {'pid': pid, 'killed': killed, 'removed': removed, 'ok': ok}, []


class Session:
    '''One owned ssh actor session with selector-based bounded reading.'''

    def __init__(self, process, role):
        self.process = process
        self.role = role
        self.pipes = {'out': process.stdout, 'err': process.stderr}
        self.counts = {'out': 0, 'err': 0}
        self.stderr_bytes = bytearray()
        self.partial = b''
        self.events = collections.deque()
        self.failure = None

    def stderr_tail(self):
        return sanitize(bytes(self.stderr_bytes))

    def pump(self, timeout):
        '''Read both streams without ever buffering past the per-stream cap.'''
        if self.failure is not None:
            return
        selector = selectors.DefaultSelector()
        for name, stream in list(self.pipes.items()):
            if stream is None:
                continue
            try:
                selector.register(stream, selectors.EVENT_READ, name)
            except (ValueError, OSError):
                self.pipes[name] = None
        try:
            if not selector.get_map():
                time.sleep(min(max(timeout, 0.0), 0.25))
                return
            for key, _ in selector.select(timeout):
                name = key.data
                try:
                    data = os.read(key.fd, READ_CHUNK)
                except OSError:
                    self.failure = 'STREAM_ERROR'
                    return
                if not data:
                    selector.unregister(key.fileobj)
                    self.pipes[name] = None
                    continue
                self.counts[name] += len(data)
                if self.counts[name] > MAX_STREAM:
                    self.failure = ('STDOUT_BOUND' if name == 'out'
                                    else 'STDERR_BOUND')
                    return
                if name == 'err':
                    self.stderr_bytes.extend(data)
                    if len(self.stderr_bytes) > MAX_TAIL:
                        del self.stderr_bytes[:-MAX_TAIL]
                else:
                    self.split_lines(data)
                    if self.failure is not None:
                        return
        finally:
            selector.close()

    def split_lines(self, data):
        self.partial += data
        while True:
            cut = self.partial.find(b'\n')
            if cut < 0:
                break
            line, self.partial = self.partial[:cut], self.partial[cut + 1:]
            self.actor_line(line)
        if len(self.partial) > MAX_LINE:
            self.failure = 'ACTOR_LINE_BOUND'

    def actor_line(self, line):
        _, marker, payload = line.decode('ascii', 'replace').partition('M5_ACTOR ')
        if not marker:
            return
        if len(payload) > MAX_LINE:
            self.failure = 'ACTOR_LINE_BOUND'
            return
        try:
            value = json.loads(payload, parse_constant=_reject_constant)
        except (TypeError, ValueError):
            self.failure = 'ACTOR_JSON_INVALID'
            return
        if not isinstance(value, dict) or not isinstance(value.get('event'), str):
            self.failure = 'ACTOR_JSON_SHAPE'
            return
        if value['event'] == 'business_cleanup':
            self.cleanup_event = value
        if value['event'] == 'business_failed':
            self.failure = 'BUSINESS_FAILED:' + sanitize(str(value.get('reason', 'UNKNOWN')).encode('ascii', 'replace'))
        self.events.append(value)

    def drain(self):
        '''Read what is already buffered; stop at EOF, no progress, or failure.'''
        for _ in range(64):
            before = self.counts['out'] + self.counts['err']
            self.pump(0)
            if self.failure is not None:
                return
            if self.counts['out'] + self.counts['err'] == before:
                return

    def next_event(self, event, deadline):
        drained = False
        while True:
            while self.events:
                value = self.events.popleft()
                if value['event'] == event:
                    return value
            if self.failure is not None:
                raise Stage(f'{self.failure}:{self.role}')
            if self.process.poll() is not None:
                # One bounded drain: the wanted line may already be buffered.
                if drained:
                    raise Stage(f'ACTOR_EXIT:{self.role}')
                drained = True
                self.drain()
                continue
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise Stage(f'ACTOR_TIMEOUT:{event}:{self.role}')
            self.pump(min(remaining, 0.25))

    def send(self, command):
        try:
            self.process.stdin.write(f'{command}\n'.encode('ascii'))
            self.process.stdin.flush()
        except (OSError, ValueError, AttributeError) as error:
            raise Stage(f'ACTOR_STDIN_FAILED:{self.role}') from error


def spawn(argv, label, stdin=False):
    '''Start one owned, session-isolated ssh/scp/actor process (never a shell).'''
    try:
        return subprocess.Popen(
            argv, stdin=subprocess.PIPE if stdin else subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0,
            start_new_session=True)
    except OSError as error:
        raise Stage(f'SPAWN_FAILED:{label}') from error


def reap(process, budget=STAGE_TIMEOUT):
    '''Kill the owned process group and reap it; a second interrupt cannot leak it.

    The wait after SIGKILL is bounded so a pathologically blocked child cannot
    stall the harness: the group is signalled regardless of the outcome.
    '''
    interrupt = None
    deadline = time.monotonic() + budget
    while process.poll() is None and time.monotonic() < deadline:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except OSError:
            pass
        try:
            process.wait(timeout=0.05)
        except subprocess.TimeoutExpired:
            continue
        except Interrupted as error:
            interrupt = error
    for stream in (process.stdout, process.stderr, process.stdin):
        if stream is not None and not stream.closed:
            stream.close()
    if interrupt is not None:
        raise interrupt


def read_bounded(process, deadline):
    '''Read both pipes concurrently until EOF, deadline, or the per-stream cap.'''
    streams = {'out': process.stdout, 'err': process.stderr}
    buffers = {name: bytearray() for name in streams}
    pending = {stream.fileno(): name for name, stream in streams.items()}
    selector = selectors.DefaultSelector()
    for stream in streams.values():
        selector.register(stream, selectors.EVENT_READ)
    failure = None
    try:
        while pending and failure is None:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                failure = 'DEADLINE'
                break
            for key, _ in selector.select(min(remaining, 0.25)):
                name = pending[key.fd]
                data = os.read(key.fd, READ_CHUNK)
                if not data:
                    selector.unregister(key.fileobj)
                    pending.pop(key.fd)
                elif not append_bounded(buffers[name], data):
                    failure = 'OUTPUT_BOUND'
                    break
    finally:
        selector.close()
    return bytes(buffers['out']), bytes(buffers['err']), failure


def run_command(argv, label, deadline, reap_budget=STAGE_TIMEOUT):
    '''Run one owned ssh/scp, enforce the cap while reading, always kill/reap.'''
    process = spawn(argv, label)
    failure = None
    try:
        stdout, stderr, failure = read_bounded(process, deadline)
        if failure is None:
            try:
                process.wait(timeout=0.25)
            except subprocess.TimeoutExpired:
                failure = 'DEADLINE'
        if failure is None and process.returncode != 0:
            failure = f'COMMAND_FAILED:{label}:{process.returncode}'
    finally:
        reap(process, reap_budget)
    if failure is not None:
        error = Stage(failure)
        error.stderr_tail = sanitize(stderr)
        raise error
    return stdout, stderr


def stage_deadline(deadline):
    now = time.monotonic()
    if deadline <= now:
        raise Stage('TOTAL_DEADLINE')
    return min(now + STAGE_TIMEOUT, deadline)


def by_role(config, role):
    return next(host for host in config['hosts'] if host['role'] == role)


def prepare(host, inputs, deadline):
    '''Owned directory, uploads, permissions, then the local/remote SHA compare.'''
    role, target, remote_dir = host['role'], host['ssh_target'], host['_remote_dir']
    run_command(ssh_argv(target, setup_script(remote_dir)), f'{role}/mkdir',
                stage_deadline(deadline))
    # From here on the exclusive directory exists and must be cleaned up.
    host['_owned_dir'] = True
    uploads = [(inputs['binary'], host['_remote_binary_name'])]
    uploads.extend(host['_uploads'])
    for local, name in uploads:
        run_command(scp_argv(target, local, remote_dir + '/' + name),
                    f'{role}/scp:{name}', stage_deadline(deadline))
    run_command(ssh_argv(target, secure_script(host)), f'{role}/chmod',
                stage_deadline(deadline))
    stdout, _ = run_command(
        ssh_argv(target, f'sha256sum {shlex.quote(host["_remote_binary"])}'),
        f'{role}/sha256', stage_deadline(deadline))
    digest = stdout.split(b' ', 1)[0].decode('ascii', 'replace')
    if not re.fullmatch(r'[0-9a-f]{64}', digest):
        raise Stage(f'REMOTE_SHA_MALFORMED:{role}')
    if digest != inputs['binary_sha256']:
        raise Stage(f'BINARY_SHA_MISMATCH:{role}')


def launch_actor(host):
    process = spawn(ssh_argv(host['ssh_target'], actor_script(host)),
                    f'{host["role"]}/actor', stdin=True)
    return Session(process, host['role'])


def send_command(session, command):
    '''Only the documented actor commands may reach an owned process.'''
    if command not in COMMANDS:
        raise Stage(f'COMMAND_FORBIDDEN:{command}')
    session.send(command)


def is_byte_list(value, length):
    '''True for a real JSON array of exactly `length` strict int bytes.

    bool is an int subclass in Python and JSON `true` must never pass, and an
    all-zero value is a placeholder rather than a real id/epoch.
    '''
    if type(value) is not list or len(value) != length:
        return False
    if not all(type(byte) is int and 0 <= byte <= 255 for byte in value):
        return False
    return any(value)


def validate_ready(ready, bind, role):
    '''Return a reason code when an actor ready line is not usable evidence.'''
    if not is_byte_list(ready.get('id'), NODE_ID_BYTES):
        return f'READY_ID_INVALID:{role}'
    wanted, reported = parse_bind(bind), parse_bind(ready.get('address'))
    if (reported[0] is None or wanted[0] is None
            or reported[1] != wanted[1] or reported[2] != wanted[2]):
        return f'READY_ADDRESS_MISMATCH:{role}'
    if type(ready.get('pid')) is not int or ready['pid'] <= 0:
        return f'READY_PID_INVALID:{role}'
    return None


def drive(sessions, evidence, deadline):
    '''Two automatic paths, then ten fixed business sends with stable epochs.'''
    sender, receiver, relay = sessions['b'], sessions['a'], sessions['r1']
    send_command(sender, 'send_two')
    sent = sender.next_event('sent', stage_deadline(deadline))
    delivered = receiver.next_event('received', stage_deadline(deadline))
    evidence['paths_two'] = sent.get('paths')
    evidence['two_path_epochs'] = [sent.get('epoch'), delivered.get('epoch')]
    evidence['two_path_peer'] = delivered.get('peer')
    evidence['delivered_epoch'] = delivered.get('epoch')
    evidence['initial_probe'] = sent.get('probe')
    evidence['initial_received_probe'] = delivered.get('probe')
    for number in range(1, SEND_ROUNDS + 1):
        send_command(sender, 'send')
        sent = sender.next_event('sent', stage_deadline(deadline))
        delivered = receiver.next_event('received', stage_deadline(deadline))
        if (not is_byte_list(delivered.get('peer'), NODE_ID_BYTES)
                or delivered.get('peer') != evidence['node_ids'].get('b')):
            raise Stage(f'RECEIVED_PEER_MISMATCH:{number}')
        evidence['sends'].append({'round': number, 'epoch': sent.get('epoch'),
                                  'received_epoch': delivered.get('epoch'),
                                  'paths': sent.get('paths'), 'probe': sent.get('probe'),
                                  'received_probe': delivered.get('probe')})
    send_command(relay, 'status')
    status = relay.next_event('status', stage_deadline(deadline))
    evidence['relay_sessions'] = status.get('sessions')
    evidence['relay_forwarded'] = status.get('forwarded')


def stop_actor(session):
    '''Ask the actor to return, then reap its process group unconditionally.'''
    try:
        send_command(session, 'stop')
    except Stage:
        pass
    # Stopping owned processes is never cut short by the stage budget.
    try:
        session.process.wait(timeout=STOP_BUDGET)
    except (subprocess.TimeoutExpired, Interrupted):
        pass
    reap(session.process, STOP_BUDGET)
    return session.process.returncode


def cleanup(host, deadline):
    '''Always attempt the owned kill/remove, even after a broken ssh channel.'''
    script = cleanup_script(host['_remote_dir'], host['_remote_binary'])
    label = f'{host["role"]}/cleanup'
    try:
        stdout, stderr = run_command(ssh_argv(host['ssh_target'], script),
                                     label, deadline, CLEANUP_REAP)
    except (Stage, Interrupted) as error:
        return {'ok': False, 'pid': None, 'killed': None, 'removed': None,
                'reason': [str(error)], 'stderr_tail': ''}
    fields, problems = parse_cleanup(stdout)
    if problems:
        return {'ok': False, 'pid': None, 'killed': None, 'removed': None,
                'reason': problems, 'stderr_tail': sanitize(stderr)}
    fields['reason'] = []
    fields['stderr_tail'] = sanitize(stderr)
    return fields


def verdict(evidence):
    '''Only these local facts may turn the smoke into PASS.

    Producer claims (a `status: PASS` inside an actor line, or any extra key)
    never reach this decision, and every count is re-checked here.
    '''
    problems = []
    node_ids = evidence.get('node_ids') or {}
    missing = any(not is_byte_list(node_ids.get(role), NODE_ID_BYTES)
                  for role in ROLES)
    if sorted(node_ids) != sorted(ROLES) or missing:
        problems.append('NODE_ID_MISSING')
    elif len({json.dumps(node_ids[role]) for role in ROLES}) != len(ROLES):
        problems.append('NODE_ID_DUPLICATE')
    if type(evidence.get('paths_two')) is not int or evidence['paths_two'] < 2:
        problems.append('PATHS_INSUFFICIENT')
    two = evidence.get('two_path_epochs') or []
    if (len(two) != 2 or not is_byte_list(two[0], EPOCH_BYTES)
            or not is_byte_list(two[1], EPOCH_BYTES) or two[0] != two[1]):
        problems.append('TWO_PATH_EPOCH_MISMATCH')
    if (not is_byte_list(evidence.get('two_path_peer'), NODE_ID_BYTES)
            or evidence.get('two_path_peer') != node_ids.get('b')):
        problems.append('TWO_PATH_PEER_MISMATCH')
    first = evidence.get('delivered_epoch')
    if not is_byte_list(first, EPOCH_BYTES):
        problems.append('DELIVERED_EPOCH_INVALID')
    elif len(two) == 2 and first != two[1]:
        problems.append('TWO_PATH_EPOCH_MISMATCH')
    initial_probe = evidence.get('initial_probe')
    if type(initial_probe) is not int or initial_probe <= 0 or type(evidence.get('initial_received_probe')) is not int or initial_probe != evidence.get('initial_received_probe'):
        problems.append('INITIAL_PROBE_MISMATCH')
    sends = evidence.get('sends') or []
    if len(sends) != SEND_ROUNDS:
        problems.append('SEND_ROUNDS')
    # Every round must deliver the first already-delivered epoch unchanged.
    if any(not is_byte_list(send.get('epoch'), EPOCH_BYTES)
           or not is_byte_list(send.get('received_epoch'), EPOCH_BYTES)
           or send.get('epoch') != send.get('received_epoch')
           or send.get('epoch') != first for send in sends):
        problems.append('EPOCH_MISMATCH')
    if any(type(send.get('probe')) is not int or type(send.get('received_probe')) is not int
           or type(initial_probe) is not int or send.get('probe') != initial_probe + number
           or send.get('probe') != send.get('received_probe')
           for number, send in enumerate(sends, 1)):
        problems.append('PROBE_CORRELATION_MISMATCH')
    sessions = evidence.get('relay_sessions')
    if type(sessions) is not int or sessions != 0:
        problems.append('RELAY_SESSIONS')
    rows = evidence.get('cleanup') or {}
    if (sorted(rows) != sorted(ROLES)
            or not all(row.get('ok') is True for row in rows.values())):
        problems.append('CLEANUP_INCOMPLETE')
    return ('PASS' if not problems else 'BLOCKED'), dedup(problems)


def blank_row(host):
    return {'role': host['role'], 'ssh_target': host['ssh_target'],
            'bind': host['bind'], 'remote_dir': None, 'actor_pid': None,
            'ssh': 'NOT_TESTED', 'setup': 'NOT_TESTED',
            'upload': 'NOT_TESTED', 'sha256': 'NOT_TESTED',
            'actor': 'NOT_TESTED', 'actor_exit': None, 'cleanup': None,
            'stderr_tail': ''}


def clean_row(row):
    '''Copy only known fields so a producer cannot inject verdict keys.'''
    return {key: row.get(key) for key in HOST_ROW_FIELDS}


def report(status, reason, rows=(), evidence=None, meta=None, executed=False):
    '''Frozen record: the wider gates and the public flags never move here.'''
    evidence, meta = evidence or {}, meta or {}
    return {
        'stage': 'M5',
        'harness': 'm5-ssh',
        'scope': SCOPE,
        'status': status,
        'executed': executed,
        'reason': dedup(reason),
        'physical_mesh_gate': 'NOT_TESTED',
        'mesh_protocol_tested': False,
        'public_deployment_allowed': False,
        'controlled_public_relay_test_allowed': False,
        'native_nat_evidence': False,
        'inventory_path': meta.get('inventory_path'),
        'binary_path': meta.get('binary_path'),
        'binary_sha256': meta.get('binary_sha256'),
        'fixture_path': meta.get('fixture_path'),
        'hosts': [clean_row(row) for row in rows],
        'two_path_send': evidence.get('paths_two'),
        'two_path_epochs': evidence.get('two_path_epochs'),
        'two_path_peer': evidence.get('two_path_peer'),
        'initial_probe': evidence.get('initial_probe'),
        'initial_received_probe': evidence.get('initial_received_probe'),
        'relay_sessions': evidence.get('relay_sessions'),
        'relay_forwarded': evidence.get('relay_forwarded'),
        'node_ids': evidence.get('node_ids') or {},
        'rounds': evidence.get('sends') or [],
        'limitations': list(LIMITATIONS),
    }


def execute(config, inputs, meta):
    '''Run the owned smoke; any failure still stops and cleans owned processes.'''
    deadline = time.monotonic() + DEADLINE
    nonce = secrets.token_hex(8)
    relay = by_role(config, 'r1')
    rows = {host['role']: blank_row(host) for host in config['hosts']}
    evidence = {'node_ids': {}, 'sends': [], 'cleanup': {}}
    problems, sessions = [], {}
    binary_name = os.path.basename(inputs['binary'])
    for host in config['hosts']:
        host['_remote_dir'] = f'{REMOTE_PREFIX}{nonce}-{host["role"]}'
        rows[host['role']]['remote_dir'] = host['_remote_dir']
        host['_remote_binary_name'] = binary_name
        host['_remote_binary'] = f'{host["_remote_dir"]}/{binary_name}'
        host['_uploads'] = inputs['fixture'][host['role']]
        host['_hub_bind'] = relay['bind']
    previous = {signum: signal.signal(signum, _interrupt)
                for signum in (signal.SIGINT, signal.SIGTERM)}
    try:
        for host in config['hosts']:
            prepare(host, inputs, deadline)
            rows[host['role']].update({'ssh': 'PASS', 'setup': 'PASS',
                                       'upload': 'PASS', 'sha256': 'PASS'})
        for role in ROLES:  # relay, then a, then b, all ready before traffic
            host = by_role(config, role)
            sessions[role] = launch_actor(host)
            ready = sessions[role].next_event('ready', stage_deadline(deadline))
            # The actor must report its own real identity, the bind we asked
            # for, and a real pid; a placeholder ready line is not evidence.
            failure = validate_ready(ready, host['bind'], role)
            if failure is not None:
                raise Stage(failure)
            evidence['node_ids'][role] = ready.get('id')
            rows[role]['actor_pid'] = ready['pid']
            rows[role]['ssh'], rows[role]['actor'] = 'PASS', 'READY'
        drive(sessions, evidence, deadline)
    except (Stage, Interrupted) as error:
        problems.append(sanitize(str(error).encode('ascii', 'replace'))
                        or 'STAGE_FAILED')
    except OSError:
        problems.append('HARNESS_IO_ERROR')
    finally:
        for role in reversed(ROLES):
            session = sessions.get(role)
            if session is None:
                continue
            try:
                code = stop_actor(session)
            except Interrupted:
                code = None
                problems.append(f'INTERRUPTED_WHILE_STOPPING:{role}')
            rows[role]['actor_exit'] = code
            rows[role]['stderr_tail'] = session.stderr_tail()
            if code not in (0, None):
                problems.append(f'ACTOR_EXIT:{role}:{code}')
        for host in config['hosts']:
            if not host.get('_owned_dir'):
                continue
            # Each host gets its own short cleanup window, independent of how
            # much of the total deadline earlier failures consumed.
            result = cleanup(host, time.monotonic() + CLEANUP_BUDGET)
            evidence['cleanup'][host['role']] = result
            rows[host['role']]['cleanup'] = result
            for item in result['reason']:
                problems.append(f'CLEANUP_{item}:{host["role"]}')
        for signum, handler in previous.items():
            signal.signal(signum, handler)
    status, verdict_problems = 'BLOCKED', []
    if not problems:
        status, verdict_problems = verdict(evidence)
    problems.extend(verdict_problems)
    return report(status, problems,
                  [rows[role] for role in ROLES if role in rows],
                  evidence, meta, True)


def run(args):
    '''Validate the inputs, then (only with --execute) touch the three hosts.'''
    if not args.execute:
        return report('BLOCKED', ['EXECUTE_NOT_REQUESTED'])
    if args.inventory is None:
        return report('BLOCKED', ['INVENTORY_NOT_PROVIDED'])
    config, problems = load_inventory(args.inventory)
    if config is None:
        return report('BLOCKED', problems)
    fixture, problems = load_fixture(args.fixture)
    problems = list(problems) + check_binary(args.binary)
    digest = None
    if not problems:
        try:
            digest = sha256_file(args.binary)
        except OSError:
            problems.append('BINARY_UNREADABLE')
    if problems:
        return report('BLOCKED', problems)
    problems = claim_fixture(args.fixture)
    if problems:
        return report('BLOCKED', problems)
    inputs = {'binary': args.binary, 'binary_sha256': digest, 'fixture': fixture}
    meta = {'inventory_path': args.inventory, 'binary_path': args.binary,
            'binary_sha256': digest, 'fixture_path': args.fixture}
    return execute(config, inputs, meta)


def sample_inventory(**overrides):
    data = {'network_mutation_allowed': False, 'hosts': [
        {'role': 'a', 'ssh_target': 'work', 'bind': '[fd7a:115c:a1e0::1]:47777'},
        {'role': 'r1', 'ssh_target': 'sab@archlinux30',
         'bind': '[fd7a:115c:a1e0::2]:47777'},
        {'role': 'b', 'ssh_target': 'sab@archlinux31',
         'bind': '192.168.11.3:47777'}]}
    data.update(overrides)
    return json.dumps(data)


def decorate(host):
    '''Attach the per-run remote paths a real execution would compute.'''
    remote_dir = f'/tmp/bee-m5-ssh-0123456789abcdef-{host["role"]}'
    host.update({'_remote_dir': remote_dir,
                 '_remote_binary': remote_dir + '/mesh-lab',
                 '_hub_bind': '[fd7a:115c:a1e0::2]:47777',
                 '_uploads': [(f'/fixture/{name}', name)
                              for name in FIXTURE_FILES[host['role']]]})
    return host


def self_checks():
    '''Body of --self-test; by contract it spawns no process and opens no key.'''
    def codes(text):
        return parse_inventory(text)[1]

    def mutate(change):
        data = json.loads(sample_inventory())
        change(data)
        return codes(json.dumps(data))

    def host_of(role):
        config, problems = parse_inventory(sample_inventory())
        assert problems == [], problems
        return decorate(next(host for host in config['hosts']
                             if host['role'] == role))

    # Default: nothing is spawned and the frozen flags never move.
    blank = run(argparse.Namespace(inventory=None, binary=None, fixture=None,
                                   output=None, execute=False))
    assert blank['status'] == 'BLOCKED', blank
    assert blank['reason'] == ['EXECUTE_NOT_REQUESTED'], blank['reason']
    assert blank['executed'] is False and blank['hosts'] == []
    assert blank['physical_mesh_gate'] == 'NOT_TESTED'
    assert blank['mesh_protocol_tested'] is False
    assert blank['public_deployment_allowed'] is False
    assert blank['controlled_public_relay_test_allowed'] is False
    assert blank['native_nat_evidence'] is False
    unwired = run(argparse.Namespace(inventory=None, binary=None, fixture=None,
                                     output=None, execute=True))
    assert unwired['reason'] == ['INVENTORY_NOT_PROVIDED'], unwired
    dirty = run(argparse.Namespace(inventory=os.devnull, binary=None, fixture=None,
                                   output=None, execute=True))
    assert dirty['status'] == 'BLOCKED', dirty
    assert dirty['reason'] == ['INVENTORY_NOT_JSON'], dirty
    assert dirty['hosts'] == [] and dirty['executed'] is False

    # Inventory schema, roles, duplicates and ssh/Mesh separation.
    assert codes(sample_inventory()) == []
    assert codes('') == ['INVENTORY_NOT_JSON']
    assert codes('{"hosts": [') == ['INVENTORY_NOT_JSON']
    assert codes('NaN') == ['INVENTORY_NOT_JSON']
    assert codes('[]') == ['INVENTORY_NOT_OBJECT']
    assert codes(sample_inventory(public_deployment_allowed=True)) == \
        ['INVENTORY_UNKNOWN_FIELD']
    assert codes(sample_inventory(network_mutation_allowed=True)) == \
        ['NETWORK_MUTATION_FORBIDDEN']
    assert codes(sample_inventory(network_mutation_allowed='false')) == \
        ['NETWORK_MUTATION_UNKNOWN']
    assert codes(sample_inventory(network_mutation_allowed=0)) == \
        ['NETWORK_MUTATION_UNKNOWN']
    assert 'HOST_COUNT' in codes(sample_inventory(hosts=[]))
    assert 'HOSTS_NOT_LIST' in codes(sample_inventory(hosts={}))
    assert 'HOST_NOT_OBJECT' in codes(sample_inventory(hosts=['a', 'r1', 'b']))
    assert 'ROLES_INVALID' in mutate(lambda data: data['hosts'][0].update(role='A'))
    assert 'ROLE_INVALID:#1' in mutate(
        lambda data: data['hosts'][0].update(role='r2'))
    assert 'ROLE_INVALID:#3' in mutate(lambda data: data['hosts'][2].update(role=7))
    assert 'HOST_UNKNOWN_FIELD:a' in mutate(
        lambda data: data['hosts'][0].update(sudo=True))
    for target in ('-oProxyCommand=x', 'work; reboot', 'work work', 'u@h@x',
                   'work:22', '[fd7a::1]', '', 'work\n', 'a' * 200, 'w/../x',
                   '~work', 'w\tx', 'work$(id)'):
        assert 'SSH_TARGET_INVALID:a' in mutate(
            lambda data, value=target: data['hosts'][0].update(ssh_target=value)), \
            target
    # Denied entry points: the KVM guest and the unpinned workstation are
    # refused whatever the user part says, in any case.
    for target in ('192.168.2.5', 'sab@192.168.2.5', 'workstation',
                   'root@workstation', 'WORKSTATION', 'SAB@192.168.2.5'):
        assert 'SSH_TARGET_NOT_AUTHORIZED:a' in mutate(
            lambda data, value=target: data['hosts'][0].update(ssh_target=value)), \
            target
    # A role that is not even a string never reaches a label.
    assert 'ROLE_INVALID:#1' in mutate(
        lambda data: data['hosts'][0].update(role=['a'],
                                             ssh_target='workstation'))
    for bind in ('8.8.8.8:1', '127.0.0.1:1', '0.0.0.0:1', '224.0.0.1:1',
                 '169.254.1.1:1', '100.64.0.1:1'):
        assert 'BIND_NOT_PRIVATE:a' in mutate(
            lambda data, value=bind: data['hosts'][0].update(bind=value)), bind
    for bind in ('fd7a:115c:a1e0::1:47777', 'fd7a::1', '[fd00::1]', 'fd00::1:',
                 '[fd00::1]:0', '[fd00::1]:65536', '[fd00::1]:01',
                 '[fd00::1]:-1', '[::ffff:10.0.0.1]:1', '[fe80::1]:1',
                 '[2001:db8::1]:1', '', 'x:1', '[fc00::1]:1\n'):
        rejected = mutate(
            lambda data, value=bind: data['hosts'][0].update(bind=value))
        assert {'BIND_MALFORMED:a', 'BIND_PORT_INVALID:a',
                'BIND_NOT_PRIVATE:a'} & set(rejected), (bind, rejected)
    assert parse_bind('[fd7a:115c:a1e0::1]:47777')[0] == \
        '[fd7a:115c:a1e0::1]:47777'
    assert parse_bind('192.168.11.3:47777')[0] == '192.168.11.3:47777'
    assert 'BIND_DUPLICATE:b' in mutate(
        lambda data: data['hosts'][2].update(bind='[fd7a:115c:a1e0::1]:47777'))
    # The same entry point twice is a duplicate; case does not create a host.
    assert 'SSH_TARGET_DUPLICATE:b' in mutate(
        lambda data: data['hosts'][2].update(ssh_target='SAB@ARCHLINUX30'))
    # The ssh entry point must stay separate from every Mesh bind address.
    assert 'SSH_TARGET_USES_MESH_ADDRESS:a' in mutate(
        lambda data: data['hosts'][0].update(ssh_target='192.168.11.3'))
    assert 'SSH_TARGET_USES_MESH_ADDRESS:a' in mutate(
        lambda data: data['hosts'][0].update(ssh_target='sab@192.168.11.3'))
    assert [host['role'] for host in
            parse_inventory(sample_inventory())[0]['hosts']] == list(ROLES)

    # Local paths: absolute, symlink-free, no traversal, exclusive names.
    assert check_binary(None) == ['BINARY_NOT_PROVIDED']
    assert check_binary('bin/mesh-lab') == ['BINARY_NOT_ABSOLUTE']
    assert check_binary('/tmp/../bin/mesh-lab') == ['BINARY_PATH_UNSAFE']
    assert check_binary('/nonexistent/mesh-lab') == ['BINARY_UNREADABLE']
    assert load_fixture(None)[1] == ['FIXTURE_NOT_PROVIDED']
    assert load_fixture('fixture')[1] == ['FIXTURE_NOT_ABSOLUTE']
    assert load_fixture('/tmp/../fixture')[1] == ['FIXTURE_PATH_UNSAFE']
    assert load_fixture('/nonexistent/fixture')[1] == ['FIXTURE_UNREADABLE']
    assert load_fixture(os.path.abspath(__file__))[1] == \
        ['FIXTURE_NOT_DIRECTORY']
    scripts_dir = os.path.dirname(os.path.abspath(__file__))
    # The repository's script directory is not a fixture, whatever its mode:
    # either the 0700 requirement or the per-role files reject it.
    assert load_fixture(scripts_dir)[0] is None
    # Fixture files are checked by exact size only; no byte is ever opened.
    assert FIXTURE_BYTES == {'root.pub': 32, 'id': 132, 'ticket': 189}
    assert fixture_size('root.pub') == 32
    assert fixture_size('a.id') == 132 and fixture_size('r1.ticket') == 189
    assert check_fixture_file('/nonexistent/root.pub', 'root.pub') == \
        'FIXTURE_FILE_MISSING'
    assert check_fixture_file(os.path.abspath(__file__), 'root.pub') == \
        'FIXTURE_SIZE'

    # This setup is single-use: a rerun must not pair persistent identities with fresh journals.
    with tempfile.TemporaryDirectory(prefix='bee-m5-claim-selftest-') as directory:
        assert claim_fixture(directory) == []
        assert claim_fixture(directory) == ['FIXTURE_ALREADY_CLAIMED']
        assert os.stat(os.path.join(directory, '.m5-ssh-claimed')).st_mode & 0o777 == 0o600

    # Fixed ssh/scp shapes: no -F, no -i, no accept-new, no keyscan.
    argv = ssh_argv('sab@archlinux30', 'true')
    assert argv[0] == 'ssh' and argv[-2] == 'sab@archlinux30', argv
    assert shlex.split(argv[-1]) == ['exec', '/bin/sh', '-c', 'true']
    for option in ('-oBatchMode=yes', '-oStrictHostKeyChecking=yes',
                   '-oUpdateHostKeys=no', '-oConnectTimeout=5'):
        assert option in argv, option
    assert not any(part.startswith(('-F', '-i')) for part in argv), argv
    copy = scp_argv('work', '/local/mesh-lab', '/tmp/x/mesh-lab')
    assert copy[0] == 'scp' and copy[-1] == 'work:/tmp/x/mesh-lab', copy
    assert '-oStrictHostKeyChecking=yes' in copy and '-oBatchMode=yes' in copy

    # Remote scripts: fixed ABI, owned paths, no privilege or network change.
    sender, relay = host_of('b'), host_of('r1')
    scripts = [actor_script(sender), actor_script(relay),
               cleanup_script(sender['_remote_dir'], sender['_remote_binary']),
               setup_script(sender['_remote_dir']), secure_script(sender)]
    for script in scripts:
        for forbidden in ('sudo', 'killall', 'pkill', 'ip route', 'ip link',
                          'nft', 'accept-new', 'ssh-keyscan', 'upnp',
                          'trust',
                          '/home/', 'systemctl'):
            assert forbidden not in script, (forbidden, script)
    actor = scripts[0]
    words = shlex.split(actor)
    for name in ('MESH_M5_FIXTURE_DIR', 'MESH_M5_NETNS_PENDING', 'MESH_M5_NAT_CELL', 'MESH_DURABLE_BOOTSTRAP',
                 'MESH_M5_PHYSICAL_TEST', 'MESH_M5_BUSINESS_PID', 'MESH_M5_BUSINESS_INODE'):
        assert any(words[i:i + 2] == ['-u', name] for i in range(len(words) - 1))
        assert not any(word.startswith(name + '=') for word in words)
    for required in ('MESH_DURABLE_CHILD=b', 'MESH_DURABLE_DIR=/tmp/bee-m5-ssh-',
                     'MESH_DURABLE_BIND=', '192.168.11.3:47777',
                     'MESH_M5_PRIVATE_CELL=1', '"r1"',
                     '[fd7a:115c:a1e0::2]:47777', 'durable_process_actor',
                     '--test-threads=1', 'exec env', '--nocapture'):
        assert required in actor, required
    # Remote stderr stays on ssh's own stderr stream, so stdout carries only
    # actor lines and the 16 KiB stdout cap cannot be consumed by test noise.
    assert '2>&1' not in actor and '|' not in actor, actor
    assert 'actor.pid' in actor and '"$$"' in actor
    assert "MESH_M5_BOOTSTRAPS='[]'" in scripts[1], scripts[1]
    assert 'MESH_DURABLE_CHILD=r1' in scripts[1]
    assert 'chmod 600' in scripts[4] and 'chmod 500' in scripts[4]
    assert 'chmod 400' in scripts[4]
    cleanup = scripts[2]
    assert 'our_exe()' in cleanup and 'readlink /proc/"$1"/exe' in cleanup
    assert 'kill -KILL "$pid"' in cleanup and 'foreign' in cleanup
    assert cleanup.count('kill -KILL') == 1
    assert cleanup.count('rm -rf') == 1
    assert 'rm -rf -- /tmp/bee-m5-ssh-0123456789abcdef-b' in cleanup
    assert 'mkdir -m 700 /tmp/bee-m5-ssh-0123456789abcdef-b' in scripts[3]
    hostile = cleanup_script("/tmp/bee-m5-ssh-x'; rm -rf /tmp; '", '/tmp/b/x')
    assert shlex.quote("/tmp/bee-m5-ssh-x'; rm -rf /tmp; '") in hostile
    assert 'rm -rf -- ' in hostile

    class Sink:
        '''Records the exact bytes an owned actor would receive on stdin.'''

        def __init__(self):
            self.written = bytearray()

        def send(self, command):
            self.written += (command + '\n').encode('ascii')

    sink = Sink()
    for command in sorted(COMMANDS):
        assert send_command(sink, command) is None
    assert bytes(sink.written) == ''.join(
        name + '\n' for name in sorted(COMMANDS)).encode('ascii')
    for command in ('trust', 'route', 'path', 'label', 'send_after_loss',
                    'recover', 'network_ready', ''):
        try:
            send_command(sink, command)
        except Stage as error:
            assert str(error) == f'COMMAND_FORBIDDEN:{command}', error
        else:
            raise AssertionError(f'unbounded actor command accepted: {command}')

    # Bounds are enforced while reading, not after the fact.
    buffer = bytearray()
    assert append_bounded(buffer, b'x' * 4096, 8192) and len(buffer) == 4096
    assert append_bounded(buffer, b'y' * 4096, 8192) and len(buffer) == 8192
    assert not append_bounded(buffer, b'z', 8192) and len(buffer) == 8192
    assert MAX_STREAM == 16384 and MAX_LINE == 4096 and CONNECT_TIMEOUT == 5
    assert DEADLINE <= 180 and STAGE_TIMEOUT < DEADLINE
    assert CLEANUP_BUDGET <= 10 and CLEANUP_BUDGET > CONNECT_TIMEOUT
    assert 0 < CLEANUP_REAP < CLEANUP_BUDGET
    assert sanitize(b'ok\x00\x07\n') == 'ok...'
    assert sanitize(b'abc\x01\x02def', limit=6) == 'c..def'

    class Fake:
        pass

    def pipes(payloads, deadline):
        '''Feed each pipe from its own thread so >8 KiB never blocks.

        Only os.pipe() plus daemon threads live here: no child process is
        created, so --self-test still asserts that spawn is never called. A
        reader that stops at its cap closes the pipe, so the writer sees
        BrokenPipe and returns instead of hanging.
        '''
        fake, writers = Fake(), []
        for attribute, payload in zip(('stdout', 'stderr'), payloads):
            reader, writer = os.pipe()
            setattr(fake, attribute, os.fdopen(reader, 'rb', buffering=0))
            writers.append((writer, payload))

        def feed(writer, payload):
            try:
                pending = memoryview(payload)
                while pending:
                    pending = pending[os.write(writer, pending):]
            except (BrokenPipeError, OSError):
                pass
            finally:
                os.close(writer)

        threads = [threading.Thread(target=feed, args=item, daemon=True)
                   for item in writers]
        for thread in threads:
            thread.start()
        try:
            return read_bounded(fake, deadline)
        finally:
            fake.stdout.close()
            fake.stderr.close()
            for thread in threads:
                thread.join(timeout=2)
                assert not thread.is_alive(), 'pipe feeder must not linger'

    assert pipes([b'a' * 100, b'bb'], time.monotonic() + 1) == \
        (b'a' * 100, b'bb', None)
    out, _, failure = pipes([b'z' * 20000, b''], time.monotonic() + 1)
    assert failure == 'OUTPUT_BOUND' and len(out) <= MAX_STREAM, (failure, out)
    err_out, err, failure = pipes([b'', b'e' * 20000], time.monotonic() + 1)
    assert failure == 'OUTPUT_BOUND' and len(err) <= MAX_STREAM, (failure, len(err))
    assert err_out == b''
    assert pipes([b'', b''], time.monotonic() - 1)[2] == 'DEADLINE'

    class FakeProcess:
        '''Pipes-only stand-in so session caps are checked without a child.'''

        def __init__(self, payload, error=b''):
            self.stdin = None
            self.returncode = None
            self.threads = []
            for attribute, data in (('stdout', payload), ('stderr', error)):
                reader, writer = os.pipe()
                setattr(self, attribute, os.fdopen(reader, 'rb', buffering=0))
                thread = threading.Thread(target=self.feed, args=(writer, data),
                                          daemon=True)
                thread.start()
                self.threads.append(thread)

        @staticmethod
        def feed(writer, data):
            try:
                pending = memoryview(data)
                while pending:
                    pending = pending[os.write(writer, pending):]
            except (BrokenPipeError, OSError):
                pass
            finally:
                os.close(writer)

        def poll(self):
            return None

        def close(self):
            for stream in (self.stdout, self.stderr):
                if not stream.closed:
                    stream.close()
            for thread in self.threads:
                thread.join(timeout=2)
                assert not thread.is_alive(), 'feeder must not linger'

    def session_of(payload, error=b''):
        return Session(FakeProcess(payload, error), 'a')

    def node(byte):
        return [byte] + [0] * (NODE_ID_BYTES - 1)

    def epoch_of(byte):
        return [byte] + [0] * (EPOCH_BYTES - 1)

    epoch = epoch_of(7)
    ready = session_of(
        b'M5_ACTOR {"event":"ready","pid":7,"id":' + json.dumps(node(1))
        .encode('ascii') + b'}\n')
    assert ready.next_event('ready', time.monotonic() + 1)['pid'] == 7
    ready.process.close()
    noisy = session_of(b'M5_ACTOR {"event":"status"}\n' * 800)
    long_line = session_of(b'M5_ACTOR {"event":"' + b'a' * (MAX_LINE + 1))
    broken = session_of(b'M5_ACTOR {"event":\n')
    missing = session_of(b'test result: PASS\n')
    for case, expected in ((noisy, 'STDOUT_BOUND:a'),
                           (long_line, 'ACTOR_LINE_BOUND:a'),
                           (broken, 'ACTOR_JSON_INVALID:a')):
        try:
            case.next_event('ready', time.monotonic() + 2)
        except Stage as error:
            assert str(error) == expected, (expected, error)
        else:
            raise AssertionError(f'accepted unbounded actor output: {expected}')
        assert case.counts['out'] <= MAX_STREAM + READ_CHUNK
        case.process.close()
    try:
        missing.next_event('ready', time.monotonic() + 0.2)
    except Stage as error:
        assert str(error).startswith('ACTOR_TIMEOUT:ready:a'), error
    else:
        raise AssertionError('missing actor event accepted')
    missing.process.close()

    # Cleanup output: only "owned pid gone, or no longer our exclusive binary"
    # together with a removed directory counts as cleaned.
    good, problems = parse_cleanup(b'pid=12345\nkilled=yes\nremoved=yes\n')
    assert problems == [] and good['ok'] is True, good
    assert parse_cleanup(b'pid=none\nkilled=no\nremoved=no\n')[0]['ok'] is False
    assert parse_cleanup(b'pid=dead\nkilled=no\nremoved=yes\n')[0]['ok'] is True
    assert parse_cleanup(b'pid=foreign\nkilled=no\nremoved=yes\n')[0]['ok'] is True
    assert parse_cleanup(b'pid=foreign\nkilled=no\nremoved=no\n')[0]['ok'] is False
    assert parse_cleanup(b'pid=12345\nkilled=failed\nremoved=yes\n')[0]['ok'] is False
    for payload in (b'pid=../../x\nkilled=yes\nremoved=yes\n',
                    b'pid=12345\nkilled=yes\nremoved=yes\nstatus=PASS\n',
                    b'pid=12345\nkilled=yes\n', b'\xff\xfe', b''):
        assert parse_cleanup(payload)[1], payload
    assert parse_cleanup(b'pid=1\nkilled=yes\nremoved=yes\nremoved=yes\n')[1] == \
        ['CLEANUP_OUTPUT_DUPLICATE']

    # Evidence gate: only complete local facts pass; producer claims do not.
    def evidence(**overrides):
        first = epoch_of(7)
        ids = {'r1': node(1), 'a': node(2), 'b': node(3)}
        data = {'node_ids': ids, 'paths_two': 2,
                'two_path_epochs': [first, first],
                'two_path_peer': ids['b'],
                'delivered_epoch': first,
                'initial_probe': 1, 'initial_received_probe': 1,
                'sends': [{'round': number, 'epoch': first,
                           'received_epoch': first, 'paths': 2}
                          for number in range(1, SEND_ROUNDS + 1)],
                'relay_sessions': 0, 'relay_forwarded': 10,
                'cleanup': {role: {'ok': True, 'pid': 'none', 'killed': 'no',
                                   'removed': 'yes'} for role in ROLES}}
        data.update(overrides)
        for i, send in enumerate(data['sends'], 2):
            send.setdefault('probe', i)
            send.setdefault('received_probe', i)
        return data

    assert verdict(evidence()) == ('PASS', []), verdict(evidence())
    duplicate = evidence()
    duplicate['sends'][1]['received_probe'] = duplicate['sends'][0]['received_probe']
    assert 'PROBE_CORRELATION_MISMATCH' in verdict(duplicate)[1]
    assert 'INITIAL_PROBE_MISMATCH' in verdict(evidence(initial_received_probe=2))[1]
    missing_probe = evidence()
    del missing_probe['sends'][0]['probe']
    assert 'PROBE_CORRELATION_MISMATCH' in verdict(missing_probe)[1]

    claimed = evidence(status='PASS', mesh_protocol_tested=True,
                       physical_mesh_gate='PASS', public_deployment_allowed=True)
    assert verdict(claimed) == ('PASS', []), verdict(claimed)
    assert verdict(evidence(relay_sessions=1)) == ('BLOCKED', ['RELAY_SESSIONS'])
    assert verdict(evidence(relay_sessions='0')) == ('BLOCKED', ['RELAY_SESSIONS'])
    assert verdict(evidence(paths_two=1)) == ('BLOCKED', ['PATHS_INSUFFICIENT'])
    assert verdict(evidence(paths_two=True)) == ('BLOCKED', ['PATHS_INSUFFICIENT'])
    assert is_byte_list(epoch, EPOCH_BYTES) and not is_byte_list(epoch, 17)
    assert not is_byte_list([0] * EPOCH_BYTES, EPOCH_BYTES)
    assert not is_byte_list([1, 2], EPOCH_BYTES)

    # A ready line is only evidence with a 32-byte id, the requested bind and a
    # positive pid.
    good_ready = {'event': 'ready', 'pid': 7, 'id': node(3),
                  'address': '[fd7a:115c:a1e0::1]:47777'}
    assert validate_ready(good_ready, '[fd7a:115c:a1e0::1]:47777', 'a') is None
    assert validate_ready(good_ready, '[FD7A:115C:A1E0:0:0:0:0:1]:47777',
                          'a') is None
    assert validate_ready({**good_ready, 'id': [3]}, good_ready['address'],
                          'a') == 'READY_ID_INVALID:a'
    assert validate_ready(good_ready, '[fd7a:115c:a1e0::9]:47777', 'a') == \
        'READY_ADDRESS_MISMATCH:a'
    assert validate_ready(good_ready, '[fd7a:115c:a1e0::1]:47778', 'a') == \
        'READY_ADDRESS_MISMATCH:a'
    assert validate_ready({**good_ready, 'address': 'nonsense'},
                          good_ready['address'], 'a') == \
        'READY_ADDRESS_MISMATCH:a'
    for pid in (0, -1, True, '7', None):
        assert validate_ready({**good_ready, 'pid': pid},
                              good_ready['address'], 'a') == \
            'READY_PID_INVALID:a', pid
    assert verdict(evidence(two_path_epochs=[epoch, epoch_of(8)]))[1] == \
        ['TWO_PATH_EPOCH_MISMATCH']
    # a is delivered a different peer than b: the byte identity is checked
    assert verdict(evidence(two_path_peer=epoch_of(9))) == \
        ('BLOCKED', ['TWO_PATH_PEER_MISMATCH'])
    assert verdict(evidence(node_ids={}))[0] == 'BLOCKED'
    assert verdict(evidence(node_ids={'r1': node(1), 'a': node(1),
                                      'b': node(1)}, two_path_peer=node(1))) == \
        ('BLOCKED', ['NODE_ID_DUPLICATE'])
    # A short id, an all-zero id and a bool byte are not real identities.
    for bad in ([1], [0] * NODE_ID_BYTES, [True] + [0] * (NODE_ID_BYTES - 1)):
        assert 'NODE_ID_MISSING' in verdict(
            evidence(node_ids={'r1': bad, 'a': node(2), 'b': node(3)}))[1], bad
    # The old int-scalar epoch and the all-zero placeholder must both fail.
    assert 'TWO_PATH_EPOCH_MISMATCH' in verdict(
        evidence(two_path_epochs=[5, 5]))[1]
    assert 'EPOCH_MISMATCH' in verdict(evidence(
        two_path_epochs=[[0] * EPOCH_BYTES, [0] * EPOCH_BYTES],
        delivered_epoch=[0] * EPOCH_BYTES))[1]
    assert verdict(evidence(sends=[]))[0] == 'BLOCKED'
    short = evidence(sends=[{'round': 1, 'epoch': epoch_of(7),
                             'received_epoch': epoch_of(7), 'paths': 2}])
    assert verdict(short) == ('BLOCKED', ['SEND_ROUNDS']), verdict(short)
    stale = evidence(sends=[
        {'round': number, 'epoch': epoch_of(7),
         'received_epoch': epoch_of(8) if number == SEND_ROUNDS else epoch_of(7),
         'paths': 2}
        for number in range(1, SEND_ROUNDS + 1)])
    assert verdict(stale) == ('BLOCKED', ['EPOCH_MISMATCH']), verdict(stale)
    # A round that stays internally consistent but drifts from the delivered
    # epoch is still not stable deliverance.
    drifted = evidence(sends=[
        {'round': number,
         'epoch': epoch_of(9) if number == SEND_ROUNDS else epoch_of(7),
         'received_epoch': epoch_of(9) if number == SEND_ROUNDS else epoch_of(7),
         'paths': 2}
        for number in range(1, SEND_ROUNDS + 1)])
    assert verdict(drifted) == ('BLOCKED', ['EPOCH_MISMATCH']), verdict(drifted)
    extra = evidence(sends=[{'round': number, 'epoch': epoch_of(7),
                             'received_epoch': epoch_of(7), 'paths': 2}
                            for number in range(1, SEND_ROUNDS + 2)])
    assert verdict(extra) == ('BLOCKED', ['SEND_ROUNDS']), verdict(extra)
    skewed = evidence(sends=[
        {'round': number, 'epoch': epoch_of(number + 20),
         'received_epoch': epoch_of(number + 20), 'paths': 2}
        for number in range(1, SEND_ROUNDS + 1)])
    assert verdict(skewed) == ('BLOCKED', ['EPOCH_MISMATCH']), verdict(skewed)
    unstring = evidence(sends=[
        {'round': number, 'epoch': '5', 'received_epoch': '5', 'paths': 2}
        for number in range(1, SEND_ROUNDS + 1)])
    assert verdict(unstring)[1] == ['EPOCH_MISMATCH'], verdict(unstring)
    booled = evidence(sends=[
        {'round': number, 'epoch': [True] + [0] * (EPOCH_BYTES - 1),
         'received_epoch': [True] + [0] * (EPOCH_BYTES - 1), 'paths': 2}
        for number in range(1, SEND_ROUNDS + 1)])
    assert verdict(booled)[1] == ['EPOCH_MISMATCH'], verdict(booled)
    leaked = evidence(cleanup={'r1': {'ok': True}, 'a': {'ok': True},
                               'b': {'ok': False}})
    assert verdict(leaked) == ('BLOCKED', ['CLEANUP_INCOMPLETE']), verdict(leaked)
    assert verdict(evidence(cleanup={})) == ('BLOCKED', ['CLEANUP_INCOMPLETE'])

    # The frozen record never derives a wider gate from local evidence.
    record = report('PASS', [], executed=True)
    assert record['physical_mesh_gate'] == 'NOT_TESTED', record
    assert record['mesh_protocol_tested'] is False
    assert record['public_deployment_allowed'] is False
    assert record['controlled_public_relay_test_allowed'] is False
    assert record['native_nat_evidence'] is False
    assert record['scope'] == SCOPE and record['harness'] == 'm5-ssh'
    assert set(record) == {
        'stage', 'harness', 'scope', 'status', 'executed', 'reason',
        'physical_mesh_gate', 'mesh_protocol_tested', 'public_deployment_allowed',
        'controlled_public_relay_test_allowed', 'native_nat_evidence',
        'inventory_path', 'binary_path', 'binary_sha256', 'fixture_path', 'hosts',
        'two_path_send', 'two_path_epochs', 'two_path_peer', 'initial_probe',
        'initial_received_probe', 'relay_sessions',
        'relay_forwarded', 'node_ids', 'rounds', 'limitations'}, sorted(record)
    rows = [clean_row(blank_row(host_of(role))) for role in ROLES]
    assert set(rows[0]) == set(HOST_ROW_FIELDS), sorted(rows[0])
    assert rows[0]['ssh'] == 'NOT_TESTED' and rows[0]['cleanup'] is None
    assert 'status' not in rows[0] and 'physical_mesh_gate' not in rows[0]


def self_test():
    '''Pure mock input/output checks; process creation is stubbed and asserted.'''
    original = globals()['spawn']

    def forbidden(*_args, **_kwargs):
        raise AssertionError('SELF_TEST_MUST_NOT_SPAWN')

    globals()['spawn'] = forbidden
    try:
        self_checks()
    finally:
        globals()['spawn'] = original


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--inventory',
                        help='operator JSON inventory with exactly three hosts')
    parser.add_argument('--binary', help='local path of the mesh-lab test binary')
    parser.add_argument('--fixture',
                        help='local directory with pre-generated identities')
    parser.add_argument('--output', help='write the JSON record to this path too')
    parser.add_argument('--execute', action='store_true',
                        help='run the owned smoke on the three hosts (opt-in)')
    parser.add_argument('--self-test', action='store_true',
                        help='pure mock checks, no ssh/scp')
    args = parser.parse_args()
    if args.self_test:
        self_test()
        print('SELF_TEST PASS')
        return 0
    result = run(args)
    text = json.dumps(result, indent=2)
    if args.output:
        with open(args.output, 'w', encoding='utf-8') as handle:
            handle.write(text + '\n')
    print(text)
    return 0 if result['status'] == 'PASS' else 2


if __name__ == '__main__':
    raise SystemExit(main())
