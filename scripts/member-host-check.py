#!/usr/bin/env python3
"""Validate the root `bee member run --mode host` entry with a real UID split.

The coordinator runs as PID 1 inside a fresh mount/pid/net namespace created by
`unshare`, so the original host namespace is never entered. Two owned child network
namespaces join over one private veth pair; each owns one ordinary host-mode member
instance whose protocol child is permanently demoted to uid/gid 1000. Nothing here
changes host routing, sysctl, firewall, DNS, NAT or /dev objects, and the default
invocation performs no action at all. A PASS is an owned-namespace permission result,
never a real host or native acceptance.
"""

import argparse
import ast
import base64
import hashlib
import importlib.util
import ipaddress
import json
import os
import queue
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

DEADLINE = 150
LATE_PHASE_MARGIN = 25
UID = 1000
GID = 1000
UDP_PORT = 47817
TCP_PORT = 8080
TCP_BYTES = 64 * 1024
TUN_NAMES = ('bh0tun', 'bh1tun')
NEGATIVE_TUN = 'bhneg0'
FORBIDDEN_TUN = 'bhforbid0'
VETH_A, VETH_B = 'bvh0', 'bvh1'
UNDERLAY_A, UNDERLAY_B = '10.203.0.1/30', '10.203.0.2/30'
POLICY_PREFIXES = ['172.29.0.0/16', 'fd42:6::/32']
POLICY_V4 = ipaddress.ip_network('172.29.0.0/16')
POLICY_V6 = ipaddress.ip_network('fd42:6::/32')
INITIAL_MAP = ['0', '0', '4294967295']
PROGRAM_DIRS = ('/usr/bin', '/bin', '/usr/sbin', '/sbin')
HOST_KEYS = {'member_config', 'runtime_uid', 'runtime_gid', 'tun_name', 'allowed_prefixes'}
MEMBER_FORBIDDEN = {'business_pid', 'business_inode', 'duration_seconds', 'guest_bind'}
MEMBER_KEYS = {
    'identity_file', 'ticket_file', 'roots', 'state_dir', 'bind', 'scope', 'bootstraps',
    'initialize', 'control_socket', 'exposure_enabled', 'tcp', 'path_mode', 'aggregate',
    'management', 'legacy_management_mode', 'statistics',
} | MEMBER_FORBIDDEN

UDP_SERVER = """
import json, socket, sys
family = socket.AF_INET6 if ':' in sys.argv[1] else socket.AF_INET
server = socket.socket(family, socket.SOCK_DGRAM)
server.settimeout(20)
server.bind((sys.argv[1], 0))
print(json.dumps({'event': 'udp_ready', 'port': server.getsockname()[1]}), flush=True)
data, peer = server.recvfrom(2048)
server.sendto(data, peer)
print(json.dumps({'event': 'udp_echoed', 'bytes': len(data)}), flush=True)
"""

UDP_CLIENT = """
import json, socket, sys
family = socket.AF_INET6 if ':' in sys.argv[1] else socket.AF_INET
payload = bytes(range(256)) * 4
client = socket.socket(family, socket.SOCK_DGRAM)
client.settimeout(10)
client.connect((sys.argv[1], int(sys.argv[2])))
assert client.send(payload) == 1024, 'UDP_SHORT_SEND'
received = client.recv(2048)
assert received == payload, 'UDP_PAYLOAD_MISMATCH'
print(json.dumps({'bytes': len(received), 'exact': True}))
"""

# Keeps one existing TUN of the requested name alive in the current namespace, so the
# exclusive-creation negative case has a real conflicting device to be refused.
TUN_HOLDER = """
import fcntl, json, os, struct, sys
IFF_TUN, IFF_NO_PI, IFF_TUN_EXCL, TUNSETIFF = 0x0001, 0x1000, 0x8000, 0x400454CA
fd = os.open('/dev/net/tun', os.O_RDWR)
request = struct.pack('16sH22s', sys.argv[1].encode(), IFF_TUN | IFF_NO_PI | IFF_TUN_EXCL, b'\\0' * 22)
fcntl.ioctl(fd, TUNSETIFF, request)
print(json.dumps({'event': 'tun_ready', 'inode': os.fstat(fd).st_ino}), flush=True)
while sys.stdin.readline():
    pass
"""

BACKEND_DRIVER = (
    'import importlib.util,sys;'
    "s=importlib.util.spec_from_file_location('vip',sys.argv[1]);"
    'm=importlib.util.module_from_spec(s);s.loader.exec_module(m);'
    'm.backend(sys.argv[2],int(sys.argv[3]),sys.argv[4])'
)
CLIENT_DRIVER = (
    'import importlib.util,sys;'
    "s=importlib.util.spec_from_file_location('vip',sys.argv[1]);"
    'm=importlib.util.module_from_spec(s);s.loader.exec_module(m);'
    'm.client(sys.argv[2],int(sys.argv[3]),int(sys.argv[4]),int(sys.argv[5]))'
)


def require(condition, code):
    if not condition:
        raise RuntimeError(code)


def program(name, exists=None):
    """Resolve a privileged helper by fixed absolute directories, never through PATH."""
    exists = os.path.exists if exists is None else exists
    for directory in PROGRAM_DIRS:
        candidate = str(Path(directory) / name)
        if exists(candidate):
            return candidate
    raise RuntimeError('PROGRAM_NOT_FOUND:' + name)


def checked(argv, timeout=45, cwd=None):
    completed = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True,
                               text=True, timeout=timeout, cwd=cwd)
    require(completed.returncode == 0,
            'COMMAND_FAILED:' + Path(argv[0]).name + ':' + completed.stderr[-1024:])
    return completed.stdout


def checked_json(argv, timeout=45):
    return json.loads(checked(argv, timeout=timeout))


def expect_failure(argv, timeout=30):
    try:
        completed = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True,
                                   text=True, timeout=timeout)
    except subprocess.TimeoutExpired as error:
        raise RuntimeError('NEGATIVE_CASE_DID_NOT_EXIT') from error
    return {'exit': completed.returncode, 'detail': (completed.stderr or '').strip()[-512:]}


def file_sha256(path):
    digest = hashlib.sha256()
    with open(path, 'rb') as handle:
        while chunk := handle.read(1 << 20):
            digest.update(chunk)
    return digest.hexdigest()


def host_policy_ok(value):
    """Local policy of this round: only the two granted private prefixes."""
    if not isinstance(value, dict) or set(value) - HOST_KEYS:
        return False
    config = value.get('member_config')
    if not isinstance(config, str) or not config.startswith('/'):
        return False
    for key in ('runtime_uid', 'runtime_gid'):
        number = value.get(key)
        if not isinstance(number, int) or isinstance(number, bool) or number <= 0:
            return False
    tun = value.get('tun_name')
    if not isinstance(tun, str) or not 1 <= len(tun) <= 15:
        return False
    if not all(character.isascii() and (character.isalnum() or character in '_-')
               for character in tun):
        return False
    prefixes = value.get('allowed_prefixes')
    if not isinstance(prefixes, list) or not 1 <= len(prefixes) <= 16:
        return False
    networks = []
    for prefix in prefixes:
        if not isinstance(prefix, str):
            return False
        try:
            network = ipaddress.ip_network(prefix)
        except ValueError:
            return False
        if str(network) != prefix:
            return False
        allowed = POLICY_V4 if network.version == 4 else POLICY_V6
        if not network.subnet_of(allowed):
            return False
        networks.append(network)
    return not any(networks[i].overlaps(networks[j])
                   for i in range(len(networks)) for j in range(i + 1, len(networks)))


def member_config_ok(value):
    """Host member config: shared member fields, no owned-namespace or guest fields."""
    if not isinstance(value, dict) or set(value) - MEMBER_KEYS:
        return False
    if MEMBER_FORBIDDEN & set(value):
        return False
    # `scope` is a legacy optional label. When present it must be one this build accepts; an
    # absent one is the normal shape, because address legality is a transport-policy decision.
    if 'scope' in value and value['scope'] not in ('isolated', 'loopback', 'native'):
        return False
    for key in ('identity_file', 'ticket_file', 'state_dir', 'control_socket'):
        if not isinstance(value.get(key), str) or not value[key].startswith('/'):
            return False
    for key in ('roots', 'bind'):
        if not isinstance(value.get(key), list) or not value[key]:
            return False
    if not isinstance(value.get('bootstraps'), list):
        return False
    return isinstance(value.get('initialize'), bool)


def guard_initial_root(uid_map, gid_map, euid):
    """Only the initial user namespace root may run; a nested mapping is refused."""
    require(euid == 0, 'ROOT_REQUIRED')
    require(uid_map.split() == INITIAL_MAP, 'INITIAL_USER_NAMESPACE_REQUIRED')
    require(gid_map.split() == INITIAL_MAP, 'INITIAL_USER_NAMESPACE_REQUIRED')


def guard_distinct_netns(own_inode, outer_inode):
    """No address may be changed before the current namespace is proven different."""
    require(isinstance(own_inode, int) and isinstance(outer_inode, int), 'NETNS_INODE')
    require(own_inode != outer_inode, 'OWNED_NETWORK_NAMESPACE_REQUIRED')


def root_mount_command(mount=None):
    return [program('mount') if mount is None else mount, '--make-rprivate', '/']


def ns(pid, *argv):
    return [program('nsenter'), f'--net=/proc/{pid}/ns/net', '--', *argv]


def demoted(*argv):
    return [program('setpriv'), '--reuid', str(UID), '--regid', str(GID),
            '--clear-groups', '--', *argv]


def underlay_plan(pid_a, pid_b, ip=None):
    """The only plan of this script that adds addresses or routes, and only inside the
    owned child namespaces. No business address is configured here."""
    ip = program('ip') if ip is None else ip
    return [
        [ip, 'link', 'add', VETH_A, 'type', 'veth', 'peer', 'name', VETH_B],
        [ip, 'link', 'set', VETH_A, 'netns', str(pid_a)],
        [ip, 'link', 'set', VETH_B, 'netns', str(pid_b)],
        ns(pid_a, ip, 'link', 'set', 'lo', 'up'),
        ns(pid_a, ip, 'address', 'add', UNDERLAY_A, 'dev', VETH_A),
        ns(pid_a, ip, 'link', 'set', VETH_A, 'up'),
        ns(pid_b, ip, 'link', 'set', 'lo', 'up'),
        ns(pid_b, ip, 'address', 'add', UNDERLAY_B, 'dev', VETH_B),
        ns(pid_b, ip, 'link', 'set', VETH_B, 'up'),
    ]


from toml_config import dumps as config_toml


def write_json(path, value, mode, owner, group, exclusive=True):
    write_bytes(path, json.dumps(value).encode(), mode, owner, group, exclusive)


def write_toml(path, value, mode, owner, group, exclusive=True):
    write_bytes(path, config_toml(value).encode('utf-8'), mode, owner, group, exclusive)


def write_bytes(path, data, mode, owner, group, exclusive=True):
    flags = (os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC
             | (os.O_EXCL if exclusive else os.O_TRUNC))
    descriptor = os.open(path, flags, 0o600)
    try:
        view = memoryview(data)
        while view:
            view = view[os.write(descriptor, view):]
        os.fchown(descriptor, owner, group)
        os.fchmod(descriptor, mode)
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
    info = os.lstat(path)
    require(info.st_uid == owner and info.st_mode & 0o7777 == mode, 'CONFIG_PERMISSIONS')


def owned_directory(path, mode, owner, group):
    os.mkdir(path, mode)
    os.chown(path, owner, group)
    os.chmod(path, mode)
    info = os.lstat(path)
    require(info.st_uid == owner and info.st_gid == group and info.st_mode & 0o7777 == mode,
            'UNSAFE_DIRECTORY')


def create_box():
    """Create this run's private directory under /run; /tmp is never a trusted ancestor."""
    run = Path('/run')
    require(run.is_dir() and not run.is_symlink(), 'RUN_DIRECTORY')
    run = run.resolve()
    for _ in range(16):
        path = run / ('bee-host-check-' + os.urandom(6).hex())
        try:
            os.mkdir(path, 0o711)
        except FileExistsError:
            continue
        os.chmod(path, 0o711)
        info = os.lstat(path)
        require(info.st_uid == 0 and info.st_mode & 0o7777 == 0o711, 'UNSAFE_BOX')
        require(path.resolve() == path, 'UNSAFE_BOX')
        return path
    raise RuntimeError('BOX_NOT_CREATED')


def box_identity(path, owner=0):
    """Record device and inode so cleanup can recognise exactly this run's directory."""
    info = os.lstat(path)
    require(info.st_uid == owner and not Path(path).is_symlink(), 'UNSAFE_BOX')
    return {'device': info.st_dev, 'inode': info.st_ino, 'uid': owner}


def is_owned_box(path, identity):
    """Only the exact directory object created by this run may be removed."""
    if not isinstance(identity, dict):
        return False
    try:
        info = os.lstat(path)
    except OSError:
        return False
    return (not Path(path).is_symlink() and info.st_uid == identity.get('uid')
            and info.st_dev == identity.get('device')
            and info.st_ino == identity.get('inode')
            and Path(path).name.startswith('bee-host-check-'))


def copy_product(box, source, expected_sha256, owner=0):
    """Copy the exact bytes to a root-owned object the product may re-exec for its child."""
    target = box / 'mesh-lab'
    descriptor = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o755)
    with os.fdopen(descriptor, 'wb') as output, open(source, 'rb') as handle:
        shutil.copyfileobj(handle, output, 1 << 20)
        output.flush()
        os.fchown(output.fileno(), owner, 0 if owner == 0 else os.getegid())
        os.fchmod(output.fileno(), 0o755)
        os.fsync(output.fileno())
    info = os.lstat(target)
    require(info.st_uid == owner and info.st_mode & 0o022 == 0, 'UNSAFE_BINARY_COPY')
    digest = file_sha256(target)
    require(digest == expected_sha256.lower(), 'BINARY_SHA256_MISMATCH')
    return target, digest


def derive_addresses(node_hex):
    """Ordinary member business addresses: 172.29.a.b and fd42:6::<low 64 bits>."""
    if not isinstance(node_hex, str) or len(node_hex) != 64:
        raise RuntimeError('NODE_ID_LENGTH')
    raw = bytes.fromhex(node_hex)
    ipv4 = ipaddress.IPv4Address(int.from_bytes(bytes((172, 29, raw[30], raw[31])), 'big'))
    ipv6 = ipaddress.IPv6Address(int(ipaddress.IPv6Address('fd42:6::'))
                                 | int.from_bytes(raw[24:], 'big'))
    return str(ipv4), str(ipv6)


def status_fields(pid):
    fields = {}
    for line in Path(f'/proc/{pid}/status').read_text().splitlines():
        key, _, value = line.partition(':')
        fields[key] = value.split()
    return fields


def child_pids(parent):
    pids = set()
    for entry in Path(f'/proc/{parent}/task').iterdir():
        try:
            pids.update(int(value) for value in (entry / 'children').read_text().split())
        except (FileNotFoundError, ProcessLookupError, PermissionError):
            continue
    pids.discard(parent)
    return sorted(pids)


def protocol_children(parent):
    found = []
    for pid in child_pids(parent):
        try:
            if status_fields(pid).get('Uid') == [str(UID)] * 4:
                found.append(pid)
        except (FileNotFoundError, ProcessLookupError):
            pass
    return found


def guard_parent_root(pid):
    status = status_fields(pid)
    require(status.get('Uid', ['', ''])[:2] == ['0', '0'], 'PARENT_NOT_ROOT')
    return {'pid': pid, 'uid': status['Uid'][1]}


def starttime(pid):
    """Field 22 of /proc/<pid>/stat identifies one process instance, not a bare pid."""
    text = Path(f'/proc/{pid}/stat').read_text()
    return int(text[text.rindex(')') + 2:].split()[19])


def kill_verified(pid, recorded):
    """Kill only if the pid still is the recorded instance."""
    descriptor = None
    try:
        descriptor = os.pidfd_open(pid, 0)
        if starttime(pid) != recorded:
            return False
        signal.pidfd_send_signal(descriptor, signal.SIGKILL)
        return True
    except (OSError, ValueError):
        return False
    finally:
        if descriptor is not None:
            os.close(descriptor)


def guard_demoted_thread(pid, uid, gid):
    status = status_fields(pid)
    require(status.get('Uid') == [str(uid)] * 4, 'CHILD_UID')
    require(status.get('Gid') == [str(gid)] * 4, 'CHILD_GID')
    # The kernel omits Groups when the supplementary set is empty.
    require(not status.get('Groups'), 'CHILD_SUPPLEMENTARY_GROUPS')
    for key in ('CapInh', 'CapPrm', 'CapEff', 'CapBnd', 'CapAmb'):
        require(status.get(key) == ['0000000000000000'], 'CHILD_CAPABILITY:' + key)
    require(status.get('NoNewPrivs') == ['1'], 'CHILD_NO_NEW_PRIVS')


def guard_demoted_process(pid, uid, gid):
    threads = sorted(int(entry.name) for entry in Path(f'/proc/{pid}/task').iterdir())
    require(threads, 'CHILD_THREADS')
    for thread in threads:
        guard_demoted_thread(thread, uid, gid)
    return {'pid': pid, 'threads': len(threads), 'uid': uid, 'gid': gid, 'groups': 0,
            'capabilities': '0000000000000000', 'no_new_privs': 1}


def guard_parent_open_files(pid, forbidden):
    """The privileged parent must not hold identity, ticket or member state files."""
    require(Path(f'/proc/{pid}').is_dir(), 'PARENT_FDS_UNAVAILABLE')
    prefix = str(forbidden) + os.sep
    for entry in Path(f'/proc/{pid}/fd').iterdir():
        try:
            target = os.readlink(entry)
        except OSError:
            continue
        require(not target.startswith(prefix), 'PARENT_READ_PROTOCOL_FILE')


def interface_state(pid, name, ip=None):
    ip = program('ip') if ip is None else ip
    links = checked_json(ns(pid, ip, '-j', 'link', 'show'))
    link = next((row for row in links if row.get('ifname') == name), None)
    if link is None:
        return None
    addresses = checked_json(ns(pid, ip, '-j', 'address', 'show'))
    local = {item['local'] for row in addresses if row.get('ifname') == name
             for item in row.get('addr_info', [])}
    routes4 = checked_json(ns(pid, ip, '-j', 'route', 'show'))
    routes6 = checked_json(ns(pid, ip, '-6', '-j', 'route', 'show'))
    return {
        'ifname': name,
        'ifindex': link.get('ifindex'),
        'link_type': link.get('link_type'),
        'mtu': link.get('mtu'),
        'local': sorted(local),
        'device_routes_ipv4': sorted({row.get('dst') for row in routes4
                                      if row.get('dev') == name}),
        'device_routes_ipv6': sorted({row.get('dst') for row in routes6
                                      if row.get('dev') == name}),
        'default_ipv4': any(row.get('dst') == 'default' for row in routes4),
        'default_ipv6': any(row.get('dst') == 'default' for row in routes6),
    }


def complete_view(view, ipv4, ipv6, peer4, peer6):
    """Product materialization: business addresses and host routes on its own TUN.

    The existing 1280-byte MTU remains part of the device contract.
    """
    return bool(view) and (view['mtu'] == 1280
                           and ipv4 in view['local'] and ipv6 in view['local']
                           and peer4 in view['device_routes_ipv4']
                           and peer6 in view['device_routes_ipv6']
                           and not view['default_ipv4'] and not view['default_ipv6'])


def netns_objects(pid, ip=None):
    ip = program('ip') if ip is None else ip
    links = checked_json(ns(pid, ip, '-j', 'link', 'show'))
    addresses = checked_json(ns(pid, ip, '-j', 'address', 'show'))
    routes4 = checked_json(ns(pid, ip, '-j', 'route', 'show'))
    routes6 = checked_json(ns(pid, ip, '-6', '-j', 'route', 'show'))
    return {
        'links': sorted(row.get('ifname') for row in links),
        'addresses': sorted({item['local'] for row in addresses
                             for item in row.get('addr_info', [])}),
        'routes': sorted({row.get('dst') for row in routes4 + routes6
                          if row.get('dst') not in (None, 'default')}),
        'defaults': [row.get('dst') for row in routes4 + routes6
                     if row.get('dst') == 'default'],
    }


def reclaimed(pid, name, business, peers):
    """A stopped instance leaves no TUN, business address, host route or default route."""
    objects = netns_objects(pid)
    return (name not in objects['links']
            and not (set(business) & set(objects['addresses']))
            and not (set(peers) & set(objects['routes']))
            and not objects['defaults'])


def alive(pid):
    return Path(f'/proc/{pid}').exists()


def reap_orphan(pid, tracked=()):
    """Reap a reparented grandchild this PID 1 owns, so a zombie is not called alive."""
    if pid in tracked:
        return
    try:
        os.waitpid(pid, os.WNOHANG)
    except OSError:
        pass


def wait_gone(pids, timeout=10, tracked=()):
    until = time.monotonic() + timeout
    while True:
        for pid in pids:
            reap_orphan(pid, tracked)
        if not any(alive(pid) for pid in pids):
            return True
        if time.monotonic() >= until:
            return False
        time.sleep(0.05)


def hold():
    """Owned child namespace keeper: prints its identity, waits for stdin EOF."""
    print(json.dumps({'pid': os.getpid(), 'inode': os.stat('/proc/self/ns/net').st_ino}),
          flush=True)
    try:
        while sys.stdin.readline():
            pass
    except OSError:
        pass


def vip_module():
    script = Path(__file__).resolve().with_name('netns-tcp-lab.py')
    require(script.is_file(), 'SERVICE_VIP_MISSING')
    spec = importlib.util.spec_from_file_location('owned_vip', script)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def spawn(actors, base, argv, logs, name):
    """Start and register one owned child process of this coordinator."""
    require(logs.is_dir(), 'LOG_DIRECTORY')
    actor = base.Actor(argv, logs, f'{len(actors):02d}-{name}')
    actors.append(actor)
    return actor


def outer(binary, expected_sha256):
    """Verify this process, then hand off to the owned namespace coordinator."""
    binary = binary.resolve(strict=True)
    guard_initial_root(Path('/proc/self/uid_map').read_text(),
                       Path('/proc/self/gid_map').read_text(), os.geteuid())
    require(file_sha256(binary) == expected_sha256.lower(), 'BINARY_SHA256_MISMATCH')
    descriptor = os.open('/proc/self/ns/net', os.O_RDONLY | os.O_CLOEXEC)
    argv = [program('unshare'), '--mount', '--propagation', 'private', '--pid', '--fork',
            '--mount-proc', '--net', '--kill-child=SIGKILL', '--', sys.executable, '-B',
            str(Path(__file__).resolve()), '--inner', '--binary', str(binary),
            '--binary-sha256', expected_sha256.lower(),
            '--outer-netns-fd', str(descriptor)]
    try:
        process = subprocess.Popen(argv, pass_fds=(descriptor,), start_new_session=True,
                                   stdin=subprocess.DEVNULL)
    finally:
        os.close(descriptor)
    try:
        return process.wait(timeout=DEADLINE)
    except subprocess.TimeoutExpired:
        # The session leader death kills the inner PID 1, which kills its whole namespace.
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        process.wait(timeout=30)
        print(json.dumps({'status': 'FAIL_TIMEOUT', 'deadline_seconds': DEADLINE}), flush=True)
        return 1


def stop_owned(actors, extras, log):
    """Stop every recorded owned process, then prove each recorded pid is gone."""
    failures = []
    for actor in reversed(actors):
        entry = {'name': actor.name, 'pid': actor.process.pid, 'exit': None}
        try:
            entry['exit'] = actor.stop()
        except (OSError, RuntimeError, subprocess.SubprocessError,
                AttributeError) as error:
            entry['error'] = type(error).__name__ + ':' + str(error)
            failures.append(entry['name'])
        log.append(entry)
    tracked = {actor.process.pid for actor in actors}
    # `extras` holds recorded grandchild identities: kill only a matching instance.
    for pid, recorded in extras:
        kill_verified(pid, recorded)
    if not wait_gone([pid for pid, _ in extras], timeout=10, tracked=tracked):
        failures.append('owned-grandchildren')
    if not wait_gone(list(tracked), timeout=10, tracked=tracked):
        failures.append('owned-pids')
    return failures


def cleanup(actors, extras, box, report):
    """Bound cleanup: every owned process first, then only this run's own directory."""
    watched = {signal.SIGTERM, signal.SIGINT, signal.SIGALRM}
    mask = signal.pthread_sigmask(signal.SIG_BLOCK, watched)
    previous = {number: signal.getsignal(number) for number in watched}

    def record(number, frame):
        report['cleanup_signal_count'] = report.get('cleanup_signal_count', 0) + 1

    for number in watched:
        signal.signal(number, record)
    signal.alarm(0)
    signal.pthread_sigmask(signal.SIG_SETMASK, mask)
    try:
        failures = stop_owned(actors, extras, report['cleanup'])
        report['actor_output'] = []
        for actor in actors:
            row = {'name': actor.name, 'pid': actor.process.pid,
                   'stdout': list(getattr(actor, 'output', []))}
            stream = getattr(actor, 'stderr', None)
            if stream is not None:
                try:
                    raw = Path(stream.name).read_bytes()
                    row['stderr_base64'] = base64.b64encode(raw).decode('ascii')
                    row['stderr_sha256'] = hashlib.sha256(raw).hexdigest()
                except OSError as error:
                    row['read_error'] = type(error).__name__ + ':' + str(error)
                    failures.append('log:' + actor.name)
            report['actor_output'].append(row)
        report['owned_pids_absent'] = (not any(alive(row['pid'])
                                               for row in report['cleanup'])
                                       and not any(alive(pid) for pid, _ in extras))
        removed = True
        if box is not None and box.exists():
            if not report['owned_pids_absent']:
                failures.append('box:processes-still-live')
                removed = False
            elif not is_owned_box(box, report.get('box_identity')):
                # Never delete an object this run cannot prove it created.
                failures.append('box:unexpected-path')
                removed = False
            else:
                try:
                    shutil.rmtree(box)
                except OSError as error:
                    failures.append('box:' + str(error))
                removed = not box.exists()
        report['box_removed'] = box is None or removed
        if failures or not report['box_removed'] or not report['owned_pids_absent']:
            report['status'] = 'FAIL_CLEANUP'
            report['cleanup_errors'] = failures
    finally:
        signal.pthread_sigmask(signal.SIG_BLOCK, watched)
        for number, handler in previous.items():
            signal.signal(number, handler)
        signal.pthread_sigmask(signal.SIG_SETMASK, mask)


def coordinator(binary, expected_sha256, outer_fd):
    started = time.monotonic()
    report = {
        'scope': 'owned root mount/pid/net namespaces; not host or native acceptance',
        'status': 'FAIL',
        'complete': True,
        'policy': 'file',
        'native_permit_used': True,
        'service_vip_covered': False,
        'host_acceptance': False,
        'deadline_seconds': DEADLINE,
        'binary_sha256': expected_sha256.lower(),
        'script_sha256': file_sha256(Path(__file__)),
        'cases': {},
        'gaps': [
            'Service IPv4 VIP 198.18.0.0/16 is not RFC1918 and stays outside this policy',
            'Native permit, public network and the real host network are not exercised',
            'Real host acceptance still needs the owner-approved host address',
        ],
        'cleanup': [],
    }
    actors = []
    extras = []
    box = None

    def interrupted(number, frame):
        raise KeyboardInterrupt('bounded host check signal ' + str(number))

    for number in (signal.SIGTERM, signal.SIGINT, signal.SIGALRM):
        signal.signal(number, interrupted)
    signal.alarm(DEADLINE)
    try:
        guard_initial_root(Path('/proc/self/uid_map').read_text(),
                          Path('/proc/self/gid_map').read_text(), os.geteuid())
        # `unshare --pid --fork` makes this coordinator the namespace init, which is the
        # only process that can reap reparented protocol children deterministically.
        require(os.getpid() == 1, 'COORDINATOR_NOT_PID1')
        own_inode = os.stat('/proc/self/ns/net').st_ino
        require(os.readlink(f'/proc/self/fd/{outer_fd}').startswith('net:['),
                'OUTER_NETNS_DESCRIPTOR')
        outer_inode = os.fstat(outer_fd).st_ino
        guard_distinct_netns(own_inode, outer_inode)
        os.close(outer_fd)
        report['cases']['namespace_inode_distinct'] = {'coordinator': own_inode,
                                                      'outer': outer_inode}
        checked(root_mount_command())
        report['cases']['root_mount_private'] = root_mount_command()
        box = create_box()
        report['box_identity'] = box_identity(box)
        print(json.dumps({'event': 'owned_host_box', 'path': str(box),
                          'identity': report['box_identity']}), flush=True)
        # Every child inherits a working directory that uid 1000 can also write.
        work = box / 'run'
        owned_directory(work, 0o700, UID, GID)
        os.chdir(work)
        report['cases']['working_directory'] = {'path': str(work), 'uid': UID,
                                                'mode': '0700'}
        logs = box / 'logs'
        owned_directory(logs, 0o700, 0, 0)
        product, digest = copy_product(box, binary, expected_sha256)
        report['cases']['binary_copy'] = {'path': str(product), 'sha256': digest,
                                          'uid': 0, 'mode': '0755'}
        report['cases']['layout'] = {
            'box': str(box),
            'tun_names': list(TUN_NAMES),
            'negative_tun': NEGATIVE_TUN,
            'veth': [VETH_A, VETH_B],
            'underlay': [UNDERLAY_A, UNDERLAY_B],
            'ports': {'udp': UDP_PORT, 'tcp': TCP_PORT},
            'tcp_bytes': TCP_BYTES,
        }
        base = vip_module()

        fixture = work / 'fixture'
        # The fixture is created by a permanently demoted process, never by root.
        checked(demoted(str(product), 'tools', 'fixture', str(fixture), '2'), cwd=work)
        public = json.loads((fixture / 'public.json').read_text())
        members = public['members']
        require(len(members) == 2, 'FIXTURE_MEMBER_COUNT')
        report['cases']['fixture_generated_unprivileged'] = {'directory_uid': UID,
                                                            'members': len(members)}
        derived = [derive_addresses(member['node']) for member in members]
        report['cases']['node_address_derivation'] = {
            'fixture': [[member['ipv4'], member['ipv6']] for member in members],
            'derived': [list(row) for row in derived],
            'fixture_derived_agree': all(
                derived[index] == (member['ipv4'], member['ipv6'])
                for index, member in enumerate(members)),
        }

        require(report['cases']['node_address_derivation']['fixture_derived_agree'],
                'FIXTURE_NODE_ADDRESS_DERIVATION_MISMATCH')
        member_root = box / 'member'
        owned_directory(member_root, 0o711, 0, 0)
        configs = []
        hosts = []
        for index, member in enumerate(members):
            directory = member_root / f'm{index}'
            owned_directory(directory, 0o700, UID, GID)
            config = {
                'identity_file': member['identity_file'],
                'ticket_file': member['ticket_file'],
                'roots': public['roots'],
                'state_dir': str(directory),
                'bind': [f'10.203.0.{index + 1}:{UDP_PORT}'],
                'bootstraps': [{
                    'ticket_file': members[1 - index]['ticket_file'],
                    'endpoints': [f'10.203.0.{2 - index}:{UDP_PORT}'],
                }],
                'initialize': True,
                'control_socket': str(directory / 'control.sock'),
            }
            require(member_config_ok(config), 'SCRIPT_POLICY_REJECTS_VALID_MEMBER_CONFIG')
            path = member_root / f'config-{index}.toml'
            write_toml(path, config, 0o600, UID, GID)
            configs.append({'path': path, 'value': config, 'member': member})
            host = {
                'member_config': str(path),
                'runtime_uid': UID,
                'runtime_gid': GID,
                'tun_name': TUN_NAMES[index],
                'allowed_prefixes': list(POLICY_PREFIXES),
            }
            require(host_policy_ok(host), 'SCRIPT_POLICY_REJECTS_VALID_HOST_CONFIG')
            host_path = box / f'host-{index}.toml'
            write_toml(host_path, host, 0o600, 0, 0)
            hosts.append({'path': host_path, 'value': host})
        report['cases']['ownership'] = {
            'host_config': 'root 0600 under /run/bee-host-check-*',
            'member_config': f'{UID}:{GID} 0600',
            'member_state_dir': f'{UID}:{GID} 0700',
            'fixture_public_only': str(fixture / 'public.json'),
        }

        def keeper(name):
            actor = spawn(actors, base, [program('unshare'), '--net', '--',
                                        sys.executable, '-B',
                                        str(Path(__file__).resolve()), '--hold'],
                          logs, name)
            info = actor.wait()
            require(info['inode'] != own_inode, 'OWNED_NETWORK_NAMESPACE_REQUIRED')
            return info

        keepers = [keeper(f'keeper-{index}') for index in range(4)]
        require(len({info['inode'] for info in keepers} | {own_inode}) == 5,
                'OWNED_NAMESPACES_NOT_DISTINCT')
        plan = underlay_plan(keepers[0]['pid'], keepers[1]['pid'])
        for command in plan:
            checked(command)
        report['cases']['underlay_plan'] = plan
        for index in range(2):
            objects = netns_objects(keepers[index]['pid'])
            require(objects['defaults'] == [], 'UNDERLAY_DEFAULT_ROUTE')
            require(not any(address.startswith(('172.29.', 'fd42:6:'))
                            for address in objects['addresses']),
                    'BUSINESS_ADDRESS_PRESENT_BEFORE_START')
        report['cases']['underlay_isolated'] = {
            'namespace_inodes': [info['inode'] for info in keepers],
            'coordinator_inode': own_inode,
            'objects': [netns_objects(keepers[index]['pid']) for index in range(2)],
        }
        negative_ns = keepers[2]['pid']
        existing_ns = keepers[3]['pid']
        for pid in (negative_ns, existing_ns):
            checked(ns(pid, program('ip'), 'link', 'set', 'lo', 'up'))

        def negative_member(name, forbidden=None):
            directory = member_root / ('neg-' + name)
            owned_directory(directory, 0o700, UID, GID)
            # Pointer-based underlay addresses do not exist in the negative namespaces, so the
            # config binds loopback there. The intended rejection must not be a bind failure.
            config = dict(configs[0]['value'], state_dir=str(directory),
                          bind=[f'127.0.0.1:{UDP_PORT}'],
                          control_socket=str(directory / (name + '.sock')), bootstraps=[])
            if forbidden:
                config.update(forbidden)
            path = directory / 'member.toml'
            write_toml(path, config, 0o600, UID, GID)
            return {'path': path, 'value': config, 'directory': directory}

        def negative_host(name, member_path, tun_name):
            path = box / f'host-neg-{name}.toml'
            value = dict(hosts[0]['value'], member_config=str(member_path),
                         tun_name=tun_name)
            write_toml(path, value, 0o600, 0, 0)
            return {'path': path, 'value': value}

        # Rejected HOST_CONFIG policies: the product must fail before any TUN exists.
        rejections = []
        for name, patch, expected in [
            ('non_private_prefix', {'allowed_prefixes': ['198.18.0.0/16']}, 'HOST_PREFIX_SCOPE'),
            ('overlapping_prefixes', {'allowed_prefixes': ['172.29.0.0/16',
                                                         '172.29.1.0/24']}, 'HOST_PREFIX_OVERLAP'),
            ('root_runtime_uid', {'runtime_uid': 0}, 'HOST_RUNTIME_UID'),
            ('relative_member_config', {'member_config': 'config-0.toml'}, 'HOST_MEMBER_CONFIG_PATH'),
            ('unknown_field', {'business_pid': 1}, 'HOST_CONFIG_JSON'),
            ('long_tun_name', {'tun_name': 'bh' + 'x' * 14}, 'HOST_TUN_NAME'),
        ]:
            value = dict(hosts[0]['value'], **patch)
            require(not host_policy_ok(value), 'SCRIPT_POLICY_DID_NOT_CLASSIFY:' + name)
            path = box / f'host-reject-{name}.toml'
            write_toml(path, value, 0o600, 0, 0)
            result = expect_failure(ns(negative_ns, str(product), 'member', 'run', '--mode', 'host',
                                       str(path)))
            require(result['exit'] != 0, 'INVALID_HOST_CONFIG_ACCEPTED:' + name)
            require(expected in result['detail'], 'WRONG_HOST_CONFIG_REJECTION:' + name)
            rejections.append({'case': name, 'exit': result['exit'],
                               'detail': result['detail']})
        wide = box / 'host-wide.toml'
        write_toml(wide, dict(hosts[0]['value'], tun_name='bhwide'), 0o600, 0, 0)
        os.chmod(wide, 0o644)
        result = expect_failure(ns(negative_ns, str(product), 'member', 'run', '--mode', 'host', str(wide)))
        require(result['exit'] != 0, 'WIDE_HOST_CONFIG_ACCEPTED')
        require('HOST_CONFIG_MODE' in result['detail'], 'WRONG_HOST_CONFIG_MODE_REJECTION')
        rejections.append({'case': 'wide_host_config', 'exit': result['exit']})
        report['cases']['host_config_rejections'] = rejections
        report['cases']['rejection_details_verified'] = True
        rejected_view = netns_objects(negative_ns)
        require(not {'bhwide', NEGATIVE_TUN, TUN_NAMES[0]} & set(rejected_view['links']),
                'TUN_CREATED_BEFORE_POLICY')

        # An existing ordinary interface with the requested name must stay untouched.
        plain_member = negative_member('plain')
        plain = negative_host('plain', plain_member['path'], NEGATIVE_TUN)
        checked(ns(negative_ns, program('ip'), 'link', 'add', NEGATIVE_TUN, 'type',
                   'veth', 'peer', 'name', 'bhneg1'))
        before = interface_state(negative_ns, NEGATIVE_TUN)
        result = expect_failure(ns(negative_ns, str(product), 'member', 'run', '--mode', 'host',
                                   str(plain['path'])))
        require(result['exit'] != 0, 'EXISTING_INTERFACE_ACCEPTED')
        after = interface_state(negative_ns, NEGATIVE_TUN)
        require(before is not None and after == before, 'EXISTING_INTERFACE_MODIFIED')
        require(not Path(plain_member['value']['control_socket']).exists(),
                'FAILED_START_SOCKET_LEAK')
        report['cases']['existing_interface_rejection'] = {
            'ifindex': after['ifindex'], 'link_type': after['link_type'],
            'exit': result['exit'], 'detail': result['detail']}

        # An existing TUN with the requested name must also stay untouched.
        tun_member = negative_member('tun')
        tuned = negative_host('tun', tun_member['path'], NEGATIVE_TUN)
        holder = spawn(actors, base, ns(existing_ns, sys.executable, '-B', '-c',
                                        TUN_HOLDER, NEGATIVE_TUN), logs, 'tun-holder')
        holder.wait('tun_ready')
        before = interface_state(existing_ns, NEGATIVE_TUN)
        require(before is not None, 'TUN_HOLDER_NOT_VISIBLE')
        result = expect_failure(ns(existing_ns, str(product), 'member', 'run', '--mode', 'host',
                                   str(tuned['path'])))
        require(result['exit'] != 0, 'EXISTING_TUN_ACCEPTED')
        after = interface_state(existing_ns, NEGATIVE_TUN)
        require(before == after, 'EXISTING_TUN_MODIFIED')
        report['cases']['existing_tun_rejection'] = {
            'ifindex': after['ifindex'], 'link_type': after['link_type'],
            'exit': result['exit'], 'detail': result['detail']}

        # A forbidden member field must be refused before any TUN is created.
        forbidden_member = negative_member('forbidden', {'business_pid': os.getpid()})
        require(not member_config_ok(forbidden_member['value']),
                'SCRIPT_POLICY_DID_NOT_CLASSIFY:forbidden_field')
        forbidden = negative_host('forbidden', forbidden_member['path'], FORBIDDEN_TUN)
        before = netns_objects(negative_ns)
        require(FORBIDDEN_TUN not in before['links'], 'FORBIDDEN_TUN_ALREADY_EXISTS')
        result = expect_failure(ns(negative_ns, str(product), 'member', 'run', '--mode', 'host',
                                  str(forbidden['path'])))
        after = netns_objects(negative_ns)
        report['cases']['member_field_rejection'] = {'exit': result['exit'],
                                                     'detail': result['detail'],
                                                     'before': before, 'after': after}
        require(result['exit'] != 0, 'FORBIDDEN_MEMBER_FIELD_ACCEPTED')
        require('HOST_MEMBER_CONFIG_FORBIDDEN_FIELD' in result['detail'],
                'WRONG_MEMBER_FIELD_REJECTION')
        require(FORBIDDEN_TUN not in after['links'] and after == before,
                'NETWORK_CHANGED_BEFORE_MEMBER_FIELD_REJECTION')
        require(not list(forbidden_member['directory'].glob('*.sock')),
                'FAILED_START_SOCKET_LEAK')
        report['cases']['member_field_rejection']['tun_created'] = False

        def start_member(index, initialize):
            config = dict(configs[index]['value'], initialize=initialize)
            write_toml(configs[index]['path'], config, 0o600, UID, GID, exclusive=False)
            actor = spawn(actors, base, ns(keepers[index]['pid'], str(product),
                                          'member', 'run', '--mode', 'host', str(hosts[index]['path'])),
                          logs, f'member-host-{index}')
            ready = actor.wait('ready', timeout=20)
            require(os.stat(f'/proc/{actor.process.pid}/ns/net').st_ino
                    == keepers[index]['inode'], 'MEMBER_HOST_OUTSIDE_OWNED_NAMESPACE')
            return actor, ready

        workers = []
        readies = []
        for index in range(2):
            actor, ready = start_member(index, True)
            workers.append(actor)
            readies.append(ready)
            member = configs[index]['member']
            require(ready.get('tun') == TUN_NAMES[index], 'READY_TUN_NAME')
            require(ready.get('business_pid') is None and ready.get('business_inode') is None,
                    'READY_BUSINESS_NAMESPACE_FIELD')
            require(configs[index]['value']['bind'][0] in (ready.get('bind') or []),
                    'READY_BIND_MISMATCH')
            require((ready.get('node_ipv4'), ready.get('node_ipv6'))
                    == (member['ipv4'], member['ipv6']), 'READY_NODE_ADDRESS_MISMATCH')
        report['cases']['ready'] = [
            {'tun': ready.get('tun'), 'node_ipv4': ready.get('node_ipv4'),
             'node_ipv6': ready.get('node_ipv6'), 'business_pid': ready.get('business_pid'),
             'bind': ready.get('bind')} for ready in readies]

        views = []
        for index in range(2):
            peer = configs[1 - index]['member']
            base.wait_until(
                lambda index=index, peer=peer: complete_view(
                    interface_state(keepers[index]['pid'], TUN_NAMES[index]),
                    configs[index]['member']['ipv4'], configs[index]['member']['ipv6'],
                    peer['ipv4'], peer['ipv6']),
                'product materialized TUN addresses and host routes', timeout=25)
            views.append(interface_state(keepers[index]['pid'], TUN_NAMES[index]))
        report['cases']['product_materialized'] = views

        children = []
        for index in range(2):
            parent = workers[index].process.pid
            guard_parent_root(parent)
            guard_parent_open_files(parent, fixture)
            found = base.wait_until(lambda parent=parent: (protocol_children(parent) or None),
                                    'protocol child', timeout=20)
            require(len(found) == 1, 'PROTOCOL_CHILD_COUNT')
            require(os.stat(f'/proc/{found[0]}/ns/net').st_ino == keepers[index]['inode'],
                    'CHILD_OUTSIDE_OWNED_NAMESPACE')
            children.append(found[0])
            extras.append((found[0], starttime(found[0])))
            guard_demoted_process(found[0], UID, GID)
        report['cases']['demoted_protocol_children'] = [
            guard_demoted_process(child, UID, GID) for child in children]
        report['cases']['parent_root_child_demoted'] = True
        report['cases']['parent_open_files_exclude_protocol_files'] = str(fixture)

        def as_member(index, *argv):
            return ns(keepers[index]['pid'], *demoted(*argv))

        def control(index, command):
            return json.loads(checked(
                as_member(index, str(product), 'tools', 'control',
                          configs[index]['value']['control_socket'], json.dumps(command))))

        def reachable():
            row = control(0, {'op': 'status'})
            return any(item['active_paths'] for item in row['diagnostics']['reachable'])

        base.wait_until(reachable, 'authenticated member path', timeout=30)
        report['cases']['authenticated_hop_path'] = True

        # Match the established daemon fixture: TCP creates Mesh demand before one-shot UDP.
        script = str(Path(__file__).resolve().with_name('netns-tcp-lab.py'))

        def tcp(family):
            destination = configs[1]['member'][family]
            backend = spawn(actors, base, as_member(1, sys.executable, '-B', '-c',
                                                    BACKEND_DRIVER, script, destination,
                                                    str(TCP_PORT), 'backend-1'),
                            logs, 'tcp-' + family)
            backend.wait('backend_ready')
            rows = json.loads(checked(as_member(
                0, sys.executable, '-B', '-c', CLIENT_DRIVER, script, destination,
                str(TCP_PORT), '1', str(TCP_BYTES))))
            expected = hashlib.sha256(bytes(TCP_BYTES)).hexdigest()
            require(len(rows) == 1 and rows[0]['bytes'] == TCP_BYTES
                    and rows[0]['sha256'] == expected, 'TCP_PAYLOAD_MISMATCH')
            backend.process.terminate()
            backend.process.wait(timeout=10)
            return {'bytes': rows[0]['bytes'], 'sha256': rows[0]['sha256'],
                    'backend': rows[0]['backend']}

        report['cases']['tcp_64kib_digest'] = {family: tcp(family)
                                               for family in ('ipv4', 'ipv6')}

        def udp(family):
            destination = configs[1]['member'][family]
            server = spawn(actors, base, as_member(1, sys.executable, '-B', '-c',
                                                  UDP_SERVER, destination),
                           logs, 'udp-' + family)
            port = server.wait('udp_ready')['port']
            result = json.loads(checked(as_member(
                0, sys.executable, '-B', '-c', UDP_CLIENT, destination, str(port))))
            require(result == {'bytes': 1024, 'exact': True}, 'UDP_ECHO_INCOMPLETE')
            require(server.wait('udp_echoed')['bytes'] == 1024, 'UDP_SERVER_INCOMPLETE')
            require(server.process.wait(timeout=10) == 0, 'UDP_SERVER_FAILED')
            return result

        def ping(family):
            destination = configs[1]['member'][family]
            argv = as_member(0, program('ping'), '-6' if family == 'ipv6' else '-4',
                             '-n', '-c', '2', '-W', '3', destination)
            try:
                completed = subprocess.run(argv, stdin=subprocess.DEVNULL,
                                           capture_output=True, text=True, timeout=30)
            except subprocess.TimeoutExpired:
                return {'status': 'blocked', 'reason': 'TIMEOUT', 'destination': destination}
            if completed.returncode != 0:
                # An environment that forbids unprivileged ICMP is recorded, never tuned:
                # no sysctl, capability or ping_group_range change is made here.
                return {'status': 'blocked', 'exit': completed.returncode,
                        'reason': (completed.stderr or '').strip()[-256:],
                        'destination': destination}
            return {'status': 'passed', 'exit': 0, 'count': 2,
                    'destination': destination}

        for family in ('ipv4', 'ipv6'):
            report['cases']['udp_roundtrip_' + family] = udp(family)
            report['cases']['ping_' + family] = ping(family)
        blocked_ping = [family for family in ('ipv4', 'ipv6')
                        if report['cases']['ping_' + family]['status'] != 'passed']
        if blocked_ping:
            report['complete'] = False
            report['gaps'].append('ICMP echo blocked by the environment for '
                                  + ','.join(blocked_ping)
                                  + '; sysctl was not changed to make it pass')
        require(DEADLINE - (time.monotonic() - started) > LATE_PHASE_MARGIN,
                'DEADLINE_BEFORE_LATE_PHASE')

        def guard_reclaimed(index):
            business = [configs[index]['member']['ipv4'],
                        configs[index]['member']['ipv6']]
            peer = configs[1 - index]['member']
            require(reclaimed(keepers[index]['pid'], TUN_NAMES[index], business,
                              [peer['ipv4'], peer['ipv6']]),
                    'OBJECTS_NOT_RECLAIMED:' + TUN_NAMES[index])

        require(control(0, {'op': 'status'})['event'] == 'status', 'STATUS_COMMAND')
        require(control(0, {'op': 'stop'})['event'] == 'stopped', 'STOP_COMMAND')
        require(workers[0].process.wait(timeout=20) == 0, 'STOP_EXIT')
        require(not Path(configs[0]['value']['control_socket']).exists(),
                'CONTROL_SOCKET_NOT_REMOVED')
        guard_reclaimed(0)
        report['cases']['control_stop_cleanup'] = {'exit': 0, 'socket_removed': True,
                                                   'tun_address_route_reclaimed': True}

        for name, number in (('sigterm', signal.SIGTERM), ('sigint', signal.SIGINT)):
            actor, _ = start_member(0, False)
            base.wait_until(lambda: interface_state(keepers[0]['pid'], TUN_NAMES[0]),
                            'tun before ' + name, timeout=25)
            actor.process.send_signal(number)
            require(actor.process.wait(timeout=20) == 0, 'SIGNAL_EXIT:' + name)
            require(not Path(configs[0]['value']['control_socket']).exists(),
                    'SIGNAL_CONTROL_SOCKET_NOT_REMOVED')
            guard_reclaimed(0)
            report['cases'][name + '_cleanup'] = {'exit': 0, 'immediate': True}

        require(control(1, {'op': 'stop'})['event'] == 'stopped', 'SECOND_STOP_COMMAND')
        require(workers[1].process.wait(timeout=20) == 0, 'SECOND_STOP_EXIT')
        require(not Path(configs[1]['value']['control_socket']).exists(),
                'SECOND_CONTROL_SOCKET_NOT_REMOVED')
        guard_reclaimed(1)
        report['cases']['second_member_cleanup'] = True

        if DEADLINE - (time.monotonic() - started) > LATE_PHASE_MARGIN:
            actor, _ = start_member(0, False)
            base.wait_until(lambda: interface_state(keepers[0]['pid'], TUN_NAMES[0]),
                            'tun before kill', timeout=25)
            parent = actor.process.pid
            watched = base.wait_until(lambda: (protocol_children(parent) or None),
                                      'child before kill', timeout=20)
            recorded = [(child, starttime(child)) for child in watched]
            extras.extend(recorded)
            actor.process.kill()
            require(actor.process.wait(timeout=20) == -signal.SIGKILL, 'PARENT_KILL_EXIT')
            require(wait_gone(watched, timeout=15), 'CHILD_SURVIVED_PARENT_SIGKILL')
            base.wait_until(
                lambda: TUN_NAMES[0] not in netns_objects(keepers[0]['pid'])['links'],
                'tun removed after parent sigkill', timeout=20)
            socket_path = Path(configs[0]['value']['control_socket'])
            info = os.lstat(socket_path)
            require(info.st_uid == UID, 'STALE_SOCKET_OWNER')
            require(not alive(parent) and not alive(watched[0]),
                    'STALE_SOCKET_PROCESS_ALIVE')
            # The stale entry is retained as the abnormal result; this run removes it only
            # together with its own directory, after recording identity above.
            report['cases']['sigkill_recovery'] = {
                'parent_exit': -signal.SIGKILL, 'child_gone': True, 'tun_removed': True,
                'stale_socket': {'uid': info.st_uid, 'inode': info.st_ino,
                                 'device': info.st_dev, 'retained': True}}
        else:
            report['complete'] = False
            report['cases']['sigkill_recovery'] = {'skipped': 'DEADLINE_MARGIN'}
            report['gaps'].append('SIGKILL parent/child recovery skipped near the deadline')

        if not report['complete']:
            report['status'] = 'PARTIAL_OWNED_HOST_PERMISSION_SPLIT'
        else:
            report['status'] = 'PASS_OWNED_HOST_PERMISSION_SPLIT_NOT_HOST_ACCEPTANCE'
    except KeyboardInterrupt as error:
        report['status'] = 'FAIL_INTERRUPTED'
        report['reason'] = str(error)
    except (OSError, RuntimeError, ValueError, KeyError, IndexError, TypeError,
            subprocess.SubprocessError, queue.Empty) as error:
        report['reason'] = type(error).__name__ + ':' + str(error)
    finally:
        cleanup(actors, extras, box, report)
    print(json.dumps(report), flush=True)
    return 0 if str(report['status']).startswith('PASS_') else 1


def self_test():
    import contextlib
    import io
    from unittest.mock import patch

    # 1. Without --run nothing is spawned, executed, opened or created.
    def forbidden(*args, **kwargs):
        raise AssertionError('side effect without --run')

    with patch.object(subprocess, 'Popen', side_effect=forbidden), \
            patch.object(subprocess, 'run', side_effect=forbidden), \
            patch.object(os, 'open', side_effect=forbidden), \
            patch.object(os, 'mkdir', side_effect=forbidden):
        for argv in ([], ['--binary', '/nonexistent'], ['--run'],
                     ['--run', '--binary', '/nonexistent'],
                     ['--run', '--binary-sha256', '0' * 64],
                     ['--self-test=false'], ['--hold-and-run']):
            noise = io.StringIO()
            try:
                with contextlib.redirect_stderr(noise):
                    main(argv)
            except SystemExit as exit:
                assert exit.code == 2, (argv, exit.code)
            else:
                raise AssertionError('missing arguments were accepted: ' + str(argv))
        # A missing binary fails before the hash check and before any execution.
        noise = io.StringIO()
        with contextlib.redirect_stderr(noise):
            assert main(['--run', '--binary', '/nonexistent-bee-mesh-lab',
                         '--binary-sha256', '0' * 64]) == 1

    # 2. Mutations are allowed only after the uid map and namespace inode checks.
    guard_distinct_netns(11, 12)
    for pair in ((11, 11), (None, 12), (11, None), ('11', 12)):
        try:
            guard_distinct_netns(*pair)
        except RuntimeError as error:
            assert str(error) in ('OWNED_NETWORK_NAMESPACE_REQUIRED', 'NETNS_INODE'), pair
        else:
            raise AssertionError('indistinguishable namespace accepted')
    source = ast.parse(Path(__file__).read_text())
    body = next(item for item in source.body
                if isinstance(item, ast.FunctionDef) and item.name == 'coordinator')
    calls = [item for item in ast.walk(body) if isinstance(item, ast.Call)]

    def first_line(name):
        found = [item.lineno for item in calls
                 if isinstance(item.func, ast.Name) and item.func.id == name]
        return min(found) if found else None

    lines = [first_line(name) for name in
             ('guard_initial_root', 'checked', 'create_box',
              'underlay_plan', 'copy_product', 'expect_failure', 'interface_state')]
    assert all(line is not None for line in lines), lines
    assert lines[0] < min(lines[1:]), lines
    assert first_line('tcp') < first_line('udp'), 'DATA_PATH_MUST_PRECEDE_SINGLE_UDP'
    fixture_call = next(item for item in calls
                        if isinstance(item.func, ast.Name) and item.func.id == 'checked'
                        and item.args and isinstance(item.args[0], ast.Call)
                        and any(isinstance(value, ast.Constant) and value.value == 'fixture'
                                for value in ast.walk(item.args[0])))
    assert any(keyword.arg == 'cwd' and isinstance(keyword.value, ast.Name)
               and keyword.value.id == 'work' for keyword in fixture_call.keywords)
    assert not any(isinstance(item.func, ast.Name) and item.func.id == 'owned_directory'
                   and item.args and isinstance(item.args[0], ast.Name)
                   and item.args[0].id == 'fixture' for item in calls)
    # The namespace equality guard runs before the coordinator's first mutation.
    guarded = [item for item in calls
               if isinstance(item.func, ast.Name) and item.func.id == 'require']
    netns_guard = min(item.lineno for item in guarded
                      if 'COORDINATOR_NOT_PID1' in ast.unparse(item))
    distinct = min(item.lineno for item in calls
                   if isinstance(item.func, ast.Name)
                   and item.func.id == 'guard_distinct_netns')
    assert netns_guard < distinct < lines[1], (netns_guard, distinct, lines)
    outer_body = next(item for item in source.body
                      if isinstance(item, ast.FunctionDef) and item.name == 'outer')
    outer_calls = [item for item in ast.walk(outer_body) if isinstance(item, ast.Call)]
    guard_line = min(item.lineno for item in outer_calls if 'guard_initial_root'
                     in ast.unparse(item))
    hash_line = min(item.lineno for item in outer_calls if 'file_sha256'
                    in ast.unparse(item))
    spawn_line = min(item.lineno for item in outer_calls if 'subprocess.Popen'
                     in ast.unparse(item))
    assert guard_line < hash_line < spawn_line, (guard_line, hash_line, spawn_line)

    # 3. Only the initial user namespace root may run.
    guard_initial_root('0 0 4294967295\n', '0 0 4294967295\n', 0)
    for uid_map, gid_map, euid in (
            ('0 1000 1\n', '0 0 4294967295\n', 0),
            ('0 0 4294967295\n', '0 1000 1\n', 0),
            ('0 0 4294967295\n', '0 0 4294967295\n', 1000),
            ('0 0 4294967295\n0 1000 1\n', '0 0 4294967295\n', 0),
            ('0 0 1\n', '0 0 4294967295\n', 0)):
        try:
            guard_initial_root(uid_map, gid_map, euid)
        except RuntimeError as error:
            assert str(error) in ('ROOT_REQUIRED',
                                 'INITIAL_USER_NAMESPACE_REQUIRED'), error
        else:
            raise AssertionError('non-initial root accepted')

    # 4. A wrong binary hash is refused; a correct copy is not group/other writable.
    with tempfile.TemporaryDirectory(prefix='bee-host-self-') as directory:
        box = Path(directory) / 'box'
        box.mkdir(mode=0o711)
        payload = Path(directory) / 'payload'
        payload.write_bytes(b'contract-binary')
        good = hashlib.sha256(b'contract-binary').hexdigest()
        copied, digest = copy_product(box, payload, good, owner=os.geteuid())
        assert digest == good and copied.read_bytes() == b'contract-binary'
        info = os.lstat(copied)
        assert info.st_mode & 0o022 == 0 and info.st_mode & 0o500 == 0o500, oct(info.st_mode)
        for index, wrong in enumerate(('0' * 64, good[:-1], '', 'g' * 64)):
            other = Path(directory) / f'other-{index}'
            other.mkdir(mode=0o711)
            try:
                copy_product(other, payload, wrong, owner=os.geteuid())
            except RuntimeError as error:
                assert str(error) == 'BINARY_SHA256_MISMATCH', wrong
            else:
                raise AssertionError('wrong hash accepted')
            assert (other / 'mesh-lab').exists(), 'the hash check must inspect the copy'
        upper = Path(directory) / 'upper'
        upper.mkdir(mode=0o711)
        assert copy_product(upper, payload, good.upper(), owner=os.geteuid())[1] == good

    # 5. Only the underlay plan adds addresses or routes and holds no business address.
    with patch.object(sys.modules[__name__], 'program',
                      lambda name: '/usr/bin/' + name):
        plan = underlay_plan(101, 202)
        assert plan[0] == ['/usr/bin/ip', 'link', 'add', 'bvh0', 'type', 'veth',
                           'peer', 'name', 'bvh1']
        assert plan[1] == ['/usr/bin/ip', 'link', 'set', 'bvh0', 'netns', '101']
        assert plan[2] == ['/usr/bin/ip', 'link', 'set', 'bvh1', 'netns', '202']
        assert ['/usr/bin/nsenter', '--net=/proc/101/ns/net', '--', '/usr/bin/ip',
                'address', 'add', '10.203.0.1/30', 'dev', 'bvh0'] in plan
        assert ['/usr/bin/nsenter', '--net=/proc/202/ns/net', '--', '/usr/bin/ip',
                'address', 'add', '10.203.0.2/30', 'dev', 'bvh1'] in plan
        flattened = ' '.join(' '.join(command) for command in plan)
        for unexpected in ('172.29', 'fd42', '198.18', 'default', 'sysctl',
                           'iptables', 'nft', 'tun', 'persist'):
            assert unexpected not in flattened, unexpected
        assert sum(1 for command in plan
                   if 'address' in command and 'add' in command) == 2
        # Demotion is explicit and clears the supplementary groups.
        assert demoted('x', 'y') == ['/usr/bin/setpriv', '--reuid', '1000',
                                     '--regid', '1000', '--clear-groups', '--', 'x', 'y']
        assert ns(7, 'ip') == ['/usr/bin/nsenter', '--net=/proc/7/ns/net', '--', 'ip']
        assert root_mount_command() == ['/usr/bin/mount', '--make-rprivate', '/']
    try:
        program('nosuchprogram', exists=lambda path: False)
    except RuntimeError as error:
        assert str(error) == 'PROGRAM_NOT_FOUND:nosuchprogram'
    else:
        raise AssertionError('missing program accepted')

    # 6. Address derivation follows the ordinary member scheme, not a fixture echo.
    assert derive_addresses('11' * 32) == ('172.29.17.17',
                                          'fd42:6::1111:1111:1111:1111')
    for invalid in ('11', '1' * 63, None, 'zz' * 32):
        try:
            derive_addresses(invalid)
        except (RuntimeError, ValueError) as error:
            assert type(error).__name__ in ('RuntimeError', 'ValueError'), error
        else:
            raise AssertionError('invalid node id accepted')

    # 7. Policies this round rejects are classified before the product is invoked.
    valid = {'allowed_prefixes': list(POLICY_PREFIXES), 'runtime_uid': 1000,
             'runtime_gid': 1000, 'tun_name': 'bh0tun',
             'member_config': '/run/bee/config.toml'}
    assert host_policy_ok(valid)
    assert FORBIDDEN_TUN != NEGATIVE_TUN and FORBIDDEN_TUN not in TUN_NAMES
    for patch_value in ({'allowed_prefixes': ['198.18.0.0/16']},
                        {'allowed_prefixes': ['10.0.0.0/8']},
                        {'allowed_prefixes': []},
                        {'allowed_prefixes': ['172.29.0.0/16', '172.29.1.0/16']},
                        {'allowed_prefixes': ['172.29.0.1/16']},
                        {'allowed_prefixes': ['172.29.0.0/15']},
                        {'runtime_uid': 0}, {'runtime_gid': 0}, {'runtime_uid': True},
                        {'tun_name': 'bh/tun'}, {'tun_name': ''}, {'tun_name': 'x' * 16},
                        {'member_config': 'config.toml'}, {'business_pid': 1}):
        assert not host_policy_ok(dict(valid, **patch_value)), patch_value
    member = {'identity_file': '/x/id', 'ticket_file': '/x/ticket', 'roots': ['00'],
              'state_dir': '/run/s', 'bind': ['10.203.0.1:47817'],
              'bootstraps': [], 'initialize': True,
              'control_socket': '/run/s/c.sock'}
    assert member_config_ok(member)
    for field in sorted(MEMBER_FORBIDDEN):
        assert not member_config_ok(dict(member, **{field: 1})), field
    # The legacy label is accepted only in the spellings this build reads.
    for label in ('lingering', 'public', ''):
        assert not member_config_ok(dict(member, scope=label)), label
    for label in ('isolated', 'loopback', 'native'):
        assert member_config_ok(dict(member, scope=label)), label
    assert not member_config_ok(dict(member, extra_field=1))
    assert not member_config_ok(dict(member, control_socket='c.sock'))
    # The granted prefixes never cover the Service VIP range.
    vip = ipaddress.ip_network('198.18.0.0/16')
    assert all(not ipaddress.ip_network(prefix).overlaps(vip)
               for prefix in POLICY_PREFIXES)
    # The TUN holder asks the kernel for an exclusive non-PI TUN and nothing else.
    holder = ast.parse(TUN_HOLDER)
    assert not any(isinstance(node, ast.Call) and getattr(node.func, 'attr', '') == 'system'
                   for node in ast.walk(holder))

    # 8. Cleanup continues after one candidate fails, and never deletes foreign paths.
    with tempfile.TemporaryDirectory(prefix='bee-host-cleanup-self-') as directory:
        stop_box = Path(directory) / 'bee-host-check-self'
        stop_box.mkdir()

        class Fake:
            def __init__(self, name, fail, pid):
                self.name, self.fail = name, fail
                self.process = self
                self.pid = pid

            def stop(self):
                if self.fail:
                    raise RuntimeError('simulated stop failure')
                return 0

        report = {'status': 'PASS_TEST', 'cleanup': [], 'box_identity': box_identity(stop_box, owner=os.geteuid())}
        with patch.object(shutil, 'rmtree', wraps=shutil.rmtree) as remove:
            cleanup([Fake('a', False, 2 ** 22 + 1), Fake('b', True, 2 ** 22 + 2)], [],
                    stop_box, report)
            assert remove.call_count == 1, 'cleanup must continue after one failure'
        assert report['status'] == 'FAIL_CLEANUP', report
        assert report['cleanup_errors'] == ['b'], report
        assert [row['name'] for row in report['cleanup']] == ['b', 'a']
        assert report['box_removed'] and report['owned_pids_absent'], report
        unremovable = Path(directory) / 'bee-host-check-busy'
        unremovable.mkdir()
        report = {'status': 'PASS_TEST', 'cleanup': [],
                  'box_identity': box_identity(unremovable, owner=os.geteuid())}
        with patch.object(shutil, 'rmtree', side_effect=OSError('busy')):
            cleanup([Fake('c', False, 2 ** 22 + 3)], [], unremovable, report)
        assert report['status'] == 'FAIL_CLEANUP' and not report['box_removed'], report
        assert report['cleanup_errors'] == ['box:busy'], report
        assert unremovable.exists()
        # A directory whose recorded identity does not match is never removed.
        outside = Path(directory) / 'bee-host-check-replaced'
        outside.mkdir()
        report = {'status': 'PASS_TEST', 'cleanup': [],
                  'box_identity': {'device': 0, 'inode': 0, 'uid': os.geteuid()}}
        with patch.object(shutil, 'rmtree') as remove:
            cleanup([], [], outside, report)
            remove.assert_not_called()
        assert outside.exists() and report['status'] == 'FAIL_CLEANUP', report
        assert report['cleanup_errors'] == ['box:unexpected-path'], report
    # 9. The inner entry refuses a wrong binary hash before any coordinator action.
    with patch.object(sys.modules[__name__], 'file_sha256', return_value='a' * 64), \
            patch.object(sys.modules[__name__], 'coordinator',
                         side_effect=RuntimeError('reached')):
        try:
            inner(Path('/nonexistent'), 'b' * 64, 0)
        except RuntimeError as error:
            assert str(error) == 'BINARY_SHA256_MISMATCH', error
        else:
            raise AssertionError('the inner entry accepted a wrong hash')
        try:
            inner(Path('/nonexistent'), 'a' * 64, 0)
        except RuntimeError as error:
            assert str(error) == 'reached', error
        else:
            raise AssertionError('the inner entry never reached the coordinator')
    print('SELF_TEST PASS')


def inner(binary, expected_sha256, outer_fd):
    require(file_sha256(binary) == expected_sha256.lower(), 'BINARY_SHA256_MISMATCH')
    return coordinator(binary, expected_sha256, outer_fd)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--self-test', action='store_true',
                        help='Run mock assertions; no root, namespace or network action')
    parser.add_argument('--run', action='store_true',
                        help='Run the owned namespace check (root, explicit opt-in)')
    parser.add_argument('--binary', type=Path, help='bee release binary')
    parser.add_argument('--binary-sha256', help='required sha256 of that binary')
    parser.add_argument('--inner', action='store_true', help=argparse.SUPPRESS)
    parser.add_argument('--outer-netns-fd', type=int, help=argparse.SUPPRESS)
    parser.add_argument('--hold', action='store_true', help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    if args.self_test:
        self_test()
        return 0
    if args.hold:
        hold()
        return 0
    try:
        if args.inner:
            if args.binary is None or not args.binary_sha256 or args.outer_netns_fd is None:
                parser.error('inner entry requires --binary, --binary-sha256 and '
                             '--outer-netns-fd')
            return inner(args.binary.resolve(strict=True), args.binary_sha256,
                         args.outer_netns_fd)
        if not args.run or args.binary is None or not args.binary_sha256:
            parser.error('Explicit --run, --binary and --binary-sha256 are required; '
                        'no experiment was executed')
        return outer(args.binary, args.binary_sha256)
    except (OSError, RuntimeError, ValueError) as error:
        print('HOST_CHECK_FAILED: ' + type(error).__name__ + ':' + str(error),
              file=sys.stderr, flush=True)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
