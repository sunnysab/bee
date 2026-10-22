#!/usr/bin/env python3
'''Read-only three-host physical preflight for M5-00 (stdlib only).

Validates operator-supplied host inventory and, only with --probe, runs one
fixed read-only script per host over ssh. No route, firewall, service, TUN or
account change is ever performed, no network is scanned, and no private key or
home-directory configuration is read. Machine self-reports are capability
evidence only: physical_mesh_gate stays NOT_TESTED and mesh_protocol_tested
stays false until the M5 binary runs business and fault acceptance on the
three hosts.
'''
import argparse
import hashlib
import ipaddress
import json
import os
import re
import selectors
import signal
import stat
import subprocess
import tempfile
import time

ROLES = ('A', 'R', 'B')
MAX_STREAM = 16 * 1024
MAX_INVENTORY = 64 * 1024
MAX_KNOWN_HOSTS = 1024 * 1024
MAX_STDERR_TAIL = 512
HOST_DEADLINE = 10.0
# One second of the per-host budget is reserved for killing and reaping the
# owned ssh process group after the read window closes.
READ_WINDOW = HOST_DEADLINE - 1.0
REAP_BUDGET = HOST_DEADLINE - READ_WINDOW
CONNECT_TIMEOUT = 5
CAP_NET_ADMIN = 12
PRIVATE_V4 = tuple(ipaddress.ip_network(network)
                   for network in ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16'))
PRIVATE_V6 = (ipaddress.ip_network('fc00::/7'),)
PRIVATE_NETWORKS = PRIVATE_V4 + PRIVATE_V6
TOP_FIELDS = frozenset({'operator_physical_attestation', 'network_mutation_allowed', 'hosts'})
HOST_FIELDS = frozenset({'role', 'host', 'port', 'user', 'known_hosts'})
VERSION_HINTS = ('cpu_hypervisor', 'dmi_virtual', 'cgroup_container')
PROBE_FIELDS = frozenset({'uname', 'machine_id_sha256', 'dmi_uuid_sha256', 'tun_char', 'cap_eff',
                          'cpu_hypervisor', 'dmi_virtual', 'cgroup_container', 'probe_complete'})
HOST_ROW_FIELDS = ('role', 'host', 'port', 'ssh', 'uname', 'tun_char', 'cap_net_admin',
                   'identity_sha256', 'virtualization', 'reason', 'stderr_tail')
LIMITATIONS = [
    'Read-only preflight: no route, firewall, service, TUN or account is modified.',
    'Machine self-reports describe local capability only; they are not mesh protocol evidence.',
    ('physical_mesh_gate stays NOT_TESTED until the M5 binary passes business and fault acceptance '
     'on the three declared hosts.'),
]
# Fixed read-only probe. Only booleans and SHA-256 digests leave the host; raw
# machine-id and DMI UUID are hashed remotely. Requires a POSIX login shell.
REMOTE_SCRIPT = r'''
set -u
say() { printf '%s=%s\n' "$1" "$2"; }
hash_file() {
  if [ ! -r "$1" ]; then printf 'na'; return 0; fi
  if ! command -v sha256sum >/dev/null 2>&1; then printf 'na'; return 0; fi
  value=$(sha256sum "$1" 2>/dev/null) || { printf 'na'; return 0; }
  printf '%s' "${value%% *}"
}
say uname "$(uname -s 2>/dev/null)-$(uname -r 2>/dev/null)-$(uname -m 2>/dev/null)"
say machine_id_sha256 "$(hash_file /etc/machine-id)"
say dmi_uuid_sha256 "$(hash_file /sys/class/dmi/id/product_uuid)"
if [ -c /dev/net/tun ]; then say tun_char yes; else say tun_char no; fi
cap_eff=na
while read -r key value; do
  if [ "$key" = 'CapEff:' ]; then cap_eff=$value; fi
done < /proc/self/status 2>/dev/null
say cap_eff "$cap_eff"
cpu_hypervisor=na
if [ -r /proc/cpuinfo ]; then
  cpu_hypervisor=no
  while read -r line; do
    case "$line" in *hypervisor*) cpu_hypervisor=yes; break ;; esac
  done < /proc/cpuinfo
fi
say cpu_hypervisor "$cpu_hypervisor"
dmi_virtual=na
if [ -r /sys/class/dmi/id/sys_vendor ] && [ -r /sys/class/dmi/id/product_name ]; then
  dmi_virtual=no
  identity="$(cat /sys/class/dmi/id/sys_vendor 2>/dev/null) $(cat /sys/class/dmi/id/product_name 2>/dev/null)"
  # Heuristic marker list; an unknown hypervisor string can still be missed and
  # the operator attestation stays the primary evidence.
  for marker in KVM QEMU Bochs VMware VirtualBox innotek Xen Hyper-V Virtual \
                Parallels OpenStack KubeVirt oVirt RHEV Nutanix bhyve Firecracker EC2; do
    case "$identity" in *"$marker"*) dmi_virtual=yes ;; esac
  done
  unset identity
fi
say dmi_virtual "$dmi_virtual"
cgroup_container=na
if [ -r /proc/1/cgroup ]; then
  cgroup_container=no
  while read -r line; do
    case "$line" in *docker*|*kubepods*|*containerd*|*lxc*|*podman*) cgroup_container=yes ;; esac
  done < /proc/1/cgroup
fi
say cgroup_container "$cgroup_container"
say probe_complete yes
'''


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


def sanitize(data, limit=MAX_STDERR_TAIL):
    '''Keep a short printable-ASCII tail; never emit raw control bytes.'''
    text = data[-limit:].decode('ascii', 'replace')
    return ''.join(character if 32 <= ord(character) < 127 else '.' for character in text)


def private_address(address):
    '''Accept only RFC1918 IPv4 and ULA IPv6 literals.

    Deliberately not ipaddress.is_private: that also admits 169.254/16,
    192.0.2/24, 100.64/10, fe80::/10 and IPv4-mapped/zone aliases.
    '''
    if type(address) is ipaddress.IPv4Address:
        return any(address in network for network in PRIVATE_V4)
    if type(address) is ipaddress.IPv6Address:
        if address.ipv4_mapped is not None or address.scope_id is not None:
            return False
        return any(address in network for network in PRIVATE_V6)
    return False


def known_hosts_covers(text, host, port):
    '''True when a plain (unhashed) known_hosts entry covers host:port.'''
    names = {host, f'[{host}]:{port}'}
    for line in text.splitlines():
        fields = line.split()
        if len(fields) < 3 or fields[0].startswith(('#', '|')):
            continue
        if names & set(fields[0].split(',')):
            return True
    return False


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
    attestation = data.get('operator_physical_attestation')
    if type(attestation) is not bool:
        problems.append('ATTESTATION_UNKNOWN')
    elif attestation is not True:
        problems.append('ATTESTATION_REQUIRED')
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
        # Untrusted role values never reach a label; only the index is echoed.
        label = role if role in ROLES else f'#{index}'
        if set(host) - HOST_FIELDS:
            problems.append(f'HOST_UNKNOWN_FIELD:{label}')
        if role not in ROLES:
            problems.append(f'ROLE_INVALID:#{index}')
        else:
            roles.append(role)
        address = None
        target = host.get('host')
        if not isinstance(target, str):
            problems.append(f'HOST_NOT_STRING:{label}')
        else:
            try:
                address = ipaddress.ip_address(target)
            except ValueError:
                problems.append(f'HOST_NOT_LITERAL:{label}')
            else:
                if not private_address(address):
                    problems.append(f'HOST_NOT_PRIVATE:{label}')
                    address = None
        port = host.get('port')
        if type(port) is not int or not 1 <= port <= 65535:
            problems.append(f'PORT_INVALID:{label}')
        user = host.get('user')
        if not isinstance(user, str) or not re.fullmatch(r'[A-Za-z_][A-Za-z0-9._-]{0,31}', user):
            problems.append(f'USER_INVALID:{label}')
        known = host.get('known_hosts')
        if known is not None and (not isinstance(known, str) or known.startswith('~')
                                  or not os.path.isabs(known)
                                  or any(character.isspace() for character in known)):
            problems.append(f'KNOWN_HOSTS_INVALID:{label}')
        entries.append({'role': role, 'host': target, 'port': port, 'user': user,
                        'known_hosts': known, '_address': address, '_label': label})
    if set(roles) != set(ROLES) or len(roles) != len(ROLES):
        problems.append('ROLES_INVALID')
    seen = {}
    for entry in entries:
        address, label = entry.pop('_address'), entry.pop('_label')
        if address is None:
            continue
        if address in seen:
            problems.append(f'HOST_ADDRESS_DUPLICATE:{label}')
        seen[address] = label
    if problems:
        return None, list(dict.fromkeys(problems))
    entries.sort(key=lambda entry: ROLES.index(entry['role']))
    return {'operator_physical_attestation': True, 'network_mutation_allowed': False,
            'hosts': entries}, []


def load_inventory(path):
    try:
        if os.stat(path).st_size > MAX_INVENTORY:
            return None, ['INVENTORY_TOO_LARGE']
        with open(path, encoding='utf-8') as handle:
            text = handle.read(MAX_INVENTORY)
    except (OSError, UnicodeDecodeError):
        return None, ['INVENTORY_UNREADABLE']
    return parse_inventory(text)


def pinning_problems(config):
    '''Every probe host needs an explicit operator-pinned public host key file.'''
    problems = []
    for entry in config['hosts']:
        role = entry['role']
        path = entry['known_hosts']
        if path is None:
            problems.append(f'HOST_KEY_NOT_PINNED:{role}')
            continue
        try:
            info = os.stat(path)
            if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_KNOWN_HOSTS:
                problems.append(f'KNOWN_HOSTS_UNUSABLE:{role}')
                continue
            with open(path, encoding='utf-8', errors='replace') as handle:
                text = handle.read(MAX_KNOWN_HOSTS)
        except OSError:
            problems.append(f'KNOWN_HOSTS_UNREADABLE:{role}')
            continue
        if not known_hosts_covers(text, entry['host'], entry['port']):
            problems.append(f'HOST_KEY_NOT_PINNED:{role}')
    return problems


def ssh_argv(entry, script):
    '''Fixed ssh argv: no local shell, no user config, strict host key check.'''
    return ['ssh', '-F', '/dev/null',
            '-oBatchMode=yes',
            '-oStrictHostKeyChecking=yes',
            f'-oConnectTimeout={CONNECT_TIMEOUT}',
            f'-oUserKnownHostsFile={entry["known_hosts"] or "/dev/null"}',
            '-oGlobalKnownHostsFile=/dev/null',
            '-p', str(entry['port']),
            '-l', entry['user'],
            entry['host'],
            script]


def ssh_env(home):
    '''Empty HOME plus the operator's agent socket: no ~/.ssh, no private key file.

    Credentials must come from an already-loaded ssh-agent; the harness itself
    never opens key material. shortcut: an agent-less operator cannot probe,
    upgrade by adding an explicit operator-pinned identity path field.
    '''
    env = {'PATH': os.environ.get('PATH', '/usr/bin:/bin'), 'HOME': home, 'LANG': 'C'}
    if 'SSH_AUTH_SOCK' in os.environ:
        env['SSH_AUTH_SOCK'] = os.environ['SSH_AUTH_SOCK']
    return env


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
                failure = 'HOST_DEADLINE'
                break
            for key, _ in selector.select(min(remaining, 0.25)):
                name = pending[key.fd]
                data = os.read(key.fd, 4096)
                if not data:
                    selector.unregister(key.fileobj)
                    pending.pop(key.fd)
                elif not append_bounded(buffers[name], data):
                    failure = 'OUTPUT_BOUND'
                    break
    finally:
        selector.close()
    return bytes(buffers['out']), bytes(buffers['err']), failure


def reap(process):
    '''Kill the owned process group and reap it; a repeated interrupt cannot leak it.

    The wait after SIGKILL is bounded so pathologically blocked children cannot
    stall the harness: the group is signalled regardless of the outcome.
    '''
    interrupt = None
    deadline = time.monotonic() + REAP_BUDGET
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
    for stream in (process.stdout, process.stderr):
        if stream is not None and not stream.closed:
            stream.close()
    if interrupt is not None:
        raise interrupt


def cap_net_admin(text):
    if text == 'na' or not re.fullmatch(r'[0-9a-f]{1,16}', text or ''):
        return None
    return bool(int(text, 16) >> CAP_NET_ADMIN & 1)


def parse_probe_output(data):
    '''Strict KEY=VALUE parsing; any unknown, duplicate or malformed field fails.'''
    try:
        text = data.decode('ascii')
    except UnicodeDecodeError:
        return {}, ['PROBE_OUTPUT_NOT_ASCII']
    fields, problems = {}, []
    for line in text.split('\n'):
        if not line:
            continue
        key, separator, value = line.partition('=')
        if (not separator or not re.fullmatch(r'[a-z0-9_]{1,32}', key)
                or not re.fullmatch(r'[!-~]{0,128}', value)):
            problems.append('PROBE_OUTPUT_MALFORMED')
        elif key in fields:
            problems.append('PROBE_OUTPUT_DUPLICATE')
        elif key not in PROBE_FIELDS:
            problems.append('PROBE_OUTPUT_UNKNOWN_FIELD')
        else:
            fields[key] = value
    if PROBE_FIELDS - set(fields):
        problems.append('PROBE_OUTPUT_INCOMPLETE')
    for key in ('machine_id_sha256', 'dmi_uuid_sha256'):
        if key in fields and fields[key] != 'na' and not re.fullmatch(r'[0-9a-f]{64}', fields[key]):
            problems.append('PROBE_OUTPUT_MALFORMED')
    for key in ('tun_char', *VERSION_HINTS):
        if key in fields and fields[key] not in ('yes', 'no', 'na'):
            problems.append('UNKNOWN_BOOL')
    if ('cap_eff' in fields and fields['cap_eff'] != 'na'
            and cap_net_admin(fields['cap_eff']) is None):
        problems.append('PROBE_OUTPUT_MALFORMED')
    if 'uname' in fields and not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._+~-]{2,127}',
                                              fields['uname']):
        problems.append('PROBE_OUTPUT_MALFORMED')
    if fields.get('probe_complete') != 'yes':
        problems.append('PROBE_OUTPUT_INCOMPLETE')
    return fields, list(dict.fromkeys(problems))


def host_verdict(fields, role):
    problems = []
    machine_id, product_uuid = fields['machine_id_sha256'], fields['dmi_uuid_sha256']
    identity = None
    if 'na' in (machine_id, product_uuid):
        problems.append(f'IDENTITY_UNAVAILABLE:{role}')
    else:
        identity = hashlib.sha256(f'{machine_id}:{product_uuid}'.encode('ascii')).hexdigest()
    hints = [fields[name] for name in VERSION_HINTS]
    if 'yes' in hints:
        virtualization = 'detected'
        problems.append(f'VIRTUALIZATION_DETECTED:{role}')
    elif 'na' in hints:
        virtualization = 'unknown'
        problems.append(f'VIRTUALIZATION_EVIDENCE_MISSING:{role}')
    else:
        virtualization = 'absent'
    capability = cap_net_admin(fields['cap_eff'])
    if capability is None:
        problems.append(f'CAPABILITY_UNKNOWN:{role}')
    elif not capability:
        problems.append(f'CAP_NET_ADMIN_MISSING:{role}')
    if fields['tun_char'] != 'yes':
        problems.append(f'TUN_UNAVAILABLE:{role}')
    return {'uname': fields['uname'], 'tun_char': fields['tun_char'],
            'cap_net_admin': capability, 'identity_sha256': identity,
            'virtualization': virtualization}, problems


def clean_row(row):
    '''Copy only known fields so a producer cannot inject verdict keys.'''
    return {key: row.get(key) for key in HOST_ROW_FIELDS}


def report(status, reason, rows=(), inventory_path=None):
    '''Frozen record: gate and public flags are never derived from probe input.'''
    return {
        'stage': 'M5-00',
        'harness': 'm5-physical',
        'status': status,
        'reason': list(dict.fromkeys(reason)),
        'physical_mesh_gate': 'NOT_TESTED',
        'mesh_protocol_tested': False,
        'public_deployment_allowed': False,
        'controlled_public_relay_test_allowed': False,
        'inventory_path': inventory_path,
        'hosts': [clean_row(row) for row in rows],
        'limitations': list(LIMITATIONS),
    }


def complete_evidence(row):
    '''A host row may only support PASS with the full probe evidence.'''
    return (row['ssh'] == 'PASS' and row['virtualization'] == 'absent'
            and row['identity_sha256'] is not None and row['cap_net_admin'] is True
            and row['tun_char'] == 'yes')


def aggregate(rows, inventory_path=None):
    problems = []
    if len(rows) != len(ROLES):
        problems.append('HOST_COUNT')
    for row in rows:
        problems.extend(row['reason'])
        if not row['reason'] and not complete_evidence(row):
            code = 'SSH_NOT_TESTED' if row['ssh'] != 'PASS' else 'EVIDENCE_INCOMPLETE'
            problems.append(f'{code}:{row["role"]}')
    identities = [row['identity_sha256'] for row in rows]
    if all(identity is not None for identity in identities) and len(set(identities)) != len(ROLES):
        problems.append('IDENTITY_DUPLICATE')
    return report('PASS' if not problems else 'BLOCKED', problems, rows, inventory_path)


def blank_row(role, host, port, ssh):
    return {'role': role, 'host': host, 'port': port, 'ssh': ssh, 'reason': [],
            'stderr_tail': '', 'uname': None, 'tun_char': None, 'cap_net_admin': None,
            'identity_sha256': None, 'virtualization': 'unknown'}


def probe_host(entry, home):
    role = entry['role']
    row = blank_row(role, entry['host'], entry['port'], 'BLOCKED')
    started = time.monotonic()
    stdout, stderr = b'', b''
    try:
        process = subprocess.Popen(ssh_argv(entry, REMOTE_SCRIPT), stdin=subprocess.DEVNULL,
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                   bufsize=0, start_new_session=True, env=ssh_env(home))
    except OSError as error:
        row['reason'].append(f'SSH_SPAWN_FAILED:{role}')
        row['stderr_tail'] = sanitize(str(error).encode('ascii', 'replace'))
        return row
    try:
        # Read inside READ_WINDOW; the rest of the budget kills and reaps the
        # process group, so one host never costs more than HOST_DEADLINE.
        stdout, stderr, failure = read_bounded(process, started + READ_WINDOW)
        if failure is None:
            # Pipes reached EOF; allow a short grace for ssh itself to exit.
            grace = min(max(started + READ_WINDOW - time.monotonic(), 0.01), 0.25)
            try:
                process.wait(timeout=grace)
            except subprocess.TimeoutExpired:
                failure = 'HOST_DEADLINE'
        if failure is not None:
            row['reason'].append(f'{failure}:{role}')
        elif process.returncode != 0:
            row['reason'].append(f'SSH_FAILED:{role}')
    finally:
        reap(process)
    if failure is not None or process.returncode != 0:
        row['stderr_tail'] = sanitize(stderr)
        return row
    fields, problems = parse_probe_output(stdout)
    if problems:
        row['reason'].extend(f'{code}:{role}' for code in problems)
        row['stderr_tail'] = sanitize(stderr)
        return row
    row['ssh'] = 'PASS'
    info, problems = host_verdict(fields, role)
    row.update(info)
    row['reason'].extend(problems)
    return row


def aborted_rows(config, probes):
    '''Rows for hosts never reached after an interrupt, so the report stays complete.'''
    done = {row['role'] for row in probes}
    rows = []
    for host in config['hosts']:
        if host['role'] in done:
            continue
        row = blank_row(host['role'], host['host'], host['port'], 'BLOCKED')
        row['reason'].append(f'PROBE_ABORTED:{host["role"]}')
        rows.append(row)
    return rows


def evaluate(config, label, probe):
    '''Validate -> maybe probe -> aggregate. ``probe=False`` never spawns ssh.'''
    rows = [blank_row(host['role'], host['host'], host['port'], 'NOT_TESTED')
            for host in config['hosts']]
    if not probe:
        return report('BLOCKED', ['PROBE_NOT_REQUESTED'], rows, label)
    problems = pinning_problems(config)
    if problems:
        return report('BLOCKED', problems, rows, label)
    previous = {signum: signal.signal(signum, _interrupt)
                for signum in (signal.SIGINT, signal.SIGTERM)}
    probes = []
    try:
        with tempfile.TemporaryDirectory(prefix='m5-physical-home-') as home:
            for host in config['hosts']:
                probes.append(probe_host(host, home))
    except Interrupted as error:
        return report('BLOCKED', [str(error)], probes + aborted_rows(config, probes), label)
    except OSError:
        return report('BLOCKED', ['HARNESS_IO_ERROR'], probes + aborted_rows(config, probes), label)
    finally:
        for signum, handler in previous.items():
            signal.signal(signum, handler)
    return aggregate(probes, label)


def run(args):
    if args.inventory is None:
        return report('BLOCKED', ['INVENTORY_NOT_PROVIDED'])
    config, problems = load_inventory(args.inventory)
    if config is None:
        return report('BLOCKED', problems)
    return evaluate(config, args.inventory, args.probe)


def self_test():
    '''Pure mock input/output checks; ssh spawning is stubbed out and asserted.'''
    original = globals()['probe_host']

    def forbidden(entry, home):
        raise AssertionError('SELF_TEST_MUST_NOT_SPAWN')

    globals()['probe_host'] = forbidden
    try:
        self_checks()
    finally:
        globals()['probe_host'] = original


def self_checks():
    '''Body of --self-test; by contract it only exercises pure functions.'''
    def inventory(**overrides):
        data = {'operator_physical_attestation': True, 'network_mutation_allowed': False,
                'hosts': [{'role': 'A', 'host': '10.20.0.1', 'port': 22, 'user': 'mesh',
                           'known_hosts': '/etc/bee/known_hosts'},
                          {'role': 'R', 'host': '10.20.0.2', 'port': 2222, 'user': 'mesh',
                           'known_hosts': '/etc/bee/known_hosts'},
                          {'role': 'B', 'host': 'fd42:5::3', 'port': 22, 'user': 'mesh',
                           'known_hosts': '/etc/bee/known_hosts'}]}
        data.update(overrides)
        return json.dumps(data)

    def codes(text):
        return parse_inventory(text)[1]

    def mutate(change):
        data = json.loads(inventory())
        change(data)
        return codes(json.dumps(data))

    def row(role, identity, **extra):
        base = {'role': role, 'host': f'10.20.0.{ROLES.index(role) + 1}', 'port': 22,
                'ssh': 'PASS', 'reason': [], 'stderr_tail': '', 'uname': 'Linux-6.8.0-x86_64',
                'tun_char': 'yes', 'cap_net_admin': True, 'identity_sha256': identity,
                'virtualization': 'absent'}
        base.update(extra)
        return base

    def identities():
        return [hashlib.sha256(role.encode('ascii')).hexdigest() for role in ROLES]

    inline = '\n'.join([
        'uname=Linux-6.8.0-x86_64',
        'machine_id_sha256=' + 'a' * 64,
        'dmi_uuid_sha256=' + 'b' * 64,
        'tun_char=yes',
        'cap_eff=0000000000001000',
        'cpu_hypervisor=no',
        'dmi_virtual=no',
        'cgroup_container=no',
        'probe_complete=yes']) + '\n'

    # Missing configuration and the frozen default record.
    for inventory_path, probe in ((None, False), (None, True)):
        blank = run(argparse.Namespace(inventory=inventory_path, probe=probe))
        assert blank['status'] == 'BLOCKED', blank
        assert blank['reason'] == ['INVENTORY_NOT_PROVIDED'], blank['reason']
        assert blank['physical_mesh_gate'] == 'NOT_TESTED', blank
        assert blank['mesh_protocol_tested'] is False and blank['hosts'] == []
        assert blank['public_deployment_allowed'] is False
        assert blank['controlled_public_relay_test_allowed'] is False
    dirty = run(argparse.Namespace(inventory=os.devnull, probe=True))
    assert dirty['status'] == 'BLOCKED' and dirty['reason'] == ['INVENTORY_NOT_JSON'], dirty
    unreadable = run(argparse.Namespace(inventory=__file__ + '.missing', probe=True))
    assert unreadable['status'] == 'BLOCKED' and unreadable['reason'] == ['INVENTORY_UNREADABLE']

    # Inventory schema, roles, duplicates and unsafe values.
    config, problems = parse_inventory(inventory())
    assert problems == [] and [host['role'] for host in config['hosts']] == list(ROLES)
    assert codes(inventory()) == []
    assert codes('') == ['INVENTORY_NOT_JSON']
    assert codes('{"hosts": [') == ['INVENTORY_NOT_JSON']
    assert codes('NaN') == ['INVENTORY_NOT_JSON']
    assert codes('[]') == ['INVENTORY_NOT_OBJECT']
    assert codes(inventory(mesh_protocol_tested=True)) == ['INVENTORY_UNKNOWN_FIELD']
    assert codes(inventory(hosts=[])) == ['HOST_COUNT', 'ROLES_INVALID']
    assert 'HOSTS_NOT_LIST' in codes(inventory(hosts={}))
    assert 'HOST_NOT_OBJECT' in codes(inventory(hosts=['A', 'R', 'B']))
    for role in ('A', ''):
        assert 'ROLES_INVALID' in mutate(
            lambda data, value=role: data['hosts'][1].update(role=value)), role
    assert 'ROLE_INVALID:#2' in mutate(lambda data: data['hosts'][1].update(role=22))
    assert 'ROLE_INVALID:#1' in mutate(lambda data: data['hosts'][0].update(role='C'))
    assert 'HOST_ADDRESS_DUPLICATE:B' in mutate(
        lambda data: data['hosts'][2].update(host='10.20.0.1'))
    for address in ('198.51.100.4', '127.0.0.1', '169.254.1.1', '224.0.0.1', '0.0.0.0',
                    '::ffff:10.20.0.3', 'fe80::1', 'fe80::1%eth0', '2001:db8::1', 'ff02::1'):
        rejected = mutate(lambda data, value=address: data['hosts'][0].update(host=value))
        # Older ipaddress versions reject a scope id as not-a-literal; either
        # code is a rejection, so accept both spellings of the same verdict.
        assert {'HOST_NOT_PRIVATE:A', 'HOST_NOT_LITERAL:A'} & set(rejected), (address, rejected)
    assert 'HOST_NOT_LITERAL:A' in mutate(lambda data: data['hosts'][0].update(host='mesh-a.lan'))
    assert 'HOST_NOT_LITERAL:A' in mutate(lambda data: data['hosts'][0].update(host='10.20.0.1/24'))
    assert 'HOST_NOT_STRING:A' in mutate(lambda data: data['hosts'][0].update(host=167838721))
    for user in ('-oProxyCommand=x', 'mesh user', 'mesh=root', 'mesh\n', '9mesh', ''):
        assert 'USER_INVALID:A' in mutate(
            lambda data, value=user: data['hosts'][0].update(user=value)), user
    for port in (0, 65536, '22', True, None):
        assert 'PORT_INVALID:R' in mutate(
            lambda data, value=port: data['hosts'][1].update(port=value)), port
    assert 'ATTESTATION_UNKNOWN' in codes(inventory(operator_physical_attestation='true'))
    assert 'ATTESTATION_REQUIRED' in codes(inventory(operator_physical_attestation=False))
    assert 'NETWORK_MUTATION_UNKNOWN' in codes(inventory(network_mutation_allowed=0))
    assert 'NETWORK_MUTATION_FORBIDDEN' in codes(inventory(network_mutation_allowed=True))
    assert 'HOST_UNKNOWN_FIELD:A' in mutate(lambda data: data['hosts'][0].update(sudo=True))
    assert 'KNOWN_HOSTS_INVALID:A' in mutate(
        lambda data: data['hosts'][0].update(known_hosts='relative/known_hosts'))
    assert 'KNOWN_HOSTS_INVALID:A' in mutate(
        lambda data: data['hosts'][0].update(known_hosts='~/known_hosts'))
    assert 'KNOWN_HOSTS_INVALID:A' in mutate(
        lambda data: data['hosts'][0].update(known_hosts='/etc/bee /known_hosts'))

    # Strict range membership, never ipaddress.is_private.
    for accepted in ('10.0.0.1', '10.255.255.254', '172.16.0.1', '172.31.255.254',
                     '192.168.0.1', '192.168.255.254', 'fc00::1', 'fd00::1', 'fd42:5::3'):
        assert private_address(ipaddress.ip_address(accepted)), accepted
    for rejected in ('172.15.255.254', '172.32.0.1', '192.167.255.254', '192.169.0.1',
                     '169.254.1.1', '192.0.2.1', '198.51.100.4', '100.64.0.1', '8.8.8.8',
                     '127.0.0.1', '0.0.0.0', '224.0.0.1', 'fe80::1', 'fe80::1%eth0',
                     '2001:db8::1', 'ff02::1', 'fec0::1', '::ffff:10.20.0.3'):
        assert not private_address(ipaddress.ip_address(rejected)), rejected

    # Host key pinning is mandatory before any probe process exists.
    unpinned, _ = parse_inventory(inventory())
    for host in unpinned['hosts']:
        host['known_hosts'] = None
    assert pinning_problems(unpinned) == [f'HOST_KEY_NOT_PINNED:{role}' for role in ROLES]
    pinned = '# pinned\n10.20.0.1 ssh-ed25519 AAAA\n[10.20.0.2]:2222 ssh-ed25519 BBBB\n'
    assert known_hosts_covers(pinned, '10.20.0.1', 22)
    assert known_hosts_covers(pinned, '10.20.0.2', 2222)
    assert not known_hosts_covers(pinned, '10.20.0.3', 22)
    assert not known_hosts_covers('|1|hash ssh-ed25519 AAAA', '10.20.0.1', 22)
    assert not known_hosts_covers('', '10.20.0.1', 22)

    # --probe is an explicit opt-in, and host keys must be pinned before any
    # ssh process could exist. Both paths are pure: no ssh, no file written.
    no_probe = evaluate(config, 'inventory.json', probe=False)
    assert no_probe['status'] == 'BLOCKED', no_probe
    assert no_probe['reason'] == ['PROBE_NOT_REQUESTED'], no_probe['reason']
    assert len(no_probe['hosts']) == len(ROLES)
    assert {row['ssh'] for row in no_probe['hosts']} == {'NOT_TESTED'}
    assert no_probe['physical_mesh_gate'] == 'NOT_TESTED'
    assert no_probe['mesh_protocol_tested'] is False
    unpinned_probe = evaluate(unpinned, 'inventory.json', probe=True)
    assert unpinned_probe['status'] == 'BLOCKED', unpinned_probe
    assert unpinned_probe['reason'] == [f'HOST_KEY_NOT_PINNED:{role}' for role in ROLES]
    absent = evaluate({**unpinned, 'hosts': [{**host, 'known_hosts': '/nonexistent/known_hosts'}
                                             for host in unpinned['hosts']]}, 'x', probe=True)
    assert absent['reason'] == [f'KNOWN_HOSTS_UNREADABLE:{role}' for role in ROLES], absent
    # Read-only stat checks: an existing directory is not a usable known_hosts file.
    scripts_dir = os.path.dirname(os.path.abspath(__file__))
    directory = evaluate({**unpinned, 'hosts': [{**host, 'known_hosts': scripts_dir}
                                               for host in unpinned['hosts']]}, 'x', probe=True)
    assert directory['reason'] == [f'KNOWN_HOSTS_UNUSABLE:{role}' for role in ROLES], directory

    # Bounded output: the cap is enforced while reading, not afterwards.
    buffer = bytearray()
    assert append_bounded(buffer, b'x' * 4096, 8192) and len(buffer) == 4096
    assert append_bounded(buffer, b'y' * 4096, 8192) and len(buffer) == 8192
    assert not append_bounded(buffer, b'z', 8192) and len(buffer) == 8192
    assert MAX_STREAM == 16384 and HOST_DEADLINE == 10 and CONNECT_TIMEOUT == 5
    assert MAX_STDERR_TAIL == 512 and READ_WINDOW < HOST_DEADLINE
    assert REAP_BUDGET > 0 and len(REMOTE_SCRIPT) < MAX_STREAM

    # read_bounded enforces the per-stream cap while reading and stops at the
    # deadline. Plain pipes, no child process.
    class Fake:
        pass

    def read_from(payloads, deadline):
        fake, writers = Fake(), []
        for attribute, payload in zip(('stdout', 'stderr'), payloads):
            reader, writer = os.pipe()
            setattr(fake, attribute, os.fdopen(reader, 'rb', buffering=0))
            writers.append((writer, payload))
        for writer, payload in writers:
            pending = memoryview(payload)
            while pending:
                pending = pending[os.write(writer, pending):]
            os.close(writer)
        try:
            return read_bounded(fake, deadline)
        finally:
            fake.stdout.close()
            fake.stderr.close()

    assert read_from([b'a' * 100, b'bb'], time.monotonic() + 1) == (b'a' * 100, b'bb', None)
    out, _, failure = read_from([b'z' * (MAX_STREAM + 1), b''], time.monotonic() + 1)
    assert failure == 'OUTPUT_BOUND' and len(out) <= MAX_STREAM, (failure, len(out))
    assert read_from([b'', b''], time.monotonic() - 1)[2] == 'HOST_DEADLINE'

    # Fixed ssh command line.
    entry = {'role': 'A', 'host': '10.20.0.1', 'port': 2222, 'user': 'mesh',
             'known_hosts': '/etc/bee/known_hosts'}
    argv = ssh_argv(entry, REMOTE_SCRIPT)
    assert argv[0] == 'ssh' and argv[1:3] == ['-F', '/dev/null'], argv
    for option in ('-oBatchMode=yes', '-oStrictHostKeyChecking=yes', '-oConnectTimeout=5',
                   '-oUserKnownHostsFile=/etc/bee/known_hosts',
                   '-oGlobalKnownHostsFile=/dev/null'):
        assert option in argv, option
    assert argv[-2:] == ['10.20.0.1', REMOTE_SCRIPT], argv
    assert all(isinstance(part, str) for part in argv)
    assert '-oUserKnownHostsFile=/dev/null' in ssh_argv({**entry, 'known_hosts': None}, 'x')
    assert not any(part.startswith('-i') for part in argv)
    environment = ssh_env('/var/empty/m5')
    assert environment['HOME'] == '/var/empty/m5'
    assert set(environment) <= {'PATH', 'HOME', 'LANG', 'SSH_AUTH_SOCK'}, environment
    assert not any(key.startswith('SSH_') and key != 'SSH_AUTH_SOCK' for key in environment)
    for token in ('/dev/net/tun', 'machine_id_sha256', 'dmi_uuid_sha256', 'sha256sum',
                  'probe_complete'):
        assert token in REMOTE_SCRIPT, token
    for forbidden_token in ('iptables', 'nft ', 'ip route', 'ip link', 'systemctl',
                            'mount ', 'tee ', 'rm '):
        assert forbidden_token not in REMOTE_SCRIPT, forbidden_token

    # Strict probe output parsing.
    fields, problems = parse_probe_output(inline.encode('ascii'))
    assert problems == [] and fields['uname'] == 'Linux-6.8.0-x86_64', problems
    assert parse_probe_output(inline.replace('dmi_virtual=no', 'dmi_virtual=true').encode())[1] \
        == ['UNKNOWN_BOOL']
    assert 'PROBE_OUTPUT_INCOMPLETE' in parse_probe_output(
        inline.replace('probe_complete=yes\n', '').encode())[1]
    assert 'PROBE_OUTPUT_UNKNOWN_FIELD' in parse_probe_output((inline + 'status=PASS\n').encode())[1]
    assert 'PROBE_OUTPUT_DUPLICATE' in parse_probe_output((inline + 'tun_char=no\n').encode())[1]
    assert 'PROBE_OUTPUT_MALFORMED' in parse_probe_output(
        inline.replace('cap_eff=0000000000001000', 'cap_eff=zz').encode())[1]
    assert 'PROBE_OUTPUT_MALFORMED' in parse_probe_output(
        inline.replace('machine_id_sha256=' + 'a' * 64, 'machine_id_sha256=raw').encode())[1]
    assert 'PROBE_OUTPUT_MALFORMED' in parse_probe_output(
        inline.replace('uname=Linux-6.8.0-x86_64', 'uname=Linux 6.8').encode())[1]
    assert parse_probe_output(b'\xff\xfe')[1] == ['PROBE_OUTPUT_NOT_ASCII']
    assert parse_probe_output(b'')[1] == ['PROBE_OUTPUT_INCOMPLETE']
    assert sanitize(b'ok\x00\x07\n') == 'ok...'
    # sanitize keeps only the last `limit` bytes, then masks non-printables.
    assert sanitize(b'abc\x01\x02def', limit=6) == 'c..def'

    # Capability and per-host evidence.
    # CAP_NET_ADMIN is bit 12; NET_RAW (13) must not satisfy the capability gate.
    assert cap_net_admin('0000000000001000') is True
    assert cap_net_admin('00000000a80425fb') is False
    assert cap_net_admin('0000000000000000') is False
    assert cap_net_admin('na') is None and cap_net_admin('zz') is None
    info, problems = host_verdict(fields, 'A')
    assert problems == [] and len(info['identity_sha256']) == 64, problems
    assert info['virtualization'] == 'absent' and info['cap_net_admin'] is True
    weak = {'uname': 'Linux', 'machine_id_sha256': 'na', 'dmi_uuid_sha256': 'b' * 64,
            'tun_char': 'no', 'cap_eff': 'na', 'cpu_hypervisor': 'no', 'dmi_virtual': 'na',
            'cgroup_container': 'no', 'probe_complete': 'yes'}
    info, problems = host_verdict(weak, 'A')
    assert info['identity_sha256'] is None and info['virtualization'] == 'unknown'
    assert set(problems) == {'IDENTITY_UNAVAILABLE:A', 'VIRTUALIZATION_EVIDENCE_MISSING:A',
                             'CAPABILITY_UNKNOWN:A', 'TUN_UNAVAILABLE:A'}, problems
    virtual = {'uname': 'Linux', 'machine_id_sha256': 'a' * 64, 'dmi_uuid_sha256': 'b' * 64,
               'tun_char': 'yes', 'cap_eff': '0000000000001000', 'cpu_hypervisor': 'yes',
               'dmi_virtual': 'no', 'cgroup_container': 'no', 'probe_complete': 'yes'}
    assert 'VIRTUALIZATION_DETECTED:A' in host_verdict(virtual, 'A')[1]
    container = {**virtual, 'cpu_hypervisor': 'no', 'dmi_virtual': 'no', 'cgroup_container': 'yes'}
    assert 'VIRTUALIZATION_DETECTED:A' in host_verdict(container, 'A')[1]
    assert '/proc/1/cgroup' in REMOTE_SCRIPT

    # Aggregation: only complete evidence passes, gate never moves.
    good = [row(role, identity) for role, identity in zip(ROLES, identities())]
    passed = aggregate(list(good), 'example.json')
    assert passed['status'] == 'PASS' and passed['reason'] == [], passed
    assert passed['physical_mesh_gate'] == 'NOT_TESTED'
    assert passed['mesh_protocol_tested'] is False
    assert passed['public_deployment_allowed'] is False
    assert passed['controlled_public_relay_test_allowed'] is False
    duplicate = aggregate([row(role, identities()[0]) for role in ROLES])
    assert duplicate['reason'] == ['IDENTITY_DUPLICATE'], duplicate
    short = aggregate([row('A', identities()[0])])
    assert 'HOST_COUNT' in short['reason'] and short['status'] == 'BLOCKED', short
    assert set(passed) == {'stage', 'harness', 'status', 'reason', 'physical_mesh_gate',
                           'mesh_protocol_tested', 'public_deployment_allowed',
                           'controlled_public_relay_test_allowed', 'inventory_path', 'hosts',
                           'limitations'}, sorted(passed)
    assert set(passed['hosts'][0]) == set(HOST_ROW_FIELDS)
    blocked = aggregate([row(role, identity, reason=[f'TUN_UNAVAILABLE:{role}'], tun_char='no')
                         for role, identity in zip(ROLES, identities())])
    assert blocked['status'] == 'BLOCKED' and len(blocked['reason']) == len(ROLES)
    untested = aggregate([row(role, identity, ssh='BLOCKED')
                          for role, identity in zip(ROLES, identities())])
    assert untested['status'] == 'BLOCKED', untested
    assert untested['reason'] == [f'SSH_NOT_TESTED:{role}' for role in ROLES], untested
    incomplete = aggregate([row(role, identity, cap_net_admin=None, virtualization='unknown')
                            for role, identity in zip(ROLES, identities())])
    assert incomplete['reason'] == [f'EVIDENCE_INCOMPLETE:{role}' for role in ROLES], incomplete

    # An interrupt keeps every declared role in the report and stays BLOCKED.
    partial = [row('A', identities()[0])]
    aborted = aborted_rows(config, partial)
    assert [entry['role'] for entry in aborted] == ['R', 'B'], aborted
    assert [entry['reason'] for entry in aborted] == [['PROBE_ABORTED:R'], ['PROBE_ABORTED:B']]
    assert aborted_rows(config, []) == aborted_rows(config, [])
    assert len(aborted_rows(config, [])) == len(ROLES)

    # A producer self-report cannot fill protocol or gate fields.
    claimed = [row(role, identity, status='PASS', mesh_protocol_tested=True,
                   physical_mesh_gate='PASS', virtualization='absent')
               for role, identity in zip(ROLES, identities())]
    claimed[1] = {'role': 'R', 'host': '10.20.0.2', 'port': 2222, 'ssh': 'BLOCKED',
                  'reason': ['SSH_FAILED:R'], 'stderr_tail': '', 'status': 'PASS',
                  'mesh_protocol_tested': True, 'physical_mesh_gate': 'PASS',
                  'uname': None, 'tun_char': None, 'cap_net_admin': None,
                  'identity_sha256': None, 'virtualization': 'unknown'}
    claimed_report = aggregate(claimed, 'claimed.json')
    assert claimed_report['status'] == 'BLOCKED' and 'SSH_FAILED:R' in claimed_report['reason']
    assert claimed_report['mesh_protocol_tested'] is False
    assert claimed_report['physical_mesh_gate'] == 'NOT_TESTED'
    assert claimed_report['public_deployment_allowed'] is False
    assert claimed_report['controlled_public_relay_test_allowed'] is False
    assert 'status' not in claimed_report['hosts'][0]
    assert 'mesh_protocol_tested' not in claimed_report['hosts'][0]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--inventory', help='operator JSON inventory with exactly three hosts')
    parser.add_argument('--probe', action='store_true',
                        help='run the fixed read-only ssh preflight (explicit opt-in)')
    parser.add_argument('--self-test', action='store_true', help='pure mock checks, no ssh')
    args = parser.parse_args()
    if args.self_test:
        self_test()
        print('SELF_TEST PASS')
        return 0
    result = run(args)
    print(json.dumps(result, indent=2))
    return 0 if result['status'] == 'PASS' else 2


if __name__ == '__main__':
    raise SystemExit(main())
