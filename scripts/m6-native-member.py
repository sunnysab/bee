#!/usr/bin/env python3
"""Bounded native Member harness entry; the same script for local, work and campus runs.

`--member CONFIG --physical-netns-fd FD` is started by `m6-native-anchor.py` through
`unshare --user --map-root-user` without `--net`, so this thread keeps the original physical
network namespace and the inherited fd is the only proof of it. The same script serves the
local, work and campus runs; the launcher's `mesh-member` startup mode is only a run mode
that reuses it, not a new SDK Node category. `--self-test` is pure and opens no namespace.

Nothing here runs the mesh. The unchanged SDK `member-native` role does discovery,
handshakes, signalling and routing from its own HostPermit plus the static `bootstraps` and
`tcp` configuration this script passes through verbatim; the permit, the local key, the
interface address and the approved targets are validated only there. This harness opens one
sibling owned keeper namespace, creates the TUN/SDK inside it, configures the addresses the
SDK itself reports, and runs the existing bounded TCP backends. stdin carries only the
existing management API: no STUN hint, neighbour, path, label or Trust value is injected,
and SSH is only how the role is deployed, never the signalling under test.

`exposure_listen` and `guest_bind` are the only optional sockets.
`exposure_listen` opens the SDK's own Exposure gate and records the one literal socket
the operator declared; the tuple that is really listened on comes from the authorized
lease and the permit. `guest_bind` is handed to the SDK verbatim as its own Guest bind.
Neither may be a wildcard or a hostname, and each must name the IP of a `bind` entry
this config already declares, so a same-device IPv6 socket is listed there explicitly.
The harness checks only that shape: it never binds either socket and never issues or
renews a permit. The Exposure and Guest operations relayed here are the ones already in
the shared whitelist; this file adds no operation, no argument and no bypass of the SDK
parser or the Native permit. Both owned backends (`backend`/`backend6`) already run
inside the keeper namespace, so the Guest leaf's dual-stack mapping reuses this harness
instead of adding another network implementation.

Reuse, not replacement: anchor validation, `path_field`/`hex32_field`/`address_field`/
`count_field`, `chosen_anchor`, `require_user_namespace`, `anchor_netns`, `prepare`,
`LineReader`, `run_commands`, `relay`, `forwardable`, `harness_status`,
`guarded_cleanup`, `MEMBER_ROLES` and `CLEAN_STATUSES` come from `m6-native-campus.py`;
`Actor`, `checked`, `ns_command`, the `--hold` keeper and the `--backend` server come from
`m6-vip.py`. This file adds only the smaller config schema and the member start sequence.

The report is readiness only: `READY_ONLY_NOT_ACCEPTED`/`STOPPED_HARNESS_NOT_ACCEPTED` or a
`FAIL*` status with its reason. Only the parent decides acceptance from the real SDK events
and the cleanup receipt.
"""

import argparse
import ast
import hashlib
import importlib.util
import ipaddress
import json
import os
import signal
import subprocess
import sys
import time
from pathlib import Path

_spec = importlib.util.spec_from_file_location(
    'm6_native_campus', Path(__file__).with_name('m6-native-campus.py')
)
driver = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(driver)
base = driver.base
require = driver.require

# The only physical device names this harness will name. A loopback, an overlay such as
# tailscale0, or any other interface is refused before a namespace is opened. `ens18` is
# the home hub used as a bootstrap and authenticated Mesh Relay; the
# inherited physical anchor and the Native permit still validate the device themselves.
DEVICES = ('eno1', 'enp6s0', 'wlp5s0', 'enp61s0f0np0', 'ens18')
# The three-network plan owns these ports; a static bind may never reuse one.
BLOCKED_PORT = 47818
MAX_BIND = 2
MAX_ROOTS = 4
MAX_BOOTSTRAPS = 4
MAX_ENDPOINTS = 4
DEFAULT_DURATION = 60
# The reused `--hold` keeper and `--backend` server own fixed 180s windows
# (`base.DEADLINE`), so this stays at the audited `m6-native-campus.py` clamp. The SDK's own
# runtime config gets the coordinator window plus its 30s tail and must still fit the SDK's
# 900s limit.
RUNTIME_TAIL = 30
MAX_DURATION = 90
WORK_BOUND = base.DEADLINE
BACKEND_PORT = 8080
BACKEND_LABEL = 'backend-1'
# The SDK's own duration limit; the runtime config must stay inside it as well.
MAX_SDK_DURATION = 900
START_TIMEOUT = 30
BACKEND_TIMEOUT = 15
# The managed TUN the SDK creates inside the owned keeper namespace.
TUN = 'm6tun0'
# Owned overlay prefixes; only an SDK-reported address inside one is configured.
NODE_PREFIXES = driver.NODE_PREFIXES
# Nothing here widens the SDK entry, the only authority on the real permit.
TCP_KEYS = {'listen', 'dial'}
MEMBER_KEYS = {
    'binary',
    'permit',
    'identity_file',
    'ticket_file',
    'roots',
    'runtime_root',
    'state_dir',
    'bind',
    'device',
    'duration_seconds',
    'bootstraps',
    'tcp',
    'exposure_listen',
    'guest_bind',
}
MEMBER_REQUIRED = (
    'binary',
    'permit',
    'identity_file',
    'ticket_file',
    'roots',
    'runtime_root',
    'state_dir',
    'bind',
    'device',
    'bootstraps',
)


def socket_address(value, name):
    """One literal `ip:port`/`[ipv6]:port`; the SDK parses the same string itself."""
    require(isinstance(value, str) and value, 'BAD_SOCKET_ADDRESS:' + name)
    if value.startswith('['):
        host, separator, port = value[1:].partition(']:')
    else:
        host, separator, port = value.partition(':')
    require(bool(separator) and port.isdigit(), 'BAD_SOCKET_ADDRESS:' + name)
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        raise RuntimeError('BAD_SOCKET_ADDRESS:' + name)
    return address, int(port)


def bind_field(value):
    """1..4 literal binds; mixed IPv4/IPv6 is allowed and remains SDK-permit checked."""
    require(isinstance(value, list) and 1 <= len(value) <= MAX_BIND, 'BIND_COUNT')
    parsed = [socket_address(entry, 'bind') for entry in value]
    for address, port in parsed:
        require(not address.is_unspecified, 'BIND_WILDCARD')
        require(0 < port <= 65535 and port != BLOCKED_PORT, 'BIND_PORT')
    return list(value)


def listen_field(value, name, binds, taken):
    """One exact literal listen socket whose IP the same config already binds.

    Shape only: the `bind` list is the harness's own statement of this device's
    addresses, so a cross-device tuple is refused here without this script ever opening
    it. Whether the SDK may really listen there is decided by its parser and the Native
    permit, and a Guest or Exposure lease may still narrow the declared tuple to nothing.
    Returns the parsed tuple, which the caller records for the next conflict check; the
    literal itself is passed through unchanged.
    """
    address, port = socket_address(value, name)
    code = name.upper()
    require(not address.is_unspecified, code + '_WILDCARD')
    require(0 < port <= 65535 and port != BLOCKED_PORT, code + '_PORT')
    require(
        address in {bound for bound, _ in binds},
        code + '_BIND_ADDRESS_REQUIRED',
    )
    require(
        (address, port) not in binds
        and all((address, port) != other for other in taken),
        code + '_CONFLICT',
    )
    return address, port


def endpoint_field(value, name):
    """1..4 exact peer endpoints; a hostname or a wildcard is never a bootstrap."""
    require(isinstance(value, list) and 1 <= len(value) <= MAX_ENDPOINTS, name)
    for entry in value:
        address, port = socket_address(entry, name)
        require(
            not address.is_unspecified and 0 < port <= 65535 and port != BLOCKED_PORT,
            name,
        )
    return list(value)


def bootstrap_field(value):
    """Static peer tickets and exact endpoints, bounded and passed through as sent."""
    require(
        isinstance(value, list) and len(value) <= MAX_BOOTSTRAPS,
        'BOOTSTRAP_COUNT',
    )
    parsed = []
    for entry in value:
        require(
            isinstance(entry, dict) and set(entry) == {'ticket_file', 'endpoints'},
            'BOOTSTRAP_SCHEMA',
        )
        parsed.append(
            {
                'ticket_file': str(
                    driver.path_field(entry['ticket_file'], 'bootstraps')
                ),
                'endpoints': endpoint_field(entry['endpoints'], 'ENDPOINT_SCHEMA'),
            }
        )
    return parsed


def tcp_field(value):
    """The SDK's own `listen`/`dial` object, verbatim; its parser keeps authorization."""
    require(isinstance(value, dict) and set(value) == TCP_KEYS, 'TCP_SCHEMA')
    for entries in value.values():
        # Shape and the SDK's own 4-entry budget only; an entry is a listener string or a
        # dial object, and every address rule stays in the SDK parser.
        require(
            isinstance(entries, list)
            and len(entries) <= MAX_ENDPOINTS
            and all(isinstance(entry, (str, dict)) for entry in entries),
            'TCP_SCHEMA',
        )
    return value


def member_config(value):
    """The bounded Member config; the permit and the SDK stay the only authority."""
    require(isinstance(value, dict), 'CONFIG_OBJECT_REQUIRED')
    require(set(value) <= MEMBER_KEYS, 'UNKNOWN_CONFIG_KEY')
    for name in MEMBER_REQUIRED:
        require(name in value, 'CONFIG_FIELD_REQUIRED:' + name)
    roots = value['roots']
    require(isinstance(roots, list) and 1 <= len(roots) <= MAX_ROOTS, 'ROOT_COUNT')
    require(value['device'] in DEVICES, 'PHYSICAL_DEVICE_REQUIRED')
    runtime_root = driver.path_field(value['runtime_root'], 'runtime_root')
    state_dir = driver.path_field(value['state_dir'], 'state_dir')
    require(state_dir.parent == runtime_root, 'STATE_OUTSIDE_RUNTIME_ROOT')
    bind = bind_field(value['bind'])
    parsed_binds = [socket_address(entry, 'bind') for entry in bind]
    tcp = value.get('tcp')
    config = {
        'binary': driver.path_field(value['binary'], 'binary'),
        'permit': driver.path_field(value['permit'], 'permit'),
        'identity_file': driver.path_field(value['identity_file'], 'identity_file'),
        'ticket_file': driver.path_field(value['ticket_file'], 'ticket_file'),
        'roots': [driver.hex32_field(root, 'roots') for root in roots],
        'runtime_root': runtime_root,
        'state_dir': state_dir,
        'bind': bind,
        'device': value['device'],
        'duration_seconds': driver.count_field(
            value.get('duration_seconds', DEFAULT_DURATION),
            30,
            MAX_DURATION,
            'duration_seconds',
        ),
        'bootstraps': bootstrap_field(value['bootstraps']),
        'tcp': None if tcp is None else tcp_field(tcp),
    }
    # The two optional sockets are validated after every pre-existing field, so an
    # already invalid config keeps its original refusal code.
    taken = []
    for name in ('exposure_listen', 'guest_bind'):
        listen = value.get(name)
        # A present-but-null socket is refused, not read as the absent field.
        require(
            listen is not None or name not in value,
            name.upper() + '_LITERAL_REQUIRED',
        )
        config[name] = listen
        if listen is not None:
            taken.append(listen_field(listen, name, parsed_binds, taken))
    return config


def physical_record(config):
    """Read-only record of the physical device; addresses and the permit are not ours."""
    links = json.loads(
        base.checked(['ip', '-j', 'link', 'show', 'dev', config['device']])
    )
    require(bool(links), 'PHYSICAL_DEVICE_MISSING')
    # No `/proc/<ppid>/ns/*` lookup: inside the new user namespace the parent is out of
    # reach, and the verified anchor fd already names this namespace.
    return {
        'netns_inode': os.stat('/proc/thread-self/ns/net').st_ino,
        'uid_map': Path('/proc/self/uid_map').read_text().split(),
        'device': config['device'],
        'links': links,
    }


READY_KEYS = (
    'node',
    'public',
    'network',
    'bind',
    'node_ipv4',
    'node_ipv6',
    'business_pid',
    'business_inode',
    'tun',
)


def native_ready(row, keeper):
    """Cross-check SDK readiness against its permit node and our owned keeper."""
    require(
        isinstance(row, dict) and row.get('event') == 'ready',
        'MEMBER_READY_EVENT_REQUIRED',
    )
    require(all(name in row for name in READY_KEYS), 'MEMBER_READY_SCHEMA')
    driver.hex32_field(row['node'], 'node')
    driver.address_field(row['node_ipv4'], 'MEMBER_IPV4', NODE_PREFIXES[0])
    driver.address_field(row['node_ipv6'], 'MEMBER_IPV6', NODE_PREFIXES[1])
    require(row['business_inode'] == keeper['inode'], 'MEMBER_KEEPER_MISMATCH')
    require(row['business_pid'] == keeper['pid'], 'MEMBER_KEEPER_PID_MISMATCH')
    require(row['tun'] == TUN, 'MEMBER_TUN_MISMATCH')
    return {key: row[key] for key in READY_KEYS}


def member_json(config, keeper, duration):
    """The SDK `member-native` config; keeper facts and the Exposure gate are ours."""
    require(
        config['duration_seconds'] < duration <= MAX_SDK_DURATION,
        'RUNTIME_DURATION',
    )
    sdk = {
        'identity_file': str(config['identity_file']),
        'ticket_file': str(config['ticket_file']),
        'roots': config['roots'],
        'state_dir': str(config['state_dir']),
        'bind': config['bind'],
        'scope': 'native',
        'business_pid': keeper['pid'],
        'business_inode': keeper['inode'],
        'initialize': True,
        'duration_seconds': duration,
        # The SDK's own Exposure gate opens only for a declared listen socket; absent,
        # the previous closed gate is unchanged.
        'exposure_enabled': config['exposure_listen'] is not None,
        'bootstraps': config['bootstraps'],
    }
    if config['guest_bind'] is not None:
        # The SDK parses, binds and authorizes its own Guest socket; we open nothing.
        sdk['guest_bind'] = config['guest_bind']
    if config['tcp'] is not None:
        sdk['tcp'] = config['tcp']
    return sdk


def configure_tun(info, ready):
    """Configure only the owned keeper namespace, at the addresses the SDK reported."""
    for command in (
        ['address', 'add', ready['node_ipv4'] + '/32', 'dev', TUN],
        ['-6', 'address', 'add', ready['node_ipv6'] + '/128', 'dev', TUN, 'nodad'],
        ['link', 'set', TUN, 'up'],
    ):
        base.checked(base.ns_command(info, 'ip', *command))
    owned = json.loads(
        base.checked(base.ns_command(info, 'ip', '-j', 'address', 'show', 'dev', TUN))
    )
    observed = {
        row['local'] for interface in owned for row in interface.get('addr_info', [])
    }
    require(
        {ready['node_ipv4'], ready['node_ipv6']} <= observed,
        'OWNED_M6TUN_ADDRESS_MISSING',
    )
    return sorted(observed)


def coordinate(config_path, anchor_fd=None):
    resolved = None
    anchor = None
    anchor_closed = False
    try:
        config = driver.load_config(config_path, member_config)
        resolved = driver.chosen_anchor(anchor_fd)
        driver.require_user_namespace()
        anchor = driver.anchor_netns(resolved)
        output = driver.prepare(config)
    except (OSError, RuntimeError) as error:
        # The anchor failure is reported, never caught and ignored.
        driver.emit(
            {'status': 'FAIL', 'reason': type(error).__name__ + ':' + str(error)}
        )
        return 1
    finally:
        # Validation is done either way; only the inode is carried forward, so the
        # inherited host handle is never left open across the session. The close receipt is
        # cached here because a later open() may reuse this fd number: only this probe
        # describes the anchor, never an unrelated descriptor that now shares it.
        if (
            isinstance(resolved, int)
            and not isinstance(resolved, bool)
            and resolved >= 3
        ):
            try:
                os.close(resolved)
            except OSError:
                pass
            anchor_closed = not driver._fd_open(resolved)
    base.COMMAND_LOG = output / 'commands.jsonl'
    holder = str(Path(base.__file__).resolve())
    duration = config['duration_seconds'] + RUNTIME_TAIL
    report = {
        'scope': 'native Mesh member harness entry, not component acceptance',
        'status': 'FAIL',
        'public_deployment_allowed': False,
        'authenticated': False,
        'driver_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        'base_driver_sha256': hashlib.sha256(
            Path(base.__file__).read_bytes()
        ).hexdigest(),
        'started_unix': time.time(),
        'runtime_duration_seconds': duration,
        'physical_netns_fd': resolved,
        'physical_netns_fd_closed': anchor_closed,
        'physical_netns_inode': anchor,
        'device': config['device'],
        'bind': config['bind'],
        'bootstraps': len(config['bootstraps']),
        'tcp_configured': config['tcp'] is not None,
        # Derived, never caller-supplied: the gate opens exactly for a declared socket.
        'exposure_enabled': config['exposure_listen'] is not None,
        'exposure_listen': config['exposure_listen'],
        'guest_bind': config['guest_bind'],
        'runtime_root': str(config['runtime_root']),
        'state_dir': str(config['state_dir']),
        'keeper': None,
        'member_ready': None,
        'backend': None,
        'backend6': None,
        'member_command_errors': [],
        'guest_transfers': [],
        'transfer_errors': [],
        'cleanup': [],
    }
    actors = []

    def interrupted(signum, frame):
        raise KeyboardInterrupt(f'bounded member harness signal {signum}')

    signal.signal(signal.SIGTERM, interrupted)
    signal.signal(signal.SIGALRM, interrupted)
    # Bounded work phase; guarded_cleanup clears the alarm so its own bounded waits (Member
    # stop, then both backends, then keeper) still run inside the same budget.
    signal.alarm(WORK_BOUND)
    try:
        report['physical'] = physical_record(config)
        keeper = base.Actor(
            ['unshare', '--net', '--', sys.executable, '-B', holder, '--hold'],
            output,
            'keeper',
        )
        actors.append(keeper)
        info = keeper.wait()
        report['keeper'] = info
        require(
            info['inode'] != report['physical']['netns_inode'],
            'KEEPER_NETNS_NOT_DISTINCT',
        )
        # Only the owned keeper namespace is configured; the physical one is never touched.
        base.checked(base.ns_command(info, 'ip', 'link', 'set', 'lo', 'up'))
        sdk_path = config['runtime_root'] / 'member.json'
        sdk_path.write_text(json.dumps(member_json(config, info, duration)))
        sdk_path.chmod(0o600)
        member = base.Actor(
            [
                str(config['binary']),
                'member-native',
                str(sdk_path),
                str(config['permit']),
            ],
            output,
            'member',
        )
        actors.append(member)
        ready = native_ready(member.wait('ready', timeout=START_TIMEOUT), info)
        report['member_ready'] = ready
        report['owned_addresses'] = configure_tun(info, ready)
        backends = {}
        for name, address in (
            ('backend', ready['node_ipv4']),
            ('backend6', ready['node_ipv6']),
        ):
            actor = base.Actor(
                base.ns_command(
                    info,
                    sys.executable,
                    '-B',
                    holder,
                    '--backend',
                    address,
                    str(BACKEND_PORT),
                    BACKEND_LABEL,
                ),
                output,
                name,
            )
            actors.append(actor)
            backends[name] = actor
            report[name] = {
                'pid': actor.process.pid,
                'address': f'{address}:{BACKEND_PORT}',
                'label': BACKEND_LABEL,
                'window_seconds': driver.BACKEND_WINDOW,
                'event': actor.wait('backend_ready', timeout=BACKEND_TIMEOUT),
            }
        driver.emit(
            {
                'event': 'native_mesh_member_ready',
                'scope': report['scope'],
                'member': ready,
                'keeper': {'pid': info['pid'], 'inode': info['inode']},
                'backend': report['backend'],
                'backend6': report['backend6'],
                'bootstraps': len(config['bootstraps']),
                'tcp_configured': config['tcp'] is not None,
                'exposure_enabled': report['exposure_enabled'],
                'exposure_listen': config['exposure_listen'],
                'guest_bind': config['guest_bind'],
                'uid_map': Path('/proc/self/uid_map').read_text().split(),
                'physical': {
                    'anchor_fd': resolved,
                    'anchor_inode': anchor,
                    'anchor_fd_closed': report['physical_netns_fd_closed'],
                    'netns_inode': report['physical']['netns_inode'],
                    'device': config['device'],
                    'bind': config['bind'],
                },
                'runtime_root': str(config['runtime_root']),
                'state_dir': str(config['state_dir']),
                'runtime_duration_seconds': duration,
                'public_deployment_allowed': False,
            }
        )

        deadline = time.monotonic() + config['duration_seconds']
        reader = driver.LineReader(sys.stdin)

        def check():
            running = [('keeper', keeper), ('member', member), *backends.items()]
            for name, actor in running:
                if actor.process.poll() is not None:
                    report['termination'] = name + '_exited'
                    raise RuntimeError(name.upper() + '_EXITED_EARLY')

        def handler(line):
            try:
                command = json.loads(line)
            except ValueError:
                command = None
            if not isinstance(command, dict):
                driver.emit(
                    {'event': 'member_harness_error', 'reason': 'MALFORMED_COMMAND'}
                )
                return None
            operation = command.get('op')
            if operation == 'stop':
                return 'stop'
            if operation == 'guest_transfer':
                if config['guest_bind'] is None:
                    driver.emit({'event': 'member_harness_error', 'reason': 'GUEST_DISABLED'})
                    return None
                return driver.transfer(member, info, command, report, deadline)
            # `status` is the SDK's own status read and stays local; `member_status` is the
            # same command with its op renamed, so the SDK only ever receives `status`.
            # Every other op is the existing strict whitelist or refused locally: no shell,
            # no internal call, no new protocol, no caller-supplied address or argv.
            if operation == 'status':
                driver.relay(
                    member,
                    {'op': 'status'},
                    'status',
                    timeout=max(0.0, deadline - time.monotonic()),
                )
                return None
            observation_events = {'stun': 'stun_started', 'stun_status': 'stun_status'}
            if (
                operation not in driver.FORWARD_OPS
                and operation not in observation_events
            ):
                driver.emit(
                    {
                        'event': 'member_harness_error',
                        'reason': 'MANAGEMENT_COMMAND_NOT_ALLOWED',
                    }
                )
                return None
            expected = (
                observation_events[operation]
                if operation in observation_events
                else driver.forwardable(command)
            )
            if operation == 'member_status':
                require(set(command) == {'op'}, 'MEMBER_STATUS_KEYS')
                command = {'op': 'status'}
            # The relay never waits past the remaining coordinator window.
            row = driver.relay(
                member,
                command,
                expected,
                timeout=max(0.0, deadline - time.monotonic()),
            )
            if row.get('event') == 'command_error':
                report['member_command_errors'].append(row.get('reason'))
            return 'forward'

        (
            report['termination'],
            report['received_lines'],
            report['forwarded_commands'],
        ) = driver.run_commands(reader, deadline, handler, check)
        # This harness never claims authentication or a business PASS of its own.
        report['status'] = driver.harness_status(
            report['member_command_errors'] + report['transfer_errors'], report['forwarded_commands']
        )
    except KeyboardInterrupt as error:
        report['status'] = 'FAIL_INTERRUPTED'
        report['reason'] = str(error)
    except (
        OSError,
        RuntimeError,
        ValueError,
        driver.queue.Empty,
        subprocess.SubprocessError,
    ) as error:
        report['reason'] = type(error).__name__ + ':' + str(error)
        report['status'] = 'FAIL'
    finally:
        driver.guarded_cleanup(actors, report, output, driver.MEMBER_ROLES)
    driver.emit(
        {
            'status': report['status'],
            'result': str(output / 'result.json'),
            'reason': report.get('reason'),
            'termination': report.get('termination'),
            'received_lines': report.get('received_lines'),
            'forwarded_commands': report.get('forwarded_commands'),
            'member_command_errors': report.get('member_command_errors'),
            'guest_transfers': report.get('guest_transfers'),
            'transfer_errors': report.get('transfer_errors'),
            'member_ready': report.get('member_ready'),
            'bootstraps': report['bootstraps'],
            'tcp_configured': report['tcp_configured'],
            'exposure_enabled': report['exposure_enabled'],
            'exposure_listen': report['exposure_listen'],
            'guest_bind': report['guest_bind'],
            'physical_netns_fd_closed': report['physical_netns_fd_closed'],
            'authenticated': False,
        }
    )
    # Only the two clean harness outcomes are exit 0, and neither claims acceptance.
    return 0 if report['status'] in driver.CLEAN_STATUSES else 1


def self_test():
    canonical = {
        'binary': '/opt/mesh-lab',
        'permit': '/run/m6/member.permit',
        'identity_file': '/run/m6/member.id',
        'ticket_file': '/run/m6/member.ticket',
        'roots': ['59' * 32],
        'runtime_root': '/run/m6/member-root',
        'state_dir': '/run/m6/member-root/member-state',
        'bind': ['172.29.64.98:47821'],
        'device': DEVICES[3],
        'bootstraps': [],
    }
    config = member_config(json.loads(json.dumps(canonical)))
    assert config['bind'] == canonical['bind'] and config['bootstraps'] == []
    assert bind_field(['192.168.1.133:47817', '[240e:390:a84:2d20::3]:47817']) == [
        '192.168.1.133:47817',
        '[240e:390:a84:2d20::3]:47817',
    ]
    assert config['tcp'] is None and config['duration_seconds'] == DEFAULT_DURATION
    assert config['device'] == DEVICES[3]
    assert config['exposure_listen'] is None and config['guest_bind'] is None
    assert MAX_DURATION == 90 and WORK_BOUND == base.DEADLINE == 180
    assert MAX_DURATION + RUNTIME_TAIL <= base.DEADLINE
    assert MAX_DURATION + RUNTIME_TAIL <= MAX_SDK_DURATION

    # Static bootstraps and the SDK's own tcp object are passed through verbatim.
    bootstraps = [
        {
            'ticket_file': '/run/m6/peer.ticket',
            'endpoints': ['172.29.64.97:47821', '[fd42:6::1]:47821'],
        }
    ]
    tcp = {
        'listen': ['172.29.64.98:47811'],
        'dial': [
            {
                'peer': 'ab' * 32,
                'source': '172.29.64.98:47812',
                'endpoint': '172.29.64.97:47811',
            }
        ],
    }
    passthrough = member_config({**canonical, 'bootstraps': bootstraps, 'tcp': tcp})
    assert passthrough['bootstraps'] == bootstraps
    assert passthrough['tcp'] == tcp
    assert member_json(passthrough, {'pid': 4242, 'inode': 77}, 90) == {
        'identity_file': '/run/m6/member.id',
        'ticket_file': '/run/m6/member.ticket',
        'roots': ['59' * 32],
        'state_dir': '/run/m6/member-root/member-state',
        'bind': canonical['bind'],
        'scope': 'native',
        'business_pid': 4242,
        'business_inode': 77,
        'initialize': True,
        'duration_seconds': 90,
        'exposure_enabled': False,
        'bootstraps': bootstraps,
        'tcp': tcp,
    }
    without_tcp = member_json(config, {'pid': 4242, 'inode': 77}, 90)
    assert 'tcp' not in without_tcp and 'guest_bind' not in without_tcp
    assert without_tcp['exposure_enabled'] is False
    assert without_tcp['duration_seconds'] == 90

    # The work hub is now a permitted physical device; the anchor and the Native permit
    # still decide independently whether that device is really usable.
    assert 'ens18' in DEVICES
    assert member_config({**canonical, 'device': 'ens18'})['device'] == 'ens18'

    # The two optional sockets are exact literals on an IP that `bind` already names.
    # The Exposure socket may be the device's own IPv6 address, but only when that IP is
    # itself one of the configured binds; the Guest socket is handed to the SDK verbatim.
    optional = member_config(
        {
            **canonical,
            'bind': ['192.168.1.133:47821', '[240e:390:a84:2d20::3]:47821'],
            'exposure_listen': '[240e:390:a84:2d20::3]:47822',
            'guest_bind': '192.168.1.133:47823',
        }
    )
    assert optional['exposure_listen'] == '[240e:390:a84:2d20::3]:47822'
    assert optional['guest_bind'] == '192.168.1.133:47823'
    optional_sdk = member_json(optional, {'pid': 4242, 'inode': 77}, 90)
    assert optional_sdk['exposure_enabled'] is True
    assert optional_sdk['guest_bind'] == '192.168.1.133:47823'
    # A declared Exposure socket alone opens the same SDK gate and still leaves Guest
    # closed.
    exposure_only = member_json(
        member_config({**canonical, 'exposure_listen': '172.29.64.98:47822'}),
        {'pid': 4242, 'inode': 77},
        90,
    )
    assert exposure_only['exposure_enabled'] is True
    assert 'guest_bind' not in exposure_only
    # A Guest bind on its own is passed through and leaves the Exposure gate closed.
    guest_only = member_config({**canonical, 'guest_bind': '172.29.64.98:47823'})
    assert guest_only['exposure_listen'] is None
    assert guest_only['guest_bind'] == '172.29.64.98:47823'
    guest_only_sdk = member_json(guest_only, {'pid': 4242, 'inode': 77}, 90)
    assert guest_only_sdk['exposure_enabled'] is False
    # Two different literal sockets on one device are accepted; the same tuple twice is
    # not.
    shared_ports = member_config(
        {
            **canonical,
            'exposure_listen': '172.29.64.98:47822',
            'guest_bind': '172.29.64.98:47823',
        }
    )
    assert shared_ports['exposure_listen'] == '172.29.64.98:47822'
    assert shared_ports['guest_bind'] == '172.29.64.98:47823'
    for bad in (DEFAULT_DURATION, MAX_SDK_DURATION + 1):
        try:
            member_json(config, {'pid': 4242, 'inode': 77}, bad)
        except RuntimeError as caught:
            assert 'RUNTIME_DURATION' in str(caught), caught
        else:
            raise AssertionError(f'accepted runtime duration {bad}')

    endpoint = '/run/m6/peer.ticket'
    peer = {'ticket_file': endpoint, 'endpoints': ['172.29.64.97:47821']}
    for change in (
        {'unknown': 1},
        # Caller-supplied namespace facts are never accepted; our own keeper supplies them.
        {'business_pid': 1},
        {'business_inode': 1},
        # The anchor is a CLI/inherited fd only; a config key would be a second source.
        {'physical_netns_fd': 9},
        {'exposure_enabled': True},
        {'scope': 'native'},
        {'binary': 'opt/mesh-lab'},
        {'permit': '/'},
        {'identity_file': 'member.id'},
        {'ticket_file': 'member.ticket'},
        {'device': 'eth0'},
        {'device': 'lo'},
        {'device': 'tailscale0'},
        {'bind': []},
        {'bind': '172.29.64.98:47821'},
        {'bind': ['0.0.0.0:47821']},
        {'bind': ['[::]:47821']},
        {'bind': ['172.29.64.98:0']},
        {'bind': ['172.29.64.98:47818']},
        {'bind': ['172.29.64.98']},
        {'bind': ['member.example:47821']},
        {'bind': [f'172.29.64.{index}:47821' for index in range(5)]},
        {'roots': []},
        {'roots': [1]},
        {'roots': ['59' * 32] * 5},
        {'roots': ['AA' * 32]},
        {'state_dir': '/run/other/member-state'},
        {'state_dir': '/run/m6/member-root'},
        {'runtime_root': '/run/other'},
        {'duration_seconds': 29},
        {'duration_seconds': MAX_DURATION + 1},
        {'duration_seconds': True},
        {'bootstraps': 'x'},
        {'bootstraps': [peer] * 5},
        {'bootstraps': [{**peer, 'ticket_file': 'peer.ticket'}]},
        {'bootstraps': [{**peer, 'endpoints': []}]},
        {'bootstraps': [{**peer, 'endpoints': ['172.29.64.97']}]},
        {'bootstraps': [{**peer, 'endpoints': ['0.0.0.0:47821']}]},
        {'bootstraps': [{**peer, 'endpoints': ['peer:47821']}]},
        {'bootstraps': [{**peer, 'endpoints': ['172.29.64.1:47821'] * 5}]},
        {'bootstraps': [{**peer, 'extra': 1}]},
        {'tcp': 'x'},
        {'tcp': {}},
        {'tcp': {'listen': ['172.29.64.98:47811']}},
        {'tcp': {'dial': []}},
        {'tcp': {'listen': [], 'dial': [], 'extra': []}},
        {'tcp': {'listen': [1], 'dial': []}},
        {'tcp': {'listen': ['172.29.64.98:47811'] * 5, 'dial': []}},
        # The optional sockets stay exact literals on an already bound IP;
        # `exposure_enabled` itself is never a caller key.
        {'exposure_listen': ''},
        {'exposure_listen': None},
        {'guest_bind': None},
        {'exposure_listen': '', 'exposure_enabled': True},
        {'exposure_listen': '0.0.0.0:47822'},
        {'exposure_listen': '[::]:47822'},
        {'exposure_listen': 'campus.example:47822'},
        {'exposure_listen': '172.29.64.99:47822'},
        {'exposure_listen': '172.29.64.98:0'},
        {'exposure_listen': '172.29.64.98:65536'},
        {'exposure_listen': '172.29.64.98:47818'},
        {'exposure_listen': '172.29.64.98'},
        {'exposure_listen': '172.29.64.98:47821'},
        {'exposure_listen': '172.29.64.98: 47822'},
        {'exposure_listen': '172.29.64.98:47822 '},
        {'exposure_listen': '[240e:390:a84:2d20::3]:47822'},
        {'exposure_listen': ['172.29.64.98:47822']},
        {'guest_bind': '[240e:390:a84:2d20::3]:47823'},
        {'guest_bind': ''},
        {'guest_bind': '[::]:47823'},
        {'guest_bind': 'member.example:47823'},
        {'guest_bind': '172.29.64.97:47823'},
        {'guest_bind': '172.29.64.98:47821'},
        {'guest_bind': '172.29.64.98:47823:1'},
        {'exposure_listen': '172.29.64.98:47822', 'guest_bind': '172.29.64.98:47822'},
    ):
        try:
            member_config({**canonical, **change})
        except RuntimeError:
            continue
        raise AssertionError(f'accepted member config {change}')
    for missing in MEMBER_REQUIRED:
        changed = {key: value for key, value in canonical.items() if key != missing}
        try:
            member_config(changed)
        except RuntimeError:
            continue
        raise AssertionError(f'accepted member config without {missing}')

    # The inherited anchor: exactly one source, and a member never runs without one.
    assert driver.chosen_anchor(5) == 5
    try:
        driver.chosen_anchor(None)
    except RuntimeError as caught:
        assert 'PHYSICAL_NETNS_FD_REQUIRED' in str(caught), caught
    else:
        raise AssertionError('accepted a member without a physical anchor')
    try:
        driver.chosen_anchor(5, 6)
    except RuntimeError as caught:
        assert 'PHYSICAL_NETNS_FD_AMBIGUOUS' in str(caught), caught
    else:
        raise AssertionError('accepted two anchor sources')

    # The SDK's own readiness must agree with the owned keeper and the owned prefixes.
    keeper = {'pid': 4242, 'inode': 77}
    ready = {
        'event': 'ready',
        'node': 'ac' * 32,
        'public': 'bd' * 32,
        'network': '5a' * 32,
        'bind': canonical['bind'],
        'node_ipv4': '172.29.64.98',
        'node_ipv6': 'fd42:6::fffa:a1dc:9aac:4062',
        'business_pid': 4242,
        'business_inode': 77,
        'tun': TUN,
    }
    verified = native_ready(ready, keeper)
    assert verified['node_ipv4'] == ready['node_ipv4'] and verified['tun'] == TUN
    assert verified['business_inode'] == keeper['inode']
    for change in (
        {'event': 'stopping'},
        {'node': 'AC' * 32},
        {'node': None},
        {'node_ipv4': '10.0.0.1'},
        {'node_ipv6': 'fd42:7::1'},
        {'node_ipv4': None},
        {'business_inode': 78},
        {'business_pid': 1},
        {'tun': 'm6guest0'},
    ):
        try:
            native_ready({**ready, **change}, keeper)
        except RuntimeError:
            continue
        raise AssertionError(f'accepted native ready {change}')

    # Only the two clean harness outcomes exit 0, and neither claims acceptance.
    assert driver.harness_status([], 0) == 'READY_ONLY_NOT_ACCEPTED'
    assert driver.harness_status([], 1) == 'STOPPED_HARNESS_NOT_ACCEPTED'
    assert driver.harness_status(['EXPOSURE_DISABLED'], 1) == (
        'HARNESS_MEMBER_COMMAND_ERRORS'
    )
    assert driver.CLEAN_STATUSES == (
        'READY_ONLY_NOT_ACCEPTED',
        'STOPPED_HARNESS_NOT_ACCEPTED',
    )
    assert [role for role, *_ in driver.MEMBER_ROLES] == [
        'member',
        'backend',
        'backend6',
        'keeper',
    ]
    # The SDK's own admin whitelist is reused, not re-declared here.
    assert driver.forwardable({'op': 'member_status'}) == 'status'
    # The existing Exposure and Guest operations are already forwarded; the two optional
    # sockets add neither a new operation nor a new argument.
    for operation, event in (
        ('exposure_lease', 'exposure_lease'),
        ('expose', 'exposed'),
        ('exposure_status', 'exposure_status'),
        ('stop_exposure', 'exposure_stopped'),
        ('guest_status', 'guest_host_status'),
        ('guest_grant', 'guest_grant'),
    ):
        assert driver.forwardable({'op': operation}) == event
    for bad in ({'op': 'rm -rf /'}, {'op': 1}, [], 'status'):
        try:
            driver.forwardable(bad)
        except RuntimeError:
            continue
        raise AssertionError(f'forwarded {bad!r}')

    source = ast.parse(Path(__file__).read_text())
    limit = next(
        node.lineno
        for node in source.body
        if isinstance(node, ast.FunctionDef) and node.name == 'self_test'
    )
    require(
        not any(
            isinstance(node, ast.Assert) and node.lineno < limit
            for node in ast.walk(source)
        ),
        'RUNTIME_ASSERT_CAN_BE_OPTIMIZED_AWAY',
    )
    # The real nested handler delegates only an explicitly enabled Guest local flow.
    from types import SimpleNamespace
    tree = ast.parse(Path(__file__).read_text())
    handler = next(node for node in ast.walk(tree)
                   if isinstance(node, ast.FunctionDef) and node.name == 'handler')
    calls, emitted = [], []
    fake_driver = SimpleNamespace(transfer=lambda *args: calls.append(args),
                                  emit=lambda row: emitted.append(row))
    values = {'json': json, 'driver': fake_driver, 'config': {'guest_bind': None},
              'member': object(), 'info': {'pid': 123}, 'report': {}, 'deadline': 99}
    exec(compile(ast.Module(body=[handler], type_ignores=[]), '<handler-self-test>', 'exec'), values)
    transfer_command = {'op': 'guest_transfer', 'ipv6': True, 'bytes': 65536}
    values['handler'](json.dumps(transfer_command))
    assert not calls and emitted[-1]['reason'] == 'GUEST_DISABLED'
    values['config']['guest_bind'] = '[::1]:47823'
    values['handler'](json.dumps(transfer_command))
    assert len(calls) == 1 and calls[0] == (values['member'], values['info'],
                                          transfer_command, values['report'], 99)
    print('SELF_TEST PASS')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--self-test', action='store_true')
    parser.add_argument('--member', type=Path, metavar='CONFIG')
    parser.add_argument(
        '--physical-netns-fd',
        type=int,
        metavar='FD',
        help='inherited read-only netns fd opened before `unshare --user`',
    )
    args = parser.parse_args()
    if args.self_test:
        self_test()
        return 0
    if args.member is None:
        parser.error('explicit --member CONFIG or --self-test needed')
    return coordinate(args.member, args.physical_netns_fd)


if __name__ == '__main__':
    raise SystemExit(main())
