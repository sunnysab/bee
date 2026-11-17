#!/usr/bin/env python3
"""Bounded physical native Guest coordinator; never three-network acceptance.

One role and one pure `--self-test`; no role argument is silently defaulted:

  `--guest CONFIG --physical-netns-fd FD` is started by the operator inside a new
  `unshare --user` (without `--net`) from the external host's original network
  namespace. The inherited fd is the only proof of that namespace, because a new user
  namespace cannot read `/proc/<ppid>/ns/net`.

  Inside that user namespace this role creates exactly one sibling owned business
  network namespace (the keeper). Only that namespace is configured: `lo` up and the
  existing Guest backend on `127.0.0.1:8443`. No host TUN, route, address, firewall or
  sysctl is touched; the Guest's own `m6guest0` TUN is created by the unchanged SDK
  `guest-native` role inside the same owned namespace.

  The physical pair comes from exactly one of two fixed scopes, never from a caller
  argument. Omitting `physical_scope` keeps the original same-campus pair: the external
  host opens both carriers to the campus Guest relay port. `physical_scope=home-ipv6`
  runs the Guest on the campus host and opens both carriers from the campus global IPv6
  to the home hub's global IPv6, because the campus firewall refuses inbound carriers;
  that is why every carrier is opened by the Guest in both scopes. Neither scope widens
  the device, addresses, ports or directions, and neither changes a router, firewall,
  route or default.

  `guest_coordinator_ready` reports the keeper, the already-closed physical anchor, the
  selected scope and the backend window. It is readiness only: this harness never claims
  Guest authentication or a business PASS, and only the parent may decide the component
  outcome from the real SDK events, the application digests/FINs and the cleanup receipt.

Reuse, not replacement: the anchor validation, bounded `LineReader`/`run_commands`,
`stop_role`/`lifecycle`/`guarded_cleanup` and the physical snapshot all come from the
existing `m6-native-campus.py`; `Actor`, `checked`, `ns_command`, `backend` and the
56-byte verifier come from `m6-vip.py`; the fixed `LOCAL` service id, the owned-leaf
guards and the bounded application client come from `m6-guest.py`. Nothing here
re-implements the Guest protocol, a proxy, a TUN or its own command reader.
"""

import argparse
import hashlib
import importlib.util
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

# Frozen physical scopes. The default stays the same-campus pair: the Guest's two
# carriers start on the external host and every one of them ends on the campus host's
# single Guest relay port. The cross-network scope runs the Guest on the campus host and
# has it open both carriers to the home hub's global IPv6, because the campus firewall
# refuses inbound carriers; no router, firewall or route is changed for either scope.
DEVICE = driver.DEVICE
EXTERNAL = driver.EXTERNAL
EXTERNAL_IP = EXTERNAL
PEER = driver.GUEST_BIND
SOURCE_FORWARD = EXTERNAL + ':47822'
SOURCE_REVERSE = EXTERNAL + ':47824'
# `LOCAL_ADDRESS` is the address this role's own physical device must actually have;
# `HOME_PEER` is the peer both carriers are opened to, never a listener we open.
LOCAL_ADDRESS = driver.CAMPUS_IPV6
HOME_PEER = '[' + driver.HOME_IPV6 + ']:47823'
HOME_SOURCE_FORWARD = '[' + LOCAL_ADDRESS + ']:47822'
HOME_SOURCE_REVERSE = '[' + LOCAL_ADDRESS + ']:47824'
SCOPE_CAMPUS = 'campus'
SCOPE_HOME_IPV6 = 'home-ipv6'
DEFAULT_SCOPE = SCOPE_CAMPUS
# Each scope fixes its device, the one address that must be on that device, the single peer
# and the two carrier sources in capability order. The Guest still opens every carrier
# itself, and no scope accepts an arbitrary target.
SCOPES = {
    SCOPE_CAMPUS: {
        'name': SCOPE_CAMPUS,
        'device': DEVICE,
        'address': EXTERNAL_IP,
        'missing': 'EXTERNAL_ADDRESS_NOT_ON_DEVICE',
        'peer': PEER,
        'sources': (SOURCE_FORWARD, SOURCE_REVERSE),
        'report': 'physical same-campus native Guest component, '
        'not three-network A11-A15 acceptance',
    },
    SCOPE_HOME_IPV6: {
        'name': SCOPE_HOME_IPV6,
        'device': DEVICE,
        'address': LOCAL_ADDRESS,
        'missing': 'CAMPUS_IPV6_NOT_ON_DEVICE',
        'peer': HOME_PEER,
        'sources': (HOME_SOURCE_FORWARD, HOME_SOURCE_REVERSE),
        'report': 'physical cross-network IPv6 native Guest component, '
        'not three-network A11-A15 acceptance',
    },
}
# `m6-guest.py` owns the local service id and the owned-leaf guards; this coordinator
# never re-derives them. `guest-backend` there accepts only 127.0.0.1:8443.
LOCAL = '73' * 16
BACKEND_IP = '127.0.0.1'
BACKEND_PORT = 8443
GUEST_BACKEND = f'{BACKEND_IP}:{BACKEND_PORT}'
# The Guest's forward leaf reaches a Member application on the fixed Member port; its
# reverse leaf's carrier ends on the peer's Guest relay port 47823 via `PEER`/`HOME_PEER`.
MEMBER_PORT = driver.BACKEND_PORT
MAX_TRANSFER = driver.MAX_TRANSFER
CAPABILITIES = 2
MAX_BUNDLE = 8 * 1024
# The Guest's own readiness arrives only after both capabilities negotiated a carrier.
START_TIMEOUT = 45
# The SDK accepts at most 900s; the coordinator window is clamped well inside it so the
# graceful stop path, not the SDK's own expiry, ends the session.
DEFAULT_DURATION = 60
MAX_DURATION = 90
MAX_GUEST_DURATION = 900
CLEAN_STATUSES = ('READY_ONLY_NOT_ACCEPTED', 'STOPPED_HARNESS_NOT_ACCEPTED')
# Cleanup order: the Guest first (it owns the TUN inside the keeper namespace), then the
# application backend, then the keeper. The Guest's console replies `stopping` to `stop`
# and ends with `guest_stopped` where a Member ends with `stopped`; that terminal event is
# checked because a Guest can exit zero without having finished its own cleanup.
ROLES = (
    ('guest', 'stopping', 'guest_stopped'),
    ('guest-backend', None, None),
    ('keeper', None, None),
)
GUEST_KEYS = {
    'binary',
    'permit',
    'identity_file',
    'runtime_root',
    'state_dir',
    'network',
    'roots',
    'guest_id',
    'guest_public',
    'device',
    'physical_scope',
    'duration_seconds',
    'physical_netns_fd',
}
GUEST_REQUIRED = tuple(
    GUEST_KEYS - {'physical_scope', 'duration_seconds', 'physical_netns_fd'}
)
# The only SDK commands this coordinator forwards. `policy` is included exactly so the
# Guest's real `GUEST_COMMAND_NOT_ALLOWED` refusal can be observed, never faked here.
GUEST_FORWARD = {
    'status': 'guest_status',
    'stop_cap': 'guest_cap_stopped',
    'policy': 'policy',
}


def harness_status(sdk_errors, transfer_errors, started):
    """The harness reports what it did, never a Guest authentication or business result.

    Only the parent decides the component outcome from the real SDK events, the
    application digests/FINs and the cleanup receipt. A rejected SDK command or a failed
    transfer is its own non-clean status, and a ready-but-unstarted session stays
    `READY_ONLY`.
    """
    if sdk_errors or transfer_errors:
        return 'HARNESS_GUEST_COMMAND_ERRORS'
    return 'STOPPED_HARNESS_NOT_ACCEPTED' if started else 'READY_ONLY_NOT_ACCEPTED'


def scope_field(value):
    """One explicit fixed scope name; the caller supplies the same-campus default."""
    require(
        isinstance(value, str) and value in SCOPES,
        'PHYSICAL_SCOPE_REQUIRED',
    )
    return value


def physical_scope(config):
    """The one fixed scope descriptor the config selected."""
    return SCOPES[config['physical_scope']]


def guest_config(value):
    """The bounded Guest config; only the config keys the SDK work needs are parsed."""
    require(isinstance(value, dict), 'CONFIG_OBJECT_REQUIRED')
    require(set(value) <= GUEST_KEYS, 'UNKNOWN_CONFIG_KEY')
    for name in GUEST_REQUIRED:
        require(name in value, 'CONFIG_FIELD_REQUIRED:' + name)
    roots = value['roots']
    require(isinstance(roots, list) and 1 <= len(roots) <= 4, 'ROOT_COUNT')
    # The scope, not the config, decides the device: an unknown name is refused here and
    # a device outside the selected scope is refused before any namespace is opened.
    scope = (
        scope_field(value['physical_scope'])
        if 'physical_scope' in value
        else DEFAULT_SCOPE
    )
    require(
        value['device'] == SCOPES[scope]['device'],
        'PHYSICAL_DEVICE_REQUIRED',
    )
    runtime_root = driver.path_field(value['runtime_root'], 'runtime_root')
    state_dir = driver.path_field(value['state_dir'], 'state_dir')
    require(state_dir.parent == runtime_root, 'STATE_OUTSIDE_RUNTIME_ROOT')
    return {
        'binary': driver.path_field(value['binary'], 'binary'),
        'permit': driver.path_field(value['permit'], 'permit'),
        'identity_file': driver.path_field(value['identity_file'], 'identity_file'),
        'runtime_root': runtime_root,
        'state_dir': state_dir,
        'network': driver.hex32_field(value['network'], 'network'),
        'roots': [driver.hex32_field(root, 'roots') for root in roots],
        'guest_id': driver.hex32_field(value['guest_id'], 'guest_id'),
        'guest_public': driver.hex32_field(value['guest_public'], 'guest_public'),
        'device': SCOPES[scope]['device'],
        'physical_scope': scope,
        'duration_seconds': driver.count_field(
            value.get('duration_seconds', DEFAULT_DURATION),
            30,
            MAX_DURATION,
            'duration_seconds',
        ),
        'physical_netns_fd': driver.netns_fd_field(value.get('physical_netns_fd')),
    }


def start_message(value, scope):
    """Exactly two capabilities with the selected scope's frozen sources.

    `bundle` stays opaque proof JSON. The order the parent sends is the order the SDK
    receives, and no field here can move a source, endpoint or local service: only the two
    exact addresses of the selected fixed scope are accepted, and only the reverse
    direction may name a local service and backend.
    """
    require(
        isinstance(value, dict) and set(value) == {'op', 'capabilities'},
        'GUEST_START_SCHEMA',
    )
    require(value['op'] == 'start', 'GUEST_START_SCHEMA')
    items = value['capabilities']
    require(isinstance(items, list) and len(items) == CAPABILITIES, 'GUEST_CAP_COUNT')
    started = []
    for index, item in enumerate(items):
        require(isinstance(item, dict), 'GUEST_CAP_SCHEMA')
        required = {'bundle', 'endpoint', 'source'}
        if index:
            required |= {'local_service', 'backend'}
        require(set(item) == required, 'GUEST_CAP_SCHEMA')
        require(isinstance(item['bundle'], dict), 'GUEST_BUNDLE_SCHEMA')
        require(len(json.dumps(item['bundle'])) <= MAX_BUNDLE, 'GUEST_BUNDLE_BUDGET')
        require(
            item['endpoint'] == scope['peer'],
            'FIXED_PHYSICAL_ENDPOINT_REQUIRED:endpoint',
        )
        expected = scope['sources'][index]
        require(
            item['source'] == expected,
            'FIXED_PHYSICAL_ENDPOINT_REQUIRED:source',
        )
        entry = {
            'bundle': item['bundle'],
            'endpoint': scope['peer'],
            'source': expected,
        }
        if index:
            require(item['local_service'] == LOCAL, 'GUEST_LOCAL_SERVICE_REQUIRED')
            require(item['backend'] == GUEST_BACKEND, 'GUEST_LOCAL_BACKEND_REQUIRED')
            entry['local_service'] = LOCAL
            entry['backend'] = GUEST_BACKEND
        started.append(entry)
    return started


def guest_ready(row, config, keeper, started):
    """Cross-check SDK readiness; carrier tuples below remain requested, not FD evidence."""
    require(isinstance(row, dict), 'GUEST_READY_SCHEMA')
    require(row.get('event') == 'guest_ready', 'GUEST_READY_EVENT_REQUIRED')
    require(row.get('guest') == config['guest_id'], 'GUEST_ID_MISMATCH')
    require(row.get('public') == config['guest_public'], 'GUEST_PUBLIC_MISMATCH')
    require(row.get('network') == config['network'], 'GUEST_NETWORK_MISMATCH')
    require(
        row.get('ordinary_member_node_created') is False,
        'GUEST_BECAME_ORDINARY_MEMBER',
    )
    require(row.get('business_inode') == keeper['inode'], 'GUEST_KEEPER_MISMATCH')
    require(row.get('business_pid') == keeper['pid'], 'GUEST_KEEPER_PID_MISMATCH')
    require(row.get('caps') == CAPABILITIES, 'GUEST_READY_CAP_COUNT')
    return {
        'guest': row['guest'],
        'public': row['public'],
        'network': row['network'],
        'tun': row.get('tun'),
        'business_pid': row.get('business_pid'),
        'business_inode': row.get('business_inode'),
        'caps': row['caps'],
        'ordinary_member_node_created': False,
        'capabilities': [
            {'source': entry['source'], 'endpoint': entry['endpoint']}
            for entry in started
        ],
    }


def guest_duration(config):
    return min(config['duration_seconds'] + 30, MAX_GUEST_DURATION)


def member_leaf(status, ipv6, port):
    """The Guest SDK's own Member-side address of one ready forward leaf.

    The Guest reaches the Member's application through the signed mapping the SDK reports
    on its direction-2 capability, so neither address nor port is ever caller supplied.
    """
    caps = status.get('caps') if isinstance(status, dict) else None
    require(isinstance(caps, list), 'GUEST_STATUS_SHAPE')
    target = next(
        (cap for cap in caps if cap.get('direction') == 2 and cap.get('port') == port),
        None,
    )
    require(target is not None, 'GUEST_DIRECTION_2_LEAF_REQUIRED')
    require(target.get('ready') is True, 'GUEST_LEAF_NOT_READY')
    return driver.ip_field(
        target.get('member6' if ipv6 else 'member4'), 'GUEST_LEAF_ADDRESS_MISSING'
    )


def sdk_command(guest, command, deadline, report):
    """One relayed Guest SDK command, bounded by the remaining coordinator window."""
    left = deadline - time.monotonic()
    if left <= 0:
        raise RuntimeError('COORDINATOR_DEADLINE')
    row = driver.relay(
        guest, command, GUEST_FORWARD[command['op']], timeout=max(0.0, left)
    )
    if row.get('event') == 'command_error':
        report['sdk_command_errors'].append(row.get('reason'))
    return row


def transfer(guest, keeper, command, report, deadline):
    """One owned-leaf application flow to the SDK's own Member address, never a caller one.

    `status` is authoritative for the mapping: only the ready forward leaf it reports
    decides which address this client may reach, and the remaining coordinator window
    bounds the subprocess. A rejection stays a recorded error, never a pass.
    """
    if guest is None:
        report['transfer_errors'].append('GUEST_NOT_STARTED')
        driver.emit({'event': 'guest_transfer_error', 'reason': 'GUEST_NOT_STARTED'})
        return
    try:
        ipv6, size = driver.transfer_request(command, 'transfer')
        status = sdk_command(guest, {'op': 'status'}, deadline, report)
        if status.get('event') == 'command_error':
            raise RuntimeError('GUEST_STATUS:' + str(status.get('reason')))
        address = member_leaf(status, ipv6, MEMBER_PORT)
        left = deadline - time.monotonic()
        if left <= 0:
            raise RuntimeError('COORDINATOR_DEADLINE')
        done = driver.run_transfer(keeper, address, MEMBER_PORT, size, timeout=left)
    except (
        OSError,
        RuntimeError,
        ValueError,
        subprocess.SubprocessError,
    ) as error:
        reason = type(error).__name__ + ':' + str(error)
        report['transfer_errors'].append(reason)
        driver.emit({'event': 'guest_transfer_error', 'reason': reason})
        return
    entry = {
        'ipv6': ipv6,
        'bytes': size,
        'client': address,
        'port': MEMBER_PORT,
        **done,
    }
    report['transfers'].append(entry)
    driver.emit({'event': 'guest_transfer', **entry})
    return


def coordinate(config_path, anchor_fd=None):
    resolved = None
    anchor = None
    try:
        config = driver.load_config(config_path, guest_config)
        resolved = driver.chosen_anchor(anchor_fd, config['physical_netns_fd'])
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
        if (
            isinstance(resolved, int)
            and not isinstance(resolved, bool)
            and resolved >= 3
        ):
            try:
                os.close(resolved)
            except OSError:
                pass
    driver.base.COMMAND_LOG = output / 'commands.jsonl'
    # `--hold` and the owned netns keeper live in the reused `m6-vip.py` sibling.
    holder = str(Path(driver.base.__file__).resolve())
    guest_client = str(Path(driver.__file__).with_name('m6-guest.py'))
    duration = guest_duration(config)
    scope = physical_scope(config)
    report = {
        'scope': scope['report'],
        'physical_scope': scope['name'],
        'peer': scope['peer'],
        'sources': list(scope['sources']),
        'status': 'FAIL',
        'public_deployment_allowed': False,
        'authenticated': False,
        'driver_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        'base_driver_sha256': hashlib.sha256(
            Path(driver.__file__).read_bytes()
        ).hexdigest(),
        'guest_client_sha256': hashlib.sha256(
            Path(guest_client).read_bytes()
        ).hexdigest(),
        'started_unix': time.time(),
        'guest_duration_seconds': duration,
        'physical_netns_fd': resolved,
        # A real cross-check of the bounded close above: `close()` errors are swallowed,
        # so this reports whether the anchor actually went away.
        'physical_netns_fd_closed': resolved is not None
        and not driver._fd_open(resolved),
        'physical_netns_inode': anchor,
        'device': config['device'],
        'network': config['network'],
        'roots': config['roots'],
        'guest_id': config['guest_id'],
        'guest_public': config['guest_public'],
        'runtime_root': str(config['runtime_root']),
        'state_dir': str(config['state_dir']),
        'keeper': None,
        'guest_backend': None,
        'guest_ready': None,
        'sdk_command_errors': [],
        'transfers': [],
        'transfer_errors': [],
        'cleanup': [],
    }
    actors = []
    guest = None
    started = {'guest': False}

    def interrupted(signum, frame):
        raise KeyboardInterrupt(f'bounded Guest coordinator signal {signum}')

    signal.signal(signal.SIGTERM, interrupted)
    signal.signal(signal.SIGALRM, interrupted)
    # The work phase is hard bounded; guarded_cleanup clears the alarm so its own bounded
    # waits (Guest stop, backend, keeper) still run inside the same budget.
    signal.alarm(driver.WORK_BOUND)
    try:
        report['physical'] = driver.physical_snapshot(
            config, scope['address'], scope['missing']
        )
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
        # Only the owned namespace is configured; the physical namespace is never touched.
        base.checked(base.ns_command(info, 'ip', 'link', 'set', 'lo', 'up'))
        backend = base.Actor(
            base.ns_command(
                info,
                sys.executable,
                '-B',
                guest_client,
                '--backend',
                BACKEND_IP,
                str(BACKEND_PORT),
                'guest-backend',
            ),
            output,
            'guest-backend',
        )
        actors.append(backend)
        report['guest_backend'] = {
            'pid': backend.process.pid,
            'address': GUEST_BACKEND,
            'window_seconds': driver.BACKEND_WINDOW,
            'event': backend.wait('backend_ready', timeout=15),
        }
        driver.emit(
            {
                'event': 'guest_coordinator_ready',
                'scope': report['scope'],
                'physical_scope': scope['name'],
                'keeper': {'pid': info['pid'], 'inode': info['inode']},
                'backend': report['guest_backend'],
                'uid_map': Path('/proc/self/uid_map').read_text().split(),
                'physical': {
                    'anchor_fd': resolved,
                    'anchor_inode': anchor,
                    'anchor_fd_closed': report['physical_netns_fd_closed'],
                    'netns_inode': report['physical']['netns_inode'],
                    'device': config['device'],
                    'expected_source': scope['address'],
                    'expected_peer': scope['peer'],
                    'expected_sources': list(scope['sources']),
                },
                'runtime_root': str(config['runtime_root']),
                'state_dir': str(config['state_dir']),
                'guest_duration_seconds': duration,
                'public_deployment_allowed': False,
            }
        )

        window = time.monotonic()
        deadline = window + config['duration_seconds']
        reader = driver.LineReader(sys.stdin)

        def check():
            for name, actor in (('keeper', keeper), ('guest-backend', backend), ('guest', guest)):
                if actor is not None and actor.process.poll() is not None:
                    report['termination'] = name + '_exited'
                    raise RuntimeError(name.upper().replace('-', '_') + '_EXITED_EARLY')

        def start(command):
            """Builds and starts the one SDK Guest, exactly once per session."""
            capabilities = start_message(command, scope)
            sequence = config['state_dir'] / 'guest.sequence'
            sdk = {
                'identity_file': str(config['identity_file']),
                'sequence_file': str(sequence),
                'network': config['network'],
                'roots': config['roots'],
                'initialize': True,
                'business_pid': info['pid'],
                'business_inode': info['inode'],
                'duration_seconds': duration,
                'capabilities': capabilities,
            }
            path = config['state_dir'] / 'guest.json'
            path.write_text(json.dumps(sdk))
            path.chmod(0o600)
            actor = base.Actor(
                [
                    str(config['binary']),
                    'guest-native',
                    str(path),
                    str(config['permit']),
                ],
                output,
                'guest',
            )
            actors.append(actor)
            row = actor.wait('guest_ready', timeout=START_TIMEOUT)
            verified = guest_ready(row, config, info, capabilities)
            report['guest_ready'] = verified
            started['guest'] = True
            driver.emit({**row, 'requested_capabilities': verified['capabilities']})
            return actor

        def handler(line):
            nonlocal guest
            try:
                command = json.loads(line)
            except ValueError:
                command = None
            if not isinstance(command, dict):
                driver.emit(
                    {'event': 'coordinator_error', 'reason': 'MALFORMED_COMMAND'}
                )
                return None
            operation = command.get('op')
            if operation == 'stop':
                return 'stop'
            if operation == 'start':
                if started['guest'] or guest is not None:
                    driver.emit(
                        {
                            'event': 'coordinator_error',
                            'reason': 'GUEST_START_DUPLICATE',
                        }
                    )
                    return None
                guest = start(command)
                return None
            if operation == 'transfer':
                if guest is None:
                    driver.emit(
                        {'event': 'coordinator_error', 'reason': 'GUEST_NOT_STARTED'}
                    )
                    return None
                return transfer(guest, info, command, report, deadline)
            if operation in GUEST_FORWARD:
                if guest is None:
                    driver.emit(
                        {'event': 'coordinator_error', 'reason': 'GUEST_NOT_STARTED'}
                    )
                    return None
                # The SDK's own refusal (`GUEST_COMMAND_NOT_ALLOWED`) is relayed verbatim.
                sdk_command(guest, command, deadline, report)
                return 'forward'
            driver.emit(
                {
                    'event': 'coordinator_error',
                    'reason': 'MANAGEMENT_COMMAND_NOT_ALLOWED',
                }
            )
            return None

        (
            report['termination'],
            report['received_lines'],
            report['forwarded_commands'],
        ) = driver.run_commands(reader, deadline, handler, check)
        # This harness never claims Guest authentication or a business result of its own.
        report['status'] = harness_status(
            report['sdk_command_errors'],
            report['transfer_errors'],
            started['guest'],
        )
    except KeyboardInterrupt as error:
        report['status'] = 'FAIL_INTERRUPTED'
        report['reason'] = str(error)
    except (
        OSError,
        RuntimeError,
        ValueError,
        subprocess.SubprocessError,
        driver.queue.Empty,
    ) as error:
        report['reason'] = type(error).__name__ + ':' + str(error)
        report['status'] = 'FAIL'
    finally:
        driver.guarded_cleanup(actors, report, output, ROLES)
    driver.emit(
        {
            'status': report['status'],
            'result': str(output / 'result.json'),
            'reason': report.get('reason'),
            'termination': report.get('termination'),
            'started': started['guest'],
            'physical_scope': report.get('physical_scope'),
            'received_lines': report.get('received_lines'),
            'forwarded_commands': report.get('forwarded_commands'),
            'sdk_command_errors': report.get('sdk_command_errors'),
            'transfers': report.get('transfers'),
            'transfer_errors': report.get('transfer_errors'),
        }
    )
    # Only the two clean harness outcomes are exit 0, and neither claims acceptance.
    return 0 if report['status'] in CLEAN_STATUSES else 1


def self_test():
    import contextlib
    import io
    import tempfile

    canonical = {
        'binary': '/opt/mesh-lab',
        'permit': '/run/m6/guest.permit',
        'identity_file': '/run/m6/guest.id',
        'runtime_root': '/run/m6/guest-root',
        'state_dir': '/run/m6/guest-root/guest-state',
        'network': '5a' * 32,
        'roots': ['59' * 32],
        'guest_id': 'ac' * 32,
        'guest_public': 'bd' * 32,
        'device': DEVICE,
    }
    config = guest_config(json.loads(json.dumps(canonical)))
    assert config['duration_seconds'] == DEFAULT_DURATION
    assert config['roots'] == ['59' * 32] and config['device'] == DEVICE
    assert config['physical_netns_fd'] is None
    # The default stays the same-campus scope; the new scope is an explicit opt-in with
    # its own fixed device, address, peer and carrier sources.
    assert config['physical_scope'] == SCOPE_CAMPUS == DEFAULT_SCOPE
    assert physical_scope(config) is SCOPES[SCOPE_CAMPUS]
    assert config['device'] == 'enp61s0f0np0'
    # An explicit name for the default scope is identical to omitting it.
    assert guest_config(
        json.loads(json.dumps({**canonical, 'physical_scope': SCOPE_CAMPUS}))
    ) == config
    # The home peer is the home Guest relay port, not the home client destination.
    assert driver.HOME_LISTEN.endswith(':47822') and HOME_PEER.endswith(':47823')
    home_config = guest_config(
        json.loads(json.dumps({**canonical, 'physical_scope': SCOPE_HOME_IPV6}))
    )
    home = physical_scope(home_config)
    assert home_config['physical_scope'] == SCOPE_HOME_IPV6
    assert home_config['device'] == DEVICE == 'enp61s0f0np0'
    assert home_config['duration_seconds'] == DEFAULT_DURATION
    assert home['device'] == DEVICE
    assert home['peer'] == HOME_PEER == '[' + driver.HOME_IPV6 + ']:47823'
    assert home['address'] == LOCAL_ADDRESS == driver.CAMPUS_IPV6
    assert home['address'] == '2001:da8:7009:6100:7aaa:82ff:fe38:f0d8'
    assert home['sources'] == (HOME_SOURCE_FORWARD, HOME_SOURCE_REVERSE)
    assert home['sources'] == (
        '[2001:da8:7009:6100:7aaa:82ff:fe38:f0d8]:47822',
        '[2001:da8:7009:6100:7aaa:82ff:fe38:f0d8]:47824',
    )
    assert driver.HOME_IPV6 == '240e:b67:5919:5c01:be24:11ff:fe31:5d4c'
    assert home['missing'] == 'CAMPUS_IPV6_NOT_ON_DEVICE'
    # The two scopes differ in the physical facts the snapshot checks, not only in a label.
    campus = SCOPES[SCOPE_CAMPUS]
    assert home['peer'] != campus['peer']
    assert home['address'] != campus['address']
    assert home['missing'] != campus['missing']
    assert home['report'] != campus['report']
    assert set(home['sources']).isdisjoint(campus['sources'])
    # The new scope sources from the campus global IPv6 and peers to the home global IPv6;
    # the default scope stays the same-campus IPv4 pair.
    assert driver.ipaddress.ip_address(home['address']).version == 6
    assert driver.ipaddress.ip_address(driver.HOME_IPV6).version == 6
    assert driver.ipaddress.ip_address(campus['address']).version == 4
    # The selected address is a physical global one, never an owned overlay address.
    home_address = driver.ipaddress.ip_address(home['address'])
    for prefix in driver.NODE_PREFIXES:
        network = driver.ipaddress.ip_network(prefix)
        if network.version == home_address.version:
            assert home_address not in network
    assert set(SCOPES) == {SCOPE_CAMPUS, SCOPE_HOME_IPV6} and home is not campus
    assert home['sources'][0] != campus['sources'][0]
    # A scope name is an enum of exactly two values; every near miss and every
    # arbitrary target name is refused before the device check runs.
    for scope_name in (
        'home',
        'HOME-IPV6',
        'home-ipv6 ',
        ' home-ipv6',
        'home_ipv6',
        'same-campus',
        'campus-ipv6',
        '[240e:b67:5919:5c01:be24:11ff:fe31:5d4c]',
        '',
        None,
        True,
        1,
        ['home-ipv6'],
    ):
        try:
            guest_config({**canonical, 'physical_scope': scope_name})
        except RuntimeError as caught:
            assert 'PHYSICAL_SCOPE_REQUIRED' in str(caught), (scope_name, caught)
        else:
            raise AssertionError(f'accepted physical scope {scope_name!r}')
    for change in (
        {'physical_scope': SCOPE_HOME_IPV6, 'device': 'eno1'},
        {'physical_scope': SCOPE_HOME_IPV6, 'device': 'ens18'},
        {'physical_scope': SCOPE_HOME_IPV6, 'device': 'tailscale0'},
        {'physical_scope': SCOPE_CAMPUS, 'device': 'ens18'},
        {'physical_scope': SCOPE_CAMPUS, 'device': 'enp61s0f0np1'},
    ):
        try:
            guest_config({**canonical, **change})
        except RuntimeError:
            continue
        raise AssertionError(f'accepted guest config {change}')
    assert guest_config({**canonical, 'physical_netns_fd': 9})['physical_netns_fd'] == 9
    assert guest_duration({**config, 'duration_seconds': MAX_DURATION}) == (
        MAX_DURATION + 30
    )
    for change in (
        {'unknown': 1},
        {'binary': 'opt/mesh-lab'},
        {'permit': '/'},
        {'identity_file': 'guest.id'},
        {'runtime_root': '/run/other'},
        {'device': 'eth0'},
        {'network': '5A' * 32},
        {'network': '00' * 32},
        {'roots': []},
        {'roots': [1]},
        {'roots': ['59' * 32, '58' * 32, '57' * 32, '56' * 32, '55' * 32]},
        {'guest_id': 'ac' * 31},
        {'guest_public': 'BD' * 32},
        {'duration_seconds': 29},
        {'duration_seconds': MAX_DURATION + 1},
        {'duration_seconds': True},
        {'state_dir': '/run/m6/guest-root'},
        {'physical_netns_fd': True},
        {'physical_netns_fd': '3'},
    ):
        try:
            guest_config({**canonical, **change})
        except RuntimeError:
            continue
        raise AssertionError(f'accepted guest config {change}')
    for missing in GUEST_REQUIRED:
        changed = {key: value for key, value in canonical.items() if key != missing}
        try:
            guest_config(changed)
        except RuntimeError:
            continue
        raise AssertionError(f'accepted a guest config without {missing}')

    bundle = {'tickets': [], 'policies': []}
    started = start_message(
        {
            'op': 'start',
            'capabilities': [
                {'bundle': bundle, 'endpoint': PEER, 'source': SOURCE_FORWARD},
                {
                    'bundle': bundle,
                    'endpoint': PEER,
                    'source': SOURCE_REVERSE,
                    'local_service': LOCAL,
                    'backend': GUEST_BACKEND,
                },
            ],
        },
        physical_scope(config),
    )
    assert [entry['source'] for entry in started] == [SOURCE_FORWARD, SOURCE_REVERSE]
    assert 'local_service' not in started[0] and 'backend' not in started[0]
    assert started[1]['local_service'] == LOCAL
    assert started[1]['backend'] == GUEST_BACKEND
    good = {'bundle': bundle, 'endpoint': PEER, 'source': SOURCE_FORWARD}
    reverse = {
        'bundle': bundle,
        'endpoint': PEER,
        'source': SOURCE_REVERSE,
        'local_service': LOCAL,
        'backend': GUEST_BACKEND,
    }
    campus_start = {'op': 'start', 'capabilities': [good, reverse]}
    for change in (
        {'op': 'begin', 'capabilities': [good, reverse]},
        {'op': 'start'},
        {'op': 'start', 'capabilities': [good]},
        {'op': 'start', 'capabilities': [good, reverse, reverse]},
        {'op': 'start', 'capabilities': [good, reverse], 'extra': 1},
        # A forward capability may never name a local service or backend.
        {
            'op': 'start',
            'capabilities': [
                {**good, 'local_service': LOCAL, 'backend': GUEST_BACKEND},
                reverse,
            ],
        },
        # The reverse capability needs both, and they are fixed.
        {
            'op': 'start',
            'capabilities': [
                good,
                {k: v for k, v in reverse.items() if k != 'backend'},
            ],
        },
        {'op': 'start', 'capabilities': [good, {**reverse, 'backend': '127.0.0.1:22'}]},
        {
            'op': 'start',
            'capabilities': [good, {**reverse, 'local_service': '74' * 16}],
        },
        # Only the two frozen sources and the one frozen endpoint are accepted.
        {
            'op': 'start',
            'capabilities': [{**good, 'source': EXTERNAL + ':47824'}, reverse],
        },
        {
            'op': 'start',
            'capabilities': [good, {**reverse, 'source': EXTERNAL + ':47822'}],
        },
        {
            'op': 'start',
            'capabilities': [good, {**reverse, 'source': '219.218.158.31:47825'}],
        },
        {
            'op': 'start',
            'capabilities': [{**good, 'source': '10.0.0.1:47822'}, reverse],
        },
        {
            'op': 'start',
            'capabilities': [{**good, 'endpoint': '219.218.158.30:443'}, reverse],
        },
        {
            'op': 'start',
            'capabilities': [{**good, 'endpoint': '0.0.0.0:47823'}, reverse],
        },
        # A bundle must stay opaque but bounded, never an arbitrary payload slot.
        {
            'op': 'start',
            'capabilities': [{**good, 'bundle': 'x' * 9000}, reverse],
        },
        {
            'op': 'start',
            'capabilities': [
                {**good, 'bundle': {'p': 'y' * MAX_BUNDLE}},
                reverse,
            ],
        },
        {
            'op': 'start',
            'capabilities': [{**good, 'argv': ['sh']}, reverse],
        },
    ):
        try:
            start_message(change, physical_scope(config))
        except RuntimeError:
            continue
        raise AssertionError(f'accepted start {sorted(change)}')
    assert start_message(
        json.loads(json.dumps(campus_start)), physical_scope(config)
    )

    # The cross-network scope is a distinct fixed pair: the campus host sources both
    # carriers from its own global IPv6 and the Guest opens both to the one home peer.
    home_start = {
        'op': 'start',
        'capabilities': [
            {'bundle': bundle, 'endpoint': HOME_PEER, 'source': HOME_SOURCE_FORWARD},
            {
                'bundle': bundle,
                'endpoint': HOME_PEER,
                'source': HOME_SOURCE_REVERSE,
                'local_service': LOCAL,
                'backend': GUEST_BACKEND,
            },
        ],
    }
    home_started = start_message(json.loads(json.dumps(home_start)), home)
    assert [entry['source'] for entry in home_started] == list(home['sources'])
    assert [entry['endpoint'] for entry in home_started] == [HOME_PEER, HOME_PEER]
    assert 'local_service' not in home_started[0] and 'backend' not in home_started[0]
    assert home_started[1]['local_service'] == LOCAL
    assert home_started[1]['backend'] == GUEST_BACKEND
    # A fixed scope pair is not interchangeable with the other scope's pair.
    try:
        start_message(json.loads(json.dumps(home_start)), physical_scope(config))
    except RuntimeError as caught:
        assert 'FIXED_PHYSICAL_ENDPOINT_REQUIRED' in str(caught), caught
    else:
        raise AssertionError('accepted the home pair in the campus scope')
    try:
        start_message(json.loads(json.dumps(campus_start)), home)
    except RuntimeError as caught:
        assert 'FIXED_PHYSICAL_ENDPOINT_REQUIRED' in str(caught), caught
    else:
        raise AssertionError('accepted the campus pair in the home scope')
    for index, change in (
        # Wrong scope pair: the same-campus endpoint and sources.
        (0, {'endpoint': PEER}),
        (0, {'source': SOURCE_FORWARD}),
        (1, {'source': SOURCE_REVERSE}),
        # The two fixed sources are ordered, so a swapped direction is refused.
        (0, {'source': HOME_SOURCE_REVERSE}),
        (1, {'source': HOME_SOURCE_FORWARD}),
        # Wrong family and port: an IPv4 endpoint, an unbracketed IPv6 one, a wildcard,
        # the client destination, the campus Guest relay bind and the client sources.
        (0, {'endpoint': driver.EXTERNAL + ':47823'}),
        (1, {'endpoint': driver.HOME_IPV6 + ':47823'}),
        (0, {'endpoint': '0.0.0.0:47823'}),
        (0, {'endpoint': '[::]:47823'}),
        (0, {'endpoint': '[' + driver.HOME_IPV6 + ']:47822'}),
        (0, {'endpoint': '[' + driver.CAMPUS_IPV6 + ']:47823'}),
        (0, {'source': '[' + driver.CAMPUS_IPV6 + ']:47823'}),
        (0, {'source': '[' + driver.CAMPUS_IPV6 + ']:47825'}),
        (1, {'source': '[' + driver.CAMPUS_IPV6 + ']:47826'}),
        # A scoped literal, another address and the home side as a source are refused.
        (0, {'endpoint': HOME_PEER + '%enp61s0f0np0'}),
        (0, {'endpoint': '[' + driver.HOME_IPV6.replace('5d4c', '5d4d') + ']:47823'}),
        (0, {'source': '[' + driver.HOME_IPV6 + ']:47822'}),
        # The cap schema, bundle budget and local-service/backend guards are unchanged.
        (0, {'local_service': LOCAL, 'backend': GUEST_BACKEND}),
        (0, {'bundle': 'x' * 9000}),
        (0, {'argv': ['sh']}),
        (1, {'local_service': '74' * 16}),
        (1, {'backend': '127.0.0.1:22'}),
    ):
        changed = json.loads(json.dumps(home_start))
        changed['capabilities'][index].update(change)
        try:
            start_message(changed, home)
        except RuntimeError as caught:
            assert any(
                reason in str(caught)
                for reason in (
                    'FIXED_PHYSICAL_ENDPOINT_REQUIRED',
                    'GUEST_CAP_SCHEMA',
                    'GUEST_BUNDLE_SCHEMA',
                    'GUEST_BUNDLE_BUDGET',
                    'GUEST_LOCAL_SERVICE_REQUIRED',
                    'GUEST_LOCAL_BACKEND_REQUIRED',
                )
            ), (index, change, caught)
        else:
            raise AssertionError(f'accepted home start {index} {change}')
    # The SDK's own readiness must agree with the config and the owned keeper; a Guest
    # that became an ordinary Member, or named another key, is refused.
    ready = {
        'event': 'guest_ready',
        'guest': canonical['guest_id'],
        'public': canonical['guest_public'],
        'network': canonical['network'],
        'tun': 'm6guest0',
        'ordinary_member_node_created': False,
        'business_pid': 4242,
        'business_inode': 77,
        'caps': CAPABILITIES,
    }
    keeper = {'pid': 4242, 'inode': 77}
    verified = guest_ready(ready, config, keeper, started)
    assert verified['caps'] == CAPABILITIES
    assert verified['capabilities'][1]['source'] == SOURCE_REVERSE
    # The same readiness cross-check carries the selected scope, unchanged otherwise.
    assert guest_ready(ready, home_config, keeper, home_started)['capabilities'] == [
        {'source': HOME_SOURCE_FORWARD, 'endpoint': HOME_PEER},
        {'source': HOME_SOURCE_REVERSE, 'endpoint': HOME_PEER},
    ]
    for change in (
        {'guest': 'ff' * 32},
        {'public': 'ff' * 32},
        {'network': 'ff' * 32},
        {'ordinary_member_node_created': True},
        {'ordinary_member_node_created': None},
        {'business_inode': 78},
        {'business_pid': 1},
        {'caps': 1},
        {'event': 'guest_cap_error'},
    ):
        try:
            guest_ready({**ready, **change}, config, keeper, started)
        except RuntimeError:
            continue
        raise AssertionError(f'accepted guest ready {change}')

    # A transfer stays a family plus a bounded size: no caller address, port or argv.
    assert driver.transfer_request(
        {'op': 'guest_transfer', 'ipv6': True, 'bytes': 4096}, 'guest_transfer'
    ) == (True, 4096)
    assert driver.transfer_request(
        {'op': 'transfer', 'ipv6': False, 'bytes': 1}, 'transfer'
    ) == (False, 1)
    for bad in (
        {'op': 'guest_transfer', 'ipv6': True, 'bytes': 4096, 'address': '10.0.0.1'},
        {'op': 'guest_transfer', 'ipv6': True, 'bytes': 4096, 'port': 22},
        {'op': 'guest_transfer', 'ipv6': True, 'bytes': MAX_TRANSFER + 1},
        {'op': 'guest_transfer', 'ipv6': 'yes', 'bytes': 4096},
    ):
        try:
            driver.transfer_request(bad, 'guest_transfer')
        except RuntimeError:
            continue
        raise AssertionError(f'accepted transfer {bad!r}')
    # The local op name is fixed, so a Member-side `guest_transfer` is not this role's.
    try:
        driver.transfer_request(
            {'op': 'guest_transfer', 'ipv6': True, 'bytes': 4096}, 'transfer'
        )
    except RuntimeError:
        pass
    else:
        raise AssertionError('accepted a Member transfer op')

    # Both directions resolve only from the SDK's own status mapping. The leaf prefixes
    # here are the SDK's own (10.240.0.0/12 and fd42:7::/64), which both sides share.
    status = {
        'caps': [
            {
                'index': 0,
                'ready': True,
                'direction': 2,
                'port': MEMBER_PORT,
                'guest4': '10.240.1.2',
                'guest6': 'fd42:7::2',
                'member4': '10.240.1.3',
                'member6': 'fd42:7::3',
            },
            {
                'index': 1,
                'ready': True,
                'direction': 3,
                'port': BACKEND_PORT,
                'guest4': '10.240.1.4',
                'guest6': 'fd42:7::4',
                'member4': '10.240.1.5',
                'member6': 'fd42:7::5',
            },
        ]
    }
    assert member_leaf(status, False, MEMBER_PORT) == '10.240.1.3'
    assert member_leaf(status, True, MEMBER_PORT) == 'fd42:7::3'
    for bad in (
        {'caps': [{'index': 0, 'ready': True, 'direction': 2, 'port': 8080}]},
        {'caps': [{'index': 1, 'ready': True, 'direction': 3, 'port': 8080}]},
        {'caps': [{'index': 0, 'ready': True, 'direction': 2, 'port': MEMBER_PORT}]},
        {},
        {'caps': [{'index': 0, 'ready': False, 'direction': 2, 'port': MEMBER_PORT}]},
    ):
        try:
            member_leaf(bad, False, MEMBER_PORT)
        except RuntimeError:
            continue
        raise AssertionError(f'accepted guest status {bad!r}')

    # The bounded client runs the reused `--client` shape with the remaining window only.
    original_run = driver.subprocess.run
    calls = []

    class Done:
        returncode = 0
        stdout = json.dumps(
            {'backend': 'guest-backend', 'bytes': 16, 'sha256': 'ab' * 32}
        )
        stderr = ''

    try:
        driver.subprocess.run = lambda argv, **kwargs: (
            calls.append((argv, kwargs)) or Done()
        )
        done = driver.run_transfer(keeper, '10.240.1.3', MEMBER_PORT, 16, timeout=3)
        assert calls[0][1] == {
            'check': False,
            'capture_output': True,
            'text': True,
            'timeout': 3,
        }
        assert calls[0][0][-4:] == ['--client', '10.240.1.3', '8080', '16']
        assert calls[0][0][:2] == ['nsenter', '--net=/proc/4242/ns/net']
        assert done['result']['backend'] == 'guest-backend'

        class Failed(Done):
            returncode = 1
            stderr = 'boom'

        driver.subprocess.run = lambda argv, **kwargs: Failed()
        try:
            driver.run_transfer(keeper, '10.240.1.3', MEMBER_PORT, 16, timeout=3)
        except RuntimeError as caught:
            assert 'GUEST_TRANSFER_CLIENT_EXIT' in str(caught), caught
        else:
            raise AssertionError('a failed client exit was accepted')

        class Short(Done):
            stdout = json.dumps({'backend': 'guest-backend', 'bytes': 15})

        driver.subprocess.run = lambda argv, **kwargs: Short()
        try:
            driver.run_transfer(keeper, '10.240.1.3', MEMBER_PORT, 16, timeout=3)
        except RuntimeError as caught:
            assert 'GUEST_TRANSFER_BYTE_MISMATCH' in str(caught), caught
        else:
            raise AssertionError('a short transfer was accepted')
    finally:
        driver.subprocess.run = original_run

    # Guest cleanup: the SDK's own final event is `guest_stopped`, and a lost receipt or a
    # failing Guest stop must never skip the backend or the keeper.
    assert [role for role, *_ in ROLES] == ['guest', 'guest-backend', 'keeper']
    assert ROLES[0][2] == 'guest_stopped'
    order = []

    class FakeStdin:
        def __init__(self, error=None):
            self.error = error

        def write(self, text):
            if self.error is not None:
                raise self.error

        def flush(self):
            pass

    class FakeActor:
        def __init__(self, name, script=(), fail=None, code=0, stdin_error=None):
            self.name = name
            self.lines = driver.queue.Queue()
            for line in script:
                self.lines.put(line)
            # The real `Actor` keeps every captured stdout line; mirror the same script.
            self.output = list(script)
            self.fail, self.code = fail, code
            self.process = self
            self.process.stdin = FakeStdin(stdin_error)

        def poll(self):
            return None

        @property
        def pid(self):
            return -1

        def stop(self):
            order.append(self.name)
            if self.fail is not None:
                raise self.fail
            return self.code

    stopped = '{"event":"stopping"}\n'
    terminal = '{"event":"guest_stopped"}\n'

    with tempfile.TemporaryDirectory(prefix='bee-m6-guest-self-') as directory:
        output = Path(directory)
        report = {'status': 'PASS_TEST', 'cleanup': []}
        with contextlib.redirect_stdout(io.StringIO()):
            driver.lifecycle(
                [
                    FakeActor('keeper'),
                    FakeActor('guest', script=[stopped, terminal]),
                    FakeActor('guest-backend'),
                ],
                report,
                output,
                ROLES,
            )
        assert order == ['guest', 'guest-backend', 'keeper'], order
        assert report['cleanup_errors'] == [] and report['owned_pids_absent']
        assert report['status'] == 'PASS_TEST'
        assert report['cleanup'][0]['stop_reply'] == {'event': 'stopping'}

        # A Guest that exits zero without its own `guest_stopped` is not a clean shutdown,
        # and the later roles still stop.
        report = {'status': 'PASS_TEST', 'cleanup': []}
        order.clear()
        with contextlib.redirect_stdout(io.StringIO()):
            driver.lifecycle(
                [
                    FakeActor('keeper'),
                    FakeActor('guest', script=[stopped]),
                    FakeActor('guest-backend'),
                ],
                report,
                output,
                ROLES,
            )
        assert order == ['guest', 'guest-backend', 'keeper'], order
        assert report['status'] == 'FAIL_CLEANUP'
        assert any(
            'TERMINAL_EVENT_MISSING' in entry for entry in report['cleanup_errors']
        )
        assert report['cleanup'][1]['exit'] == 0 and report['cleanup'][2]['exit'] == 0

        # A lost receipt still forces the stop and still reaches the later roles.
        report = {'status': 'PASS_TEST', 'cleanup': []}
        order.clear()
        with contextlib.redirect_stdout(io.StringIO()):
            driver.lifecycle(
                [
                    FakeActor('keeper'),
                    FakeActor(
                        'guest',
                        script=[terminal],
                        stdin_error=BrokenPipeError(32, 'EPIPE'),
                    ),
                    FakeActor('guest-backend'),
                ],
                report,
                output,
                ROLES,
            )
        assert order == ['guest', 'guest-backend', 'keeper'], order
        assert report['status'] == 'FAIL_CLEANUP'
        assert 'stop_receipt_error' in report['cleanup'][0]
        assert report['cleanup'][0]['exit'] == 0
        assert report['cleanup'][1]['exit'] == 0
        assert report['cleanup'][2]['exit'] == 0

        # A failing Guest stop is reported, and the backend and keeper still stop.
        report = {'status': 'PASS_TEST', 'cleanup': []}
        order.clear()
        with contextlib.redirect_stdout(io.StringIO()):
            driver.lifecycle(
                [
                    FakeActor('keeper'),
                    FakeActor(
                        'guest',
                        script=[stopped, terminal],
                        fail=subprocess.TimeoutExpired(['guest'], 3),
                    ),
                    FakeActor('guest-backend'),
                ],
                report,
                output,
                ROLES,
            )
        assert order == ['guest', 'guest-backend', 'keeper'], order
        assert report['status'] == 'FAIL_CLEANUP'
        assert report['cleanup'][0]['error'].startswith('TimeoutExpired')
        assert report['cleanup'][1]['exit'] == 0
        assert report['cleanup'][2]['exit'] == 0

        # A Guest that never started (a partial startup) is recorded, not invented.
        report = {'status': 'PASS_TEST', 'cleanup': []}
        with contextlib.redirect_stdout(io.StringIO()):
            driver.lifecycle(
                [FakeActor('keeper'), FakeActor('guest-backend')],
                report,
                output,
                ROLES,
            )
        assert report['cleanup'][0]['absent'] is True
        assert report['cleanup'][1]['exit'] == 0
        assert report['cleanup'][2]['exit'] == 0
        assert report['status'] == 'PASS_TEST'

    # No harness status may claim acceptance, and only the two clean ones exit zero.
    assert CLEAN_STATUSES == ('READY_ONLY_NOT_ACCEPTED', 'STOPPED_HARNESS_NOT_ACCEPTED')
    assert harness_status([], [], False) == 'READY_ONLY_NOT_ACCEPTED'
    assert harness_status([], [], True) == 'STOPPED_HARNESS_NOT_ACCEPTED'
    assert harness_status(['GUEST_COMMAND_NOT_ALLOWED'], [], True) == (
        'HARNESS_GUEST_COMMAND_ERRORS'
    )
    assert harness_status([], ['GUEST_TRANSFER_CLIENT_EXIT:1'], True) == (
        'HARNESS_GUEST_COMMAND_ERRORS'
    )
    for status in (
        'READY_ONLY_NOT_ACCEPTED',
        'STOPPED_HARNESS_NOT_ACCEPTED',
        'HARNESS_GUEST_COMMAND_ERRORS',
    ):
        assert not status.startswith('PASS'), status
        assert ('NOT_ACCEPTED' in status) or ('ERRORS' in status), status
    assert set(GUEST_FORWARD) == {'status', 'stop_cap', 'policy'}
    assert 'transfer' not in GUEST_FORWARD and 'start' not in GUEST_FORWARD

    # The scope must really travel through the role, not only into the report: the
    # coordinator passes it to the physical snapshot and to the capability builder, and
    # never substitutes a module-level constant for it.
    tree = driver.ast.parse(Path(__file__).read_text())
    coordinate_node = next(
        node
        for node in tree.body
        if isinstance(node, driver.ast.FunctionDef) and node.name == 'coordinate'
    )
    assigned = {
        target.id
        for node in driver.ast.walk(coordinate_node)
        if isinstance(node, driver.ast.Assign)
        for target in node.targets
        if isinstance(target, driver.ast.Name)
    }
    assert 'scope' in assigned
    calls = [
        node
        for node in driver.ast.walk(coordinate_node)
        if isinstance(node, driver.ast.Call)
        and isinstance(node.func, (driver.ast.Name, driver.ast.Attribute))
        and (
            getattr(node.func, 'id', None)
            or getattr(node.func, 'attr', None)
        )
        in ('physical_snapshot', 'start_message')
    ]
    assert {getattr(call.func, 'id', None) or call.func.attr for call in calls} == {
        'physical_snapshot',
        'start_message',
    }
    for call in calls:
        name = getattr(call.func, 'id', None) or call.func.attr
        names = {
            node.id
            for node in driver.ast.walk(call)
            if isinstance(node, driver.ast.Name)
        }
        assert 'scope' in names, (name, 'scope not threaded')
    # Only the two fixed scope descriptors exist, and neither names a caller target.
    assert set(SCOPES) == {SCOPE_CAMPUS, SCOPE_HOME_IPV6}
    for descriptor in SCOPES.values():
        assert set(descriptor) == {
            'name',
            'device',
            'address',
            'missing',
            'peer',
            'sources',
            'report',
        }
        assert descriptor['device'] == DEVICE
        assert len(descriptor['sources']) == CAPABILITIES

    source = driver.ast.parse(Path(__file__).read_text())
    limit = next(
        node.lineno
        for node in source.body
        if isinstance(node, driver.ast.FunctionDef) and node.name == 'self_test'
    )
    require(
        not any(
            isinstance(node, driver.ast.Assert) and node.lineno < limit
            for node in driver.ast.walk(source)
        ),
        'RUNTIME_ASSERT_CAN_BE_OPTIMIZED_AWAY',
    )
    print('SELF_TEST PASS')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--self-test', action='store_true')
    parser.add_argument('--guest', type=Path, metavar='CONFIG')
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
    if args.guest is not None:
        return coordinate(args.guest, args.physical_netns_fd)
    parser.error('explicit --guest CONFIG or --self-test needed')


if __name__ == '__main__':
    raise SystemExit(main())
