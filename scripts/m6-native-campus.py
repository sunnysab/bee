#!/usr/bin/env python3
"""Bounded physical native Member/Exposure coordinator and external client.

Two explicit roles, neither of which runs without a CONFIG file:

  `--member CONFIG` is started by the operator through
  `unshare --user --map-root-user -- python ... --member CONFIG --physical-netns-fd FD`.
  It creates one new user namespace only: the calling thread keeps the original physical
  network namespace, a sibling owned business namespace is spawned for the TUN/backend, and
  the only network configuration this script applies lives inside that owned namespace
  (lo/m6tun0). No host IP, route, firewall, sysctl, dummy or veth is touched, no global
  namespace is created, and the native guards are never moved into the business namespace.

  The physical namespace is proven by one inherited read-only namespace fd, because a new
  user namespace cannot read `/proc/<ppid>/ns/net` (the parent is outside it). The operator
  opens `/proc/thread-self/ns/net` before `unshare`, keeps it inheritable, then passes it as
  `--physical-netns-fd FD` (or the equivalent `physical_netns_fd` config key). The script
  requires `NS_GET_NSTYPE == CLONE_NEWNET`, a non-zero inode, and an inode equal to the live
  `/proc/thread-self/ns/net`, then clears the fd's inheritable flag so no child inherits the
  host handle. An ordinary file, a non-netns namespace, a stale/foreign netns, or no anchor
  at all is refused; the failure is reported, never swallowed.

  `--external-client CONFIG` runs on a frozen external host in its original network
  namespace and speaks to exactly one frozen physical address pair. It takes the same
  anchor and nothing here relaxes the frozen device, address or port set. Three fixed
  client families exist: the same-campus IPv4 pair, the campus-global IPv6 pair sourced
  from `eno1`, and the home IPv6 pair where this script's own device sources one of eight
  exact ports to the one home listener because the campus firewall refuses inbound
  carriers. The eight home ports are two windows of four TCP attempts each, so a second
  window never reuses the first window's TIME_WAIT tuples; a window uses only its own
  four sources and the destination, device and address set never widens.

Neither role is three-network mesh acceptance, and this harness never claims an Exposure
result of its own: `--member` reports `READY_ONLY_NOT_ACCEPTED` or
`STOPPED_HARNESS_NOT_ACCEPTED`, and the parent decides the component outcome from the real
Member events, the physical client's digest/FIN and the cleanup receipt. Neither role is a
PASS for TLS or SSH.

Reuse, not replacement: the business-netns keeper, `Actor`, `checked`, `ns_command`,
`backend` and the 56-byte label/digest/length verifier all come from the existing
`m6-vip.py` sibling. This file adds only the physical-scope configuration, the relay of the
existing strict SDK commands into the real Member, and the source/device-bound client.

The coordinator window must fit inside two reused fixed windows: `m6-vip.py --hold` keeps
the owned keeper namespace alive for 180s of stdin wait, and its `--backend` accepts for
180s from its own start. Both are respected here by `MAX_DURATION = 90` rather than
extended, so the graceful stop path — not a child's own expiry — ends the session.

With `guest_bind` set the coordinator additionally runs the owned IPv6 backend, so both
Guest leaf directions have a real dual-stack application backend. `guest_transfer` never
accepts a caller address, port or argv: it reads the Member SDK's own `guest_host_status`
mapping and runs the existing bounded client for that derived address only.
"""

import argparse
import ast
import errno
import fcntl
import hashlib
import importlib.util
import ipaddress
import json
import os
import queue
import select
import signal
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

_spec = importlib.util.spec_from_file_location(
    'm6_vip', Path(__file__).with_name('m6-vip.py')
)
base = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(base)
require = base.require

# Frozen physical scope. R/campus is archlinux30 (enp61s0f0np0); the same-campus external
# host 31 is the client for this component and a later-phase Guest peer, never a target.
DEVICE = 'enp61s0f0np0'
CAMPUS = '219.218.158.30'
EXTERNAL = '219.218.158.31'
BIND = CAMPUS + ':47821'
LISTEN = CAMPUS + ':47822'
GUEST_BIND = CAMPUS + ':47823'
CLIENT_SOURCE = EXTERNAL + ':47823'
CLIENT_DESTINATION = LISTEN
IPV6_SOURCES = (
    '[240e:390:a99:5330::2]:47823',
    '[240e:390:a99:5330::2]:47824',
    '[240e:390:a99:5330::2]:47825',
    '[240e:390:a99:5330::2]:47826',
)
CAMPUS_IPV6 = '2001:da8:7009:6100:7aaa:82ff:fe38:f0d8'
IPV6_LISTEN = '[' + CAMPUS_IPV6 + ']:47822'
# The home-side global IPv6 peer of the cross-network component: the campus firewall
# refuses inbound connections, so every carrier is opened from the campus host and the
# home side only listens. No router, firewall or route is changed for it. Eight exact
# source ports give two independent windows of four TCP attempts each, because the Member
# keeps its original `max_connections` and lease timeout: 47825-47828 are the first
# window and 47829-47832 the second, whose tuples never reuse the first's TIME_WAIT
# tuples. A window uses only its own four sources; nothing here widens the scope.
HOME_IPV6 = '240e:b67:5919:5c01:be24:11ff:fe31:5d4c'
HOME_LISTEN = '[' + HOME_IPV6 + ']:47822'
HOME_SOURCE_PORTS = (
    47825,
    47826,
    47827,
    47828,
    47829,
    47830,
    47831,
    47832,
)
HOME_IPV6_SOURCES = tuple(
    '[' + CAMPUS_IPV6 + ']:' + str(port) for port in HOME_SOURCE_PORTS
)
CLIENT_SCOPES = (
    (DEVICE, CLIENT_SOURCE, CLIENT_DESTINATION),
    *(('eno1', source, IPV6_LISTEN) for source in IPV6_SOURCES),
    *((DEVICE, source, HOME_LISTEN) for source in HOME_IPV6_SOURCES),
)
# Owned overlay prefixes; base.owned_child enforces the same ones for the backend.
NODE_PREFIXES = ('172.29.0.0/16', 'fd42:6::/64')
BACKEND_LABEL = 'backend-1'
BACKEND_PORT = 8080
# The Guest leaf's reverse direction listens on 8443 at the Guest's own mapping address;
# the transfer client is the existing bounded `m6-guest.py --client` one.
TRANSFER_PORT = 8443
MAX_TRANSFER = 256 * 1024
TRANSFER_KEYS = {'op', 'ipv6', 'bytes'}
# The existing bounded application client for Guest leaf flows; never a new one.
GUEST_CLIENT = Path(__file__).with_name('m6-guest.py')
# base.backend() keeps a fixed 180s accept window; the coordinator never extends it.
BACKEND_WINDOW = 180
BOUND = 300
# The work phase gets a hard alarm, so its KeyboardInterrupt path still leaves room for the
# bounded cleanup below inside BOUND.
WORK_BOUND = 180
# base.hold() keeps the owned keeper namespace alive for only 180s of stdin wait, so the whole
# component is clamped well inside that instead of extending the reused keeper.
DEFAULT_DURATION = 60
MAX_DURATION = 90
MAX_PAYLOAD = 4096
MAX_ROUNDS = 4
# Version control lines are bounded exactly like the Member's own 64 KiB JSON limit.
MAX_LINE = 64 * 1024
READ_CHUNK = 8192
MAX_CHUNKS_PER_POLL = 32
RELAY_TIMEOUT = 15
GRACE_STOP_TIMEOUT = 5
# `_IO(0xb7, 3)` from linux/nsfs.h; a namespace fd answers with its CLONE_NEW* type.
NS_GET_NSTYPE = 0xB703
CLONE_NEWNET = 0x40000000
SO_BINDTODEVICE = getattr(socket, 'SO_BINDTODEVICE', 25)
DEFAULT_PAYLOAD = b'\x16\x03\x03opaque-TLS-tagged-bytes\x00SSH-2.0-opaque-sample\r\n'
# Only these existing Member SDK operations are relayed verbatim, mapped to their reply
# event. Anything else is refused locally: no shell, no internal call, no new protocol.
FORWARD_OPS = {
    'definition': 'definition',
    'instance': 'instance',
    'policy': 'policy',
    'exposure_lease': 'exposure_lease',
    'expose': 'exposed',
    'exposure_status': 'exposure_status',
    'stop_exposure': 'exposure_stopped',
    'withdraw': 'withdrawn',
    'revoke': 'revoked',
    'candidates': 'candidates',
    'proxy': 'proxy',
    'proxy_status': 'proxy_status',
    'stop_proxy': 'proxy_stopped',
    # Local demand withdrawal only; the same controller must rebuild the path afterwards.
    'disconnect': 'disconnected',
    # Existing Guest SDK ops: relayed to the Member, never reimplemented here.
    'guest_resource': 'guest_resource',
    'guest_grant': 'guest_grant',
    'guest_bundle': 'guest_bundle',
    'guest_status': 'guest_host_status',
    'member_status': 'status',
}
# `guest_transfer` is local: one owned-leaf application flow, never an SDK relay.
LOCAL_OPS = ('stop', 'status', 'guest_transfer')
# A clean harness run, still explicitly not acceptance. Anything else exits non-zero.
CLEAN_STATUSES = ('READY_ONLY_NOT_ACCEPTED', 'STOPPED_HARNESS_NOT_ACCEPTED')
# Cleanup order per role, with the SDK's own graceful `stop` reply where the role has a
# console. A Member ends with `stopped` and a Guest with `guest_stopped`; the terminal
# event is only checked where a role declares one, so the Member path is unchanged.
MEMBER_ROLES = (
    ('member', 'stopping', None),
    ('backend', None, None),
    ('backend6', None, None),
    ('keeper', None, None),
)
MEMBER_KEYS = {
    'binary',
    'permit',
    'identity_file',
    'ticket_file',
    'roots',
    'state_dir',
    'runtime_root',
    'node',
    'ipv4',
    'ipv6',
    'bind',
    'exposure_listen',
    'duration_seconds',
    'device',
    'guest_bind',
    'physical_netns_fd',
}
MEMBER_REQUIRED = (
    'binary',
    'permit',
    'identity_file',
    'ticket_file',
    'roots',
    'state_dir',
    'runtime_root',
    'node',
    'ipv4',
    'ipv6',
    'bind',
    'exposure_listen',
)
CLIENT_KEYS = {
    'device',
    'source',
    'destination',
    'payload',
    'rounds',
    'timeout_seconds',
    'output',
    'physical_netns_fd',
}
CLIENT_REQUIRED = ('device', 'source', 'destination')


def emit(row):
    print(json.dumps(row), flush=True)


def path_field(value, name):
    require(
        isinstance(value, str) and value.startswith('/') and value != '/',
        'ABSOLUTE_PATH_REQUIRED:' + name,
    )
    return Path(value)


def hex32_field(value, name):
    require(
        isinstance(value, str)
        and len(value) == 64
        and all(character in '0123456789abcdef' for character in value),
        'BAD_HEX32:' + name,
    )
    require(set(value) != {'0'}, 'ZERO_HEX32:' + name)
    return value


def ip_field(value, name):
    """One SDK-reported mapping address as an IP literal; never a caller supplied string."""
    require(isinstance(value, str) and value, name)
    try:
        ipaddress.ip_address(value)
    except ValueError:
        raise RuntimeError(name)
    return value


def address_field(value, name, prefix):
    require(isinstance(value, str), 'BAD_ADDRESS:' + name)
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        raise RuntimeError('BAD_ADDRESS:' + name)
    require(address in ipaddress.ip_network(prefix), 'ADDRESS_SCOPE_REQUIRED:' + name)
    return address


def fixed_endpoint(value, expected, name):
    require(
        expected in (
            CLIENT_SOURCE,
            CLIENT_DESTINATION,
            *IPV6_SOURCES,
            IPV6_LISTEN,
            *HOME_IPV6_SOURCES,
            HOME_LISTEN,
        )
        and value == expected,
        'FIXED_PHYSICAL_ENDPOINT_REQUIRED:' + name,
    )
    host, port = expected.rsplit(':', 1)
    if host.startswith('[') and host.endswith(']'):
        host = host[1:-1]
    require('%' not in host, 'FIXED_PHYSICAL_ENDPOINT_REQUIRED:' + name)
    try:
        address = ipaddress.ip_address(host)
        number = int(port)
    except ValueError:
        raise RuntimeError('FIXED_PHYSICAL_ENDPOINT_REQUIRED:' + name)
    require(
        not address.is_unspecified and 1 <= number <= 65535,
        'FIXED_PHYSICAL_ENDPOINT_REQUIRED:' + name,
    )
    return (str(address), number)


def count_field(value, low, high, name):
    require(
        isinstance(value, int) and not isinstance(value, bool) and low <= value <= high,
        'BOUND_REQUIRED:' + name,
    )
    return value


def netns_fd_field(value):
    """An optional inherited fd number; `--physical-netns-fd` is the other entry."""
    if value is None:
        return None
    require(
        isinstance(value, int) and not isinstance(value, bool) and value >= 3,
        'PHYSICAL_NETNS_FD_INVALID',
    )
    return value


def chosen_anchor(*candidates, allow_none=False):
    """One anchor source at most, so config and CLI can never disagree silently.

    The member role passes `allow_none=False` and therefore requires an anchor; the
    external role allows none so its own host-namespace check stays the default.
    """
    given = [candidate for candidate in candidates if candidate is not None]
    require(len(given) <= 1, 'PHYSICAL_NETNS_FD_AMBIGUOUS')
    require(given or allow_none, 'PHYSICAL_NETNS_FD_REQUIRED')
    return given[0] if given else None


def coordinator_config(value):
    require(isinstance(value, dict), 'CONFIG_OBJECT_REQUIRED')
    require(set(value) <= MEMBER_KEYS, 'UNKNOWN_CONFIG_KEY')
    for name in MEMBER_REQUIRED:
        require(name in value, 'CONFIG_FIELD_REQUIRED:' + name)
    roots = value['roots']
    require(isinstance(roots, list) and 1 <= len(roots) <= 4, 'ROOT_COUNT')
    device = value.get('device', DEVICE)
    require(device == DEVICE, 'PHYSICAL_DEVICE_REQUIRED')
    binds = value['bind']
    require(binds == [BIND], 'FIXED_PHYSICAL_ENDPOINT_REQUIRED:bind')
    require(
        isinstance(value['exposure_listen'], str)
        and value['exposure_listen'] in (LISTEN, IPV6_LISTEN),
        'FIXED_PHYSICAL_ENDPOINT_REQUIRED:exposure_listen',
    )
    guest_bind = value.get('guest_bind')
    if guest_bind is not None:
        require(
            guest_bind == GUEST_BIND,
            'FIXED_PHYSICAL_ENDPOINT_REQUIRED:guest_bind',
        )
    runtime_root = path_field(value['runtime_root'], 'runtime_root')
    state_dir = path_field(value['state_dir'], 'state_dir')
    require(state_dir.parent == runtime_root, 'STATE_OUTSIDE_RUNTIME_ROOT')
    return {
        'binary': path_field(value['binary'], 'binary'),
        'permit': path_field(value['permit'], 'permit'),
        'identity_file': path_field(value['identity_file'], 'identity_file'),
        'ticket_file': path_field(value['ticket_file'], 'ticket_file'),
        'roots': [hex32_field(root, 'roots') for root in roots],
        'state_dir': state_dir,
        'runtime_root': runtime_root,
        'node': hex32_field(value['node'], 'node'),
        'ipv4': address_field(value['ipv4'], 'ipv4', NODE_PREFIXES[0]),
        'ipv6': address_field(value['ipv6'], 'ipv6', NODE_PREFIXES[1]),
        'bind': [BIND],
        'exposure_listen': value['exposure_listen'],
        'duration_seconds': count_field(
            value.get('duration_seconds', DEFAULT_DURATION),
            30,
            MAX_DURATION,
            'duration_seconds',
        ),
        'device': device,
        'guest_bind': guest_bind,
        'physical_netns_fd': netns_fd_field(value.get('physical_netns_fd')),
    }


def client_config(value):
    require(isinstance(value, dict), 'CONFIG_OBJECT_REQUIRED')
    require(set(value) <= CLIENT_KEYS, 'UNKNOWN_CONFIG_KEY')
    for name in CLIENT_REQUIRED:
        require(name in value, 'CONFIG_FIELD_REQUIRED:' + name)
    scope = (value['device'], value['source'], value['destination'])
    require(scope in CLIENT_SCOPES, 'FIXED_PHYSICAL_CLIENT_SCOPE_REQUIRED')
    payload = value.get('payload')
    if payload is None:
        data = DEFAULT_PAYLOAD
    else:
        require(
            isinstance(payload, str) and 0 < len(payload) <= MAX_PAYLOAD,
            'PAYLOAD_BUDGET',
        )
        data = payload.encode()
    output = value.get('output')
    return {
        'device': scope[0],
        'source': fixed_endpoint(scope[1], scope[1], 'source'),
        'destination': fixed_endpoint(scope[2], scope[2], 'destination'),
        'source_text': scope[1],
        'destination_text': scope[2],
        'payload': data,
        'rounds': count_field(value.get('rounds', 1), 1, MAX_ROUNDS, 'rounds'),
        'timeout_seconds': count_field(
            value.get('timeout_seconds', 20), 1, 60, 'timeout_seconds'
        ),
        'output': None if output is None else path_field(output, 'output'),
        'physical_netns_fd': netns_fd_field(value.get('physical_netns_fd')),
    }


def uid_map_row(value):
    """The only accepted shape is a single three-field numeric mapping row."""
    rows = [row.split() for row in value.splitlines() if row.strip()]
    require(len(rows) == 1 and len(rows[0]) == 3, 'SINGLE_UID_MAP_REQUIRED')
    require(all(field.isdigit() for field in rows[0]), 'UID_MAP_NOT_NUMERIC')
    return tuple(int(field) for field in rows[0])


def require_mapping(value):
    inner, outer, count = uid_map_row(value)
    require(
        not (inner == 0 and outer == 0 and count == 4294967295),
        'INITIAL_USER_NAMESPACE_NOT_ALLOWED',
    )
    require(count == 1 and outer != 0, 'SINGLE_NON_INITIAL_MAPPING_REQUIRED')


def ns_type(fd):
    """The kernel's namespace type for a namespace fd, via `NS_GET_NSTYPE`."""
    try:
        return fcntl.ioctl(fd, NS_GET_NSTYPE)
    except OSError as error:
        raise RuntimeError('PHYSICAL_NETNS_FD_NOT_A_NAMESPACE:' + str(error.errno))


def netns_inode(fd):
    inode = os.fstat(fd).st_ino
    require(inode != 0, 'PHYSICAL_NETNS_FD_ZERO_INODE')
    return inode


def anchor_netns(fd):
    """Validates one inherited physical-netns reference and returns it hardened.

    A new user namespace cannot read `/proc/<ppid>/ns/net` (the parent is outside our
    user namespace), so the operator must pass a real namespace fd opened before
    `unshare --user`. Only that kernel-typed fd is trusted: an ordinary file, a
    non-netns namespace, or a stale/foreign netns is refused. The returned fd is marked
    close-on-exec so no downstream child inherits the host namespace handle.
    """
    require(
        isinstance(fd, int) and not isinstance(fd, bool),
        'PHYSICAL_NETNS_FD_REQUIRED',
    )
    require(fd >= 3, 'PHYSICAL_NETNS_FD_MINIMUM')
    try:
        observed = os.fstat(fd)
    except OSError as error:
        raise RuntimeError('PHYSICAL_NETNS_FD_OPEN:' + str(error.errno))
    # Namespace FDs themselves are S_IFREG; only the namespace ioctl proves their type.
    require(ns_type(fd) == CLONE_NEWNET, 'PHYSICAL_NETNS_FD_NOT_NETNS')
    anchor = netns_inode(fd)
    # The live current namespace must be the same object, so a stale or foreign anchor
    # cannot stand in for the one this process really lives in.
    try:
        current = os.stat('/proc/thread-self/ns/net')
    except OSError as error:
        raise RuntimeError('CURRENT_NETNS_UNREADABLE:' + str(error.errno))
    require(
        (observed.st_dev, anchor) == (current.st_dev, current.st_ino),
        'PHYSICAL_NETNS_FD_MISMATCH',
    )
    os.set_inheritable(fd, False)
    require(not os.get_inheritable(fd), 'PHYSICAL_NETNS_FD_STILL_INHERITABLE')
    return anchor


def require_user_namespace():
    """One new user namespace only; the inherited anchor proves the network namespace."""
    require_mapping(Path('/proc/self/uid_map').read_text())


def host_namespace_anchor(anchor_fd=None):
    """The external client's physical anchor: the inherited fd, or the plain-host check.

    The client normally runs unshared-free, where the parent's namespace is readable and
    the pre-existing comparison is still exact. Under the same `unshare --user` wrapper the
    inherited fd is used with identical validation. Neither branch relaxes the frozen
    device, address or port set, and the member role never accepts the fallback.
    """
    if anchor_fd is not None:
        return anchor_netns(anchor_fd), 'inherited_fd'
    mine = os.readlink('/proc/thread-self/ns/net')
    parent = os.readlink(f'/proc/{os.getppid()}/ns/net')
    require(mine == parent, 'PHYSICAL_NETWORK_NAMESPACE_REQUIRED')
    return os.stat('/proc/thread-self/ns/net').st_ino, 'parent_namespace'


def forwardable(command):
    require(isinstance(command, dict), 'MANAGEMENT_COMMAND_NOT_OBJECT')
    event = FORWARD_OPS.get(command.get('op'))
    require(event is not None, 'MANAGEMENT_COMMAND_NOT_ALLOWED')
    return event


def relay(actor, command, expected, timeout=RELAY_TIMEOUT):
    """Writes one JSON line and replays the child's real events until the reply arrives.

    A `command_error` row is returned as the child sent it, never rewritten into a pass.
    `timeout` is the caller's remaining window, so a slow Member can never outlive it.
    """
    actor.process.stdin.write(json.dumps(command) + '\n')
    actor.process.stdin.flush()
    until = time.monotonic() + timeout
    while True:
        left = until - time.monotonic()
        if left <= 0:
            raise RuntimeError('MEMBER_COMMAND_DEADLINE')
        try:
            line = actor.lines.get(timeout=left)
        except queue.Empty:
            raise RuntimeError('MEMBER_COMMAND_DEADLINE')
        if line is None:
            raise RuntimeError('MEMBER_EXITED')
        try:
            row = json.loads(line)
        except ValueError:
            raise RuntimeError('MEMBER_OUTPUT_NOT_JSON')
        sys.stdout.write(line if line.endswith('\n') else line + '\n')
        sys.stdout.flush()
        if isinstance(row, dict) and row.get('event') in ('command_error', expected):
            return row


def transfer_request(command, op):
    """The one local transfer shape: family and size only, never address, port or argv."""
    require(
        isinstance(command, dict) and set(command) == TRANSFER_KEYS,
        'GUEST_TRANSFER_SCHEMA',
    )
    require(command['op'] == op, 'GUEST_TRANSFER_SCHEMA')
    require(isinstance(command['ipv6'], bool), 'GUEST_TRANSFER_FAMILY')
    return command['ipv6'], count_field(command['bytes'], 1, MAX_TRANSFER, 'bytes')


def guest_leaf(status, ipv6):
    """The Member SDK's own Guest-side address of one ready reverse leaf.

    Only the Member's `guest_host_status` decides the address this client may reach, so a
    transfer can never name its own target.
    """
    bindings = status.get('bindings') if isinstance(status, dict) else None
    require(isinstance(bindings, list), 'GUEST_STATUS_SHAPE')
    target = next(
        (
            row
            for row in bindings
            if row.get('direction') == 3 and row.get('port') == TRANSFER_PORT
        ),
        None,
    )
    require(target is not None, 'GUEST_DIRECTION_3_LEAF_REQUIRED')
    return ip_field(
        target.get('guest6' if ipv6 else 'guest4'), 'GUEST_LEAF_ADDRESS_MISSING'
    )


def run_transfer(keeper, address, port, size, timeout):
    """One bounded application flow through the SDK's own owned leaf address."""
    argv = base.ns_command(
        keeper,
        sys.executable,
        '-B',
        str(GUEST_CLIENT),
        '--client',
        address,
        str(port),
        str(size),
    )
    completed = subprocess.run(
        argv, check=False, capture_output=True, text=True, timeout=timeout
    )
    require(
        completed.returncode == 0,
        'GUEST_TRANSFER_CLIENT_EXIT:'
        + str(completed.returncode)
        + ':'
        + completed.stderr[:512],
    )
    row = json.loads(completed.stdout)
    require(isinstance(row, dict), 'GUEST_TRANSFER_RESULT')
    require(row.get('bytes') == size, 'GUEST_TRANSFER_BYTE_MISMATCH')
    return {'argv': argv, 'exit': completed.returncode, 'result': row}


class LineReader:
    """Bounded, non-blocking line reader over a raw descriptor.

    `select()` plus `TextIO.readline()` loses commands: the text layer may already hold
    later lines that `select()` on the underlying descriptor cannot see, and a half line
    without a newline blocks `readline()` past the configured window. Reading the
    descriptor directly into a bounded buffer fixes both without changing the protocol.
    """

    def __init__(self, stream):
        self.fd = stream.fileno()
        self.buffer = b''
        self.eof = False
        # stdin is owned by this reader for the whole role; nothing else reads it.
        os.set_blocking(self.fd, False)

    def poll(self, timeout):
        """Complete lines available after waiting up to `timeout` seconds."""
        if self.eof and not self.buffer:
            return []
        ready, _, _ = select.select([self.fd], [], [], max(0.0, timeout))
        if ready:
            self._fill()
        return self._drain()

    def _fill(self):
        # Bounded per call: a fast writer cannot keep this loop busy past one poll.
        for _ in range(MAX_CHUNKS_PER_POLL):
            try:
                chunk = os.read(self.fd, READ_CHUNK)
            except BlockingIOError:
                return
            if not chunk:
                self.eof = True
                return
            self.buffer += chunk
            # Keep reading until the descriptor reports empty, so a short final line and the
            # EOF behind it are both seen in the same poll instead of one poll later.

    def _drain(self):
        lines = []
        while b'\n' in self.buffer:
            raw, self.buffer = self.buffer.split(b'\n', 1)
            require(len(raw) <= MAX_LINE, 'MANAGEMENT_LINE_TOO_LONG')
            lines.append(raw.decode('utf-8', 'replace'))
        # A trailing line without a newline is only complete at EOF; an over-long pending
        # half line is refused here instead of growing without bound.
        require(len(self.buffer) <= MAX_LINE, 'MANAGEMENT_LINE_TOO_LONG')
        if self.eof and self.buffer:
            lines.append(self.buffer.decode('utf-8', 'replace'))
            self.buffer = b''
        return lines


def run_commands(reader, deadline, handler, check=None):
    """Feeds complete management lines to `handler` until stop, EOF or the deadline.

    Every line already read is handled even when the writer never sends another byte, and
    a half line is dropped when the window expires instead of blocking the role. Returns
    `(termination, received_lines, forwarded_commands)`; the handler returns `'stop'`,
    `'forward'` or `None` and never sees a blank line.
    """
    pending = []
    received = forwarded = 0
    termination = 'duration'
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        if check is not None:
            check()
        if not pending:
            pending = reader.poll(min(remaining, 0.2))
            if not pending and reader.eof:
                termination = 'stdin_eof'
                break
            continue
        line = pending.pop(0)
        if not line.strip():
            continue
        received += 1
        outcome = handler(line)
        if outcome == 'stop':
            termination = 'stop'
            break
        if outcome == 'forward':
            forwarded += 1
    return termination, received, forwarded


def harness_status(command_errors, forwarded_commands):
    """The harness reports what it did, never an Exposure result of its own.

    Only the parent can declare the component outcome, from the real Member events, the
    physical client's digest/FIN and the cleanup receipt together. A rejected SDK command
    is surfaced as its own non-clean status rather than folded into either outcome, and
    status-only or rejected-input-only sessions stay `READY_ONLY`.
    """
    if command_errors:
        return 'HARNESS_MEMBER_COMMAND_ERRORS'
    return (
        'STOPPED_HARNESS_NOT_ACCEPTED'
        if forwarded_commands
        else 'READY_ONLY_NOT_ACCEPTED'
    )


def physical_snapshot(config, required=CAMPUS, reason='CAMPUS_ADDRESS_NOT_ON_DEVICE'):
    """Read-only record of the starting physical namespace, interface and addresses.

    `required` is the one frozen address this role's peer pair needs on the device; the
    Guest coordinator asks for the external host's address with its own reason code.
    """
    # No `/proc/<ppid>/ns/*` lookup: inside the new user namespace the parent is out of
    # reach, and the verified anchor fd already names this namespace.
    links = json.loads(
        base.checked(['ip', '-j', 'link', 'show', 'dev', config['device']])
    )
    addresses = json.loads(base.checked(['ip', '-j', 'address', 'show']))
    require(bool(links), 'PHYSICAL_DEVICE_MISSING')
    observed = {
        row['local']
        for interface in addresses
        if interface.get('ifname') == config['device']
        for row in interface.get('addr_info', [])
    }
    require(required in observed, reason)
    # Recorded only; the trusted anchor was validated and inode-matched in anchor_netns(),
    # never self-certified by re-reading the current namespace here.
    return {
        'netns_inode': os.stat('/proc/thread-self/ns/net').st_ino,
        'uid_map': Path('/proc/self/uid_map').read_text().split(),
        'device': config['device'],
        'device_addresses': sorted(observed),
        'links': links,
    }


def prepare(config):
    """A brand-new owned runtime root; an existing one is refused rather than reused."""
    root, state = config['runtime_root'], config['state_dir']
    require(not root.exists(), 'RUNTIME_ROOT_EXISTS')
    root.mkdir(mode=0o700)
    state.mkdir(mode=0o700)
    output = root / 'output'
    output.mkdir(mode=0o700)
    return output


def _fd_open(fd):
    """Whether `fd` is still open here; used only for the cleanup receipt."""
    if fd is None:
        return False
    try:
        os.fstat(fd)
        return True
    except OSError:
        return False


def find(actors, name):
    return next((actor for actor in actors if actor.name == name), None)


def final_event(actor, terminal):
    """Whether the role's own final event really arrived before it exited."""
    for line in actor.output:
        try:
            row = json.loads(line)
        except ValueError:
            continue
        if isinstance(row, dict) and row.get('event') == terminal:
            return True
    return False


def stop_role(actor, entry, errors, receipt, terminal=None):
    """One role's shutdown: graceful receipt first, forced reap always, both bounded.

    A failed graceful receipt must never skip the forced stop, and a failing stop must
    never abort the remaining roles: Member, backend and keeper each own one entry.
    `receipt` is the SDK's own reply to `stop`, or `None` where the role has no console;
    `terminal` is that SDK's own final event where it differs from the Member's.
    """
    graceful = receipt is not None
    if graceful and actor.process.poll() is None:
        try:
            entry['stop_reply'] = relay(
                actor,
                {'op': 'stop'},
                receipt,
                timeout=GRACE_STOP_TIMEOUT,
            )
        except (OSError, RuntimeError, queue.Empty) as error:
            # The receipt is evidence, not the cleanup: the forced stop below still runs.
            entry['stop_receipt_error'] = type(error).__name__ + ':' + str(error)
            errors.append(actor.name + ':stop_receipt:' + str(error))
    try:
        entry['exit'] = actor.stop()
        if graceful:
            require(entry['exit'] == 0, actor.name.upper() + '_UNCLEAN_EXIT')
        if terminal is not None and not final_event(actor, terminal):
            # A clean exit without its own final event is still not a clean shutdown.
            errors.append(actor.name + ':TERMINAL_EVENT_MISSING:' + terminal)
    except (OSError, RuntimeError, subprocess.SubprocessError) as error:
        entry['error'] = type(error).__name__ + ':' + str(error)
        errors.append(actor.name + ':' + str(error))


def lifecycle(actors, report, output, roles=MEMBER_ROLES):
    """Stops every created role in `roles` order; every step is bounded."""
    errors = []
    for name, receipt, terminal in roles:
        actor = find(actors, name)
        entry = {'role': name, 'pid': None, 'exit': None, 'reaped': True}
        if actor is None:
            entry['absent'] = True
            report['cleanup'].append(entry)
            continue
        entry['pid'] = actor.process.pid
        stop_role(actor, entry, errors, receipt, terminal)
        entry['reaped'] = (
            entry['pid'] <= 0 or not Path(f'/proc/{entry["pid"]}').exists()
        )
        if not entry['reaped']:
            errors.append(name + ':NOT_REAPED')
        report['cleanup'].append(entry)
    for actor in actors:
        try:
            (output / (actor.name + '.stdout.log')).write_text(''.join(actor.output))
        except OSError as error:
            errors.append('log-' + actor.name + ':' + str(error))
    report['cleanup_errors'] = errors
    report['owned_pids_absent'] = all(entry['reaped'] for entry in report['cleanup'])
    if errors or not report['owned_pids_absent']:
        report['status'] = 'FAIL_CLEANUP'


def guarded_cleanup(actors, report, output, roles=MEMBER_ROLES):
    """Cleanup runs even under a terminating signal and records it instead of dying."""
    watched = {signal.SIGTERM, signal.SIGINT, signal.SIGALRM}
    mask = signal.pthread_sigmask(signal.SIG_BLOCK, watched)
    previous = {number: signal.getsignal(number) for number in watched}

    def record_signal(number, frame):
        report['cleanup_signal_count'] = report.get('cleanup_signal_count', 0) + 1
        report['status'] = 'FAIL_INTERRUPTED'

    for number in watched:
        signal.signal(number, record_signal)
    signal.alarm(0)
    signal.pthread_sigmask(signal.SIG_SETMASK, mask)
    try:
        lifecycle(actors, report, output, roles)
    except (OSError, RuntimeError, subprocess.SubprocessError) as error:
        # A surprise inside cleanup must still leave a receipt for the parent.
        report.setdefault('cleanup_errors', []).append(
            'lifecycle:' + type(error).__name__ + ':' + str(error)
        )
        report['status'] = 'FAIL_CLEANUP'
    finally:
        signal.pthread_sigmask(signal.SIG_BLOCK, watched)
        for number, handler in previous.items():
            signal.signal(number, handler)
        signal.pthread_sigmask(signal.SIG_SETMASK, mask)
    (output / 'result.json').write_text(json.dumps(report, indent=2) + '\n')


def load_config(path, parser):
    require(path.is_absolute(), 'ABSOLUTE_CONFIG_PATH_REQUIRED')
    try:
        return parser(json.loads(path.read_text()))
    except (OSError, ValueError) as error:
        raise RuntimeError('CONFIG_UNREADABLE:' + type(error).__name__)


def transfer(member, keeper, command, report, deadline):
    """One owned-leaf application flow to the SDK's own Guest address, never a caller one.

    The Member SDK is authoritative for the Guest mapping: only `guest_host_status` decides
    which address this client may reach, and the remaining coordinator window bounds the
    subprocess. A rejection is reported as such; it is never rewritten into a pass.
    """
    left = deadline - time.monotonic()
    if left <= 0:
        report['transfer_errors'].append('COORDINATOR_DEADLINE')
        emit({'event': 'guest_transfer_error', 'reason': 'COORDINATOR_DEADLINE'})
        return
    try:
        ipv6, size = transfer_request(command, 'guest_transfer')
        row = relay(
            member,
            {'op': 'guest_status'},
            FORWARD_OPS['guest_status'],
            timeout=left,
        )
        if row.get('event') == 'command_error':
            raise RuntimeError('GUEST_STATUS:' + str(row.get('reason')))
        address = guest_leaf(row, ipv6)
        left = deadline - time.monotonic()
        if left <= 0:
            raise RuntimeError('COORDINATOR_DEADLINE')
        done = run_transfer(keeper, address, TRANSFER_PORT, size, timeout=left)
    except (
        OSError,
        RuntimeError,
        ValueError,
        queue.Empty,
        subprocess.SubprocessError,
    ) as error:
        reason = type(error).__name__ + ':' + str(error)
        report['transfer_errors'].append(reason)
        emit({'event': 'guest_transfer_error', 'reason': reason})
        return
    entry = {
        'ipv6': ipv6,
        'bytes': size,
        'client': address,
        'port': TRANSFER_PORT,
        **done,
    }
    report['guest_transfers'].append(entry)
    emit({'event': 'guest_transfer', **entry})
    return


def coordinate(config_path, anchor_fd=None):
    resolved = None
    anchor = None
    try:
        config = load_config(config_path, coordinator_config)
        resolved = chosen_anchor(anchor_fd, config['physical_netns_fd'])
        require_user_namespace()
        anchor = anchor_netns(resolved)
        output = prepare(config)
    except (OSError, RuntimeError) as error:
        # The anchor failure is reported, never caught and ignored.
        emit({'status': 'FAIL', 'reason': type(error).__name__ + ':' + str(error)})
        return 1
    finally:
        # Validation is done either way; only the inode is carried forward, so the
        # inherited host namespace handle is never left open across the session.
        if (
            isinstance(resolved, int)
            and not isinstance(resolved, bool)
            and resolved >= 3
        ):
            try:
                os.close(resolved)
            except OSError:
                pass
    base.COMMAND_LOG = output / 'commands.jsonl'
    base_script = str(Path(base.__file__).resolve())
    # The Member must outlive this coordinator's own window, so the graceful stop path ends
    # the session instead of the Member's internal duration expiry.
    member_duration = min(config['duration_seconds'] + 30, BOUND)
    report = {
        'scope': ('physical cross-network IPv6 native Member/Exposure component, '
        if config['exposure_listen'] == IPV6_LISTEN else
        'physical same-campus IPv4 native Member/Exposure component, ')
        + 'not three-network N05 acceptance',
        'status': 'FAIL',
        'public_deployment_allowed': False,
        'driver_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        'base_driver_sha256': hashlib.sha256(
            Path(base.__file__).read_bytes()
        ).hexdigest(),
        'started_unix': time.time(),
        'member_duration_seconds': member_duration,
        'physical_netns_fd': resolved,
        # A real cross-check of the bounded close above: `close()` errors are swallowed, so
        # this reports whether the anchor actually went away.
        'physical_netns_fd_closed': resolved is not None and not _fd_open(resolved),
        'physical_netns_inode': anchor,
        'bind': config['bind'],
        'exposure_listen': config['exposure_listen'],
        'guest_bind': config['guest_bind'],
        'backend6': None,
        'member_command_errors': [],
        'guest_transfers': [],
        'transfer_errors': [],
        'cleanup': [],
    }
    actors = []
    backend6 = None

    def interrupted(signum, frame):
        raise KeyboardInterrupt(f'bounded coordinator signal {signum}')

    signal.signal(signal.SIGTERM, interrupted)
    signal.signal(signal.SIGALRM, interrupted)
    # Bounded work phase; guarded_cleanup below clears the alarm so its own bounded waits
    # (Member stop, then backend, then keeper) always get to run inside BOUND.
    signal.alarm(WORK_BOUND)
    try:
        report['physical'] = physical_snapshot(config)
        keeper = base.Actor(
            ['unshare', '--net', '--', sys.executable, '-B', base_script, '--hold'],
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

        member_config = {
            'identity_file': str(config['identity_file']),
            'ticket_file': str(config['ticket_file']),
            'roots': config['roots'],
            'state_dir': str(config['state_dir']),
            'bind': config['bind'],
            'scope': 'native',
            'business_pid': info['pid'],
            'business_inode': info['inode'],
            'initialize': True,
            'duration_seconds': member_duration,
            'exposure_enabled': True,
            'bootstraps': [],
        }
        if config['guest_bind'] is not None:
            member_config['guest_bind'] = config['guest_bind']
        member_json = config['runtime_root'] / 'member.json'
        member_json.write_text(json.dumps(member_config))
        member_json.chmod(0o600)
        member = base.Actor(
            [
                str(config['binary']),
                'member-native',
                str(member_json),
                str(config['permit']),
            ],
            output,
            'member',
        )
        actors.append(member)
        ready = member.wait('ready', timeout=30)
        report['member_ready'] = ready
        require(ready['node'] == config['node'], 'MEMBER_NODE_MISMATCH')
        require(ready['node_ipv4'] == str(config['ipv4']), 'MEMBER_IPV4_MISMATCH')
        require(ready['node_ipv6'] == str(config['ipv6']), 'MEMBER_IPV6_MISMATCH')
        require(ready.get('business_inode') == info['inode'], 'MEMBER_KEEPER_MISMATCH')

        # Only the owned business namespace is configured; the host is never touched.
        for command in (
            ['link', 'set', 'lo', 'up'],
            ['address', 'add', str(config['ipv4']) + '/32', 'dev', 'm6tun0'],
            [
                '-6',
                'address',
                'add',
                str(config['ipv6']) + '/128',
                'dev',
                'm6tun0',
                'nodad',
            ],
            ['link', 'set', 'm6tun0', 'up'],
        ):
            base.checked(base.ns_command(info, 'ip', *command))
        owned = json.loads(
            base.checked(
                base.ns_command(info, 'ip', '-j', 'address', 'show', 'dev', 'm6tun0')
            )
        )
        observed = {
            row['local']
            for interface in owned
            for row in interface.get('addr_info', [])
        }
        require(
            {str(config['ipv4']), str(config['ipv6'])} <= observed,
            'OWNED_M6TUN_ADDRESS_MISSING',
        )
        report['owned_interface'] = [interface.get('ifname') for interface in owned]
        report['owned_routes'] = json.loads(
            base.checked(
                base.ns_command(info, 'ip', '-j', 'route', 'show', 'dev', 'm6tun0')
            )
        )

        backend = base.Actor(
            base.ns_command(
                info,
                sys.executable,
                '-B',
                base_script,
                '--backend',
                str(config['ipv4']),
                str(BACKEND_PORT),
                BACKEND_LABEL,
            ),
            output,
            'backend',
        )
        actors.append(backend)
        backend_ready = backend.wait('backend_ready', timeout=15)
        report['backend'] = {
            'pid': backend.process.pid,
            'address': f'{config["ipv4"]}:{BACKEND_PORT}',
            'label': BACKEND_LABEL,
            'window_seconds': BACKEND_WINDOW,
            'event': backend_ready,
        }
        if config['guest_bind'] is not None or config['exposure_listen'] == IPV6_LISTEN:
            # IPv6 Exposure selects the owned IPv6 backend without enabling Guest.
            backend6 = base.Actor(
                base.ns_command(
                    info,
                    sys.executable,
                    '-B',
                    base_script,
                    '--backend',
                    str(config['ipv6']),
                    str(BACKEND_PORT),
                    BACKEND_LABEL,
                ),
                output,
                'backend6',
            )
            actors.append(backend6)
            report['backend6'] = {
                'pid': backend6.process.pid,
                'address': f'{config["ipv6"]}:{BACKEND_PORT}',
                'label': BACKEND_LABEL,
                'window_seconds': BACKEND_WINDOW,
                'event': backend6.wait('backend_ready', timeout=15),
            }
        emit(
            {
                'event': 'coordinator_ready',
                'scope': report['scope'],
                'member': ready,
                'keeper': {'pid': info['pid'], 'inode': info['inode']},
                'backend': report['backend'],
                'backend6': report['backend6'],
                'uid_map': Path('/proc/self/uid_map').read_text().split(),
                'physical': {
                    'anchor_fd': resolved,
                    'anchor_inode': anchor,
                    'anchor_fd_closed': report['physical_netns_fd_closed'],
                    'netns_inode': report['physical']['netns_inode'],
                    'device': config['device'],
                    'bind': config['bind'],
                    'exposure_listen': config['exposure_listen'],
                },
                'runtime_root': str(config['runtime_root']),
                'state_dir': str(config['state_dir']),
                'public_deployment_allowed': False,
            }
        )

        started = time.monotonic()
        deadline = started + config['duration_seconds']
        reader = LineReader(sys.stdin)

        def check():
            running = [('keeper', keeper), ('member', member), ('backend', backend)]
            if backend6 is not None:
                running.append(('backend6', backend6))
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
                emit({'event': 'coordinator_error', 'reason': 'MALFORMED_COMMAND'})
                return None
            operation = command.get('op')
            if operation == 'stop':
                return 'stop'
            if operation == 'status':
                emit(
                    {
                        'event': 'coordinator_status',
                        'uptime_seconds': time.monotonic() - started,
                        'member_alive': member.process.poll() is None,
                        'backend_alive': backend.process.poll() is None,
                        'backend6_alive': (
                            backend6 is not None and backend6.process.poll() is None
                        ),
                        'keeper_pid': info['pid'],
                        'bind': config['bind'],
                        'exposure_listen': config['exposure_listen'],
                        'member_command_errors': len(report['member_command_errors']),
                    }
                )
                return None
            if operation == 'guest_transfer':
                return transfer(member, info, command, report, deadline)
            if operation in FORWARD_OPS:
                # The relay never waits past the remaining coordinator window.
                left = max(0.0, deadline - time.monotonic())
                expected = forwardable(command)
                if operation == 'member_status':
                    require(set(command) == {'op'}, 'MEMBER_STATUS_KEYS')
                    command = {'op': 'status'}
                row = relay(member, command, expected, timeout=left)
                if row.get('event') == 'command_error':
                    report['member_command_errors'].append(row.get('reason'))
                return 'forward'
            emit(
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
        ) = run_commands(reader, deadline, handler, check)
        # This harness never claims an Exposure result of its own.
        report['status'] = harness_status(
            report['member_command_errors'] + report['transfer_errors'],
            report['forwarded_commands'] + len(report['guest_transfers']),
        )
    except KeyboardInterrupt as error:
        report['status'] = 'FAIL_INTERRUPTED'
        report['reason'] = str(error)
    except (
        OSError,
        RuntimeError,
        ValueError,
        queue.Empty,
        subprocess.SubprocessError,
    ) as error:
        report['reason'] = type(error).__name__ + ':' + str(error)
        report['status'] = 'FAIL'
    finally:
        guarded_cleanup(actors, report, output)
    emit(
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
        }
    )
    # Only the two clean harness outcomes are exit 0, and neither claims acceptance.
    return 0 if report['status'] in CLEAN_STATUSES else 1


def socket_observation(stream, device, source, destination, attempt=None):
    """Read back the actual binding and peer, including IPv6 flow and scope IDs."""
    observed_device = stream.getsockopt(socket.SOL_SOCKET, SO_BINDTODEVICE, 256)
    if attempt is not None:
        attempt['device'] = observed_device.rstrip(b'\0').decode('utf-8', 'replace')
    require(observed_device.rstrip(b'\0') == device.encode(), 'DEVICE_NOT_BOUND')
    local = stream.getsockname()
    if attempt is not None:
        attempt['local'] = local
    peer = stream.getpeername()
    if attempt is not None:
        attempt['peer'] = peer
    family = ipaddress.ip_address(source[0]).version
    for actual, expected, reason in (
        (local, source, 'SOURCE_ADDRESS_NOT_BOUND'),
        (peer, destination, 'DESTINATION_ADDRESS_MISMATCH'),
    ):
        require(
            isinstance(actual, tuple)
            and len(actual) == (4 if family == 6 else 2)
            and (family != 6 or actual[2:] == (0, 0))
            and actual[:2] == expected,
            reason,
        )
    return {'device': observed_device.rstrip(b'\0').decode(), 'local': local, 'peer': peer}


def attempt_event(attempt, name):
    attempt['phase'] = name
    attempt['events'][name] = {'unix': time.time(), 'monotonic': time.monotonic()}


def classify_attempt(error, phase):
    if isinstance(error, TimeoutError) or str(error) == 'CLIENT_TOTAL_DEADLINE':
        return 'timeout'
    if phase in ('socket_setup', 'socket_observation', 'configuration', 'await_arm'):
        return 'local_error'
    if isinstance(error, OSError):
        if error.errno in (errno.EADDRNOTAVAIL, errno.EADDRINUSE, errno.ENODEV,
                           errno.EACCES, errno.EPERM):
            return 'local_error'
        if error.errno == errno.ECONNREFUSED:
            return 'refused'
        if error.errno in (errno.ECONNRESET, errno.EPIPE, errno.ECONNABORTED):
            return 'reset'
    if isinstance(error, IncompleteReceive):
        return 'eof'
    return 'other_error'


class IncompleteReceive(RuntimeError):
    """The peer returned EOF before the required bytes arrived."""


def bind_physical(device, source, destination, timeout, attempt=None):
    """One explicit device, source and destination; no wildcard or default selection."""
    allowed = tuple(
        (item[0], fixed_endpoint(item[1], item[1], 'source'),
         fixed_endpoint(item[2], item[2], 'destination'))
        for item in CLIENT_SCOPES
    )
    require((device, source, destination) in allowed, 'FIXED_PHYSICAL_CLIENT_SCOPE_REQUIRED')
    family = socket.AF_INET6 if ipaddress.ip_address(source[0]).version == 6 else socket.AF_INET
    stream = socket.socket(family, socket.SOCK_STREAM)
    try:
        stream.settimeout(timeout)
        # Only the repeated round bind needs this; it relaxes nothing about the tuple.
        stream.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        # SO_BINDTODEVICE needs CAP_NET_RAW on this host; a missing capability fails here
        # instead of being silently replaced by a default-route connection.
        stream.setsockopt(socket.SOL_SOCKET, SO_BINDTODEVICE, device.encode() + b'\0')
        stream.bind(source)
        local = stream.getsockname()
        require(
            local == (source + (0, 0) if family == socket.AF_INET6 else source),
            'SOURCE_ADDRESS_NOT_BOUND',
        )
        if attempt is not None:
            attempt['bound_local'] = local
            attempt_event(attempt, 'connect_start')
        stream.connect(destination)
        if attempt is not None:
            attempt_event(attempt, 'connected')
            attempt['phase'] = 'socket_observation'
        observed = socket_observation(stream, device, source, destination, attempt)
        if attempt is not None:
            attempt.update(observed)
            attempt_event(attempt, 'socket_observed')
        return stream
    except BaseException:
        stream.close()
        raise


def attempt_reason(error):
    name = 'RuntimeError' if isinstance(error, IncompleteReceive) else type(error).__name__
    return name + ':' + str(error)


def receive_attempt(stream, count, attempt, field):
    data = b''
    while len(data) < count:
        part = stream.recv(count - len(data))
        if not part:
            attempt[field + '_eof'] = True
            attempt_event(attempt, field + '_eof')
            raise IncompleteReceive(
                'BACKEND_LABEL_MISSING' if field == 'label' else 'TCP_DIGEST_OR_FIN_MISMATCH'
            )
        data += part
        attempt[field + '_bytes'] = len(data)
    return data


def wait_revocation_arm(timeout):
    """Read exactly the short control line without an unbounded buffered read."""
    deadline = time.monotonic() + timeout
    fd = sys.stdin.fileno()
    expected = b'arm\n'
    received = b''
    while len(received) < len(expected):
        left = deadline - time.monotonic()
        if left <= 0 or not select.select([fd], [], [], left)[0]:
            raise TimeoutError('REVOCATION_ARM_TIMEOUT')
        part = os.read(fd, 1)
        require(part and part == expected[len(received):len(received) + 1],
                'REVOCATION_ARM_INVALID_OR_EOF')
        received += part


def revocation_event(attempt, event, number, label=None):
    attempt_event(attempt, event)
    row = {
        'event': event, 'round': number,
        'device': attempt['device'], 'local': attempt['local'], 'peer': attempt['peer'],
        **attempt['events'][event],
    }
    if label is not None:
        row['label_hex'] = label.hex()
    emit(row)


def client_attempt(config, number, attempt, await_revocation=False):
    if await_revocation:
        attempt['phase'] = 'configuration'
        require_revocation_config(config)
    attempt_event(attempt, 'socket_setup')
    stream = bind_physical(
        config['device'], config['source'], config['destination'],
        config['timeout_seconds'], attempt,
    )
    with stream:
        attempt_event(attempt, 'label_receive')
        label = receive_attempt(stream, 16, attempt, 'label')
        attempt_event(attempt, 'label_received')
        if await_revocation:
            require(label == BACKEND_LABEL.encode().ljust(16, b' '), 'UNEXPECTED_BACKEND')
            attempt['label_hex'] = label.hex()
            revocation_event(attempt, 'client_backend_ready', number, label)
            attempt_event(attempt, 'await_arm')
            wait_revocation_arm(config['timeout_seconds'])
            revocation_event(attempt, 'revocation_armed', number)
            attempt_event(attempt, 'revocation_receive')
            data = stream.recv(1)
            attempt['revocation_bytes'] = len(data)
            if not data:
                attempt_event(attempt, 'revocation_eof')
                raise IncompleteReceive('REVOCATION_EOF')
            raise RuntimeError('UNEXPECTED_DATA_AFTER_REVOKE')
        attempt_event(attempt, 'payload_send')
        stream.sendall(config['payload'])
        attempt_event(attempt, 'payload_sent')
        attempt_event(attempt, 'shutdown_write_start')
        stream.shutdown(socket.SHUT_WR)
        attempt_event(attempt, 'shutdown_write')
        attempt_event(attempt, 'reply_receive')
        reply = receive_attempt(stream, 40, attempt, 'reply')
        attempt_event(attempt, 'reply_received')
        attempt_event(attempt, 'verify')
        result = base.verify(label + reply, config['payload'])
        require(result['backend'] == BACKEND_LABEL, 'UNEXPECTED_BACKEND')
        attempt_event(attempt, 'fin_receive')
        fin = stream.recv(1)
        attempt['fin_bytes'] = len(fin)
        attempt['fin_eof'] = not fin
        if not fin:
            attempt_event(attempt, 'fin_eof')
        require(fin == b'', 'BACKEND_FIN_NOT_PROPAGATED')
    attempt_event(attempt, 'complete')
    return {
        'round': number,
        'backend': result['backend'],
        'bytes': result['bytes'],
        'sha256': result['sha256'],
        'fin_propagated': True,
        'device': attempt['device'],
        'local': attempt['local'],
        'peer': attempt['peer'],
    }


def require_revocation_config(config):
    scope = (config['device'], config['source_text'], config['destination_text'])
    require(
        scope in (('eno1', IPV6_SOURCES[2], IPV6_LISTEN),
                  (DEVICE, HOME_IPV6_SOURCES[2], HOME_LISTEN))
        and config['rounds'] == 1 and config['timeout_seconds'] <= 20,
        'REVOCATION_CLIENT_SCOPE_REQUIRED',
    )


def client_scope_class(config):
    """The fixed client family this tuple belongs to; used only for reporting."""
    if config['destination_text'] == HOME_LISTEN:
        return 'home-ipv6'
    if ipaddress.ip_address(config['source'][0]).version == 6:
        return 'campus-ipv6'
    return 'campus-ipv4'


def client_window(config):
    """Which of the two fixed home windows this source belongs to, or `None`.

    The Member keeps its original `max_connections` and lease timeout, so one window is
    four TCP attempts. The two windows use disjoint source ports, so a second window never
    reuses the first window's TIME_WAIT tuples. Only the home destination has windows; the
    port is already restricted to the eight fixed sources by `client_config`.
    """
    if config['destination_text'] != HOME_LISTEN:
        return None
    return (
        'home-window-2'
        if config['source'][1] in HOME_SOURCE_PORTS[4:]
        else 'home-window-1'
    )


def external_client(config_path, anchor_fd=None, await_revocation=False):
    chosen = None
    try:
        config = load_config(config_path, client_config)
        if await_revocation:
            require_revocation_config(config)
        chosen = chosen_anchor(anchor_fd, config['physical_netns_fd'], allow_none=True)
        # Only the original host namespace: a fresh netns would silently lose the device.
        anchor, anchor_source = host_namespace_anchor(chosen)
    except (OSError, RuntimeError) as error:
        emit({
            'status': 'FAIL', 'reason': type(error).__name__ + ':' + str(error),
            'outcome': 'local_error', 'attempts': [],
            'await_revocation': await_revocation,
        })
        return 1
    # The anchor already proved the namespace; releasing it keeps the host handle from
    # staying open while this role runs. Errors here are non-fatal and disappear with exit.
    if chosen is not None:
        try:
            os.close(chosen)
        except OSError:
            pass
    chosen_closed = chosen is None or not _fd_open(chosen)
    started = time.monotonic()

    def expired(number, frame):
        raise RuntimeError('CLIENT_TOTAL_DEADLINE')

    signal.signal(signal.SIGALRM, expired)
    signal.alarm(config['timeout_seconds'] * config['rounds'] + 5)
    rounds = []
    attempts = []
    reason = None
    outcome = 'success'
    try:
        for number in range(config['rounds']):
            attempt = {
                'round': number, 'phase': 'configuration', 'events': {},
                'await_revocation': await_revocation,
                'label_bytes': 0, 'label_eof': False,
                'reply_bytes': 0, 'reply_eof': False,
                'fin_bytes': 0, 'fin_eof': False,
            }
            attempts.append(attempt)
            try:
                rounds.append(client_attempt(config, number, attempt, await_revocation))
            except (OSError, RuntimeError) as error:
                attempt['outcome'] = classify_attempt(error, attempt['phase'])
                attempt['reason'] = attempt_reason(error)
                attempt['events']['failed'] = {
                    'unix': time.time(), 'monotonic': time.monotonic(),
                }
                raise
            attempt['outcome'] = 'success'
    except (OSError, RuntimeError) as error:
        reason = attempt_reason(error)
        outcome = attempt['outcome']
    finally:
        signal.alarm(0)
    report = {
        'scope': ('physical cross-network IPv6 external client; '
        if ipaddress.ip_address(config['source'][0]).version == 6 else
        'physical same-campus IPv4 external client; ')
        + 'the opaque payload is not TLS or SSH authentication',
        'scope_class': client_scope_class(config),
        'window': client_window(config),
        'status': 'FAIL' if reason else 'PASS_CLIENT_PHYSICAL_TCP_NOT_ACCEPTED',
        'reason': reason,
        'outcome': outcome,
        'await_revocation': await_revocation,
        'attempts': attempts,
        'authenticated': False,
        'mesh_started': False,
        'host_network_changed': False,
        'device': config['device'],
        'physical_netns_fd': chosen,
        # A real cross-check of the bounded close above.
        'physical_netns_fd_closed': chosen_closed,
        'physical_netns_inode': anchor,
        'physical_netns_source': anchor_source,
        'source': config['source_text'],
        'destination': config['destination_text'],
        'rounds': rounds,
        'elapsed_seconds': time.monotonic() - started,
    }
    if config['output'] is not None:
        config['output'].write_text(json.dumps(report, indent=2) + '\n')
    emit(report)
    return 1 if reason else 0


def self_test():
    import contextlib
    import io

    canonical = {
        'binary': '/opt/mesh-lab',
        'permit': '/run/m6/permit.json',
        'identity_file': '/run/m6/node.id',
        'ticket_file': '/run/m6/node.ticket',
        'roots': ['59' * 32],
        'state_dir': '/run/m6/root/member-state',
        'runtime_root': '/run/m6/root',
        'node': 'ac' * 32,
        'ipv4': '172.29.64.98',
        'ipv6': 'fd42:6::fffa:a1dc:9aac:4062',
        'bind': [BIND],
        'exposure_listen': LISTEN,
    }
    config = coordinator_config(json.loads(json.dumps(canonical)))
    assert str(config['ipv4']) == canonical['ipv4']
    assert str(config['ipv6']) == canonical['ipv6']
    assert config['bind'] == [BIND] and config['device'] == DEVICE
    assert config['duration_seconds'] == DEFAULT_DURATION
    assert config['guest_bind'] is None
    assert coordinator_config({**canonical, 'exposure_listen': IPV6_LISTEN})[
        'exposure_listen'
    ] == IPV6_LISTEN
    assert (
        coordinator_config({**canonical, 'guest_bind': GUEST_BIND})['guest_bind']
        == GUEST_BIND
    )
    for change in (
        {'unknown': 1},
        {'binary': 'opt/mesh-lab'},
        {'bind': [CAMPUS + ':47824']},
        {'bind': [BIND, GUEST_BIND]},
        {'bind': '0.0.0.0:47821'},
        {'bind': []},
        {'exposure_listen': CAMPUS + ':47820'},
        {'exposure_listen': LISTEN, 'device': 'eth0'},
        {'guest_bind': CAMPUS + ':443'},
        {'ipv4': '10.0.0.1'},
        {'ipv6': 'fd42:7::1'},
        {'node': 'AC' * 32},
        {'node': '00' * 32},
        {'roots': []},
        {'roots': [1]},
        {'duration_seconds': 29},
        {'duration_seconds': MAX_DURATION + 1},
        {'duration_seconds': True},
        {'state_dir': '/run/other/member-state'},
        {'state_dir': '/run/m6/root'},
    ):
        try:
            coordinator_config({**canonical, **change})
        except RuntimeError:
            continue
        raise AssertionError(f'accepted coordinator config {change}')
    for missing in MEMBER_REQUIRED:
        changed = {key: value for key, value in canonical.items() if key != missing}
        try:
            coordinator_config(changed)
        except RuntimeError:
            continue
        raise AssertionError(f'accepted missing {missing}')

    client = {
        'device': DEVICE,
        'source': CLIENT_SOURCE,
        'destination': CLIENT_DESTINATION,
    }
    parsed = client_config(client)
    assert parsed['source'] == (EXTERNAL, 47823)
    assert parsed['destination'] == (CAMPUS, 47822)
    assert parsed['payload'] == DEFAULT_PAYLOAD and parsed['rounds'] == 1
    assert parsed['output'] is None and parsed['timeout_seconds'] == 20
    for change in (
        {'source': '0.0.0.0:47823'},
        {'source': EXTERNAL},
        {'source': CLIENT_DESTINATION},
        {'destination': CAMPUS + ':443'},
        {'destination': CAMPUS + ':22'},
        {'destination': CLIENT_SOURCE},
        {'device': 'enp61s0f0np1'},
        {'rounds': 0},
        {'rounds': MAX_ROUNDS + 1},
        {'timeout_seconds': 0},
        {'timeout_seconds': 61},
        {'payload': 'x' * (MAX_PAYLOAD + 1)},
        {'output': 'relative.json'},
        {'extra': 1},
    ):
        try:
            client_config({**client, **change})
        except RuntimeError:
            continue
        raise AssertionError(f'accepted client config {change}')
    for missing in CLIENT_REQUIRED:
        changed = {key: value for key, value in client.items() if key != missing}
        try:
            client_config(changed)
        except RuntimeError:
            continue
        raise AssertionError(f'accepted client without {missing}')

    ipv6_client = {
        'device': 'eno1', 'source': IPV6_SOURCES[0], 'destination': IPV6_LISTEN
    }
    parsed6 = client_config(ipv6_client)
    assert parsed6['device'] == 'eno1'
    assert parsed6['source'] == ('240e:390:a99:5330::2', 47823)
    assert parsed6['destination'] == ('2001:da8:7009:6100:7aaa:82ff:fe38:f0d8', 47822)
    assert parsed6['source_text'] == IPV6_SOURCES[0] and parsed6['destination_text'] == IPV6_LISTEN
    for port, source in zip((47823, 47824, 47825, 47826), IPV6_SOURCES):
        selected = client_config({**ipv6_client, 'source': source})
        assert selected['source'] == ('240e:390:a99:5330::2', port)
        assert selected['source_text'] == source
    for change in (
        {'device': DEVICE},
        {'source': CLIENT_SOURCE},
        {'destination': CLIENT_DESTINATION},
        {'source': IPV6_SOURCES[0].replace('::2', '::3')},
        {'source': IPV6_SOURCES[0].replace('47823', '47827')},
        {'destination': IPV6_LISTEN.replace('47822', '47823')},
        {'source': IPV6_SOURCES[0].replace('::2', '::2%eno1')},
        {'destination': IPV6_LISTEN.replace('f0d8', 'f0d8%eno1')},
        {'source': '[::]:47823'},
    ):
        try:
            client_config({**ipv6_client, **change})
        except RuntimeError:
            continue
        raise AssertionError(f'accepted IPv6 client config {change}')

    # The fixed home IPv6 pair: the same campus device sources every carrier from the
    # campus global address to the one home listener, so no campus inbound rule is needed.
    home_client = {
        'device': DEVICE,
        'source': HOME_IPV6_SOURCES[0],
        'destination': HOME_LISTEN,
    }
    parsed_home = client_config(home_client)
    assert parsed_home['device'] == DEVICE == 'enp61s0f0np0'
    assert parsed_home['source'] == (CAMPUS_IPV6, 47825)
    assert parsed_home['destination'] == (HOME_IPV6, 47822)
    assert parsed_home['source_text'] == HOME_IPV6_SOURCES[0]
    assert (DEVICE, HOME_IPV6_SOURCES[0], HOME_LISTEN) in CLIENT_SCOPES
    assert len(CLIENT_SCOPES) == 1 + len(IPV6_SOURCES) + len(HOME_IPV6_SOURCES)
    assert len(HOME_IPV6_SOURCES) == 8 and len(CLIENT_SCOPES) == 13
    for port, source in zip(HOME_SOURCE_PORTS, HOME_IPV6_SOURCES):
        selected = client_config({**home_client, 'source': source})
        assert selected['source'] == (CAMPUS_IPV6, port)
        assert selected['source_text'] == source
        assert (DEVICE, source, HOME_LISTEN) in CLIENT_SCOPES
        assert selected['destination'] == (HOME_IPV6, 47822)
    # Two independent windows of four exact sources; the second never repeats the first,
    # so its four attempts cannot collide with the first window's TIME_WAIT tuples.
    assert HOME_SOURCE_PORTS[:4] == (47825, 47826, 47827, 47828)
    assert HOME_SOURCE_PORTS[4:] == (47829, 47830, 47831, 47832)
    assert not set(HOME_SOURCE_PORTS[:4]) & set(HOME_SOURCE_PORTS[4:])
    assert len(set(CLIENT_SCOPES)) == len(CLIENT_SCOPES)
    # Only this device, this IP and this one destination may carry the home tuples.
    assert {
        scope for scope in CLIENT_SCOPES if scope[2] == HOME_LISTEN
    } == {(DEVICE, source, HOME_LISTEN) for source in HOME_IPV6_SOURCES}
    # Each tuple is reported as its own fixed family; a window-2 tuple is not a window-1
    # tuple under another name.
    assert client_scope_class(parsed_home) == 'home-ipv6'
    assert client_scope_class(parsed6) == 'campus-ipv6'
    assert client_scope_class(parsed) == 'campus-ipv4'
    window2 = client_config({**home_client, 'source': HOME_IPV6_SOURCES[4]})
    assert window2['source'] == (CAMPUS_IPV6, 47829)
    assert client_scope_class(window2) == 'home-ipv6'
    assert window2['source'] != parsed_home['source']
    assert window2['destination'] == parsed_home['destination']
    # The two windows are reported as two, and only a home tuple has a window at all.
    assert client_window(parsed_home) == 'home-window-1'
    assert client_window(window2) == 'home-window-2'
    assert client_window(parsed6) is None and client_window(parsed) is None
    windows = {
        client_window(client_config({**home_client, 'source': source}))
        for source in HOME_IPV6_SOURCES
    }
    assert windows == {'home-window-1', 'home-window-2'}
    assert [
        client_config({**home_client, 'source': source})['source'][1]
        for source in HOME_IPV6_SOURCES[:4]
    ] == [47825, 47826, 47827, 47828]
    assert [
        client_config({**home_client, 'source': source})['source'][1]
        for source in HOME_IPV6_SOURCES[4:]
    ] == [47829, 47830, 47831, 47832]
    for change in (
        {'device': 'eno1'},
        {'device': 'enp61s0f0np1'},
        {'source': CLIENT_SOURCE},
        {'source': IPV6_SOURCES[0]},
        {'source': '[' + CAMPUS_IPV6 + ']:47823'},
        {'source': '[' + CAMPUS_IPV6 + ']:47824'},
        {'source': '[' + CAMPUS_IPV6 + ']:47833'},
        {'source': '[' + CAMPUS_IPV6 + ']:47829%enp61s0f0np0'},
        {'source': '[' + CAMPUS_IPV6.replace('f0d8', 'f0d9') + ']:47825'},
        {'source': '[' + CAMPUS_IPV6 + ']:47825%enp61s0f0np0'},
        {'source': '[::]:47825'},
        {'source': '[' + HOME_IPV6 + ']:47825'},
        {'destination': LISTEN},
        {'destination': IPV6_LISTEN},
        {'destination': '[' + HOME_IPV6 + ']:47823'},
        {'destination': '[' + HOME_IPV6.replace('5d4c', '5d4d') + ']:47822'},
        {'destination': '[' + HOME_IPV6 + ']:47822%enp61s0f0np0'},
    ):
        try:
            client_config({**home_client, **change})
        except RuntimeError:
            continue
        raise AssertionError(f'accepted home IPv6 client config {change}')

    # Exercise both families without creating a network socket.
    class FakeSocket:
        def __init__(self, family, kind, fault):
            self.family, self.kind, self.fault = family, kind, fault
            self.closed = False
            self.connected = False

        def settimeout(self, timeout):
            self.timeout = timeout

        def setsockopt(self, level, option, value):
            if option == SO_BINDTODEVICE:
                self.device = value

        def getsockopt(self, level, option, length):
            return b'wrong\0' if self.fault == 'device' else self.device

        def bind(self, source):
            self.source = source

        def getsockname(self):
            result = self.source + ((0, 0) if self.family == socket.AF_INET6 else ())
            if self.fault == 'local':
                return (result[0], result[1] + 1) + result[2:]
            if self.fault == 'local_scope':
                return result[:2] + (0, 1)
            if self.fault == 'local_flow':
                return result[:2] + (1, 0)
            return result

        def connect(self, destination):
            self.destination = destination
            self.connected = True

        def getpeername(self):
            result = self.destination + ((0, 0) if self.family == socket.AF_INET6 else ())
            if self.fault == 'peer':
                return (result[0], result[1] + 1) + result[2:]
            if self.fault == 'peer_scope':
                return result[:2] + (0, 1)
            if self.fault == 'peer_flow':
                return result[:2] + (1, 0)
            return result

        def close(self):
            self.closed = True

    original_socket = socket.socket
    try:
        cases = [(parsed, socket.AF_INET)] + [
            (client_config({**ipv6_client, 'source': source}), socket.AF_INET6)
            for source in IPV6_SOURCES
        ] + [
            (client_config({**home_client, 'source': source}), socket.AF_INET6)
            for source in HOME_IPV6_SOURCES
        ]
        for selected, family in cases:
            faults = [None, 'device', 'local', 'peer']
            if family == socket.AF_INET6:
                faults += ['local_scope', 'local_flow', 'peer_scope', 'peer_flow']
            for fault in faults:
                created = []

                def fake_socket(actual_family, kind):
                    result = FakeSocket(actual_family, kind, fault)
                    created.append(result)
                    return result

                socket.socket = fake_socket
                try:
                    stream = bind_physical(
                        selected['device'], selected['source'], selected['destination'], 20
                    )
                except RuntimeError:
                    assert fault is not None and created[0].closed, fault
                else:
                    assert fault is None and stream.family == family
                    assert stream.kind == socket.SOCK_STREAM and stream.connected
                    observed = socket_observation(
                        stream, selected['device'], selected['source'], selected['destination']
                    )
                    assert observed['device'] == selected['device']
                    assert observed['local'][:2] == selected['source']
                    assert observed['peer'][:2] == selected['destination']
                    stream.close()
        try:
            bind_physical('eno1', parsed6['source'], parsed['destination'], 20)
        except RuntimeError:
            pass
        else:
            raise AssertionError('accepted mixed-family socket')
        # The home tuples are bound to their own device and destination only: the campus
        # IPv6 source with the home listener, a home source with the campus listener, the
        # campus IPv4 client device and an unnamed port are all refused before any socket.
        for (device, source, destination) in (
            (DEVICE, parsed6['source'], parsed_home['destination']),
            ('eno1', parsed_home['source'], parsed_home['destination']),
            (DEVICE, parsed_home['source'], parsed6['destination']),
            (DEVICE, parsed_home['source'], (HOME_IPV6, 47833)),
            (DEVICE, parsed_home['source'], (HOME_IPV6, 47821)),
            ('ens18', parsed_home['source'], parsed_home['destination']),
            ('tailscale0', parsed_home['source'], parsed_home['destination']),
        ):
            try:
                bind_physical(device, source, destination, 20)
            except RuntimeError:
                pass
            else:
                raise AssertionError(
                    f'accepted unsigned scope {(device, source, destination)}'
                )
    finally:
        socket.socket = original_socket

    # Simulated client attempts retain actual partial reads, failure stages and timings.
    class AttemptSocket(FakeSocket):
        def __init__(self, family, kind, failure, reads):
            super().__init__(family, kind, None)
            self.failure = failure
            self.reads = list(reads)

        def __enter__(self):
            return self

        def __exit__(self, *args):
            self.close()

        def bind(self, source):
            if self.failure == 'bind':
                raise OSError(errno.EADDRNOTAVAIL, 'bad source')
            super().bind(source)

        def connect(self, destination):
            if self.failure == 'refused':
                raise OSError(errno.ECONNREFUSED, 'refused')
            if self.failure == 'timeout':
                raise TimeoutError('timed out')
            super().connect(destination)

        def recv(self, count):
            part = self.reads.pop(0)
            if isinstance(part, BaseException):
                raise part
            return part

        def sendall(self, payload):
            pass

        def shutdown(self, how):
            pass

    try:
        for failure, reads, expected, phase in (
            ('bind', [], 'local_error', 'socket_setup'),
            ('refused', [], 'refused', 'connect_start'),
            ('timeout', [], 'timeout', 'connect_start'),
            (None, [b'abc', b''], 'eof', 'label_eof'),
            (None, [OSError(errno.ECONNRESET, 'reset')], 'reset', 'label_receive'),
            (None, [b'backend-1'.ljust(16, b' '), b'123', b''], 'eof', 'reply_eof'),
        ):
            socket.socket = lambda family, kind: AttemptSocket(family, kind, failure, reads)
            attempt = {
                'round': 0, 'phase': 'configuration', 'events': {},
                'label_bytes': 0, 'label_eof': False,
                'reply_bytes': 0, 'reply_eof': False,
                'fin_bytes': 0, 'fin_eof': False,
            }
            try:
                client_attempt(parsed6, 0, attempt)
            except (RuntimeError, OSError) as error:
                assert classify_attempt(error, attempt['phase']) == expected
                assert attempt['phase'] == phase
            else:
                raise AssertionError(f'accepted simulated failure {failure}')
            if expected in ('eof', 'reset'):
                events = attempt['events']
                assert events['connect_start']['monotonic'] <= events['connected']['monotonic']
                assert events['connected']['monotonic'] <= events['socket_observed']['monotonic']
                assert attempt['device'] == parsed6['device']
                assert attempt['local'][:2] == parsed6['source']
                assert attempt['peer'][:2] == parsed6['destination']
            if phase == 'label_eof':
                assert attempt['label_bytes'] == 3 and attempt['label_eof']
            if phase == 'reply_eof':
                assert attempt['label_bytes'] == 16 and attempt['reply_bytes'] == 3
                assert attempt['reply_eof'] and 'shutdown_write' in attempt['events']
        assert classify_attempt(OSError(errno.ECONNRESET, 'reset'), 'socket_observation') == 'local_error'
        assert classify_attempt(TimeoutError(), 'connect_start') == 'timeout'
    finally:
        socket.socket = original_socket

    # The revocation control path uses simulated stdin and sockets only.
    revocation_config = client_config({**ipv6_client, 'source': IPV6_SOURCES[2]})
    require_revocation_config(revocation_config)
    home_revocation = client_config({**home_client, 'source': HOME_IPV6_SOURCES[2]})
    require_revocation_config(home_revocation)
    for invalid in (
        parsed6,
        parsed_home,
        {**home_revocation, 'rounds': 2},
        {**home_revocation, 'timeout_seconds': 21},
        {**revocation_config, 'rounds': 2},
        {**revocation_config, 'timeout_seconds': 21},
    ):
        try:
            require_revocation_config(invalid)
        except RuntimeError:
            pass
        else:
            raise AssertionError('accepted invalid revocation scope')

    class FakeInput:
        def fileno(self):
            return 123

    original_stdin, original_select, original_read = sys.stdin, select.select, os.read
    try:
        for control, data, expected, expected_phase in (
            (b'arm\n', b'', 'eof', 'revocation_eof'),
            (b'bad\n', b'', 'local_error', 'await_arm'),
            (b'', b'', 'local_error', 'await_arm'),
            (None, b'', 'timeout', 'await_arm'),
            (b'arm\n', b'x', 'other_error', 'revocation_receive'),
            (b'arm\n', OSError(errno.ECONNRESET, 'reset'), 'reset', 'revocation_receive'),
        ):
            remaining = bytearray(control or b'')
            sys.stdin = FakeInput()
            select.select = lambda readers, writers, errors, timeout: (
                [] if control is None else readers, [], []
            )
            os.read = lambda fd, count: bytes([remaining.pop(0)]) if remaining else b''
            created = []

            def revocation_socket(family, kind):
                stream = AttemptSocket(
                    family, kind, None, [b'backend-1'.ljust(16, b' '), data]
                )
                stream.sent = False
                stream.shut = False
                stream.sendall = lambda payload: setattr(stream, 'sent', True)
                stream.shutdown = lambda how: setattr(stream, 'shut', True)
                created.append(stream)
                return stream

            socket.socket = revocation_socket
            attempt = {
                'round': 0, 'phase': 'configuration', 'events': {},
                'label_bytes': 0, 'label_eof': False,
                'reply_bytes': 0, 'reply_eof': False,
                'fin_bytes': 0, 'fin_eof': False,
            }
            with contextlib.redirect_stdout(io.StringIO()) as output:
                try:
                    client_attempt(revocation_config, 0, attempt, True)
                except (RuntimeError, OSError) as error:
                    assert classify_attempt(error, attempt['phase']) == expected
                    assert attempt['phase'] == expected_phase
                else:
                    raise AssertionError('revocation attempt unexpectedly succeeded')
            rows = [json.loads(line) for line in output.getvalue().splitlines()]
            assert rows[0]['event'] == 'client_backend_ready'
            assert rows[0]['label_hex'] == b'backend-1'.ljust(16, b' ').hex()
            assert not created[0].sent and not created[0].shut
            if control == b'arm\n':
                assert rows[1]['event'] == 'revocation_armed'
                assert rows[0]['monotonic'] <= rows[1]['monotonic']
                assert rows[1]['local'][:2] == list(revocation_config['source'])
                if expected == 'eof':
                    assert attempt['revocation_bytes'] == 0
                    assert attempt['events']['revocation_eof']['monotonic'] >= rows[1]['monotonic']
            else:
                assert len(rows) == 1

        # The ordinary positive path must not consult stdin or select.
        select.select = lambda *args: (_ for _ in ()).throw(AssertionError('unexpected stdin'))
        os.read = lambda *args: (_ for _ in ()).throw(AssertionError('unexpected stdin'))
        payload = parsed6['payload']
        response = hashlib.sha256(payload).digest() + len(payload).to_bytes(8, 'big')
        socket.socket = lambda family, kind: AttemptSocket(
            family, kind, None, [b'backend-1'.ljust(16, b' '), response, b'']
        )
        positive = {'events': {}, 'label_bytes': 0, 'reply_bytes': 0}
        assert client_attempt(parsed6, 0, positive)['fin_propagated']
    finally:
        sys.stdin, select.select, os.read = original_stdin, original_select, original_read
        socket.socket = original_socket

    for malformed in ('', '0 0\n', '0 0 1 2\n', '0 x 1\n', '0 0 context\n'):
        try:
            require_mapping(malformed)
        except RuntimeError:
            pass
        else:
            raise AssertionError(f'accepted uid map {malformed!r}')
    for initial in ('0 0 4294967295\n', '         0          0 4294967295\n'):
        try:
            require_mapping(initial)
        except RuntimeError as error:
            assert 'INITIAL_USER_NAMESPACE_NOT_ALLOWED' in str(error)
        else:
            raise AssertionError(f'accepted initial user namespace {initial!r}')
    require_mapping('         0       1000          1\n')
    for value in ('0 0 1\n', '0 1000 1\n0 2000 1\n', '0 1000 2\n'):
        try:
            require_mapping(value)
        except RuntimeError:
            pass
        else:
            raise AssertionError(f'accepted uid map {value!r}')

    assert set(FORWARD_OPS).isdisjoint(LOCAL_OPS)
    assert forwardable({'op': 'expose'}) == 'exposed'

    # Inherited physical-netns anchor: only a kernel-typed netns fd matching the live
    # namespace is accepted, and it must end up close-on-exec.
    anchor_fd = os.open('/proc/thread-self/ns/net', os.O_RDONLY | os.O_CLOEXEC)
    live_inode = os.stat('/proc/thread-self/ns/net').st_ino
    try:
        os.set_inheritable(anchor_fd, True)
        assert anchor_netns(anchor_fd) == live_inode
        assert not os.get_inheritable(anchor_fd), 'anchor stayed inheritable'
        assert ns_type(anchor_fd) == CLONE_NEWNET
    finally:
        os.close(anchor_fd)
    with tempfile.TemporaryFile() as plain:
        try:
            anchor_netns(plain.fileno())
        except RuntimeError as caught:
            assert 'PHYSICAL_NETNS_FD' in str(caught), caught
        else:
            raise AssertionError('ordinary file accepted as a netns anchor')
    for bad in (None, True, 'fd', 0, 1, 2, -1, 3.0):
        try:
            anchor_netns(bad)
        except RuntimeError as caught:
            assert 'PHYSICAL_NETNS_FD' in str(caught), (bad, caught)
        else:
            raise AssertionError(f'accepted anchor {bad!r}')
    try:
        anchor_netns(4095)  # not open in this process
    except RuntimeError as caught:
        assert 'PHYSICAL_NETNS_FD_OPEN' in str(caught), caught
    else:
        raise AssertionError('accepted a closed fd number')
    for bad in (True, 2, -1, 3.0, '3'):
        try:
            netns_fd_field(bad)
        except RuntimeError as caught:
            assert 'PHYSICAL_NETNS_FD_INVALID' in str(caught), (bad, caught)
        else:
            raise AssertionError(f'accepted config fd {bad!r}')
    assert netns_fd_field(None) is None and netns_fd_field(7) == 7
    assert chosen_anchor(None, 5) == 5 and chosen_anchor(5, None) == 5
    assert chosen_anchor(None, None, allow_none=True) is None
    for candidates in ((None, None), (5, 6)):
        try:
            chosen_anchor(*candidates)
        except RuntimeError:
            pass
        else:
            raise AssertionError(f'accepted anchor sources {candidates}')
    try:
        chosen_anchor(5, 6, allow_none=True)
    except RuntimeError:
        pass
    else:
        raise AssertionError('accepted two anchors')
    # Both roles take the anchor through config without widening the frozen scope.
    assert (
        coordinator_config({**canonical, 'physical_netns_fd': 9})['physical_netns_fd']
        == 9
    )
    assert client_config({**client, 'physical_netns_fd': 9})['physical_netns_fd'] == 9
    assert coordinator_config(canonical)['physical_netns_fd'] is None
    assert client_config(client)['physical_netns_fd'] is None
    for bad in ({'physical_netns_fd': True}, {'physical_netns_fd': '3'}):
        try:
            coordinator_config({**canonical, **bad})
        except RuntimeError:
            continue
        raise AssertionError(f'accepted coordinator {bad}')
    # Closing the validated anchor is bounded and idempotent, so cleanup cannot wedge.
    assert _fd_open(None) is False and _fd_open(4095) is False
    closed_fd = os.open('/proc/thread-self/ns/net', os.O_RDONLY | os.O_CLOEXEC)
    assert _fd_open(closed_fd) is True
    os.close(closed_fd)
    assert _fd_open(closed_fd) is False
    assert forwardable({'op': 'exposure_lease'}) == 'exposure_lease'
    # The Guest SDK's own admin ops are relayed, mapped to their real reply events.
    for operation, event in (
        ('guest_resource', 'guest_resource'),
        ('guest_grant', 'guest_grant'),
        ('guest_bundle', 'guest_bundle'),
        ('guest_status', 'guest_host_status'),
        ('member_status', 'status'),
    ):
        assert forwardable({'op': operation}) == event
    assert 'guest_transfer' not in FORWARD_OPS
    assert set(LOCAL_OPS) == {'stop', 'status', 'guest_transfer'}
    # A transfer carries a family and a bounded size only: no caller address, port or argv.
    assert transfer_request(
        {'op': 'guest_transfer', 'ipv6': True, 'bytes': 4096}, 'guest_transfer'
    ) == (True, 4096)
    assert transfer_request(
        {'op': 'guest_transfer', 'ipv6': False, 'bytes': 1}, 'guest_transfer'
    ) == (False, 1)
    for bad in (
        {'op': 'guest_transfer', 'ipv6': True},
        {'op': 'guest_transfer', 'ipv6': True, 'bytes': 4096, 'address': '10.0.0.1'},
        {'op': 'guest_transfer', 'ipv6': True, 'bytes': 4096, 'port': 22},
        {'op': 'guest_transfer', 'ipv6': True, 'bytes': 4096, 'argv': 'sh'},
        {'op': 'guest_transfer', 'ipv6': 'yes', 'bytes': 4096},
        {'op': 'guest_transfer', 'ipv6': True, 'bytes': 0},
        {'op': 'guest_transfer', 'ipv6': True, 'bytes': MAX_TRANSFER + 1},
        {'op': 'guest_transfer', 'ipv6': True, 'bytes': True},
        {'op': 'guest_transfer', 'bytes': 4096},
        {'op': 'transfer', 'ipv6': True, 'bytes': 4096},
        'guest_transfer',
    ):
        try:
            transfer_request(bad, 'guest_transfer')
        except RuntimeError:
            continue
        raise AssertionError(f'accepted transfer {bad!r}')

    # The leaf address always comes from the SDK's own status mapping, never the caller.
    host_status = {
        'event': 'guest_host_status',
        'enabled': True,
        'bindings': [
            {
                'direction': 2,
                'port': 8080,
                'guest4': '10.240.1.1',
                'guest6': 'fd42:7::1',
                'member4': '172.29.64.1',
                'member6': 'fd42:6::1',
            },
            {
                'direction': 3,
                'port': TRANSFER_PORT,
                'guest4': '10.240.2.2',
                'guest6': 'fd42:7::2',
                'member4': '172.29.64.2',
                'member6': 'fd42:6::2',
            },
        ],
    }
    assert guest_leaf(host_status, False) == '10.240.2.2'
    assert guest_leaf(host_status, True) == 'fd42:7::2'
    for bad in (
        {'event': 'guest_host_status', 'enabled': False, 'bindings': []},
        'guest_host_status',
        {
            'bindings': [
                {
                    'direction': 2,
                    'port': 8080,
                    'guest4': '10.240.1.1',
                    'guest6': 'fd42:7::1',
                }
            ]
        },
        {'bindings': [{'direction': 3, 'port': TRANSFER_PORT, 'guest4': 'x'}]},
        {'bindings': [{'direction': 3, 'port': TRANSFER_PORT}]},
    ):
        try:
            guest_leaf(bad, False)
        except RuntimeError:
            continue
        raise AssertionError(f'accepted guest status {bad!r}')
    # Extra keys are the Member's own strict-schema decision, so they are relayed verbatim
    # and rejected there with a real `command_error` rather than silently filtered here.
    assert forwardable({'op': 'expose', 'extra': 1}) == 'exposed'
    for bad in (
        {},
        {'op': 'stop'},
        {'op': 'status'},
        {'op': 'rm -rf /'},
        {'op': 1},
        [],
        'status',
    ):
        try:
            forwardable(bad)
        except RuntimeError:
            continue
        raise AssertionError(f'forwarded {bad!r}')

    # P2: no PASS without evidence. Zero commands, status-only and unknown-command flows
    # each produce a non-acceptance status, and only the parent may decide Exposure worked.
    assert harness_status([], 0) == 'READY_ONLY_NOT_ACCEPTED'
    assert harness_status([], 1) == 'STOPPED_HARNESS_NOT_ACCEPTED'
    assert harness_status([], 7) == 'STOPPED_HARNESS_NOT_ACCEPTED'
    assert harness_status(['EXPOSURE_DISABLED'], 1) == 'HARNESS_MEMBER_COMMAND_ERRORS'
    for status in (
        harness_status([], 0),
        harness_status([], 1),
        harness_status(['X'], 1),
    ):
        # No harness status may claim an Exposure pass.
        assert 'PASS' not in status, status
        assert not status.startswith('PASS'), status
        assert ('NOT_ACCEPTED' in status) or ('ERRORS' in status), status
    assert CLEAN_STATUSES == (
        'READY_ONLY_NOT_ACCEPTED',
        'STOPPED_HARNESS_NOT_ACCEPTED',
    )

    started = []

    class FakeStdin:
        def __init__(self, error=None):
            self.error = error

        def write(self, text):
            started.append('write')
            if self.error is not None:
                raise self.error

        def flush(self):
            pass

    class SilentQueue:
        """A Member that never answers: the graceful receipt deadline expires at once."""

        def get(self, timeout=None):
            raise queue.Empty

    class FakeActor:
        def __init__(
            self, name, lines=(), fail=None, code=0, stdin_error=None, silent=False
        ):
            self.name = name
            self.lines = SilentQueue() if silent else queue.Queue()
            if not silent:
                for line in lines:
                    self.lines.put(line)
            self.output = []
            self.fail, self.code = fail, code
            self.process = self
            self.process.stdin = FakeStdin(stdin_error)

        def poll(self):
            # A running owned child: `None`, exactly as `subprocess.Popen` reports it.
            return None

        @property
        def pid(self):
            return -1

        def stop(self):
            order.append(self.name)
            if self.fail is not None:
                raise self.fail
            return self.code

    order = []
    actor = FakeActor('member', lines=['{"event":"stopping"}\n'])
    with contextlib.redirect_stdout(io.StringIO()) as quiet:
        assert relay(actor, {'op': 'stop'}, 'stopping', timeout=1) == {
            'event': 'stopping'
        }
    # The relay echoes the child's own line unchanged, never a synthesised event.
    assert json.loads(quiet.getvalue()) == {'event': 'stopping'}
    assert started == ['write']
    error = FakeActor(
        'member', lines=['{"event":"command_error","reason":"EXPOSURE_DISABLED"}\n']
    )
    with contextlib.redirect_stdout(io.StringIO()):
        row = relay(error, {'op': 'expose'}, 'exposed', 1)
    assert row == {'event': 'command_error', 'reason': 'EXPOSURE_DISABLED'}
    with contextlib.redirect_stdout(io.StringIO()):
        try:
            relay(FakeActor('member', lines=[None]), {'op': 'status'}, 'status', 1)
        except RuntimeError as caught:
            assert 'MEMBER_EXITED' in str(caught)
        else:
            raise AssertionError('relay ignored a closed child')
        try:
            relay(FakeActor('member'), {'op': 'status'}, 'status', 0.05)
        except RuntimeError as caught:
            assert 'MEMBER_COMMAND_DEADLINE' in str(caught)
        else:
            raise AssertionError('relay did not honour its deadline')

    # Bounded, non-blocking stdin: two lines in one write with stdin still open must both
    # be delivered, a half line must not block, and EOF completes the last line.
    for payload, close, expected in (
        (b'{"a":1}\n{"b":2}\n', False, ['{"a":1}', '{"b":2}']),
        (b'{"a":1}\n{"b":2}\n', True, ['{"a":1}', '{"b":2}']),
        (b'{"half', True, ['{"half']),
    ):
        read_fd, write_fd = os.pipe()
        try:
            with os.fdopen(read_fd, 'rb') as source:
                os.write(write_fd, payload)
                if close:
                    os.close(write_fd)
                    write_fd = -1
                reader = LineReader(source)
                assert reader.poll(1) == expected, (payload, close)
                if not close:
                    # The half line stays pending rather than being fabricated.
                    assert reader.poll(0.05) == []
                    assert reader.buffer == b''
        finally:
            if write_fd >= 0:
                os.close(write_fd)
    read_fd, write_fd = os.pipe()
    try:
        with os.fdopen(read_fd, 'rb') as source:
            os.write(write_fd, b'{"pending')
            reader = LineReader(source)
            began = time.monotonic()
            assert reader.poll(0.2) == []
            assert time.monotonic() - began < 1, 'half line blocked past its window'
            # The half line is bounded: an over-long pending buffer is refused, not kept
            # growing. The oversized buffer is injected directly because a single pipe
            # write of that size would itself block.
            reader.buffer = b'x' * (MAX_LINE + 1)
            try:
                reader.poll(0.05)
            except RuntimeError as caught:
                assert 'MANAGEMENT_LINE_TOO_LONG' in str(caught)
            else:
                raise AssertionError('unbounded management line accepted')
    finally:
        os.close(write_fd)

    # P2: the command loop must consume every already-buffered line without needing EOF,
    # and must leave a half line at the deadline instead of blocking on it.
    read_fd, write_fd = os.pipe()
    try:
        with os.fdopen(read_fd, 'rb') as source:
            os.write(write_fd, b'one\ntwo\nthree\n')
            handled = []
            termination, received, forwarded = run_commands(
                LineReader(source),
                time.monotonic() + 0.5,
                lambda line: handled.append(line) or 'forward',
            )
            assert handled == ['one', 'two', 'three'], handled
            assert (termination, received, forwarded) == ('duration', 3, 3)
    finally:
        os.close(write_fd)
    read_fd, write_fd = os.pipe()
    try:
        with os.fdopen(read_fd, 'rb') as source:
            os.write(write_fd, b'complete\nhal')  # second line never finished
            began = time.monotonic()
            termination, received, forwarded = run_commands(
                LineReader(source),
                began + 0.3,
                lambda line: 'forward',
            )
            assert (termination, received, forwarded) == ('duration', 1, 1)
            assert time.monotonic() - began < 1.5, 'half line blocked past the window'
    finally:
        os.close(write_fd)
    # A `stop` line ends the loop immediately, before any later buffered command runs.
    read_fd, write_fd = os.pipe()
    try:
        with os.fdopen(read_fd, 'rb') as source:
            os.write(write_fd, b'stop\nafter\n')
            handled = []

            def stop_handler(line):
                handled.append(line)
                return 'stop' if line == 'stop' else 'forward'

            termination, received, forwarded = run_commands(
                LineReader(source), time.monotonic() + 0.5, stop_handler
            )
            assert handled == ['stop'], handled
            assert (termination, received, forwarded) == ('stop', 1, 0)
    finally:
        os.close(write_fd)

    with tempfile.TemporaryDirectory(prefix='bee-m6-campus-self-') as directory:
        output = Path(directory)
        report = {'status': 'PASS_TEST', 'cleanup': []}
        order.clear()
        with contextlib.redirect_stdout(io.StringIO()):
            lifecycle(
                [
                    FakeActor('keeper'),
                    FakeActor('member', lines=['{"event":"stopping"}\n']),
                    FakeActor('backend'),
                ],
                report,
                output,
            )
        assert order == ['member', 'backend', 'keeper'], order
        assert report['cleanup_errors'] == [] and report['owned_pids_absent']
        assert report['status'] == 'PASS_TEST'
        assert (output / 'member.stdout.log').exists()
        report = {'status': 'PASS_TEST', 'cleanup': []}
        order.clear()
        with contextlib.redirect_stdout(io.StringIO()):
            lifecycle(
                [
                    FakeActor('keeper'),
                    FakeActor(
                        'member',
                        lines=['{"event":"stopping"}\n'],
                        fail=RuntimeError('simulated cleanup error'),
                    ),
                    FakeActor('backend'),
                ],
                report,
                output,
            )
        assert order == ['member', 'backend', 'keeper'], order
        assert report['status'] == 'FAIL_CLEANUP'
        assert report['cleanup'][0]['error'].startswith('RuntimeError')
        assert report['cleanup'][0]['stop_reply'] == {'event': 'stopping'}
        assert report['cleanup_errors'], 'cleanup error was not reported'

        # P1: a failed graceful receipt must never skip the forced stop, and a failing
        # forced stop must never skip the remaining roles.
        for label, build in (
            ('receipt timeout', lambda: FakeActor('member', silent=True)),
            (
                'receipt broken pipe',
                lambda: FakeActor('member', stdin_error=BrokenPipeError(32, 'EPIPE')),
            ),
            ('receipt member exit', lambda: FakeActor('member', lines=[None])),
        ):
            report = {'status': 'PASS_TEST', 'cleanup': []}
            order.clear()
            with contextlib.redirect_stdout(io.StringIO()):
                lifecycle(
                    [FakeActor('keeper'), build(), FakeActor('backend')],
                    report,
                    output,
                )
            assert order == ['member', 'backend', 'keeper'], (label, order)
            assert report['status'] == 'FAIL_CLEANUP', label
            assert 'stop_receipt_error' in report['cleanup'][0], label
            assert report['cleanup'][0]['exit'] == 0, label
            assert any('stop_receipt' in entry for entry in report['cleanup_errors']), (
                label
            )

        # A forced stop raising subprocess.SubprocessError (the real Actor.stop timeout)
        # must still let backend and keeper run, with the error preserved.
        report = {'status': 'PASS_TEST', 'cleanup': []}
        order.clear()
        with contextlib.redirect_stdout(io.StringIO()):
            lifecycle(
                [
                    FakeActor('keeper'),
                    FakeActor(
                        'member',
                        lines=['{"event":"stopping"}\n'],
                        fail=subprocess.TimeoutExpired(['member'], 3),
                    ),
                    FakeActor('backend'),
                ],
                report,
                output,
            )
        assert order == ['member', 'backend', 'keeper'], order
        assert report['status'] == 'FAIL_CLEANUP'
        assert report['cleanup'][0]['error'].startswith('TimeoutExpired')
        assert report['cleanup'][1]['exit'] == 0
        assert report['cleanup'][2]['absent'] is True
        assert report['cleanup'][3]['exit'] == 0

        report = {'status': 'PASS_TEST', 'cleanup': []}
        order.clear()
        with contextlib.redirect_stdout(io.StringIO()):
            lifecycle(
                [
                    FakeActor('keeper'),
                    FakeActor('member', lines=['{"event":"stopping"}\n']),
                    FakeActor('backend', fail=subprocess.TimeoutExpired(['b'], 3)),
                ],
                report,
                output,
            )
        assert order == ['member', 'backend', 'keeper'], order
        assert report['cleanup'][3]['exit'] == 0

        report = {'status': 'PASS_TEST', 'cleanup': []}
        order.clear()
        lifecycle([FakeActor('keeper', code=-15)], report, output)
        assert order == ['keeper'] and report['status'] == 'PASS_TEST'
        assert [entry['role'] for entry in report['cleanup']] == [
            'member',
            'backend',
            'backend6',
            'keeper',
        ]
        assert report['cleanup'][0]['absent'] and report['cleanup'][3]['exit'] == -15
        assert find([FakeActor('keeper')], 'member') is None

        # The Guest-side second backend is its own role: it is stopped, never just logged.
        report = {'status': 'PASS_TEST', 'cleanup': []}
        order.clear()
        lifecycle(
            [
                FakeActor('keeper'),
                FakeActor('member', lines=['{"event":"stopping"}\n']),
                FakeActor('backend'),
                FakeActor('backend6', fail=RuntimeError('v6 backend stop')),
            ],
            report,
            output,
        )
        assert order == ['member', 'backend', 'backend6', 'keeper'], order
        assert report['status'] == 'FAIL_CLEANUP'
        assert report['cleanup'][2]['error'].startswith('RuntimeError')
        assert report['cleanup'][3]['exit'] == 0, (
            'keeper skipped after a failed backend'
        )

    # A transfer rejection is reported and never turned into a clean/pass status.
    assert harness_status(['GUEST_TRANSFER_CLIENT_EXIT:1'], 0) == (
        'HARNESS_MEMBER_COMMAND_ERRORS'
    )
    # A successful owned-leaf transfer is performed work, still never a PASS.
    assert harness_status([], 1) == 'STOPPED_HARNESS_NOT_ACCEPTED'
    assert harness_status([], 0) == 'READY_ONLY_NOT_ACCEPTED'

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
    print('SELF_TEST PASS')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--self-test', action='store_true')
    parser.add_argument('--member', type=Path, metavar='CONFIG')
    parser.add_argument('--external-client', type=Path, metavar='CONFIG')
    parser.add_argument('--await-revocation', action='store_true')
    parser.add_argument(
        '--physical-netns-fd',
        type=int,
        metavar='FD',
        help='inherited read-only netns fd opened before `unshare --user`',
    )
    args = parser.parse_args()
    if args.await_revocation and (
        args.external_client is None or args.member is not None or args.self_test
    ):
        parser.error('--await-revocation requires only --external-client')
    if args.self_test:
        self_test()
        return 0
    if args.member is not None and args.external_client is not None:
        parser.error('one role per invocation')
    if args.member is not None:
        return coordinate(args.member, args.physical_netns_fd)
    if args.external_client is not None:
        return external_client(
            args.external_client, args.physical_netns_fd, args.await_revocation
        )
    parser.error(
        'explicit --member CONFIG, --external-client CONFIG or --self-test needed'
    )


if __name__ == '__main__':
    raise SystemExit(main())
