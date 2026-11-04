#!/usr/bin/env python3
"""Phase A bootstrap for the independent OpenWrt IGD experiment: one owned namespace, two TAPs.

The scope is the link, not the product. This driver boots the already-installed 004 guest over a
throw-away child overlay inside its own user+network namespace, reads back the guest metadata the
later NAT phase depends on, and stops. There is no IGD object, no miniupnpd start, no DNAT rule,
no host interface or sysctl write, no native Node path, no SDK socket, and no CLI switch for any
of those.

The driver never approves itself. `--plan` writes one plan with the real creation time (wall and
monotonic) and the frozen source digests. An independent review then decides `ACCEPT`, and the
operator serialises that decision as an external six-key `review.json` — the driver neither
creates nor edits it. `--review PATH` re-checks that external acceptance against the plan and
prints its digest, `--review-sha256 HEX` refuses to run unless `<directory>/review.json` has
exactly that digest, names this plan, carries the frozen digests and is inside its 90 s window.
The serial transport, its bounded frame discipline and stop_qemu come from the frozen probe,
which is imported by path and never edited; this driver keeps its own read-only line table, so
the probe's blacklists are not widened for this phase.
"""
import argparse
import contextlib
import fcntl
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import signal
import stat
import struct
import subprocess
import sys
import time
from unittest import mock

MODULE = sys.modules[__name__]
HERE = Path(__file__).resolve().parent
DRIVER = Path(__file__).resolve()

# The probe is reused as a module, exactly as openwrt-install.py does. It is never edited: its
# FORBIDDEN list, its line table and its qemu_argv keep their own meaning, and this driver does
# not monkey-patch any of them.
_spec = importlib.util.spec_from_file_location('openwrt_console_probe',
                                               HERE / 'openwrt-console.py')
probe = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(probe)

ROOT = DRIVER.parents[2]
LAB = ROOT / 'target/openwrt-lab'
# The installed 004 disk, the immutable base under it and the private QEMU. The guest is booted
# from a child overlay backed by the installed one; neither frozen file is opened for writing.
INSTALLED = LAB / 'install/004-no-nic-install/overlay.qcow2'
BASE = LAB / 'images/25.12.5/x86-64/openwrt-25.12.5-x86-64-generic-ext4-combined.img'
QEMU_ROOT = LAB / 'tools/qemu/usr'
SETPRIV = Path('/usr/bin/setpriv')
PURPOSE = 'independent_openwrt_bootstrap'
PHASE = 'A'
SESSION_SECONDS = 90.0
# The window a review buys is one absolute 90 s from its own review, never a fresh 90 s from the
# moment this process starts; the last 12 s are reserved for the cleanup this run still owes
# (SIGTERM 5 + SIGKILL 5 + settle/metadata), and a start that cannot leave MIN_SESSION of real
# I/O after that reserve is refused before any TAP or QEMU exists.
CLEANUP_RESERVE = 12.0
MIN_SESSION = 20.0
MAX_SEND_BYTES = probe.MAX_SEND_BYTES

# These three digests are the frozen inputs, taken from
# target/parent-verification/openwrt-topology-design-001/source-hashes.sha256 (the probe digest is
# the one prior verification reported). They are written here in full: a prefix, a "whatever the
# file hashes to today" or a first-use acceptance is not a binding, and the plan refuses to be
# written unless the files really hash to these values.
FROZEN_SHA256 = {
    'probe': 'a4c9394a64031caee503b142c2f1b485b81d10de40c2c63397a09ddfef2e1c26',
    'installed_overlay':
        '3017eb91c7b64582cf3d865dfe19c26c7891cc1b8c4478b8c96572b224abc450',
    'base': 'c1b1fd769b8c73562b5a12f14bde1593189035c72ace1a8d949eb155a59c2416',
}
SOURCE_HASHES_DOC = 'target/parent-verification/openwrt-topology-design-001/source-hashes.sha256'
# Honest provenance: the images have no signature this phase can check. The QEMU tools are pinned
# by their post-plan digest, the prior fourteen-signature record is named but not attached, and no
# independent image signature is claimed.
PROVENANCE = {'source_hashes': SOURCE_HASHES_DOC, 'qemu_signature': 'not_verified',
              'prior_signatures': 'prior14sig_not_attached'}
DECISION = 'ACCEPT'
CASE = 'phaseA'

TUNSETIFF = 0x400454CA
IFF_TAP = 0x0002
IFF_NO_PI = 0x1000
TAP_NAMES = ('tap-lan', 'tap-wan')
# The two role addresses of this namespace. They are not the guest's: the guest keeps
# 192.168.1.1/24 on br-lan, and the default image has no WAN configuration at all.
TAP_ROLES = {'tap-lan': '192.168.1.10/24', 'tap-wan': '198.18.0.1/24'}
# This driver's own fixed virtio configuration, to be verified against the guest in this run. It
# is not a previously measured guest fact: nothing before this phase observed these two NICs.
GUEST_MACS = {'eth0': '02:00:00:00:01:01', 'eth1': '02:00:00:00:02:01'}
GUEST_LAN = '192.168.1.1/24'
INSTALLED_DB = '/lib/apk/db/installed'
MINIUPNPD = '/usr/sbin/miniupnpd'
NFT = '/usr/sbin/nft'
KEY_PATH = '/etc/apk/keys/openwrt-25.12.pem'
KEY_DIGEST = '27d61d827d64ccf2f46dce5f52aec6279404d4a00686dafb22f52f3b4ee675f8'
KEY_GLOB = '/etc/apk/keys/*.pem'
BINARY_MODE = 'rwxr-xr-x'
# 004 installed these two; the base keeps these four, and phase A refuses if either set moved.
NEW_PACKAGES = {'miniupnpd-nftables': '2.3.9-r2', 'libcap-ng': '0.8.4-r2'}
PREINSTALLED = {'libc': '1.2.5-r5', 'libmnl0': '1.0.5-r1',
                'libnftnl11': '1.3.1-r1', 'libuuid1': '2.41.5-r1'}
# The capability drop the prior CLI help proved. A TAP fd needs no helper and no capability once
# the address and link state are ours, so the QEMU child gets a bounding, inheritable and ambient
# set of nothing, plus no-new-privs, and this driver never weakens that.
CAP_DROP = ('--no-new-privs', '--bounding-set=-all', '--inh-caps=-all', '--ambient-caps=-all')
# install/004 console.log: `ls -l` colours the path. Only this parse reads a colour-free copy; the
# serial bytes, console.log and every kept frame stay exactly as the guest printed them.
SGR = re.compile(r'\x1b\[[0-9;]*m')
# Nothing of these may reach the QEMU command: a user-mode NIC, a host port forward, a share, a
# bridge, a helper program or an on-link TAP script are exactly the ways a session leaves this
# namespace. fd mode takes no script= at all.
FORBIDDEN_ARGV = ('user', 'hostfwd', 'share', 'bridge', 'helper', 'socket', 'virtfs', 'fsdev',
                  'passt', 'script=', 'downscript=', 'ifname=')
# The exact command shape this driver emits. An option outside this table is unknown and refused,
# and every option keeps its fixed arity, so a value can never smuggle an extra flag. Path values
# (the BIOS directory and the child disk) are checked against the plan by exact comparison, never
# by scanning the whole argv for these words: `/usr/share/qemu` is a path, not a share device.
VM_NAME = 'openwrt-lab-interop-bootstrap'
QEMU_ARITY = {'-name': 1, '-machine': 1, '-accel': 1, '-cpu': 1, '-smp': 1, '-m': 1,
              '-drive': 1, '-L': 1, '-display': 1, '-serial': 1, '-monitor': 1, '-nic': 1,
              '-netdev': 1, '-device': 1, '-no-reboot': 0}
QEMU_COUNTS = {'-name': 1, '-machine': 1, '-accel': 1, '-cpu': 1, '-smp': 1, '-m': 1,
               '-drive': 1, '-L': 1, '-display': 1, '-serial': 1, '-monitor': 1, '-nic': 1,
               '-netdev': 2, '-device': 2, '-no-reboot': 1}
QEMU_FIXED = {'-name': VM_NAME, '-machine': 'pc', '-accel': 'kvm', '-cpu': 'host',
              '-smp': '2', '-m': '256', '-display': 'none', '-serial': 'stdio',
              '-monitor': 'none', '-nic': 'none'}
DRIVE_TAIL = ('format=qcow2', 'if=virtio', 'cache=writeback')
DRIVE_NAME = 'child.qcow2'

# The one link listing this BusyBox 1.37 really offers: `ip -d link` is not supported (003 proved
# it prints the applet usage and returns 1), while `ip link show` prints name, flags and
# `link/ether`, which is all this phase parses. No ip-full, no package install, no fallback.
MACS_LINE = 'ip link show'
# The address read uses the family form the applet usage spells out (`-f inet`), so it does not
# depend on an abbreviation this image may or may not implement. `-4` was never executed, so this
# driver claims nothing about whether it works.
ADDR_LINE = 'ip -f inet addr show'
# Boot readiness: one declared, bounded, read-only wait, in the guest's own shell. It is a single
# serial frame, it only looks at this guest's local LAN address, and the pattern is anchored on
# both sides so `192.168.1.1/240` never matches. READY_ATTEMPTS is an upper bound, not a promise:
# the host's two clocks bound the same wait (Shell.send before the frame, Shell.fill on every
# 0.2 s poll). Running out or being cut is one FAIL; the eight validation commands stay untouched.
READY_IFACE = 'br-lan'
READY_ADDR = '192.168.1.1/24'
READY_ATTEMPTS = 20
READY_POLL_SECONDS = 1
READY_PATTERN = READY_ADDR.replace('.', '\\.')
READY_LINE = (f'i=0; while [ "$i" -lt {READY_ATTEMPTS} ]; do '
              f'if ip -f inet addr show dev {READY_IFACE} | grep -Eq '
              f"'(^|[^0-9]){READY_PATTERN}([^0-9]|$)'; then break; fi; "
              f'i=$((i+1)); sleep {READY_POLL_SECONDS}; done; '
              f'[ "$i" -lt {READY_ATTEMPTS} ]')
KEYS_LINE = f'sha256sum {KEY_GLOB}'
DB_INSTALLED_LINE = ("awk '/^P:(miniupnpd-nftables|libcap-ng)$/"
                     f"{{p=substr($0,3);getline;print p,substr($0,3)}}' {INSTALLED_DB}")
DB_BASE_LINE = ("awk '/^P:(libc|libmnl0|libnftnl11|libuuid1)$/"
                f"{{p=substr($0,3);getline;print p,substr($0,3)}}' {INSTALLED_DB}")
BINARY_LINE = f'ls -l {MINIUPNPD}'
NFT_BINARY_LINE = f'ls -l {NFT}'
NFT_TABLES_LINE = 'nft list tables'
# The whole read-only table, in the only order that can produce evidence. There is no user
# supplied line, no UCI write, no service start, no SDK socket and no `--help` probe here. The
# single readiness wait is first; the eight validation commands only run after it returned 0.
GUEST_STEPS = (('boot_ready', READY_LINE), ('link', MACS_LINE), ('addr', ADDR_LINE),
               ('keys', KEYS_LINE),
               ('db_installed', DB_INSTALLED_LINE), ('db_base', DB_BASE_LINE),
               ('binary', BINARY_LINE), ('nft_binary', NFT_BINARY_LINE),
               ('nft_tables', NFT_TABLES_LINE))
WHITELIST = frozenset(line for _, line in GUEST_STEPS)

INTERFACE_HEADER = re.compile(r'(?m)^\d+: (\S+):')
LINK_ETHER = re.compile(r'link/ether (\S+)')
INET = re.compile(r'inet (\d+\.\d+\.\d+\.\d+/\d+)')
NFT_TABLE = re.compile(r'(?m)^table (\S+ \S+)\r?$')
PACKAGE_LINE = re.compile(r'([a-z][a-z0-9+.-]*) ([0-9][0-9A-Za-z.+~_-]*)')
SHA256_HEX = re.compile(r'[0-9a-f]{64}')

# The plan is a strict, fixed-type document: an extra key is a different plan, not a richer one.
PLAN_TYPES = {'purpose': str, 'phase': str, 'created_wall': float, 'created_mono': float,
              'session_seconds': float, 'host': dict, 'paths': dict, 'source_sha256': dict,
              'tool_sha256': dict, 'provenance': dict, 'roles': dict, 'guest': dict,
              'network': dict, 'implemented': list, 'not_implemented': list}
PLAN_PATH_KEYS = frozenset({'driver', 'probe', 'installed_overlay', 'base', 'qemu', 'qemu_img',
                            'setpriv', 'lib', 'bios'})
PLAN_SOURCE_KEYS = frozenset({'driver', 'probe', 'installed_overlay', 'base'})
PLAN_TOOL_KEYS = frozenset({'qemu', 'qemu_img', 'setpriv'})
PLAN_PROVENANCE_KEYS = frozenset({'source_hashes', 'qemu_signature', 'prior_signatures'})
PLAN_HOST_KEYS = frozenset({'user_ns', 'net_ns'})
PLAN_ROLE_KEYS = frozenset({'lan', 'wan'})
PLAN_GUEST_KEYS = frozenset({'eth0_mac', 'eth1_mac', 'lan_address', 'key_path', 'key_digest',
                             'db_installed', 'db_base', 'miniupnpd_path', 'miniupnpd_mode',
                             'nft_path', 'nft_mode'})
PLAN_NETWORK_KEYS = frozenset({'public_dht', 'discovery_peers', 'internet'})
PLAN_ROLES = {'lan': {'tap': 'tap-lan', 'address': TAP_ROLES['tap-lan']},
              'wan': {'tap': 'tap-wan', 'address': TAP_ROLES['tap-wan']}}
PLAN_NETWORK = {'public_dht': False, 'discovery_peers': False, 'internet': False}
PLAN_GUEST = {'eth0_mac': GUEST_MACS['eth0'], 'eth1_mac': GUEST_MACS['eth1'],
              'lan_address': GUEST_LAN, 'key_path': KEY_PATH, 'key_digest': KEY_DIGEST,
              'db_installed': NEW_PACKAGES, 'db_base': PREINSTALLED,
              'miniupnpd_path': MINIUPNPD, 'miniupnpd_mode': BINARY_MODE,
              'nft_path': NFT, 'nft_mode': BINARY_MODE}
IMPLEMENTED = ['owned_namespace', 'two_tap_links', 'owned_netns_forwarding_baseline',
              'guest_metadata_readback']
NOT_IMPLEMENTED = ['igd', 'nat_mapping', 'native_node', 'wan_configuration', 'service_start']

# The external acceptance is six keys, written by the operator after an independent review. This
# driver only reads it: it can neither manufacture the decision nor the review artifact digest.
APPROVAL_KEYS = frozenset({'decision', 'case', 'plan_sha256', 'source_sha256',
                           'review_artifact_sha256', 'window'})
APPROVAL_WINDOW_KEYS = frozenset({'reviewed_wall', 'reviewed_mono', 'expires_wall'})


def require(condition, message):
    probe.require(condition, message)


class Refused(RuntimeError):
    """A fact this phase depends on is not proven, so the next step may not run."""

    def __init__(self, stage, reason):
        self.stage, self.reason = stage, reason
        super().__init__(f'{stage}: {reason}')


class Terminated(RuntimeError):
    """An outer SIGINT/SIGTERM: the session has to unwind through its own finally."""


def refuse(stage, problems):
    """The first problem stops the phase; the list is never indexed when it is empty."""
    if problems:
        raise Refused(stage, problems[0])


def wall():
    return time.time()


def mono():
    return time.monotonic()


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, 'rb') as stream:
        for chunk in iter(lambda: stream.read(1 << 20), b''):
            digest.update(chunk)
    return digest.hexdigest()


def ns_inode(kind):
    return os.stat(f'/proc/self/ns/{kind}').st_ino


def anchors():
    """The user and network namespace this process is in, as the probe recorded them."""
    return {'user_ns': ns_inode('user'), 'net_ns': ns_inode('net')}


FORWARD_PATH = '/proc/sys/net/ipv4/ip_forward'


def forwarding():
    """The one IPv4 knob this phase reads, and (in the owned namespace only) closes to 0."""
    return Path(FORWARD_PATH).read_text().strip()


def write_forwarding_zero():
    """The only sysctl write in this phase: the private namespace's own ip_forward."""
    Path(FORWARD_PATH).write_text('0\n')


def normalize_forwarding(cutoff, expires_wall):
    """Close IPv4 forwarding in this private namespace before any TAP, overlay or QEMU exists.

    Only reached after the host user+net anchors were proven to differ, the plan, the external
    approval, the window and the budget passed, and the owned namespace showed nothing but lo
    with no default route. Writing this knob can reset other IPv4 parameters of this namespace,
    which is acceptable exactly here (empty namespace, lo only) and never touches the host value:
    a run that fails any earlier check never gets here. Both clocks are consulted before the
    write and after the read-back, and a value that is neither 0 nor 1 is refused rather than
    written over.
    """
    guard(cutoff, expires_wall, 'the forwarding baseline')
    before = forwarding()
    if before == '0':
        return {'initial': '0', 'written': False, 'final': '0'}
    if before != '1':
        raise Refused('forwarding', f'net.ipv4.ip_forward is {before!r}, neither 0 nor 1')
    write_forwarding_zero()
    guard(cutoff, expires_wall, 'the forwarding read-back')
    after = forwarding()
    if after != '0':
        raise Refused('forwarding', f'net.ipv4.ip_forward is still {after!r} after writing 0')
    return {'initial': '1', 'written': True, 'final': '0'}


def nettool(argv):
    """One `ip` call in this namespace; a failing call stops the phase."""
    result = subprocess.run(argv, capture_output=True, text=True, timeout=30)
    require(result.returncode == 0,
            f'{argv[0]} {argv[1]} failed: {result.stderr.strip() or result.stdout.strip()}')
    return result.stdout


def links():
    return [line.split(':')[1].strip() for line in nettool(['ip', '-o', 'link']).splitlines()
            if ':' in line]


def default_routes():
    return [line for family in ('-4', '-6')
            for line in nettool(['ip', family, 'route']).splitlines()
            if line.split()[:1] == ['default']]


def library_env(lib):
    env = dict(os.environ)
    env['LD_LIBRARY_PATH'] = str(lib)
    return env


def frozen_input(value, directory=False):
    """One frozen input we own: absolute, already resolved, owned by us, of the expected kind."""
    raw = Path(value)
    resolved = raw.resolve()
    require(resolved == raw, f'{raw} resolves to {resolved}, not the frozen path')
    info = resolved.lstat()
    kind = stat.S_ISDIR if directory else stat.S_ISREG
    require(kind(info.st_mode), f'{resolved} is not a {"directory" if directory else "file"}')
    require(info.st_uid == os.geteuid(), f'{resolved} is not owned by uid {os.geteuid()}')
    return str(resolved)


def lab_path(value, directory=False):
    """One lab artefact: inside target/openwrt-lab, resolved, owned by us, expected kind."""
    resolved = probe.inside(value)
    info = resolved.lstat()
    kind = stat.S_ISDIR if directory else stat.S_ISREG
    require(kind(info.st_mode), f'{resolved} is not a {"directory" if directory else "file"}')
    require(info.st_uid == os.geteuid(), f'{resolved} is not owned by uid {os.geteuid()}')
    return str(resolved)


def frozen_paths():
    return {'driver': DRIVER, 'probe': HERE / 'openwrt-console.py',
            'installed_overlay': INSTALLED, 'base': BASE,
            'qemu': QEMU_ROOT / 'bin/qemu-system-x86_64',
            'qemu_img': QEMU_ROOT / 'bin/qemu-img', 'setpriv': SETPRIV,
            'lib': QEMU_ROOT / 'lib', 'bios': QEMU_ROOT / 'share/qemu'}


def system_path(value):
    """A host tool we do not own: absolute, already resolved, regular, not group/other writable."""
    raw = Path(value)
    resolved = raw.resolve()
    require(resolved == raw, f'{raw} resolves to {resolved}, not the frozen tool path')
    info = resolved.lstat()
    require(stat.S_ISREG(info.st_mode), f'{resolved} is not a regular file')
    require(not stat.S_IMODE(info.st_mode) & 0o022,
            f'{resolved} is writable by group or other: {oct(stat.S_IMODE(info.st_mode))}')
    return str(resolved)


def checked_inputs():
    """The frozen driver/probe, the lab images and the private QEMU, each one proven first."""
    paths = frozen_paths()
    checked = {name: frozen_input(paths[name]) for name in ('driver', 'probe')}
    checked.update({name: lab_path(paths[name]) for name in ('installed_overlay', 'base',
                                                            'qemu', 'qemu_img')})
    checked.update({name: lab_path(paths[name], directory=True) for name in ('lib', 'bios')})
    checked['setpriv'] = system_path(paths['setpriv'])
    return checked


def checked_directory(path):
    """A run directory we created: real, owned, mode 0700, never a symlink."""
    target = Path(path)
    info = target.lstat()
    require(not stat.S_ISLNK(info.st_mode), f'{target} is a symlink')
    require(stat.S_ISDIR(info.st_mode), f'{target} is not a directory')
    require(info.st_uid == os.geteuid(), f'{target} is not owned by uid {os.geteuid()}')
    require(stat.S_IMODE(info.st_mode) == 0o700,
            f'{target} is not mode 0700: {oct(stat.S_IMODE(info.st_mode))}')
    return target


def checked_file(path):
    """One small JSON file: real, owned, mode 0600, never a symlink."""
    target = Path(path)
    info = target.lstat()
    require(not stat.S_ISLNK(info.st_mode), f'{target} is a symlink')
    require(stat.S_ISREG(info.st_mode), f'{target} is not a regular file')
    require(info.st_uid == os.geteuid(), f'{target} is not owned by uid {os.geteuid()}')
    require(stat.S_IMODE(info.st_mode) == 0o600,
            f'{target} is not mode 0600: {oct(stat.S_IMODE(info.st_mode))}')
    return target


def dump(document):
    return (json.dumps(document, indent=2, sort_keys=True) + '\n').encode('utf-8')


def write_new(path, data):
    """A new file, 0600, never following a symlink and never overwriting one."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    with os.fdopen(fd, 'wb') as stream:
        stream.write(data)


def read_json(path):
    checked_file(path)
    data = Path(path).read_bytes()
    try:
        document = json.loads(data.decode('utf-8'))
    except ValueError as error:
        raise Refused('json', f'{path} is not JSON: {error}') from error
    return document, hashlib.sha256(data).hexdigest()


def plan_document():
    """One plan: real clocks, the frozen digests as files really are, and the tool digests."""
    paths = checked_inputs()
    actual = {name: sha256_file(paths[name]) for name in FROZEN_SHA256}
    for name, digest in FROZEN_SHA256.items():
        require(actual[name] == digest, f'{name} is not the frozen input any more: '
                                        f'{actual[name]} != {digest}')
    return {'purpose': PURPOSE, 'phase': PHASE,
            'created_wall': float(wall()), 'created_mono': float(mono()),
            'session_seconds': SESSION_SECONDS, 'host': anchors(), 'paths': paths,
            'source_sha256': {'driver': sha256_file(paths['driver']), **FROZEN_SHA256},
            'tool_sha256': {name: sha256_file(paths[name]) for name in PLAN_TOOL_KEYS},
            'provenance': dict(PROVENANCE), 'roles': PLAN_ROLES, 'guest': PLAN_GUEST,
            'network': PLAN_NETWORK, 'implemented': IMPLEMENTED,
            'not_implemented': NOT_IMPLEMENTED}


def fixed_key_problems(mapping, expected, what):
    missing = sorted(set(expected) ^ set(mapping))
    return [f'{what} keys are not the fixed set: {missing}'] if missing else []


def plan_problems(plan):
    """Strict keys, fixed types, frozen digests and the one purpose; anything else is refused."""
    if set(plan) != set(PLAN_TYPES):
        return [f'plan keys are not the fixed set: {sorted(set(plan) ^ set(PLAN_TYPES))}']
    problems = [f'{name} is not a {kind.__name__}' for name, kind in PLAN_TYPES.items()
                if not isinstance(plan[name], kind)]
    if problems:
        return problems
    for name, expected in (('paths', PLAN_PATH_KEYS), ('source_sha256', PLAN_SOURCE_KEYS),
                           ('tool_sha256', PLAN_TOOL_KEYS), ('provenance', PLAN_PROVENANCE_KEYS),
                           ('host', PLAN_HOST_KEYS), ('roles', PLAN_ROLE_KEYS),
                           ('guest', PLAN_GUEST_KEYS), ('network', PLAN_NETWORK_KEYS)):
        problems += fixed_key_problems(plan[name], expected, name)
    if problems:
        return problems
    if plan['purpose'] != PURPOSE:
        problems.append(f'the plan purpose is {plan["purpose"]}, not {PURPOSE}')
    if plan['phase'] != PHASE:
        problems.append(f'the plan phase is {plan["phase"]}, not {PHASE}')
    if plan['session_seconds'] != SESSION_SECONDS:
        problems.append(f'the session is {plan["session_seconds"]} s, not {SESSION_SECONDS}')
    if plan['created_wall'] <= 0 or plan['created_mono'] <= 0:
        problems.append('the plan has no real creation clock')
    if plan['provenance'] != PROVENANCE:
        problems.append(f'the provenance is not the honest one: {plan["provenance"]}')
    for name in sorted(PLAN_SOURCE_KEYS):
        if not SHA256_HEX.fullmatch(plan['source_sha256'][name]):
            problems.append(f'{name} is not a full sha256 in the plan')
    for name in sorted(PLAN_TOOL_KEYS):
        if not SHA256_HEX.fullmatch(plan['tool_sha256'][name]):
            problems.append(f'{name} is not a full sha256 in the plan')
    for name, digest in FROZEN_SHA256.items():
        if plan['source_sha256'][name] != digest:
            problems.append(f'{name} is not the frozen digest {digest}')
    if plan['roles'] != PLAN_ROLES:
        problems.append(f'the role addresses are not the fixed pair: {plan["roles"]}')
    if plan['guest'] != PLAN_GUEST:
        problems.append(f'the guest contract is not the fixed one: {plan["guest"]}')
    if plan['network'] != PLAN_NETWORK:
        problems.append(f'the network contract is not the fixed one: {plan["network"]}')
    if plan['implemented'] != IMPLEMENTED:
        problems.append(f'phase A implements {plan["implemented"]}, not exactly {IMPLEMENTED}')
    if 'nat_mapping' not in plan['not_implemented']:
        problems.append('the plan does not name nat_mapping as unimplemented')
    return problems


def path_problems(plan):
    current = checked_inputs()
    return [f'{name} is not the frozen private path: {plan["paths"][name]} != {current[name]}'
            for name in current if Path(plan['paths'][name]) != Path(current[name])]


def source_problems(plan):
    """The files still hash to what the plan says, and what the plan says is the frozen set."""
    current = {'driver': DRIVER, 'probe': HERE / 'openwrt-console.py',
               'installed_overlay': INSTALLED, 'base': BASE}
    problems = []
    for name, path in current.items():
        if plan['source_sha256'][name] != sha256_file(path):
            problems.append(f'{name} is not the planned source')
    for name, digest in FROZEN_SHA256.items():
        if plan['source_sha256'][name] != digest:
            problems.append(f'{name} is not the frozen digest')
    return problems


def tool_problems(plan):
    current = {'qemu': QEMU_ROOT / 'bin/qemu-system-x86_64',
               'qemu_img': QEMU_ROOT / 'bin/qemu-img', 'setpriv': SETPRIV}
    return [f'{name} changed since the plan locked it' for name, path in current.items()
            if plan['tool_sha256'][name] != sha256_file(path)]


def approval_problems(approval, plan, plan_sha):
    """The external decision has to name this plan, this case and the frozen sources."""
    if set(approval) != set(APPROVAL_KEYS):
        return [f'approval keys are not the fixed six: '
                f'{sorted(set(approval) ^ set(APPROVAL_KEYS))}']
    problems = [f'{name} is not a {kind.__name__}'
                for name, kind in (('decision', str), ('case', str), ('plan_sha256', str),
                                   ('source_sha256', dict), ('review_artifact_sha256', str),
                                   ('window', dict))
                if not isinstance(approval[name], kind)]
    if problems:
        return problems
    problems += fixed_key_problems(approval['source_sha256'], PLAN_SOURCE_KEYS, 'approval source')
    problems += fixed_key_problems(approval['window'], APPROVAL_WINDOW_KEYS, 'approval window')
    if problems:
        return problems
    if any(not isinstance(approval['window'][name], float) for name in APPROVAL_WINDOW_KEYS):
        return ['the approval window values are not numbers']
    if approval['decision'] != DECISION:
        problems.append(f'the review decision is {approval["decision"]!r}, not {DECISION}')
    if approval['case'] != CASE:
        problems.append(f'the review case is {approval["case"]!r}, not {CASE}')
    if approval['plan_sha256'] != plan_sha:
        problems.append('the approval names another plan than this plan.json')
    for name in sorted(PLAN_SOURCE_KEYS):
        if approval['source_sha256'][name] != plan['source_sha256'][name]:
            problems.append(f'{name} in the approval is not the planned source digest')
    for name in sorted(FROZEN_SHA256):
        if approval['source_sha256'][name] != FROZEN_SHA256[name]:
            problems.append(f'{name} in the approval is not the frozen digest')
    if not SHA256_HEX.fullmatch(approval['review_artifact_sha256']):
        problems.append('the independent review artifact digest is not a full sha256')
    return problems


def window_problems(plan, approval, wall_now, mono_now, mtime):
    """The window opens after the plan, holds for 90 s and closes before it can be reused."""
    window = approval['window']
    problems = []
    if abs((window['expires_wall'] - window['reviewed_wall']) - SESSION_SECONDS) > 1e-6:
        problems.append('the approval window is not the fixed 90 s')
    if wall_now <= plan['created_wall']:
        problems.append('the run starts before the plan was written')
    if window['reviewed_wall'] < plan['created_wall']:
        problems.append('the approval predates the plan')
    if window['reviewed_wall'] > wall_now:
        problems.append('the approval is from the future')
    if wall_now >= window['expires_wall']:
        problems.append('the approval window has expired')
    if not plan['created_mono'] <= window['reviewed_mono'] <= mono_now:
        problems.append('the monotonic clocks are out of order')
    if mono_now - window['reviewed_mono'] > SESSION_SECONDS:
        problems.append('the monotonic window is over 90 s old')
    if mtime > wall_now:
        problems.append('review.json carries an mtime in the future')
    if mtime < plan['created_wall']:
        problems.append('review.json predates the plan')
    return problems


def budget(approval, wall_now, mono_now):
    """(absolute fence, I/O cutoff, session seconds left) in the monotonic timeline.

    The fence is the earlier of the review's own monotonic end and its wall deadline converted
    into monotonic time, so a run that starts in the last second of the window cannot borrow a
    second 90 s. Everything the run still has to do, including its own cleanup, ends at the
    fence; the last CLEANUP_RESERVE seconds of it belong to that cleanup only.
    """
    window = approval['window']
    fence = min(window['reviewed_mono'] + SESSION_SECONDS,
                mono_now + (window['expires_wall'] - wall_now))
    cutoff = fence - CLEANUP_RESERVE
    return fence, cutoff, cutoff - mono_now


def budget_problems(approval, wall_now, mono_now):
    """A start that cannot leave a real session after the reserve is refused, not squeezed in."""
    fence, cutoff, left = budget(approval, wall_now, mono_now)
    if left <= MIN_SESSION:
        return [f'only {left:.1f} s of session left before the {CLEANUP_RESERVE:.0f} s cleanup '
                f'reserve and the {MIN_SESSION:.0f} s minimum; this review is not reusable']
    return []


def guard(cutoff, expires_wall, stage):
    """A new action needs both clocks: the mono cutoff and the wall expiry minus the reserve."""
    if mono() >= cutoff or wall() >= expires_wall - CLEANUP_RESERVE:
        raise Refused('fence', f'{stage} would start after the I/O cutoff')


def host_anchor_problems(plan, current):
    """Both anchors have to move: the planning host is where --plan and --review ran."""
    problems = []
    if current['user_ns'] == plan['host']['user_ns']:
        problems.append('the user namespace is still the planning host: run under '
                        'unshare --user --map-root-user')
    if current['net_ns'] == plan['host']['net_ns']:
        problems.append('the network namespace is still the planning host: run under '
                        'unshare --net')
    return problems


def preflight_problems(names, routes, forward):
    """The owned namespace has to be pristine, and its forwarding either already or fixably off."""
    problems = []
    if names != ['lo']:
        problems.append(f'the namespace already has interfaces: {names}')
    if routes:
        problems.append(f'the namespace already has a default route: {routes}')
    if forward not in ('0', '1'):
        problems.append(f'net.ipv4.ip_forward is {forward!r}, neither 0 nor 1')
    return problems


def open_taps():
    """Two non-persistent TAPs in this namespace; any failure releases the fds it opened."""
    opened = []
    try:
        for name in TAP_NAMES:
            fd = os.open('/dev/net/tun', os.O_RDWR | os.O_CLOEXEC | os.O_NONBLOCK)
            opened.append(fd)
            request = struct.pack('16sH', name.encode(), IFF_TAP | IFF_NO_PI) + bytes(22)
            granted = tunsetiff(fd, request)[:16].split(b'\x00')[0].decode()
            require(granted == name, f'TUNSETIFF returned {granted!r} for {name}')
        return opened
    except BaseException:
        close_all(opened)
        raise


def tunsetiff(fd, request):
    return fcntl.ioctl(fd, TUNSETIFF, request)


def close_all(fds):
    while fds:
        fd = fds.pop()
        try:
            os.close(fd)
        except OSError:
            pass


def configure_taps():
    """Link state and role addresses, inside this namespace only."""
    for tap, address in TAP_ROLES.items():
        nettool(['ip', 'link', 'set', tap, 'up'])
        nettool(['ip', 'addr', 'add', address, 'dev', tap])


def qemu_command(child, paths, fds):
    """setpriv drops every capability, then QEMU gets the two TAP fds and nothing else."""
    lan, wan = fds
    return [paths['setpriv'], *CAP_DROP, '--',
            paths['qemu'], '-name', VM_NAME, '-machine', 'pc',
            '-accel', 'kvm', '-cpu', 'host', '-smp', '2', '-m', '256',
            '-drive', f'file={child},format=qcow2,if=virtio,cache=writeback',
            '-L', paths['bios'], '-display', 'none', '-serial', 'stdio',
            '-monitor', 'none', '-nic', 'none',
            '-netdev', f'tap,id=lan,fd={lan}',
            '-device', f'virtio-net-pci,netdev=lan,mac={GUEST_MACS["eth0"]}',
            '-netdev', f'tap,id=wan,fd={wan}',
            '-device', f'virtio-net-pci,netdev=wan,mac={GUEST_MACS["eth1"]}',
            '-no-reboot']


def drive_problems(value, child):
    """The child disk exactly: file=<the child of this run>,format=qcow2,if=virtio,cache=writeback.

    `child` is the Path this run's own runDir created; the file value has to be exactly that
    absolute path. A different directory, a foreign overlay with the same basename or any extra
    comma field is a different disk, not a protected child.
    """
    fields = value.split(',')
    if len(fields) != 1 + len(DRIVE_TAIL):
        return [f'the disk is not the fixed four fields: {value!r}']
    if tuple(fields[1:]) != DRIVE_TAIL or not fields[0].startswith('file='):
        return [f'the disk options are not the fixed ones: {value!r}']
    path = fields[0][len('file='):]
    if path != str(child):
        return [f'the disk file is not this run\'s child overlay: {path!r}']
    return []


def network_problems(pairs, fds):
    """Exactly the two planned TAP fd roles and the two fixed virtio NICs, in their fixed order."""
    lan, wan = fds
    expected_netdevs = [f'tap,id=lan,fd={lan}', f'tap,id=wan,fd={wan}']
    expected_devices = [f'virtio-net-pci,netdev=lan,mac={GUEST_MACS["eth0"]}',
                        f'virtio-net-pci,netdev=wan,mac={GUEST_MACS["eth1"]}']
    netdevs = [values[0] for option, values in pairs if option == '-netdev']
    devices = [values[0] for option, values in pairs if option == '-device']
    problems = []
    if netdevs != expected_netdevs:
        problems.append(f'the TAP netdevs are not the two planned fd roles: {netdevs}')
    if devices != expected_devices:
        problems.append(f'the NICs are not the two fixed virtio roles: {devices}')
    for value in netdevs + devices:
        banned = [token for token in FORBIDDEN_ARGV if token in value]
        if banned:
            problems.append(f'{value} carries {banned}')
    return problems


def command_shape_problems(command, fds, paths, child):
    """Fixed option arity and exact values; an unknown option or option-shaped value is refused."""
    problems, pairs, counts, index = [], [], {}, 0
    while index < len(command):
        option = command[index]
        if not option.startswith('-'):
            return [f'{option!r} appears where an option belongs']
        banned = [token for token in FORBIDDEN_ARGV if token in option]
        if banned:
            return [f'the option {option} carries {banned}']
        arity = QEMU_ARITY.get(option)
        if arity is None:
            return [f'{option} is not an option this driver emits']
        values = command[index + 1:index + 1 + arity]
        if len(values) != arity:
            return [f'{option} is missing its value']
        for value in values:
            if value.startswith('-'):
                return [f'{option} got the flag {value!r} where a value belongs']
            if any(mark in value for mark in ('\x00', '\n', '\r')):
                return [f'{option} value carries a control character']
        pairs.append((option, values))
        counts[option] = counts.get(option, 0) + 1
        index += 1 + arity
    if counts != QEMU_COUNTS:
        return [f'the command shape is not the fixed one: {sorted(counts.items())}']
    single = {option: values[0] for option, values in pairs
              if option in QEMU_FIXED or option in ('-L', '-drive')}
    for option, expected in QEMU_FIXED.items():
        if single[option] != expected:
            problems.append(f'{option} is {single[option]!r}, not {expected!r}')
    if single['-L'] != paths['bios']:
        problems.append(f'-L is {single["-L"]!r}, not the planned BIOS path')
    problems += drive_problems(single['-drive'], child)
    problems += network_problems(pairs, fds)
    return problems


def command_problems(argv, fds, paths, child):
    """Cap drop, the planned executables, then the fixed option shape of this run's own child."""
    problems = []
    if not isinstance(child, Path):
        return ['the protected child overlay was not passed as a Path']
    if len(argv) < len(CAP_DROP) + 3 or argv[0] != paths['setpriv']:
        return [f'the QEMU child is not started through {paths["setpriv"]}']
    if list(argv[1:1 + len(CAP_DROP)]) != list(CAP_DROP):
        problems.append(f'the child does not drop every capability first: {argv[:5]}')
    if '--' not in argv or argv.index('--') != len(CAP_DROP) + 1:
        problems.append('setpriv options must end at -- before the QEMU command')
        return problems
    if len(fds) != 2:
        problems.append(f'expected exactly two TAP fds, got {list(fds)}')
        return problems
    command = argv[argv.index('--') + 1:]
    if not command:
        problems.append('the QEMU executable is missing after --')
        return problems
    # The executable is one item checked exactly against the plan; it is never skipped blindly and
    # never handed to the option parser (which would read a path as an option).
    if command[0] != paths['qemu']:
        problems.append(f'the QEMU executable is {command[0]!r}, not the planned one')
        return problems
    problems += command_shape_problems(command[1:], fds, paths, child)
    return problems


def create_child_overlay(directory, paths):
    """A new child qcow2 over the installed 004 disk; neither frozen file is ever written."""
    child = Path(directory) / DRIVE_NAME
    require(not child.exists(), f'the child overlay already exists: {child}')
    argv = [paths['qemu_img'], 'create', '-q', '-f', 'qcow2', '-F', 'qcow2',
            '-b', paths['installed_overlay'], str(child)]
    result = subprocess.run(argv, env=library_env(paths['lib']), capture_output=True, text=True,
                            timeout=60)
    require(result.returncode == 0, f'child overlay creation failed: {result.stderr.strip()}')
    return child


def start_qemu(argv, fds, directory, paths, child):
    refuse('qemu_argv', command_problems(argv, fds, paths, child))
    return subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, bufsize=0, env=library_env(paths['lib']),
                            cwd=str(directory), start_new_session=True, close_fds=True,
                            pass_fds=tuple(fds))


def launch_record(process, argv):
    """The pid and — only if this child really is its own group — the pgid, written right after Popen.

    It is the only launch record that exists when this driver is SIGKILLed, because
    run.summary.json is written in the finally a SIGKILL skips. An unknown group is recorded as
    null and never used to signal anything, and no /proc scan is offered as proof of descent.
    """
    try:
        pgid = os.getpgid(process.pid)
    except OSError:
        pgid = None
    # A group signal may only address a group this child really leads; pid 1 is never ours.
    if pgid != process.pid or process.pid <= 1:
        pgid = None
    return {'pid': process.pid, 'pgid': pgid, 'argv': list(argv),
            'written': 'immediately after Popen, before the serial session',
            'scope': 'pid/pgid are the only known handles; no /proc scan proves descent'}


def safe_stop(process):
    if process is None:
        return {'released': False, 'still_alive': None, 'signals': [],
                'error': 'no process was started'}
    try:
        return probe.stop_qemu(process)
    except OSError as error:
        return {'released': False, 'still_alive': None, 'signals': [],
                'error': f'{type(error).__name__}: {error}'}


def taps_released():
    """Only this driver's two TAPs: if the namespace has nothing but lo, they were released."""
    try:
        return links() == ['lo']
    except (RuntimeError, OSError):
        return None


def overlay_state(plan):
    try:
        return sha256_file(INSTALLED) == plan['source_sha256']['installed_overlay']
    except OSError:
        return None


def record(summary, name, action):
    """A failing log write is recorded beside the run's own error, never raised over it."""
    try:
        action()
    except OSError as error:
        summary['log_errors'].append(f'{name} not written: {error}')
        print(f'{name} not written: {error}', file=sys.stderr)


def interface_blocks(text):
    """Per-interface facts from `ip link show` or `ip -4 addr`; an echoed command cannot match."""
    found, current = {}, None
    for line in text.splitlines():
        header = INTERFACE_HEADER.match(line)
        if header:
            current = found.setdefault(header.group(1), {'mac': None, 'inet': []})
            continue
        if current is None:
            continue
        mac = LINK_ETHER.search(line)
        if mac and current['mac'] is None:
            current['mac'] = mac.group(1)
        current['inet'].extend(INET.findall(line))
    return found


def package_versions(text):
    found = {}
    for line in text.splitlines():
        match = re.fullmatch(PACKAGE_LINE, line.strip())
        if match:
            found[match.group(1)] = match.group(2)
    return found


def executable_mode(text, path):
    """The mode of one known binary as `ls -l` printed it, in the colour-free view."""
    pattern = re.compile(r'(?m)^-([-rwxsStT]{9})\s.*' + re.escape(path) + r'\r?$')
    for match in pattern.finditer(text):
        return match.group(1)
    return None


class Shell(probe.Console):
    """The probe's frame discipline, plus this run's fence on every actual write.

    The deadline handed to the frozen probe stays the real monotonic cutoff: nothing here (and
    nothing in the probe) swaps in CLOCK_BOOTTIME or a fake time. The wall deadline is kept
    beside it, because a wall-clock jump can pass the review expiry while monotonic stands still;
    every write re-checks both, and the probe's own `command` still goes through this `send`.
    """

    def __init__(self, link, cutoff, expires_wall, clock=None, wall_clock=None):
        super().__init__(link, cutoff, clock or (lambda: mono()))
        self.cutoff = cutoff
        self.expires_wall = expires_wall
        self.wall_clock = wall_clock or (lambda: wall())

    def guard(self, stage, why='would start after the I/O cutoff'):
        """A new action needs both clocks inside the fence: the mono cutoff and the wall cutoff."""
        if (self.clock() >= self.cutoff
                or self.wall_clock() >= self.expires_wall - CLEANUP_RESERVE):
            raise Refused('fence', f'{stage} {why}')

    def fill(self, what):
        """Every bounded poll of a wait re-checks both clocks before it reads anything more.

        The probe's own `fill` reads at most one POLL slice (0.2 s), so a readiness wait cannot
        outlive the fence: the next slice is refused and the caller's finally stops the guest.
        """
        self.guard(f'the wait for {what}', 'was cut at the I/O cutoff')
        return super().fill(what)

    def send(self, data):
        self.guard('a serial write')
        super().send(data)

    def command(self, line, stage):
        require(line in WHITELIST, f'{stage}: line is not in the read-only table')
        self.guard(stage)
        return super().command(line, stage)


class Guest:
    """Phase A metadata: link identity, frozen packages, both binary modes and the nft tables."""

    def __init__(self, shell):
        self.shell = shell
        self.facts = {'stages': {}, 'links': {}, 'addrs': {}, 'keys': {}, 'db_installed': {},
                      'db_base': {}, 'binary': {}, 'nft_tables': [], 'verified': False,
                      'stopped': None}

    def guard(self, stage):
        """Every remaining I/O is re-checked against the same two-clock fence as the shell."""
        self.shell.guard(stage)

    def run(self):
        try:
            self.guard('activate')
            self.activate()
            for name, line in GUEST_STEPS:
                self.guard(name)
                self.stage(line, name)
            self.read()
            self.verify()
        except probe.CommandFailed as failure:
            self.facts['stopped'] = {'stage': failure.stage, 'rc': failure.rc}
        except Refused as failure:
            self.facts['stopped'] = {'stage': failure.stage, 'reason': failure.reason}
        except (probe.ConsoleTimeout, probe.ConsoleEOF, probe.ConsoleTooLarge) as failure:
            self.facts['stopped'] = {'stage': 'console',
                                     'reason': f'{type(failure).__name__}: {failure}'}
        return self.diagnosis()

    def activate(self):
        """One bare Enter, exactly as the probe and the install driver do it."""
        self.shell.wait(probe.PRESS_ENTER, 'console activation prompt')
        self.shell.send(b'\n')
        self.shell.wait(probe.ROOT_PROMPT, 'root prompt')

    def stage(self, line, name):
        """Run one line and keep its frame and rc even when the guest rejects it."""
        try:
            self.shell.command(line, name)
        finally:
            step = next((step for step in self.shell.steps if step['stage'] == name), None)
            self.facts['stages'][name] = {'rc': step['rc'] if step else None,
                                          'output': self.frame(step)}

    def frame(self, step):
        if step is None:
            return ''
        return self.shell.text[step['start']:step['end']].decode('utf-8', 'replace')

    def output(self, name):
        return self.facts['stages'].get(name, {}).get('output', '')

    def plain(self, name):
        """A colour-free copy for parsing only; the frame and console.log keep every byte."""
        return SGR.sub('', self.output(name))

    def read(self):
        self.facts['links'] = interface_blocks(self.plain('link'))
        self.facts['addrs'] = interface_blocks(self.plain('addr'))
        self.facts['keys'] = probe.digests_in(self.output('keys'))
        self.facts['db_installed'] = package_versions(self.output('db_installed'))
        self.facts['db_base'] = package_versions(self.output('db_base'))
        self.facts['binary'] = {'miniupnpd': executable_mode(self.plain('binary'), MINIUPNPD),
                                'nft': executable_mode(self.plain('nft_binary'), NFT)}
        self.facts['nft_tables'] = sorted(set(NFT_TABLE.findall(self.plain('nft_tables'))))

    def verify(self):
        for eth, mac in GUEST_MACS.items():
            got = self.facts['links'].get(eth, {}).get('mac')
            if got != mac:
                raise Refused('link', f'{eth} has {got}, not this driver\'s fixed virtio MAC '
                                      f'{mac}')
        inet = self.facts['addrs'].get('br-lan', {}).get('inet') or []
        if GUEST_LAN not in inet:
            raise Refused('addr', f'br-lan carries {inet}, not {GUEST_LAN}')
        if self.facts['keys'] != {KEY_PATH: KEY_DIGEST}:
            raise Refused('keys',
                          f'the key set is not the frozen one: {sorted(self.facts["keys"])}')
        if self.facts['db_installed'] != NEW_PACKAGES:
            raise Refused('db_installed', f'phase A needs {NEW_PACKAGES}, '
                                          f'got {self.facts["db_installed"]}')
        if self.facts['db_base'] != PREINSTALLED:
            raise Refused('db_base', f'the base packages moved: {self.facts["db_base"]}')
        if self.facts['binary'] != {'miniupnpd': BINARY_MODE, 'nft': BINARY_MODE}:
            raise Refused('binary', f'{MINIUPNPD} and {NFT} are not both {BINARY_MODE}: '
                                    f'{self.facts["binary"]}')
        self.facts['verified'] = True

    def diagnosis(self):
        """The most this transcript proves; phase A success is not a NAT or Native verdict."""
        facts = self.facts
        stop = facts['stopped'] or {}
        stage = stop.get('stage') or ''
        if facts['verified']:
            verdict = 'phaseA_success'
        elif 'rc' in stop:
            # A guest command returned non-zero: that is a failed command, not a missing NIC.
            verdict = 'guest_command_failed'
        elif stage in ('link', 'addr'):
            verdict = 'guest_link_mismatch'
        elif stage == 'keys':
            verdict = 'guest_key_mismatch'
        elif stage in ('db_installed', 'db_base'):
            verdict = 'guest_package_mismatch'
        elif stage in ('binary', 'nft_binary'):
            verdict = 'guest_binary_mismatch'
        else:
            verdict = 'phaseA_incomplete'
        return {'verdict': verdict, 'stopped': facts['stopped'], 'verified': facts['verified'],
                'links': facts['links'], 'addrs': facts['addrs'], 'keys': facts['keys'],
                'db_installed': facts['db_installed'], 'db_base': facts['db_base'],
                'binary': facts['binary'], 'nft_tables': facts['nft_tables'],
                'failed_output': self.output(stage) if stage else '',
                # Derived only from the readiness command's rc and the control flow; this is not
                # an independent measurement of boot time or of netifd.
                'boot_ready': {'rc': (facts['stages'].get('boot_ready') or {}).get('rc'),
                               'attempt_bound': READY_ATTEMPTS,
                               'derived_from': 'the readiness await rc, not a measurement'},
                'note': 'phase A bootstrap only: no IGD, no NAT mapping, no native node'}


def terminate(number, frame):
    raise Terminated(f'signal {number} arrived; the session unwinds through its own finally')


def plan(directory):
    """Hash the frozen inputs and write the one plan; no namespace, no QEMU, no TAP, no approval."""
    os.umask(0o077)
    # The document is built first, so a refused input leaves no half-made run directory behind.
    document = plan_document()
    refuse('plan', plan_problems(document))
    target = checked_directory(probe.new_run_directory(directory))
    data = dump(document)
    write_new(target / 'plan.json', data)
    return {'directory': str(target), 'plan_sha256': hashlib.sha256(data).hexdigest(),
            'source_sha256': document['source_sha256'],
            'tool_sha256': document['tool_sha256'],
            'created_wall': document['created_wall'],
            'host': document['host'],
            'next': 'independent review -> operator writes review.json -> --review PATH'}


def review(directory, approval_path):
    """Check the operator's own acceptance against the plan and print its digest. Writes nothing."""
    os.umask(0o077)
    target = checked_directory(directory)
    document, plan_sha = read_json(target / 'plan.json')
    refuse('plan', plan_problems(document))
    refuse('integrity',
           path_problems(document) + source_problems(document) + tool_problems(document))
    approval, approval_sha = read_json(approval_path)
    refuse('approval', approval_problems(approval, document, plan_sha))
    refuse('window', window_problems(document, approval, wall(), mono(),
                                     Path(approval_path).lstat().st_mtime))
    return {'directory': str(target), 'decision': approval['decision'],
            'case': approval['case'], 'plan_sha256': plan_sha,
            'review_sha256': approval_sha,
            'expires_wall': approval['window']['expires_wall']}


def preconditions(directory, approval_sha):
    """Everything that must hold before the first byte of this phase is created."""
    target = checked_directory(directory)
    document, plan_sha = read_json(target / 'plan.json')
    approval, approval_digest = read_json(target / 'review.json')
    refuse('plan', plan_problems(document))
    # Before any interface, route, sysctl or file is read in a namespace we did not prove ours.
    refuse('host_anchor', host_anchor_problems(document, anchors()))
    refuse('integrity',
           path_problems(document) + source_problems(document) + tool_problems(document))
    problems = approval_problems(approval, document, plan_sha)
    if approval_sha != approval_digest:
        problems.insert(0, f'the approval digest {approval_sha} does not match review.json '
                           f'({approval_digest})')
    refuse('approval', problems)
    wall_now, mono_now = wall(), mono()
    refuse('window', window_problems(document, approval, wall_now, mono_now,
                                     (target / 'review.json').lstat().st_mtime))
    # The review's own 90 s is the budget; a start too late to leave a session plus its cleanup
    # is refused here, before the namespace is read and before any TAP or QEMU exists.
    refuse('budget', budget_problems(approval, wall_now, mono_now))
    refuse('namespace', preflight_problems(links(), default_routes(), forwarding()))
    fence, cutoff, left = budget(approval, wall_now, mono_now)
    return (target, document, plan_sha, approval_digest, fence, cutoff,
            approval['window']['expires_wall'])


def start(directory, approval_sha):
    """One bounded phase A session in the namespace the operator already put us in."""
    os.umask(0o077)
    target, document, plan_sha, approval_digest, fence, cutoff, expires_wall = preconditions(
        directory, approval_sha)
    summary = {'directory': str(target), 'purpose': PURPOSE, 'phase': PHASE,
               'scope': 'phaseA_bootstrap_only', 'plan_sha256': plan_sha,
               'approval_sha256': approval_digest, 'session_seconds': SESSION_SECONDS,
               'fence': {'end': fence, 'cutoff': cutoff, 'expires_wall': expires_wall},
               'steps': [], 'guest': {}, 'console': {},
               'diagnosis': {'verdict': 'phaseA_incomplete', 'stopped': None},
               'log_errors': []}
    fds, process, shell, guest = [], None, None, None
    saved = {}
    for name in ('SIGINT', 'SIGTERM'):
        number = getattr(signal, name)
        saved[number] = signal.signal(number, terminate)
    try:
        # The private namespace's forwarding baseline: after every earlier gate, before any TAP,
        # overlay or QEMU, and never on a host namespace.
        summary['forwarding'] = normalize_forwarding(cutoff, expires_wall)
        guard(cutoff, expires_wall, 'the child overlay')
        require(sha256_file(INSTALLED) == FROZEN_SHA256['installed_overlay'],
                'the installed overlay changed before the session started')
        child = create_child_overlay(target, document['paths'])
        summary['child_overlay'] = str(child)
        guard(cutoff, expires_wall, 'the TAP setup')
        fds = open_taps()
        configure_taps()
        guard(cutoff, expires_wall, 'the QEMU start')
        summary['argv'] = qemu_command(child, document['paths'], fds)
        process = start_qemu(summary['argv'], fds, target, document['paths'], child)
        summary['pid'] = process.pid
        # The only launch record a SIGKILL cannot skip: written straight after Popen, from ids we
        # really know, and never from an unknown process group.
        summary['launch'] = launch_record(process, summary['argv'])
        record(summary, 'launch.json',
               lambda: write_new(target / 'launch.json', dump(summary['launch'])))
        close_all(fds)
        guard(cutoff, expires_wall, 'the serial session')
        shell = Shell(probe.Serial(process.stdout.fileno(), process.stdin.fileno()), cutoff,
                      expires_wall)
        guest = Guest(shell)
        summary['diagnosis'] = guest.run()
    except (RuntimeError, OSError, subprocess.SubprocessError) as error:
        summary['diagnosis'] = {'verdict': 'phaseA_incomplete', 'stopped': None,
                                'error': f'{type(error).__name__}: {error}'}
    finally:
        # A second signal during cleanup could otherwise abandon the very session it must end.
        signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGINT, signal.SIGTERM})
        summary['stop'] = safe_stop(process)
        close_all(fds)
        if shell is not None:
            summary['steps'] = shell.steps
            summary['guest'] = guest.facts if guest is not None else {}
            summary['console'] = {'bytes': len(shell.text), 'eof': shell.link.eof}
            record(summary, 'console.log', lambda: write_new(target / 'console.log', shell.text))
        if process is not None:
            for stream in (process.stdin, process.stdout):
                try:
                    stream.close()
                except OSError as error:
                    summary['log_errors'].append(f'serial pipe not closed: {error}')
        summary['taps_released'] = taps_released()
        summary['installed_overlay_unchanged'] = overlay_state(document)
        # The fence is judged after the risky cleanup (signal, wait, close, ip, log), before the
        # one bounded summary write; a stop that lands past it is not a success.
        summary['fence']['finished'] = mono()
        summary['fence']['finished_wall'] = wall()
        summary['fence']['inside'] = (summary['fence']['finished'] <= fence
                                      and summary['fence']['finished_wall']
                                      <= summary['fence']['expires_wall'])
        summary['cleanup'] = {'released': summary['stop'].get('released') is True,
                              'still_alive': summary['stop'].get('still_alive'),
                              'taps_released': summary['taps_released'],
                              'descendants_claimed_clean': False,
                              'error': summary['stop'].get('error')}
        summary['phaseA_success'] = (summary['diagnosis'].get('verdict') == 'phaseA_success'
                                     and summary['cleanup']['released']
                                     and summary['taps_released'] is True
                                     and summary['installed_overlay_unchanged'] is True
                                     and summary['fence']['inside'] is True)
        record(summary, 'run.summary.json',
               lambda: write_new(target / 'run.summary.json', dump(summary)))
        for number, handler in saved.items():
            signal.signal(number, handler)
    return summary


def sample_plan(created_wall=100.0, created_mono=10.0):
    paths = {name: f'/lab/{name}' for name in PLAN_PATH_KEYS}
    # command_problems compares argv[0] against the real constant, so the fixture carries it too.
    paths['setpriv'] = str(SETPRIV)
    return {'purpose': PURPOSE, 'phase': PHASE, 'created_wall': float(created_wall),
            'created_mono': float(created_mono), 'session_seconds': SESSION_SECONDS,
            'host': {'user_ns': 111, 'net_ns': 222},
            'paths': paths,
            'source_sha256': {'driver': 'd' * 64, **FROZEN_SHA256},
            'tool_sha256': {name: 'e' * 64 for name in PLAN_TOOL_KEYS},
            'provenance': dict(PROVENANCE),
            'roles': {'lan': {'tap': 'tap-lan', 'address': '192.168.1.10/24'},
                      'wan': {'tap': 'tap-wan', 'address': '198.18.0.1/24'}},
            'guest': {'eth0_mac': GUEST_MACS['eth0'], 'eth1_mac': GUEST_MACS['eth1'],
                      'lan_address': GUEST_LAN, 'key_path': KEY_PATH, 'key_digest': KEY_DIGEST,
                      'db_installed': dict(NEW_PACKAGES), 'db_base': dict(PREINSTALLED),
                      'miniupnpd_path': MINIUPNPD, 'miniupnpd_mode': BINARY_MODE,
                      'nft_path': NFT, 'nft_mode': BINARY_MODE},
            'network': dict(PLAN_NETWORK), 'implemented': list(IMPLEMENTED),
            'not_implemented': list(NOT_IMPLEMENTED)}


def sample_approval(plan_sha='p' * 64, reviewed_wall=110.0, reviewed_mono=20.0):
    return {'decision': DECISION, 'case': CASE, 'plan_sha256': plan_sha,
            'source_sha256': {'driver': 'd' * 64, **FROZEN_SHA256},
            'review_artifact_sha256': 'f' * 64,
            'window': {'reviewed_wall': float(reviewed_wall),
                       'reviewed_mono': float(reviewed_mono),
                       'expires_wall': float(reviewed_wall) + SESSION_SECONDS}}


def fake_guest(clock, macs=None, inet=None, keys=None, installed=None, base=None,
               mini_mode=None, nft_mode=None, missing=None):
    """One scripted guest that answers every read-only stage the way a good 004 run does."""
    macs = dict(GUEST_MACS) if macs is None else macs
    keys = {KEY_PATH: KEY_DIGEST} if keys is None else keys
    installed = dict(NEW_PACKAGES) if installed is None else installed
    base = dict(PREINSTALLED) if base is None else base
    mini_mode = BINARY_MODE if mini_mode is None else mini_mode
    nft_mode = BINARY_MODE if nft_mode is None else nft_mode
    guest = probe.FakeGuest(clock)
    guest.push(b'Please press Enter to activate this console.\r\n')
    guest.rule(b'\n', [b'root@(none):~', b'# '], None)
    # The readiness wait is one frame with rc 0; it is registered before the shorter
    # `ip -f inet addr show` needle, which its text contains as a substring.
    guest.rule(READY_LINE.encode(), [], rc=0)
    # The plain `ip link show` shape BusyBox 1.37 prints: index, name, flags, then link/ether.
    links = [b'1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN '
             b'mode DEFAULT group default qlen 1000\r\n',
             b'    link/loopback 00:00:00:00:00:00 brd 00:00:00:00:00:00\r\n']
    for index, eth in enumerate(('eth0', 'eth1'), start=2):
        if eth == missing:
            continue
        links.append(f'{index}: {eth}: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 '
                     f'qdisc pfifo_fast state UP mode DEFAULT group default qlen 1000\r\n'.encode())
        links.append(f'    link/ether {macs[eth]} brd ff:ff:ff:ff:ff:ff\r\n'.encode())
    guest.rule(MACS_LINE.encode(), links)
    guest.rule(ADDR_LINE.encode(), [
        b'4: br-lan: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500\r\n',
        (f'    inet {GUEST_LAN if inet is None else inet} brd 192.168.1.255 '
         'scope global br-lan\r\n').encode()])
    guest.rule(KEYS_LINE.encode(),
               [f'{digest}  {path}\r\n'.encode() for path, digest in keys.items()])
    guest.rule(DB_INSTALLED_LINE.encode(),
               [f'{name} {version}\r\n'.encode() for name, version in installed.items()])
    guest.rule(DB_BASE_LINE.encode(),
               [f'{name} {version}\r\n'.encode() for name, version in base.items()])
    guest.rule(NFT_BINARY_LINE.encode(),
               [f'-{nft_mode}    1 root     root         91224 Apr 21  2025 '.encode()
                + b'\x1b[1;34m/usr/sbin/nft\x1b[m\r\n'])
    guest.rule(BINARY_LINE.encode(),
               [f'-{mini_mode}    1 root     root        168707 Apr 21  2025 '.encode()
                + b'\x1b[1;32m/usr/sbin/miniupnpd\x1b[m\r\n'])
    guest.rule(NFT_TABLES_LINE.encode(), [b'table inet fw4\r\n', b'table ip filter\r\n'])
    return guest


def guest_plan(guest, clock, seconds=30.0):
    """One scripted guest whose deadline, mono cutoff and wall deadline all come from the fake clock.

    Both clocks are injected explicitly: no real wall clock and no fabricated deadline enter here,
    and the same FakeClock instance is the one the session deadline uses, so nothing mixes
    coordinates (nothing here asks for CLOCK_BOOTTIME either).
    """
    cutoff = clock.now + seconds
    return Guest(Shell(guest, cutoff, cutoff + CLEANUP_RESERVE + 60.0, clock, clock))


def expect(condition, message):
    if not condition:
        raise AssertionError(message)


class raised:
    """Assert that one exception kind is raised, and keep it for its message."""

    def __init__(self, kind):
        self.kind, self.error = kind, None

    def __enter__(self):
        return self

    def __exit__(self, kind, error, traceback):
        if kind is None:
            raise AssertionError(f'{self.kind.__name__} was not raised')
        if not issubclass(kind, self.kind):
            return False
        self.error = error
        return True


def test_happy_phase_a():
    clock = probe.FakeClock()
    guest = fake_guest(clock)
    plan_run = guest_plan(guest, clock)
    diagnosis = plan_run.run()
    expect(diagnosis['verdict'] == 'phaseA_success', f'not phase A: {diagnosis}')
    expect(diagnosis['links']['eth0']['mac'] == GUEST_MACS['eth0'],
           'eth0 really carried the fixed virtio MAC')
    expect(diagnosis['links']['eth1']['mac'] == GUEST_MACS['eth1'],
           'eth1 really carried the fixed virtio MAC')
    expect(diagnosis['binary'] == {'miniupnpd': BINARY_MODE, 'nft': BINARY_MODE},
           f'{diagnosis["binary"]}')
    expect(sorted(diagnosis['nft_tables']) == ['inet fw4', 'ip filter'],
           f'the nft tables are recorded: {diagnosis["nft_tables"]}')
    expect('no IGD' in diagnosis['note'], 'the verdict names its own scope')


def test_guest_refuses_wrong_link_packages_and_key():
    for name, change, verdict in (
            ('link', {'macs': {'eth0': '02:00:00:00:09:09', 'eth1': GUEST_MACS['eth1']}},
             'guest_link_mismatch'),
            ('addr', {'inet': '192.168.1.11/24'}, 'guest_link_mismatch'),
            ('keys', {'keys': {KEY_PATH: 'b' * 64}}, 'guest_key_mismatch'),
            ('db_installed', {'installed': {'miniupnpd-nftables': '2.3.9-r1',
                                            'libcap-ng': '0.8.4-r2'}},
             'guest_package_mismatch'),
            ('db_base', {'base': dict(PREINSTALLED, libc='1.2.6-r0')}, 'guest_package_mismatch'),
            ('missing NIC', {'missing': 'eth1'}, 'guest_link_mismatch'),
            ('mini_mode', {'mini_mode': 'rwxr--r--'}, 'guest_binary_mismatch'),
            ('nft_mode', {'nft_mode': 'rwxr--r--'}, 'guest_binary_mismatch')):
        clock = probe.FakeClock()
        diagnosis = guest_plan(fake_guest(clock, **change), clock).run()
        expect(diagnosis['verdict'] == verdict, f'{name}: {diagnosis}')
        expect(diagnosis['verified'] is False, f'{name}: an unproven guest never verifies')


def test_raw_console_keeps_sgr_and_frames_stay_bounded():
    clock = probe.FakeClock()
    guest = fake_guest(clock)
    plan_run = guest_plan(guest, clock)
    plan_run.run()
    expect(b'\x1b[1;32m' in plan_run.shell.text,
           'the raw console keeps the guest SGR bytes; nothing strips it globally')
    expect(SGR.sub('', plan_run.facts['stages']['binary']['output']).count('\x1b') == 0,
           'only the parsed copy is colour-free')
    for write in guest.writes:
        expect(len(write) <= MAX_SEND_BYTES, f'{len(write)} bytes above the serial limit')
    expect(all(line in WHITELIST for line in dict(GUEST_STEPS).values()),
           'every table line is its own whitelisted entry, in the str form Shell.command checks')
    expect(ADDR_LINE in WHITELIST and ADDR_LINE == 'ip -f inet addr show',
           'the address read is the documented -f inet form')
    expect('-4' not in ADDR_LINE, 'the table does not depend on the -4 abbreviation')
    frames = guest.writes[1:]
    expect(len(frames) == len(GUEST_STEPS), 'one frame per read-only line')
    expect(all(frame.startswith(line.encode()) for line, frame
               in zip((line for _, line in GUEST_STEPS), frames)),
           'the wire frame is the same table line, sent as bytes')


def test_echoed_marker_is_not_completion():
    """The echo is still not completion; at the exact deadline the stricter fence wins.

    QA014 首红来源：`Shell.fill` 的双钟 guard 用 `clock() >= cutoff`，probe 自己的 deadline 用
    `left = deadline - clock() <= 0`。等待结束时两者恰好在同一个 clock（本用例 8.0）上重叠，guard 先拒，
    于是 stage 从 `console` 变成 `fence`。这是更严格的时间门，不改生产代码；这里只把期待校正成准确的
    定义：唯一一个 fence 错误、reason 指向 `boot_ready end marker`。
    """
    clock = probe.FakeClock()
    guest = probe.FakeGuest(clock)
    guest.push(b'Please press Enter to activate this console.\r\n')
    guest.rule(b'\n', [b'root@(none):~', b'# '], None)
    shell = Shell(guest, clock.now + 8.0, clock.now + 8.0 + CLEANUP_RESERVE + 60.0, clock, clock)
    diagnosis = Guest(shell).run()
    expect(diagnosis['verdict'] == 'phaseA_incomplete', f'{diagnosis}')
    expect(diagnosis['stopped'] == {
        'stage': 'fence',
        'reason': 'the wait for boot_ready end marker was cut at the I/O cutoff'},
        f'{diagnosis["stopped"]}')
    expect(diagnosis['verified'] is False, 'an echoed marker never verifies anything')
    expect(b'__RT_CONSOLE_1_DONE__=$?' in shell.text,
           'the echo carried the marker text and still completed nothing')
    expect(len(guest.writes) == 2, f'no later command is sent: {len(guest.writes)}')
    expect(clock.now == 8.0, 'the clock stops at the cutoff: no retry, reconnect or reset')


def test_real_003_usage_frame_is_a_command_failure():
    """003's real first validation frame: BusyBox prints the applet usage and returns 1."""
    clock = probe.FakeClock()
    guest = probe.FakeGuest(clock)
    guest.push(b'Please press Enter to activate this console.\r\n')
    guest.rule(b'\n', [b'root@(none):~', b'# '], None)
    guest.rule(READY_LINE.encode(), [], rc=0)      # the new readiness gate comes first
    usage = [b'BusyBox v1.37.0 (2026-06-29 12:59:20 UTC) multi-call binary.\r\n',
             b'\r\n',
             b'Usage: ip [OPTIONS] address|route|link|neigh|rule [ARGS]\r\n',
             b'\r\n',
             b'OPTIONS := -f[amily] inet|inet6|link | -o[neline]\r\n',
             b'\r\n',
             b'ip link set IFACE [up|down] [arp on|off] [multicast on|off]\r\n']
    guest.rule(MACS_LINE.encode(), usage, rc=1)
    shell = Shell(guest, clock.now + 8.0, clock.now + 8.0 + CLEANUP_RESERVE + 60.0, clock, clock)
    diagnosis = Guest(shell).run()
    expect(diagnosis['verdict'] == 'guest_command_failed', f'{diagnosis}')
    expect(diagnosis['stopped'] == {'stage': 'link', 'rc': 1}, f'{diagnosis["stopped"]}')
    expect('Usage: ip [OPTIONS]' in diagnosis['failed_output'],
           'the raw usage frame is kept in the diagnosis')
    expect(len(guest.writes) == 3, f'only readiness and the link frame were sent: {len(guest.writes)}')
    expect(diagnosis['boot_ready']['rc'] == 0, 'the readiness gate succeeded before the link frame')


def test_boot_ready_is_one_bounded_frame_then_eight_commands():
    """The wait is a single frame; once it returns 0 the eight validation commands follow."""
    clock = probe.FakeClock()
    guest = fake_guest(clock)
    run = guest_plan(guest, clock)
    diagnosis = run.run()
    expect(diagnosis['verdict'] == 'phaseA_success', f'{diagnosis}')
    expect(diagnosis['boot_ready']['rc'] == 0, f'{diagnosis["boot_ready"]}')
    expect(len(guest.writes) == 1 + len(GUEST_STEPS), f'frames: {len(guest.writes)}')
    expect(guest.writes[1].startswith(READY_LINE.encode()),
           'the wait is exactly one frame before the eight commands')
    expect(list(run.facts['stages']) == [name for name, _ in GUEST_STEPS],
           f'stage order: {list(run.facts["stages"])}')
    wrapper = b'; echo __RT_CONSOLE_1_DONE__=$?\n'
    expect(len(READY_LINE.encode()) + len(wrapper) <= MAX_SEND_BYTES,
           f'the wait frame is {len(READY_LINE.encode()) + len(wrapper)} bytes')


def test_boot_ready_exhaustion_stops_the_eight_commands():
    clock = probe.FakeClock()
    guest = probe.FakeGuest(clock)
    guest.push(b'Please press Enter to activate this console.\r\n')
    guest.rule(b'\n', [b'root@(none):~', b'# '], None)
    guest.rule(READY_LINE.encode(), [], rc=1)      # the guest's own bounded wait timed out
    diagnosis = guest_plan(guest, clock).run()
    expect(diagnosis['verdict'] == 'guest_command_failed', f'{diagnosis}')
    expect(diagnosis['stopped'] == {'stage': 'boot_ready', 'rc': 1}, f'{diagnosis["stopped"]}')
    expect(len(guest.writes) == 2, f'the eight commands are never sent: {len(guest.writes)}')
    expect(diagnosis['boot_ready']['rc'] == 1, f'{diagnosis["boot_ready"]}')


def test_boot_ready_wait_is_cut_by_the_fence():
    """If the wall clock passes the cutoff during the wait, the wait stops, not the fence."""
    clock = probe.FakeClock()
    wall_state = {'now': 0.0}
    guest = probe.FakeGuest(clock)
    guest.push(b'Please press Enter to activate this console.\r\n')
    guest.rule(b'\n', [b'root@(none):~', b'# '], None)
    original = guest.read

    def read(timeout):
        chunk = original(timeout)
        if not chunk:
            wall_state['now'] = 100.0 - CLEANUP_RESERVE
        return chunk

    guest.read = read
    shell = Shell(guest, clock.now + 60.0, 100.0, clock, lambda: wall_state['now'])
    diagnosis = Guest(shell).run()
    expect(diagnosis['verdict'] == 'phaseA_incomplete', f'{diagnosis}')
    expect(diagnosis['stopped']['stage'] == 'fence', f'{diagnosis["stopped"]}')
    expect(len(guest.writes) == 2, f'nothing is sent after the cut: {len(guest.writes)}')


def test_boot_ready_condition_is_exact_and_has_no_interpolation():
    pattern = re.compile(r'(^|[^0-9])' + re.escape(READY_ADDR) + r'([^0-9]|$)')
    expect(pattern.search('    inet 192.168.1.1/24 brd 192.168.1.255 scope global br-lan'),
           'the exact address matches')
    expect(pattern.search('192.168.1.1/24'), 'a line that starts with it matches')
    expect(not pattern.search('    inet 192.168.1.1/240 brd 192.168.1.255 scope global br-lan'),
           'a longer prefix such as /240 never matches')
    expect(not pattern.search('1192.168.1.1/24'),
           'a digit glued to the left of the address never matches')
    expect(READY_PATTERN in READY_LINE, 'the frame carries the escaped address')
    expect(f'lt {READY_ATTEMPTS}' in READY_LINE and 'sleep 1' in READY_LINE,
           'the attempt bound and the one-second spacing are fixed in the frame')
    expect('{' not in READY_LINE and '}' not in READY_LINE,
           'the frame is finished text, with no user interpolation left')
    expect(READY_LINE in WHITELIST and len(GUEST_STEPS) == 9,
           'nine fixed read-only lines: one wait plus eight validation commands')



def test_shell_refuses_a_line_outside_the_table():
    clock = probe.FakeClock()
    shell = Shell(probe.FakeGuest(clock), clock.now + 8.0,
                  clock.now + 8.0 + CLEANUP_RESERVE + 60.0, clock, clock)
    with raised(RuntimeError) as refused:
        shell.command('nft list ruleset; nft flush ruleset', 'extra')
    expect('read-only table' in str(refused.error), f'{refused.error}')
    expect(not shell.link.writes, 'a refused line never reaches the guest')


def test_plan_keys_types_and_frozen_digests_are_strict():
    expect(not plan_problems(sample_plan()), f'{plan_problems(sample_plan())}')
    extra = dict(sample_plan(), future_mode='igd')
    problems = plan_problems(extra)
    expect(problems and 'future_mode' in problems[0], f'an unknown key is refused: {problems}')
    typed = dict(sample_plan(), created_wall='now')
    expect(plan_problems(typed), 'a fixed type cannot be replaced by a string')
    claimed = dict(sample_plan(), implemented=list(IMPLEMENTED) + ['nat_mapping'])
    expect(plan_problems(claimed), 'a plan that claims NAT is not a phase A plan')
    prefix = sample_plan()
    prefix['source_sha256']['base'] = FROZEN_SHA256['base'][:8]
    expect(plan_problems(prefix), 'a prefix is not a frozen digest')
    signed = dict(sample_plan(), provenance=dict(PROVENANCE, qemu_signature='verified'))
    expect(plan_problems(signed), 'no plan may claim an image signature this phase lacks')
    for name, digest in FROZEN_SHA256.items():
        expect(SHA256_HEX.fullmatch(digest) and len(digest) == 64,
               f'{name} is a full sha256, not a prefix: {digest}')


def test_no_self_approval_and_no_future_mode_on_the_command_line():
    options = {option for action in parser()._actions for option in action.option_strings
               if option.startswith('--')}
    expect(options == {'--directory', '--selfcheck', '--plan', '--review', '--review-sha256',
                       '--help'}, f'no approval and no future stage is a CLI option: {sorted(options)}')
    actions = {option: action for action in parser()._actions for option in action.option_strings}
    expect(actions['--review'].nargs != 0 and actions['--review'].const is None,
           '--review takes an external path, it is not a bool that approves')
    expect(actions['--review-sha256'].nargs != 0,
           '--review-sha256 takes the original digest, it is not a bool')


def test_review_writes_nothing_and_needs_the_external_approval():
    plan_doc, plan_sha = sample_plan(), 'p' * 64
    documents = {'plan.json': (plan_doc, plan_sha)}
    approval = sample_approval(plan_sha)
    with mock.patch.object(MODULE, 'read_json',
                           side_effect=lambda path: documents['plan.json']
                           if Path(path).name == 'plan.json' else (approval, 'r' * 64)), \
            mock.patch.object(MODULE, 'checked_directory', return_value=Path('/lab/run')), \
            mock.patch.object(MODULE, 'path_problems', return_value=[]), \
            mock.patch.object(MODULE, 'source_problems', return_value=[]), \
            mock.patch.object(MODULE, 'tool_problems', return_value=[]), \
            mock.patch.object(MODULE, 'wall', return_value=150.0), \
            mock.patch.object(MODULE, 'mono', return_value=60.0), \
            mock.patch.object(Path, 'lstat') as lstat, \
            mock.patch.object(MODULE, 'write_new',
                              side_effect=AssertionError('the driver wrote an approval')):
        lstat.return_value = os.stat_result((stat.S_IFREG | 0o600, 0, 0, 1, os.geteuid(), 0, 0,
                                            0, 111.0, 111.0))
        result = review('/lab/run', '/lab/run/review.json')
    expect(result['decision'] == DECISION and result['review_sha256'] == 'r' * 64,
           f'the external acceptance is validated and its digest printed: {result}')
    expect(result['plan_sha256'] == plan_sha, 'the printed digest binds the original text')

    def reader(path):
        if Path(path).name == 'review.json':
            raise RuntimeError(f'{path} is not a regular file')
        return documents['plan.json']
    with mock.patch.object(MODULE, 'read_json', side_effect=reader), \
            mock.patch.object(MODULE, 'checked_directory', return_value=Path('/lab/run')), \
            mock.patch.object(MODULE, 'path_problems', return_value=[]), \
            mock.patch.object(MODULE, 'source_problems', return_value=[]), \
            mock.patch.object(MODULE, 'tool_problems', return_value=[]):
        with raised(RuntimeError) as missing:
            review('/lab/run', '/lab/run/review.json')
    expect('is not a regular file' in str(missing.error),
           'a missing external acceptance is refused, not manufactured')


def test_missing_or_self_made_approval_is_refused():
    expect(approval_problems(sample_approval(), sample_plan(), 'p' * 64) == [],
           f'{approval_problems(sample_approval(), sample_plan(), "p" * 64)}')
    for name, change in (('decision', {'decision': 'accept'}),
                         ('case', {'case': 'phaseB'}),
                         ('plan', {'plan_sha256': 'q' * 64}),
                         ('artifact', {'review_artifact_sha256': 'not-a-digest'}),
                         ('prefix', {'source_sha256': dict(sample_approval()['source_sha256'],
                                                           base=FROZEN_SHA256['base'][:8])}),
                         ('missing', {'window': {}})):
        approval = dict(sample_approval(), **change)
        expect(approval_problems(approval, sample_plan(), 'p' * 64),
               f'a self-made or malformed acceptance is refused: {name}')
    without = {key: value for key, value in sample_approval().items() if key != 'window'}
    expect(approval_problems(without, sample_plan(), 'p' * 64),
           'an acceptance without its window is refused')


def test_wrong_sources_are_refused_by_hash_not_by_trust():
    plan = sample_plan()
    with mock.patch.object(MODULE, 'sha256_file', return_value='b' * 64):
        problems = source_problems(plan) + tool_problems(plan)
    expect(len(problems) >= 6 and 'not the planned source' in problems[0], f'{problems}')
    with mock.patch.object(MODULE, 'sha256_file', side_effect=lambda path: {
            Path(DRIVER): 'd' * 64,
            HERE / 'openwrt-console.py': FROZEN_SHA256['probe'],
            INSTALLED: FROZEN_SHA256['installed_overlay'],
            BASE: FROZEN_SHA256['base'],
    }.get(Path(path), 'e' * 64)):
        expect(not source_problems(plan), f'{source_problems(plan)}')
        expect(not tool_problems(plan), f'{tool_problems(plan)}')


def test_window_expired_future_and_out_of_order():
    plan = sample_plan(created_wall=100.0, created_mono=10.0)
    good = sample_approval(reviewed_wall=110.0, reviewed_mono=20.0)
    expect(not window_problems(plan, good, 150.0, 60.0, 111.0),
           f'{window_problems(plan, good, 150.0, 60.0, 111.0)}')
    expect(window_problems(plan, good, 201.0, 111.0, 111.0),
           'an expired approval is refused')
    expect(window_problems(plan, sample_approval(reviewed_wall=200.0, reviewed_mono=120.0),
                           150.0, 60.0, 201.0), 'an approval from the future is refused')
    expect(window_problems(plan, sample_approval(reviewed_wall=90.0, reviewed_mono=5.0),
                           150.0, 60.0, 91.0), 'an approval older than the plan is refused')
    expect(window_problems(plan, good, 150.0, 15.0, 111.0),
           'a rejected monotonic order is refused')
    expect(window_problems(plan, good, 150.0, 200.0, 111.0),
           'a monotonic window over 90 s is refused')
    expect(window_problems(plan, good, 150.0, 60.0, 160.0),
           'an mtime in the future is not a real timestamp')
    expect(window_problems(plan, good, 150.0, 60.0, 99.0),
           'an approval file older than the plan is refused')
    wide = sample_approval(reviewed_wall=110.0)
    wide['window']['expires_wall'] = 290.0
    expect(window_problems(plan, wide, 150.0, 60.0, 111.0),
           'the window is exactly the fixed 90 s')


def anchor_refusal(current, plan, plan_sha):
    """preconditions with one anchor pair: every step after the anchor check is a sentinel."""
    documents = {'plan.json': (plan, plan_sha),
                 'review.json': (sample_approval(plan_sha), 'r' * 64)}
    with mock.patch.object(MODULE, 'read_json', side_effect=lambda path: documents[path.name]), \
            mock.patch.object(MODULE, 'checked_directory', return_value=Path('/lab/run')), \
            mock.patch.object(MODULE, 'anchors', return_value=current), \
            mock.patch.object(MODULE, 'wall', return_value=150.0), \
            mock.patch.object(MODULE, 'mono', return_value=60.0), \
            mock.patch.object(MODULE, 'path_problems',
                              side_effect=AssertionError('a path was checked after the anchors')), \
            mock.patch.object(MODULE, 'nettool',
                              side_effect=AssertionError('ip was run')), \
            mock.patch.object(MODULE, 'links',
                              side_effect=AssertionError('ip link was read')), \
            mock.patch.object(MODULE, 'default_routes',
                              side_effect=AssertionError('ip route was read')), \
            mock.patch.object(MODULE, 'forwarding',
                              side_effect=AssertionError('ip_forward was read')), \
            mock.patch.object(MODULE, 'open_taps',
                              side_effect=AssertionError('a TAP was opened')), \
            mock.patch.object(MODULE, 'create_child_overlay',
                              side_effect=AssertionError('qemu-img was run')), \
            mock.patch.object(MODULE, 'write_new',
                              side_effect=AssertionError('a file was written')):
        with raised(Refused) as refused:
            preconditions('/lab/run', 'r' * 64)
    return refused.error


def test_host_anchor_is_refused_before_any_io():
    """Both anchors are checked; the refusal prints the primary problem and nothing else."""
    plan, plan_sha = sample_plan(), 'p' * 64
    host = plan['host']
    unchanged = {'user_ns': host['user_ns'], 'net_ns': host['net_ns']}
    both = host_anchor_problems(plan, unchanged)
    expect(len(both) == 2, f'two unchanged anchors are two independent errors: {both}')
    expect('user namespace' in both[0] and 'network namespace' in both[1],
           f'the two errors are independent: {both}')
    expect(host_anchor_problems(plan, {'user_ns': 1, 'net_ns': 2}) == [],
           'a moved pair is accepted by the anchor check')

    for name, current, primary, other in (
            ('user same', {'user_ns': host['user_ns'], 'net_ns': 2},
             'user namespace', 'network namespace'),
            ('net same', {'user_ns': 1, 'net_ns': host['net_ns']},
             'network namespace', 'user namespace'),
            ('both same', unchanged, 'user namespace', 'network namespace')):
        error = anchor_refusal(current, plan, plan_sha)
        expect(isinstance(error, Refused), f'{name}: refused as {type(error).__name__}')
        expect(error.stage == 'host_anchor', f'{name}: stage is {error.stage!r}')
        expect(primary in str(error), f'{name}: the primary problem is {error}')
        expect(other not in str(error),
               f'{name}: only the primary problem is printed; the checks are not echoed')


def test_a_wrong_approval_digest_stops_before_the_namespace():
    plan_doc, plan_sha = sample_plan(), 'p' * 64
    documents = {'plan.json': (plan_doc, plan_sha),
                 'review.json': (sample_approval(plan_sha), 'r' * 64)}
    with mock.patch.object(MODULE, 'read_json', side_effect=lambda path: documents[path.name]), \
            mock.patch.object(MODULE, 'checked_directory', return_value=Path('/lab/run')), \
            mock.patch.object(MODULE, 'anchors',
                              return_value={'user_ns': 1, 'net_ns': 2}), \
            mock.patch.object(MODULE, 'wall', return_value=150.0), \
            mock.patch.object(MODULE, 'mono', return_value=60.0), \
            mock.patch.object(MODULE, 'checked_inputs',
                              return_value=dict(sample_plan()['paths'])), \
            mock.patch.object(MODULE, 'source_problems', return_value=[]), \
            mock.patch.object(MODULE, 'tool_problems', return_value=[]), \
            mock.patch.object(MODULE, 'forwarding',
                              side_effect=AssertionError('ip_forward was read')), \
            mock.patch.object(MODULE, 'write_forwarding_zero',
                              side_effect=AssertionError('a sysctl was written')), \
            mock.patch.object(MODULE, 'links', side_effect=AssertionError('the netns was read')), \
            mock.patch.object(MODULE, 'open_taps', side_effect=AssertionError('a TAP was opened')):
        with raised(Refused) as refused:
            start('/lab/run', 'z' * 64)
    expect('does not match review.json' in str(refused.error), f'{refused.error}')


def argv_checks():
    """The positive argv and every fixed path/capability/fd rule, without starting anything."""
    paths = sample_plan()['paths']
    child = Path('/lab/run/child.qcow2')
    expect(paths['setpriv'] == str(SETPRIV),
           f'the fixture carries the real setpriv constant: {paths["setpriv"]}')
    argv = qemu_command(child, paths, [3, 4])
    expect(not command_problems(argv, [3, 4], paths, child),
           f'{command_problems(argv, [3, 4], paths, child)}')
    expect(argv[0] == paths['setpriv'], f'the child is started through {SETPRIV}, got {argv[0]}')
    expect(list(argv[1:5]) == list(CAP_DROP), f'the capability drop is first: {argv[:5]}')
    expect('--no-new-privs' in argv, 'no-new-privs is part of the gate')
    for arg in argv:
        expect('script=' not in arg and 'downscript=' not in arg,
               f'fd mode passes no TAP script: {arg}')
    expect(sum('fd=' in arg for arg in argv) == 2, 'exactly two fds are named')
    usernet = argv + ['-netdev', 'user,id=wan']
    expect(command_problems(usernet, [3, 4], paths, child),
           'a user-mode NIC is refused by the fixed netdev roles')
    share = argv + ['-virtfs', 'local,path=/lab,mount_tag=host0,security_model=none']
    expect('virtfs' in command_problems(share, [3, 4], paths, child)[0],
           'a host share is refused by the forbidden-option check')
    withscript = argv + ['script=/lab/up.sh']
    expect(command_problems(withscript, [3, 4], paths, child), 'a TAP script is refused')
    expect(command_problems(argv, [3, 4, 5], paths, child), 'an extra fd is refused')
    nocaps = [arg for arg in argv if arg != '--no-new-privs']
    expect(command_problems(nocaps, [3, 4], paths, child),
           'a weaker capability drop is refused')
    expect(command_problems(['/usr/bin/qemu-system-x86_64'] + argv[5:], [3, 4], paths, child),
           'a QEMU child started without setpriv is refused')
    expect(command_problems(['/usr/bin/setpriv-evil'] + argv[1:], [3, 4], paths, child),
           'a setpriv that is not the planned one is refused')
    expect(command_problems([arg if arg != '-nic' else '-nics' for arg in argv], [3, 4], paths,
                            child), '-nic none has to be present')


def test_command_problems_accept_the_real_002_argv():
    """The 002 run was refused only because /usr/share/qemu matched a device word."""
    paths = dict(sample_plan()['paths'], bios='/usr/share/qemu')
    child = Path('/lab/run/child.qcow2')
    argv = qemu_command(child, paths, [7, 8])
    expect('/usr/share/qemu' in argv, 'the BIOS path really carries the word share')
    expect(not command_problems(argv, [7, 8], paths, child),
           f'the real 002 shape is accepted: {command_problems(argv, [7, 8], paths, child)}')
    literal = [paths['setpriv'], '--no-new-privs', '--bounding-set=-all', '--inh-caps=-all',
               '--ambient-caps=-all', '--', paths['qemu'], '-name', VM_NAME, '-machine', 'pc',
               '-accel', 'kvm', '-cpu', 'host', '-smp', '2', '-m', '256',
               '-drive', 'file=/lab/run/child.qcow2,format=qcow2,if=virtio,cache=writeback',
               '-L', '/usr/share/qemu', '-display', 'none', '-serial', 'stdio',
               '-monitor', 'none', '-nic', 'none',
               '-netdev', 'tap,id=lan,fd=7',
               '-device', 'virtio-net-pci,netdev=lan,mac=02:00:00:00:01:01',
               '-netdev', 'tap,id=wan,fd=8',
               '-device', 'virtio-net-pci,netdev=wan,mac=02:00:00:00:02:01',
               '-no-reboot']
    expect(not command_problems(literal, [7, 8], paths, child),
           f'the literal 002 argv is accepted: {command_problems(literal, [7, 8], paths, child)}')


def test_command_problems_refuse_devices_and_path_tampering():
    paths = dict(sample_plan()['paths'], bios='/usr/share/qemu')
    child = Path('/lab/run/child.qcow2')
    argv = qemu_command(child, paths, [7, 8])

    def mutated(before, after):
        copy = list(argv)
        index = copy.index(before)
        copy[index + 1] = after
        return copy

    def refuses(candidate, what):
        expect(command_problems(candidate, [7, 8], paths, child), what)

    refuses(argv + ['-fsdev', 'local,id=x,path=/lab,security_model=none'],
            'an extra backend is refused')
    refuses(mutated('tap,id=lan,fd=7', 'user,id=lan'), 'a user-mode netdev is refused')
    refuses(mutated('tap,id=lan,fd=7', 'socket,id=lan,fd=7'), 'a socket netdev is refused')
    refuses(mutated('tap,id=lan,fd=7', 'tap,id=lan,fd=7,script=/lab/up.sh'),
            'a TAP helper script is refused')
    refuses(mutated('virtio-net-pci,netdev=lan,mac=' + GUEST_MACS['eth0'],
                    'virtio-9p-pci,netdev=lan,mac=' + GUEST_MACS['eth0']),
            'a 9p device is refused')
    refuses(mutated('virtio-net-pci,netdev=lan,mac=' + GUEST_MACS['eth0'],
                    'vhost-user-fs-pci,netdev=lan,mac=' + GUEST_MACS['eth0']),
            'a vhost-user device is refused')
    refuses(mutated('-L', '/usr/share/qemu-evil'),
            'a sibling BIOS path is refused by exact comparison')
    refuses(mutated('-L', '-virtfs'), 'a flag hidden as the -L value is refused')
    refuses(mutated('-drive', 'file=/lab/run/child.qcow2,format=raw,cache=writeback'),
            'a rewritten drive option is refused')
    refuses(mutated('-drive', 'file=/lab/run/other.qcow2,format=qcow2,if=virtio,cache=writeback'),
            'another disk file is refused')
    refuses(mutated('-drive', 'file=/tmp/x/child.qcow2,format=qcow2,if=virtio,cache=writeback'),
            'a foreign overlay with the same basename is refused')
    refuses(mutated('-drive', 'file=/lab/run2/child.qcow2,format=qcow2,if=virtio,cache=writeback'),
            'a child in a neighbouring run directory is refused')
    refuses(mutated('-drive', 'file=/lab/run/child.qcow2,format=qcow2,if=virtio,'
                              'cache=writeback,id=x'),
            'a fifth drive field is refused')
    refuses(mutated('-drive', 'file=/lab/run/child.qcow2,x=1,format=qcow2,if=virtio,'
                              'cache=writeback'),
            'a comma injected into the disk value is refused')
    refuses(argv + ['-no-reboot'], 'a duplicated option is refused')
    expect(command_problems(argv, [7, 9], paths, child), 'a different fd pair is refused')
    replaced = list(argv)
    replaced[replaced.index(paths['qemu'])] = '/bin/true'
    refuses(replaced, 'a replaced QEMU executable is refused')
    disguised = list(argv)
    disguised[disguised.index(paths['qemu'])] = '-virtfs'
    refuses(disguised, 'an option in the executable position is refused')
    headless = argv[:argv.index('--') + 1] + ['-machine', 'pc']
    refuses(headless, 'the first token after -- must be the planned executable, not an option')
    refuses(['/usr/bin/setpriv-evil'] + argv[1:], 'a setpriv that is not the planned one is refused')
    expect(command_problems(argv, [7, 8], paths, None),
           'a missing child Path is refused instead of skipped')


def test_argv_drops_caps_and_has_no_tap_helpers():
    """Even with the real setpriv path in the fixture, nothing may be executed here."""
    with mock.patch.object(subprocess, 'Popen', side_effect=AssertionError('Popen was run')), \
            mock.patch.object(subprocess, 'run', side_effect=AssertionError('a subprocess ran')):
        argv_checks()


def test_taps_are_released_when_the_second_ioctl_fails():
    with mock.patch.object(os, 'open', side_effect=[10, 11]), \
            mock.patch.object(MODULE, 'tunsetiff',
                              side_effect=[b'tap-lan' + bytes(10), OSError('ioctl refused')]), \
            mock.patch.object(os, 'close') as closed:
        with raised(OSError):
            open_taps()
    expect(sorted(call.args[0] for call in closed.call_args_list) == [10, 11],
           f'both fds of the failed attempt are closed: {closed.call_args_list}')


def start_under_fakes(fence=110.0, cutoff=98.0, expires_wall=200.0,
                      guest_verdict='phaseA_success', stop_delay=0.0, wall=130.0,
                      stop_wall=None, refuse_io=False, forward='0',
                      forward_write_error=False):
    """start() with every OS call faked; returns the summary and the captured shell/writes."""
    plan_doc, plan_sha = sample_plan(), 'p' * 64
    state = {'mono': 40.0, 'wall': wall, 'shell': None, 'writes': [],
             'forward': forward, 'forward_writes': []}

    class FakeProcess:
        pid = 4242
        stdin = stdout = mock.Mock()

    def fake_guest(shell):
        state['shell'] = shell
        fake = mock.Mock()
        fake.facts = {'verified': guest_verdict == 'phaseA_success'}
        fake.run.return_value = {'verdict': guest_verdict, 'stopped': None}
        return fake

    def fake_stop(process):
        state['mono'] = fence + stop_delay
        if stop_wall is not None:
            state['wall'] = stop_wall
        return {'released': True, 'still_alive': False, 'signals': ['SIGTERM'], 'error': None}

    def fake_write(path, data):
        state['writes'].append(Path(path).name)
        expect(isinstance(data, bytes), f'{path} is written as bytes')

    with contextlib.ExitStack() as stack:
        patch = stack.enter_context
        patch(mock.patch.object(MODULE, 'preconditions',
                               return_value=(Path('/lab/run'), plan_doc, plan_sha, 'r' * 64,
                                             fence, cutoff, expires_wall)))
        patch(mock.patch.object(MODULE, 'sha256_file',
                                return_value=FROZEN_SHA256['installed_overlay']))
        patch(mock.patch.object(MODULE, 'create_child_overlay',
                                return_value=Path('/lab/run/child.qcow2')))
        patch(mock.patch.object(MODULE, 'open_taps', return_value=[3, 4]))
        patch(mock.patch.object(MODULE, 'configure_taps'))
        patch(mock.patch.object(MODULE, 'close_all'))
        patch(mock.patch.object(MODULE, 'start_qemu', return_value=FakeProcess()))
        if refuse_io:
            # Later patches win inside this stack: the fence must stop the run before any of these.
            patch(mock.patch.object(MODULE, 'create_child_overlay',
                                    side_effect=AssertionError('qemu-img was run')))
            patch(mock.patch.object(MODULE, 'open_taps',
                                    side_effect=AssertionError('a TAP was opened')))
            patch(mock.patch.object(MODULE, 'start_qemu',
                                    side_effect=AssertionError('QEMU was started')))
        patch(mock.patch.object(MODULE, 'launch_record',
                                return_value={'pid': 4242, 'pgid': 4242, 'argv': []}))
        patch(mock.patch.object(probe, 'Serial', return_value=mock.Mock(eof=False)))
        patch(mock.patch.object(MODULE, 'Guest', side_effect=fake_guest))
        patch(mock.patch.object(MODULE, 'safe_stop', side_effect=fake_stop))
        patch(mock.patch.object(MODULE, 'taps_released', return_value=True))
        patch(mock.patch.object(MODULE, 'overlay_state', return_value=True))
        patch(mock.patch.object(MODULE, 'mono', side_effect=lambda: state['mono']))
        patch(mock.patch.object(MODULE, 'wall', side_effect=lambda: state['wall']))
        patch(mock.patch.object(MODULE, 'forwarding',
                                side_effect=lambda: state['forward']))
        if forward_write_error:
            patch(mock.patch.object(MODULE, 'write_forwarding_zero',
                                    side_effect=OSError('read-only sysctl')))
        else:
            patch(mock.patch.object(MODULE, 'write_forwarding_zero',
                                    side_effect=lambda: state['forward_writes'].append('0')))
        patch(mock.patch.object(MODULE, 'write_new', side_effect=fake_write))
        summary = start('/lab/run', 'r' * 64)
    return summary, state


def test_budget_uses_the_earlier_of_review_and_wall():
    """One review buys one absolute 90 s; the later of the two clocks cannot extend it."""
    approval = sample_approval(reviewed_wall=110.0, reviewed_mono=20.0)
    fence, cutoff, left = budget(approval, 130.0, 40.0)
    expect(fence == 110.0 and cutoff == 98.0, f'{fence} {cutoff}')
    expect(left == 58.0, f'an early approval leaves the session intact: {left}')
    expect(not budget_problems(approval, 130.0, 40.0), 'that budget is enough')

    fence, cutoff, left = budget(approval, 199.0, 109.0)
    expect(fence == 110.0, f'the wall deadline converted into mono time does not add 90 s: {fence}')
    expect(left < 0, f'a last-second start has no session left: {left}')
    expect(budget_problems(approval, 199.0, 109.0), 'a last-second start is refused')

    fence, cutoff, left = budget(approval, 120.0, 100.0)
    expect(fence == 110.0, f'the monotonic review end wins when the wall clock is generous: {fence}')

    boundary = 200.0 - (MIN_SESSION + CLEANUP_RESERVE)
    expect(budget(approval, boundary, 50.0)[2] == MIN_SESSION, 'the boundary is the minimum')
    expect(budget_problems(approval, boundary, 50.0), 'exactly the minimum is not enough')
    expect(not budget_problems(approval, boundary - 1.0, 50.0), 'one second more is enough')


def test_late_start_is_refused_before_any_tap():
    """A review that expires in one second cannot be turned into a fresh 90 s run."""
    plan, plan_sha = sample_plan(), 'p' * 64
    approval = sample_approval(reviewed_wall=110.0, reviewed_mono=20.0)
    documents = {'plan.json': (plan, plan_sha), 'review.json': (approval, 'r' * 64)}
    with mock.patch.object(Path, 'lstat') as lstat, \
            mock.patch.object(MODULE, 'read_json', side_effect=lambda path: documents[path.name]), \
            mock.patch.object(MODULE, 'checked_directory', return_value=Path('/lab/run')), \
            mock.patch.object(MODULE, 'anchors', return_value={'user_ns': 1, 'net_ns': 2}), \
            mock.patch.object(MODULE, 'wall', return_value=199.0), \
            mock.patch.object(MODULE, 'mono', return_value=109.0), \
            mock.patch.object(MODULE, 'path_problems', return_value=[]), \
            mock.patch.object(MODULE, 'source_problems', return_value=[]), \
            mock.patch.object(MODULE, 'tool_problems', return_value=[]), \
            mock.patch.object(MODULE, 'nettool', side_effect=AssertionError('ip was run')), \
            mock.patch.object(MODULE, 'links',
                              side_effect=AssertionError('the netns was read')), \
            mock.patch.object(MODULE, 'default_routes',
                              side_effect=AssertionError('ip route was read')), \
            mock.patch.object(MODULE, 'forwarding',
                              side_effect=AssertionError('ip_forward was read')), \
            mock.patch.object(MODULE, 'open_taps',
                              side_effect=AssertionError('a TAP was opened')), \
            mock.patch.object(MODULE, 'create_child_overlay',
                              side_effect=AssertionError('qemu-img was run')), \
            mock.patch.object(MODULE, 'write_new',
                              side_effect=AssertionError('a file was written')):
        lstat.return_value = os.stat_result((stat.S_IFREG | 0o600, 0, 0, 1, os.geteuid(), 0, 0,
                                            0, 111.0, 111.0))
        with raised(Refused) as refused:
            preconditions('/lab/run', 'r' * 64)
    expect(refused.error.stage == 'budget', f'{refused.error.stage}: {refused.error}')
    expect('cleanup reserve' in str(refused.error), f'{refused.error}')


def test_preflight_refuses_extra_interface_or_default_route_without_writing():
    """Only lo and no default route; otherwise the namespace gate stops before any sysctl write."""
    for name, links_value, routes_value in (
            ('interface', ['lo', 'eth9'], []),
            ('route', ['lo'], ['default via 10.0.0.1 dev lo'])):
        plan, plan_sha = sample_plan(), 'p' * 64
        approval = sample_approval(reviewed_wall=110.0, reviewed_mono=20.0)
        documents = {'plan.json': (plan, plan_sha), 'review.json': (approval, 'r' * 64)}
        with mock.patch.object(Path, 'lstat') as lstat, \
                mock.patch.object(MODULE, 'read_json',
                                  side_effect=lambda path: documents[path.name]), \
                mock.patch.object(MODULE, 'checked_directory', return_value=Path('/lab/run')), \
                mock.patch.object(MODULE, 'anchors',
                                  return_value={'user_ns': 1, 'net_ns': 2}), \
                mock.patch.object(MODULE, 'wall', return_value=150.0), \
                mock.patch.object(MODULE, 'mono', return_value=60.0), \
                mock.patch.object(MODULE, 'path_problems', return_value=[]), \
                mock.patch.object(MODULE, 'source_problems', return_value=[]), \
                mock.patch.object(MODULE, 'tool_problems', return_value=[]), \
                mock.patch.object(MODULE, 'forwarding', return_value='1'), \
                mock.patch.object(MODULE, 'links', return_value=links_value), \
                mock.patch.object(MODULE, 'default_routes', return_value=routes_value), \
                mock.patch.object(MODULE, 'write_forwarding_zero',
                                  side_effect=AssertionError('a sysctl was written')), \
                mock.patch.object(MODULE, 'open_taps',
                                  side_effect=AssertionError('a TAP was opened')):
            lstat.return_value = os.stat_result((stat.S_IFREG | 0o600, 0, 0, 1, os.geteuid(), 0,
                                                0, 0, 111.0, 111.0))
            with raised(Refused) as refused:
                preconditions('/lab/run', 'r' * 64)
        expect(refused.error.stage == 'namespace', f'{name}: {refused.error}')


def test_private_forwarding_baseline_writes_zero_only_when_one():
    reads = iter(['1', '0'])
    writes = []
    with mock.patch.object(MODULE, 'mono', return_value=40.0), \
            mock.patch.object(MODULE, 'wall', return_value=130.0), \
            mock.patch.object(MODULE, 'forwarding', side_effect=lambda: next(reads)), \
            mock.patch.object(MODULE, 'write_forwarding_zero',
                              side_effect=lambda: writes.append('0')):
        result = normalize_forwarding(98.0, 200.0)
    expect(result == {'initial': '1', 'written': True, 'final': '0'}, f'{result}')
    expect(writes == ['0'], 'exactly one write, and only after reading 1')


def test_private_forwarding_baseline_leaves_zero_alone():
    with mock.patch.object(MODULE, 'mono', return_value=40.0), \
            mock.patch.object(MODULE, 'wall', return_value=130.0), \
            mock.patch.object(MODULE, 'forwarding', return_value='0'), \
            mock.patch.object(MODULE, 'write_forwarding_zero',
                              side_effect=AssertionError('a sysctl was written')):
        result = normalize_forwarding(98.0, 200.0)
    expect(result == {'initial': '0', 'written': False, 'final': '0'}, f'{result}')


def test_private_forwarding_baseline_refuses_what_it_does_not_understand():
    with mock.patch.object(MODULE, 'mono', return_value=40.0), \
            mock.patch.object(MODULE, 'wall', return_value=130.0), \
            mock.patch.object(MODULE, 'forwarding', return_value='2'), \
            mock.patch.object(MODULE, 'write_forwarding_zero',
                              side_effect=AssertionError('a sysctl was written')):
        with raised(Refused) as refused:
            normalize_forwarding(98.0, 200.0)
    expect(refused.error.stage == 'forwarding', f'{refused.error}')


def test_private_forwarding_baseline_refuses_when_readback_stays_one():
    reads = iter(['1', '1'])
    writes = []
    with mock.patch.object(MODULE, 'mono', return_value=40.0), \
            mock.patch.object(MODULE, 'wall', return_value=130.0), \
            mock.patch.object(MODULE, 'forwarding', side_effect=lambda: next(reads)), \
            mock.patch.object(MODULE, 'write_forwarding_zero',
                              side_effect=lambda: writes.append('0')):
        with raised(Refused) as refused:
            normalize_forwarding(98.0, 200.0)
    expect(refused.error.stage == 'forwarding', f'{refused.error}')
    expect(writes == ['0'], 'the write happened, and the read-back refused the run')


def test_private_forwarding_baseline_keeps_the_clock_guard():
    with mock.patch.object(MODULE, 'mono', return_value=40.0), \
            mock.patch.object(MODULE, 'wall', return_value=199.0), \
            mock.patch.object(MODULE, 'forwarding',
                              side_effect=AssertionError('the sysctl was read')), \
            mock.patch.object(MODULE, 'write_forwarding_zero',
                              side_effect=AssertionError('a sysctl was written')):
        with raised(Refused) as refused:
            normalize_forwarding(98.0, 200.0)
    expect(refused.error.stage == 'fence', f'{refused.error}')


def test_forwarding_baseline_failure_creates_no_tap():
    for name, kwargs, expected, writes in (
            ('unknown value', {'forward': '2'}, 'neither 0 nor 1', 0),
            ('write error', {'forward': '1', 'forward_write_error': True}, 'read-only sysctl', 0),
            ('still one', {'forward': '1'}, 'still', 1)):
        summary, state = start_under_fakes(refuse_io=True, **kwargs)
        expect(expected in summary['diagnosis']['error'], f'{name}: {summary["diagnosis"]}')
        expect(len(state['forward_writes']) == writes,
               f'{name}: {len(state["forward_writes"])} sysctl writes')
        expect(summary['phaseA_success'] is False, f'{name}: never a success')
        expect('launch.json' not in state['writes'], f'{name}: nothing was launched')


def test_deadline_and_success_stay_inside_the_fence():
    """The serial deadline is the cutoff, and a normal run lands inside the fence."""
    summary, state = start_under_fakes()
    expect(summary['phaseA_success'] is True, f'{summary["diagnosis"]} {summary["fence"]}')
    expect(state['shell'].deadline == 98.0,
           f'the serial deadline is the absolute cutoff: {state["shell"].deadline}')
    expect(state['shell'].deadline <= 110.0 - CLEANUP_RESERVE, 'never past fence - reserve')
    expect(state['shell'].deadline != 40.0 + SESSION_SECONDS,
           'the session is not a fresh 90 s from the start')
    expect('launch.json' in state['writes'], 'the launch record is written before the session')
    expect(summary['fence'] == {'end': 110.0, 'cutoff': 98.0, 'expires_wall': 200.0,
                                'finished': 110.0, 'finished_wall': 130.0, 'inside': True},
           f'{summary["fence"]}')
    expect(state['shell'].expires_wall == 200.0, 'the shell keeps the review wall deadline')


def test_cleanup_delayed_past_the_fence_fails_phase_a():
    summary, state = start_under_fakes(stop_delay=5.0)
    expect(summary['diagnosis']['verdict'] == 'phaseA_success', 'the guest did prove its metadata')
    expect(summary['cleanup']['released'] is True, 'the stop itself reported a release')
    expect(summary['fence']['inside'] is False, f'{summary["fence"]}')
    expect(summary['phaseA_success'] is False,
           'a run whose cleanup lands past the fence is not a phase A success')


def test_wall_expiry_refuses_before_launch():
    """A wall clock that jumps past the review expiry stops the run even when mono stands still."""
    summary, state = start_under_fakes(wall=199.0, refuse_io=True)
    expect(40.0 < summary['fence']['cutoff'],
           'the monotonic cutoff was still ahead: only the wall deadline refused here')
    expect('fence' in summary['diagnosis'].get('error', ''),
           f'the wall cutoff is what refused: {summary["diagnosis"]}')
    expect(summary['phaseA_success'] is False, 'no success from a run the wall closed')
    expect('launch.json' not in state['writes'], 'nothing was launched, so nothing is recorded')
    expect(state['forward_writes'] == [], 'the wall guard stops even the sysctl baseline')
    expect(not any(name.startswith('console') for name in state['writes']),
           'no session log exists')


def test_wall_expiry_stops_guest_writes():
    """Every actual write re-checks the wall deadline, not only the monotonic cutoff."""
    clock = probe.FakeClock()
    wall_state = {'now': 0.0}
    expires_wall = 100.0
    guest = fake_guest(clock)
    shell = Shell(guest, clock.now + 60.0, expires_wall, clock, lambda: wall_state['now'])
    original = guest.write

    def write(data):
        original(data)
        if len(guest.writes) == 2:
            wall_state['now'] = expires_wall - CLEANUP_RESERVE
    guest.write = write
    diagnosis = Guest(shell).run()
    expect(diagnosis['verdict'] == 'phaseA_incomplete', f'{diagnosis}')
    expect(diagnosis['stopped']['stage'] == 'fence', f'{diagnosis["stopped"]}')
    expect(len(guest.writes) == 2, f'no write happens after the wall cutoff: {len(guest.writes)}')
    expect(clock.now == 0.0, 'the monotonic clock never moved; only the wall clock jumped')


def test_final_inside_requires_both_clocks():
    summary, state = start_under_fakes(stop_wall=201.0)
    expect(summary['fence']['finished'] <= summary['fence']['end'],
           'the monotonic side stayed inside the fence')
    expect(summary['fence']['finished_wall'] > summary['fence']['expires_wall'],
           'the wall side did not')
    expect(summary['fence']['inside'] is False, f'{summary["fence"]}')
    expect(summary['phaseA_success'] is False, 'not a success when the wall passed the expiry')
    expect(summary['cleanup']['released'] is True, 'the stop itself still reported a release')


def test_launch_record_has_only_known_ids():
    """The record names the pid we started and a pgid only when it is really known."""
    process = mock.Mock(pid=4242)
    with mock.patch.object(os, 'getpgid', return_value=4242), \
            mock.patch.object(os, 'kill', side_effect=AssertionError('a signal was sent')), \
            mock.patch.object(os, 'killpg',
                              side_effect=AssertionError('a group signal was sent')):
        record = launch_record(process, ['/usr/bin/setpriv', '--', '/lab/qemu'])
    expect(record['pid'] == 4242 and record['pgid'] == 4242, f'{record}')
    expect(record['argv'] == ['/usr/bin/setpriv', '--', '/lab/qemu'], 'the argv is recorded')
    expect('/proc' in record['scope'], 'no /proc scan is offered as proof of descent')
    with mock.patch.object(os, 'getpgid', side_effect=ProcessLookupError), \
            mock.patch.object(os, 'kill', side_effect=AssertionError('a signal was sent')):
        gone = launch_record(process, [])
    expect(gone['pgid'] is None, f'an unknown group is recorded as unknown: {gone}')
    expect(gone['pid'] == 4242, 'the pid we really started is still named')
    with mock.patch.object(os, 'getpgid', return_value=999):
        other = launch_record(process, [])
    expect(other['pgid'] is None, 'a group this child does not lead is never recorded')
    init = mock.Mock(pid=1)
    with mock.patch.object(os, 'getpgid', return_value=1):
        one = launch_record(init, [])
    expect(one['pgid'] is None, 'pid 1 is never ours to signal')


def test_main_error_survives_cleanup_and_log_failure():
    """Every OS call is faked here: preconditions is replaced by its already-tested result.

    The check ordering of preconditions has its own tests; this case only has to prove that a
    main error survives a failing stop and two failing log writes, so no path is really stat'ed.
    """
    plan_doc, plan_sha = sample_plan(), 'p' * 64
    saved = {signal.SIGINT: signal.getsignal(signal.SIGINT),
             signal.SIGTERM: signal.getsignal(signal.SIGTERM)}
    with mock.patch.object(MODULE, 'preconditions',
                           return_value=(Path('/lab/run'), plan_doc, plan_sha, 'r' * 64,
                                         110.0, 98.0, 200.0)), \
            mock.patch.object(MODULE, 'mono', return_value=40.0), \
            mock.patch.object(MODULE, 'wall', return_value=40.0), \
            mock.patch.object(MODULE, 'forwarding', return_value='0'), \
            mock.patch.object(MODULE, 'write_forwarding_zero',
                              side_effect=AssertionError('a sysctl was written')), \
            mock.patch.object(MODULE, 'sha256_file', side_effect=lambda path:
                              FROZEN_SHA256['installed_overlay']
                              if Path(path) == INSTALLED else 'd' * 64), \
            mock.patch.object(MODULE, 'create_child_overlay',
                              side_effect=Refused('child_overlay', 'qemu-img refused')), \
            mock.patch.object(MODULE, 'safe_stop',
                              return_value={'released': False, 'still_alive': None, 'signals': [],
                                            'error': 'stop failed'}), \
            mock.patch.object(MODULE, 'taps_released', return_value=True), \
            mock.patch.object(MODULE, 'overlay_state', return_value=True), \
            mock.patch.object(MODULE, 'write_new', side_effect=OSError('disk full')):
        summary = start('/lab/run', 'r' * 64)
    expect('qemu-img refused' in summary['diagnosis']['error'], f'{summary["diagnosis"]}')
    expect(summary['log_errors'], 'the failed log writes are kept apart from the error')
    expect(summary['phaseA_success'] is False, 'a failed session never passes')
    expect(summary['cleanup']['released'] is False, 'an unproven stop is not a release')
    expect(summary['cleanup']['descendants_claimed_clean'] is False,
           'the summary claims nothing about descendants or the namespace')
    expect(signal.getsignal(signal.SIGINT) is saved[signal.SIGINT],
           'the signal handlers are restored')


def selfcheck():
    tests = [test_happy_phase_a, test_guest_refuses_wrong_link_packages_and_key,
             test_raw_console_keeps_sgr_and_frames_stay_bounded,
             test_echoed_marker_is_not_completion,
             test_real_003_usage_frame_is_a_command_failure,
             test_boot_ready_is_one_bounded_frame_then_eight_commands,
             test_boot_ready_exhaustion_stops_the_eight_commands,
             test_boot_ready_wait_is_cut_by_the_fence,
             test_boot_ready_condition_is_exact_and_has_no_interpolation,
             test_shell_refuses_a_line_outside_the_table,
             test_plan_keys_types_and_frozen_digests_are_strict,
             test_no_self_approval_and_no_future_mode_on_the_command_line,
             test_review_writes_nothing_and_needs_the_external_approval,
             test_missing_or_self_made_approval_is_refused,
             test_wrong_sources_are_refused_by_hash_not_by_trust,
             test_window_expired_future_and_out_of_order,
             test_host_anchor_is_refused_before_any_io,
             test_a_wrong_approval_digest_stops_before_the_namespace,
             test_argv_drops_caps_and_has_no_tap_helpers,
             test_command_problems_accept_the_real_002_argv,
             test_command_problems_refuse_devices_and_path_tampering,
             test_taps_are_released_when_the_second_ioctl_fails,
             test_budget_uses_the_earlier_of_review_and_wall,
             test_late_start_is_refused_before_any_tap,
             test_preflight_refuses_extra_interface_or_default_route_without_writing,
             test_private_forwarding_baseline_writes_zero_only_when_one,
             test_private_forwarding_baseline_leaves_zero_alone,
             test_private_forwarding_baseline_refuses_what_it_does_not_understand,
             test_private_forwarding_baseline_refuses_when_readback_stays_one,
             test_private_forwarding_baseline_keeps_the_clock_guard,
             test_forwarding_baseline_failure_creates_no_tap,
             test_deadline_and_success_stay_inside_the_fence,
             test_cleanup_delayed_past_the_fence_fails_phase_a,
             test_wall_expiry_refuses_before_launch,
             test_wall_expiry_stops_guest_writes,
             test_final_inside_requires_both_clocks,
             test_launch_record_has_only_known_ids,
             test_main_error_survives_cleanup_and_log_failure]
    for test in tests:
        test()
        print(f'ok {test.__name__}')
    print(f'{len(tests)} selfchecks passed, all mocked: no QEMU, no qemu-img, no TAP, no ioctl, '
          f'no kill, no namespace, no network, no file written')
    return 0


def parser():
    description = ('Phase A bootstrap for the independent OpenWrt IGD experiment: '
                   'two TAPs, one child overlay, metadata only, external approval only.')
    p = argparse.ArgumentParser(description=description)
    p.add_argument('--directory', help='one new directory under target/openwrt-lab')
    p.add_argument('--selfcheck', action='store_true',
                   help='run the offline state machine tests')
    p.add_argument('--plan', action='store_true',
                   help='hash the frozen inputs and write plan.json, nothing else')
    p.add_argument('--review', metavar='PATH',
                   help='check an external review.json and print its digest; writes nothing')
    p.add_argument('--review-sha256', metavar='HEX',
                   help='run only when <directory>/review.json has exactly this digest')
    return p


def main():
    args = parser().parse_args()
    if args.selfcheck:
        return selfcheck()
    if not args.directory:
        parser().error('--directory is required')
    modes = [name for name, chosen in (('plan', args.plan),
                                       ('review', args.review is not None),
                                       ('review_sha256', args.review_sha256 is not None))
             if chosen]
    if len(modes) != 1:
        parser().error('exactly one of --plan, --review PATH, --review-sha256 HEX is required')
    try:
        if args.plan:
            print(json.dumps(plan(args.directory), indent=2))
            return 0
        if args.review is not None:
            print(json.dumps(review(args.directory, args.review), indent=2))
            return 0
        summary = start(args.directory, args.review_sha256)
    except RuntimeError as error:
        parser().error(str(error))
    print(json.dumps({'directory': summary['directory'], 'diagnosis': summary['diagnosis'],
                      'cleanup': summary['cleanup'], 'scope': summary['scope'],
                      'phaseA_success': summary['phaseA_success']}, indent=2))
    return 0 if summary['phaseA_success'] else 1


if __name__ == '__main__':
    sys.exit(main())
