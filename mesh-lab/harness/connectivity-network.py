#!/usr/bin/env python3
"""D5 network matrix: seven owned-namespace cases, one fresh lifecycle per case.

Every case is a real kernel topology in its own owned namespace set, and every Mesh participant is
a real `bind_member` Node bound inside it. This source is not evidence: nothing here is a public
network, a real carrier or a gate result. Published claims stay inside the owned namespaces:

- `double-nat`: client -> stock miniupnpd router -> carrier SNAT (no inbound forward, no DNAT) ->
  outside witness. The mapping answer names the router's WAN-inner tuple; the witness challenge to
  that tuple is dropped by the carrier, and the pre-existing authenticated Relay keeps carrying
  DATA with unchanged Session/Hop/Path/Counter. This is a CGNAT-like double NAT, not a carrier.
- `dht-wan-mismatch`: one Mesh default gateway plus a per-destination route so only the DHT reaches
  a second carrier egress. The private testnet reports WAN2, the mapping reports WAN1, and
  `verify_announce` refuses before the SDK PUT. An unknown WAN is a refusal too, but it is not this
  case's fact and the case fails instead of passing on it. The worker layer is recorded as its own
  three-state fact (`ATTEMPTED_AND_REFUSED`, `NOT_ATTEMPTED_APPROVAL_ABSENT` with its reason, or
  `FAILED`): only an approval that produced neither an attempt nor a refusal is a gap, and that
  third state is counted on its own line and never as a pass.
- `ipv6-active`: a real on-link ULA transport of one legal member Node; a real IPv4 mapping enable
  and disable cycle must leave the IPv6 Hop/Session/Path and the DATA counter intact.
- `hard-nat-no-rendezvous`: one client behind the same home NAT that never asks for a mapping, one
  real JOIN target on the carrier side (no inbound forward, no DNAT) and a DHT router inside the
  client LAN that never answers. The JOIN must end in the discovery's own no-result code with no
  Neighbor/Hop/Session/Path/route and no mapping tuple on either end. This case is a deliberate
  negative: its record is this runner's `EXPECTED_FAILURE`, counted on its own line, never as a
  passing case and never as an execution failure (a `FAILED` record still is one).
- `refused-mapping`: the double-NAT client -> router1 path with **no stock daemon at all**: the
  binding keeps the kernel's own default gateway while nothing listens on its mapping port, so the
  PCP/NAT-PMP request is really sent and simply times out (no binding error, no answer). The enable creates its own slot and no observation ever arrives,
  while the already authenticated client -> relay Hop/Session/Path keeps carrying DATA with
  unchanged Hop/Session epochs and an advanced Counter; router1 installs no DNAT rule for it. The
  *refused* half of PM-03 is deliberately not provoked (a refused MAP expands its suggested external
  port `0` over 1..65535 and logs one line per port, ~4.9 MiB per request — see `MAX_LOG`); it stays
  covered by the legacy mismatch evidence (`BOUND_GATEWAY_MAPPING_DEADLINE_EXCEEDED`,
  `PORT_MAPPING_BAD_BINDING`).
- `single-nat-witness`: the double-NAT links and the same home NAT, but the carrier is a pure L3
  forwarder: no `inbound_drop` counter and no SNAT, so router1's own DNAT (installed by the stock
  daemon for a granted mapping) is the only rule that can carry the outside witness's dial to the
  mapped inner tuple. The answer is still `Unknown`; only that arrived authenticated path turns the
  mapping `Verified`, and the DATA it carries leaves the tuple, the lease and the generation as they
  were. The topology is the one `docs/evidence/connectivity/single-nat-probe/001/probe.py` measured.
- `udp-block`: the double-NAT links with a real `nft` UDP drop that the case installs inside the
  client namespace itself and deletes again. The drop does not widen the product: every surface
  keeps its existing explicit code (`PORT_MAPPING_TCP_ONLY_UNSUPPORTED`, `DISCOVERY_UNSUPPORTED`,
  `UDP_BLOCKED`), no surface starts, and the already explicit TCP carrier still delivers one DATA
  packet with zero UDP frames sent. The block is what the case measures, never a product feature.

Every namespace is entered through a descriptor this process holds (`nsenter --net=/proc/self/fd/N`),
never through a PID, and every destination move is pinned to such a descriptor as well. Descriptors
stay open until all children are reaped.

Two phases, one command. The outer process is the ordinary host user (`UID 1000`): it checks only
the explicit opt-in, the pinned inputs and a fresh output directory, then spawns the unshared child
with `unshare --user --map-root-user --mount --net`. Only that child proves kernel isolation (single
`0→host` uid map, euid 0, loopback-only namespace, no IPv4/IPv6 default, netns owned by this user
namespace, fresh user/mnt/net against the caller's own three) before it creates any topology:

    python3 mesh-lab/harness/connectivity-network.py --allow-owned-network-matrix \
        --test-binary <final-test-executable> --test-sha256 <sha256> --output <new-run-directory>

`--self-check` exercises the pure gates (permission, pins, path kinds, per-case plan shape, held-fd
targets, daemon stdio and its log mode, signal restore, counter parsing, result contract) and
creates no namespace, socket or run output; one throwaway temporary file proves the log mode.
"""
import argparse
import ctypes
import fcntl
import hashlib
import importlib.util
import ipaddress
import json
import os
from pathlib import Path
import re
import resource
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
TEST = 'connectivity::join_tests::perf::network::'
OWNER = 'owned_network_owner'
JOIN_CASE = 'hard-nat-no-rendezvous'
REFUSED_CASE = 'refused-mapping'
SINGLE_CASE = 'single-nat-witness'
UDP_BLOCK_CASE = 'udp-block'
CASES = {
    'double-nat': 'owned_double_nat_witness_challenge_fails_while_relay_data_continues',
    'dht-wan-mismatch': 'owned_second_egress_dht_wan_refuses_the_mapped_tuple_before_any_put',
    'ipv6-active': 'owned_ipv6_transport_stays_active_across_a_real_mapping_cycle',
    JOIN_CASE: 'owned_hard_nat_without_reachable_rendezvous_fails_explicitly',
    REFUSED_CASE: 'owned_refused_mapping_leaves_relay_data_intact',
    SINGLE_CASE: 'owned_single_nat_witness_confirms_the_mapping_is_reachable',
    UDP_BLOCK_CASE: 'owned_udp_block_reports_existing_codes_and_tcp_carries_data',
}
RESTART_CASES = {
    'sigkill-restart': 'owned_sigkill_restart_requests_a_new_generation',
    'sigterm-restart': 'owned_sigterm_without_release_reaps_process_and_restarts_mapping',
}
LIFECYCLE_CASE = 'lifecycle-cycles'
LIFECYCLE_CASES = {LIFECYCLE_CASE: 'owned_mapping_discovery_cycles_release_resources'}
TCP_RECOVERY_CASE = 'tcp-dht-recovery'
TCP_RECOVERY_CASES = {TCP_RECOVERY_CASE: 'owned_tcp_dht_failure_preserves_and_restores_data'}
TCP_RECOVERY_TIMEOUT = 95  # One existing 75 s case slice plus coordinator overhead.
RESTART_TIMEOUT = 170  # Two independent 75 s case slices plus coordinator overhead.
# The hard-NAT case exists to prove that a JOIN fails, so its expected outcome is a recorded
# refusal instead of a passing connection. `EXPECTED_FAILURE` is an entry status of this runner
# only: it is never a Rust record status, it is counted on its own line, and it is neither a pass
# nor an execution failure.
EXPECTED_FAILURE = 'EXPECTED_FAILURE'
EXPECTED_OUTCOMES = {JOIN_CASE: EXPECTED_FAILURE}
# The only discovery exits an unreachable rendezvous may produce (`RENDEZVOUS_UNAVAILABLE_CODES`).
JOIN_NO_RESULT_CODES = ('DISCOVERY_LOOKUP_EMPTY', 'DISCOVERY_LOOKUP_FAILED')
# Every peer artifact the Rust case reads before its teardown; the record must report each as zero.
JOIN_ARTIFACTS = ('neighbor_epoch', 'session_epoch', 'neighbors', 'sessions', 'hop_keys',
                  'routes', 'paths', 'handshakes', 'peer_neighbor_epoch', 'peer_neighbors',
                  'peer_sessions', 'peer_hop_keys')
# The DHT case may prove a refusal while its cause stays unproven: that is a status of its own, it
# is never a pass, and it is never read as the mismatch this case exists to prove.
REFUSAL_CAUSE_UNPROVEN = 'RECORDED_REFUSAL_CAUSE_UNPROVEN'
CASE_STATUSES = ('RECORDED', 'FAILED', REFUSAL_CAUSE_UNPROVEN)
REFUSAL_PROVEN_CAUSE_MISMATCH = 'REFUSAL_PROVEN_CAUSE_MISMATCH'
REFUSAL_PROVEN_CAUSE_UNPROVEN = 'REFUSAL_PROVEN_CAUSE_UNPROVEN'
ABSENCE_ONLY = 'ABSENCE_ONLY'
# The worker layer has three states: it attempted and was refused, it never attempted because no
# approval existed, or it held an approval and produced neither outcome. Only the last is a gap.
WORKER_ATTEMPT_REFUSED = 'ATTEMPTED_AND_REFUSED'
WORKER_ATTEMPT_APPROVAL_ABSENT = 'NOT_ATTEMPTED_APPROVAL_ABSENT'
WORKER_ATTEMPT_FAILED = 'FAILED'
WORKER_ATTEMPTS = (WORKER_ATTEMPT_REFUSED, WORKER_ATTEMPT_APPROVAL_ABSENT,
                   WORKER_ATTEMPT_FAILED)
CASE_TIMEOUT = 75
# The hard-NAT case waits one bounded 15 s discovery cycle and confirms a bounded 5 s worker close,
# so a smaller slice keeps the unchanged outer budget valid without touching the other three cases.
JOIN_CASE_TIMEOUT = 24
# The refused-mapping case reuses the double-NAT links without the witness challenge and spends one
# mapping observation budget that never answers, so it needs no full slice either.
REFUSED_CASE_TIMEOUT = 45
# The udp-block case installs and proves its own drop before it builds the TCP carrier, so one
# original slice is not enough for it and it gets the longer 90 s one.
UDP_BLOCK_CASE_TIMEOUT = 90
# The outer wait covers every case slice plus the fixtures' own build: the seven slices sum to
# 459 s (four unchanged 300 s + 24 s + 45 s + one 90 s slice for `udp-block`), so the outer wait
# moves to 470 s and its ceiling to 490 s.
OUTER_TIMEOUT = 470
# The outer wait may never become unbounded either: 70 s per case is the most a stuck matrix gets.
OUTER_CEILING = 490
HOLDER_LIFETIME = 120  # existing fixture default upper bound, unchanged
# One log cap for every case, unchanged, and no case may provoke a *refused* MAP against the stock
# daemon: the request's suggested external port is 0 (any), so stock walks 1..65535 and logs one
# `LOG_DEBUG` line per port (`pcpserver.c` -> `check_upnp_rule_against_permissions`), ~4.9 MiB for a
# single request. `refused-mapping` therefore takes the *timeout* branch and starts no daemon at all.
MAX_LOG = 2 * 1024 * 1024
# Cases that run from the pinned stock daemon; the rest own a mapping target that never answers.
STOCK_UNUSED_CASES = (REFUSED_CASE,)
MAX_VETH_PAIRS = 5
NS_GET_USERNS = 0xB701
NORMAL_UID = 1000  # the documented normal host user of this experiment
GATEWAY_PORT = 5351
GATEWAY_READY_SECONDS = 5  # inside the existing per-case budget, never a new window
STOCK_PATH = Path('/home/sunnysab/Code/bee/target/connectivity-audit/router-tooling/build/miniupnpd')
STOCK_SHA = '4fd595c52aba98ae08fcc2cce01bd932cd26012830dde0575fb79bc4e98a3c37'
BANNED_RULES = ('dnat', 'redirect', '100.64')
# The two jump chains miniupnpd fills itself: a rule in one of them is a mapping it really installed.
NFT_MAPPING_CHAINS = ('prerouting_miniupnpd', 'miniupnpd')
# The Node publishes no mapping failure today, so a refusal is recorded by the slot that stays held
# instead of by an invented code; a real marker would be read from `stats.drop_reasons`.
MAPPING_FAILURE_EXPOSED = 'EXPOSED'
MAPPING_FAILURE_NOT_EXPOSED = 'NOT_EXPOSED_BY_API'
MAPPING_FAILURE_STATUSES = (MAPPING_FAILURE_EXPOSED, MAPPING_FAILURE_NOT_EXPOSED)

CLIENT, GATEWAY = '10.77.0.1', '10.77.0.2'
WAN1, CARRIER_IN = '172.31.252.2', '172.31.252.1'
OUTER, WITNESS = '172.31.254.1', '172.31.254.2'
WAN2, DHT_WITNESS = '172.31.255.1', '172.31.255.2'
SECOND, SECOND_GW = '10.78.0.2', '10.78.0.1'
ULA_A, ULA_B = 'fd42:77::1', 'fd42:77::3'
ROLES = {
    'double-nat': ('client', 'router1', 'carrier', 'witness'),
    'dht-wan-mismatch': ('client', 'router1', 'carrier', 'witness'),
    'ipv6-active': ('client', 'router1', 'witness'),
    JOIN_CASE: ('client', 'router1', 'carrier', 'witness'),
    REFUSED_CASE: ('client', 'router1', 'carrier', 'witness'),
    SINGLE_CASE: ('client', 'router1', 'carrier', 'witness'),
    UDP_BLOCK_CASE: ('client', 'router1', 'carrier', 'witness'),
}


def require(ok, code):
    if not ok:
        raise RuntimeError(code)


def selected_cases(process_restart, restart_fault, tcp_recovery, lifecycle_cycles=False,
                   wan_mismatch=False):
    require(not (tcp_recovery and (process_restart or restart_fault)), 'CASE_MODES_CONFLICT')
    require(not (lifecycle_cycles and (process_restart or restart_fault or tcp_recovery)),
            'CASE_MODES_CONFLICT')
    require(not (wan_mismatch and (process_restart or restart_fault or tcp_recovery or lifecycle_cycles)),
            'CASE_MODES_CONFLICT')
    require(not restart_fault or process_restart, 'RESTART_FAULT_REQUIRES_RESTART')
    if wan_mismatch:
        return {'dht-wan-mismatch': CASES['dht-wan-mismatch']}
    if lifecycle_cycles:
        return LIFECYCLE_CASES
    if tcp_recovery:
        return TCP_RECOVERY_CASES
    if restart_fault:
        return {'sigterm-restart': RESTART_CASES['sigterm-restart']}
    return RESTART_CASES if process_restart else CASES


def expected_outcome(case):
    """What this case's own record must prove; only the hard-NAT case expects a failure."""
    return EXPECTED_OUTCOMES.get(case, 'RECORDED')


def permission_gate(allowed, isolated):
    require(allowed and isolated, 'OWNED_NETWORK_MATRIX_PERMISSION_REQUIRED')


def outer_gate(allowed, euid):
    """Outer phase: the explicit opt-in plus the documented normal host user, nothing more.

    The outer process is a normal host process with a normal route table, so it can never prove
    kernel isolation. Its only job is the opt-in, the pinned inputs, a fresh output, and spawning
    the unshared child; the isolation facts belong to that child alone.
    """
    require(allowed, 'OWNED_NETWORK_MATRIX_PERMISSION_REQUIRED')
    require(euid == NORMAL_UID, 'OWNED_NETWORK_MATRIX_HOST_UID')
    return {'phase': 'outer', 'euid': euid, 'next': 'PLAN_UNSHARE'}


def namespaces_fresh(current, host):
    """The inner phase must run in a namespace set other than the caller's own three."""
    require(len(current) == len(host) == 3, 'NAMESPACE_FRESHNESS_SHAPE')
    require(all(now != old for now, old in zip(current, host)), 'OWNED_NAMESPACE_NOT_FRESH')
    return {'distinct': 3}


def digest(path):
    with Path(path).open('rb') as handle:
        return hashlib.file_digest(handle, 'sha256').hexdigest()


def path_kind(path):
    try:
        mode = Path(path).lstat().st_mode
    except FileNotFoundError:
        return 'missing'
    if stat.S_ISLNK(mode):
        return 'symlink'
    if stat.S_ISREG(mode):
        return 'file'
    if stat.S_ISDIR(mode):
        return 'directory'
    return 'special'


def new_path_gate(kind):
    require(kind == 'missing', 'OUTPUT_ALREADY_EXISTS_OR_UNSAFE')


def pin_gate(actual, expected):
    require(isinstance(expected, str) and len(expected) == 64
            and all(char in '0123456789abcdef' for char in expected)
            and actual == expected, 'BINARY_SHA256_MISMATCH')


def stock_gate(path):
    """The stock gateway is read from one fixed audited path, never from an inferred target dir."""
    require(Path(os.path.abspath(path)) == STOCK_PATH, 'STOCK_PATH_NOT_ALLOWED')
    require(path_kind(STOCK_PATH) == 'file', 'STOCK_NOT_REGULAR_FILE')
    pin_gate(digest(STOCK_PATH), STOCK_SHA)


def new_file(path, binary=False):
    new_path_gate(path_kind(path))
    return Path(path).open('xb' if binary else 'x')


def write_text_new(path, text):
    with new_file(path) as handle:
        handle.write(text)


def record(path, value):
    with new_file(path) as handle:
        json.dump(value, handle, ensure_ascii=True, indent=2)
        handle.write('\n')


def block_signals():
    """Hold SIGINT/SIGTERM still for a bounded cleanup, and hand back what to restore."""
    saved = {sig: signal.getsignal(sig) for sig in (signal.SIGINT, signal.SIGTERM)}
    for sig in saved:
        signal.signal(sig, signal.SIG_IGN)
    return saved


def restore_signals(saved):
    for sig, handler in saved.items():
        signal.signal(sig, handler)


def userns_inode():
    return os.stat('/proc/self/ns/user').st_ino


def owner_inode(fd):
    """Owning user namespace of one namespace descriptor, as the kernel reports it."""
    owner = fcntl.ioctl(fd, NS_GET_USERNS)
    try:
        return os.fstat(owner).st_ino
    finally:
        os.close(owner)


def namespace_target(value):
    """A destination namespace is this process's held descriptor, never a PID or a start tick."""
    require(type(value) is int and value >= 3, 'NAMESPACE_TARGET_NOT_HELD_FD')
    return f'/proc/{os.getpid()}/fd/{value}'


def owner_decision(current, candidate, owner, userns):
    require(all(type(item) is int for item in (current, candidate, owner, userns)),
            'NAMESPACE_INODE_NOT_INTEGER')
    require(candidate != current, 'NAMESPACE_ALIAS')
    require(owner == userns, 'NAMESPACE_FOREIGN_OWNER')


def start_time(pid):
    # comm may contain spaces or parentheses; the field after the final ')' is field 3.
    return Path(f'/proc/{pid}/stat').read_text().rsplit(')', 1)[1].split()[19]


def restart_environment(case, pid):
    return ['BEE_RESTART_PARENT_PID=' + str(pid)] if case in RESTART_CASES else []


def restart_parent_args(pid, start):
    return ['--process-restart', '--restart-parent-pid', str(pid), '--restart-parent-start', start]


def restart_parent_context(expected_pid, expected_start, actual_ppid, actual_start,
                           argv, cwd, script):
    """Check parent liveness and invocation; PID is not namespace authorization."""
    require(type(expected_pid) is int and expected_pid > 1 and expected_pid == actual_ppid,
            'RESTART_PARENT_PID')
    require(isinstance(expected_start, str) and expected_start.isdecimal()
            and expected_start == actual_start, 'RESTART_PARENT_START')
    require(len(argv) >= 2
            and os.path.normpath(os.path.join(cwd, argv[1])) == script
            and '--process-restart' in argv and '--owned-matrix' not in argv
            and '--self-check' not in argv, 'RESTART_PARENT_INVOCATION')


def install_restart_parent_guard(pid, start):
    def check():
        ppid = os.getppid()
        require(pid == ppid and pid > 1, 'RESTART_PARENT_PID')
        proc = Path('/proc') / str(pid)
        argv = (proc / 'cmdline').read_bytes().split(b'\0')
        argv = [os.fsdecode(arg) for arg in argv if arg]
        # Neither runner phase changes directory; unshare inherits this process's cwd.
        restart_parent_context(pid, start, ppid, start_time(pid), argv,
                               str(Path.cwd()), str(Path(__file__).resolve()))
        require(os.getppid() == pid, 'RESTART_PARENT_PID')

    check()
    # The signal is handled before any owned topology resource is created.
    signal.signal(signal.SIGINT, interrupt)
    signal.signal(signal.SIGTERM, interrupt)
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(1, signal.SIGTERM, 0, 0, 0) != 0:  # PR_SET_PDEATHSIG
        raise OSError(ctypes.get_errno(), 'PR_SET_PDEATHSIG failed')
    check()


def isolation_facts(module, host=None):
    """Real preflight plus this process's own kernel owner proof; nothing here is a caller bool."""
    checks, problems = module.preflight()
    require(not problems, 'OWNED_NAMESPACE_PREFLIGHT: ' + '; '.join(problems))
    rows = checks.get('uid_map') or []
    require(len(rows) == 1 and rows[0][0] == 0 and rows[0][2] == 1, 'OWNED_NAMESPACE_PREFLIGHT')
    require(checks.get('euid') == 0, 'OWNED_NAMESPACE_PREFLIGHT')
    require(sorted(checks.get('interfaces') or []) == ['lo'], 'OWNED_NAMESPACE_PREFLIGHT')
    require(not checks.get('default_routes'), 'OWNED_NAMESPACE_PREFLIGHT')
    self_fd = os.open('/proc/self/ns/net', os.O_RDONLY)
    try:
        require(os.fstat(self_fd).st_ino == module.netns_inode('self'), 'NAMESPACE_SELF_INODE')
        require(owner_inode(self_fd) == userns_inode(), 'NAMESPACE_FOREIGN_OWNER')
    finally:
        os.close(self_fd)
    if host is not None:
        namespaces_fresh([os.readlink(f'/proc/self/ns/{kind}') for kind in ('user', 'net', 'mnt')],
                         [link for _, link in host])
    return checks


def hold(module, fixture, parent, role):
    """Start one anonymous namespace child and keep its netns descriptor for the whole case."""
    holder = module.start_netns(fixture, parent, HOLDER_LIFETIME)
    holder['role'] = role
    holder['start_time'] = start_time(holder['pid'])
    holder['fd'] = os.open(f'/proc/{holder["pid"]}/ns/net', os.O_RDONLY)
    os.set_inheritable(holder['fd'], True)
    owner_decision(module.netns_inode('self'), holder['inode'], owner_inode(holder['fd']),
                   userns_inode())
    require(os.fstat(holder['fd']).st_ino == holder['inode'], 'NAMESPACE_FD_CHANGED')
    return holder


def live(module, holder):
    """A held descriptor plus a stable start time is the only identity that survives PID reuse."""
    require(holder['process'].poll() is None, 'NAMESPACE_HOLDER_EXITED')
    require(start_time(holder['pid']) == holder['start_time'], 'NAMESPACE_PID_REUSED')
    require(module.netns_inode(holder['pid']) == holder['inode'], 'NAMESPACE_INODE_CHANGED')
    require(os.fstat(holder['fd']).st_ino == holder['inode'], 'NAMESPACE_FD_CHANGED')


def ns_run(module, holder, argv, timeout=10):
    live(module, holder)
    command = ['nsenter', f'--net=/proc/self/fd/{holder["fd"]}'] + list(argv)
    try:
        result = subprocess.run(command, capture_output=True, text=True, timeout=timeout,
                                pass_fds=(holder['fd'],), check=False)
    except (OSError, subprocess.SubprocessError):
        result = None
    require(result is not None and result.returncode == 0,
            'OWNED_COMMAND_FAILED: ' + repr(argv) + ': '
            + ('' if result is None else result.stderr[-512:]))
    return result.stdout


def daemon_stdio(handle):
    """The stock gateway writes into this run's own log file, never an unread pipe."""
    require(handle is not None and handle is not subprocess.PIPE, 'DAEMON_STDIO_PIPE')
    return {'stdout': handle, 'stderr': subprocess.STDOUT}


def new_log_file(path):
    """One exclusive log file, 0600 on its descriptor before any child inherits it."""
    handle = new_file(path)
    os.fchmod(handle.fileno(), 0o600)
    return handle


def spawn_logged(module, fixture, holder, argv, log_path):
    live(module, holder)
    with new_log_file(log_path) as log:
        streams = daemon_stdio(log)
        return fixture.spawn(['nsenter', f'--net=/proc/self/fd/{holder["fd"]}'] + list(argv),
                             pass_fds=(holder['fd'],), stdin=subprocess.DEVNULL,
                             stdout=streams['stdout'], stderr=streams['stderr'])


def gateway_status(udp_table, alive, port=GATEWAY_PORT):
    """Pure readiness: the stock daemon is live and one bound UDP socket listens on its port.

    Only the namespace's own UDP table and the child's liveness are read; the daemon log is never
    parsed, so noisy log text can neither fake readiness nor stretch the wait.
    """
    require(alive, 'GATEWAY_DAEMON_EXITED')
    require(isinstance(udp_table, str), 'GATEWAY_UDP_TABLE')
    listeners = 0
    for row in udp_table.splitlines()[1:]:
        fields = row.split()
        if len(fields) < 4 or ':' not in fields[1]:
            continue
        _, port_hex = fields[1].rsplit(':', 1)
        if not port_hex.isascii() or not port_hex.isalnum():
            continue
        try:
            actual = int(port_hex, 16)
        except ValueError:
            continue
        # State 07 is a bound UDP socket: the readiness signal, not a reply or a nonce.
        if actual == port and fields[3] == '07':
            listeners += 1
    require(listeners >= 1, 'GATEWAY_NOT_READY')
    return {'ready': True, 'listeners': listeners}


def wait_gateway(module, holder, daemon, budget=GATEWAY_READY_SECONDS):
    """Bounded, read-only readiness inside the case budget; never a new wait window."""
    require(budget <= GATEWAY_READY_SECONDS, 'GATEWAY_READY_BUDGET')
    deadline = time.monotonic() + budget
    while True:
        alive = daemon.poll() is None
        table = ns_run(module, holder, ['cat', '/proc/net/udp']) if alive else ''
        try:
            return gateway_status(table, alive)
        except RuntimeError as error:
            if not alive or time.monotonic() >= deadline:
                raise RuntimeError(str(error))
        time.sleep(0.1)


def default_route_entries(module, holder, family=4):
    argv = ['ip', '-j', f'-{family}', 'route', 'show', 'default']
    return json.loads(ns_run(module, holder, argv) or '[]')


def is_unicast(address):
    """`ipaddress` has no `is_unicast`: a unicast host is neither unspecified nor multicast."""
    return not address.is_unspecified and not address.is_multicast


def default_route_ok(entries):
    """Exactly one IPv4 default via the owned gateway on the owned link; metadata is allowed."""
    require(isinstance(entries, list), 'DEFAULT_ROUTE_JSON')
    require(len(entries) == 1, 'DEFAULT_ROUTE_COUNT')
    entry = entries[0]
    require(isinstance(entry, dict), 'DEFAULT_ROUTE_SHAPE')
    require(entry.get('dst') == 'default', 'DEFAULT_ROUTE_DST')
    require(entry.get('gateway') == GATEWAY, 'DEFAULT_ROUTE_GATEWAY')
    require(entry.get('dev') == 'veth-a', 'DEFAULT_ROUTE_DEV')
    address = ipaddress.ip_address(entry['gateway'])
    require(address.version == 4 and is_unicast(address) and not address.is_loopback,
            'DEFAULT_ROUTE_GATEWAY')
    # `protocol`/`metric`/`pref` and similar kernel metadata stay irrelevant to this decision.
    return {'defaults': 1, 'protocol': entry.get('protocol'), 'metric': entry.get('metric')}


def no_default_route(entries):
    require(isinstance(entries, list), 'DEFAULT_ROUTE_JSON')
    require(not entries, 'OWNED_FOREIGN_DEFAULT_ROUTE')
    return {'defaults': 0}


def links(case):
    """Fixed veth pairs of one case: (role, ifname, cidr) on both ends.

    The first end of a pair is `-a` and the second one `-b`, because `ip link add ... peer name`
    creates the peer in the same namespace first: two identical names collide there. Every name is
    also unique inside its case. The client LAN end keeps `veth-a`, the literal name the Rust owner
    proof reads back from `/proc/net/route`.
    """
    pairs = [(('client', 'veth-a', CLIENT + '/29'), ('router1', 'veth-b', GATEWAY + '/29'))]
    if case in ('double-nat', 'refused-mapping', 'dht-wan-mismatch', JOIN_CASE, SINGLE_CASE,
                UDP_BLOCK_CASE):
        pairs.append((('router1', 'veth-wan-a', WAN1 + '/30'),
                      ('carrier', 'veth-wan-b', CARRIER_IN + '/30')))
    if case in ('double-nat', 'refused-mapping', JOIN_CASE, SINGLE_CASE, UDP_BLOCK_CASE):
        pairs.append((('carrier', 'veth-out-a', OUTER + '/24'),
                      ('witness', 'veth-out-b', WITNESS + '/24')))
    elif case == 'dht-wan-mismatch':
        pairs.append((('client', 'veth-dht-a', SECOND + '/29'),
                      ('carrier', 'veth-dht-b', SECOND_GW + '/29')))
        pairs.append((('carrier', 'veth-wan2-a', WAN2 + '/24'),
                      ('witness', 'veth-wan2-b', DHT_WITNESS + '/24')))
    else:
        pairs.append((('client', 'veth-v6-a', ULA_A + '/64'),
                      ('witness', 'veth-v6-b', ULA_B + '/64')))
    return pairs


def extern_iface(case):
    """The IPv6 case has no carrier, so the stock gateway gets a private dummy WAN only."""
    return 'gw_wan0' if case == 'ipv6-active' else 'veth-wan-a'


def provisions(case):
    if case != 'ipv6-active':
        return []
    return [('router1', ['ip', 'link', 'add', 'gw_wan0', 'type', 'dummy']),
            ('router1', ['ip', 'addr', 'add', WAN1 + '/24', 'dev', 'gw_wan0']),
            ('router1', ['ip', 'link', 'set', 'gw_wan0', 'up'])]


def routes(case):
    """Every route this runner adds, as (role, argv). Exactly one IPv4 default exists in total."""
    plan = [('client', ['ip', 'route', 'add', 'default', 'via', GATEWAY, 'dev', 'veth-a'])]
    if case in ('double-nat', 'refused-mapping', JOIN_CASE, SINGLE_CASE, UDP_BLOCK_CASE):
        # The pre-mapping Relay reaches the outside witness only through the carrier hop.
        plan.append(('router1', ['ip', 'route', 'add', '172.31.254.0/24', 'via', CARRIER_IN,
                                 'dev', 'veth-wan-a']))
        # And the witness must route the mapped inner tuple into the carrier, which is where it is
        # either dropped (`double-nat`) or carried on to router1's own DNAT (`single-nat-witness`).
        plan.append(('witness', ['ip', 'route', 'add', WAN1 + '/32', 'via', OUTER,
                                 'dev', 'veth-out-b']))
    if case == 'dht-wan-mismatch':
        # Only the DHT destination leaves through the second egress; Mesh keeps the one default.
        plan.append(('client', ['ip', 'route', 'add', DHT_WITNESS + '/32', 'via', SECOND_GW,
                                'dev', 'veth-dht-a', 'src', CLIENT]))
        # The carrier must send the conntrack-DNATed reply back into the client namespace: the
        # client LAN is not a segment it is attached to, so without this route every DHT answer is
        # dropped after DNAT and the testnet can never vote on the requester address.
        plan.append(('carrier', ['ip', 'route', 'add',
                                 str(ipaddress.ip_interface(CLIENT + '/29').network),
                                 'via', SECOND, 'dev', 'veth-dht-b']))
    return plan


def address_add(cidr, ifname):
    """One address of an owned link; a ULA is added with `nodad`.

    This segment only exists inside this run's own namespaces, so duplicate address detection has
    nothing to detect and would only leave the address `tentative` while a Node binds it.
    """
    argv = ['ip', 'addr', 'add', cidr, 'dev', ifname]
    return argv + (['nodad'] if ipaddress.ip_interface(cidr).version == 6 else [])


def address_tentative(entries, address):
    """`tentative` of one address from `ip -j addr show`; absent input is an error, not "ready"."""
    require(isinstance(entries, list), 'ADDRESS_JSON')
    for link in entries:
        for info in (link.get('addr_info') or []) if isinstance(link, dict) else []:
            if info.get('local') == address:
                return 'tentative' in (info.get('flags') or [])
    raise RuntimeError('ADDRESS_NOT_ASSIGNED')


def await_address(module, holder, ifname, address, deadline, poll=0.02):
    """Bounded confirm that this ULA left the DAD window; the case budget is the only bound."""
    while True:
        table = ns_run(module, holder, ['ip', '-j', '-6', 'addr', 'show', 'dev', ifname])
        try:
            if not address_tentative(json.loads(table or '[]'), address):
                return {'tentative': False}
        except RuntimeError:
            if time.monotonic() >= deadline:
                raise
        if time.monotonic() >= deadline:
            raise RuntimeError('ADDRESS_TENTATIVE')
        time.sleep(poll)


def forwarding(case):
    roles = ['router1'] if case == 'ipv6-active' else ['router1', 'carrier']
    return [(role, ['sysctl', '-qw', 'net.ipv4.ip_forward=1']) for role in roles]


def router_rules():
    """router1's own tables: the stock gateway's jump chains plus a real home NAT for the LAN.

    miniupnpd fills the two jump chains itself. The extra rules are this runner's own home NAT:
    the client LAN leaves the WAN SNATed, so the outside witness sees `WAN1` and can answer at
    all, and only established return traffic comes back in. Nothing opens the inbound direction:
    no DNAT and no unconditional WAN-to-LAN accept, so the mapped tuple stays unreachable from
    outside and the carrier's `inbound_drop` counter keeps its meaning as a negative control.
    """
    return '''table inet filter {
 chain forward { type filter hook forward priority 0; policy accept;
  jump miniupnpd
  iifname "veth-b" oifname "veth-wan-a" accept
  iifname "veth-wan-a" oifname "veth-b" ct state established,related accept
 }
 chain miniupnpd {}
 chain prerouting { type nat hook prerouting priority -100; policy accept; jump prerouting_miniupnpd; }
 chain postrouting { type nat hook postrouting priority 100; policy accept;
  jump postrouting_miniupnpd
  oifname "veth-wan-a" ip saddr 10.77.0.0/29 masquerade
 }
 chain prerouting_miniupnpd {}
 chain postrouting_miniupnpd {}
 chain output { type filter hook output priority 0; policy drop;
  meta l4proto udp limit rate 2000/second burst 2048 packets accept
 }
}
'''


def carrier_rules(case):
    """Stateful outbound SNAT only: no inbound forward and no DNAT for the mapped tuple.

    router1 SNATs its own LAN onto `veth-wan-a`, so the forward source set covers the LAN prefix
    and router1's WAN-inner link: the SNATed flow must leave here or the hop would be self-
    contradicting. A new flow *into* the mapped inner tuple never matches either accept, so the
    named drop below still counts and drops it. `single-nat-witness` is the one case where this hop
    rewrites and drops nothing at all (see its branch); the IPv6 case has no carrier.
    """
    if case == 'ipv6-active':
        return None
    if case == SINGLE_CASE:
        # The hop the owning probe measured: every packet is accepted and nothing is rewritten, so
        # the witness dial only ever reaches the client socket through router1's own DNAT.
        return '''table inet carrier {
 chain forward { type filter hook forward priority 0; policy accept;
 }
}
'''
    if case in ('double-nat', 'refused-mapping', JOIN_CASE, UDP_BLOCK_CASE):
        return '''table inet carrier {
 counter inbound_drop {}
 chain forward { type filter hook forward priority 0; policy drop;
  ct state established,related accept
  iifname "veth-wan-b" oifname "veth-out-a" ip saddr { 10.77.0.0/29, 172.31.252.0/30 } accept
  ip daddr ''' + WAN1 + ''' counter name inbound_drop drop
 }
 chain postrouting { type nat hook postrouting priority 100; policy accept;
  oifname "veth-out-a" ip saddr 10.77.0.0/29 counter masquerade
 }
}
'''
    return '''table inet carrier {
 chain forward { type filter hook forward priority 0; policy drop;
  ct state established,related accept
  iifname "veth-dht-b" ip saddr ''' + CLIENT + ''' ip daddr ''' + DHT_WITNESS + ''' accept
 }
 chain postrouting { type nat hook postrouting priority 100; policy accept;
  oifname "veth-wan2-a" ip saddr ''' + CLIENT + ''' counter masquerade
 }
}
'''


def gateway_config(case):
    # `listening_ip` is router1's own LAN end of the client pair, not the client-side name.
    # The stock option table spells the private-WAN switch `ext_allow_private_ipv4` and nothing
    # else (options.c optionids); miniupnpd.c turns exactly that key into ALLOWPRIVATEIPV4MASK, and
    # an unknown key such as `next_*` is a fatal "invalid option in file" under `-f`. No `ext_ip`
    # is needed: the daemon reads the WAN interface address itself, `ext_ip` only overrides it.
    #
    # Written only for the cases that start the daemon (`stock_gateway`). No case may provoke a
    # *refused* MAP here: the permission table is not what amplifies, the refused request is (see
    # `MAX_LOG`), so narrowing `allow` would not help and widening the cap is not the fix either.
    return (f'ext_ifname={extern_iface(case)}\n'
            'listening_ip=veth-b\n'
            'ext_allow_private_ipv4=yes\n'
            'enable_pcp_pmp=yes\nenable_upnp=yes\nsecure_mode=yes\nhttp_port=5351\n'
            'notify_interval=900\nclean_ruleset_interval=0\n'
            'uuid=01020304-0506-0708-090a-0b0c0d0e0f10\n'
            f'allow 1024-65535 {CLIENT}/32 47881-47881\n'
            'deny 0-65535 0.0.0.0/0 0-65535\n')


def stock_gateway(case):
    """Whether this case starts the pinned stock daemon at all.

    The refused-mapping case owns a mapping target that never answers and deliberately does not
    provoke a refused MAP: that request is what expands 1..65535 ports of logging (see `MAX_LOG`),
    so no daemon is started for it and `gateway_config` is never written.
    """
    return case not in STOCK_UNUSED_CASES


def counter_packets(text, name):
    """Named counter packets from `nft -j list counter`; missing input is an error, never zero."""
    document = json.loads(text)
    rows = document.get('nftables')
    require(isinstance(rows, list), 'COUNTER_JSON_SHAPE')
    for row in rows:
        counter = row.get('counter') if isinstance(row, dict) else None
        if isinstance(counter, dict) and counter.get('name') == name:
            packets = counter.get('packets')
            require(type(packets) is int and packets >= 0, 'COUNTER_VALUE')
            return packets
    raise RuntimeError('COUNTER_NOT_FOUND')


def mapping_rule_count(text):
    """Rules the stock daemon installed for granted mappings; a refused request adds none.

    The daemon fills the two jump chains of `router_rules` itself, so a rule there is a mapping it
    really granted. Readiness is still proven elsewhere: neither the log nor a reply is parsed here.
    """
    document = json.loads(text)
    rows = document.get('nftables')
    require(isinstance(rows, list), 'NFT_RULESET_SHAPE')
    return sum(1 for row in rows
               if isinstance(row, dict) and isinstance(row.get('rule'), dict)
               and row['rule'].get('family') == 'inet' and row['rule'].get('table') == 'filter'
               and row['rule'].get('chain') in NFT_MAPPING_CHAINS)


def ipv4_tuple_ok(value, address):
    """One real `ip:port` IPv4 tuple in the expected WAN; a report message is never accepted."""
    require(type(value) is str and ':' in value, 'TUPLE_TEXT')
    host, _, port = value.rpartition(':')
    require(host == address, 'TUPLE_ADDRESS')
    parsed = ipaddress.ip_address(host)
    require(parsed.version == 4 and is_unicast(parsed) and not parsed.is_loopback,
            'TUPLE_FAMILY')
    require(port.isascii() and port.isdecimal() and len(port) <= 5, 'TUPLE_PORT')
    require(1 <= int(port) <= 65535, 'TUPLE_PORT')
    return {'host': host, 'port': int(port)}


def absence_only(evidence):
    """A refused tuple a later lookup does not return is absence of evidence, never a wire proof."""
    require(evidence.get('lookup_contains_refused_tuple') is False, 'CASE_ANNOUNCE_VISIBLE')
    require(evidence.get('lookup_contains_refused_tuple_status') == ABSENCE_ONLY,
            'CASE_LOOKUP_ABSENCE_STATUS')


def worker_attempt_ok(evidence):
    """The worker layer either refused or never attempted; a captured approval without either is
    a gap, and an absent approval is only accepted while it still says why it never attempted."""
    attempt = evidence.get('worker_attempt')
    require(attempt in WORKER_ATTEMPTS, 'CASE_WORKER_ATTEMPT')
    require(attempt != WORKER_ATTEMPT_FAILED, 'CASE_WORKER_ATTEMPT_FAILED')
    if attempt == WORKER_ATTEMPT_APPROVAL_ABSENT:
        reason = evidence.get('worker_attempt_reason')
        require(isinstance(reason, str) and reason, 'CASE_WORKER_ATTEMPT_REASON')
    return attempt


def join_artifacts_absent(evidence):
    """Every artifact class the JOIN could have created is reported and stays zero."""
    artifacts = evidence.get('path_artifacts')
    require(isinstance(artifacts, list), 'CASE_JOIN_ARTIFACTS_SHAPE')
    counts = {}
    for row in artifacts:
        require(isinstance(row, list) and len(row) == 2 and isinstance(row[0], str)
                and type(row[1]) is int, 'CASE_JOIN_ARTIFACTS_SHAPE')
        counts[row[0]] = row[1]
    missing = [name for name in JOIN_ARTIFACTS if name not in counts]
    require(not missing, 'CASE_JOIN_ARTIFACTS_MISSING: ' + ','.join(missing))
    live = [name for name, count in counts.items() if count != 0]
    require(not live, 'CASE_JOIN_CREATED_PEER: ' + ','.join(live))
    return len(counts)


def join_failure_ok(result):
    """The hard-NAT case's expected negative, as its own record really reports it.

    The Rust case is a negative expectation: when the JOIN fails exactly as required it records
    `verdict: true` under `RECORDED`, so that record is this runner's `EXPECTED_FAILURE` and never
    a passing case. A `FAILED` record means the expectation was not met and stays an execution
    anomaly, which is why no other status is accepted here.
    """
    require(result.get('status') == 'RECORDED', 'CASE_JOIN_NOT_RECORDED')
    evidence = result.get('evidence')
    require(isinstance(evidence, dict), 'CASE_JOIN_WITHOUT_EVIDENCE')
    require(evidence.get('verdict') is True, 'CASE_JOIN_VERDICT')
    require(evidence.get('join_targets') == 2, 'CASE_JOIN_NO_ADMITTED_SEED')
    require(evidence.get('discovery_error') in JOIN_NO_RESULT_CODES, 'CASE_JOIN_NO_RESULT_CODE')
    require(evidence.get('mapping_published') is False, 'CASE_JOIN_MAPPING_PUBLISHED')
    join_artifacts_absent(evidence)
    return EXPECTED_FAILURE


def refused_mapping_ok(evidence):
    """A gateway refusal changes nothing about the data path it never carried.

    The refusal is proven by the slot the enable really created and by the observation that never
    arrived. The Node exposes no refusal code today, so that absence is a recorded status; the data
    plane it must not touch is proven by the same tuple, the same epochs and an advanced Counter.
    """
    require(evidence.get('mapping_absent') is True, 'CASE_MAPPING_PRESENT_AFTER_REFUSAL')
    require(evidence.get('mapping_slot_present') is True, 'CASE_MAPPING_NEVER_REQUESTED')
    failure = evidence.get('mapping_failure_evidence')
    require(isinstance(failure, dict), 'CASE_MAPPING_FAILURE_SHAPE')
    require(failure.get('status') in MAPPING_FAILURE_STATUSES, 'CASE_MAPPING_FAILURE_STATUS')
    if failure.get('status') == MAPPING_FAILURE_EXPOSED:
        # A real refusal marker is only accepted together with the drop reasons it came from.
        require(isinstance(failure.get('drop_reasons'), dict) and failure['drop_reasons'],
                'CASE_MAPPING_FAILURE_WITHOUT_DROPS')
    require(evidence.get('mapping_lease') is None, 'CASE_MAPPING_LEASE_AFTER_REFUSAL')
    require(evidence.get('data_before_refusal') is True, 'CASE_DATA_BEFORE_REFUSAL')
    require(evidence.get('data_after_refusal') is True, 'CASE_DATA_AFTER_REFUSAL')
    require(evidence.get('transport_unchanged') is True, 'CASE_TRANSPORT_CHANGED')
    require(evidence.get('session_epoch_unchanged') is True, 'CASE_SESSION_EPOCH_CHANGED')
    require(evidence.get('hop_epoch_unchanged') is True, 'CASE_HOP_EPOCH_CHANGED')
    require(evidence.get('counter_advanced') is True, 'CASE_COUNTER_RESET')
    return failure['status']


def single_nat_witness_ok(evidence):
    """The stock answer alone is `Unknown`; only the arrived inbound path is `Verified`.

    The case exists to keep those two facts apart, so a record that claims `VERIFIED` without the
    hop, the session and the DATA it carried is not this case's evidence.
    """
    ipv4_tuple_ok(evidence.get('mapping_external'), WAN1)
    require(evidence.get('mapping_reachability_before_inbound') == 'UNKNOWN',
            'CASE_MAPPING_ANSWER_IS_NOT_REACHABLE')
    require(evidence.get('mapping_reachability_after_inbound') == 'VERIFIED',
            'CASE_INBOUND_PATH_NOT_VERIFIED')
    require(evidence.get('mapping_generation_unchanged') is True, 'CASE_MAPPING_GENERATION')
    require(evidence.get('witness_hop_epoch') is True, 'CASE_WITNESS_HOP')
    require(evidence.get('client_session_epoch') is True, 'CASE_INBOUND_SESSION')
    require(evidence.get('inbound_data_delivered') is True, 'CASE_INBOUND_DATA')
    return evidence['mapping_reachability_after_inbound']


# The only surfaces a real UDP drop may leave behind: the codes the product already returns when
# UDP is unavailable, one (field, code) pair each.
UDP_BLOCK_CODES = (('mapping', 'PORT_MAPPING_TCP_ONLY_UNSUPPORTED'),
                   ('discovery', 'DISCOVERY_UNSUPPORTED'), ('stun', 'UDP_BLOCKED'))


def udp_block_ok(evidence):
    """Under a real UDP drop only the existing codes may surface, and only TCP may carry DATA.

    The product has one input for an unavailable UDP transport (`require_tcp`), so the case proves
    the block is real and then that the three surfaces answer with those codes. A delivered packet
    carried over the existing TCP entry with zero UDP frames sent is the second half of the fact.
    """
    for field, code in UDP_BLOCK_CODES:
        require(evidence.get(field) == code, 'CASE_UDP_BLOCK_CODE: ' + field)
    require(evidence.get('tcp_data_delivered') is True, 'CASE_UDP_BLOCK_TCP_DATA')
    require(evidence.get('udp_frames_sent') == 0, 'CASE_UDP_BLOCK_SENT_UDP')
    return len(UDP_BLOCK_CODES)


def unproven_cause_cases(entries):
    """Count of the DHT third state in one summary; it is never part of `recorded_cases`."""
    results = [entry.get('result') for entry in entries]
    return sum(isinstance(result, dict) and result.get('status') == REFUSAL_CAUSE_UNPROVEN
               for result in results)


def announce_attempt_failed_cases(entries):
    """Count of the worker's failed third state in one summary; it is never a pass either."""
    results = [entry.get('result') for entry in entries]
    return sum(isinstance(result, dict) and isinstance(result.get('evidence'), dict)
               and result['evidence'].get('worker_attempt') == WORKER_ATTEMPT_FAILED
               for result in results)


def expected_failure_cases(entries):
    """Count of the deliberate negative case; it is neither a pass nor an execution failure."""
    return sum(entry.get('status') == EXPECTED_FAILURE for entry in entries)


def refused_mapping_cases(entries):
    """Count of the refused-mapping case in one summary.

    It is a real pass, so it is also inside `recorded_cases`; this line only names it separately.
    """
    return sum(entry.get('case') == REFUSED_CASE and entry.get('status') == 'RECORDED'
               for entry in entries)


def restart_evidence_ok(case, evidence):
    """Check the real signal and restart facts; a gateway may reuse its old tuple."""
    expected = signal.SIGKILL if case == 'sigkill-restart' else signal.SIGTERM
    require(evidence.get('requested_signal') == expected
            and evidence.get('child_exit_signal') == expected
            and evidence.get('child_exit_signaled') is True
            and evidence.get('child_pid_reaped_esrch') is True, 'RESTART_SIGNAL_NOT_PROVEN')
    require(evidence.get('child_local') == f'{CLIENT}:47881'
            and evidence.get('child_generation') == '1'
            and evidence.get('dead_owner_slot_readable_after_restart') is False
            and evidence.get('release_requested_before_kill') is False,
            'RESTART_CHILD_MAPPING_NOT_PROVEN')
    require(evidence.get('restarted_generation') == 1 and evidence.get('restarted_serial') == 1
            and evidence.get('restarted_attempts') == 1 and evidence.get('restarted_success') == 1
            and evidence.get('restarted_renewals') == 0, 'RESTART_NEW_MAPPING_NOT_PROVEN')
    if case == 'sigterm-restart':
        held = evidence.get('child_socket_inodes_while_held')
        after = evidence.get('child_socket_inodes_after_exit')
        require(evidence.get('socket_table_status') == 'MEASURED'
                and isinstance(held, list) and held and isinstance(after, list)
                and not set(held).intersection(after)
                and evidence.get('child_sockets_while_held')
                and evidence.get('child_sockets_after_kill') == [], 'RESTART_SOCKET_NOT_PROVEN')


def tcp_recovery_evidence_ok(evidence):
    """Check the fields actually emitted by the Rust case, without inventing phases."""
    for field in ('same_connection_preserved', 'manual_reconnect', 'worker_generation_unchanged',
                  'worker_wan_observed_before_drop', 'mesh_udp_frames_unchanged', 'relay_forwarded',
                  'data_delivered_before', 'data_delivered_after', 'data_delivered_reconnected',
                  'old_path_inactive', 'new_path_active', 'nft_baseline_restored', 'verdict'):
        require(evidence.get(field) is True, 'TCP_RECOVERY_FLAG: ' + field)
    require(evidence.get('tcp_kind') == 'TCP6', 'TCP_RECOVERY_KIND')
    counters = [evidence.get(field) for field in
                ('data_counter_before', 'data_counter_after', 'data_counter_reconnected')]
    require(all(type(value) is int and 0 <= value <= 2**64 - 1 for value in counters),
            'TCP_RECOVERY_COUNTER_TYPE')
    unchanged = evidence.get('reconnected_session_epoch_unchanged')
    require(type(unchanged) is bool and counters[0] < counters[1]
            and (not unchanged or counters[1] < counters[2]), 'TCP_RECOVERY_COUNTER_ORDER')
    first, failed = evidence.get('first_batch'), evidence.get('failed_batch')
    require(type(first) is int and type(failed) is int and 0 < first < failed,
            'TCP_RECOVERY_BATCH')
    require(evidence.get('lookup_error') in JOIN_NO_RESULT_CODES, 'TCP_RECOVERY_LOOKUP')
    require(evidence.get('lookup_error_cause') == 'not_proven_by_empty_or_failed_result',
            'TCP_RECOVERY_CAUSE')
    require(evidence.get('physical_udp_drop') in ('sendto refused EPERM', 'sendto refused EACCES',
                                                  'sent, not received within 2s'),
            'TCP_RECOVERY_DROP')
    require(evidence.get('mesh_udp_counter_scope') == 'Mesh frames only; excludes DHT UDP'
            and evidence.get('tcp_entry') == 'real loopback stream::lab_pair; not native or CLI',
            'TCP_RECOVERY_SCOPE')
    require(type(evidence.get('relay_e2e_session_count')) is int
            and evidence['relay_e2e_session_count'] == 0
            and evidence.get('teardown_errors') == [] and 'verdict_error' in evidence
            and evidence['verdict_error'] is None,
            'TCP_RECOVERY_CLEANUP')
    for field in ('tcp_local', 'tcp_peer', 'relay_tcp_local', 'relay_tcp_peer'):
        value = evidence.get(field)
        require(isinstance(value, str) and value.startswith('[') and ']:' in value,
                'TCP_RECOVERY_TUPLE')
        host, _, port = value[1:].partition(']:')
        try:
            address = ipaddress.ip_address(host)
        except ValueError as error:
            raise RuntimeError('TCP_RECOVERY_TUPLE') from error
        require(address.version == 6 and address.is_loopback and port.isascii()
                and port.isdecimal() and 0 < int(port) <= 65535, 'TCP_RECOVERY_TUPLE')


def lifecycle_evidence_ok(evidence):
    """Validate the recorded ten-cycle resources without inventing missing measurements."""
    require(evidence.get('verdict') is True and 'primary_error' in evidence
            and evidence['primary_error'] is None and 'verdict_error' in evidence
            and evidence['verdict_error'] is None and evidence.get('cleanup_errors') == [],
            'LIFECYCLE_VERDICT')
    require(evidence.get('queue_depth') == 'NOT_MEASURED'
            and evidence.get('active_tasks') == 'NOT_MEASURED'
            and evidence.get('gateway_release') == 'bounded_attempt_remote_lease_not_measured',
            'LIFECYCLE_SCOPE')
    count = evidence.get('completed_cycles')
    rows = evidence.get('cycles')
    require(type(count) is int and count == 10 and isinstance(rows, list) and len(rows) == 10,
            'LIFECYCLE_CYCLE_COUNT')
    baseline = evidence.get('baseline')
    initial = evidence.get('initial_resources')
    warmup = evidence.get('warmup')
    maxima = evidence.get('max')
    final = evidence.get('final_resources')
    require(isinstance(baseline, dict) and isinstance(initial, dict)
            and isinstance(warmup, dict) and isinstance(maxima, dict) and isinstance(final, dict),
            'LIFECYCLE_RESOURCE_SHAPE')
    for name in ('fds', 'threads', 'sockets'):
        require(type(baseline.get(name)) is int and baseline[name] >= 0
                and type(maxima.get(name)) is int and maxima[name] >= baseline[name],
                'LIFECYCLE_RESOURCE_TYPE')
    inodes = baseline.get('socket_inodes')
    require(isinstance(inodes, list) and all(type(inode) is int and inode > 0 for inode in inodes)
            and len(set(inodes)) == len(inodes) == baseline['sockets'], 'LIFECYCLE_BASELINE_INODES')

    def thread_details(sample, count_key='threads', detail_key='thread_details'):
        count = sample.get(count_key)
        details = sample.get(detail_key)
        require(type(count) is int and count >= 0 and isinstance(details, list)
                and len(details) == count, 'LIFECYCLE_THREAD_DETAILS')
        tids = []
        for item in details:
            require(isinstance(item, list) and len(item) == 2 and type(item[0]) is int
                    and item[0] > 0 and isinstance(item[1], str), 'LIFECYCLE_THREAD_DETAILS')
            tids.append(item[0])
        require(len(tids) == len(set(tids)), 'LIFECYCLE_THREAD_DETAILS')

    pre_runtime = evidence.get('pre_runtime_resources')
    post_runtime = evidence.get('post_runtime_resources')
    require(isinstance(pre_runtime, dict) and isinstance(post_runtime, dict),
            'LIFECYCLE_RUNTIME_RESOURCE_SHAPE')
    for sample in (pre_runtime, post_runtime):
        thread_details(sample)
        for name in ('fds', 'threads', 'sockets'):
            require(type(sample.get(name)) is int and sample[name] >= 0,
                    'LIFECYCLE_RUNTIME_RESOURCE_TYPE')
        socket_inodes = sample.get('socket_inodes')
        require(isinstance(socket_inodes, list)
                and all(type(inode) is int and inode > 0 for inode in socket_inodes)
                and len(set(socket_inodes)) == len(socket_inodes) == sample['sockets'],
                'LIFECYCLE_RUNTIME_RESOURCE_INODES')
    require(all(pre_runtime[name] == post_runtime[name]
                for name in ('fds', 'threads', 'thread_details', 'sockets', 'socket_inodes')),
            'LIFECYCLE_RUNTIME_RESOURCE_DIFFERENCE')

    thread_details(baseline)
    thread_details(initial)
    initial_inodes = initial.get('socket_inodes')
    require(type(initial.get('fds')) is int and initial['fds'] == baseline['fds']
            and type(initial.get('sockets')) is int and initial['sockets'] == baseline['sockets']
            and isinstance(initial_inodes, list)
            and all(type(inode) is int and inode > 0 for inode in initial_inodes)
            and initial_inodes == inodes, 'LIFECYCLE_WARMUP_INITIAL_RESOURCES')

    def restored(sample):
        require(isinstance(sample, dict), 'LIFECYCLE_RESOURCE_SHAPE')
        thread_details(sample)
        for name in ('fds', 'threads', 'sockets'):
            require(type(sample.get(name)) is int and sample[name] == baseline[name],
                    'LIFECYCLE_RESOURCE_DIFFERENCE')
        require(sample.get('extra_socket_inodes') == [] and sample.get('missing_socket_inodes') == [],
                'LIFECYCLE_SOCKET_DIFFERENCE')

    restored(final)
    require(warmup.get('phase') == 'WARMUP' and type(warmup.get('cycle')) is int
            and warmup['cycle'] == 0 and warmup.get('completed') is True,
            'LIFECYCLE_WARMUP_INCOMPLETE')
    previous = 0
    for cycle, row in enumerate([warmup, *rows]):
        require(isinstance(row, dict) and type(row.get('cycle')) is int and row['cycle'] == cycle
                and row.get('phase') == ('WARMUP' if cycle == 0 else 'MEASURED')
                and row.get('completed') is True, 'LIFECYCLE_CYCLE_ID')
        generation = row.get('mapping_generation')
        require(type(generation) is int and generation > previous, 'LIFECYCLE_GENERATION')
        previous = generation
        require(row.get('mapping_local') == f'{CLIENT}:47881', 'LIFECYCLE_MAPPING_LOCAL')
        for name, expected_ip in (('mapping_external', None), ('dht_local', CLIENT)):
            value = row.get(name)
            require(isinstance(value, str) and value.count(':') == 1, 'LIFECYCLE_TUPLE')
            host, port = value.rsplit(':', 1)
            try:
                address = ipaddress.IPv4Address(host)
            except ValueError as error:
                raise RuntimeError('LIFECYCLE_TUPLE') from error
            require(port.isascii() and port.isdecimal() and 0 < int(port) <= 65535
                    and (expected_ip is None or host == expected_ip)
                    and (name != 'dht_local' or int(port) != 47881)
                    and not address.is_multicast and not address.is_unspecified, 'LIFECYCLE_TUPLE')
        require(type(row.get('discovery_generation')) is int and row['discovery_generation'] > 0
                and type(row.get('discovery_batch')) is int and row['discovery_batch'] > 0
                and 'discovery_lookup_error' in row
                and row['discovery_lookup_error'] in (None, *JOIN_NO_RESULT_CODES), 'LIFECYCLE_BATCH')
        require(row.get('mapping_first_poll') == row.get('mapping_second_poll') == 'PENDING'
                and row.get('discovery_first_poll') in ('PENDING', 'READY_OK')
                and row.get('mapping_join') == row.get('discovery_join') == 'OK'
                and row.get('dht_socket_rebind') is True, 'LIFECYCLE_CLEANUP')
        restored(row)
        thread_details(row, 'active_threads', 'active_thread_details')
        for name in ('fds', 'threads', 'sockets'):
            active = row.get('active_' + name)
            require(type(active) is int and 0 <= active <= maxima[name], 'LIFECYCLE_ACTIVE_SAMPLE')


def result_record(text, case):
    """Exactly one NETWORK_JSON line, and only for the case this process was started for."""
    values = [json.loads(line.partition('NETWORK_JSON ')[2])
              for line in text.splitlines() if 'NETWORK_JSON ' in line]
    require(len(values) == 1 and values[0].get('case') == case, 'CASE_JSON_COUNT_OR_ID')
    result = values[0]
    require(result.get('status') in CASE_STATUSES, 'CASE_STATUS')
    # The third status belongs to the DHT refusal alone; another case may not claim it.
    require(result.get('status') != REFUSAL_CAUSE_UNPROVEN or case == 'dht-wan-mismatch',
            'CASE_STATUS_CASE')
    require(result.get('public_network_tested') is False, 'CASE_PUBLIC_CLAIM')
    require(result.get('kernel_counters') is None
            and result.get('kernel_counters_status') == 'NOT_OBSERVED', 'CASE_FAKE_KERNEL_COUNT')
    if result['status'] == 'RECORDED':
        require(result.get('error') is None and isinstance(result.get('evidence'), dict),
                'CASE_RECORDED_WITHOUT_EVIDENCE')
        if case == LIFECYCLE_CASE:
            lifecycle_evidence_ok(result['evidence'])
        elif case == TCP_RECOVERY_CASE:
            tcp_recovery_evidence_ok(result['evidence'])
        elif case in RESTART_CASES:
            restart_evidence_ok(case, result['evidence'])
        elif case == 'dht-wan-mismatch':
            # A recorded mismatch is the only accepted proof; an unknown WAN must never read as one.
            require(result['evidence'].get('verdict') is True
                    and result['evidence'].get('announce_refusal') == 'DHT_WAN_MISMATCH'
                    and result['evidence'].get('refusal_cause') == REFUSAL_PROVEN_CAUSE_MISMATCH,
                    'CASE_DHT_WAN_NOT_PROVEN')
            absence_only(result['evidence'])
            worker_attempt_ok(result['evidence'])
        elif case == 'double-nat':
            ipv4_tuple_ok(result['evidence'].get('mapping_external'), WAN1)
            require(result['evidence'].get('mapping_reachability') == 'UNKNOWN',
                    'CASE_MAPPING_REACHABILITY')
        elif case == SINGLE_CASE:
            single_nat_witness_ok(result['evidence'])
        elif case == UDP_BLOCK_CASE:
            udp_block_ok(result['evidence'])
        elif case == REFUSED_CASE:
            refused_mapping_ok(result['evidence'])
        elif case == 'ipv6-active':
            evidence = result['evidence']
            require(evidence.get('transport_kind') == 'UDP6', 'CASE_IPV6_TRANSPORT')
            # The mapping targets the real IPv4 socket while DATA rides the IPv6 one.
            require(evidence.get('mapping_socket') == 0, 'CASE_MAPPING_SOCKET')
            require(evidence.get('ipv6_transport_socket') == 1, 'CASE_TRANSPORT_SOCKET')
            require(evidence.get('socket_index') == evidence.get('ipv6_transport_socket'),
                    'CASE_SOCKET_FIELDS')
        elif case == JOIN_CASE:
            # A negative case: its record is only accepted when it proves the failure it exists for.
            join_failure_ok(result)
    elif result['status'] == REFUSAL_CAUSE_UNPROVEN:
        # A real refusal with an unproven cause: full evidence, never a pass, never a mismatch.
        evidence = result.get('evidence')
        require(isinstance(evidence, dict) and isinstance(result.get('error'), str),
                'CASE_UNPROVEN_CAUSE_SHAPE')
        require(evidence.get('verdict') is False
                and evidence.get('refusal_cause') == REFUSAL_PROVEN_CAUSE_UNPROVEN
                and evidence.get('announce_refusal') in ('DHT_WAN_UNKNOWN', None),
                'CASE_UNPROVEN_CAUSE_NOT_PROVEN')
        absence_only(evidence)
        worker_attempt_ok(evidence)
    else:
        require(isinstance(result.get('error'), str), 'CASE_FAILED_WITHOUT_ERROR')
    if isinstance(result.get('evidence'), dict):
        # The API never exposes the learned address, so a filled-in one would be fabricated.
        require(result['evidence'].get('observed_wan_ip') is None, 'CASE_FABRICATED_WAN_IP')
    return result


def unobserved_record(case, error):
    return {'case': case, 'status': 'NOT_OBSERVED', 'error': error, 'evidence': None,
            'kernel_counters': None, 'kernel_counters_status': 'NOT_OBSERVED',
            'public_network_tested': False}


def missing_case_record(case, restart, marker_exists):
    if not restart:
        return unobserved_record(case, 'CASE_NOT_RUN')
    reason = ('CASE_RECORD_MISSING_AFTER_COORDINATOR_EXIT' if marker_exists
              else 'NOT_OBSERVED_BEFORE_ATTEMPT_MARKER')
    return unobserved_record(case, reason)


def plan_shape(case):
    """Pure shape gate of one case plan: roles, pairs, one default, no v6 default, no bypass link."""
    pairs = links(case)
    planned = routes(case)
    names = {entry[0] for pair in pairs for entry in pair}
    ifaces = [entry[1] for pair in pairs for entry in pair]
    role_pairs = [{pair[0][0], pair[1][0]} for pair in pairs]
    defaults = [argv for _, argv in planned if argv[2:5] == ['add', 'default', 'via']]
    v6_defaults = [argv for _, argv in planned if '-6' in argv and 'default' in argv]
    rules = carrier_rules(case) or ''
    require(len(pairs) <= MAX_VETH_PAIRS, 'VETH_PAIR_BUDGET')
    # Both ends of one pair are created in a single namespace first, so every name must be unique.
    require(len(set(ifaces)) == len(ifaces), 'PLAN_IFACE_NAME_COLLISION')
    require(names == set(ROLES[case]), 'PLAN_ROLE_SET')
    require(len(defaults) == 1 and defaults[0][5] == GATEWAY and defaults[0][7] == 'veth-a',
            'PLAN_DEFAULT_ROUTE')
    require(not v6_defaults, 'PLAN_IPV6_DEFAULT')
    require(not any(token in rules for token in BANNED_RULES), 'PLAN_CARRIER_RULE')
    if case in ('double-nat', 'refused-mapping', JOIN_CASE, SINGLE_CASE, UDP_BLOCK_CASE):
        require(any(argv[2:6] == ['add', '172.31.254.0/24', 'via', CARRIER_IN] for _, argv in planned),
                'PLAN_RELAY_ROUTE')
        require(not any(roles == {'router1', 'witness'} for roles in role_pairs), 'PLAN_BYPASS_LINK')
        require('carrier' in names, 'PLAN_CARRIER_REQUIRED')
        if case == SINGLE_CASE:
            # A pure L3 hop: no drop counter and no SNAT, so nothing but router1's own DNAT can
            # make the mapped tuple reachable from outside.
            require('policy accept' in rules and 'masquerade' not in rules
                    and 'inbound_drop' not in rules, 'PLAN_CARRIER_PURE_FORWARD')
        else:
            require('counter name inbound_drop drop' in rules and 'masquerade' in rules,
                    'PLAN_CARRIER_RULES')
    elif case == 'dht-wan-mismatch':
        require(any(argv[2:6] == ['add', DHT_WITNESS + '/32', 'via', SECOND_GW]
                    for _, argv in planned), 'PLAN_DHT_ROUTE')
        # Without this return route the DNATed replies die on the carrier's own forward hook, so
        # the DHT could never answer and the case could only ever see an unknown WAN.
        require(any(role == 'carrier'
                    and argv[2:6] == ['add', str(ipaddress.ip_interface(CLIENT + '/29').network),
                                      'via', SECOND]
                    for role, argv in planned), 'PLAN_DHT_RETURN_ROUTE')
        require('masquerade' in rules, 'PLAN_CARRIER_RULES')
        require(not any(roles == {'router1', 'witness'} for roles in role_pairs), 'PLAN_BYPASS_LINK')
    else:
        require('carrier' not in names and len(pairs) == 2, 'PLAN_IPV6_TOPOLOGY')
        require([role for role, _ in forwarding('ipv6-active')] == ['router1'],
                'PLAN_IPV6_FORWARDING')
        require(extern_iface(case) == 'gw_wan0', 'PLAN_IPV6_EXTERN')
        require(not any('carrier' in argv or 'veth-wan' in argv for _, argv in planned),
                'PLAN_IPV6_ROUTE_LIST')
    return {'case': case, 'namespaces': len(ROLES[case]), 'veth_pairs': len(pairs),
            'default_routes': len(defaults), 'ipv6_default_routes': 0,
            'extern_iface': extern_iface(case)}


def prepare_run(args):
    directory = Path(os.path.abspath(args.output))
    new_path_gate(path_kind(directory))
    require(directory.parent == directory.parent.resolve(strict=True), 'OUTPUT_PARENT_SYMLINK')
    require(args.test_binary is not None and args.test_sha256, 'PINNED_BINARY_REQUIRED')
    stock_gate(args.stock)
    source = Path(args.test_binary)
    require(path_kind(source) == 'file', 'BINARY_NOT_REGULAR_FILE')
    pin_gate(digest(source), args.test_sha256)
    directory.mkdir(mode=0o700, parents=False, exist_ok=False)
    for origin, name, expected in ((source, 'mesh-lab-tests', args.test_sha256),
                                   (STOCK_PATH, 'miniupnpd', STOCK_SHA)):
        target = directory / name
        with Path(origin).open('rb') as original, new_file(target, binary=True) as copied:
            shutil.copyfileobj(original, copied)
        target.chmod(0o500)
        pin_gate(digest(target), expected)
    return directory


def fixture_module():
    spec = importlib.util.spec_from_file_location('network_owned_fixture',
                                                  ROOT / 'mesh-lab/harness/mesh-fixture.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def checked(argv, timeout=10):
    result = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, check=False)
    require(result.returncode == 0, 'COMMAND_FAILED: ' + repr(argv) + ': ' + result.stderr[-512:])
    return result.stdout


def topology():
    return {'interfaces': checked(['ip', '-o', 'link', 'show']),
            'v4_default': checked(['ip', 'route', 'show', 'default']),
            'v6_default': checked(['ip', '-6', 'route', 'show', 'default'])}


def topology_unchanged(before, after):
    def configuration(snapshot):
        # RA route lifetimes count down without changing the route's configuration.
        return {**snapshot, 'v6_default': re.sub(r'\bexpires [0-9]+sec\b',
                                                'expires <countdown>sec', snapshot['v6_default'])}
    return configuration(before) == configuration(after)


def remaining(started, budget=CASE_TIMEOUT):
    """The rest of this case's own budget, so readiness never opens a second window."""
    return max(1.0, budget - (time.monotonic() - started))


def case_budget(case):
    """Wall budget of one case; the three original cases keep their unchanged slice."""
    return {JOIN_CASE: JOIN_CASE_TIMEOUT, REFUSED_CASE: REFUSED_CASE_TIMEOUT,
            UDP_BLOCK_CASE: UDP_BLOCK_CASE_TIMEOUT}.get(case, CASE_TIMEOUT)


def stop(process):
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=2)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=2)


def interrupt(*_):
    raise KeyboardInterrupt


def build(module, fixture, holders, case, run, deadline, label=None):
    """Wire one case inside its own owned namespaces and prove the result before any Meshing."""
    def command(role, argv):
        return ns_run(module, holders[role], argv)

    for role in ROLES[case]:
        command(role, ['ip', 'link', 'set', 'lo', 'up'])
    for (role_a, if_a, cidr_a), (role_b, if_b, cidr_b) in links(case):
        # The destination is a held descriptor of this process, never the peer's PID.
        destination = namespace_target(holders[role_b]['fd'])
        command(role_a, ['ip', 'link', 'add', if_a, 'type', 'veth', 'peer', 'name', if_b])
        command(role_a, ['ip', 'link', 'set', if_b, 'netns', destination])
        ends = ((role_a, if_a, cidr_a), (role_b, if_b, cidr_b))
        for role, ifname, cidr in ends:
            command(role, address_add(cidr, ifname))
        command(role_a, ['ip', 'link', 'set', if_a, 'up'])
        command(role_b, ['ip', 'link', 'set', if_b, 'up'])
        # The link is up now, which is when the kernel would have started DAD: confirm the address
        # is really usable instead of assuming `nodad` did what it was asked.
        for role, ifname, cidr in ends:
            interface = ipaddress.ip_interface(cidr)
            if interface.version == 6:
                await_address(module, holders[role], ifname, str(interface.ip), deadline)
    for role, argv in provisions(case):
        command(role, argv)
    for role, argv in forwarding(case):
        command(role, argv)
    for role, argv in routes(case):
        command(role, argv)

    label = case if label is None else label
    rules = run / (label + '-router.nft')
    write_text_new(rules, router_rules())
    command('router1', ['nft', '-f', str(rules)])
    carrier = carrier_rules(case)
    if carrier is not None:
        carrier_file = run / (label + '-carrier.nft')
        write_text_new(carrier_file, carrier)
        command('carrier', ['nft', '-f', str(carrier_file)])
    if not stock_gateway(case):
        # No stock daemon: nothing here may reach its per-port logging path (see `MAX_LOG`). The
        # topology above is still real, forwarded and measured.
        return None
    config = run / (label + '-gateway.conf')
    write_text_new(config, gateway_config(case))
    # Kept for every case that starts it: `-d` is what keeps the daemon in the foreground, which is
    # how its liveness is read (`poll()`).
    return spawn_logged(module, fixture, holders['router1'],
                        [str(run / 'miniupnpd'), '-d', '-f', str(config)],
                        run / (label + '-gateway.log'))


def view(module, holder):
    """Links plus the machine-readable default routes of one owned namespace."""
    return {
        'links': module.parse_link_names(ns_run(module, holder, ['ip', '-o', 'link', 'show'])),
        'v4_defaults': default_route_entries(module, holder),
        'v6_defaults': default_route_entries(module, holder, family=6),
    }


def check_initial_namespaces(module, holders):
    """Before wiring: every owned namespace is loopback-only and carries no default route."""
    for role, holder in holders.items():
        view_ = view(module, holder)
        require(view_['links'] == ['lo'], 'OWNED_INITIAL_LINKS: ' + role)
        no_default_route(view_['v4_defaults'])
        no_default_route(view_['v6_defaults'])


def check_namespaces(module, holders, case):
    views = {role: view(module, holder) for role, holder in holders.items()}
    default_route_ok(views['client']['v4_defaults'])
    no_default_route(views['client']['v6_defaults'])
    for role in ROLES[case]:
        require(views[role]['links'], 'OWNED_LINK_MISSING: ' + role)
        if role != 'client':
            no_default_route(views[role]['v4_defaults'])
            no_default_route(views[role]['v6_defaults'])
    return views


def restart_process_receipt(coordinator, holders, daemon, test_parent):
    """Snapshot only the owned coordinator, holders, gateway and test parent."""
    return {'coordinator': coordinator, 'holders': holders,
            'daemon': daemon, 'test_parent': test_parent}


def restart_fault(args, process, module, holder, directory, deadline):
    """Stop only this runner's own test parent after its mapping child reports readiness."""
    prefix = 'NETWORK_RESTART_FAULT_READY '
    child_pid = None
    while time.monotonic() < deadline:
        for line in (directory / 'case.log').read_text().splitlines():
            if line.startswith(prefix):
                child_pid = json.loads(line[len(prefix):])['child_pid']
        if child_pid is not None:
            break
        require(process.poll() is None, 'RESTART_FAULT_PARENT_EXITED_EARLY')
        time.sleep(.05)
    require(type(child_pid) is int and child_pid > 1, 'RESTART_FAULT_NOT_READY')
    status = (Path('/proc') / str(child_pid) / 'status').read_text()
    require(f'PPid:\t{process.pid}' in status.splitlines(), 'RESTART_FAULT_FOREIGN_CHILD')
    child_start = start_time(child_pid)
    def sockets():
        table = ns_run(module, holder, ['cat', '/proc/net/udp'])
        return [line.split()[1] for line in table.splitlines()[1:]
                if len(line.split()) > 1 and line.split()[1].endswith(':BB09')]
    held = sockets()
    require(bool(held), 'RESTART_FAULT_SOCKET_NOT_HELD')
    evidence = {'test_parent_pid': process.pid, 'child_pid': child_pid,
                'child_start': child_start, 'sockets_before': held, 'mode': args.restart_fault}
    record(directory / 'fault-ready.json', evidence)
    if args.restart_fault == 'coordinator':
        # Fixed self-target, never an externally supplied PID; outer finally cleans the process group.
        os.kill(os.getpid(), signal.SIGKILL)
    process.terminate()
    process.wait(timeout=2)
    limit = min(deadline, time.monotonic() + 5)
    while time.monotonic() < limit and Path(f'/proc/{child_pid}').exists():
        time.sleep(.05)
    evidence['child_pid_gone'] = not Path(f'/proc/{child_pid}').exists()
    evidence['sockets_after'] = sockets()
    evidence['parent_returncode'] = process.returncode
    evidence['proven'] = (evidence['child_pid_gone'] and not evidence['sockets_after']
                          and process.returncode == -signal.SIGTERM)
    return evidence


def run_case(args, case, binary):
    run = args.run
    topology_case = SINGLE_CASE if case in RESTART_CASES or case in (TCP_RECOVERY_CASE, LIFECYCLE_CASE) else case
    directory = run / case
    directory.mkdir(mode=0o700, parents=False, exist_ok=False)
    module = args.module
    fixture = module.Fixture()
    holders = {}
    daemon = None
    interrupted = None
    entry = {'case': case, 'status': 'FAILED', 'argv': [], 'result': None,
             'kernel_counters': None, 'kernel_counters_status': 'NOT_MEASURED',
             'namespaces_held_as_fds': True}
    try:
        case_started = time.monotonic()
        budget = case_budget(case)
        parent = module.netns_inode('self')
        for role in ROLES[topology_case]:
            holders[role] = hold(module, fixture, parent, role)
        require(len({holder['inode'] for holder in holders.values()}) == len(holders),
                'NAMESPACE_ALIAS')
        check_initial_namespaces(module, holders)
        daemon = build(module, fixture, holders, topology_case, run, case_started + budget,
                       label=case)
        check_namespaces(module, holders, topology_case)
        entry['gateway_ready'] = False
        # A case may own a mapping target that never answers, and then starts no daemon at all.
        entry['stock_gateway'] = 'USED' if daemon is not None else 'NOT_USED'
        if daemon is None:
            entry['gateway_ready_status'] = 'NOT_USED'
        else:
            gateway = wait_gateway(module, holders['router1'], daemon,
                                   min(GATEWAY_READY_SECONDS, remaining(case_started, budget)))
            entry['gateway_ready'] = gateway['ready']
            entry['gateway_ready_status'] = 'READY'

        input_dir = directory / 'input'
        input_dir.mkdir(mode=0o700)
        environment = ['env', 'BEE_PERF_ALLOW=owned',
                       'BEE_PERF_NETNS=' + str(holders['client']['inode']),
                       'BEE_PERF_USERNS=' + str(userns_inode()),
                       'BEE_PERF_INPUT=' + str(input_dir),
                       'BEE_NETWORK_NS_WITNESS=' + namespace_target(holders['witness']['fd'])]

        environment.extend(restart_environment(case, os.getpid()))
        if args.restart_fault and case == 'sigterm-restart':
            environment.append('BEE_RESTART_FAULT_HOLD=1')

        def test_argv(test):
            return environment + ([str(binary), TEST + test, '--exact', '--ignored', '--nocapture',
                                   '--test-threads=1'])

        entry['argv'] = test_argv(selected_cases(args.process_restart, args.restart_fault,
                                                 args.tcp_recovery, args.lifecycle_cycles,
                                                 args.wan_mismatch)[case])
        owner = spawn_logged(module, fixture, holders['client'], test_argv(OWNER),
                             directory / 'owner.log')
        owner.wait(timeout=remaining(case_started, budget))
        require(owner.returncode == 0, 'OWNER_PROCESS_FAILED')
        query = ['nft', '-j', 'list', 'counter', 'inet', 'carrier', 'inbound_drop']
        before = None
        if case == 'double-nat':
            before = counter_packets(ns_run(module, holders['carrier'], query), 'inbound_drop')
        mapping_rules = None
        if case == REFUSED_CASE:
            # A granted mapping is the only thing that adds a rule to the daemon's own chains.
            mapping_rules = mapping_rule_count(
                ns_run(module, holders['router1'], ['nft', '-j', 'list', 'ruleset']))
        process = spawn_logged(module, fixture, holders['client'], entry['argv'],
                               directory / 'case.log')
        if case in RESTART_CASES or case in (TCP_RECOVERY_CASE, LIFECYCLE_CASE) or args.wan_mismatch:
            entry['attempted'] = True
            record(directory / 'attempted.json', {'attempted': True})
        if case in RESTART_CASES:
            require(daemon is not None, 'RESTART_GATEWAY_MISSING')
            for holder in holders.values():
                live(module, holder)
                require(holder['process'].pid == holder['pid'], 'RESTART_HOLDER_PID_MISMATCH')
            coordinator_pid = os.getpid()
            receipt = restart_process_receipt(
                {'pid': coordinator_pid, 'start': start_time(coordinator_pid),
                 'netns_inode': module.netns_inode('self')},
                {role: {'pid': holder['process'].pid, 'start': holder['start_time'],
                        'netns_inode': holder['inode']} for role, holder in holders.items()},
                {'pid': daemon.pid, 'start': start_time(daemon.pid)},
                {'pid': process.pid, 'start': start_time(process.pid)},
            )
            record(directory / 'owned-processes.json', receipt)
        try:
            if args.restart_fault:
                entry['fault_evidence'] = restart_fault(args, process, module, holders['client'],
                                                         directory, case_started + budget)
                entry['error'] = 'RESTART_FAULT_INJECTED'
            else:
                process.wait(timeout=remaining(case_started, budget))
        except subprocess.TimeoutExpired:
            entry['error'] = 'CASE_TIMEOUT'
            stop(process)
        entry['returncode'] = process.returncode
        if case == LIFECYCLE_CASE:
            # The target DNAT expression schema has not been verified against this stock daemon.
            entry['gateway_target_dnat_status'] = 'NOT_MEASURED'
            entry['gateway_target_dnat_reason'] = 'OWNED_NFT_JSON_SCHEMA_NOT_VERIFIED'
        if mapping_rules is not None:
            installed = mapping_rule_count(
                ns_run(module, holders['router1'], ['nft', '-j', 'list', 'ruleset']))
            entry['mapping_rules'] = {'before': mapping_rules, 'after': installed,
                                      'delta': installed - mapping_rules}
            entry['mapping_rules_status'] = 'MEASURED'
        if before is not None:
            after = counter_packets(ns_run(module, holders['carrier'], query), 'inbound_drop')
            entry['kernel_counters'] = {'inbound_drop_before': before, 'inbound_drop_after': after,
                                        'inbound_drop_delta': after - before}
            entry['kernel_counters_status'] = 'MEASURED'
        text = (directory / 'case.log').read_text()
        try:
            entry['result'] = result_record(text, case)
        except (ValueError, KeyError, TypeError, RuntimeError) as error:
            entry.setdefault('error', repr(error))
            entry['result'] = unobserved_record(case, entry['error'])
        entry['daemon_alive'] = None if daemon is None else daemon.poll() is None
        entry['holders_alive'] = all(holder['process'].poll() is None for holder in holders.values())
        # Without a daemon there is nothing to keep alive: the held namespaces are the whole check.
        healthy = entry['holders_alive'] and (daemon is None or entry['daemon_alive'])
        if expected_outcome(case) == EXPECTED_FAILURE and entry['result']['status'] == 'RECORDED':
            # The case exists to prove that a JOIN fails: that validated record is the expected
            # outcome, so it is counted on its own line and is neither a pass nor a failure.
            entry['status'] = (EXPECTED_FAILURE
                               if healthy and entry.get('returncode') == 0
                               and entry.get('error') is None else 'FAILED')
        else:
            good = entry.get('returncode') == 0 and entry['result']['status'] == 'RECORDED'
            if case == 'double-nat' and entry['kernel_counters'] is not None:
                # Kernel evidence of the dropped witness challenge; a packet capture is still absent.
                good = good and entry['kernel_counters']['inbound_drop_delta'] > 0
            if case == REFUSED_CASE and entry.get('mapping_rules_status') == 'MEASURED':
                # An unanswered request may not have left a DNAT rule (or a lease) behind.
                good = good and entry['mapping_rules']['delta'] == 0
            entry['status'] = 'RECORDED' if good and healthy else 'FAILED'
        if entry['result']['status'] == REFUSAL_CAUSE_UNPROVEN:
            # Not a pass: the case keeps the real refusal it measured and says what stayed unproven.
            entry['refusal_cause'] = REFUSAL_PROVEN_CAUSE_UNPROVEN
            entry.setdefault('error', entry['result']['error'])
    except Exception as error:
        entry['status'] = 'FAILED'
        entry.setdefault('error', repr(error))
        if entry['result'] is None:
            entry['result'] = unobserved_record(case, entry['error'])
    except BaseException as error:
        # The primary interrupt/exit is recorded and re-raised after cleanup, never replaced.
        interrupted = error
        entry['status'] = 'FAILED'
        entry['error'] = repr(error)
        entry['result'] = unobserved_record(case, entry['error'])
    finally:
        saved = block_signals()
        try:
            if daemon is not None:
                stop(daemon)
            try:
                cleanup = module.cleanup(fixture, holders.get('client'))
                entry['cleanup_reaped'] = bool(cleanup.get('reaped'))
            except (OSError, RuntimeError, subprocess.SubprocessError) as error:
                entry['cleanup_error'] = repr(error)
                entry['cleanup_reaped'] = False
            for holder in holders.values():
                stop(holder['process'])
            entry['namespaces_reaped'] = all(holder['process'].poll() is not None
                                             for holder in holders.values())
            if not entry['namespaces_reaped'] or not entry.get('cleanup_reaped', False):
                entry['status'] = 'FAILED'
        finally:
            # A descriptor survives until every child of it is reaped, and is closed after that.
            for holder in holders.values():
                if holder.get('fd') is not None:
                    try:
                        os.close(holder['fd'])
                    except OSError:
                        pass
                    holder['fd'] = None
            restore_signals(saved)
    try:
        record(directory / 'case.json', entry)
    except (OSError, TypeError, ValueError) as error:
        entry['record_error'] = repr(error)
    if interrupted is not None:
        raise interrupted
    return entry


def owned_matrix(args):
    binary = args.run / 'mesh-lab-tests'
    selected = selected_cases(args.process_restart, args.restart_fault, args.tcp_recovery,
                              args.lifecycle_cycles, args.wan_mismatch)
    manifest = {'status': 'FAILED', 'cases': [], 'planned_cases': len(selected),
                'attempted_cases': 0, 'recorded_cases': 0,
                'test_sha256': args.test_sha256, 'stock_sha256': STOCK_SHA,
                'not_measured': ['packet_capture', 'public_reachability', 'carrier_cgnat_behaviour',
                                 'long_run_stability']}
    original = {sig: signal.getsignal(sig) for sig in (signal.SIGINT, signal.SIGTERM)}
    for sig in original:
        signal.signal(sig, interrupt)
    try:
        for case in selected:
            if args.process_restart:
                # SIGTERM is temporarily ignored during cleanup; recheck before another topology.
                require(os.getppid() == args.restart_parent_pid
                        and start_time(args.restart_parent_pid) == args.restart_parent_start,
                        'RESTART_PARENT_CHANGED')
            entry = run_case(args, case, binary)
            manifest['cases'].append(entry)
            if args.process_restart:
                require(os.getppid() == args.restart_parent_pid
                        and start_time(args.restart_parent_pid) == args.restart_parent_start,
                        'RESTART_PARENT_CHANGED')
            # Do not start a second topology after a failed restart cleanup or test.
            if args.process_restart and entry['status'] != 'RECORDED':
                break
        manifest['attempted_cases'] = (sum(entry.get('attempted') is True for entry in manifest['cases'])
                                       if args.process_restart or args.tcp_recovery or args.lifecycle_cycles
                                       or args.wan_mismatch else len(manifest['cases']))
        manifest['recorded_cases'] = sum(entry['status'] == 'RECORDED' for entry in manifest['cases'])
        # The deliberate negative is its own line: it satisfies its case without being a pass.
        manifest['expected_failure_cases'] = expected_failure_cases(manifest['cases'])
        # The refused-mapping case is a real pass and is named on its own line as well.
        manifest['refused_mapping_cases'] = refused_mapping_cases(manifest['cases'])
        # A proven refusal with an unproven cause is counted on its own and never as a pass.
        manifest['refusal_cause_unproven_cases'] = unproven_cause_cases(manifest['cases'])
        # The worker layer's third state is its own line too, never inside the recorded count.
        manifest['announce_attempt_failed_cases'] = announce_attempt_failed_cases(manifest['cases'])
        manifest['status'] = ('RECORDED'
                              if (manifest['recorded_cases']
                                  + manifest['expected_failure_cases']) == len(selected)
                              else 'FAILED')
    except Exception as error:
        manifest['status'] = 'FAILED'
        manifest['error'] = repr(error)
    finally:
        block_signals()
        try:
            restore_signals(original)
        finally:
            try:
                with new_file(args.run / 'matrix.json') as handle:
                    json.dump(manifest, handle, ensure_ascii=True, indent=2)
                    handle.write('\n')
            except (OSError, TypeError, ValueError) as error:
                manifest['record_error'] = repr(error)
    print(json.dumps(manifest, ensure_ascii=True))
    return 0 if manifest['status'] == 'RECORDED' else 1


def coordinator_wait_flags():
    """Require non-reaping Linux observation before starting a coordinator."""
    require(sys.platform == 'linux' and hasattr(os, 'waitid')
            and all(hasattr(os, name) for name in ('P_PID', 'WEXITED', 'WNOHANG', 'WNOWAIT')),
            'WAITID_WNOWAIT_REQUIRED')
    require(signal.getsignal(signal.SIGCHLD) == signal.SIG_DFL, 'SIGCHLD_HANDLER_UNSAFE')
    return os.WEXITED | os.WNOHANG | os.WNOWAIT


def coordinator_waitid_supported():
    flags = coordinator_wait_flags()
    try:
        os.waitid(os.P_PID, os.getpid(), flags)
    except ChildProcessError:
        return
    except OSError as error:
        raise RuntimeError('WAITID_WNOWAIT_REQUIRED') from error
    raise RuntimeError('WAITID_SELF_UNEXPECTED')


def observe_coordinator(child, timeout):
    """Observe exit without reaping the owned group leader."""
    require(child.returncode is None, 'COORDINATOR_ALREADY_REAPED')
    flags = coordinator_wait_flags()
    deadline = time.monotonic() + timeout
    while True:
        result = os.waitid(os.P_PID, child.pid, flags)
        if result is not None:
            if result.si_code == os.CLD_EXITED:
                return result.si_status
            require(result.si_code in (os.CLD_KILLED, os.CLD_DUMPED),
                    'COORDINATOR_WAIT_STATUS')
            return -result.si_status
        if time.monotonic() >= deadline:
            raise subprocess.TimeoutExpired('owned coordinator', timeout)
        time.sleep(min(.05, max(0, deadline - time.monotonic())))


def cleanup_coordinator(child):
    """Keep the leader unreaped through both group signals, then wait exactly once."""
    # Refuse to signal if ownership has already been lost or WNOWAIT is unavailable.
    require(child.returncode is None, 'COORDINATOR_ALREADY_REAPED')
    os.waitid(os.P_PID, child.pid, coordinator_wait_flags())
    error = None
    for sig in (signal.SIGTERM, signal.SIGKILL):
        try:
            os.killpg(child.pid, sig)
        except ProcessLookupError:
            break
        except OSError as caught:
            error = caught
        if sig == signal.SIGTERM:
            time.sleep(.1)
    try:
        child.wait(timeout=3)
    except subprocess.TimeoutExpired as caught:
        raise RuntimeError('OWNED_COORDINATOR_NOT_REAPED') from caught
    if error is not None:
        raise error
    return child.returncode


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--lifecycle-cycles', action='store_true',
                        help='run only the fixed mapping/discovery lifecycle case')
    parser.add_argument('--wan-mismatch', action='store_true',
                        help='run only the fixed DHT WAN mismatch case')
    parser.add_argument('--tcp-recovery', action='store_true',
                        help='run only the fixed TCP/DHT recovery case')
    parser.add_argument('--process-restart', action='store_true',
                        help='run only the fixed SIGKILL and SIGTERM restart cases')
    parser.add_argument('--restart-fault', choices=('parent', 'coordinator'),
                        help='inject a fixed restart cleanup failure; never reports success')
    parser.add_argument('--self-check', action='store_true')
    parser.add_argument('--allow-owned-network-matrix', action='store_true')
    parser.add_argument('--test-binary', type=Path)
    parser.add_argument('--test-sha256')
    parser.add_argument('--stock', type=Path, default=STOCK_PATH)
    parser.add_argument('--output', type=Path)
    parser.add_argument('--owned-matrix', action='store_true', help=argparse.SUPPRESS)
    parser.add_argument('--restart-parent-pid', type=int, help=argparse.SUPPRESS)
    parser.add_argument('--restart-parent-start', help=argparse.SUPPRESS)
    parser.add_argument('--host-userns', help=argparse.SUPPRESS)
    parser.add_argument('--host-netns', help=argparse.SUPPRESS)
    parser.add_argument('--host-mountns', help=argparse.SUPPRESS)
    args = parser.parse_args()
    selected = selected_cases(args.process_restart, args.restart_fault, args.tcp_recovery,
                              args.lifecycle_cycles, args.wan_mismatch)
    if args.self_check:
        return self_check()
    require(args.output is not None, 'OUTPUT_REQUIRED')
    require(args.test_binary is not None and args.test_sha256, 'PINNED_BINARY_REQUIRED')
    if args.owned_matrix:
        if args.process_restart:
            require(args.restart_parent_pid is not None and args.restart_parent_start is not None,
                    'RESTART_PARENT_CONTEXT_REQUIRED')
            install_restart_parent_guard(args.restart_parent_pid, args.restart_parent_start)
        # Inner phase, inside the unshared child: the kernel isolation facts are mandatory here.
        require(args.host_userns and args.host_netns and args.host_mountns,
                'HOST_NAMESPACE_EVIDENCE_REQUIRED')
        host = (('user', args.host_userns), ('net', args.host_netns), ('mnt', args.host_mountns))
        module = fixture_module()
        permission_gate(args.allow_owned_network_matrix, bool(isolation_facts(module, host)))
        args.module = module
        args.run = prepare_run(args)
        # Inherited by holders, the stock gateway and every test process, not a production setting.
        resource.setrlimit(resource.RLIMIT_AS, (768 * 1024 * 1024, 768 * 1024 * 1024))
        resource.setrlimit(resource.RLIMIT_FSIZE, (MAX_LOG, MAX_LOG))
        resource.setrlimit(resource.RLIMIT_CPU, (CASE_TIMEOUT + 15, CASE_TIMEOUT + 15))
        return owned_matrix(args)

    # Outer phase: a normal host process can never prove isolation, only the opt-in and its inputs.
    outer_gate(args.allow_owned_network_matrix, os.geteuid())
    directory = prepare_run(args)
    before = topology()
    original = {sig: signal.getsignal(sig) for sig in (signal.SIGINT, signal.SIGTERM)}
    manifest = {'status': 'FAILED', 'test_sha256': args.test_sha256, 'stock_sha256': STOCK_SHA,
                'host_topology_before': before,
                'planned_cases': len(selected), 'attempted_cases': 0, 'recorded_cases': 0,
                'not_measured': ['packet_capture', 'public_reachability']}
    child = None
    try:
        command = ['unshare', '--user', '--map-root-user', '--mount', '--net', '--',
                   sys.executable, str(Path(__file__).resolve()), '--owned-matrix',
                   '--allow-owned-network-matrix', '--output', str(directory / 'matrix'),
                   '--test-binary', str(directory / 'mesh-lab-tests'),
                   '--test-sha256', args.test_sha256,
                   '--host-userns', os.readlink('/proc/self/ns/user'),
                   '--host-netns', os.readlink('/proc/self/ns/net'),
                   '--host-mountns', os.readlink('/proc/self/ns/mnt')]
        if args.process_restart:
            command.extend(restart_parent_args(os.getpid(), start_time(os.getpid())))
            if args.restart_fault:
                command.extend(['--restart-fault', args.restart_fault])
        if args.lifecycle_cycles:
            command.append('--lifecycle-cycles')
        if args.tcp_recovery:
            command.append('--tcp-recovery')
        if args.wan_mismatch:
            command.append('--wan-mismatch')
        signal.signal(signal.SIGINT, interrupt)
        signal.signal(signal.SIGTERM, interrupt)
        manifest['argv'] = command
        coordinator_waitid_supported()
        child = subprocess.Popen(command, start_new_session=True)
        try:
            observed_returncode = observe_coordinator(
                child, RESTART_TIMEOUT if args.process_restart else
                TCP_RECOVERY_TIMEOUT if args.tcp_recovery or args.lifecycle_cycles
                or args.wan_mismatch else OUTER_TIMEOUT)
        except subprocess.TimeoutExpired:
            manifest['error'] = 'OUTER_TIMEOUT'
            raise
        manifest['observed_returncode'] = observed_returncode
        for case in selected:
            path = directory / 'matrix' / case / 'case.json'
            if path_kind(path) != 'file':
                tracked = (args.process_restart or args.tcp_recovery or args.lifecycle_cycles
                           or args.wan_mismatch)
                marker_exists = (tracked
                                 and path_kind(directory / 'matrix' / case / 'attempted.json') == 'file')
                manifest.setdefault('cases', []).append(missing_case_record(case, tracked, marker_exists))
                if tracked:
                    if marker_exists:
                        manifest['attempted_cases'] += 1
                    manifest['attempted_cases_status'] = 'LOWER_BOUND_MISSING_CASE_RECORD'
                continue
            with path.open() as handle:
                manifest.setdefault('cases', []).append(json.load(handle))
            if not (args.process_restart or args.tcp_recovery or args.lifecycle_cycles or args.wan_mismatch) or manifest['cases'][-1].get('attempted') is True:
                manifest['attempted_cases'] += 1
        manifest['recorded_cases'] = sum(entry.get('status') == 'RECORDED'
                                        for entry in manifest['cases'])
        # The hard-NAT case satisfies its own expectation by failing; it is never a pass either.
        manifest['expected_failure_cases'] = expected_failure_cases(manifest['cases'])
        # The refused-mapping case is a real pass and keeps a line of its own here too.
        manifest['refused_mapping_cases'] = refused_mapping_cases(manifest['cases'])
        # The third DHT state stays outside the recorded count, so the total is still not a pass.
        manifest['refusal_cause_unproven_cases'] = unproven_cause_cases(manifest['cases'])
        manifest['announce_attempt_failed_cases'] = announce_attempt_failed_cases(manifest['cases'])
        manifest['status'] = ('RECORDED'
                              if observed_returncode == 0
                              and (manifest['recorded_cases']
                                   + manifest['expected_failure_cases']) == len(selected)
                              else 'FAILED')
    except Exception as error:
        manifest['status'] = 'FAILED'
        manifest.setdefault('error', repr(error))
    finally:
        block_signals()
        try:
            if child is not None:
                try:
                    manifest['returncode'] = cleanup_coordinator(child)
                except (OSError, RuntimeError, subprocess.SubprocessError) as error:
                    manifest['cleanup_error'] = repr(error)
                    manifest['status'] = 'FAILED'
            if (args.tcp_recovery or args.lifecycle_cycles or args.wan_mismatch) and 'cases' not in manifest:
                case = next(iter(selected))
                case_dir = directory / 'matrix' / case
                marker = path_kind(case_dir / 'attempted.json') == 'file'
                manifest['attempted_cases'] = int(marker)
                case_path = case_dir / 'case.json'
                if path_kind(case_path) == 'file':
                    try:
                        with case_path.open() as handle:
                            entry = json.load(handle)
                        manifest['cases'] = [entry]
                        manifest['attempted_cases'] = int(entry.get('attempted') is True or marker)
                        manifest['recorded_cases'] = int(entry.get('status') == 'RECORDED')
                    except (OSError, ValueError, TypeError, AttributeError):
                        manifest['cases'] = [unobserved_record(case, 'CASE_RECORD_UNREADABLE')]
                        manifest['attempted_cases_status'] = 'LOWER_BOUND_MISSING_CASE_RECORD'
                else:
                    manifest['attempted_cases_status'] = 'LOWER_BOUND_MISSING_CASE_RECORD'
                    manifest['cases'] = [missing_case_record(case, True, marker)]
            try:
                manifest['host_topology_after'] = topology()
                manifest['host_unchanged'] = topology_unchanged(before, manifest['host_topology_after'])
            except (OSError, RuntimeError, subprocess.SubprocessError) as error:
                manifest['host_unchanged'] = False
                manifest['host_guard_error'] = repr(error)
            if not manifest['host_unchanged']:
                manifest['status'] = 'FAILED'
            try:
                record(directory / 'manifest.json', manifest)
            except (OSError, TypeError, ValueError) as error:
                manifest['record_error'] = repr(error)
        finally:
            restore_signals(original)
    print(json.dumps(manifest, ensure_ascii=True))
    return 0 if manifest['status'] == 'RECORDED' else 1


def self_check():
    topology_before = {'interfaces': 'lo eno1', 'v4_default': 'default via 192.0.2.1 dev eno1',
                       'v6_default': 'default via fe80::1 dev eno1 metric 1024 expires 1745sec hoplimit 64\n'}
    topology_after = {**topology_before,
                      'v6_default': topology_before['v6_default'].replace('1745sec', '1737sec')}
    assert topology_unchanged(topology_before, topology_after)
    assert topology_before != topology_after, 'raw countdown evidence must remain unchanged'
    for key, value in (
            ('interfaces', 'lo'), ('v4_default', ''), ('v6_default', ''),
            ('v6_default', topology_before['v6_default'] * 2),
            ('v6_default', topology_before['v6_default'].replace('fe80::1', 'fe80::2')),
            ('v6_default', topology_before['v6_default'].replace('eno1', 'eno2')),
            ('v6_default', topology_before['v6_default'].replace('1024', '100')),
            ('v6_default', topology_before['v6_default'].replace('expires 1745sec ', '')),
            ('v6_default', topology_before['v6_default'].replace('hoplimit 64', 'hoplimit 63'))):
        assert not topology_unchanged(topology_before, {**topology_after, key: value}), key
    # Simulated exit, timeout and observation error all keep the leader unreaped until both signals.
    class FakeChild:
        pid = 4242
        returncode = None

        def wait(self, timeout):
            assert timeout == 3
            events.append('wait')
            self.returncode = -signal.SIGKILL
            return self.returncode

    class Exited:
        si_code = os.CLD_EXITED
        si_status = 0

    for outcome in ('exit', 'timeout', 'error'):
        events = []
        calls = [0]
        child = FakeChild()

        def fake_waitid(kind, pid, flags):
            assert kind == os.P_PID and pid == child.pid
            assert flags == os.WEXITED | os.WNOHANG | os.WNOWAIT
            events.append('observe')
            calls[0] += 1
            if outcome == 'error' and calls[0] == 1:
                raise OSError('simulated wait failure')
            return Exited() if outcome == 'exit' else None

        def fake_killpg(pid, sig):
            assert pid == child.pid and 'wait' not in events
            events.append(sig)

        with patch('signal.getsignal', return_value=signal.SIG_DFL), \
                patch('os.waitid', side_effect=fake_waitid), \
                patch('os.killpg', side_effect=fake_killpg), patch('time.sleep'):
            try:
                result = observe_coordinator(child, 0)
                assert outcome == 'exit' and result == 0
            except (subprocess.TimeoutExpired, OSError):
                assert outcome in ('timeout', 'error')
            assert child.returncode is None and 'wait' not in events
            cleanup_coordinator(child)
        assert events[-3:] == [signal.SIGTERM, signal.SIGKILL, 'wait']
        assert events.count('wait') == 1
        with patch('os.killpg') as killpg:
            try:
                cleanup_coordinator(child)
            except RuntimeError:
                pass
            else:
                assert False, 'reaped coordinator accepted'
            killpg.assert_not_called()
    # Lost child ownership must never turn its old numeric PID into a signal target.
    with patch('signal.getsignal', return_value=signal.SIG_DFL), \
            patch('os.waitid', side_effect=ChildProcessError), patch('os.killpg') as killpg:
        try:
            cleanup_coordinator(FakeChild())
        except ChildProcessError:
            pass
        else:
            assert False, 'lost coordinator ownership accepted'
        killpg.assert_not_called()
    with patch('signal.getsignal', return_value=signal.SIG_DFL), \
            patch('os.waitid', side_effect=OSError(22, 'unsupported')):
        try:
            coordinator_waitid_supported()
        except RuntimeError:
            pass
        else:
            assert False, 'unsupported WNOWAIT accepted'
    receipt = restart_process_receipt(
        {'pid': 10, 'start': '100', 'netns_inode': 1},
        {role: {'pid': pid, 'start': str(pid * 10), 'netns_inode': pid}
         for role, pid in zip(ROLES[SINGLE_CASE], (11, 12, 13, 14))},
        {'pid': 15, 'start': '150'}, {'pid': 16, 'start': '160'})
    assert set(receipt) == {'coordinator', 'holders', 'daemon', 'test_parent'}
    assert set(receipt['holders']) == set(ROLES[SINGLE_CASE])
    assert all(set(item) == {'pid', 'start', 'netns_inode'}
               for item in (receipt['coordinator'], *receipt['holders'].values()))
    assert all(set(receipt[key]) == {'pid', 'start'} for key in ('daemon', 'test_parent'))
    assert missing_case_record('sigterm-restart', True, True)['error'] == (
        'CASE_RECORD_MISSING_AFTER_COORDINATOR_EXIT')
    assert missing_case_record('sigterm-restart', True, False)['error'] == (
        'NOT_OBSERVED_BEFORE_ATTEMPT_MARKER')
    assert missing_case_record('double-nat', False, False)['error'] == 'CASE_NOT_RUN'
    assert tuple(selected_cases(False, None, False)) == tuple(CASES)
    assert tuple(selected_cases(True, None, False)) == tuple(RESTART_CASES)
    assert selected_cases(False, None, True) == TCP_RECOVERY_CASES
    assert selected_cases(False, None, False, True) == LIFECYCLE_CASES
    assert selected_cases(False, None, False, False, True) == {
        'dht-wan-mismatch': CASES['dht-wan-mismatch']}
    assert case_budget('dht-wan-mismatch') == 75 < TCP_RECOVERY_TIMEOUT == 95
    for restart, fault, tcp, lifecycle in ((True, None, False, False),
                                           (True, 'parent', False, False),
                                           (False, 'parent', False, False),
                                           (False, None, True, False),
                                           (False, None, False, True)):
        try:
            selected_cases(restart, fault, tcp, lifecycle, True)
        except RuntimeError:
            pass
        else:
            assert False, 'incompatible WAN mismatch mode accepted'
    assert case_budget(LIFECYCLE_CASE) == CASE_TIMEOUT
    assert tuple(LIFECYCLE_CASES.items()) == (
        ('lifecycle-cycles', 'owned_mapping_discovery_cycles_release_resources'),)
    assert 'prerouting_miniupnpd' in router_rules()
    for restart, fault, tcp in ((True, None, False), (True, 'parent', False),
                                (False, None, True), (False, 'parent', False)):
        try:
            selected_cases(restart, fault, tcp, True)
        except RuntimeError:
            pass
        else:
            assert False, 'incompatible lifecycle mode accepted'
    details = [[20, 'main'], [21, 'worker'], [22, 'runtime'], [23, 'poll'], [24, 'task']]
    active_details = details + [[25, 'dht']]
    resource = {'fds': 10, 'threads': 5, 'thread_details': details, 'sockets': 2,
                'extra_socket_inodes': [], 'missing_socket_inodes': []}
    lifecycle_row = {**resource, 'mapping_local': f'{CLIENT}:47881',
                     'mapping_external': '172.31.252.2:47881', 'dht_local': f'{CLIENT}:49000',
                     'discovery_generation': 1, 'discovery_batch': 1,
                     'discovery_lookup_error': 'DISCOVERY_LOOKUP_EMPTY',
                     'mapping_first_poll': 'PENDING', 'mapping_second_poll': 'PENDING',
                     'discovery_first_poll': 'READY_OK', 'mapping_join': 'OK',
                     'discovery_join': 'OK', 'dht_socket_rebind': True,
                     'active_fds': 13, 'active_threads': 6, 'active_thread_details': active_details,
                     'active_sockets': 4}
    lifecycle = {'verdict': True, 'verdict_error': None, 'primary_error': None,
                 'cleanup_errors': [], 'completed_cycles': 10,
                 'queue_depth': 'NOT_MEASURED', 'active_tasks': 'NOT_MEASURED',
                 'gateway_release': 'bounded_attempt_remote_lease_not_measured',
                 'pre_runtime_resources': {'fds': 7, 'threads': 3, 'thread_details': details[:3],
                                           'sockets': 2, 'socket_inodes': [10, 11]},
                 'post_runtime_resources': {'fds': 7, 'threads': 3, 'thread_details': details[:3],
                                            'sockets': 2, 'socket_inodes': [10, 11]},
                 'initial_resources': {'fds': 10, 'threads': 3, 'thread_details': details[:3],
                                       'sockets': 2, 'socket_inodes': [10, 11]},
                 'baseline': {'fds': 10, 'threads': 5, 'thread_details': details,
                              'sockets': 2, 'socket_inodes': [10, 11]},
                 'warmup': {**lifecycle_row, 'phase': 'WARMUP', 'cycle': 0,
                            'completed': True, 'mapping_generation': 1},
                 'max': {'fds': 13, 'threads': 6, 'sockets': 4}, 'final_resources': resource,
                 'cycles': [{**lifecycle_row, 'phase': 'MEASURED', 'completed': True,
                             'cycle': i, 'mapping_generation': i + 1}
                            for i in range(1, 11)]}
    lifecycle_evidence_ok(lifecycle)
    lifecycle_pending = {**lifecycle, 'cycles': [
        {**row, 'discovery_first_poll': 'PENDING'} for row in lifecycle['cycles']]}
    lifecycle_evidence_ok(lifecycle_pending)
    lifecycle_record = {'case': LIFECYCLE_CASE, 'status': 'RECORDED', 'error': None,
                        'evidence': lifecycle, 'kernel_counters': None,
                        'kernel_counters_status': 'NOT_OBSERVED', 'public_network_tested': False}
    assert result_record('NETWORK_JSON ' + json.dumps(lifecycle_record), LIFECYCLE_CASE) == lifecycle_record
    for broken in (
            {**lifecycle, 'cycles': lifecycle['cycles'][:-1]},
            {**lifecycle, 'completed_cycles': True},
            {key: value for key, value in lifecycle.items() if key != 'post_runtime_resources'},
            {**lifecycle, 'post_runtime_resources': None},
            {**lifecycle, 'post_runtime_resources': {**lifecycle['post_runtime_resources'], 'fds': 8}},
            {**lifecycle, 'post_runtime_resources': {**lifecycle['post_runtime_resources'],
                                                     'thread_details': [[20, 'main'], [21, 'worker'], [26, 'other']]}},
            {**lifecycle, 'post_runtime_resources': {**lifecycle['post_runtime_resources'],
                                                     'socket_inodes': [10, True]}},
            {**lifecycle, 'warmup': {**lifecycle['warmup'], 'completed': False}},
            {key: value for key, value in lifecycle.items() if key != 'warmup'},
            {**lifecycle, 'warmup': {**lifecycle['warmup'], 'phase': 'MEASURED'}},
            {**lifecycle, 'warmup': {**lifecycle['warmup'], 'mapping_generation': 2}},
            {**lifecycle, 'baseline': {**lifecycle['baseline'], 'thread_details': [[True, 'bad']]}},
            {**lifecycle, 'initial_resources': {**lifecycle['initial_resources'], 'threads': True}},
            {**lifecycle, 'cycles': [{**lifecycle['cycles'][0], 'fds': 11}] + lifecycle['cycles'][1:]},
            {**lifecycle, 'cycles': [{**lifecycle['cycles'][0], 'mapping_generation': True}] + lifecycle['cycles'][1:]},
            {**lifecycle, 'cycles': lifecycle['cycles'][:1] + [{**lifecycle['cycles'][1], 'mapping_generation': 1}] + lifecycle['cycles'][2:]},
            {**lifecycle, 'cycles': [{**lifecycle['cycles'][0], 'discovery_join': 'PENDING'}] + lifecycle['cycles'][1:]},
            {**lifecycle, 'final_resources': {**resource, 'missing_socket_inodes': [11]}}):
        try:
            lifecycle_evidence_ok(broken)
        except RuntimeError:
            pass
        else:
            assert False, 'invalid lifecycle evidence accepted'
    assert CASE_TIMEOUT < TCP_RECOVERY_TIMEOUT <= OUTER_TIMEOUT
    assert plan_shape(SINGLE_CASE)['namespaces'] == 4
    for restart, fault, tcp in ((True, None, True), (True, 'parent', True),
                                (False, 'parent', True), (False, 'parent', False)):
        try:
            selected_cases(restart, fault, tcp)
        except RuntimeError:
            pass
        else:
            assert False, 'incompatible case modes accepted'
    tcp_evidence = {
        'same_connection_preserved': True, 'manual_reconnect': True,
        'worker_generation_unchanged': True, 'worker_wan_observed_before_drop': True,
        'mesh_udp_frames_unchanged': True, 'relay_forwarded': True, 'verdict': True,
        'first_batch': 1, 'failed_batch': 2, 'lookup_error': 'DISCOVERY_LOOKUP_EMPTY',
        'lookup_error_cause': 'not_proven_by_empty_or_failed_result',
        'physical_udp_drop': 'sendto refused EPERM',
        'mesh_udp_counter_scope': 'Mesh frames only; excludes DHT UDP',
        'tcp_entry': 'real loopback stream::lab_pair; not native or CLI',
        'relay_e2e_session_count': 0, 'teardown_errors': [], 'verdict_error': None,
        'data_delivered_before': True, 'data_delivered_after': True,
        'data_delivered_reconnected': True, 'tcp_kind': 'TCP6',
        'old_path_inactive': True, 'new_path_active': True, 'nft_baseline_restored': True,
        'data_counter_before': 1, 'data_counter_after': 3, 'data_counter_reconnected': 5,
        'reconnected_session_epoch_unchanged': True,
        'tcp_local': '[::1]:10001', 'tcp_peer': '[::1]:10002',
        'relay_tcp_local': '[::1]:10003', 'relay_tcp_peer': '[::1]:10004',
    }
    tcp_record = {'case': TCP_RECOVERY_CASE, 'status': 'RECORDED', 'error': None,
                  'evidence': tcp_evidence, 'kernel_counters': None,
                  'kernel_counters_status': 'NOT_OBSERVED', 'public_network_tested': False}
    assert result_record('NETWORK_JSON ' + json.dumps(tcp_record), TCP_RECOVERY_CASE) == tcp_record
    invalid_tcp = [{key: value for key, value in tcp_evidence.items() if key != 'manual_reconnect'},
                   {**tcp_evidence, 'first_batch': True},
                   {**tcp_evidence, 'failed_batch': 1},
                   {**tcp_evidence, 'manual_reconnect': False},
                   {**tcp_evidence, 'physical_udp_drop': 'UNKNOWN'},
                   {key: value for key, value in tcp_evidence.items() if key != 'data_delivered_before'},
                   {**tcp_evidence, 'data_delivered_reconnected': False},
                   {**tcp_evidence, 'tcp_kind': 'UDP6'},
                   {**tcp_evidence, 'old_path_inactive': False},
                   {**tcp_evidence, 'new_path_active': False},
                   {**tcp_evidence, 'nft_baseline_restored': False},
                   {**tcp_evidence, 'data_counter_before': True},
                   {**tcp_evidence, 'data_counter_after': 1},
                   {**tcp_evidence, 'data_counter_reconnected': 2},
                   {**tcp_evidence, 'teardown_errors': ['failure']}]
    for invalid in invalid_tcp:
        try:
            tcp_recovery_evidence_ok(invalid)
        except RuntimeError:
            pass
        else:
            assert False, 'invalid TCP recovery evidence accepted'
    # A new Session epoch may legitimately start a new counter domain.
    tcp_recovery_evidence_ok({**tcp_evidence, 'reconnected_session_epoch_unchanged': False,
                              'data_counter_reconnected': 0})
    assert tuple(CASES) == ('double-nat', 'dht-wan-mismatch', 'ipv6-active', JOIN_CASE,
                            REFUSED_CASE, SINGLE_CASE, UDP_BLOCK_CASE)
    assert restart_environment('sigterm-restart', 42) == ['BEE_RESTART_PARENT_PID=42']
    assert restart_environment(SINGLE_CASE, 42) == []
    assert restart_parent_args(42, '99') == ['--process-restart', '--restart-parent-pid',
                                             '42', '--restart-parent-start', '99']
    parent_argv = ['python3', 'harness.py', '--process-restart']
    restart_parent_context(42, '99', 42, '99', parent_argv, '/lab', '/lab/harness.py')
    restart_parent_context(42, '99', 42, '99',
                           ['python3', '/lab/harness.py', '--process-restart'],
                           '/elsewhere', '/lab/harness.py')
    for pid, start, ppid, actual_start, argv, cwd in (
            (None, '99', 42, '99', parent_argv, '/lab'),
            (42, None, 42, '99', parent_argv, '/lab'),
            (42, '99', 43, '99', parent_argv, '/lab'),
            (42, '99', 42, '100', parent_argv, '/lab'),
            (42, '99', 42, '99', parent_argv + ['--owned-matrix'], '/lab'),
            (42, '99', 42, '99', ['python3', 'other.py', '--process-restart'], '/lab'),
            (42, '99', 42, '99', ['python3', 'harness.py'], '/lab'),
            (42, '99', 42, '99', ['harness.py', '--process-restart'], '/lab'),
            (42, '99', 42, '99', parent_argv, '/elsewhere')):
        try:
            restart_parent_context(pid, start, ppid, actual_start, argv, cwd,
                                   '/lab/harness.py')
        except RuntimeError:
            pass
        else:
            assert False, 'invalid restart parent accepted'
    assert tuple(RESTART_CASES.items()) == (
        ('sigkill-restart', 'owned_sigkill_restart_requests_a_new_generation'),
        ('sigterm-restart', 'owned_sigterm_without_release_reaps_process_and_restarts_mapping'),
    )
    assert RESTART_TIMEOUT > len(RESTART_CASES) * CASE_TIMEOUT
    assert plan_shape(SINGLE_CASE)['namespaces'] == 4
    restart = {'requested_signal': signal.SIGTERM, 'child_exit_signal': signal.SIGTERM,
               'child_exit_signaled': True, 'child_pid_reaped_esrch': True,
               'child_local': f'{CLIENT}:47881', 'child_generation': '1',
               'dead_owner_slot_readable_after_restart': False,
               'release_requested_before_kill': False, 'restarted_generation': 1,
               'restarted_serial': 1, 'restarted_attempts': 1, 'restarted_success': 1,
               'restarted_renewals': 0, 'socket_table_status': 'MEASURED',
               'child_socket_inodes_while_held': ['42'], 'child_socket_inodes_after_exit': [],
               'child_sockets_while_held': ['01004D0A:BB09'], 'child_sockets_after_kill': []}
    restart_evidence_ok('sigterm-restart', restart)
    restart_record = {'case': 'sigterm-restart', 'status': 'RECORDED', 'error': None,
                      'evidence': restart, 'kernel_counters': None,
                      'kernel_counters_status': 'NOT_OBSERVED', 'public_network_tested': False}
    restart_text = 'NETWORK_JSON ' + json.dumps(restart_record)
    assert result_record(restart_text, 'sigterm-restart')['case'] == 'sigterm-restart'
    try:
        result_record(restart_text, 'sigkill-restart')
    except RuntimeError:
        pass
    else:
        assert False, 'wrong restart record id accepted'
    for bad in ({**restart, 'child_exit_signal': signal.SIGKILL},
                {**restart, 'child_socket_inodes_after_exit': ['42']}):
        try:
            restart_evidence_ok('sigterm-restart', bad)
        except RuntimeError:
            pass
        else:
            assert False, 'invalid restart evidence accepted'
    # The three original cases keep their unchanged 75 s; the fourth only waits one bounded
    # discovery cycle and the fifth one bounded mapping cycle, so only the sixth needs a full slice.
    assert CASE_TIMEOUT == 75 and 0 < JOIN_CASE_TIMEOUT < CASE_TIMEOUT
    assert 0 < REFUSED_CASE_TIMEOUT < CASE_TIMEOUT
    assert case_budget('double-nat') == case_budget('dht-wan-mismatch') == CASE_TIMEOUT
    assert case_budget('ipv6-active') == CASE_TIMEOUT
    assert case_budget(JOIN_CASE) == JOIN_CASE_TIMEOUT
    assert case_budget(REFUSED_CASE) == REFUSED_CASE_TIMEOUT
    # The single-NAT witness case waits the same two bounded 12 s observation windows as double-nat
    # (answer + arrived path), so it keeps a full slice; the outer wait still exceeds the sum.
    assert case_budget(SINGLE_CASE) == CASE_TIMEOUT
    # The udp-block case installs and proves its own drop before it builds the TCP carrier, so its
    # slice is the one that has to be larger than the original 75 s.
    assert UDP_BLOCK_CASE_TIMEOUT == 90 and UDP_BLOCK_CASE_TIMEOUT > CASE_TIMEOUT
    assert case_budget(UDP_BLOCK_CASE) == UDP_BLOCK_CASE_TIMEOUT
    assert (4 * CASE_TIMEOUT + JOIN_CASE_TIMEOUT + REFUSED_CASE_TIMEOUT
            + UDP_BLOCK_CASE_TIMEOUT == 459 < OUTER_TIMEOUT < OUTER_CEILING)
    # The ceiling stays derived from the case count, so a stuck matrix can never wait unbounded.
    assert OUTER_CEILING == len(CASES) * 70
    assert HOLDER_LIFETIME == 120
    # One log cap for every case, and the refused-mapping case never provokes a refused MAP against
    # stock (that is the branch which expands 1..65535 and logs one line per port), so no cap moved.
    assert MAX_LOG == 2 * 1024 * 1024
    assert stock_gateway(REFUSED_CASE) is False
    assert all(stock_gateway(case) for case in CASES if case != REFUSED_CASE)
    assert STOCK_UNUSED_CASES == (REFUSED_CASE,)
    shapes = {case: plan_shape(case) for case in CASES}
    assert shapes['double-nat']['veth_pairs'] == 3 and shapes['double-nat']['namespaces'] == 4
    assert shapes['dht-wan-mismatch']['veth_pairs'] == 4
    assert shapes['ipv6-active']['veth_pairs'] == 2 and shapes['ipv6-active']['namespaces'] == 3
    # The hard-NAT case reuses the double-NAT links with the same home NAT: four roles, three
    # pairs, exactly one client default and none anywhere else (the witness only routes).
    assert set(ROLES[JOIN_CASE]) == {'client', 'router1', 'carrier', 'witness'}
    assert shapes[JOIN_CASE]['veth_pairs'] == 3 and shapes[JOIN_CASE]['namespaces'] == 4
    assert shapes[JOIN_CASE]['default_routes'] == 1
    # The refused-mapping case reuses those links and the same home NAT, and asks for nothing on the
    # carrier side: three pairs, four roles, one client default.
    assert set(ROLES[REFUSED_CASE]) == {'client', 'router1', 'carrier', 'witness'}
    assert shapes[REFUSED_CASE]['veth_pairs'] == 3 and shapes[REFUSED_CASE]['namespaces'] == 4
    assert shapes[REFUSED_CASE]['default_routes'] == 1
    assert not [argv for role, argv in routes(JOIN_CASE)
                if role != 'client' and argv[2:5] == ['add', 'default', 'via']]
    assert carrier_rules(JOIN_CASE) == carrier_rules('double-nat')
    assert gateway_config(JOIN_CASE) == gateway_config('double-nat')
    assert extern_iface(JOIN_CASE) == 'veth-wan-a'
    # The refused-mapping case starts no daemon, so its config is never written; what it may not do
    # is keep a permission table of its own, because the amplification lives in the refused request
    # and not in the rules.
    assert gateway_config(REFUSED_CASE) == gateway_config('double-nat')
    assert f'allow 1024-65535 {CLIENT}/32 47881-47881' in gateway_config('double-nat')
    assert extern_iface(REFUSED_CASE) == 'veth-wan-a'
    assert carrier_rules(REFUSED_CASE) == carrier_rules('double-nat')
    # The single-NAT witness case is the same four namespaces as double-nat and differs in exactly
    # one thing: this carrier rewrites and drops nothing.
    assert set(ROLES[SINGLE_CASE]) == {'client', 'router1', 'carrier', 'witness'}
    assert shapes[SINGLE_CASE]['veth_pairs'] == 3 and shapes[SINGLE_CASE]['namespaces'] == 4
    assert shapes[SINGLE_CASE]['default_routes'] == 1
    assert links(SINGLE_CASE) == links('double-nat') and routes(SINGLE_CASE) == routes('double-nat')
    assert gateway_config(SINGLE_CASE) == gateway_config('double-nat')
    assert extern_iface(SINGLE_CASE) == 'veth-wan-a'
    single_carrier = carrier_rules(SINGLE_CASE)
    assert 'masquerade' not in single_carrier and 'inbound_drop' not in single_carrier
    assert 'dnat' not in single_carrier and 'policy accept' in single_carrier
    # The udp-block case is that same four-namespace topology with the stock daemon; the drop it
    # installs lives inside the client namespace alone, so nothing here may differ from double-nat.
    assert set(ROLES[UDP_BLOCK_CASE]) == {'client', 'router1', 'carrier', 'witness'}
    assert shapes[UDP_BLOCK_CASE]['veth_pairs'] == 3 and shapes[UDP_BLOCK_CASE]['namespaces'] == 4
    assert shapes[UDP_BLOCK_CASE]['default_routes'] == 1
    assert links(UDP_BLOCK_CASE) == links('double-nat')
    assert routes(UDP_BLOCK_CASE) == routes('double-nat')
    assert carrier_rules(UDP_BLOCK_CASE) == carrier_rules('double-nat')
    assert gateway_config(UDP_BLOCK_CASE) == gateway_config('double-nat')
    assert extern_iface(UDP_BLOCK_CASE) == 'veth-wan-a'
    assert all(shape['default_routes'] == 1 and shape['ipv6_default_routes'] == 0
               for shape in shapes.values())
    # The IPv6 case has no carrier at all, so nothing may read or address one.
    assert 'carrier' not in {entry[0] for pair in links('ipv6-active') for entry in pair}
    assert not [argv for _, argv in routes('ipv6-active') if 'carrier' in argv or 'veth-wan' in argv]
    assert shapes['ipv6-active']['extern_iface'] == 'gw_wan0'
    assert gateway_config('ipv6-active').startswith('ext_ifname=gw_wan0\n')
    assert gateway_config('double-nat').startswith('ext_ifname=veth-wan-a\n')
    # The stock option table (options.c optionids + miniupnpd.c) knows `ext_allow_private_ipv4`
    # only; an unknown key such as `next_*` fails the `-f` parse and the daemon never starts.
    stock_keys = {'ext_ifname', 'listening_ip', 'ext_allow_private_ipv4', 'enable_pcp_pmp',
                  'enable_upnp', 'secure_mode', 'http_port', 'notify_interval',
                  'clean_ruleset_interval', 'uuid'}
    for case in CASES:
        keys = {line.partition('=')[0] for line in gateway_config(case).splitlines() if '=' in line}
        assert keys <= stock_keys and 'ext_allow_private_ipv4' in keys, (case, keys)
    # A ULA of this owned link is added with `nodad`; an IPv4 address never carries the flag.
    assert address_add(ULA_A + '/64', 'veth-v6-a')[-1] == 'nodad'
    assert address_add(CLIENT + '/29', 'veth-a') == ['ip', 'addr', 'add', CLIENT + '/29',
                                                     'dev', 'veth-a']
    # Tentative is the kernel's own flag, and an absent address is an error, never "ready".
    shown = [{'ifname': 'veth-v6-a', 'addr_info': [
        {'local': ULA_B, 'prefixlen': 64, 'flags': ['tentative']},
        {'local': ULA_A, 'prefixlen': 64}]}]
    assert address_tentative(shown, ULA_A) is False
    assert address_tentative(shown, ULA_B) is True
    for absent in ([], shown, None):
        try:
            address_tentative(absent, 'fd42:77::9')
        except RuntimeError:
            pass
        else:
            assert False, 'absent address accepted'
    # Every planned route must name an interface the declaring role really owns.
    for case in CASES:
        declared = {(entry[0], entry[1]) for pair in links(case) for entry in pair}
        for role, argv in routes(case):
            if 'dev' in argv:
                assert (role, argv[argv.index('dev') + 1]) in declared, (case, argv)
    # Negative sample: one namespace first receives both ends of a pair, so names must be unique.
    original_links = globals()['links']
    colliding = [
        [(('client', 'veth-a', CLIENT + '/29'), ('router1', 'veth-a', GATEWAY + '/29'))],
        [(('client', 'veth-a', CLIENT + '/29'), ('router1', 'veth-b', GATEWAY + '/29')),
         (('router1', 'veth-b', WAN1 + '/30'), ('carrier', 'veth-wan-b', CARRIER_IN + '/30'))],
    ]
    for plan in colliding:
        globals()['links'] = lambda _case, plan=plan: plan
        try:
            plan_shape('double-nat')
        except RuntimeError as error:
            assert 'PLAN_IFACE_NAME_COLLISION' in str(error), str(error)
        else:
            assert False, 'colliding interface name accepted'
        finally:
            globals()['links'] = original_links
    unsafe = [
        routes('double-nat') + [('client', ['ip', 'route', 'add', 'default', 'via', '10.9.9.9',
                                            'dev', 'veth-a'])],
        routes('double-nat') + [('client', ['ip', '-6', 'route', 'add', 'default', 'via', 'fd42:77::9'])],
        [('client', ['ip', 'route', 'add', 'default', 'via', '10.9.9.9', 'dev', 'eth0'])],
    ]
    original = globals()['routes']
    for planned in unsafe:
        globals()['routes'] = lambda _case, broken=planned: broken
        try:
            plan_shape('double-nat')
        except RuntimeError:
            pass
        else:
            assert False, 'unsafe route plan accepted'
        finally:
            globals()['routes'] = original
    for allowed, isolated in ((False, False), (False, True), (True, False), (True, {})):
        try:
            permission_gate(allowed, isolated)
        except RuntimeError:
            pass
        else:
            assert False, 'permission gate accepted unsafe input'
    permission_gate(True, {'uid_map': [(0, 1000, 1)]})
    # Held descriptors only: a PID, a bool or a start tick never selects a namespace.
    assert namespace_target(3) == f'/proc/{os.getpid()}/fd/3'
    for bad in ('3', 0, 2, None, True):
        try:
            namespace_target(bad)
        except RuntimeError:
            pass
        else:
            assert False, 'PID or unsafe namespace target accepted'
    owner_decision(7, 8, 9, 9)
    for current, candidate, owner, userns in ((7, 7, 9, 9), (7, 8, 10, 9), (7, '8', 9, 9)):
        try:
            owner_decision(current, candidate, owner, userns)
        except RuntimeError:
            pass
        else:
            assert False, 'alias or foreign owner accepted'
    with patch('signal.signal') as patched, patch('signal.getsignal', return_value='saved'):
        saved = block_signals()
        assert saved[signal.SIGINT] == 'saved'
        patched.assert_any_call(signal.SIGINT, signal.SIG_IGN)
    with patch('signal.signal') as patched:
        restore_signals({signal.SIGINT: 'original', signal.SIGTERM: 'original'})
        patched.assert_any_call(signal.SIGINT, 'original')
        patched.assert_any_call(signal.SIGTERM, 'original')
        assert all(call.args[1] is not signal.SIG_IGN for call in patched.call_args_list)
    try:
        daemon_stdio(subprocess.PIPE)
    except RuntimeError:
        pass
    else:
        assert False, 'unread daemon pipe accepted'
    streams = daemon_stdio(sys.stdout)
    assert streams['stdout'] is sys.stdout and streams['stderr'] is subprocess.STDOUT
    # A daemon log is exclusive and already 0600 before a child inherits it; no file object chmod.
    with tempfile.TemporaryDirectory() as scratch:
        log_path = Path(scratch) / 'gateway.log'
        handle = new_log_file(log_path)
        try:
            assert stat.S_IMODE(os.fstat(handle.fileno()).st_mode) == 0o600
        finally:
            handle.close()
        try:
            new_log_file(log_path)
        except RuntimeError as error:
            assert 'OUTPUT_ALREADY_EXISTS_OR_UNSAFE' in str(error), str(error)
        else:
            assert False, 'second log file accepted'
        try:
            new_log_file(Path(scratch) / 'absent' / 'gateway.log')
        except OSError:
            pass
        else:
            assert False, 'uncreatable log path accepted'
    pinned = hashlib.sha256(b'fixed-binary').hexdigest()
    pin_gate(pinned, pinned)
    for actual, expected in ((pinned, '0' * 64),
                             (hashlib.sha256(b'changed-copy').hexdigest(), pinned)):
        try:
            pin_gate(actual, expected)
        except RuntimeError:
            pass
        else:
            assert False, 'wrong binary SHA accepted'
    try:
        stock_gate('/tmp/miniupnpd')
    except RuntimeError:
        pass
    else:
        assert False, 'foreign stock path accepted'
    assert STOCK_SHA == '4fd595c52aba98ae08fcc2cce01bd932cd26012830dde0575fb79bc4e98a3c37'
    for kind in ('directory', 'symlink', 'file', 'special'):
        try:
            new_path_gate(kind)
        except RuntimeError:
            pass
        else:
            assert False, 'unsafe output kind accepted: ' + kind
    sample = '{"nftables": [{"counter": {"name": "inbound_drop", "packets": 7}}]}'
    assert counter_packets(sample, 'inbound_drop') == 7
    for text, name in (('{"nftables": []}', 'inbound_drop'),
                       ('{"nftables": [{"counter": {"name": "x", "packets": 1}}]}', 'inbound_drop'),
                       ('{"nftables": [{"counter": {"name": "inbound_drop"}}]}', 'inbound_drop')):
        try:
            counter_packets(text, name)
        except RuntimeError:
            pass
        else:
            assert False, 'missing counter accepted'
    # The refused-mapping case counts only the rules the daemon installed for granted mappings.
    ruleset = json.dumps({'nftables': [
        {'chain': {'family': 'inet', 'table': 'filter', 'name': 'miniupnpd'}},
        {'rule': {'family': 'inet', 'table': 'filter', 'chain': 'prerouting_miniupnpd'}},
        {'rule': {'family': 'inet', 'table': 'filter', 'chain': 'miniupnpd'}},
        {'rule': {'family': 'inet', 'table': 'filter', 'chain': 'forward'}}]})
    assert mapping_rule_count(ruleset) == 2
    try:
        mapping_rule_count('{"nftables": {}}')
    except RuntimeError:
        pass
    else:
        assert False, 'ruleset without a rule list accepted'
    mismatch = {'case': 'dht-wan-mismatch', 'status': 'RECORDED', 'error': None,
                'evidence': {'verdict': True, 'announce_refusal': 'DHT_WAN_MISMATCH',
                             'refusal_cause': REFUSAL_PROVEN_CAUSE_MISMATCH,
                             'worker_attempt': WORKER_ATTEMPT_REFUSED,
                             'worker_attempt_reason': 'DISCOVERY_ANNOUNCE_FAILED_REPORTED',
                             'lookup_contains_refused_tuple': False,
                             'lookup_contains_refused_tuple_status': ABSENCE_ONLY,
                             'observed_wan_ip': None},
                'kernel_counters': None, 'kernel_counters_status': 'NOT_OBSERVED',
                'public_network_tested': False}
    good = 'NETWORK_JSON ' + json.dumps(mismatch)
    assert result_record('test fixture ... ' + good, 'dht-wan-mismatch')['status'] == 'RECORDED'
    unknown = {**mismatch, 'evidence': {**mismatch['evidence'], 'verdict': True,
                                        'announce_refusal': 'DHT_WAN_UNKNOWN'}}
    # A tuple a lookup never returned is absence of evidence, so its status may not claim a capture.
    absent = {**mismatch, 'evidence': {**mismatch['evidence'],
                                       'lookup_contains_refused_tuple_status': 'WIRE_OBSERVED'}}
    # An approval that produced neither an attempt nor a refusal is the worker layer's real gap.
    gap = {**mismatch, 'evidence': {**mismatch['evidence'],
                                   'worker_attempt': WORKER_ATTEMPT_FAILED}}
    # An absent approval is accepted only while it still says why nothing was attempted.
    reasonless = {**mismatch, 'evidence': {**mismatch['evidence'],
                                          'worker_attempt': WORKER_ATTEMPT_APPROVAL_ABSENT,
                                          'worker_attempt_reason': ''}}
    for invalid in ('',
                    good + '\n' + good,
                    good.replace('dht-wan-mismatch', 'ipv6-active'),
                    good.replace('"public_network_tested": false', '"public_network_tested": true'),
                    good.replace('"kernel_counters": null', '"kernel_counters": 0'),
                    'NETWORK_JSON ' + json.dumps(unknown),
                    'NETWORK_JSON ' + json.dumps(absent),
                    'NETWORK_JSON ' + json.dumps(gap),
                    'NETWORK_JSON ' + json.dumps(reasonless),
                    good.replace('"observed_wan_ip": null', '"observed_wan_ip": "172.31.255.1"')):
        try:
            result_record(invalid, 'dht-wan-mismatch')
        except (ValueError, KeyError, TypeError, RuntimeError):
            pass
        else:
            assert False, 'invalid case record accepted'
    # No approval is not a gap: nothing could have been announced, and the reason stays with it.
    no_approval = {**mismatch, 'evidence': {**mismatch['evidence'],
                                           'worker_attempt': WORKER_ATTEMPT_APPROVAL_ABSENT,
                                           'worker_attempt_reason':
                                               'APPROVAL_ABSENT_GATE_NOT_EXPOSED_BY_API'}}
    assert result_record('NETWORK_JSON ' + json.dumps(no_approval),
                         'dht-wan-mismatch')['status'] == 'RECORDED'
    failed = {**mismatch, 'status': 'FAILED', 'error': 'NETWORK_CASE_NOT_RECORDED',
              'evidence': {**mismatch['evidence'], 'verdict': False}}
    assert result_record('NETWORK_JSON ' + json.dumps(failed), 'dht-wan-mismatch')['status'] == 'FAILED'
    # The third DHT state: the refusal is real, its cause stayed unproven, and it is never a pass.
    unproven = {**mismatch, 'status': REFUSAL_CAUSE_UNPROVEN,
                'error': 'NETWORK_REFUSAL_CAUSE_UNPROVEN:DHT_WAN_UNKNOWN',
                'evidence': {**mismatch['evidence'], 'verdict': False,
                             'refusal_cause': REFUSAL_PROVEN_CAUSE_UNPROVEN,
                             'announce_refusal': 'DHT_WAN_UNKNOWN'}}
    unproven_text = 'NETWORK_JSON ' + json.dumps(unproven)
    assert result_record(unproven_text, 'dht-wan-mismatch')['status'] == REFUSAL_CAUSE_UNPROVEN
    for broken, name in ((unproven_text.replace('dht-wan-mismatch', 'double-nat'), 'double-nat'),
                         (unproven_text.replace('"verdict": false', '"verdict": true'),
                          'dht-wan-mismatch'),
                         (unproven_text.replace('DHT_WAN_UNKNOWN', 'DHT_WAN_MISMATCH'),
                          'dht-wan-mismatch'),
                         (unproven_text.replace(ABSENCE_ONLY, 'WIRE_OBSERVED'),
                          'dht-wan-mismatch')):
        try:
            result_record(broken, name)
        except (ValueError, KeyError, TypeError, RuntimeError):
            pass
        else:
            assert False, 'unproven refusal cause accepted'
    # It is counted on its own line and never inside the recorded (passing) cases.
    assert unproven_cause_cases([{'result': unproven}]) == 1
    assert unproven_cause_cases([{'result': mismatch}, {'result': None}, {}]) == 0
    # The worker's failed third state is counted on its own line, never inside the recorded ones.
    assert announce_attempt_failed_cases([{'result': gap}]) == 1
    assert announce_attempt_failed_cases([{'result': no_approval}]) == 0
    assert announce_attempt_failed_cases([{'result': mismatch}, {'result': None}, {}]) == 0
    # The one deliberate negative: its expected outcome is a recorded refusal, so the runner has to
    # satisfy and count it without ever reading it as a pass or as an execution failure.
    assert CASES[JOIN_CASE] == 'owned_hard_nat_without_reachable_rendezvous_fails_explicitly'
    assert expected_outcome(JOIN_CASE) == EXPECTED_FAILURE
    assert expected_outcome('double-nat') == expected_outcome('ipv6-active') == 'RECORDED'
    assert EXPECTED_FAILURE not in CASE_STATUSES
    assert sorted(JOIN_NO_RESULT_CODES) == ['DISCOVERY_LOOKUP_EMPTY', 'DISCOVERY_LOOKUP_FAILED']
    join = {'case': JOIN_CASE, 'status': 'RECORDED', 'error': None,
            'evidence': {'join_targets': 2, 'verdict': True, 'mapping_published': False,
                         'discovery_error': 'DISCOVERY_LOOKUP_EMPTY',
                         'path_artifacts': [[name, 0] for name in JOIN_ARTIFACTS]},
            'kernel_counters': None, 'kernel_counters_status': 'NOT_OBSERVED',
            'public_network_tested': False}
    join_text = 'NETWORK_JSON ' + json.dumps(join)
    assert result_record(join_text, JOIN_CASE)['status'] == 'RECORDED'
    short = {**join, 'evidence': {**join['evidence'],
                                  'path_artifacts': join['evidence']['path_artifacts'][1:]}}
    for broken in (join_text.replace('"join_targets": 2', '"join_targets": 1'),
                   join_text.replace('DISCOVERY_LOOKUP_EMPTY', 'DISCOVERY_SECRET_MISSING'),
                   join_text.replace('"mapping_published": false', '"mapping_published": true'),
                   join_text.replace('["neighbors", 0]', '["neighbors", 1]'),
                   join_text.replace('"verdict": true', '"verdict": false'),
                   'NETWORK_JSON ' + json.dumps(short),
                   join_text.replace('"status": "RECORDED"', '"status": "FAILED"')):
        try:
            result_record(broken, JOIN_CASE)
        except (ValueError, KeyError, TypeError, RuntimeError):
            pass
        else:
            assert False, 'hard-NAT case accepted without its expected negative'
    # Counted on its own line, and the matrix is still satisfied by pass + expected failure.
    per_case = [{'status': 'RECORDED'}] * (len(CASES) - 1) + [{'status': EXPECTED_FAILURE}]
    assert expected_failure_cases(per_case) == 1
    assert expected_failure_cases([{'status': 'RECORDED'}, {'status': 'FAILED'}, {}]) == 0
    assert (sum(entry['status'] == 'RECORDED' for entry in per_case)
            + expected_failure_cases(per_case) == len(CASES))
    unobserved = unobserved_record('dht-wan-mismatch', 'CASE_TIMEOUT')
    assert unobserved['status'] == 'NOT_OBSERVED' and unobserved['evidence'] is None
    assert unobserved['kernel_counters'] is None
    assert not any(token in router_rules() for token in BANNED_RULES)
    assert 'dnat' not in (carrier_rules('double-nat') + carrier_rules('dht-wan-mismatch'))
    # router1 is a real home NAT: the LAN is SNATed onto the WAN and only the established return
    # direction is let back in. The negative assertions are the point: no inbound DNAT and no
    # unconditional WAN-to-LAN accept, or the mapped tuple would become reachable and the
    # `inbound_drop` negative control would stop proving anything.
    home_nat = router_rules()
    assert 'oifname "veth-wan-a" ip saddr 10.77.0.0/29 masquerade' in home_nat
    assert 'iifname "veth-b" oifname "veth-wan-a" accept' in home_nat
    assert 'iifname "veth-wan-a" oifname "veth-b" ct state established,related accept' in home_nat
    for token in ('dnat', 'redirect'):
        assert token not in home_nat, token
    assert 'iifname "veth-wan-a" oifname "veth-b" accept' not in home_nat
    # The carrier keeps the negative control: the SNATed LAN segment may leave, but a new flow to
    # the mapped inner tuple is still counted and dropped, and nothing arriving from the outer
    # link is accepted by interface alone.
    carrier = carrier_rules('double-nat')
    assert 'ip saddr { 10.77.0.0/29, 172.31.252.0/30 }' in carrier
    assert 'ip daddr ' + WAN1 + ' counter name inbound_drop drop' in carrier
    assert 'iifname "veth-out-a"' not in carrier
    # The home NAT may not take over the jump chains miniupnpd fills either.
    assert home_nat.count('jump miniupnpd') == 1
    assert home_nat.count('jump postrouting_miniupnpd') == 1
    assert carrier_rules('ipv6-active') is None
    # The standard library has no `is_unicast`; only unspecified and multicast are not unicast.
    for text in ('10.77.0.2', 'fd42:77::1'):
        assert is_unicast(ipaddress.ip_address(text)), text
    for text in ('0.0.0.0', '::', '224.0.0.1', 'ff02::1'):
        assert not is_unicast(ipaddress.ip_address(text)), text
    # Default-route structure: kernel metadata is fine, a second or foreign default is not.
    good_default = [{'dst': 'default', 'gateway': GATEWAY, 'dev': 'veth-a',
                     'protocol': 'boot', 'metric': 100, 'pref': 'medium'}]
    assert default_route_ok(good_default)['defaults'] == 1
    no_default_route([])
    for broken in ([], good_default + good_default,
                   [{**good_default[0], 'gateway': '10.9.9.9'}],
                   [{**good_default[0], 'dev': 'eth0'}],
                   [{**good_default[0], 'dst': '10.0.0.0/8'}],
                   [{'gateway': GATEWAY, 'dev': 'veth-a'}],
                   [{**good_default[0], 'gateway': '224.0.0.1'}],
                   [{**good_default[0], 'gateway': '0.0.0.0'}]):
        try:
            default_route_ok(broken)
        except (RuntimeError, ValueError):
            pass
        else:
            assert False, 'unsafe default route accepted'
    try:
        no_default_route(good_default)
    except RuntimeError:
        pass
    else:
        assert False, 'foreign default route accepted'
    # Result tuples/families/sockets come from real observations, never from a message or constant.
    assert ipv4_tuple_ok('172.31.252.2:47890', WAN1)['port'] == 47890
    for bad in ('DHT_WAN_MISMATCH', '172.31.255.1:47890', '172.31.252.2:0',
                '172.31.252.2:70000', 'fd42:77::1:47890', None, 47890):
        try:
            ipv4_tuple_ok(bad, WAN1)
        except (RuntimeError, ValueError):
            pass
        else:
            assert False, 'invalid mapping tuple accepted'
    ipv6_case = {'case': 'ipv6-active', 'status': 'RECORDED', 'error': None,
                 'evidence': {'transport_kind': 'UDP6', 'socket_index': 1,
                              'ipv6_transport_socket': 1, 'mapping_socket': 0,
                              'observed_wan_ip': None},
                 'kernel_counters': None, 'kernel_counters_status': 'NOT_OBSERVED',
                 'public_network_tested': False}
    ipv6_text = 'NETWORK_JSON ' + json.dumps(ipv6_case)
    assert result_record(ipv6_text, 'ipv6-active')['status'] == 'RECORDED'
    for broken in (ipv6_text.replace('"mapping_socket": 0', '"mapping_socket": 1'),
                   ipv6_text.replace('"ipv6_transport_socket": 1', '"ipv6_transport_socket": 0'),
                   ipv6_text.replace('"transport_kind": "UDP6"', '"transport_kind": "TCP6"')):
        try:
            result_record(broken, 'ipv6-active')
        except (ValueError, KeyError, TypeError, RuntimeError):
            pass
        else:
            assert False, 'wrong family or socket accepted'
    double = {'case': 'double-nat', 'status': 'RECORDED', 'error': None,
              'evidence': {'mapping_external': '172.31.252.2:47890',
                           'mapping_reachability': 'UNKNOWN', 'observed_wan_ip': None},
              'kernel_counters': None, 'kernel_counters_status': 'NOT_OBSERVED',
              'public_network_tested': False}
    double_text = 'NETWORK_JSON ' + json.dumps(double)
    assert result_record(double_text, 'double-nat')['status'] == 'RECORDED'
    for broken in (double_text.replace('172.31.252.2', '172.31.255.1'),
                   double_text.replace('172.31.252.2:47890', '172.31.252.2:0'),
                   double_text.replace('"UNKNOWN"', '"VERIFIED"')):
        try:
            result_record(broken, 'double-nat')
        except (ValueError, KeyError, TypeError, RuntimeError):
            pass
        else:
            assert False, 'wrong external tuple accepted'
    # A refused mapping: the slot the enable created stays held, no answer ever arrives, and the
    # data path it never carried reports the same tuple, epochs and an advanced Counter.
    refused = {'case': REFUSED_CASE, 'status': 'RECORDED', 'error': None,
               'evidence': {'mapping_absent': True, 'mapping_slot_present': True,
                            'mapping_failure_evidence': {
                                'status': MAPPING_FAILURE_NOT_EXPOSED, 'drop_reasons': {}},
                            'mapping_lease': None, 'data_before_refusal': True,
                            'data_after_refusal': True, 'transport_unchanged': True,
                            'session_epoch_unchanged': True, 'hop_epoch_unchanged': True,
                            'counter_advanced': True, 'observed_wan_ip': None},
               'kernel_counters': None, 'kernel_counters_status': 'NOT_OBSERVED',
               'public_network_tested': False}
    refused_text = 'NETWORK_JSON ' + json.dumps(refused)
    assert result_record(refused_text, REFUSED_CASE)['status'] == 'RECORDED'
    # A real refusal marker is only accepted together with the drop reasons it came from.
    exposed = {**refused, 'evidence': {**refused['evidence'],
                                       'mapping_failure_evidence': {
                                           'status': MAPPING_FAILURE_EXPOSED, 'drop_reasons': {}}}}
    assert result_record('NETWORK_JSON ' + json.dumps(
        {**refused, 'evidence': {**refused['evidence'],
                                 'mapping_failure_evidence': {
                                     'status': MAPPING_FAILURE_EXPOSED,
                                     'drop_reasons': {'PORT_MAPPING_REFUSED': 1}}}}),
        REFUSED_CASE)['status'] == 'RECORDED'
    for broken in (refused_text.replace('"mapping_absent": true', '"mapping_absent": false'),
                   refused_text.replace('"mapping_slot_present": true',
                                        '"mapping_slot_present": false'),
                   refused_text.replace('"data_before_refusal": true',
                                        '"data_before_refusal": false'),
                   refused_text.replace('"data_after_refusal": true',
                                        '"data_after_refusal": false'),
                   refused_text.replace('"transport_unchanged": true',
                                        '"transport_unchanged": false'),
                   refused_text.replace('"session_epoch_unchanged": true',
                                        '"session_epoch_unchanged": false'),
                   refused_text.replace('"hop_epoch_unchanged": true',
                                        '"hop_epoch_unchanged": false'),
                   refused_text.replace('"counter_advanced": true',
                                        '"counter_advanced": false'),
                   refused_text.replace('"mapping_lease": null', '"mapping_lease": 120'),
                   refused_text.replace(MAPPING_FAILURE_NOT_EXPOSED, 'ASSUMED'),
                   'NETWORK_JSON ' + json.dumps(exposed),
                   refused_text.replace(REFUSED_CASE, 'double-nat')):
        try:
            result_record(broken, REFUSED_CASE)
        except (ValueError, KeyError, TypeError, RuntimeError):
            pass
        else:
            assert False, 'refused mapping accepted without its own facts'
    # It is a real pass, so it is counted inside the recorded cases and on its own line as well.
    assert refused_mapping_cases([{'case': REFUSED_CASE, 'status': 'RECORDED'}]) == 1
    assert refused_mapping_cases([{'case': REFUSED_CASE, 'status': 'FAILED'}, {}]) == 0
    # The single-NAT witness case: the gateway's answer is not reachability, and only the arrived
    # path may claim VERIFIED. Every field it rests on has to be there and true.
    single = {'case': SINGLE_CASE, 'status': 'RECORDED', 'error': None,
              'evidence': {'mapping_external': '172.31.252.2:47881',
                           'mapping_reachability_before_inbound': 'UNKNOWN',
                           'mapping_reachability_after_inbound': 'VERIFIED',
                           'mapping_generation_unchanged': True, 'witness_hop_epoch': True,
                           'client_session_epoch': True, 'inbound_data_delivered': True,
                           'observed_wan_ip': None},
              'kernel_counters': None, 'kernel_counters_status': 'NOT_OBSERVED',
              'public_network_tested': False}
    single_text = 'NETWORK_JSON ' + json.dumps(single)
    assert result_record(single_text, SINGLE_CASE)['status'] == 'RECORDED'
    for broken in (single_text.replace('172.31.252.2', '172.31.254.1'),
                   single_text.replace('"UNKNOWN"', '"VERIFIED"'),
                   single_text.replace('"VERIFIED"', '"UNKNOWN"'),
                   single_text.replace('"mapping_generation_unchanged": true',
                                       '"mapping_generation_unchanged": false'),
                   single_text.replace('"witness_hop_epoch": true',
                                       '"witness_hop_epoch": false'),
                   single_text.replace('"client_session_epoch": true',
                                       '"client_session_epoch": false'),
                   single_text.replace('"inbound_data_delivered": true',
                                       '"inbound_data_delivered": false'),
                   single_text.replace(SINGLE_CASE, 'double-nat')):
        try:
            result_record(broken, SINGLE_CASE)
        except (ValueError, KeyError, TypeError, RuntimeError):
            pass
        else:
            assert False, 'single-NAT witness accepted without its arrived path'
    assert CASES[SINGLE_CASE] == 'owned_single_nat_witness_confirms_the_mapping_is_reachable'
    # The UDP-blocked case: a real drop leaves exactly the three existing codes, one delivered TCP
    # packet over the existing entry, and not one UDP frame sent.
    udp_block = {'case': UDP_BLOCK_CASE, 'status': 'RECORDED', 'error': None,
                 'evidence': {'mapping': 'PORT_MAPPING_TCP_ONLY_UNSUPPORTED',
                              'discovery': 'DISCOVERY_UNSUPPORTED', 'stun': 'UDP_BLOCKED',
                              'tcp_data_delivered': True, 'udp_frames_sent': 0},
                 'kernel_counters': None, 'kernel_counters_status': 'NOT_OBSERVED',
                 'public_network_tested': False}
    udp_block_text = 'NETWORK_JSON ' + json.dumps(udp_block)
    assert result_record(udp_block_text, UDP_BLOCK_CASE)['status'] == 'RECORDED'
    for broken in (udp_block_text.replace('PORT_MAPPING_TCP_ONLY_UNSUPPORTED', 'PORT_MAPPING_OK'),
                   udp_block_text.replace('DISCOVERY_UNSUPPORTED', 'DISCOVERY_LOOKUP_EMPTY'),
                   udp_block_text.replace('UDP_BLOCKED', 'STUN_UNANSWERED'),
                   udp_block_text.replace('"tcp_data_delivered": true',
                                          '"tcp_data_delivered": false'),
                   udp_block_text.replace('"udp_frames_sent": 0', '"udp_frames_sent": 1')):
        try:
            result_record(broken, UDP_BLOCK_CASE)
        except (ValueError, KeyError, TypeError, RuntimeError):
            pass
        else:
            assert False, 'UDP-block case accepted without its own codes'
    assert CASES[UDP_BLOCK_CASE] == 'owned_udp_block_reports_existing_codes_and_tcp_carries_data'
    # Daemon readiness: a live listener decides; an exited child or noisy text never does.
    udp = ('  sl  local_address rem_address   st\n'
           f'   0: 00000000:{GATEWAY_PORT:04X} 00000000:0000 07 00000000:00000000 00:00000000 00000000 0\n')
    assert gateway_status(udp, True)['listeners'] == 1
    for table, alive in ((udp, False), ('', True), ('garbage\n' * 1000, True)):
        try:
            gateway_status(table, alive)
        except RuntimeError:
            pass
        else:
            assert False, 'unready daemon accepted'
    assert GATEWAY_READY_SECONDS <= 5
    # Two phases: the outer one is the normal host user with the explicit opt-in, nothing more.
    assert outer_gate(True, NORMAL_UID)['next'] == 'PLAN_UNSHARE'
    for allowed, euid in ((False, NORMAL_UID), (True, 0), (True, 501)):
        try:
            outer_gate(allowed, euid)
        except RuntimeError:
            pass
        else:
            assert False, 'unsafe outer phase accepted'
    namespaces_fresh(['user:[1]', 'net:[2]', 'mnt:[3]'], ['user:[4]', 'net:[5]', 'mnt:[6]'])
    for current, host in (
            (['user:[1]', 'net:[2]', 'mnt:[3]'], ['user:[1]', 'net:[5]', 'mnt:[6]']),
            (['user:[1]'], ['user:[4]'])):
        try:
            namespaces_fresh(current, host)
        except RuntimeError:
            pass
        else:
            assert False, 'same-host inner phase accepted'
    # Syntax fixture: this source must stay parseable (the first-002 failure mode).
    compile(Path(__file__).read_text(), str(Path(__file__)), 'exec')
    print(json.dumps({'status': 'SELF_CHECK_ONLY', 'network_started': False}))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
