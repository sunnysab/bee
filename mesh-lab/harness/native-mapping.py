#!/usr/bin/env python3
"""Launch one independently approved, private Native mapping fixture. Never mint grants."""
import argparse
import ctypes
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import signal
import stat
import select
import subprocess
import sys
import time
import tempfile
from concurrent.futures import ThreadPoolExecutor

ROOT = Path(__file__).resolve().parents[2]
CASES = {name: f'connectivity::join_tests::native_mapping_tests::owned_native_{name}_mapping_lifecycle'
         for name in ('pmp', 'pcp', 'upnp')}
CASES['dht'] = ('connectivity::join_tests::native_isolated_dht_tests::'
                'owned_native_isolated_dht_lookup')
CASES['dht-empty'] = ('connectivity::join_tests::native_isolated_dht_tests::'
                      'owned_native_isolated_dht_empty')
CASES['chain'] = ('connectivity::join_tests::native_isolated_dht_tests::'
                  'owned_native_chain_announce')
CASES['chain-degraded'] = ('connectivity::join_tests::native_isolated_dht_tests::'
                           'owned_native_chain_dht_unreachable')
CASES['chain-expiry'] = ('connectivity::join_tests::native_isolated_dht_tests::'
                         'owned_native_chain_mapping_expiry')
CASES['chain-change'] = ('connectivity::join_tests::native_isolated_dht_tests::'
                         'owned_native_chain_gateway_change')
CASES['chain-recovery'] = ('connectivity::join_tests::native_isolated_dht_tests::'
                           'owned_native_chain_recovery')
CASES['chain-removed'] = ('connectivity::join_tests::native_isolated_dht_tests::'
                          'owned_native_chain_member_removed')
CASES['chain-expired'] = ('connectivity::join_tests::native_isolated_dht_tests::'
                          'owned_native_chain_member_expired')
CASES['chain-replay'] = ('connectivity::join_tests::native_isolated_dht_tests::'
                         'owned_native_chain_replay_rejected')
CASES['chain-foreign'] = ('connectivity::join_tests::native_isolated_dht_tests::'
                          'owned_native_chain_foreign_interface')
ISOLATED = {'dht', 'dht-empty', 'chain', 'chain-degraded', 'chain-expiry', 'chain-change',
            'chain-recovery', 'chain-removed', 'chain-expired', 'chain-replay', 'chain-foreign'}
SUMMARIES = {
    'dht': re.compile(r'^native_isolated_dht record=true .*undeclared_hits=0 .*rebound=true ',
                      re.MULTILINE),
    'dht-empty': re.compile(r'^native_isolated_dht empty=true .*undeclared_hits=0 .*rebound=true ',
                            re.MULTILINE),
    'chain': re.compile(
        r'^native_isolated_chain put=true endpoint_from_observation=true .*noise=true data=true '
        r'.*rebound=true ',
        re.MULTILINE),
    # A socket the permit does not declare must be refused inside the same namespace.
    'chain-foreign': re.compile(
        r'^native_isolated_chain_negative interface=foreign code=[A-Z0-9_]+ denied=true '
        r'rebound=true ',
        re.MULTILINE),
    # A replayed operation must be refused and must not move the committed head.
    'chain-replay': re.compile(
        r'^native_isolated_chain_negative replay=refused code=[A-Z0-9_]+ head_unchanged=true '
        r'rebound=true ',
        re.MULTILINE),
    # An expired membership must withdraw the answer on its own deadline.
    'chain-expired': re.compile(
        r'^native_isolated_chain_negative member=expired observation_gone=true '
        r'new_announces=0 rebound=true ',
        re.MULTILINE),
    # Membership removal must withdraw the answer and stop announcing, with nothing faked.
    'chain-removed': re.compile(
        r'^native_isolated_chain_negative member=removed observation_gone=true '
        r'new_announces=0 rebound=true ',
        re.MULTILINE),
    # One fault and one recovery per window; ten archived runs make up the ten rounds.
    'chain-recovery': re.compile(
        r'^native_isolated_chain_recovery round=1 fault=true recovered=true .*rebound=true ',
        re.MULTILINE),
    # The change run proves the node announced the tuple the gateway started handing out.
    'chain-change': re.compile(
        r'^native_isolated_chain_degraded mapping=changed announced_before=11\.0\.0\.1:47900 '
        r'announced_after=11\.0\.0\.1:47901 .*new_announces=[1-9][0-9]* .*rebound=true ',
        re.MULTILINE),
    # The expiry run proves the tuple and the approval behind it are gone, never a reused lease.
    'chain-expiry': re.compile(
        r'^native_isolated_chain_degraded mapping=expired expired=true approval_gone=true '
        r'.*stored_before=true new_announces=0 rebound=true ',
        re.MULTILINE),
    # The IGD case must show a real discovery, a real mapping and a real cleanup.
    'upnp': re.compile(
        r'^native_mapping protocol=Upnp maps=(?!0\b|1\b)\d+ cleanup_attempts=(?!0\b)\d+ '
        r'control_sources=(?!0\b)\d+ scope_a=\d+ scope_b=\d+ mesh_cookie=\d+ '
        r'resources_rebound=true ',
        re.MULTILINE),
    # The degraded run proves a stable refusal and no stored record, never a chain success.
    'chain-degraded': re.compile(
        r'^native_isolated_chain_degraded dht=unreachable '
        r'code=(?:DHT_PUT_[A-Z0-9_]+|DISCOVERY_LOOKUP_EMPTY) announced=(?:true|false) '
        r'.*stored=false .*rebound=true ',
        re.MULTILINE),
}
DEFAULT_SUMMARY = re.compile(
    r'^native_mapping protocol=(?:NatPmp|Pcp) maps=\d+ .*resources_rebound=true ', re.MULTILINE)
SEALS = fcntl.F_SEAL_WRITE | fcntl.F_SEAL_GROW | fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_SEAL
# A stop is bounded twice: SIGTERM to the whole group, this much grace, then SIGKILL, then this
# much time for the group to leave the process table.
STOP_GRACE = 3.0
STOP_SETTLE = 1.0
# Linux PR_SET_CHILD_SUBREAPER / PR_GET_CHILD_SUBREAPER. Only the offline selfcheck turns the
# flag on, and it puts back whatever value it read there, never an assumed 0.
PR_SET_CHILD_SUBREAPER = 36
PR_GET_CHILD_SUBREAPER = 37


def require(value, message):
    if not value:
        raise RuntimeError(message)


def child_subreaper(enabled=None):
    """Read, or set, the reaper flag for orphaned descendants; return the value it replaced.

    Only the offline selfcheck uses this: an orphan that outlives its parent then turns up as our
    own child, so waitpid on a pid we already know can collect it instead of hoping init is quick.
    `enabled=None` only reads. The caller puts back the value it read, because the flag was not
    necessarily 0 when the selfcheck started; a real fixture run never touches it at all.
    """
    libc = ctypes.CDLL(None, use_errno=True)
    previous = ctypes.c_int(0)
    require(libc.prctl(PR_GET_CHILD_SUBREAPER, ctypes.byref(previous), 0, 0, 0) == 0,
            'child subreaper read')
    if enabled is None:
        return previous.value
    require(libc.prctl(PR_SET_CHILD_SUBREAPER, int(enabled), 0, 0, 0) == 0,
            'child subreaper control')
    return previous.value


def sha(data):
    return hashlib.sha256(data).hexdigest()


def private_bytes(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid()
                and stat.S_IMODE(info.st_mode) == 0o600, 'private file protection')
        require(info.st_size <= 4_194_304, 'private metadata size')
        with os.fdopen(os.dup(fd), 'rb') as reader:
            return reader.read()
    finally:
        os.close(fd)


def write_json(path, data):
    with path.open('x', encoding='utf-8') as output:
        json.dump(data, output, indent=2)
        output.write('\n')
    path.chmod(0o600)


def source_check(manifest):
    head = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
    require(head == manifest['base_head'], 'source HEAD changed')
    require(not subprocess.check_output(['git', 'status', '--porcelain', '--untracked-files=no'],
                                        cwd=ROOT), 'tracked source changes')
    require(1 <= len(manifest['files']) <= 128, 'source subset size')
    names = [entry['path'] for entry in manifest['files']]
    common = {'Cargo.toml', 'Cargo.lock', 'apps/mesh-lab/Cargo.toml',
              'apps/mesh-lab/src/permit.rs', 'apps/mesh-lab/src/connectivity/join_tests.rs',
              'crates/mesh-core/src/native.rs', 'mesh-lab/harness/native-mapping.py'}
    mapping = {'apps/mesh-lab/src/connectivity/mapping.rs',
               'apps/mesh-lab/src/connectivity/native_mapping_tests.rs',
               'apps/mesh-lab/src/native/mapping.rs', 'apps/mesh-lab/src/native/mapping/transport.rs',
               'crates/mesh-core/src/native/mapping.rs', 'vendor/portmapper/Cargo.toml',
               'vendor/portmapper/src/lib.rs', 'vendor/portmapper/src/mapping.rs',
               'vendor/portmapper/src/pcp.rs', 'vendor/portmapper/src/nat_pmp.rs'}
    dht = {'apps/mesh-lab/src/native/dht.rs', 'apps/mesh-lab/src/connectivity/dht.rs',
           'apps/mesh-lab/src/connectivity/discovery.rs',
           'apps/mesh-lab/src/connectivity/native_isolated_dht_tests.rs',
           'apps/mesh-lab/src/connectivity.rs', 'apps/mesh-lab/src/lib.rs',
           'vendor/mainline/Cargo.toml', 'vendor/mainline/src/rpc/socket.rs'}
    if manifest.get('case') in ('chain', 'chain-degraded', 'chain-expiry', 'chain-change',
                               'chain-recovery', 'chain-removed', 'chain-expired',
                               'chain-replay', 'chain-foreign'):
        required = common | mapping | dht
    elif manifest.get('case') in ISOLATED:
        required = common | dht
    else:
        required = common | mapping
    require(len(names) == len(set(names)) and required.issubset(names), 'essential source inputs omitted')
    for entry in manifest['files']:
        relative = Path(entry['path'])
        require(not relative.is_absolute() and '..' not in relative.parts, 'source path escape')
        path = ROOT / relative
        require(path.resolve().is_relative_to(ROOT) and not path.is_symlink(), 'source symlink escape')
        require(sha(path.read_bytes()) == entry['sha256'], 'source input changed')


def lead_seconds(grant, clock):
    # created_at is the effective window start; clock.json is the mint anchor.
    return grant['created_at'] - clock['wall']


def sampled_clock_check(grant, clock, now, steady, minimum=0):
    require(steady >= clock.get('last_monotonic', clock['monotonic'])
            and now >= clock.get('last_wall', clock['wall']), 'clock rollback')
    clock['last_monotonic'], clock['last_wall'] = steady, now
    start = clock['monotonic'] + lead_seconds(grant, clock)
    require(steady >= start and now >= grant['created_at'], 'authorization not yet effective')
    # A forward wall jump may reduce the grant, never extend the monotonic window.
    left = min(grant['expires_at'] - now, start + 90 - steady)
    require(left > minimum and left > 0, 'authorization window exhausted')
    return left


def receipt_order(report_mtime, receipt):
    # The operator writes the receipt after receiving the report; the reverse order is a
    # contradiction. Still only anomaly detection inside one UID trust boundary.
    require(report_mtime <= receipt['wall'], 'review receipt predates report')


def receipt_timing(receipt, grant, clock):
    require(set(receipt) == {'case', 'review_sha256', 'grant_sha256', 'source_sha256',
                             'wall', 'monotonic'}
            and type(receipt['wall']) in (int, float)
            and type(receipt['monotonic']) in (int, float), 'review receipt schema')
    require(clock['wall'] <= receipt['wall'] < grant['created_at']
            and clock['monotonic'] <= receipt['monotonic']
            < clock['monotonic'] + lead_seconds(grant, clock), 'review receipt timing')


def clock_check(grant, clock, minimum=0):
    return sampled_clock_check(grant, clock, time.time(), time.monotonic(), minimum)


def sealed_binary(path):
    require(hasattr(os, 'memfd_create') and os.execve in os.supports_fd, 'sealed fd execution unsupported')
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid(), 'artifact identity')
        with os.fdopen(os.dup(fd), 'rb') as reader:
            data = reader.read()
    finally:
        os.close(fd)
    require(data.startswith(b'\x7fELF'), 'artifact is not ELF')
    sealed = os.memfd_create('native-mapping-fixture', os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
    try:
        view = memoryview(data)
        while view:
            n = os.write(sealed, view)
            require(n > 0, 'short artifact write')
            view = view[n:]
        os.fchmod(sealed, 0o700)
        fcntl.fcntl(sealed, fcntl.F_ADD_SEALS, SEALS)
        require(fcntl.fcntl(sealed, fcntl.F_GET_SEALS) & SEALS == SEALS, 'artifact not sealed')
        os.lseek(sealed, 0, os.SEEK_SET)
        with os.fdopen(os.dup(sealed), 'rb') as reader:
            require(sha(reader.read()) == sha(data), 'sealed artifact mismatch')
        os.lseek(sealed, 0, os.SEEK_SET)
        return sealed, sha(data)
    except BaseException:
        os.close(sealed)
        raise



EXPECTED_RULES = {
    'output': [
        'ip saddr 11.0.0.1-11.0.0.3 udp sport { 6881, 6882, 6883 } ip daddr 11.0.0.1-11.0.0.3 '
        'udp dport { 6881, 6882, 6883 } counter accept',
        'ip saddr 11.0.0.1-11.0.0.3 udp sport { 47817, 47819, 47821, 47900-47915 } '
        'ip daddr 11.0.0.1-11.0.0.3 udp dport { 47817, 47819, 47821, 47900-47915 } counter accept',
        'ip saddr 11.0.0.1-11.0.0.3 ip daddr 11.0.0.3 udp dport 5351 counter accept',
        'ip saddr 11.0.0.3 udp sport 5351 ip daddr 11.0.0.1-11.0.0.3 counter accept',
        'counter drop',
    ],
    'input': [
        'ip saddr 11.0.0.3 udp sport 5351 ip daddr 11.0.0.1-11.0.0.3 counter accept',
        'ip saddr 11.0.0.1-11.0.0.3 ip daddr 11.0.0.3 udp dport 5351 counter accept',
        'ip saddr 11.0.0.1-11.0.0.3 udp sport { 6881, 6882, 6883 } ip daddr 11.0.0.1-11.0.0.3 '
        'udp dport { 6881, 6882, 6883 } counter accept',
        'ip saddr 11.0.0.1-11.0.0.3 udp sport { 47817, 47819, 47821, 47900-47915 } '
        'ip daddr 11.0.0.1-11.0.0.3 udp dport { 47817, 47819, 47821, 47900-47915 } counter accept',
        'counter drop',
    ],
    'forward': [],
}



# The IGD legs, in one place: the expected ruleset and the installed ruleset both read these, so a
# later change can never widen one without the other. Every leg is bidirectional because the node
# and the fixture live in the same namespace: each direction crosses both output and input.
UPNP_OUTPUT = [
    'ip saddr 11.0.0.1-11.0.0.3 ip daddr 239.255.255.250 udp dport 1900 counter accept',
    'ip saddr 11.0.0.3 udp sport 1900 ip daddr 11.0.0.1-11.0.0.3 counter accept',
    'ip saddr 11.0.0.1-11.0.0.3 ip daddr 11.0.0.3 udp dport 1900 counter accept',
    'ip saddr 11.0.0.1-11.0.0.3 ip daddr 11.0.0.3 tcp dport 49152 counter accept',
    'ip saddr 11.0.0.3 tcp sport 49152 ip daddr 11.0.0.1-11.0.0.3 counter accept',
]
UPNP_INPUT = [
    'ip saddr 11.0.0.1-11.0.0.3 ip daddr 239.255.255.250 udp dport 1900 counter accept',
    'ip saddr 11.0.0.3 udp sport 1900 ip daddr 11.0.0.1-11.0.0.3 counter accept',
    'ip saddr 11.0.0.1-11.0.0.3 ip daddr 11.0.0.3 udp dport 1900 counter accept',
    'ip saddr 11.0.0.1-11.0.0.3 ip daddr 11.0.0.3 tcp dport 49152 counter accept',
    'ip saddr 11.0.0.3 tcp sport 49152 ip daddr 11.0.0.1-11.0.0.3 counter accept',
]


def expected_rules(case):
    """The fixture ruleset for one case. UPnP needs its discovery and IGD HTTP legs; every other
    case keeps exactly the rules it always had."""
    rules = {name: list(lines) for name, lines in EXPECTED_RULES.items()}
    if case == 'upnp':
        rules['output'][-1:-1] = UPNP_OUTPUT
        rules['input'][-1:-1] = UPNP_INPUT
    return rules


TABLES = re.compile(r'table\s+(\w+)\s+(\w+)\s*\{')
COUNTERS = re.compile(r'counter packets \d+ bytes \d+')
CHAINS = re.compile(r'chain\s+(\w+)\s*\{')


def blocks(text, pattern):
    """Every `name { ... }` block of one kind, matched by brace depth."""
    found = {}
    for match in pattern.finditer(text):
        depth, body = 0, []
        for chunk in text[match.start():].splitlines():
            body.append(chunk)
            depth += chunk.count('{') - chunk.count('}')
            if depth == 0:
                break
        found.setdefault(match.group(1), []).append('\n'.join(body))
    return found


def chain_block(text, name):
    """One chain body, matched by brace depth so port sets do not end it early."""
    for match in re.finditer(rf'chain\s+{name}\s*\{{', text):
        depth, body = 0, []
        for line in text[match.start():].splitlines():
            body.append(line)
            depth += line.count('{') - line.count('}')
            if depth == 0:
                return '\n'.join(body)
    return None


def drop_packets(path, chain="output"):
    """Packets the given chain dropped, from a real counter line."""
    text = path.read_text()
    block = chain_block(text, chain) or ""
    match = re.search(r"counter packets (\d+) bytes \d+ drop", block)
    return int(match.group(1)) if match else 0


def check_ruleset(path, case='pmp'):
    """The read-back must be exactly one fixture table with the three expected chains."""
    # A real dump prints `counter packets N bytes M`; compare rule semantics, not the values.
    text = COUNTERS.sub('counter', path.read_text())
    tables = blocks(text, TABLES)
    require(all(len(v) == 1 for v in tables.values()) and sum(len(v) for v in tables.values()) == 1,
            'nftables table set')
    require(list(tables) == ['inet'], 'nftables table family')
    header = re.search(r'table\s+inet\s+(\w+)\s*\{', text)
    require(header is not None and header.group(1) == 'meshfixture', 'nftables table name')
    table = blocks(text, TABLES)['inet'][0]
    chains = blocks(table, CHAINS)
    expected = expected_rules(case)
    require(set(chains) == set(expected) and all(len(v) == 1 for v in chains.values()),
            'nftables chain set')
    for name, wanted in expected.items():
        block = chains[name][0]
        # nft prints the symbolic name for priority 0, so accept both spellings.
        header = re.search(rf'type filter hook {name} priority (0|filter); policy drop;', block)
        require(header is not None, f'nftables {name} policy')
        rules = [line.strip() for line in block.splitlines()
                 if line.strip() and line.strip() not in ('{', '}')
                 and not line.strip().startswith(('chain ', 'type '))]
        require(rules == list(wanted), f'nftables {name} rules')



def close_if_open(*fds):
    """Close every descriptor at most once; an already closed one is only a diagnostic."""
    for fd in fds:
        if fd is None:
            continue
        try:
            os.close(fd)
        except OSError:
            pass


class OwnedProcesses:
    """The processes we created, read one known /proc entry at a time.

    Membership never comes from a listing. The only seed is the leader we started, and every
    other member is a pid a known member reports in its own `children` field, so an unrelated
    process cannot enter the set. The only files read are /proc/<known pid>/stat and
    /proc/<known pid>/task/<known pid>/children; no directory is ever enumerated and no cmdline
    or environ is ever read.

    Identity is the pair (pid, starttime): a different start time proves the number was reused,
    so the reading is dropped instead of being attributed to our member. Identity is not what
    authorizes a signal; signals address the group only while the leader is unreaped.
    """

    # Field 22 of /proc/<pid>/stat, counted after the comm field and its closing paren.
    STARTTIME = 19

    def __init__(self, leader):
        self.pids = {leader}
        self.started = {}
        self.states = {}
        self.incomplete = set()

    def observe(self):
        """Refresh every known pid, then adopt the children of the ones still running."""
        # Rebuilt each round: a subtree stays unproven only while its owner can still be read,
        # so a member later proven gone also drops its `incomplete` entry.
        self.incomplete = set()
        for pid in sorted(self.pids):
            self.states[pid] = self.read_state(pid)
            if self.states[pid] == 'live':
                self.pids |= self._children(pid)
        return self.states

    def read_state(self, pid):
        """One known pid's state, from its own /proc entry and its own start time."""
        try:
            with open(f'/proc/{pid}/stat', 'rb') as handle:
                fields = handle.read().rsplit(b') ', 1)[-1].split()
        except FileNotFoundError:
            return 'gone'  # ENOENT: the kernel has no such process
        except OSError:
            return 'unknown'  # anything else proves nothing
        try:
            state, started = fields[0], int(fields[self.STARTTIME])
        except (IndexError, ValueError):
            return 'unknown'
        if self.started.setdefault(pid, started) != started:
            return 'gone'  # the number was reused: our member is gone
        return 'zombie' if state == b'Z' else 'live'

    def _children(self, pid):
        """The pids one known process reports as its children.

        The field is a kernel option; when it cannot be read the subtree of that process is
        unproven, so the pid is recorded instead of being treated as childless. A member can
        exit between the stat read above and this open, so the same pid is read once more
        first: an explicit gone is a fact, and only a pid still there keeps its subtree
        unproven.
        """
        try:
            with open(f'/proc/{pid}/task/{pid}/children', 'rb') as handle:
                return {int(entry) for entry in handle.read().split()}
        except (OSError, ValueError):
            self.states[pid] = self.read_state(pid)
            if self.states[pid] != 'gone':
                self.incomplete.add(pid)
            return set()

    def live(self):
        return {pid for pid, state in self.states.items() if state == 'live'}

    def zombies(self):
        return {pid for pid, state in self.states.items() if state == 'zombie'}


def reap_owned_zombies(zombies):
    """Collect the group zombies that are our own children.

    waitpid refuses every process that is not our child, so this ownership comes from the kernel
    rather than from a pid probe that cannot tell a zombie from a survivor.
    """
    reaped = []
    for pid in zombies:
        try:
            collected, _ = os.waitpid(pid, os.WNOHANG)
        except ChildProcessError:
            continue
        if collected:
            reaped.append(pid)
    return reaped


def stop_owned(process, record=None, grace=STOP_GRACE, settle=STOP_SETTLE):
    """Bounded stop of the owned process tree, and the facts it actually produced.

    SIGTERM to the group first, the grace second, SIGKILL only if the grace expires or a member
    survives. Both signals address the group id and are sent only while the leader is unreaped:
    the kernel keeps that number allocated to a zombie, and process, group and session ids share
    one number space, so the group addressed here is provably the one we started. Once the
    leader is out of the table the id may already be recycled, and this function only observes.

    SIGTERM still goes out when the leader is already a zombie, because known descendants may
    still sit in the group; `signals` therefore says what was delivered, never why the process
    stopped or that it shut down gracefully. Observation never leaves the owned tree, and an
    unproven cleanup is reported as such: a pid whose entry cannot be read is unknown rather
    than gone, and a subtree whose `children` field cannot be read is incomplete rather than
    empty. The facts cover the known process tree only (`observation_scope`), so
    `known_remaining` False means "no member we observed is left", never "the whole group is
    proven empty": descendants no known pid reports are outside this evidence
    (`descendant_coverage`), and the group being gone is only shown when the PID namespace is
    destroyed.
    """
    facts = {} if record is None else record
    pgid = process.pid
    tree = OwnedProcesses(pgid)
    facts.update(pgid=pgid, signals=[], escalated=False, reaped=process.returncode is not None,
                 known_remaining=None, observation_scope='known_process_tree',
                 descendant_coverage='not_proven', observed_pids=[],
                 group_zombies=[], reaped_zombies=[], group_unknown=[], group_incomplete=[])
    # The subtree is read while the leader can still answer for its children: after it exits,
    # only the pids already learned stay observable. A leader that is already a zombie answers
    # for nothing, so that path observes the leader alone.
    tree.observe()
    # Recorded before any signal: a leader somebody else reaped is gone, and a zombie still
    # anchors the group id but can no longer report descendants.
    facts['leader_state_at_entry'] = ('gone' if process.returncode is not None
                                      else tree.states.get(pgid, 'unknown'))

    def anchor():
        """Whether the group id is still provably the group we started.

        Only an unreaped leader keeps the number allocated. `gone` means somebody else collected
        it, and then the same number may already belong to an unrelated group.
        """
        return process.returncode is None and tree.states.get(pgid) != 'gone'

    def leader_gone():
        """Whether the leader exited. It stays unreaped, which is what keeps the anchor valid."""
        return process.returncode is not None or tree.states.get(pgid) in ('zombie', 'gone')

    def signal_group(number):
        try:
            os.killpg(pgid, number)
        except ProcessLookupError:
            return False
        facts['signals'].append(signal.Signals(number).name)
        return True

    if anchor():
        # start_new_session=True made the child a session and group leader; verify that instead
        # of trusting the comment, because a wrong group id would signal our own harness.
        try:
            require(os.getpgid(pgid) == pgid, 'stop target is not the child process group')
        except ProcessLookupError:
            pass  # exited in between; killpg below finds nothing and says so
        signal_group(signal.SIGTERM)
        deadline = time.monotonic() + grace
        while True:
            tree.observe()
            # The grace belongs to the whole tree, not only to the leader: a descendant that
            # answers TERM gets the same window before the escalation.
            if (leader_gone() and not tree.live()) or time.monotonic() >= deadline:
                break
            time.sleep(0.02)
        if anchor() and (not leader_gone() or tree.live()):
            # Still anchored, so this SIGKILL cannot land in a recycled group.
            facts['escalated'] = signal_group(signal.SIGKILL)
        deadline = time.monotonic() + settle
        while True:
            tree.observe()
            if leader_gone() and not tree.live():
                break
            if time.monotonic() >= deadline:
                break
            time.sleep(0.02)
        # Releasing the leader releases the anchor, so the single reap happens after the last
        # signal and nowhere else. The wait spends what is left of the settle deadline above,
        # which keeps the whole stop bounded by grace + settle. A leader already out of the
        # table was collected by somebody else: a wait would prove nothing, so it is not
        # claimed as our reap.
        if anchor():
            try:
                process.wait(timeout=max(0, deadline - time.monotonic()))
            except subprocess.TimeoutExpired:
                pass
            facts['reaped'] = process.returncode is not None
    tree.observe()
    zombies = sorted(pid for pid in tree.zombies() if pid != pgid)
    facts['reaped_zombies'] = reap_owned_zombies(zombies)
    facts['group_zombies'] = [pid for pid in zombies if pid not in facts['reaped_zombies']]
    facts['group_unknown'] = sorted(pid for pid, state in tree.states.items() if state == 'unknown')
    facts['group_incomplete'] = sorted(tree.incomplete)
    if tree.live():
        facts['known_remaining'] = True
    elif facts['group_unknown'] or facts['group_incomplete'] or facts['group_zombies']:
        # An unreadable entry and a zombie nobody here may collect are residual, not released.
        facts['known_remaining'] = None
    else:
        facts['known_remaining'] = False
    # What this evidence actually covers: an empty remainder is a statement about these pids.
    facts['observed_pids'] = sorted(tree.states)
    return facts


def bounded_process(argv, env, stdout, stderr, seconds, pass_fds=(), gate=None, watchdog=None,
                    before_gate=None, verify=None, verify_timeout=15, case='pmp',
                    stop_grace=STOP_GRACE, stop=None):
    process, pidfd, verify_write_extra = None, None, verify and verify[3]
    try:
        process = subprocess.Popen(argv, cwd=ROOT, env=env, stdout=stdout, stderr=stderr,
                                   start_new_session=True, close_fds=True, pass_fds=pass_fds)
        if verify is not None:
            # The child owns the write end now; keeping a copy open would hide EOF forever. Our
            # copy is closed here and dropped from the record, so no later branch closes it twice.
            os.close(verify_write_extra)
            verify_write_extra = None
            verify = (verify[0], verify[1], verify[2], None)
        # A runtime child waits on gate until this ownership check succeeds. The pidfd is a
        # handle on that one child: it neither stops the pid number from being reused nor
        # authorizes a group signal, so the stop below never relies on it.
        pidfd = os.pidfd_open(process.pid)
        if gate is not None:
            if before_gate is not None:
                before_gate()
            os.write(gate, b'go\n')
            os.close(gate)
            gate = None
            if verify is not None:
                path, handle, ready, _ = verify
                # The child writes the ruleset and only then signals readiness. The wait itself
                # is watched, so an expired window cannot be spent here.
                wait_until = time.monotonic() + verify_timeout
                while True:
                    if watchdog is not None:
                        watchdog()
                    if select.select([ready], [], [], 0.05)[0]:
                        break
                    if time.monotonic() >= wait_until:
                        raise RuntimeError('nftables dump not signalled')
                require(os.read(ready, 6) == b'ready\n', 'nftables dump not signalled')
                os.close(ready)
                # Closed and no longer ours: a failing ruleset check must not re-close the number.
                verify = (path, handle, None, None)
                check_ruleset(path, case)
                # Re-check the window after verification, immediately before the payload starts.
                if before_gate is not None:
                    before_gate()
                os.write(handle, b'go\n')
                os.close(handle)
                verify = None
        deadline = time.monotonic() + seconds
        while True:
            if watchdog is not None:
                watchdog()
            left = deadline - time.monotonic()
            if left <= 0:
                raise subprocess.TimeoutExpired(argv, seconds)
            # Observe the exit without collecting it: an unreaped leader keeps the group id ours,
            # so the cleanup below can still address the group it started. Nothing in this loop
            # may reap; the one wait on the leader happens in stop_owned.
            info = os.waitid(os.P_PID, process.pid, os.WEXITED | os.WNOWAIT | os.WNOHANG)
            if info is not None:
                # Same encoding wait() uses: the exit status, or the negated signal number.
                return info.si_status if info.si_code == os.CLD_EXITED else -info.si_status
            time.sleep(min(left, 0.1))
    finally:
        # Every descriptor this function opened is closed on both branches, and each exactly
        # once: the ownership moves into a local and the tracked name is cleared before the
        # close, so a close can never land on a number the kernel has already reused. The gate
        # and verify ends go first so a child blocked on them sees EOF.
        primary = sys.exc_info()[0]
        gate_end, gate = gate, None
        barrier, verify = (verify[1:] if verify is not None else ()), None
        close_if_open(gate_end, *barrier)
        facts = {} if stop is None else stop
        failure = None
        identity, pidfd = pidfd, None
        if process is not None:
            try:
                stop_owned(process, record=facts, grace=stop_grace)
            except BaseException as error:
                failure = error
        # The object is stopped before its identity handle is dropped.
        close_if_open(identity)
        # An incomplete or unproven cleanup is a failure, not a success with a note: only an
        # explicit known_remaining=false, with the leader really reaped, can pass. That pass
        # covers the known process tree; an empty process group is not what it shows.
        unproven = process is not None and (not facts.get('reaped')
                                            or facts.get('known_remaining') is not False)
        if failure is None and unproven:
            failure = RuntimeError(f'process group cleanup incomplete: {facts}')
        if failure is not None:
            if stop is not None:
                stop['cleanup_error'] = f'{type(failure).__name__}: {failure}'
            if primary is None:
                raise failure
            print(f'process cleanup failed: {type(failure).__name__}: {failure}',
                  file=sys.stderr)


def sync_directory(directory):
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def consume_grant(directory, digest):
    require(bool(re.fullmatch('[0-9a-f]{64}', digest)), 'grant digest format')
    require(not directory.is_symlink() and directory.stat().st_uid == os.getuid()
            and stat.S_IMODE(directory.stat().st_mode) == 0o700, 'grant registry protection')
    fd = os.open(directory / digest, os.O_WRONLY | os.O_CREAT | os.O_EXCL
                 | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        os.write(fd, b'consumed before build; never automatically remove\n')
        os.fsync(fd)
    finally:
        os.close(fd)
    sync_directory(directory)


def grant_registry():
    common = subprocess.check_output(['git', 'rev-parse', '--git-common-dir'], cwd=ROOT, text=True).strip()
    path = Path(common)
    if not path.is_absolute():
        path = ROOT / path
    directory = path.resolve() / 'native-mapping-consumed'
    directory.mkdir(mode=0o700, exist_ok=True)
    require(not directory.is_symlink() and directory.stat().st_uid == os.getuid()
            and stat.S_IMODE(directory.stat().st_mode) == 0o700, 'grant registry protection')
    # Always sync the parent, including when another process just created the registry.
    sync_directory(directory.parent)
    return directory


def run(args):
    os.umask(0o077)
    require(args.case in CASES, 'unknown case')
    directory = Path(args.directory).absolute()
    expected = ROOT / ('target/native-dht-fixture-qa' if args.case in ISOLATED
                       else 'target/native-mapping-fixture-qa')
    require(directory.resolve().is_relative_to(expected.resolve()) and directory.name == 'private', 'run directory')
    require(directory.is_dir() and not directory.is_symlink()
            and directory.stat().st_uid == os.getuid()
            and stat.S_IMODE(directory.stat().st_mode) == 0o700, 'private directory protection')
    manifest_raw = private_bytes(directory / 'source-manifest.json')
    manifest = json.loads(manifest_raw)
    require(manifest.get('case') in (None, args.case), 'source manifest case')
    manifest.setdefault('case', args.case)
    source_check(manifest)
    grant_raw = private_bytes(directory / 'authorization.json')
    grant = json.loads(grant_raw)
    require(set(grant) == {'version', 'purpose', 'source_manifest_sha256', 'created_at', 'expires_at',
                           'cleanup_id', 'public_dht', 'discovery_peers', 'gateway_mapping',
                           'isolated_dht'}, 'grant schema')
    require(type(grant['version']) is int and type(grant['created_at']) is int
            and type(grant['expires_at']) is int and grant['version'] == 1
            and grant['purpose'] == 'isolated_kernel_fixture_authorization'
            and grant['source_manifest_sha256'] == sha(manifest_raw)
            and grant['expires_at'] - grant['created_at'] == 90
            and grant['public_dht'] is False
            # Only the chain case pairs a mapping with the dynamic-peer role; every other isolated
            # case keeps that role off.
            and (grant['discovery_peers'] is False
                 or (args.case == 'chain' and grant['discovery_peers'] is True))
            and re.fullmatch('[0-9a-f]{32}', grant['cleanup_id']), 'grant identity')
    isolated = grant['isolated_dht']
    require(isinstance(isolated, list) and len(isolated) <= 3 and len(set(isolated)) == len(isolated)
            and all(re.fullmatch(r'11\.0\.0\.[1-3]:688[1-3]', address) for address in isolated),
            'isolated dht grant')
    if args.case in ('chain', 'chain-degraded', 'chain-expiry', 'chain-change',
                     'chain-recovery', 'chain-removed', 'chain-expired', 'chain-replay',
                     'chain-foreign'):
        # One grant enables both roles: the mapping legs and the isolated DHT targets.
        # The chain needs both roles at once: the publisher maps, the peer dials a discovered
        # address. That combination is an explicit authorization decision, so it is spelled out.
        require({'11.0.0.2:6881', '11.0.0.3:6882'} <= set(isolated)
                and grant['gateway_mapping'] == {'gateway': '11.0.0.3',
                                                 'mesh': '11.0.0.1:47817',
                                                 'protocols': ['nat-pmp'],
                                                 'upnp_http_ports': []}
                and not grant['public_dht'], 'chain grant')
    elif args.case in ISOLATED:
        require({'11.0.0.2:6881', '11.0.0.3:6882'} <= set(isolated)
                and grant['gateway_mapping'] is None
                and not grant['public_dht'] and not grant['discovery_peers'], 'isolated dht case')
    else:
        # Each wire case names exactly the protocol it exercises; the IGD case also names the one
        # HTTP port this fixture serves, so a grant cannot open a wider surface.
        protocol = {'pcp': 'pcp', 'pmp': 'nat-pmp', 'upnp': 'upnp'}[args.case]
        ports = [49_152] if args.case == 'upnp' else []
        require(not isolated
                and grant['gateway_mapping'] == {'gateway': '11.0.0.3', 'mesh': '11.0.0.1:47817',
                    'protocols': [protocol], 'upnp_http_ports': ports},
                'mapping grant')
    clock = json.loads(private_bytes(directory / 'clock.json'))
    require(type(clock.get('wall')) in (int, float) and type(clock.get('monotonic')) in (int, float),
            'clock schema')
    require(0 < lead_seconds(grant, clock) <= 1800, 'clock anchor mismatch')
    review_path = Path(args.review)
    review_raw = review_path.read_bytes()
    require(sha(review_raw) == args.review_sha256, 'review digest')
    review = json.loads(review_raw)
    require(review['decision'] == 'ACCEPT' and review['case'] == args.case
            and review['source_sha256'] == sha(manifest_raw)
            and review['grant_sha256'] == sha(grant_raw), 'independent review binding')
    # Review must be written after minting and before the window opens. This ordering
    # is attested by the reviewer's receipt, not proven by the runner: the reviewer and
    # operator share one UID, so no same-host check can be cryptographic.
    require(clock['wall'] <= review_path.stat().st_mtime <= grant['created_at'],
            'grant review not completed before window')
    receipt = json.loads(private_bytes(directory / 'review-receipt.json'))
    receipt_order(review_path.stat().st_mtime, receipt)
    require(receipt['case'] == args.case and receipt['review_sha256'] == sha(review_raw)
            and receipt['grant_sha256'] == sha(grant_raw)
            and receipt['source_sha256'] == sha(manifest_raw), 'review receipt binding')
    receipt_timing(receipt, grant, clock)
    clock_check(grant, clock)
    consume_grant(grant_registry(), sha(grant_raw))
    build_dir = directory / 'build'
    build_dir.mkdir(mode=0o700, exist_ok=True)
    require(not build_dir.is_symlink() and build_dir.stat().st_uid == os.getuid()
            and stat.S_IMODE(build_dir.stat().st_mode) == 0o700, 'private build target protection')
    scratch = directory / 'scratch'
    scratch.mkdir(mode=0o700)
    env = {k: v for k, v in os.environ.items() if not k.startswith('MESH_NATIVE_')}
    env['TMPDIR'] = str(scratch)
    env.update(CARGO_BUILD_JOBS='2', CARGO_INCREMENTAL='0', CARGO_PROFILE_DEV_DEBUG='0',
               CARGO_TARGET_DIR=str(build_dir), MESH_NATIVE_SOURCE_SHA256=sha(manifest_raw),
               MESH_NATIVE_REVIEW_SHA256=sha(review_raw), MESH_NATIVE_AUTHORIZATION_SHA256=sha(grant_raw),
               MESH_NATIVE_AUTHORIZATION_JSON=grant_raw.decode())
    argv = ['cargo', 'test', '-p', 'mesh-lab', '--lib', '--all-features', '--locked', '--offline',
            '--no-run', '--message-format=json']
    remaining = min(grant['created_at'] + 45 - time.time(),
                    clock['monotonic'] + lead_seconds(grant, clock) + 45 - time.monotonic())
    require(remaining > 0, 'build deadline')
    def build_watchdog():
        clock_check(grant, clock)
        require(time.time() < grant['created_at'] + 45
                and time.monotonic() < clock['monotonic'] + lead_seconds(grant, clock) + 45,
                'build deadline')
    with (directory / 'build.jsonl').open('xb') as out, (directory / 'build.stderr').open('xb') as err:
        code = bounded_process(argv, env, out, err, remaining, watchdog=build_watchdog)
    require(code == 0, 'fixture build failed')
    clock_check(grant, clock, 40)
    source_check(manifest)
    artifacts = []
    for line in (directory / 'build.jsonl').read_text().splitlines():
        item = json.loads(line)
        if (item.get('reason') == 'compiler-artifact' and item.get('executable')
                and item.get('target', {}).get('name') == 'mesh_lab' and item.get('profile', {}).get('test')):
            artifacts.append(item)
    require(len(artifacts) == 1, 'fixture artifact ambiguity')
    binary = Path(artifacts[0]['executable'])
    require(binary.resolve().is_relative_to(build_dir.resolve()), 'artifact outside private target')
    executable, digest = sealed_binary(binary)
    anchors = []
    gate_read = gate_write = verify_read = verify_write = None
    ready_read = ready_write = ruleset = post = None
    try:
        listed = subprocess.check_output([f'/proc/self/fd/{executable}', '--list'], pass_fds=(executable,),
                                         timeout=5, env=env, close_fds=True)
        expected_case = CASES[args.case]
        require(f'{expected_case}: test' in listed.decode(), 'exact fixture case absent')
        (directory / 'test-list.txt').write_bytes(listed)
        clock_check(grant, clock, 40)
        source_check(manifest)
        anchors = [os.open('/proc/thread-self/ns/' + n, os.O_RDONLY | os.O_CLOEXEC) for n in ('user', 'net')]
        user, net = [os.fstat(fd).st_ino for fd in anchors]
        require(user > 0 and net > 0, 'namespace anchors')
        launch_env = {k: v for k, v in env.items() if not k.startswith('MESH_NATIVE_')}
        launch_env.update(BEE_NATIVE_HOST_USERNS=str(user), BEE_NATIVE_HOST_NETNS=str(net))
        gate_read, gate_write = os.pipe2(os.O_CLOEXEC)
        verify_read, verify_write = os.pipe2(os.O_CLOEXEC)
        ready_read, ready_write = os.pipe2(os.O_CLOEXEC)
        ruleset_path = directory / 'nftables.ruleset'
        ruleset = os.open(ruleset_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC, 0o600)
        post_path = directory / 'nftables-after.ruleset'
        post = os.open(post_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC, 0o600)
        # The IGD legs exist only for the case that really serves an IGD.
        upnp_output = upnp_input = ''
        if args.case == 'upnp':
            upnp_output = ''.join(f'nft add rule inet meshfixture output {rule}\n'
                                  for rule in UPNP_OUTPUT)
            upnp_input = ''.join(f'nft add rule inet meshfixture input {rule}\n'
                                 for rule in UPNP_INPUT)
        setup = f'''set -euo pipefail
read -r permission <&{gate_read}
test "$permission" = go
ip link set lo up
ip addr add 11.0.0.1/32 dev lo
ip addr add 11.0.0.2/32 dev lo
ip addr add 11.0.0.3/32 dev lo
nft add table inet meshfixture
nft 'add chain inet meshfixture output {{ type filter hook output priority 0; policy drop; }}'
nft 'add chain inet meshfixture input {{ type filter hook input priority 0; policy drop; }}'
nft 'add chain inet meshfixture forward {{ type filter hook forward priority 0; policy drop; }}'
# DHT to DHT, Mesh to Mesh: both ends inside the same declared port set.
nft add rule inet meshfixture output ip saddr 11.0.0.1-11.0.0.3 udp sport {{ 6881, 6882, 6883 }} ip daddr 11.0.0.1-11.0.0.3 udp dport {{ 6881, 6882, 6883 }} counter accept
nft add rule inet meshfixture output ip saddr 11.0.0.1-11.0.0.3 udp sport {{ 47817, 47819, 47821, 47900-47915 }} ip daddr 11.0.0.1-11.0.0.3 udp dport {{ 47817, 47819, 47821, 47900-47915 }} counter accept
# The mapping client uses an ephemeral source port, so only the gateway leg is unconstrained there.
nft add rule inet meshfixture output ip saddr 11.0.0.1-11.0.0.3 ip daddr 11.0.0.3 udp dport 5351 counter accept
nft add rule inet meshfixture output ip saddr 11.0.0.3 udp sport 5351 ip daddr 11.0.0.1-11.0.0.3 counter accept
{upnp_output}nft add rule inet meshfixture output counter drop
nft add rule inet meshfixture input ip saddr 11.0.0.3 udp sport 5351 ip daddr 11.0.0.1-11.0.0.3 counter accept
nft add rule inet meshfixture input ip saddr 11.0.0.1-11.0.0.3 ip daddr 11.0.0.3 udp dport 5351 counter accept
nft add rule inet meshfixture input ip saddr 11.0.0.1-11.0.0.3 udp sport {{ 6881, 6882, 6883 }} ip daddr 11.0.0.1-11.0.0.3 udp dport {{ 6881, 6882, 6883 }} counter accept
nft add rule inet meshfixture input ip saddr 11.0.0.1-11.0.0.3 udp sport {{ 47817, 47819, 47821, 47900-47915 }} ip daddr 11.0.0.1-11.0.0.3 udp dport {{ 47817, 47819, 47821, 47900-47915 }} counter accept
{upnp_input}nft add rule inet meshfixture input counter drop
test -z "$(ip route show default)" || exit 91
test -z "$(ip -6 route show default)" || exit 92
nft list ruleset > /proc/self/fd/{ruleset}
printf 'ready\n' >&{ready_write}
read -r rules_ok <&{verify_read}
test "$rules_ok" = go
set +e
setpriv --bounding-set=-all --inh-caps=-all --ambient-caps=-all --no-new-privs python3 -c 'import os,sys; os.execve(int(sys.argv[1]), ["native-mapping", "--ignored", "--exact", sys.argv[2], "--nocapture", "--test-threads=1"], os.environ)' {executable} {expected_case}
payload_status=$?
nft list ruleset > /proc/self/fd/{post}
exit "$payload_status"
'''
        command = ['unshare', '--user', '--map-root-user', '--net', '--mount', '--pid', '--fork',
                   '--mount-proc', '--kill-child=KILL', 'bash', '-c', setup]
        write_json(directory / 'launch.json', {'case': args.case, 'source_sha256': sha(manifest_raw),
                   'grant_sha256': sha(grant_raw), 'review_sha256': sha(review_raw), 'artifact_sha256': digest,
                   'userns_anchor': user, 'netns_anchor': net, 'remaining': clock_check(grant, clock, 40),
                   'receipt_kind': 'operator machine launch checks, not independent security review',
                   'artifact_kind': 'same sealed memfd checked and executed'})
        with (directory / 'run.stdout').open('xb') as out, (directory / 'run.stderr').open('xb') as err:
            # A deadline hit spends the stop grace on top of the payload window, so the stop
            # budget is taken out here instead of overrunning the authorization span.
            allowance = min(35, clock_check(grant, clock) - 5 - STOP_GRACE - STOP_SETTLE)
            require(allowance > 0, 'launch deadline')
            stop = {}
            # Hand the pipe ends over to bounded_process, which closes them on both branches.
            owned_gate, gate_write = gate_write, None
            owned_verify = (ruleset_path, verify_write, ready_read, ready_write)
            verify_write = ready_read = ready_write = None
            code = bounded_process(command, launch_env, out, err, allowance,
                                   pass_fds=(executable, gate_read, ruleset, post, verify_read,
                                             owned_verify[3]),
                                   gate=owned_gate,
                                   watchdog=lambda: clock_check(grant, clock, 5),
                                   before_gate=lambda: clock_check(grant, clock, 40),
                                   verify=owned_verify,
                                   case=args.case, stop=stop)
        clock_check(grant, clock, 5)
        check_ruleset(directory / 'nftables.ruleset', args.case)
        # Counters come from the namespace after the payload, so they describe this run.
        check_ruleset(post_path, args.case)
        counters = [line.strip() for line in post_path.read_text().splitlines()
                    if 'counter' in line and ' drop' in line]
        dropped = {chain: drop_packets(post_path, chain) for chain in ("output", "input")}
        if args.case in ISOLATED:
            # The fixture sends one datagram the rules must drop; a zero here means the
            # OS-level evidence is missing, so the run cannot claim B-08.
            require(dropped["output"] >= 1, "nftables output did not drop the probe")
        output = ((directory / 'run.stdout').read_text(errors='replace') + '\n'
                  + (directory / 'run.stderr').read_text(errors='replace'))
        summary = SUMMARIES.get(args.case, DEFAULT_SUMMARY)
        observed = code == 0 and bool(summary.search(output))
        require(observed, 'case success summary missing')
        write_json(directory / 'result.json', {'case': args.case, 'exit_code': code,
                   'nftables_ruleset_sha256': sha((directory / 'nftables.ruleset').read_bytes()),
                   'nftables_after_sha256': sha(post_path.read_bytes()),
                   'nftables_drop_counters': counters,
                   'nftables_dropped': dropped,
                   'source_sha256': sha(manifest_raw), 'artifact_sha256': digest,
                   'fixture_launch_attempted': True, 'case_success_summary_observed': observed,
                   'remote_nat_delete_proven': False,
                   'process_stop': stop,
                   'private_scratch_retained': any(scratch.iterdir())})
        return code
    finally:
        # The parent's copies of every pipe end and file go here, on both branches.
        close_if_open(*anchors, ruleset, post, gate_read, gate_write, verify_read, verify_write,
                      ready_read, ready_write, executable)


def selfcheck():
    require(set(CASES) == {'pmp', 'pcp', 'upnp', 'dht', 'dht-empty', 'chain', 'chain-degraded',
                           'chain-expiry', 'chain-change', 'chain-recovery', 'chain-removed',
                           'chain-expired', 'chain-replay', 'chain-foreign'}, 'cases')
    fd = os.memfd_create('seal-selfcheck', os.MFD_ALLOW_SEALING)
    try:
        os.write(fd, b'not an authorization')
        fcntl.fcntl(fd, fcntl.F_ADD_SEALS, SEALS)
        try:
            os.write(fd, b'forbidden')
        except PermissionError:
            pass
        else:
            raise AssertionError('sealed inode remained writable')
    finally:
        os.close(fd)
    now, steady = time.time(), time.monotonic()
    require(clock_check({'created_at': now, 'expires_at': now + 90},
                        {'wall': now, 'monotonic': steady}, 40) > 40, 'valid clock window rejected')
    try:
        clock_check({'created_at': now, 'expires_at': now + 90},
                    {'wall': now, 'monotonic': steady, 'last_wall': now + 10})
    except RuntimeError:
        pass
    else:
        raise AssertionError('wall rollback accepted')
    for observed in (188, 185):
        try:
            sampled_clock_check({'created_at': 100, 'expires_at': 190},
                                {'wall': 100, 'monotonic': 50}, observed, 70, 5)
        except RuntimeError:
            pass
        else:
            raise AssertionError('forward jump/completion boundary accepted')
    # A pre-approved future window must refuse to build before it opens, and the
    # lead may never outlive the same 90 second authorization span.
    try:
        sampled_clock_check({'created_at': 160, 'expires_at': 250},
                            {'wall': 100, 'monotonic': 50}, 130, 60)
    except RuntimeError as error:
        require(str(error) == 'authorization not yet effective', 'early window error')
    else:
        raise AssertionError('authorization used before its window')
    # A lagging wall clock must not open the window on monotonic time alone.
    try:
        sampled_clock_check({'created_at': 160, 'expires_at': 250},
                            {'wall': 100, 'monotonic': 50}, 130, 180)
    except RuntimeError as error:
        require(str(error) == 'authorization not yet effective', 'lagging wall error')
    else:
        raise AssertionError('window opened on a lagging wall clock')
    grant_window = {'created_at': 200, 'expires_at': 290}
    mint = {'wall': 100, 'monotonic': 50}
    binding = {'case': 'pmp', 'review_sha256': 'a' * 64, 'grant_sha256': 'b' * 64,
               'source_sha256': 'c' * 64}
    receipt_timing({**binding, 'wall': 150, 'monotonic': 120}, grant_window, mint)
    for late in ({'wall': 200, 'monotonic': 150}, {'wall': 150, 'monotonic': 150},
                 {'wall': 99, 'monotonic': 120}):
        try:
            receipt_timing({**binding, **late}, grant_window, mint)
        except RuntimeError as error:
            require(str(error) == 'review receipt timing', 'receipt timing error')
        else:
            raise AssertionError('review receipt accepted outside its window')
    receipt_order(150, {**binding, 'wall': 150})
    try:
        receipt_order(190, {**binding, 'wall': 150})
    except RuntimeError as error:
        require(str(error) == 'review receipt predates report', 'receipt order error')
    else:
        raise AssertionError('report later than its receipt was accepted')
    try:
        receipt_timing({**binding, 'wall': 150}, grant_window, mint)
    except RuntimeError as error:
        require(str(error) == 'review receipt schema', 'receipt schema error')
    else:
        raise AssertionError('incomplete review receipt accepted')
    require(abs(lead_seconds({'created_at': 220, 'expires_at': 310},
                             {'wall': 100, 'monotonic': 50}) - 120) < 1e-6, 'lead arithmetic')
    require(abs(sampled_clock_check({'created_at': 220, 'expires_at': 310},
                                    {'wall': 100, 'monotonic': 50}, 221, 171) - 89) < 1e-6,
            'future window bound')
    with tempfile.TemporaryDirectory() as folder:
        base = Path(folder)
        digest = sha(b'non-authorizing selfcheck fixture')
        consume_grant(base, digest)
        try:
            consume_grant(base, digest)
        except FileExistsError:
            pass
        else:
            raise AssertionError('copied-directory grant replay was accepted')
        def competing_claim(_):
            try:
                consume_grant(base, sha(b'concurrent non-authorizing check'))
                return True
            except FileExistsError:
                return False
        with ThreadPoolExecutor(max_workers=2) as pool:
            require(sorted(pool.map(competing_claim, range(2))) == [False, True], 'concurrent replay')
        from unittest.mock import patch
        failed_digest = sha(b'non-authorizing directory sync failure')
        with patch(__name__ + '.sync_directory', side_effect=OSError('injected directory sync failure')):
            try:
                consume_grant(base, failed_digest)
            except OSError:
                pass
            else:
                raise AssertionError('directory sync failure ignored')
        require((base / failed_digest).is_file(), 'failed sync marker discarded')
        try:
            consume_grant(base, failed_digest)
        except FileExistsError:
            pass
        else:
            raise AssertionError('failed sync grant reused')
        scratch = base / 'scratch'
        scratch.mkdir(mode=0o700)
        marker = scratch / 'retained'
        def synthetic_wall_jump():
            if marker.exists():
                raise RuntimeError('selfcheck clock jump')
        clean_env = {k: v for k, v in os.environ.items() if not k.startswith('MESH_NATIVE_')}
        # Four offline paths of the verify barrier: release, silent exit, silent timeout, and a
        # ruleset that reads back wrong. No authorization and no network are involved.
        sample = 'table inet meshfixture {\n\tchain output {\n\t\ttype filter hook output priority 0; '
        rules = expected_rules('selfcheck')
        sample += 'policy drop;\n\t\t' + '\n\t\t'.join(rules['output'])
        sample += '\n\t}\n\tchain input {\n\t\ttype filter hook input priority 0; policy drop;\n\t\t'
        sample += '\n\t\t'.join(rules['input'])
        sample += '\n\t}\n\tchain forward {\n\t\ttype filter hook forward priority filter; policy drop;\n\t}\n}\n'
        child = ('import os,sys,time;mode=sys.argv[6];os.read(int(sys.argv[5]),3)\n'
                 'if mode=="missing": sys.exit(0)\n'
                 'if mode=="timeout": time.sleep(3)\n'
                 'data=open(sys.argv[2],"rb").read()\n'
                 'if mode=="invalid": data=b"not a ruleset"\n'
                 'if mode=="foreign": data=b"table inet other { " + data\n'
                 'if mode=="wider": data=data.replace(b"counter drop", '
                 'b"counter accept\\nip saddr 11.0.0.1 ip daddr 8.8.8.8 counter accept\\n'
                 'counter drop", 1)\n'
                 'os.write(int(sys.argv[1]),data);os.write(int(sys.argv[3]),b"ready\\n");'
                 'os.read(int(sys.argv[4]),3)')
        for mode, expected in (('ok', None), ('missing', 'nftables dump not signalled'),
                               ('timeout', 'nftables dump not signalled'), ('invalid', 'nftables'),
                               ('foreign', 'nftables'), ('wider', 'nftables')):
            ruleset = base / f'{mode}.ruleset'
            ruleset_fd = os.open(ruleset, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC, 0o600)
            sandbox = base / f'{mode}.txt'
            sandbox.write_text(sample)
            ready_read, ready_write = os.pipe2(os.O_CLOEXEC)
            gate_read, gate_write = os.pipe2(os.O_CLOEXEC)
            verify_read, verify_write = os.pipe2(os.O_CLOEXEC)
            try:
                with open(os.devnull, 'wb') as output:
                    try:
                        code = bounded_process(
                            [sys.executable, '-c', child, str(ruleset_fd), str(sandbox),
                             str(ready_write), str(verify_read), str(gate_read), mode],
                            clean_env, output, output, 10,
                            pass_fds=(ruleset_fd, ready_write, verify_read, gate_read),
                            gate=gate_write,
                            verify=(ruleset, verify_write, ready_read, ready_write),
                            verify_timeout=0.3 if mode == 'timeout' else 15)
                    except RuntimeError as error:
                        require(expected is not None and str(error).startswith(expected),
                                f'barrier {mode} rejected unexpectedly: {error}')
                    else:
                        require(expected is None and code == 0, f'barrier {mode} was accepted')
                # Neither the gate, nor the verify write end, nor the release reader may survive
                # the launch: a late payload would block on a writer that is already gone.
                for name, fd in (('gate', gate_write), ('verify', verify_write),
                                 ('ready', ready_read)):
                    try:
                        os.fstat(fd)
                    except OSError:
                        continue
                    raise AssertionError(f'barrier {mode} kept the {name} descriptor open')
            finally:
                close_if_open(ruleset_fd, ready_write, gate_read, verify_read)
        child = 'import pathlib,sys,time;pathlib.Path(sys.argv[1]).write_text("selfcheck");time.sleep(5)'
        clean_env['TMPDIR'] = str(scratch)
        with open(os.devnull, 'wb') as output:
            try:
                bounded_process([sys.executable, '-c', child, str(marker)], clean_env,
                                output, output, 2, watchdog=synthetic_wall_jump)
            except RuntimeError as error:
                require(str(error) == 'selfcheck clock jump', 'unexpected watchdog failure')
            else:
                raise AssertionError('runtime watchdog ignored')
        require(marker.is_file(), 'owned private scratch evidence missing')
        real_stop = stop_owned
        # The stop protocol, offline and bounded: pipes, markers and synthetic children only.
        # Every mode asserts the facts the stop reports, so a silent fallback to SIGKILL fails.
        def start_child(code):
            ready_read, ready_write = os.pipe2(os.O_CLOEXEC)
            process = subprocess.Popen([sys.executable, '-c', code, str(ready_write)], env=clean_env,
                                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                       close_fds=True, pass_fds=(ready_write,),
                                       start_new_session=True)
            close_if_open(ready_write)
            try:
                if not select.select([ready_read], [], [], 5)[0]:
                    stop_owned(process, grace=0.2, settle=1)
                    raise AssertionError('stop selfcheck child not ready')
                return process, os.read(ready_read, 64)
            finally:
                close_if_open(ready_read)

        term_marker = base / 'term-marker'
        process, ready = start_child(
            'import os,signal,sys,time\n'
            'def stop(*_):\n'
            f' fd = os.open({str(term_marker)!r}, os.O_WRONLY | os.O_CREAT)\n'
            ' os.write(fd, b"term")\n'
            ' os._exit(143)\n'
            'signal.signal(signal.SIGTERM, stop)\n'
            'os.write(int(sys.argv[1]), b"ready")\n'
            'time.sleep(30)\n')
        require(ready == b'ready', 'TERM selfcheck child not ready')
        facts, started = {}, time.monotonic()
        stop_owned(process, record=facts)
        require(facts['signals'] == ['SIGTERM'] and facts['escalated'] is False,
                f'answerable SIGTERM was escalated: {facts}')
        require(facts['reaped'] is True and facts['known_remaining'] is False,
                f'answerable child was not reaped: {facts}')
        require(facts['leader_state_at_entry'] == 'live' and facts['observed_pids'] == [process.pid]
                and facts['observation_scope'] == 'known_process_tree'
                and facts['descendant_coverage'] == 'not_proven',
                f'cleanup evidence scope was overstated: {facts}')
        require(term_marker.is_file(), 'SIGTERM handler never ran')
        require(time.monotonic() - started < STOP_GRACE, 'answerable stop was not prompt')

        process, ready = start_child(
            'import os,signal,sys,time\n'
            'signal.signal(signal.SIGTERM, signal.SIG_IGN)\n'
            'os.write(int(sys.argv[1]), b"ready")\n'
            'time.sleep(30)\n')
        require(ready == b'ready', 'ignoring selfcheck child not ready')
        facts, started = {}, time.monotonic()
        stop_owned(process, record=facts, grace=0.3, settle=3)
        elapsed = time.monotonic() - started
        require(facts['signals'] == ['SIGTERM', 'SIGKILL'] and facts['escalated'] is True,
                f'ignored SIGTERM was not escalated: {facts}')
        require(facts['reaped'] is True and facts['known_remaining'] is False,
                f'ignoring child outlived the stop: {facts}')
        require(0.3 <= elapsed < 5, f'ignoring stop was not bounded: {elapsed}')

        # The leader exits on SIGTERM while a same-group descendant ignores it; the descendant
        # must still be stopped, and the stop must say it escalated. The grandchild installs its
        # handler and answers over a pipe before the leader reports ready, so no signal can race
        # the handler. This check process is briefly the subreaper for that orphan, so its zombie
        # is collected by waitpid on the pid we already know instead of waiting for init.
        previous_subreaper = child_subreaper()
        child_subreaper(True)
        try:
            process, ready = start_child(
                'import os,signal,sys,time\n'
                'inner_read, inner_write = os.pipe()\n'
                'grandchild = os.fork()\n'
                'if grandchild == 0:\n'
                ' os.close(inner_read)\n'
                ' os.close(int(sys.argv[1]))\n'
                ' signal.signal(signal.SIGTERM, signal.SIG_IGN)\n'
                ' os.write(inner_write, b"armed")\n'
                ' os.close(inner_write)\n'
                ' time.sleep(30)\n'
                ' os._exit(0)\n'
                'os.close(inner_write)\n'
                'os.read(inner_read, 5)\n'
                'os.write(int(sys.argv[1]), str(grandchild).encode())\n'
                'time.sleep(30)\n')
            grandchild = int(ready)
            facts = {}
            stop_owned(process, record=facts, grace=0.3, settle=3)
        finally:
            child_subreaper(previous_subreaper)
        require(facts['reaped'] is True, f'selfcheck leader was not reaped: {facts}')
        require(facts['escalated'] is True and facts['signals'] == ['SIGTERM', 'SIGKILL'],
                f'same-group descendant was not stopped: {facts}')
        require(facts['known_remaining'] is False, f'same-group descendant survived: {facts}')
        require(facts['reaped_zombies'] == [grandchild],
                f'orphan descendant was not collected by its owner: {facts}')
        try:
            os.kill(grandchild, 0)
        except ProcessLookupError:
            pass
        else:
            raise AssertionError('descendant survived the group SIGKILL')

        # The owned tree is read one known entry at a time: a live child is live, a pid the
        # kernel does not have is gone, and a pid it will not show is unknown rather than gone.
        probe = subprocess.Popen([sys.executable, '-c', 'import time;time.sleep(30)'],
                                 env=clean_env, stdout=subprocess.DEVNULL,
                                 stderr=subprocess.DEVNULL, start_new_session=True)
        try:
            tree = OwnedProcesses(probe.pid)
            require(tree.observe()[probe.pid] == 'live' and tree.live() == {probe.pid},
                    'live child not observed')
            require(not tree.incomplete, 'live child reported no children field')
            absent = 1 << 30  # beyond PID_MAX_LIMIT, so this kernel cannot have it
            tree.pids.add(absent)
            require(tree.observe()[absent] == 'gone', 'absent pid was not reported as gone')
            real_open = open

            def unreadable(path, *args, **kwargs):
                if str(path).startswith(f'/proc/{probe.pid}/'):
                    raise PermissionError(13, 'injected denial')
                return real_open(path, *args, **kwargs)
            with patch(__name__ + '.open', unreadable, create=True):
                require(tree.observe()[probe.pid] == 'unknown',
                        'unreadable pid was reported as gone')

            def children_denied(path, *args, **kwargs):
                if str(path).endswith('/children'):
                    raise PermissionError(13, 'injected denial')
                return real_open(path, *args, **kwargs)
            with patch(__name__ + '.open', children_denied, create=True):
                tree.observe()
                require(tree.states[probe.pid] == 'live' and tree.incomplete == {probe.pid},
                        'unreadable children field was treated as childless')
            # A stale mark must not outlive the condition that caused it.
            tree.observe()
            require(not tree.incomplete, 'readable children field left a stale incomplete mark')
            # A member that exits between its stat read and its children read is proven gone by
            # re-reading its own entry, so it leaves no permanent incomplete mark.
            require(tree._children(absent) == set() and not tree.incomplete,
                    'children race on an absent pid was recorded as unproven')
        finally:
            stop_owned(probe, grace=0.3, settle=2)

        # After the leader is reaped its group id may be recycled, so the stop may only observe:
        # an already reaped leader produces no signal at all.
        process, ready = start_child('import os,sys;os.write(int(sys.argv[1]), b"ready")')
        require(ready == b'ready', 'exiting selfcheck child not ready')
        process.wait()
        facts = {}
        stop_owned(process, record=facts, grace=0.2, settle=1)
        require(facts['signals'] == [] and facts['escalated'] is False
                and facts['known_remaining'] is False, f'reaped leader was signalled: {facts}')
        # A pass only ever covers the pids it observed: a reaped leader leaves one pid of
        # evidence, so this false says nothing about the rest of the group.
        require(facts['leader_state_at_entry'] == 'gone' and facts['observed_pids'] == [process.pid]
                and facts['descendant_coverage'] == 'not_proven',
                f'reaped-leader evidence scope was overstated: {facts}')

        # A payload deadline keeps its own exception even when the stop had to escalate.
        facts = {}
        with open(os.devnull, 'wb') as output:
            started = time.monotonic()
            try:
                bounded_process([sys.executable, '-c', 'import signal,time;'
                                 'signal.signal(signal.SIGTERM, signal.SIG_IGN);time.sleep(30)'],
                                clean_env, output, output, 0.3, stop_grace=0.3, stop=facts)
            except subprocess.TimeoutExpired:
                pass
            else:
                raise AssertionError('expiry was not reported')
            require(time.monotonic() - started < 5, 'expiry stop was not bounded')
        require(facts['escalated'] is True and facts['reaped'] is True,
                f'expiry stop facts: {facts}')
        require(facts['known_remaining'] is False, f'expiry left the group behind: {facts}')

        # A child that only waits for EOF must get it: the harness may not keep a copy of the
        # write end, or a wedged payload would leave the verify barrier blocked forever.
        read_end, write_end = os.pipe2(os.O_CLOEXEC)
        ready_read, ready_write = os.pipe2(os.O_CLOEXEC)
        verify_read, verify_write = os.pipe2(os.O_CLOEXEC)
        with open(os.devnull, 'wb') as output:
            started = time.monotonic()
            code = bounded_process(
                [sys.executable, '-c', 'import os,sys;os.read(int(sys.argv[1]),1)', str(read_end)],
                clean_env, output, output, 5, pass_fds=(read_end,),
                verify=(base / 'eof.ruleset', verify_write, ready_read, write_end))
            require(code == 0, 'EOF selfcheck child did not finish')
            require(time.monotonic() - started < 2, 'harness held the verify write end open')
        close_if_open(read_end, ready_write, verify_read)

        # An incomplete cleanup must fail closed instead of returning success, and it must not
        # replace the primary exception that is already in flight. Only an explicit false may
        # pass: an unproven cleanup (None) is not a success either.
        def stop_reporting(remaining):
            def injected(process, record=None, **kwargs):
                real_stop(process, record=record, **kwargs)
                if record is not None:
                    record['known_remaining'] = remaining
            return injected

        for remaining in (True, None):
            with patch(__name__ + '.stop_owned', stop_reporting(remaining)):
                facts = {}
                with open(os.devnull, 'wb') as output:
                    try:
                        bounded_process([sys.executable, '-c', 'pass'], clean_env, output,
                                        output, 5, stop_grace=0.2, stop=facts)
                    except RuntimeError as error:
                        require(str(error).startswith('process group cleanup incomplete'),
                                'incomplete cleanup was rewritten')
                    else:
                        raise AssertionError('incomplete cleanup was reported as success')
                require(facts.get('cleanup_error', '').startswith('RuntimeError'),
                        'incomplete cleanup left no diagnostic')
                facts = {}
                with open(os.devnull, 'wb') as output:
                    try:
                        bounded_process([sys.executable, '-c', 'import signal,time;'
                                         'signal.signal(signal.SIGTERM, signal.SIG_IGN);'
                                         'time.sleep(30)'], clean_env, output, output, 0.2,
                                        stop_grace=0.2, stop=facts)
                    except subprocess.TimeoutExpired:
                        pass
                    except Exception as error:
                        raise AssertionError(
                            f'incomplete cleanup replaced the expiry: {error!r}') from None
                    else:
                        raise AssertionError('expiry was swallowed by an incomplete cleanup')
                require(facts.get('cleanup_error', '').startswith('RuntimeError'),
                        'incomplete cleanup left no diagnostic on the timeout path')

        # A failing stop keeps the outcome in flight and leaves its own trace; on a successful
        # run the same failure may not be reported as success.
        def failing_stop(process, record=None, **kwargs):
            real_stop(process, record=record, **kwargs)
            raise OSError('injected stop failure')

        with patch(__name__ + '.stop_owned', failing_stop):
            facts = {}
            with open(os.devnull, 'wb') as output:
                try:
                    bounded_process([sys.executable, '-c', 'import time;time.sleep(30)'], clean_env,
                                    output, output, 0.2, stop_grace=0.2, stop=facts)
                except subprocess.TimeoutExpired:
                    pass
                except Exception as error:
                    raise AssertionError(f'stop failure replaced the expiry: {error!r}') from None
                else:
                    raise AssertionError('expiry was swallowed by a failed stop')
            require(facts.get('cleanup_error', '').startswith('OSError'),
                    'failed stop left no diagnostic')
            with open(os.devnull, 'wb') as output:
                try:
                    bounded_process([sys.executable, '-c', 'pass'], clean_env, output, output, 5,
                                    stop_grace=0.2)
                except OSError as error:
                    require(str(error) == 'injected stop failure', 'stop failure was rewritten')
                else:
                    raise AssertionError('failed stop was reported as success')
    print('selfcheck passed; no grant minted, no fixture or network executed')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--selfcheck', action='store_true')
    parser.add_argument('--case', choices=sorted(CASES))
    parser.add_argument('--directory')
    parser.add_argument('--review')
    parser.add_argument('--review-sha256')
    args = parser.parse_args()
    if args.selfcheck:
        selfcheck()
        return 0
    require(all((args.case, args.directory, args.review, args.review_sha256)), 'explicit grant review required')
    return run(args)


if __name__ == '__main__':
    try:
        sys.exit(main())
    except Exception as error:
        # Never print authorization payloads or arbitrary JSON/parser exceptions.
        print(f'fixture runner failed closed: {type(error).__name__}', file=sys.stderr)
        if os.environ.get('MESH_RUNNER_DEBUG'):
            import traceback
            traceback.print_exc()
        # Private diagnostics never turn an unsuccessful launch into an I/O result.
        try:
            if '--directory' in sys.argv:
                path = Path(sys.argv[sys.argv.index('--directory') + 1]).absolute()
                roots = [ROOT / 'target/native-mapping-fixture-qa',
                         ROOT / 'target/native-dht-fixture-qa']
                if (any(path.resolve().is_relative_to(r.resolve()) for r in roots)
                        and path.name == 'private' and not path.is_symlink()
                        and path.stat().st_uid == os.getuid()
                        and stat.S_IMODE(path.stat().st_mode) == 0o700):
                    write_json(path / 'failure.json', {'status': 'NOT_COMPLETE',
                        'failure_type': type(error).__name__, 'native_io_result': 'not inferred',
                        'private_scratch_retained': (path / 'scratch').exists()})
        except Exception:
            pass
        sys.exit(125)
