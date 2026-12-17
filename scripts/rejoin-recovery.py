#!/usr/bin/env python3
"""Owned loopback rejoin coordinator; default is a pure fake-I/O selfcheck.

Preparation code is not execution approval. The caller must freeze inputs, obtain
one-time B approval and independently supervise the owned session for 180 seconds.
No TUN, keeper, Native, public network or user credential input is used here.
"""

import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import queue
import re
import select
import signal
import stat
import sys
import time

ROOT = Path(__file__).absolute().parent.parent
SCRIPT = ROOT / 'scripts/rejoin-recovery.py'
BASE = ROOT / '.artifacts/rejoin-recovery-qa'
HELPER = 'rejoin::tests::owned_recovery::owned_rejoin_helper'
PREFIX = b'BEE_REJOIN_EVENT '
MAX_LINE = 64 * 1024
# BUNDLE_PREFIX (6 + PROOF_LEN 348 + TICKET_LEN 163 + 4) + MAX_SNAPSHOT
# (4 * 1024 * 1024 + 128), matching the pinned Rust wire layout exactly.
MAX_BUNDLE = 4_194_953
CASES = ('stale_s0', 'missing_ipam', 'corrupt_management', 'mixed')
FILES = frozenset((
    'identity', 'ticket', 'member.sequence', 'member.sequence.auth',
    'member.sequence.management-mode', 'management.state', 'management.state.ipam',
    'service/service.sequence', 'service/service.state',
))
SOURCES = (
    'scripts/rejoin-recovery.py', 'scripts/recovery-drill.py', 'scripts/netns-tcp-lab.py',
    'scripts/toml_config.py',
    'crates/bee-provision/src/rejoin/mod.rs', 'crates/bee-node/src/rejoin/tests.rs',
    'crates/bee-node/src/rejoin/tests/owned_recovery.rs',
    'crates/bee-provision/src/rejoin/persist.rs', 'crates/bee-provision/src/rejoin/issuer.rs',
    'crates/bee-node/src/service.rs', 'crates/bee-node/src/service/registry.rs',
    'crates/bee-node/src/service/persistence.rs', 'crates/bee-local-config/src/service_store.rs',
    'crates/bee-node/src/management.rs', 'crates/bee-local-config/src/management_store.rs',
    'crates/bee-local-config/src/journal.rs',
    'crates/bee-local-config/src/authorization.rs', 'crates/bee-node/src/lib.rs',
    'crates/bee-core/src/membership.rs',
    'crates/bee-core/src/management.rs',
    'crates/bee-core/src/management/state.rs',
    'crates/bee-core/src/service/registry.rs',
)
JOB_KEYS = frozenset(('role', 'private', 'case', 'parent_ns', 'work_end_ns',
                      'cleanup_end_ns', 'case_end_ns'))
VERDICTS = dict(zip(CASES, ('stale', 'missing_ipam', 'corrupt_management',
                           'mixed_manifest_rejected')))
ERRORS = {'stale_s0': None, 'missing_ipam': 'IPAM_STATE_REQUIRED',
          'corrupt_management': 'MANAGEMENT_STATE_CORRUPT', 'mixed': None}
EVENT_KEYS = {
    'old_s0_closed': ('head', 'service_count'), 'old_s1_closed': ('head',),
    'serving': (), 'stopped': (),
    'issued': ('head', 'new_node', 'bundle_sha256'), 'case_accepted': (),
    'old_checked': ('verdict', 'old_runtime_started', 'observed_error', 'head'),
    'request_ready': ('request_sha256', 'new_node'),
    'case_done': ('head', 'new_node', 'experiment_executed'),
}

# Fixed local import only. Do not change A.Actor.wait or broaden A's protocol.
sys.dont_write_bytecode = True
_spec = importlib.util.spec_from_file_location('bee_recovery_a', ROOT / 'scripts/recovery-drill.py')
A = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(A)
Failure = A.Failure
require = A.require
Runner = A.Runner
Actor = A.Actor
namespace_facts = A.namespace_facts
private_propagation = A.private_propagation
protected = A.protected
ancestors = A.ancestors
digest = A.digest
ENV = {key: value for key, value in A.ENV.items()
       if key not in ('BEE_REJOIN_RECOVERY_JOB', 'MESH_RECOVERY_FIXTURE')}


def deadline(end_ns):
    require(time.monotonic_ns() < end_ns, 'ABSOLUTE_DEADLINE_EXPIRED')


def budget(end_ns):
    deadline(end_ns)
    return (end_ns - time.monotonic_ns()) / 1_000_000_000


def set_io(end_ns):
    A.IO_DEADLINE = end_ns / 1_000_000_000
    deadline(end_ns)


def exact(value, keys, code):
    require(type(value) is dict and set(value) == set(keys), code)


def hex_hash(value):
    return type(value) is str and re.fullmatch('[0-9a-f]{64}', value) is not None


def array(value, length):
    return (type(value) is list and len(value) == length
            and all(type(item) is int and 0 <= item <= 255 for item in value))


def head(value):
    exact(value, ('height', 'id', 'digest'), 'INVALID_HEAD_KEYS')
    require(type(value['height']) is int and 0 <= value['height'] < 2 ** 64
            and array(value['id'], 32) and array(value['digest'], 32), 'INVALID_HEAD')
    return value


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, 'DUPLICATE_JSON_KEY')
        result[key] = value
    return result


def decode(data):
    require(len(data) <= MAX_LINE, 'JSON_SIZE_LIMIT')
    try:
        return json.loads(data, object_pairs_hook=unique_object,
                          parse_constant=lambda value: (_ for _ in ()).throw(
                              Failure('NONFINITE_JSON_NUMBER')))
    except (ValueError, UnicodeError):
        raise Failure('INVALID_JSON') from None


def read_json(path):
    meta = protected(path)
    require(meta.st_size <= MAX_LINE, 'JSON_SIZE_LIMIT')
    with path.open('rb') as stream:
        data = stream.read(MAX_LINE + 1)
    A.check_deadline()
    require(len(data) == meta.st_size, 'PRIVATE_FILE_CHANGED_DURING_READ')
    return decode(data)


def save(path, value):
    A.save(path, value)
    protected(path)


def private_path(value):
    require(type(value) is str, 'INVALID_PRIVATE_PATH')
    path = Path(value)
    A.lexical(path)
    require(str(path) == value and path.parent.parent == BASE and path.name == 'private',
            'DEDICATED_PRIVATE_DIRECTORY_REQUIRED')
    require(re.fullmatch('[A-Za-z0-9][A-Za-z0-9_-]{0,79}', path.parent.name),
            'INVALID_RUN_NAME')
    return path


def validate_job(job, path, now_ns):
    exact(job, JOB_KEYS, 'INVALID_JOB_KEYS')
    private = private_path(job['private'])
    exact(job['parent_ns'], ('user', 'net', 'mnt'), 'INVALID_NAMESPACE_KEYS')
    require(all(type(value) is int and value > 0 for value in job['parent_ns'].values()),
            'INVALID_NAMESPACE_ANCHORS')
    require(job['role'] in ('producer', 'case'), 'INVALID_JOB_ROLE')
    work, cleanup = job['work_end_ns'], job['cleanup_end_ns']
    require(type(work) is int and type(cleanup) is int and 0 < work < cleanup
            and cleanup - work == 15_000_000_000, 'INVALID_GLOBAL_DEADLINES')
    require(now_ns < work and cleanup - now_ns <= 180_000_000_000,
            'INVALID_JOB_CLOCK_BOUNDARY')
    if job['role'] == 'producer':
        require(job['case'] is None and job['case_end_ns'] is None
                and path == private / 'producer-job.json', 'INVALID_PRODUCER_JOB')
    else:
        case = job['case']
        require(type(case) is str and case in CASES
                and path == private / 'cases' / case / 'job.json', 'INVALID_CASE_JOB')
        end = job['case_end_ns']
        require(type(end) is int and now_ns < end <= work
                and end - now_ns <= 20_000_000_000, 'INVALID_CASE_DEADLINE')
    return private


def make_job(private, role, case, ns, work, cleanup, case_end=None):
    return {'role': role, 'private': str(private), 'case': case, 'parent_ns': ns,
            'work_end_ns': work, 'cleanup_end_ns': cleanup, 'case_end_ns': case_end}


def validate_entries(rows, expected=None, missing=False):
    require(type(rows) is dict and set(rows) == FILES - ({'management.state.ipam'} if missing else set()),
            'MANIFEST_FILE_SET_MISMATCH')
    for row in rows.values():
        exact(row, ('kind', 'uid', 'mode', 'nlink', 'size', 'sha256'),
              'MANIFEST_ENTRY_KEYS')
        require(all(type(row[key]) is int for key in ('uid', 'mode', 'nlink'))
                and row['kind'] == 'regular' and row['uid'] == os.geteuid()
                and row['mode'] == 0o600 and row['nlink'] == 1,
                'MANIFEST_UNSAFE_FILE')
        require(type(row['size']) is int and 0 < row['size'] <= 32 * 1024 * 1024
                and hex_hash(row['sha256']), 'MANIFEST_INVALID_ENTRY')
    require(rows['member.sequence']['size'] == 168
            and rows['service/service.sequence']['size'] == 166,
            'MANIFEST_SEQUENCE_SIZE_MISMATCH')
    if expected is not None:
        require(rows == expected, 'MANIFEST_CONTENT_MISMATCH')


def manifest(directory, expected=None, missing=False):
    """Exactly nine files and two directories; never a general tree walker."""
    rows = {}
    for relative in ('.', 'service'):
        parent = directory / relative
        protected(parent, directory=True)
        names = set()
        with os.scandir(parent) as children:
            for child in children:
                A.check_deadline()
                require(len(names) < 9, 'MANIFEST_ENTRY_LIMIT')
                names.add(child.name)
        wanted = ({'identity', 'ticket', 'member.sequence', 'member.sequence.auth',
                   'member.sequence.management-mode', 'management.state', 'management.state.ipam', 'service'}
                  if relative == '.' else {'service.sequence', 'service.state'})
        if missing and relative == '.':
            wanted = wanted - {'management.state.ipam'}
        require(names == wanted, 'MANIFEST_DIRECTORY_SET_MISMATCH')
    for name in sorted(FILES - ({'management.state.ipam'} if missing else set())):
        path = directory / name
        meta = protected(path)
        require(0 < meta.st_size <= 32 * 1024 * 1024, 'MANIFEST_FILE_SIZE_LIMIT')
        rows[name] = {'kind': 'regular', 'uid': meta.st_uid,
                      'mode': stat.S_IMODE(meta.st_mode), 'nlink': meta.st_nlink,
                      'size': meta.st_size, 'sha256': digest(path)}
    validate_entries(rows, expected, missing)
    return rows


def fingerprint(directory, rows):
    # Reuse A's full device/inode/mtime/ctime readback, separate from copy equality.
    return A.tree_identity(directory, rows)


def copy_snapshot(source, target, rows):
    manifest(source, rows)
    A.make_directory(target)
    A.make_directory(target / 'service')
    for name in sorted(rows):
        A.check_deadline()
        with (source / name).open('rb') as incoming:
            with (target / name).open('xb') as outgoing:
                os.chmod(target / name, 0o600)
                while True:
                    A.check_deadline()
                    block = incoming.read(1024 * 1024)
                    A.check_deadline()
                    if not block:
                        break
                    outgoing.write(block)
                outgoing.flush()
                os.fsync(outgoing.fileno())
        A.validate_copy_identity((target / name).lstat(), (source / name).lstat())
    manifest(target, rows)


def validate_injection(case, rows, expected, s0):
    require(type(case) is str and case in CASES, 'UNKNOWN_CASE')
    missing = case == 'missing_ipam'
    validate_entries(rows, missing=missing)
    target = {'missing_ipam': 'management.state.ipam', 'corrupt_management': 'management.state',
              'mixed': 'member.sequence'}.get(case)
    for name, row in rows.items():
        if name != target:
            require(row == expected[name], 'UNINTENDED_CASE_MUTATION')
        elif case == 'corrupt_management':
            require(row['size'] == expected[name]['size']
                    and row['sha256'] != expected[name]['sha256'], 'INJECTION_NOT_PRESENT')
        elif case == 'mixed':
            require(row == s0[name] and row != expected[name], 'MIXED_INJECTION_NOT_PRESENT')
    if case == 'mixed':
        try:
            validate_entries(rows, expected)
        except Failure as error:
            require(str(error) == 'MANIFEST_CONTENT_MISMATCH', 'WRONG_MIXED_REJECTION')
        else:
            raise Failure('MIXED_SNAPSHOT_ACCEPTED')
    elif case == 'stale_s0':
        validate_entries(rows, expected)


def verify_corruption(live, source):
    """Only byte 120 may differ, and it must be the specified XOR, not a repair."""
    position = 0
    with live.open('rb') as actual, source.open('rb') as original:
        while True:
            A.check_deadline()
            left, right = actual.read(1024 * 1024), original.read(1024 * 1024)
            A.check_deadline()
            require(len(left) == len(right), 'CORRUPTION_SIZE_MISMATCH')
            if not left:
                break
            if position <= 120 < position + len(right):
                changed = bytearray(right)
                changed[120 - position] ^= 0x80
                require(left == changed, 'CORRUPTION_NOT_EXACT_XOR')
            else:
                require(left == right, 'CORRUPTION_NOT_EXACT_XOR')
            position += len(right)
    require(position > 120, 'INJECTION_TARGET_EMPTY')


def prepare_copy(private, case, expected):
    case_dir = private / 'cases' / case
    A.make_directory(case_dir)
    snapshot = 'S0' if case == 'stale_s0' else 'S1'
    live = case_dir / 'live'
    copy_snapshot(private / 'snapshots' / snapshot, live, expected[snapshot])
    if case == 'missing_ipam':
        (live / 'management.state.ipam').unlink()
    elif case == 'corrupt_management':
        with (live / 'management.state').open('r+b') as stream:
            stream.seek(120)
            byte = stream.read(1)
            require(len(byte) == 1, 'INJECTION_TARGET_EMPTY')
            stream.seek(120)
            stream.write(bytes([byte[0] ^ 0x80]))
            stream.flush()
            os.fsync(stream.fileno())
    elif case == 'mixed':
        with (live / 'member.sequence').open('r+b') as outgoing:
            outgoing.write((private / 'snapshots/S0/member.sequence').read_bytes())
            outgoing.truncate()
            outgoing.flush()
            os.fsync(outgoing.fileno())
    rows = manifest(live, missing=case == 'missing_ipam')
    validate_injection(case, rows, expected[snapshot], expected['S0'])
    if case == 'corrupt_management':
        verify_corruption(live / 'management.state', private / 'snapshots/S1/management.state')
    return case_dir


def validate_event(row):
    require(type(row) is dict and type(row.get('event')) is str
            and row['event'] in EVENT_KEYS, 'UNKNOWN_EVENT')
    event = row['event']
    exact(row, ('event', 'case', *EVENT_KEYS[event]), 'INVALID_EVENT_KEYS')
    require(row['case'] is None or (type(row['case']) is str and row['case'] in CASES),
            'INVALID_EVENT_CASE')
    if 'head' in row and row['head'] is not None:
        head(row['head'])
    if event in ('old_s0_closed', 'old_s1_closed', 'issued', 'case_done'):
        require(row['head'] is not None, 'EVENT_HEAD_REQUIRED')
    if event == 'old_s0_closed':
        require(type(row['service_count']) is int and row['service_count'] == 2,
                'OLD_SERVICE_COUNT_MISMATCH')
    if event in ('issued', 'request_ready', 'case_done'):
        require(array(row['new_node'], 32), 'INVALID_NEW_NODE')
    if event == 'issued':
        require(hex_hash(row['bundle_sha256']), 'INVALID_BUNDLE_HASH')
    if event == 'request_ready':
        require(hex_hash(row['request_sha256']), 'INVALID_REQUEST_HASH')
    if event == 'case_done':
        require(row['experiment_executed'] is True, 'EXPERIMENT_NOT_EXECUTED')
    if event == 'old_checked':
        case = row['case']
        require(case in CASES and row['verdict'] == VERDICTS[case]
                and row['old_runtime_started'] is (case == 'stale_s0')
                and row['observed_error'] == ERRORS[case], 'OLD_CHECK_MISMATCH')
        require((row['head'] is not None) is (case == 'stale_s0'),
                'OLD_CHECK_HEAD_MISMATCH')
    return row


def framework_line(line):
    """Libtest text is private transport noise, never a successful experiment."""
    text = line.decode('utf-8', errors='strict').strip()
    return (not text or text in ('running 1 test', 'ok', 'FAILED')
            or re.fullmatch(r'test ' + re.escape(HELPER) + r' \.\.\.(?: ok| FAILED)?', text)
            or re.fullmatch(r'test result: (?:ok|FAILED)\. 1 passed; 0 failed; 0 ignored; '
                            r'0 measured; [0-9]+ filtered out; finished in [0-9.]+s', text))


def waiting_controller(actor):
    require(not actor.reader_failed and actor.process.poll() is None,
            'CASE_CONTROLLER_EXITED_DURING_EXCHANGE')
    # No case event is legal between request_ready and bundle_ready. Drain only
    # bounded transport noise; reject premature completion instead of saving it.
    while True:
        try:
            line = actor.lines.get_nowait()
        except queue.Empty:
            return
        require(line is not None, 'CASE_CONTROLLER_EXITED_DURING_EXCHANGE')
        require(not line.startswith(PREFIX), 'CASE_EVENT_BEFORE_BUNDLE')
        require(framework_line(line), 'UNEXPECTED_CHILD_TEXT')


class Events:
    """B-only fixed-prefix reader over A.Actor.lines, with no renewed deadline."""

    def __init__(self, actor, order, end_ns, framework=False):
        self.actor = actor
        self.order = tuple(order)
        self.end_ns = end_ns
        self.framework = framework
        self.index = 0
        self.eof = False

    def next(self, monitor=None):
        require(self.index < len(self.order), 'EXTRA_EVENT')
        while True:
            deadline(self.end_ns)
            require(not self.actor.reader_failed, 'CHILD_READER_FAILED')
            if monitor is not None:
                waiting_controller(monitor)
            try:
                line = self.actor.lines.get(timeout=min(0.05, budget(self.end_ns)))
            except queue.Empty:
                continue
            require(line is not None, 'CHILD_EXIT_BEFORE_EVENT')
            deadline(self.end_ns)
            if not line.startswith(PREFIX):
                require(self.framework and framework_line(line), 'UNEXPECTED_CHILD_TEXT')
                continue
            require(len(line) <= MAX_LINE and line.endswith(b'\n'), 'EVENT_LINE_LIMIT')
            row = validate_event(decode(line[len(PREFIX):]))
            require((row['event'], row['case']) == self.order[self.index],
                    'EVENT_ORDER_OR_CASE_MISMATCH')
            self.index += 1
            deadline(self.end_ns)
            return row

    def finish(self):
        require(self.index == len(self.order), 'INCOMPLETE_EVENT_SEQUENCE')
        require(self.actor.exited(timeout=budget(self.end_ns)) == 0,
                'HELPER_UNCLEAN_EXIT')
        while not self.eof:
            deadline(self.end_ns)
            try:
                line = self.actor.lines.get_nowait()
            except queue.Empty:
                raise Failure('MISSING_READER_EOF') from None
            if line is None:
                self.eof = True
            else:
                require(not line.startswith(PREFIX), 'EXTRA_EVENT')
                require(self.framework and framework_line(line), 'UNEXPECTED_CHILD_TEXT')
        require(not self.actor.forced_termination and not self.actor.reader_failed,
                'FORCED_OR_READER_FAILURE')
        deadline(self.end_ns)


def send(actor, value, end_ns):
    deadline(end_ns)
    allowed = {'advance': ('op',), 'frozen': ('op',), 'stop': ('op',),
               'issue': ('op', 'case'), 'case_done': ('op', 'case'),
               'bundle_ready': ('op',)}
    require(type(value) is dict and value.get('op') in allowed, 'UNKNOWN_COMMAND')
    exact(value, allowed[value['op']], 'INVALID_COMMAND_KEYS')
    if 'case' in value:
        require(value['case'] in CASES, 'INVALID_COMMAND_CASE')
    data = (json.dumps(value, separators=(',', ':')) + '\n').encode()
    require(len(data) <= MAX_LINE, 'COMMAND_SIZE_LIMIT')
    require(actor.process.poll() is None, 'COMMAND_CHILD_ALREADY_EXITED')
    actor.process.stdin.write(data)
    actor.process.stdin.flush()
    deadline(end_ns)


def receive_bundle(end_ns):
    data = bytearray()
    descriptor = sys.stdin.fileno()
    while b'\n' not in data:
        deadline(end_ns)
        ready, _, _ = select.select([descriptor], [], [], budget(end_ns))
        require(ready, 'BUNDLE_COMMAND_DEADLINE')
        block = os.read(descriptor, MAX_LINE + 1 - len(data))
        deadline(end_ns)
        require(block, 'COMMAND_EOF')
        data.extend(block)
        require(len(data) <= MAX_LINE, 'COMMAND_SIZE_LIMIT')
    # There is exactly one command for this controller, never a pipelined job.
    require(data.count(b'\n') == 1 and data.endswith(b'\n'), 'EXTRA_CASE_COMMAND')
    command = decode(data)
    exact(command, ('op',), 'INVALID_COMMAND_KEYS')
    require(command['op'] == 'bundle_ready', 'UNEXPECTED_CASE_COMMAND')


def no_extra_case_command():
    descriptor = sys.stdin.fileno()
    ready, _, _ = select.select([descriptor], [], [], 0)
    if ready:
        require(not os.read(descriptor, 1), 'EXTRA_CASE_COMMAND')


def emit(row):
    validate_event(row)
    data = PREFIX + json.dumps(row, separators=(',', ':')).encode() + b'\n'
    require(len(data) <= MAX_LINE, 'EVENT_LINE_LIMIT')
    sys.stdout.buffer.write(b'\n' + data)
    sys.stdout.buffer.flush()


def source_hashes():
    rows = {}
    for name in SOURCES:
        path = ROOT / name
        ancestors(path.parent)
        meta = path.lstat()
        require(stat.S_ISREG(meta.st_mode) and meta.st_uid == os.geteuid()
                and not meta.st_mode & 0o022, 'UNSAFE_SOURCE_FILE')
        rows[name] = digest(path)
    return rows


def source_pin(rows):
    require(type(rows) is dict and set(rows) == set(SOURCES)
            and all(hex_hash(value) for value in rows.values()), 'INVALID_SOURCE_PINS')
    return hashlib.sha256(json.dumps(rows, sort_keys=True,
                                     separators=(',', ':')).encode()).hexdigest()


def validate_pins(pins):
    exact(pins, ('binary', 'binary_sha256', 'source_sha256'), 'INVALID_EXECUTION_PINS')
    binary = Path(pins['binary'])
    A.pinned(binary, pins['binary_sha256'])
    source_pin(pins['source_sha256'])
    require(source_hashes() == pins['source_sha256'], 'SOURCE_CHANGED')
    return binary


def helper(runner, binary, job_path, label):
    return runner.actor([str(binary), '--exact', HELPER, '--nocapture', '--test-threads=1'],
                        label, {**ENV, 'BEE_REJOIN_RECOVERY_JOB': str(job_path)})


def case_order(case):
    return tuple((event, case) for event in ('old_checked', 'request_ready', 'case_done'))


def producer_order():
    return (('old_s0_closed', None), ('old_s1_closed', None), ('serving', None),
            *tuple(pair for case in CASES for pair in (('issued', case),
                                                      ('case_accepted', case))),
            ('stopped', None))


def verify_old(row, expected):
    if row['case'] == 'stale_s0':
        require(row['head'] == expected, 'STALE_COPY_HEAD_MISMATCH')


def validate_worker_result(result, done, old):
    exact(result, ('case', 'head', 'new_node', 'experiment_executed', 'old_verdict'),
          'INVALID_WORKER_RESULT_KEYS')
    require(result == {**{key: value for key, value in done.items() if key != 'event'},
                       'old_verdict': old['verdict']}, 'WORKER_RESULT_MISMATCH')


def case_child(job_path):
    # --case-job is also how A.Actor recognizes controller cleanup ordering.
    A.lexical(job_path)
    ancestors(job_path.parent)
    job = read_json(job_path)
    private = validate_job(job, job_path, time.monotonic_ns())
    require(job['role'] == 'case', 'CASE_ROLE_REQUIRED')
    ancestors(private)
    protected(private.parent, directory=True)
    protected(private, directory=True)
    case = job['case']
    case_dir = private / 'cases' / case
    protected(case_dir, directory=True)
    end, cleanup = job['case_end_ns'], job['cleanup_end_ns']
    set_io(end)
    A.arm()
    signal.setitimer(signal.ITIMER_REAL, budget(cleanup))
    runner = Runner(case_dir, end / 1e9, cleanup / 1e9)
    result = {'status': 'FAIL', 'case': case, 'owners': [], 'cleanup_errors': []}
    done = None
    pins = None
    try:
        pins = read_json(private / 'execution-pins.json')
        binary = validate_pins(pins)
        ns = namespace_facts(runner)
        require(ns['user'] == job['parent_ns']['user']
                and ns['net'] == job['parent_ns']['net']
                and ns['mnt'] != job['parent_ns']['mnt'], 'CASE_NAMESPACE_MISMATCH')
        private_propagation(runner)
        expected = {name: read_json(private / 'snapshots' / (name + '-manifest.json'))
                    for name in ('S0', 'S1')}
        snapshot = 'S0' if case == 'stale_s0' else 'S1'
        live, original = case_dir / 'live', private / 'fixture/old'
        ancestors(live)
        before, intended = protected(original, True), protected(live, True)
        A.validate_copy_identity(intended, before)
        rows = manifest(live, missing=case == 'missing_ipam')
        validate_injection(case, rows, expected[snapshot], expected['S0'])
        if case == 'corrupt_management':
            verify_corruption(live / 'management.state', private / 'snapshots/S1/management.state')
        for name in rows:
            A.validate_copy_identity((live / name).lstat(), (original / name).lstat())
        runner.run(['mount', '--bind', str(live), str(original)], 'bind-case-copy')
        mounted = protected(original, True)
        require((mounted.st_dev, mounted.st_ino) == (intended.st_dev, intended.st_ino),
                'CASE_BIND_INODE_MISMATCH')
        require(original.resolve() == original, 'OLD_REALPATH_CHANGED')
        result['bind_target_is_case_copy'] = True
        # Only now start Rust: no mount/setns inside a threaded libtest process.
        worker = helper(runner, binary, job_path, 'case-worker')
        events = Events(worker, case_order(case), end, framework=True)
        old = events.next()
        heads = read_json(private / 'heads.json')
        verify_old(old, heads['S0'])
        emit(old)
        request = events.next()
        emit(request)
        receive_bundle(end)
        send(worker, {'op': 'bundle_ready'}, end)
        done = events.next()
        require(done['new_node'] == request['new_node'], 'CASE_IDENTITY_CHANGED')
        events.finish()
        no_extra_case_command()
        validate_worker_result(read_json(case_dir / 'worker-result.json'), done, old)
        if case == 'missing_ipam':
            require(not os.path.lexists(live / 'management.state.ipam'), 'MISSING_IPAM_RECREATED')
        result.update({'status': 'EXPECTED', 'old_checked': old, 'request_ready': request,
                       'case_done': done, 'worker_exit': 0})
        deadline(end)
    except BaseException as error:
        A.IO_DEADLINE = cleanup / 1e9
        A.private_failure(case_dir)
        result['error'] = str(error) if isinstance(error, Failure) else 'INTERNAL_CASE_ERROR'
    finally:
        result['owners'], result['cleanup_errors'] = runner.cleanup()
        try:
            set_io(cleanup)
            if pins is not None:
                validate_pins(pins)
        except BaseException:
            result['cleanup_errors'].append('FINAL_PIN_CHECK_FAILED')
        result['no_known_live_process'] = all(row['exit'] is not None
                                              for row in result['owners'])
        if (result['cleanup_errors'] or not result['no_known_live_process']
                or any(row['exit'] is not None and row['exit'] < 0
                       for row in result['owners'])):
            result['status'] = 'FAIL'
        save(case_dir / 'case-result.json', result)
    deadline(end)
    require(not runner.cleanup_signals, 'SIGNAL_DURING_FINAL_READBACK')
    A.arm()
    if result['status'] == 'EXPECTED':
        # Parent sees completion only after normal worker exit, owned cleanup and evidence.
        emit(done)
        deadline(end)
        signal.setitimer(signal.ITIMER_REAL, 0)
        return 0
    return 1


def new_private(path):
    private_path(str(path))
    ancestors(ROOT)
    for parent in (ROOT / '.artifacts', BASE):
        if not os.path.lexists(parent):
            A.make_directory(parent)
        ancestors(parent)
    require(not os.path.lexists(path.parent), 'FRESH_RUN_DIRECTORY_REQUIRED')
    A.make_directory(path.parent)
    A.make_directory(path)
    ancestors(path)
    return path


def verify_request(private, case, request):
    path = private / 'exchange' / case / 'request.bin'
    require(protected(path).st_size == 196, 'REQUEST_SIZE_MISMATCH')
    require(digest(path) == request['request_sha256'], 'REQUEST_HASH_MISMATCH')


def verify_exchange(private, case, request, issued):
    exchange = private / 'exchange' / case
    ancestors(exchange)
    bundle_path = exchange / 'bundle.bin'
    verify_request(private, case, request)
    size = protected(bundle_path).st_size
    require(0 < size <= MAX_BUNDLE, 'BUNDLE_SIZE_LIMIT')
    require(digest(bundle_path) == issued['bundle_sha256'], 'BUNDLE_HASH_MISMATCH')
    row = read_json(exchange / 'issued.json')
    exact(row, ('case', 'request_sha256', 'bundle_sha256', 'bundle_bytes', 'new_public',
                'new_node', 'head', 'old_was_valid', 'wall'), 'INVALID_ISSUED_KEYS')
    require(row['case'] == case and row['request_sha256'] == request['request_sha256']
            and row['bundle_sha256'] == issued['bundle_sha256']
            and type(row['bundle_bytes']) is int and row['bundle_bytes'] == size
            and row['new_node'] == issued['new_node'] == request['new_node']
            and array(row['new_public'], 32) and row['head'] == issued['head']
            and row['old_was_valid'] is (case == CASES[0])
            and type(row['wall']) is int and row['wall'] > 0, 'ISSUED_METADATA_MISMATCH')
    return row


def execute(args):
    started = time.monotonic_ns()
    work, cleanup = started + 165_000_000_000, started + 180_000_000_000
    set_io(work)
    A.arm()
    signal.setitimer(signal.ITIMER_REAL, budget(cleanup))
    private = new_private(args.directory)
    runner = Runner(private, work / 1e9, cleanup / 1e9)
    report = {
        'status': 'BLOCKED', 'scope': 'B owned loopback recovery and fresh-identity rejoin',
        'experiment_executed': False, 'safe_rejoin_proven': False,
        'native_acceptance': False, 'tun_tested': False, 'data_delivery_tested': False,
        'physical_acceptance': False, 'production_acceptance': False,
        'exhaustive_resource_audit': False, 'cases': {},
        'original_unchanged': False, 'snapshots_unchanged': False,
        'inode_mtime_ctime_unchanged': False,
    }
    expected, identities, evidence = {}, {}, {}
    pins = None
    attempted = False

    def retain(path, value):
        save(path, value)
        evidence[str(path.relative_to(private))] = digest(path)

    try:
        require(Path.cwd() == ROOT and ROOT.resolve() == ROOT, 'CURRENT_SOURCE_ROOT_REQUIRED')
        sources = source_hashes()
        require(hex_hash(args.source_sha256) and source_pin(sources) == args.source_sha256,
                'SOURCE_PIN_MISMATCH')
        pins = {'binary': str(args.binary),
                'binary_sha256': A.pinned(args.binary, args.binary_sha256),
                'source_sha256': sources}
        retain(private / 'execution-pins.json', pins)
        report.update({'source_sha256': sources, 'binary_sha256': pins['binary_sha256'],
                       'source_manifest_sha256': args.source_sha256,
                       'binary_argv': [str(args.binary), '--exact', HELPER,
                                       '--nocapture', '--test-threads=1']})
        ns = namespace_facts(runner)
        private_propagation(runner)
        runner.run(['ip', 'link', 'set', 'lo', 'up'], 'controller-lo')
        for name in ('snapshots', 'cases', 'new', 'exchange'):
            A.make_directory(private / name)
        for case in CASES:
            A.make_directory(private / 'exchange' / case)
        producer_path = private / 'producer-job.json'
        job = make_job(private, 'producer', None, ns, work, cleanup)
        validate_job(job, producer_path, time.monotonic_ns())
        retain(producer_path, job)
        report['status'] = 'FAIL'
        attempted = True
        # A failed attempt is still execution; completion is reported only by status/case results.
        report['experiment_executed'] = True
        producer = helper(runner, args.binary, producer_path, 'producer')
        events = Events(producer, producer_order(), work, framework=True)
        s0 = events.next()
        original = private / 'fixture/old'
        expected['S0'] = manifest(original)
        copy_snapshot(original, private / 'snapshots/S0', expected['S0'])
        identities['snapshots/S0'] = fingerprint(private / 'snapshots/S0', expected['S0'])
        retain(private / 'snapshots/S0-manifest.json', expected['S0'])
        send(producer, {'op': 'advance'}, work)
        s1 = events.next()
        require(s1['head']['height'] == s0['head']['height'] + 1
                and s1['head']['id'] != s0['head']['id']
                and s1['head']['digest'] != s0['head']['digest'], 'S1_DID_NOT_ADVANCE')
        expected['S1'] = manifest(original)
        require(expected['S0']['member.sequence'] != expected['S1']['member.sequence'],
                'SEQUENCE_DID_NOT_ADVANCE')
        copy_snapshot(original, private / 'snapshots/S1', expected['S1'])
        identities['fixture/old'] = fingerprint(original, expected['S1'])
        identities['snapshots/S1'] = fingerprint(private / 'snapshots/S1', expected['S1'])
        retain(private / 'snapshots/S1-manifest.json', expected['S1'])
        retain(private / 'immutable-tree-evidence.json', identities)
        heads = {'S0': s0['head'], 'S1': s1['head']}
        retain(private / 'heads.json', heads)
        protected(private / 'fixture', directory=True)
        protected(private / 'fixture/root.state')
        protected(private / 'fixture/facts.json')
        # Facts are opaque public producer metadata, not an alternate source of secrets.
        read_json(private / 'fixture/facts.json')
        evidence['fixture/facts.json'] = digest(private / 'fixture/facts.json')
        send(producer, {'op': 'frozen'}, work)
        events.next()
        previous = s1['head']
        new_nodes = set()
        for case in CASES:
            case_end = min(work, time.monotonic_ns() + 20_000_000_000)
            set_io(case_end)
            case_dir = prepare_copy(private, case, expected)
            path = case_dir / 'job.json'
            job = make_job(private, 'case', case, ns, work, cleanup, case_end)
            validate_job(job, path, time.monotonic_ns())
            retain(path, job)
            controller = runner.actor(
                ['unshare', '--mount', '--', sys.executable, '-B', str(SCRIPT),
                 '--case-job', str(path)], case + '-controller')
            case_events = Events(controller, case_order(case), case_end, framework=True)
            old = case_events.next()
            verify_old(old, s0['head'])
            request = case_events.next()
            verify_request(private, case, request)
            identity = bytes(request['new_node'])
            require(identity not in new_nodes, 'REUSED_NEW_IDENTITY')
            new_nodes.add(identity)
            send(producer, {'op': 'issue', 'case': case}, case_end)
            # Do not wait for controller exit: it is waiting for this live-session bundle.
            # Poll its health during producer exchange and keep the SAME case deadline.
            events.end_ns = case_end
            issued = events.next(monitor=controller)
            metadata = verify_exchange(private, case, request, issued)
            delta = 2 if case == CASES[0] else 1
            require(issued['head']['height'] == previous['height'] + delta,
                    'ISSUER_HEAD_SEQUENCE_MISMATCH')
            root_issued = digest(private / 'fixture/root.state')
            waiting_controller(controller)
            send(controller, {'op': 'bundle_ready'}, case_end)
            done = case_events.next()
            require(done['head'] == issued['head'] and done['new_node'] == request['new_node'],
                    'CASE_PROOF_OR_IDENTITY_MISMATCH')
            case_events.finish()
            result = read_json(case_dir / 'case-result.json')
            exact(result, ('status', 'case', 'owners', 'cleanup_errors',
                           'bind_target_is_case_copy', 'old_checked', 'request_ready',
                           'case_done', 'worker_exit', 'no_known_live_process'),
                  'INVALID_CASE_RESULT_KEYS')
            require(result['case'] == case, 'CASE_RESULT_NAME_MISMATCH')
            require(result.get('status') == 'EXPECTED' and not result.get('cleanup_errors')
                    and result.get('no_known_live_process') is True
                    and result.get('old_checked') == old
                    and result.get('request_ready') == request
                    and result.get('case_done') == done
                    and result.get('bind_target_is_case_copy') is True
                    and result.get('worker_exit') == 0, 'CASE_RESULT_MISMATCH')
            require(result.get('owners') and all(row['exit'] == 0
                    and not row['forced_termination'] for row in result['owners']),
                    'CASE_OWNED_SHUTDOWN_MISSING')
            require(digest(private / 'fixture/root.state') == root_issued,
                    'CLIENT_CHANGED_TRUSTED_ROOT')
            report['cases'][case] = {**result, 'issued': metadata,
                                     'case_end_ns': case_end}
            send(producer, {'op': 'case_done', 'case': case}, case_end)
            events.next()
            deadline(case_end)
            previous = issued['head']
            set_io(work)
            events.end_ns = work
            manifest(original, expected['S1'])
        require(tuple(report['cases']) == CASES, 'INCOMPLETE_CASE_SET')
        send(producer, {'op': 'stop'}, work)
        events.next()
        events.finish()
        report['producer_exit'] = 0
        report['status'] = 'SCOPED_REJOIN_RECOVERY_PASS'
        deadline(work)
    except BaseException as error:
        A.IO_DEADLINE = cleanup / 1e9
        A.private_failure(private)
        report['error'] = str(error) if isinstance(error, Failure) else 'INTERNAL_REJOIN_ERROR'
        code = report['error']
        if attempted or any(token in code for token in ('DEADLINE', 'INTERRUPTED', 'PIN_',
                                                        'SOURCE_CHANGED', 'SHA256_MISMATCH')):
            report['status'] = 'FAIL'
    finally:
        report['owners'], report['cleanup_errors'] = runner.cleanup()
        try:
            set_io(cleanup)
            for name, rows in expected.items():
                manifest(private / 'snapshots' / name, rows)
            if 'S1' in expected:
                manifest(private / 'fixture/old', expected['S1'])
                report['original_unchanged'] = True
            for name, identity in identities.items():
                rows = expected['S1' if name == 'fixture/old' else Path(name).name]
                directory = private / name
                require(fingerprint(directory, rows) == identity, 'IMMUTABLE_TREE_CHANGED')
            require(all(digest(private / path) == value for path, value in evidence.items()),
                    'EVIDENCE_CHANGED')
            report['snapshots_unchanged'] = set(expected) == {'S0', 'S1'}
            report['inode_mtime_ctime_unchanged'] = set(identities) == {
                'fixture/old', 'snapshots/S0', 'snapshots/S1'}
            report['evidence_sha256'] = evidence
            if pins is not None:
                validate_pins(pins)
                report['source_sha256_after'] = source_hashes()
                report['binary_sha256_after'] = digest(args.binary)
                require(report['source_sha256_after'] == pins['source_sha256']
                        and report['binary_sha256_after'] == pins['binary_sha256'],
                        'FINAL_PIN_MISMATCH')
        except BaseException:
            report['cleanup_errors'].append('IMMUTABLE_EVIDENCE_OR_PIN_CHECK_FAILED')
        # Also recover failed controllers' retained owned-process records. A failure
        # must not disappear merely because it preceded the parent's normal read.
        for case in CASES:
            path = private / 'cases' / case / 'case-result.json'
            try:
                if case not in report['cases'] and os.path.lexists(path):
                    report['cases'][case] = read_json(path)
            except BaseException:
                report['cleanup_errors'].append('CASE_EVIDENCE_READBACK_FAILED')
        owners = report['owners'] + [owner for result in report['cases'].values()
                                      for owner in result.get('owners', [])]
        report['no_known_live_process'] = all(row['exit'] is not None for row in owners)
        if runner.cleanup_signals:
            report['cleanup_errors'].append('SIGNAL_DURING_FINAL_READBACK')
        if (report['cleanup_errors'] or not report['no_known_live_process']
                or any(row['exit'] is not None and row['exit'] < 0 for row in owners)):
            report['status'] = 'FAIL'
        if report['status'] == 'SCOPED_REJOIN_RECOVERY_PASS' and not all((
                report['original_unchanged'], report['snapshots_unchanged'],
                report['inode_mtime_ctime_unchanged'], report['producer_exit'] == 0)):
            report['status'] = 'FAIL'
        require(not runner.cleanup_signals, 'SIGNAL_DURING_FINAL_READBACK')
        A.arm()
        save(private.parent / 'result.json', report)
    deadline(cleanup)
    # Detailed metadata and every libtest/raw line remain under the protected run.
    print(json.dumps({'status': report['status'], 'result': str(private.parent / 'result.json'),
                      'experiment_executed': report['experiment_executed'],
                      'safe_rejoin_proven': False}))
    deadline(cleanup)
    signal.setitimer(signal.ITIMER_REAL, 0)
    return 0 if report['status'] == 'SCOPED_REJOIN_RECOVERY_PASS' else 1


def selfcheck():
    """Fake queues, streams, metadata and clocks only; no disk writes or children."""
    import io
    from types import SimpleNamespace
    from unittest.mock import patch

    tests = []

    def rejected(name, call, code):
        try:
            call()
        except Failure as error:
            require(str(error) == code, 'SELFCHECK_WRONG_FAILURE_' + name.upper())
        else:
            raise Failure('SELFCHECK_ACCEPTED_' + name.upper())
        tests.append(name + '_rejected')

    rows = {name: {'kind': 'regular', 'uid': os.geteuid(), 'mode': 0o600,
                   'nlink': 1, 'size': 166, 'sha256': 'a' * 64} for name in FILES}
    rows['member.sequence']['size'] = 168
    validate_entries(rows, rows)
    tests.append('exact_nine_files')
    rejected('unknown_case', lambda: validate_injection('fresh_s1', rows, rows, rows),
             'UNKNOWN_CASE')
    for name, key, value, code in (
        ('member_legacy_size', 'size', 166, 'MANIFEST_SEQUENCE_SIZE_MISMATCH'),
        ('symlink', 'kind', 'symlink', 'MANIFEST_UNSAFE_FILE'),
        ('owner', 'uid', os.geteuid() + 1, 'MANIFEST_UNSAFE_FILE'),
        ('mode', 'mode', 0o644, 'MANIFEST_UNSAFE_FILE'),
        ('hardlink', 'nlink', 2, 'MANIFEST_UNSAFE_FILE'),
        ('hash_syntax', 'sha256', 'not-a-hash', 'MANIFEST_INVALID_ENTRY'),
    ):
        bad = {name: dict(row) for name, row in rows.items()}
        bad['member.sequence'][key] = value
        rejected(name, lambda: validate_entries(bad), code)
    bad = {name: dict(row) for name, row in rows.items()}
    bad['service/service.sequence']['size'] = 168
    rejected('service_member_size', lambda: validate_entries(bad),
             'MANIFEST_SEQUENCE_SIZE_MISMATCH')
    rejected('missing', lambda: validate_entries({k: v for k, v in rows.items()
                                                 if k != 'identity'}),
             'MANIFEST_FILE_SET_MISMATCH')
    rejected('extra', lambda: validate_entries({**rows, 'other': rows['identity']}),
             'MANIFEST_FILE_SET_MISMATCH')
    s0 = {name: dict(row) for name, row in rows.items()}
    s0['member.sequence']['sha256'] = 'b' * 64
    mixed = {**rows, 'member.sequence': s0['member.sequence']}
    validate_injection('mixed', mixed, rows, s0)
    rejected('mixed_as_complete', lambda: validate_entries(mixed, rows),
             'MANIFEST_CONTENT_MISMATCH')
    mutated = {name: dict(row) for name, row in mixed.items()}
    mutated['ticket']['sha256'] = 'c' * 64
    rejected('mixed_unintended_mutation',
             lambda: validate_injection('mixed', mutated, rows, s0), 'UNINTENDED_CASE_MUTATION')
    missing = {key: value for key, value in rows.items() if key != 'management.state.ipam'}
    validate_injection('missing_ipam', missing, rows, s0)
    rejected('missing_rebuilt', lambda: validate_injection('missing_ipam', rows, rows, s0),
             'MANIFEST_FILE_SET_MISMATCH')
    tests.extend(('mixed_old_runtime_only_blocked', 'missing_exact_file_exemption'))
    p = BASE / 'selfcheck/private'
    ns = {'user': 1, 'net': 2, 'mnt': 3}
    work, cleanup, case_end = 165_000_000_000, 180_000_000_000, 20_000_000_000
    job = make_job(p, 'case', 'mixed', ns, work, cleanup, case_end)
    path = p / 'cases/mixed/job.json'
    validate_job(job, path, 0)
    for name, update, code in (
        ('extra_job_key', {'command': 'arbitrary'}, 'INVALID_JOB_KEYS'),
        ('job_role', {'role': 'other'}, 'INVALID_JOB_ROLE'),
        ('job_case', {'case': 'fresh_s1'}, 'INVALID_CASE_JOB'),
        ('job_private', {'private': str(ROOT / 'private')},
         'DEDICATED_PRIVATE_DIRECTORY_REQUIRED'),
        ('epoch_deadline', {'work_end_ns': 1_700_000_000_000_000_000},
         'INVALID_GLOBAL_DEADLINES'),
        ('renewed_case_deadline', {'case_end_ns': 20_000_000_001}, 'INVALID_CASE_DEADLINE'),
    ):
        rejected(name, lambda: validate_job({**job, **update}, path, 0), code)
    rejected('wrong_job_path', lambda: validate_job(job, p / 'job.json', 0), 'INVALID_CASE_JOB')
    rejected('expired_job', lambda: validate_job(job, path, work), 'INVALID_JOB_CLOCK_BOUNDARY')
    rejected('duplicate_json', lambda: decode(b'{"op":"stop","op":"issue"}'),
             'DUPLICATE_JSON_KEY')
    rejected('nonfinite_json', lambda: decode(b'{"x":NaN}'), 'NONFINITE_JSON_NUMBER')
    h = {'height': 1, 'id': [1] * 32, 'digest': [2] * 32}
    old = {'event': 'old_checked', 'case': 'mixed', 'verdict': VERDICTS['mixed'],
           'old_runtime_started': False, 'observed_error': None, 'head': None}
    request = {'event': 'request_ready', 'case': 'mixed', 'request_sha256': 'a' * 64,
               'new_node': [3] * 32}
    done = {'event': 'case_done', 'case': 'mixed', 'head': h, 'new_node': [3] * 32,
            'experiment_executed': True}

    def encoded(row):
        return PREFIX + json.dumps(row).encode() + b'\n'

    def fake(lines):
        q = queue.Queue()
        for line in lines:
            q.put_nowait(line)
        return SimpleNamespace(lines=q, reader_failed=False)

    with patch.object(time, 'monotonic_ns', return_value=0):
        actor = fake([b'\n', b'running 1 test\n', encoded(old), encoded(request), encoded(done)])
        events = Events(actor, case_order('mixed'), case_end, framework=True)
        require([events.next() for _ in range(3)] == [old, request, done],
                'SELFCHECK_FRESH_MIXED_WORKER_NOT_RUN')
        tests.append('mixed_fresh_worker_full_event_sequence')
        for name, row, code in (
            ('wrong_phase', request, 'EVENT_ORDER_OR_CASE_MISMATCH'),
            ('wrong_case', {**old, 'case': 'stale_s0', 'verdict': 'stale',
                            'old_runtime_started': True, 'head': h}, 'EVENT_ORDER_OR_CASE_MISMATCH'),
            ('unknown_event', {**old, 'event': 'ready'}, 'UNKNOWN_EVENT'),
            ('event_secret_key', {**old, 'bundle': 'forbidden'}, 'INVALID_EVENT_KEYS'),
            ('mixed_old_started', {**old, 'old_runtime_started': True}, 'OLD_CHECK_MISMATCH'),
        ):
            rejected(name, lambda: Events(fake([encoded(row)]), case_order('mixed'),
                                         case_end).next(), code)
        repeated = Events(fake([encoded(old), encoded(old)]), case_order('mixed'), case_end)
        repeated.next()
        rejected('repeated_event', repeated.next, 'EVENT_ORDER_OR_CASE_MISMATCH')
        rejected('libtest_pass_not_event', lambda: Events(fake([
            b'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 2 filtered out; '
            b'finished in 0.01s\n', None]), case_order('mixed'), case_end, True).next(),
            'CHILD_EXIT_BEFORE_EVENT')
        rejected('unprefixed_json', lambda: Events(fake([json.dumps(old).encode()]),
                                                  case_order('mixed'), case_end, True).next(),
                 'UNEXPECTED_CHILD_TEXT')
        rejected('exact_sdk_error', lambda: validate_event({
            'event': 'old_checked', 'case': 'missing_ipam', 'verdict': 'missing_ipam',
            'old_runtime_started': False, 'observed_error': 'MANAGEMENT_STATE_REQUIRED', 'head': None}),
            'OLD_CHECK_MISMATCH')
        rejected('selfcheck_as_execution', lambda: validate_event({**done,
                                                                  'experiment_executed': False}),
                 'EXPERIMENT_NOT_EXECUTED')
        stream = io.BytesIO()
        process = SimpleNamespace(stdin=stream, poll=lambda: None)
        actor = SimpleNamespace(process=process)
        send(actor, {'op': 'bundle_ready'}, case_end)
        require(stream.getvalue() == b'{"op":"bundle_ready"}\n', 'SELFCHECK_FORWARD_FAILED')
        premature = fake([encoded(done)])
        premature.process = SimpleNamespace(poll=lambda: None)
        rejected('premature_case_completion', lambda: waiting_controller(premature),
                 'CASE_EVENT_BEFORE_BUNDLE')
        for code in (1, -9, -15):
            actor = fake([None])
            actor.exited = lambda timeout: code
            events = Events(actor, (), case_end)
            rejected('unclean_helper_exit', events.finish, 'HELPER_UNCLEAN_EXIT')
        actor = fake([None])
        actor.exited = lambda timeout: 0
        actor.forced_termination = False
        Events(actor, (), case_end).finish()
        actor = fake([None])
        actor.exited = lambda timeout: 0
        actor.forced_termination = True
        rejected('forced_exit_zero', lambda: Events(actor, (), case_end).finish(),
                 'FORCED_OR_READER_FAILURE')
        actor = fake([encoded(done), None])
        actor.exited = lambda timeout: 0
        rejected('extra_event_after_done', lambda: Events(actor, (), case_end).finish(),
                 'EXTRA_EVENT')
        rejected('arbitrary_command', lambda: send(SimpleNamespace(process=process),
                                                   {'op': 'run'}, case_end),
                 'UNKNOWN_COMMAND')
        rejected('extra_command_keys', lambda: send(SimpleNamespace(process=process),
                                                   {'op': 'bundle_ready', 'path': '/x'},
                                                   case_end), 'INVALID_COMMAND_KEYS')
    clock = [0]

    with patch.object(time, 'monotonic_ns', return_value=0), \
            patch.object(sys, 'stdin', SimpleNamespace(fileno=lambda: 123)), \
            patch.object(select, 'select', return_value=([123], [], [])):
        with patch.object(os, 'read', side_effect=[b'{"op":', b'"bundle_ready"}\n']):
            receive_bundle(case_end)
        for name, data, code in (
            ('pipelined_command', b'{"op":"bundle_ready"}\n{"op":"stop"}\n',
             'EXTRA_CASE_COMMAND'),
            ('wrong_case_command', b'{"op":"stop"}\n', 'UNEXPECTED_CASE_COMMAND'),
            ('oversized_command', b'x' * (MAX_LINE + 1), 'COMMAND_SIZE_LIMIT'),
            ('stdin_eof', b'', 'COMMAND_EOF'),
        ):
            with patch.object(os, 'read', return_value=data):
                rejected(name, lambda: receive_bundle(case_end), code)
        with patch.object(os, 'read', return_value=b'x'):
            rejected('late_extra_command', no_extra_case_command, 'EXTRA_CASE_COMMAND')

    class LateQueue:
        def get(self, timeout):
            clock[0] = case_end
            return encoded(old)

    actor = SimpleNamespace(lines=LateQueue(), reader_failed=False)
    with patch.object(time, 'monotonic_ns', lambda: clock[0]):
        rejected('event_at_deadline', lambda: Events(actor, case_order('mixed'), case_end).next(),
                 'ABSOLUTE_DEADLINE_EXPIRED')
        rejected('cleanup_at_deadline', lambda: deadline(case_end), 'ABSOLUTE_DEADLINE_EXPIRED')
        clock[0] = 0
        ongoing = Events(fake([encoded(old), encoded(request), encoded(done)]),
                         case_order('mixed'), case_end)
        ongoing.next()
        clock[0] = case_end - 1
        ongoing.next()
        clock[0] = case_end
        rejected('case_deadline_not_renewed_by_request', ongoing.next,
                 'ABSOLUTE_DEADLINE_EXPIRED')
    same = SimpleNamespace(st_dev=1, st_ino=2)
    rejected('original_as_copy', lambda: A.validate_copy_identity(same, same),
             'CASE_COPY_IS_ORIGINAL_LIVE')
    for mode, uid in ((stat.S_IFDIR | 0o755, os.geteuid()),
                      (stat.S_IFDIR | 0o700, os.geteuid() + 1),
                      (stat.S_IFLNK | 0o700, os.geteuid())):
        meta = SimpleNamespace(st_mode=mode, st_uid=uid)
        rejected('unsafe_copy_root', lambda: protected(SimpleNamespace(lstat=lambda: meta), True),
                 'UNPROTECTED_PRIVATE_PATH')
    pins = {name: 'a' * 64 for name in SOURCES}
    require(source_pin(pins) == source_pin(dict(reversed(tuple(pins.items())))),
            'SELFCHECK_SOURCE_CANONICALIZATION')
    rejected('missing_source_pin', lambda: source_pin({key: value for key, value in pins.items()
                                                      if key != SOURCES[0]}),
             'INVALID_SOURCE_PINS')
    bad_pins = {**pins, SOURCES[0]: 'b' * 64}
    with patch.object(A, 'pinned', return_value='a' * 64), \
            patch.dict(globals(), {'source_hashes': lambda: bad_pins}):
        rejected('changed_source', lambda: validate_pins({'binary': str(ROOT / 'fake-libtest'),
                                                         'binary_sha256': 'a' * 64,
                                                         'source_sha256': pins}),
                 'SOURCE_CHANGED')
    pristine = bytes(range(256))
    changed = bytearray(pristine)
    changed[120] ^= 0x80

    def fake_path(data):
        return SimpleNamespace(open=lambda mode: io.BytesIO(data))

    verify_corruption(fake_path(changed), fake_path(pristine))
    changed[121] ^= 0x80
    rejected('extra_corrupt_byte', lambda: verify_corruption(fake_path(changed),
                                                           fake_path(pristine)),
             'CORRUPTION_NOT_EXACT_XOR')
    rejected('repaired_corruption', lambda: verify_corruption(fake_path(pristine),
                                                            fake_path(pristine)),
             'CORRUPTION_NOT_EXACT_XOR')
    # A started producer attempt must remain visible even when the first exchange fails.
    recorded = {}
    fake_runner = SimpleNamespace(run=lambda *args: '', cleanup=lambda: ([], []),
                                  cleanup_signals=False)
    fake_args = SimpleNamespace(directory=p, binary=ROOT / 'fake-libtest',
                                binary_sha256='a' * 64, source_sha256=source_pin(pins))

    def failed_producer(*args):
        raise Failure('FAKE_PRODUCER_START_FAILURE')

    def record(path, value):
        recorded[path.name] = json.loads(json.dumps(value))

    replacements = {'new_private': lambda path: path, 'Runner': lambda *args: fake_runner,
                    'source_hashes': lambda: pins, 'save': record,
                    'namespace_facts': lambda runner: ns, 'private_propagation': lambda runner: None,
                    'digest': lambda path: 'a' * 64, 'helper': failed_producer,
                    'validate_pins': lambda value: None}
    with patch.dict(globals(), replacements), \
            patch.object(time, 'monotonic_ns', return_value=0), \
            patch.object(A, 'IO_DEADLINE', None), patch.object(A, 'arm'), \
            patch.object(A, 'private_failure'), patch.object(A, 'make_directory'), \
            patch.object(A, 'pinned', return_value='a' * 64), \
            patch.object(os.path, 'lexists', return_value=False), \
            patch.object(Path, 'cwd', return_value=ROOT), \
            patch.object(Path, 'resolve', return_value=ROOT), \
            patch.object(signal, 'setitimer'), patch('builtins.print'):
        require(execute(fake_args) == 1, 'SELFCHECK_FAKE_FAILURE_NOT_RETAINED')
    require(recorded['result.json']['status'] == 'FAIL'
            and recorded['result.json']['experiment_executed'] is True,
            'SELFCHECK_EXECUTION_ATTEMPT_LOST')
    tests.append('failed_producer_attempt_retained')
    # A's fake-only spawn handoff, cleanup and digest clock tests are reused, not copied.
    tests.extend(A.reliability_selfchecks())
    print(json.dumps({'status': 'OFFLINE_SELFCHECK_PASS', 'tests': tests,
                      'experiment_executed': False, 'safe_rejoin_proven': False,
                      'native_acceptance': False, 'tun_tested': False}))
    return 0


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument('--selfcheck', action='store_true')
    modes.add_argument('--execute', action='store_true')
    modes.add_argument('--case-job', type=Path, help=argparse.SUPPRESS)
    parser.add_argument('--binary', type=Path)
    parser.add_argument('--binary-sha256')
    parser.add_argument('--source-sha256', help='SHA-256 of the fixed source-map canonical JSON')
    parser.add_argument('--directory', type=Path)
    args = parser.parse_args()
    inputs = (args.binary, args.binary_sha256, args.source_sha256, args.directory)
    if args.case_job:
        require(not any(inputs), 'CASE_JOB_ARGUMENTS_FORBIDDEN')
        return case_child(args.case_job)
    if not args.execute:
        require(not any(inputs), 'EXECUTE_REQUIRED_FOR_ARGUMENTS')
        return selfcheck()
    require(all(inputs), 'EXPLICIT_EXECUTE_ARGUMENTS_REQUIRED')
    return execute(args)


if __name__ == '__main__':
    try:
        sys.exit(main())
    except Failure as error:
        code = str(error)
        status = ('FAIL' if '--execute' not in sys.argv or any(token in code for token in
                  ('DEADLINE', 'INTERRUPTED', 'PIN_', 'SOURCE_CHANGED', 'SHA256_MISMATCH'))
                  else 'BLOCKED')
        print(json.dumps({'status': status, 'error': code,
                          'experiment_executed': None if '--execute' in sys.argv else False,
                          'safe_rejoin_proven': False}), file=sys.stderr)
        sys.exit(1)
    except Exception:
        print(json.dumps({'status': 'FAIL', 'error': 'INTERNAL_SETUP_ERROR',
                          'safe_rejoin_proven': False}), file=sys.stderr)
        sys.exit(1)
