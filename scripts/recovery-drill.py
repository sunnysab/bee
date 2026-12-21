#!/usr/bin/env python3
"""在隔离环境中执行离线状态恢复检查，默认只运行离线自检。

实跑需要独立的 user、net 和 mount namespace，且 host 模式需能访问 TUN、
执行 root 所有的 ip/nft。测试宿主策略须允许夹具的 10.19.0.0/24；在隔离
挂载中提供策略，例如以 --host-config 指定 root 所有的 TOML 文件。
如果通过 setpriv 传递 ambient capability，使用 --no-new-privs 让 setuid mount
保留调用者的 namespace capability。
"""

import argparse
import hashlib
import json
import os
from pathlib import Path
from toml_config import dumps as config_toml
from control_protocol import decode, request
import queue
import re
import signal
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time
import traceback

ROOT = Path(__file__).absolute().parent.parent
BASE = ROOT / '.artifacts/recovery-drill-qa'
SCRIPT = ROOT / 'scripts/recovery-drill.py'
HOLD = ROOT / 'scripts/netns-tcp-lab.py'
SOURCES = (
    'scripts/recovery-drill.py', 'scripts/netns-tcp-lab.py', 'scripts/toml_config.py',
    'docs/operations.md',
    'crates/bee-node/src/service/persistence.rs',
    'crates/bee-local-config/src/service_store.rs',
    'crates/bee-node/src/service/runtime.rs',
    'crates/bee-platform/src/tun.rs', 'crates/bee-platform/src/tun/linux.rs',
    'crates/bee-local-config/src/management_store.rs',
    'crates/bee-local-config/src/journal.rs',
    'crates/bee-node/tests/recovery.rs',
)
REQUIRED_FILES = frozenset((
    'state/member.sequence', 'state/member.sequence.auth',
    'state/service/.first-start', 'state/service/service.state',
    'state/service/service.sequence', 'management.state', 'management.state.ipam',
))
DIRECTORIES = frozenset(('.', 'state', 'state/service'))
# journal.rs：成员日志 v3 在固定头之后写入治理上下文和管理文件绝对路径。
MEMBER_JOURNAL_FIXED_SIZE = 70 + 58 + 2 * 48
SERVICE_JOURNAL_SIZE = 70 + 2 * 48
# Management store.rs: PREFIX=108, slot HEADER=12; byte 120 is inside the
# first slot image, not the context prefix, and is covered by its SHA-256.
INJECTIONS = {
    'missing_ipam': ('management.state.ipam', 'IPAM_STATE_REQUIRED',
                     'remove_case_copy_file', None),
    'corrupt_management': ('management.state', 'MANAGEMENT_STATE_RECOVERY_REQUIRED',
                   'flip_checksummed_image_byte', 120),
    # 两个 48 字节槽位在文件末尾，第一个槽位的校验和位于槽内第 16 字节。
    'corrupt_sequence': ('state/member.sequence', 'SEQUENCE_JOURNAL_CORRUPT',
                         'flip_slot_checksum_byte', -80),
    'corrupt_floor': ('state/member.sequence.auth', 'AUTHORIZATION_STORE_CORRUPT',
                      'append_byte_case_copy', None),
    'corrupt_service': ('state/service/service.state', 'SERVICE_STATE_CORRUPT', 'flip_slot_byte', 68),
}
IO_DEADLINE = None
ENV = {**os.environ, 'PATH': '/usr/sbin:/usr/bin:/sbin:/bin',
       'PYTHONDONTWRITEBYTECODE': '1'}


class Failure(Exception):
    """Only stable, credential-free codes may leave the private evidence area."""


def require(condition, code):
    if not condition:
        raise Failure(code)


def check_deadline(end=None):
    end = IO_DEADLINE if end is None else end
    require(end is None or time.monotonic() < end, 'ABSOLUTE_DEADLINE_EXPIRED')


def digest(path):
    check_deadline()
    h = hashlib.sha256()
    with path.open('rb') as stream:
        while True:
            check_deadline()
            block = stream.read(1024 * 1024)
            check_deadline()
            if not block:
                break
            h.update(block)
    check_deadline()
    return h.hexdigest()


def save(path, value):
    # All output names are new. Never overwrite previous evidence.
    check_deadline()
    with path.open('x', encoding='utf-8') as stream:
        os.chmod(path, 0o600)
        json.dump(value, stream, indent=2, sort_keys=True)
        stream.write('\n')
        stream.flush()
        os.fsync(stream.fileno())
    check_deadline()


def save_config(path, value):
    # Configuration is TOML; JSON evidence and metadata continue to use save().
    check_deadline()
    with path.open('x', encoding='utf-8') as stream:
        os.chmod(path, 0o600)
        stream.write(config_toml(value))
        stream.flush()
        os.fsync(stream.fileno())
    check_deadline()


def lexical(path):
    require(path.is_absolute() and not any(
        part in ('.', '..') for part in str(path).split('/')[1:]
    ), 'ABSOLUTE_CANONICAL_PATH_REQUIRED')
    require(str(path) == os.path.normpath(str(path)), 'NONCANONICAL_PATH')


def ancestors(path, owned_from=ROOT):
    lexical(path)
    # Host root can map to an overflow uid; use its actual filesystem owner.
    root_owner = Path('/').lstat().st_uid
    for item in reversed((path, *path.parents)):
        check_deadline()
        meta = item.lstat()
        require(stat.S_ISDIR(meta.st_mode), 'SYMLINK_OR_NON_DIRECTORY_ANCESTOR')
        require(not meta.st_mode & 0o022, 'WRITABLE_ANCESTOR')
        require(meta.st_uid in (os.geteuid(), root_owner), 'UNTRUSTED_ANCESTOR_OWNER')
        if item == owned_from or owned_from in item.parents:
            require(meta.st_uid == os.geteuid(), 'ANCESTOR_NOT_OWNED')
    require(path.resolve() == path, 'SYMLINK_ANCESTOR')


def protected(path, directory=False):
    check_deadline()
    meta = path.lstat()
    check_deadline()
    require((stat.S_ISDIR(meta.st_mode) if directory else stat.S_ISREG(meta.st_mode))
            and meta.st_uid == os.geteuid()
            and stat.S_IMODE(meta.st_mode) == (0o700 if directory else 0o600),
            'UNPROTECTED_PRIVATE_PATH')
    if not directory:
        require(meta.st_nlink == 1, 'HARDLINK_NOT_ALLOWED')
    return meta


def make_directory(path):
    path.mkdir(mode=0o700)
    protected(path, directory=True)


def read_private(path):
    protected(path)
    value = json.loads(path.read_text(encoding='utf-8'))
    check_deadline()
    return value


def validate_entries(entries, management_path, expected=None, allow_missing_ipam=False):
    required = REQUIRED_FILES - ({'management.state.ipam'} if allow_missing_ipam else set())
    require(required <= set(entries), 'MANIFEST_FILE_SET_MISMATCH')
    if expected is not None:
        require(set(entries) == set(expected), 'MANIFEST_FILE_SET_MISMATCH')
    for row in entries.values():
        require(row['kind'] == 'regular' and row['uid'] == os.geteuid()
                and row['mode'] == 0o600 and row['nlink'] == 1,
                'MANIFEST_UNSAFE_FILE')
        require(row['size'] > 0 and re.fullmatch('[0-9a-f]{64}', row['sha256']),
                'MANIFEST_INVALID_ENTRY')
    member_size = MEMBER_JOURNAL_FIXED_SIZE + len(os.fsencode(management_path))
    require(entries['state/member.sequence']['size'] == member_size
            and entries['state/service/service.sequence']['size'] == SERVICE_JOURNAL_SIZE,
            'MANIFEST_SEQUENCE_SIZE_MISMATCH')
    if expected is not None:
        require(entries == expected, 'MANIFEST_CONTENT_MISMATCH')


def manifest(directory, expected=None, allow_missing_ipam=False):
    """Enumerate only this run's exact live layout; never follow links."""
    entries = {}
    found_directories = set()
    pending = [directory]
    while pending:
        check_deadline()
        parent = pending.pop()
        protected(parent, directory=True)
        name = parent.relative_to(directory).as_posix()
        require(len(parent.relative_to(directory).parts) <= 5, 'MANIFEST_DEPTH_LIMIT')
        found_directories.add(name)
        with os.scandir(parent) as children:
            for child in children:
                check_deadline()
                path = Path(child.path)
                name = path.relative_to(directory).as_posix()
                meta = child.stat(follow_symlinks=False)
                require(len(entries) + len(pending) < 64, 'MANIFEST_ENTRY_LIMIT')
                if stat.S_ISDIR(meta.st_mode):
                    pending.append(path)
                else:
                    protected(path)
                    require(0 < meta.st_size <= 32 * 1024 * 1024, 'MANIFEST_FILE_SIZE_LIMIT')
                    entries[name] = {
                        'kind': 'regular', 'uid': meta.st_uid,
                        'mode': stat.S_IMODE(meta.st_mode), 'nlink': meta.st_nlink,
                        'size': meta.st_size, 'sha256': digest(path),
                    }
    require(DIRECTORIES <= found_directories, 'MANIFEST_DIRECTORY_SET_MISMATCH')
    run = directory.relative_to(BASE).parts[0]
    management_path = BASE / run / 'private/live/management.state'
    validate_entries(entries, management_path, expected, allow_missing_ipam=allow_missing_ipam)
    check_deadline()
    return entries


def tree_identity(directory, entries):
    """Readback evidence, separate from portable copy manifests (which exclude inode)."""
    paths = {Path('.')} | {Path(name) for name in entries}
    for path in tuple(paths):
        paths.update(path.parents)
    facts = {}
    for path in sorted(paths):
        check_deadline()
        meta = (directory / path).lstat()
        facts[path.as_posix()] = {
            'device': meta.st_dev, 'inode': meta.st_ino,
            'mtime_ns': meta.st_mtime_ns, 'ctime_ns': meta.st_ctime_ns,
            'size': meta.st_size, 'mode': stat.S_IMODE(meta.st_mode),
        }
    check_deadline()
    return facts


def private_failure(directory):
    # Failure evidence is best effort once the shared cleanup deadline is exhausted.
    try:
        check_deadline()
        with (directory / 'failure.log').open('x', encoding='utf-8') as stream:
            traceback.print_exc(file=stream)
    except Exception:
        pass


def copy_snapshot(source, destination, expected):
    manifest(source, expected)
    make_directory(destination)
    directories = {Path(name).parent for name in expected}
    for parent in tuple(directories):
        directories.update(parent.parents)
    for parent in sorted(directories, key=lambda item: (len(item.parts), str(item))):
        if parent != Path('.'):
            make_directory(destination / parent)
    for name in sorted(expected):
        with (source / name).open('rb') as incoming:
            with (destination / name).open('xb') as outgoing:
                os.chmod(destination / name, 0o600)
                while True:
                    check_deadline()
                    block = incoming.read(1024 * 1024)
                    check_deadline()
                    if not block:
                        break
                    outgoing.write(block)
                outgoing.flush()
                os.fsync(outgoing.fileno())
                check_deadline()
    manifest(destination, expected)


def verdict(ready, head, external_head):
    if head < external_head:
        return 'REJOIN_BLOCKED/STALE_SNAPSHOT'
    return 'LOCAL_LOAD_ONLY' if ready else 'BLOCKED/NOT_READY'


def selfcheck():
    # Pure synthetic metadata: no processes, namespaces, sockets or filesystem writes.
    good = {name: {'kind': 'regular', 'uid': os.geteuid(), 'mode': 0o600,
                   'nlink': 1, 'size': 166, 'sha256': 'a' * 64} for name in REQUIRED_FILES}
    management_path = '/owned/live/management.state'
    member_size = MEMBER_JOURNAL_FIXED_SIZE + len(management_path)
    good['state/member.sequence']['size'] = member_size
    validate_entries(good, management_path, good)
    tests = ['exact_set_and_hash']
    for name, key, size in (
        ('member_legacy_size', 'state/member.sequence', 168),
        ('member_wrong_binding_length', 'state/member.sequence', member_size + 1),
        ('service_member_size', 'state/service/service.sequence', member_size),
    ):
        rows = {key: dict(value) for key, value in good.items()}
        rows[key]['size'] = size
        try:
            # No expected manifest: exercise the intrinsic size guard, not equality checks.
            validate_entries(rows, management_path)
        except Failure as error:
            require(str(error) == 'MANIFEST_SEQUENCE_SIZE_MISMATCH',
                    'SELFCHECK_WRONG_SEQUENCE_ERROR')
            tests.append(name + '_rejected')
        else:
            raise Failure('SELFCHECK_ACCEPTED_' + name.upper())
    variants = {}
    for name in ('missing', 'extra', 'symlink', 'hash', 'mixed', 'mode', 'owner', 'hardlink'):
        rows = {key: dict(value) for key, value in good.items()}
        key = 'state/service/service.state' if name == 'hash' else 'state/member.sequence'
        if name == 'missing':
            rows.pop(key)
        elif name == 'extra':
            rows['unexpected'] = dict(rows[key])
        else:
            field, value = {
                'symlink': ('kind', 'symlink'), 'hash': ('sha256', '0' * 64),
                'mixed': ('sha256', 'b' * 64),
                'mode': ('mode', 0o644), 'owner': ('uid', os.geteuid() + 1),
                'hardlink': ('nlink', 2),
            }[name]
            rows[key][field] = value
        variants[name] = rows
    for name, rows in variants.items():
        try:
            validate_entries(rows, management_path, good)
        except Failure:
            tests.append(name + '_rejected')
        else:
            raise Failure('SELFCHECK_ACCEPTED_' + name.upper())
    require(verdict(True, 3, 4) == 'REJOIN_BLOCKED/STALE_SNAPSHOT'
            and verdict(True, 4, 4) == 'LOCAL_LOAD_ONLY'
            and verdict(False, 4, 4) == 'BLOCKED/NOT_READY', 'SELFCHECK_VERDICT')
    tests.extend(reliability_selfchecks())
    print(json.dumps({'status': 'OFFLINE_SELFCHECK_PASS', 'tests': tests + ['stale_vs_ready'],
                      'experiment_executed': False, 'safe_rejoin_proven': False}))
    return 0


class SpawnHandoff:
    """Defer Python handlers only while a new direct child is handed to its owner.

    No signal mask/preexec_fn: exec'ed children inherit no blocked signal mask.
    """

    def __enter__(self):
        self.pending = []
        self.previous = {}
        try:
            for number in (signal.SIGINT, signal.SIGTERM, signal.SIGALRM):
                self.previous[number] = signal.getsignal(number)
                signal.signal(number, self.record)
        except BaseException:
            for number, handler in self.previous.items():
                signal.signal(number, handler)
            raise
        return self

    def record(self, number, frame):
        self.pending.append((number, frame))

    def __exit__(self, kind, value, trace):
        for number, handler in self.previous.items():
            signal.signal(number, handler)
        for number, frame in self.pending:
            handler = self.previous[number]
            if callable(handler):
                handler(number, frame)
            elif handler != signal.SIG_IGN:
                raise Failure('SPAWN_INTERRUPTED')


class Actor:
    """One directly owned child, bounded JSON output and private raw logs."""

    def __init__(self, runner, argv, name, env=None, control=None):
        self.runner = runner
        self.name = name
        self.control = control
        self.controller = '--case-job' in argv
        self.forced_termination = False
        self.lines = queue.Queue(128)
        self.reader_failed = False
        self.raw = []
        self.stderr_path = runner.logs / (name + '.stderr.log')
        self.stderr = self.stderr_path.open('xb')
        self.stdout_log = (runner.logs / (name + '.stdout.log')).open('xb')
        self.process = None
        self.thread = None
        try:
            with SpawnHandoff():
                self.process = subprocess.Popen(
                    argv, stdin=subprocess.DEVNULL if control else subprocess.PIPE,
                    stdout=subprocess.PIPE, stderr=self.stderr, env=env or ENV, cwd=ROOT,
                )
                runner.actors.append(self)
                self.thread = threading.Thread(target=self.read, daemon=True)
                self.thread.start()
        except BaseException:
            # Includes a deferred signal delivered after registration/thread startup.
            # Keep registration for final cleanup/evidence even after rollback.
            with SpawnHandoff():
                if self.process is not None:
                    if self.process.poll() is None:
                        self.forced_termination = True
                        self.process.kill()
                    self.process.wait(timeout=runner.cleanup_budget(1))
                    if self not in runner.actors:
                        runner.actors.append(self)
                else:
                    self.stdout_log.close()
                    self.stderr.close()
            raise

    def read(self):
        try:
            total = 0
            while True:
                line = self.process.stdout.readline(65537)
                if not line:
                    break
                self.stdout_log.write(line)
                self.stdout_log.flush()
                total += len(line)
                require(len(line) <= 65536 and total <= 512 * 1024,
                        'CHILD_OUTPUT_LIMIT')
                self.raw.append(line)
                self.lines.put(line, timeout=0.2)
        except Exception:
            self.reader_failed = True
        finally:
            try:
                self.lines.put_nowait(None)
            except queue.Full:
                self.reader_failed = True

    def wait(self, event=None, timeout=20):
        events = (event,) if isinstance(event, str) else event
        end = time.monotonic() + self.runner.budget(timeout)
        while True:
            check_deadline(end)
            require(not self.reader_failed, 'CHILD_READER_FAILED')
            try:
                line = self.lines.get(timeout=end - time.monotonic())
            except queue.Empty:
                raise Failure('CHILD_EVENT_DEADLINE') from None
            require(line is not None, 'CHILD_EXIT_BEFORE_EVENT')
            row = json.loads(line)
            require(row.get('event') != 'command_error', 'MEMBER_COMMAND_ERROR')
            if events is None or row.get('event') in events:
                check_deadline(end)
                check_deadline(self.runner.end)
                return row
            require(time.monotonic() < end, 'CHILD_EVENT_DEADLINE')

    def command(self, method, event, params=None, timeout=20):
        require(self.control is not None, 'MEMBER_CONTROL_SOCKET_REQUIRED')
        reply = self.runner.run(
            [*self.control, json.dumps(request(method, params))],
            self.name + '-control',
            timeout=timeout,
        )
        row = decode(json.loads(reply), method)
        require(row.get('event') == event, 'UNEXPECTED_MEMBER_COMMAND_EVENT')
        return row

    def exited(self, timeout=20):
        end = time.monotonic() + self.runner.budget(timeout)
        try:
            code = self.process.wait(timeout=end - time.monotonic())
        except subprocess.TimeoutExpired:
            raise Failure('CHILD_EXIT_DEADLINE') from None
        check_deadline(end)
        self.thread.join(timeout=min(1, end - time.monotonic()))
        check_deadline(end)
        require(not self.thread.is_alive() and not self.reader_failed,
                'CHILD_READER_FAILED')
        check_deadline(self.runner.end)
        return code

    def close(self):
        # Only direct children. After deadline, kill is best effort; do not claim reap.
        forced = self.process.poll() is None
        try:
            self.runner.cleanup_budget()
            if forced:
                self.forced_termination = True
                self.process.terminate()
                try:
                    self.process.wait(timeout=self.runner.cleanup_budget(
                        8 if self.controller else 2))
                except subprocess.TimeoutExpired:
                    self.process.kill()
                    self.process.wait(timeout=self.runner.cleanup_budget(1))
            if self.thread is not None and self.thread.ident is not None:
                self.thread.join(timeout=self.runner.cleanup_budget(1))
                require(not self.thread.is_alive(), 'CHILD_READER_NOT_STOPPED')
            for stream in (self.process.stdin, self.process.stdout,
                           self.stderr, self.stdout_log):
                if stream is not None:
                    self.runner.cleanup_budget()
                    stream.close()
            require(not self.reader_failed, 'CHILD_READER_FAILED')
            self.runner.cleanup_budget()
        except BaseException:
            if self.process.poll() is None:
                self.forced_termination = True
                self.process.kill()
            raise
        return self.forced_termination


class Runner:
    def __init__(self, private, end, cleanup_end):
        self.private = private
        self.logs = private / 'logs'
        make_directory(self.logs)
        self.end = end
        self.cleanup_end = cleanup_end
        self.actors = []
        self.counter = 0
        self.cleanup_signals = []

    def budget(self, seconds=20):
        remaining = self.end - time.monotonic()
        require(remaining > 0, 'OVERALL_DEADLINE')
        return min(seconds, remaining)

    def cleanup_budget(self, seconds=20):
        check_deadline(self.cleanup_end)
        return min(seconds, self.cleanup_end - time.monotonic())

    def actor(self, argv, name, env=None, control=None):
        self.budget()
        self.counter += 1
        return Actor(self, argv, f'{self.counter:02d}-{name}', env, control)

    def run(self, argv, name, env=None, timeout=20):
        actor = self.actor(argv, name, env)
        require(actor.exited(timeout) == 0, 'OWNED_COMMAND_FAILED')
        return b''.join(actor.raw).decode('utf-8')

    def cleanup(self):
        global IO_DEADLINE
        IO_DEADLINE = self.cleanup_end
        # Keep the same absolute outer deadline, including final evidence readback.
        def record(number, frame):
            self.cleanup_signals.append(number)
            if number == signal.SIGALRM:
                raise Failure('CLEANUP_DEADLINE')
        for number in (signal.SIGINT, signal.SIGTERM, signal.SIGALRM):
            signal.signal(number, record)
        records = []
        errors = []
        for actor in reversed(self.actors):
            forced = False
            try:
                forced = actor.close()
            except Exception:
                forced = actor.forced_termination
                errors.append('OWNED_CHILD_CLEANUP_FAILED')
            records.append({'controller_pid': os.getpid(), 'owned_pid': actor.process.pid,
                            'role': actor.name, 'exit': actor.process.poll(),
                            'forced_termination': forced})
            if actor.process.poll() is None:
                errors.append('KNOWN_CHILD_STILL_LIVE')
            if forced:
                errors.append('FORCED_CHILD_TERMINATION')
        if time.monotonic() >= self.cleanup_end:
            errors.append('CLEANUP_DEADLINE')
        if self.cleanup_signals:
            errors.append('SIGNAL_DURING_CLEANUP')
        return records, errors


def interrupted(number, frame):
    raise Failure('INTERRUPTED_' + signal.Signals(number).name)


def arm():
    for number in (signal.SIGINT, signal.SIGTERM, signal.SIGALRM):
        signal.signal(number, interrupted)


def namespace_facts(runner):
    facts = {}
    for label, env in (('user', 'USERNS'), ('net', 'NETNS'), ('mnt', 'MNTNS')):
        anchor = os.environ.get('BEE_RECOVERY_HOST_' + env, '')
        require(anchor.isdecimal(), 'HOST_NAMESPACE_ANCHORS_REQUIRED')
        inode = os.stat('/proc/self/ns/' + label).st_ino
        require(inode != int(anchor), 'OWNED_NAMESPACE_REQUIRED')
        facts[label] = inode
    require(Path('/proc/self/uid_map').read_text().split() != ['0', '0', '4294967295'],
            'OWNED_USER_NAMESPACE_REQUIRED')
    links = json.loads(runner.run(['ip', '-j', 'link', 'show'], 'preflight-links'))
    require([row['ifname'] for row in links] == ['lo'], 'ONLY_LOOPBACK_REQUIRED')
    for family in ('-4', '-6'):
        routes = json.loads(runner.run(['ip', family, '-j', 'route', 'show', 'table', 'all'],
                                       'preflight-routes' + family))
        require(not any(row.get('dst', 'default') == 'default' for row in routes),
                'DEFAULT_ROUTE_NOT_ALLOWED')
    return facts


def private_propagation(runner):
    runner.run(['mount', '--make-rprivate', '/'], 'mount-private')
    for line in Path('/proc/self/mountinfo').read_text().splitlines():
        optional = line.split(' - ', 1)[0].split()[6:]
        require(not any(field.startswith(('shared:', 'master:')) for field in optional),
                'MOUNT_PROPAGATION_NOT_PRIVATE')


def head_status(actor, head, require_address=True):
    end = time.monotonic() + actor.runner.budget()
    while True:
        require(time.monotonic() < end, 'MATERIALIZATION_DEADLINE')
        row = actor.command('local.config_status', 'config_status',
                            timeout=end - time.monotonic())
        if (row['head'] == head and row['acl_materialized']
                and (not require_address or (row['business_materialized']
                    and any(item['address'] == '10.19.0.1' for item in row['addresses'])))):
            check_deadline(end)
            check_deadline(actor.runner.end)
            return {key: row[key] for key in (
                'head', 'head_id', 'digest', 'acl_materialized',
                'business_materialized', 'addresses',
            )}
        require(time.monotonic() < end, 'MATERIALIZATION_DEADLINE')
        time.sleep(0.05)


def start_member(runner, binary, private, plan, initialize, label, socket_directory,
                 host_config):
    keeper = runner.actor(['unshare', '--net', '--', sys.executable, '-B', str(HOLD), '--hold'],
                          label + '-keeper')
    info = keeper.wait()
    require(info['pid'] == keeper.process.pid
            and info['inode'] == os.stat(f'/proc/{keeper.process.pid}/ns/net').st_ino,
            'KEEPER_IDENTITY_MISMATCH')
    runner.run(['nsenter', f'--net=/proc/{info["pid"]}/ns/net', '--',
                'ip', 'link', 'set', 'lo', 'up'], label + '-lo')
    control_socket = socket_directory / (label + '.sock')
    config = {
        'identity_file': str(private / 'fixture/node0.id'),
        'ticket_file': str(private / 'fixture/node0.ticket'), 'roots': plan['roots'],
        'state_dir': str(private / 'live/state'), 'bind': ['127.0.0.1:0'],
        'bootstraps': [], 'initialize': initialize, 'control_socket': str(control_socket),
        'management': {'state_file': str(private / 'live/management.state'),
                       'root': plan['governance_root'], 'realm': plan['realm'],
                       'epoch': plan['epoch'],
                       'signer_file': str(private / 'fixture/node0.id')},
    }
    if host_config:
        config['host_config'] = host_config
    config_path = runner.private / (label + '-config.toml')
    save_config(config_path, config)
    member = runner.actor(['nsenter', f'--net=/proc/{info["pid"]}/ns/net', '--',
                           str(binary), 'member', 'run', '--json', '--mode', 'host', str(config_path)],
                          label + '-member',
                          control=[str(binary), 'tools', 'control', '--json', str(control_socket)])
    return member, keeper, info


def member_startup(member, allow_unconfigured=False):
    row = member.wait(('started', 'ready') if allow_unconfigured else 'ready')
    require(row['mode'] == 'host' and row['tun'], 'HOST_TUN_NOT_STARTED')
    require(row['policy'] == 'direct', 'TRANSPORT_POLICY_UNEXPECTED')
    return row['event']


def finish_member(runner, member, keeper, info):
    member.command('local.stop', 'stopped')
    require(member.exited() == 0, 'MEMBER_UNCLEAN_EXIT')
    links = json.loads(runner.run(
        ['nsenter', f'--net=/proc/{info["pid"]}/ns/net', '--', 'ip', '-j', 'link', 'show'],
        member.name + '-tun-absence'))
    require([row['ifname'] for row in links] == ['lo'], 'TUN_REMAINS_AFTER_MEMBER_EXIT')
    keeper.process.stdin.write(b'\n')
    keeper.process.stdin.flush()
    require(keeper.exited() == 0, 'KEEPER_UNCLEAN_EXIT')
    return {'stopped': True, 'member_exit': member.process.returncode,
            'tun_absent_while_keeper_live': True, 'keeper_exit': 0}


def definition(actor, plan):
    service = plan['service']
    body = (bytes.fromhex(service['id']) + bytes.fromhex(service['namespace'])
            + struct.pack('>HB', service['port'], 1)
            + bytes.fromhex(plan['subject_node']) + struct.pack('>H', 8080))
    require(len(bytes.fromhex(service['id'])) == 16 and service['port'] == 8443,
            'FIXTURE_SERVICE_CONTRACT')
    return actor.command(
        'local.definition', 'definition',
        {'body': body.hex(), 'expires': int(time.time()) + 600},
    )['id']


def restored_definition(actor, plan, receipt):
    service = plan['service']['id']
    node = plan['subject_node']
    body = (bytes.fromhex(service) + os.urandom(16) + bytes.fromhex(receipt)
            + bytes.fromhex(node) + struct.pack('>HH', 8080, 1))
    actor.command('local.instance', 'instance', {'body': body.hex()})
    row = actor.command('local.candidates', 'candidates', {'service': service})
    require(any(item['definition'] == receipt and item['node'] == node
                and item['port'] == 8080 for item in row['items']),
            'RESTORED_DEFINITION_CANDIDATE_MISSING')
    return {'saved_definition_loaded': True, 'fresh_instance_candidate': True}


def pinned(path, wanted):
    lexical(path)
    require(ROOT in path.parents, 'BINARY_OUTSIDE_REPOSITORY')
    ancestors(path.parent)
    meta = path.lstat()
    require(stat.S_ISREG(meta.st_mode) and meta.st_uid == os.geteuid()
            and not meta.st_mode & 0o022 and os.access(path, os.X_OK), 'UNSAFE_BINARY')
    require(re.fullmatch('[0-9a-f]{64}', wanted or '') is not None, 'SHA256_PIN_REQUIRED')
    require(digest(path) == wanted, 'BINARY_SHA256_MISMATCH')
    return wanted


def source_hashes():
    rows = {}
    for name in SOURCES:
        path = ROOT / name
        ancestors(path.parent)
        require(stat.S_ISREG(path.lstat().st_mode), 'UNSAFE_SOURCE_FILE')
        rows[name] = digest(path)
    return rows


def case_injection(name):
    if name not in INJECTIONS:
        require(name in ('fresh_s1', 'stale_s0'), 'UNKNOWN_CASE')
        return None, None
    target, error, mutation, offset = INJECTIONS[name]
    return {'file': target, 'mutation': mutation, 'offset': offset}, error


def validate_case_job(name, job):
    require(job['name'] == name, 'CASE_NAME_MISMATCH')
    injection, error = case_injection(name)
    require(job['injection'] == injection and job['expected_error'] == error,
            'CASE_INJECTION_NOT_WHITELISTED')
    require(job.get('initialize', False) is False, 'CASE_INITIALIZE_FORBIDDEN')


def injected_manifest(copy, expected, injection):
    # Skip only the intended content/absence comparison, never filesystem safety.
    target = injection['file']
    missing = injection['mutation'] == 'remove_case_copy_file'
    rows = manifest(copy, allow_missing_ipam=missing)
    require(set(rows) == set(expected) - ({target} if missing else set()),
            'INJECTED_FILE_SET_MISMATCH')
    for name, row in rows.items():
        if name != target:
            require(row == expected[name], 'UNINTENDED_CASE_MUTATION')
        else:
            require(row['sha256'] != expected[name]['sha256'], 'INJECTION_NOT_PRESENT')
            extra = 1 if injection['mutation'] == 'append_byte_case_copy' else 0
            require(row['size'] == expected[name]['size'] + extra, 'INJECTION_SIZE_MISMATCH')


def application_error_exit(code):
    require(code > 0, 'INJECTED_CASE_NOT_NORMAL_ERROR_EXIT')


def validate_copy_identity(copy, original):
    require((copy.st_dev, copy.st_ino) != (original.st_dev, original.st_ino),
            'CASE_COPY_IS_ORIGINAL_LIVE')


def case_child(job_path, socket_directory):
    global IO_DEADLINE
    # Internal entry has no arbitrary argv/config interface. Revalidate exact owned paths.
    ancestors(job_path.parent)
    job = read_private(job_path)
    IO_DEADLINE = job['end']
    cleanup_end = job['cleanup_end']
    arm()
    check_deadline(cleanup_end)
    signal.setitimer(signal.ITIMER_REAL, cleanup_end - time.monotonic())
    private = Path(job['private'])
    require(private.parent.parent == BASE and private.name == 'private',
            'DEDICATED_PRIVATE_DIRECTORY_REQUIRED')
    ancestors(private)
    protected(private.parent, directory=True)
    protected(private, directory=True)
    case_dir = job_path.parent
    require(case_dir.parent == private / 'cases' and job_path.name == 'job.json'
            and case_dir.name in ('fresh_s1', 'stale_s0', *INJECTIONS),
            'INVALID_CASE_JOB_PATH')
    protected(case_dir, directory=True)
    validate_case_job(case_dir.name, job)
    binary = Path(job['binary'])
    pinned(binary, job['binary_sha256'])
    require(source_hashes() == job['source_sha256'], 'SOURCE_CHANGED')
    runner = Runner(case_dir, min(job['end'], time.monotonic() + 20), cleanup_end)
    result = {'status': 'FAIL', 'name': job['name'], 'initialize': False,
              'injection': job['injection'],
              'injected_content_comparison_exempted': bool(job['injection'])}
    arm()
    try:
        ns = namespace_facts(runner)
        require(ns['mnt'] != job['parent_ns']['mnt']
                and ns['net'] == job['parent_ns']['net']
                and ns['user'] == job['parent_ns']['user'], 'CASE_NAMESPACE_MISMATCH')
        private_propagation(runner)
        copy = case_dir / 'live'
        ancestors(copy)
        protected(copy, directory=True)
        protected(private / 'live', directory=True)
        before = (private / 'live').stat()
        intended = copy.stat()
        validate_copy_identity(intended, before)
        if job['injection']:
            injected_manifest(copy, job['expected_manifest'], job['injection'])
        else:
            manifest(copy, job['expected_manifest'])
        runner.run(['mount', '--bind', str(copy), str(private / 'live')], 'bind-case-copy')
        mounted = (private / 'live').stat()
        intended = copy.stat()
        require((mounted.st_dev, mounted.st_ino) == (intended.st_dev, intended.st_ino),
                'CASE_BIND_INODE_MISMATCH')
        result['bind_target_is_case_copy'] = True
        # canonicalize() used by the management binding still sees the original absolute live path.
        require((private / 'live/management.state').resolve()
                == private / 'live/management.state', 'LIVE_REALPATH_CHANGED')
        plan = read_private(private / 'fixture/recovery-plan.json')
        member, keeper, info = start_member(runner, binary, private, plan, False, 'restored',
                                            socket_directory, job['host_config'])
        if job['injection']:
            # Wait for actual process exit, retain all raw text privately, and demand an
            # exact error token. No timeout/command_error is accepted as application rejection.
            code = member.exited()
            application_error_exit(code)
            rows = []
            for line in member.raw:
                try:
                    rows.append(json.loads(line))
                except (ValueError, UnicodeError):
                    pass
            require(not any(row.get('event') in ('started', 'ready') for row in rows),
                    'INJECTED_CASE_BECAME_READY')
            token = job['expected_error']
            stderr = member.stderr_path.read_text(errors='replace')
            text = b''.join(member.raw).decode(errors='replace') + '\n' + stderr
            require(re.search(r'(?<![A-Z0-9_])' + re.escape(token) + r'(?![A-Z0-9_])', text),
                    'EXPECTED_APPLICATION_ERROR_NOT_OBSERVED')
            # Require a normal positive error exit, never a signal termination.
            result.update({'ready': False, 'observed_error': token, 'member_exit': code})
            links = json.loads(runner.run(
                ['nsenter', f'--net=/proc/{info["pid"]}/ns/net', '--', 'ip', '-j', 'link', 'show'],
                'rejected-tun-absence'))
            require([row['ifname'] for row in links] == ['lo'], 'REJECTED_TUN_REMAINS')
            keeper.process.stdin.write(b'\n')
            keeper.process.stdin.flush()
            require(keeper.exited() == 0, 'KEEPER_UNCLEAN_EXIT')
            result.update({'verdict': 'APPLICATION_REJECTED',
                           'tun_absent_while_keeper_live': True, 'keeper_exit': 0})
        else:
            member_startup(member)
            status = head_status(member, job['head']['head'])
            require(status == job['head'], 'RESTORED_HEAD_OR_DIGEST_MISMATCH')
            result.update({'ready': True, 'head': status,
                           'verdict': verdict(True, status['head'], job['fresh_head'])})
            if job['name'] == 'fresh_s1':
                result.update(restored_definition(member, plan, job['definition']))
            else:
                require(result['verdict'] == 'REJOIN_BLOCKED/STALE_SNAPSHOT',
                        'STALE_SNAPSHOT_NOT_BLOCKED')
            result.update(finish_member(runner, member, keeper, info))
        check_deadline(runner.end)
        result['status'] = 'EXPECTED'
    except BaseException as error:
        IO_DEADLINE = cleanup_end
        private_failure(case_dir)
        result['error'] = str(error) if isinstance(error, Failure) else 'INTERNAL_CASE_ERROR'
    finally:
        result['owners'], result['cleanup_errors'] = runner.cleanup()
        result['no_known_live_process'] = all(row['exit'] is not None for row in result['owners'])
        if result['cleanup_errors']:
            result['status'] = 'FAIL'
        save(case_dir / 'case-result.json', result)
    check_deadline(cleanup_end)
    return 0 if result['status'] == 'EXPECTED' else 1


def new_private(path):
    lexical(path)
    require(BASE in path.parents and path.parent.parent == BASE and path.name == 'private',
            'DEDICATED_PRIVATE_DIRECTORY_REQUIRED')
    require(re.fullmatch('[A-Za-z0-9][A-Za-z0-9_-]{0,79}', path.parent.name),
            'INVALID_RUN_NAME')
    ancestors(ROOT)
    for parent in (ROOT / '.artifacts', BASE):
        if not parent.exists():
            make_directory(parent)
        ancestors(parent)
    require(not os.path.lexists(path.parent), 'FRESH_RUN_DIRECTORY_REQUIRED')
    make_directory(path.parent)
    make_directory(path)
    ancestors(path)
    return path


def execute(args, socket_directory):
    global IO_DEADLINE
    started = time.monotonic()
    end, cleanup_end = started + 165, started + 180
    IO_DEADLINE = end
    arm()
    signal.setitimer(signal.ITIMER_REAL, cleanup_end - time.monotonic())
    private = new_private(args.directory)
    runner = Runner(private, end, cleanup_end)
    report = {
        'status': 'BLOCKED', 'scope': 'owned offline local loading and rejection drill; not repair',
        'native_acceptance': False, 'physical_acceptance': False,
        'production_acceptance': False, 'safe_rejoin_proven': False,
        'credentials_backed_up': False, 'exhaustive_resource_audit': False,
        'cases': {}, 'original_unchanged': False, 'snapshots_unchanged': False,
        'inode_mtime_ctime_unchanged': False,
    }
    expected = {}
    identities = {}
    evidence_hashes = {}
    original = None
    pins = None
    source = None
    try:
        require(Path.cwd() == ROOT and ROOT.resolve() == ROOT, 'CURRENT_SOURCE_ROOT_REQUIRED')
        source = source_hashes()
        pins = {'member': pinned(args.binary, args.binary_sha256),
                'fixture': pinned(args.fixture_binary, args.fixture_sha256)}
        report.update({'source_sha256': source, 'binary_sha256': pins,
                       'binary_argv': {'member_prefix': [str(args.binary), 'member', 'run', '--json', '--mode', 'host'],
                                       'fixture': [str(args.fixture_binary), '--exact',
                                                   'prepare_recovery_fixture', '--nocapture']}})
        ns = namespace_facts(runner)
        private_propagation(runner)
        runner.run(['ip', 'link', 'set', 'lo', 'up'], 'controller-lo')
        report['status'] = 'FAIL'
        fixture = private / 'fixture'
        runner.run([str(args.fixture_binary), '--exact', 'prepare_recovery_fixture', '--nocapture'],
                   'fresh-fixture', {**ENV, 'MESH_RECOVERY_FIXTURE': str(fixture)})
        protected(fixture, directory=True)
        # Credentials are checked by metadata only; never read/export their bytes.
        for name in ('node0.id', 'node1.id', 'node0.ticket', 'node1.ticket',
                     'public.json', 'recovery-plan.json'):
            protected(fixture / name)
        plan = read_private(fixture / 'recovery-plan.json')
        require(len(plan['configure']) == 3
                and plan['advance']['method'] == 'local.config_submit'
                and all(row['method'] == 'local.config_submit' for row in plan['configure']),
                'FIXTURE_SIGNED_COMMAND_CONTRACT')
        live = private / 'live'
        make_directory(live)
        make_directory(live / 'state')
        make_directory(private / 'snapshots')
        make_directory(private / 'cases')
        heads = {}
        host_config = str(args.host_config) if args.host_config else None
        if args.host_config:
            lexical(args.host_config)
        member, keeper, info = start_member(runner, args.binary, private, plan, True, 'initial',
                                            socket_directory, host_config)
        startup = member_startup(member, allow_unconfigured=True)
        for head, command in enumerate(plan['configure'], start=1):
            member.command(command['method'], 'config_queued', command['params'])
            # A queued receipt is not a commit; dependent proposals need the prior durable view.
            head_status(member, head, require_address=False)
        heads['S0'] = head_status(member, 3)
        if startup == 'started':
            member_startup(member)
        receipt = definition(member, plan)
        report['initial_stop'] = finish_member(runner, member, keeper, info)
        expected['S0'] = manifest(live)
        copy_snapshot(live, private / 'snapshots/S0', expected['S0'])
        identities['snapshots/S0'] = tree_identity(private / 'snapshots/S0', expected['S0'])
        manifest_path = private / 'snapshots/S0-manifest.json'
        save(manifest_path, expected['S0'])
        evidence_hashes[str(manifest_path)] = digest(manifest_path)
        member, keeper, info = start_member(runner, args.binary, private, plan, False, 'advance',
                                            socket_directory, host_config)
        member_startup(member)
        member.command(plan['advance']['method'], 'config_queued', plan['advance']['params'])
        heads['S1'] = head_status(member, 4)
        report['advanced_stop'] = finish_member(runner, member, keeper, info)
        original = manifest(live)
        expected['S1'] = original
        copy_snapshot(live, private / 'snapshots/S1', original)
        identities['live'] = tree_identity(live, original)
        identities['snapshots/S1'] = tree_identity(private / 'snapshots/S1', original)
        save(private / 'immutable-tree-evidence.json', identities)
        evidence_hashes[str(private / 'immutable-tree-evidence.json')] = digest(
            private / 'immutable-tree-evidence.json')
        manifest_path = private / 'snapshots/S1-manifest.json'
        save(manifest_path, original)
        evidence_hashes[str(manifest_path)] = digest(manifest_path)
        save(private / 'head-evidence.json', {'heads': heads, 'definition': receipt})
        evidence_hashes[str(private / 'head-evidence.json')] = digest(private / 'head-evidence.json')
        require(expected['S0']['state/member.sequence'] != original['state/member.sequence'],
                'SEQUENCE_DID_NOT_ADVANCE')
        report['heads'] = heads

        # The mixed copy is blocked by the operator's manifest, never launched.
        mixed = private / 'cases/mixed'
        make_directory(mixed)
        copy_snapshot(private / 'snapshots/S1', mixed / 'live', original)
        with (mixed / 'live/state/member.sequence').open('wb') as output:
            output.write((private / 'snapshots/S0/state/member.sequence').read_bytes())
        try:
            manifest(mixed / 'live', original)
        except Failure as error:
            require(str(error) == 'MANIFEST_CONTENT_MISMATCH', 'WRONG_MIXED_REJECTION')
        else:
            raise Failure('MIXED_SNAPSHOT_ACCEPTED')
        report['cases']['mixed'] = {'status': 'EXPECTED', 'launched': False,
                                     'verdict': 'OPERATOR_BLOCKED/MANIFEST_CONTENT_MISMATCH',
                                     'application_rejection_claimed': False}
        for name in ('fresh_s1', 'stale_s0', *INJECTIONS):
            case_dir = private / 'cases' / name
            make_directory(case_dir)
            snapshot = 'S0' if name == 'stale_s0' else 'S1'
            copy_snapshot(private / 'snapshots' / snapshot, case_dir / 'live', expected[snapshot])
            injection, error = case_injection(name)
            if injection:
                path = case_dir / 'live' / injection['file']
                if injection['mutation'] == 'remove_case_copy_file':
                    path.unlink()
                elif injection['mutation'] == 'append_byte_case_copy':
                    with path.open('ab') as output:
                        output.write(b'\0')
                else:
                    with path.open('r+b') as output:
                        offset = injection['offset']
                        output.seek(offset, os.SEEK_END if offset < 0 else os.SEEK_SET)
                        byte = output.read(1)
                        require(len(byte) == 1, 'INJECTION_TARGET_EMPTY')
                        output.seek(-1, os.SEEK_CUR)
                        output.write(bytes([byte[0] ^ 0x80]))
            job = {'name': name, 'private': str(private), 'binary': str(args.binary),
                   'binary_sha256': pins['member'], 'source_sha256': source,
                   'host_config': host_config,
                   'parent_ns': ns, 'head': heads[snapshot], 'fresh_head': heads['S1']['head'],
                   'definition': receipt, 'injection': injection, 'expected_error': error,
                   'expected_manifest': expected[snapshot], 'end': end,
                   'cleanup_end': cleanup_end}
            save(case_dir / 'job.json', job)
            child = runner.actor(['unshare', '--mount', '--', sys.executable, '-B', str(SCRIPT),
                                  '--case-job', str(case_dir / 'job.json')], name + '-controller')
            # Each controller is itself bounded; on timeout cleanup signals it first so
            # it can reap its own direct keeper/member before this parent reaps it.
            code = child.exited()
            result = read_private(case_dir / 'case-result.json')
            report['cases'][name] = result
            require(code == 0 and result['status'] == 'EXPECTED', 'CASE_FAILED_' + name.upper())
            manifest(live, original)
        require(len(report['cases']) == 8, 'INCOMPLETE_CASE_SET')
        check_deadline(end)
        report['status'] = 'SCOPED_RECOVERY_DRILL_PASS'
    except BaseException as error:
        IO_DEADLINE = cleanup_end
        private_failure(private)
        report['error'] = str(error) if isinstance(error, Failure) else 'INTERNAL_DRILL_ERROR'
        if report['status'] != 'BLOCKED':
            report['status'] = 'FAIL'
    finally:
        report['owners'], report['cleanup_errors'] = runner.cleanup()
        # Re-read immutable evidence from the parent mount namespace, also on failure.
        try:
            if original is not None:
                manifest(private / 'live', original)
                report['original_unchanged'] = True
            for name, rows in expected.items():
                manifest(private / 'snapshots' / name, rows)
            require(all(digest(Path(path)) == value for path, value in evidence_hashes.items()),
                    'EVIDENCE_CHANGED')
            for name, facts in identities.items():
                rows = original if name == 'live' else expected[Path(name).name]
                require(tree_identity(private / name, rows) == facts, 'IMMUTABLE_TREE_CHANGED')
            report['inode_mtime_ctime_unchanged'] = set(identities) == {
                'live', 'snapshots/S0', 'snapshots/S1'}
            report['snapshots_unchanged'] = set(expected) == {'S0', 'S1'}
            report['evidence_sha256'] = {str(Path(path).relative_to(private)): value
                                         for path, value in evidence_hashes.items()}
            if source is not None:
                require(source_hashes() == source, 'SOURCE_CHANGED')
            if pins is not None:
                pinned(args.binary, pins['member'])
                pinned(args.fixture_binary, pins['fixture'])
        except BaseException:
            report['cleanup_errors'].append('IMMUTABLE_EVIDENCE_OR_PIN_CHECK_FAILED')
        all_owners = report['owners'] + [owner for case in report['cases'].values()
                                        for owner in case.get('owners', [])]
        report['no_known_live_process'] = all(row['exit'] is not None for row in all_owners)
        if runner.cleanup_signals:
            report['cleanup_errors'].append('SIGNAL_DURING_FINAL_READBACK')
        if report['cleanup_errors'] or not report['no_known_live_process']:
            report['status'] = 'FAIL'
        if report['status'] == 'SCOPED_RECOVERY_DRILL_PASS':
            require(report['original_unchanged'] and report['snapshots_unchanged'],
                    'FINAL_EVIDENCE_INCOMPLETE')
        save(private.parent / 'result.json', report)
    check_deadline(cleanup_end)
    print(json.dumps(report, sort_keys=True))
    check_deadline(cleanup_end)
    signal.setitimer(signal.ITIMER_REAL, 0)
    return 0 if report['status'] == 'SCOPED_RECOVERY_DRILL_PASS' else 1


def reliability_selfchecks():
    """Fake processes/clocks only: never call Popen, start a thread or touch disk."""
    import io
    from types import SimpleNamespace
    from unittest.mock import patch

    global IO_DEADLINE
    saved_deadline = IO_DEADLINE
    tests = []

    def rejected(call, code):
        try:
            call()
        except Failure as error:
            require(str(error) == code, 'SELFCHECK_WRONG_FAILURE')
        else:
            raise Failure('SELFCHECK_MISSING_FAILURE')

    class LogPath:
        def __truediv__(self, name):
            return LogPath()

        def open(self, mode):
            return io.BytesIO()

    class FakeProcess:
        pid = 123456789  # Never passed to an OS process API.

        def __init__(self):
            self.stdin = io.BytesIO()
            self.stdout = io.BytesIO()
            self.returncode = None
            self.killed = False
            self.reaped = False

        def poll(self):
            return self.returncode

        def kill(self):
            self.killed = True

        def terminate(self):
            self.killed = True

        def wait(self, timeout):
            require(timeout > 0 and self.killed, 'SELFCHECK_UNBOUNDED_FAKE_WAIT')
            self.returncode = -9
            self.reaped = True
            return self.returncode

    for scenario in ('spawn_signal_window', 'thread_start_failure'):
        spawned = []
        handlers = {number: interrupted for number in
                    (signal.SIGINT, signal.SIGTERM, signal.SIGALRM)}

        def install(number, handler):
            previous = handlers[number]
            handlers[number] = handler
            return previous

        def popen(*args, **kwargs):
            child = FakeProcess()
            spawned.append(child)
            if scenario == 'spawn_signal_window':
                # Popen has created its child, but has not returned it for registration.
                handlers[signal.SIGTERM](signal.SIGTERM, None)
            return child

        class FakeThread:
            ident = None
            started = False

            def __init__(self, **kwargs):
                pass

            def start(self):
                if scenario == 'thread_start_failure':
                    raise Failure('INJECTED_THREAD_START_FAILURE')
                self.ident = 1
                self.started = True

            def join(self, timeout):
                require(timeout > 0, 'SELFCHECK_UNBOUNDED_FAKE_JOIN')

            def is_alive(self):
                return False

        runner = object.__new__(Runner)
        runner.logs = LogPath()
        runner.end = time.monotonic() + 10
        runner.cleanup_end = runner.end + 15
        runner.actors = []
        runner.cleanup_signals = []
        with patch.object(subprocess, 'Popen', popen), \
                patch.object(threading, 'Thread', FakeThread), \
                patch.object(signal, 'signal', install), \
                patch.object(signal, 'getsignal', lambda number: handlers[number]):
            code = ('INTERRUPTED_SIGTERM' if scenario == 'spawn_signal_window'
                    else 'INJECTED_THREAD_START_FAILURE')
            rejected(lambda: Actor(runner, ['fake'], 'fake'), code)
            require(len(runner.actors) == 1 and len(spawned) == 1,
                    'SELFCHECK_SPAWN_NOT_REGISTERED')
            actor = runner.actors[0]
            require(actor.process is spawned[0] and spawned[0].killed and spawned[0].reaped,
                    'SELFCHECK_SPAWN_NOT_REAPED')
            if scenario == 'spawn_signal_window':
                require(actor.thread.started, 'SELFCHECK_SIGNAL_DELIVERED_BEFORE_HANDOFF')
            owners, errors = runner.cleanup()
            require(errors == ['FORCED_CHILD_TERMINATION'] and owners[0]['exit'] == -9
                    and owners[0]['forced_termination']
                    and actor.stderr.closed and actor.stdout_log.closed,
                    'SELFCHECK_REGISTERED_CHILD_NOT_CLEANED')
        IO_DEADLINE = saved_deadline
        tests.append(scenario + '_registered_and_reaped')

    clock = [0.0]
    runner = SimpleNamespace(end=10.0, budget=lambda seconds=20: 1.0)

    class LateQueue:
        def get(self, timeout):
            clock[0] = 2.0
            return b'{"event":"ready"}\n'

    actor = object.__new__(Actor)
    actor.runner = runner
    actor.reader_failed = False
    actor.lines = LateQueue()
    with patch.object(time, 'monotonic', lambda: clock[0]):
        rejected(lambda: actor.wait('ready'), 'ABSOLUTE_DEADLINE_EXPIRED')
        clock[0] = 0.0

        def late_status(*args, **kwargs):
            clock[0] = 2.0
            return {'head': 4, 'head_id': 'a', 'digest': 'b',
                    'acl_materialized': True, 'business_materialized': True,
                    'addresses': [{'address': '10.19.0.1'}]}

        status_actor = SimpleNamespace(runner=runner, command=late_status)
        rejected(lambda: head_status(status_actor, 4), 'ABSOLUTE_DEADLINE_EXPIRED')
        clock[0] = 0.0
        early = {'head': 1, 'head_id': 'a', 'digest': 'b', 'acl_materialized': True,
                 'business_materialized': False, 'addresses': []}
        committed = SimpleNamespace(runner=runner, command=lambda *args, **kwargs: early)
        require(head_status(committed, 1, require_address=False)['head'] == 1,
                'SELFCHECK_COMMIT_WITHOUT_ADDRESS')
        clock[0] = 2.0
        cleanup_runner = object.__new__(Runner)
        cleanup_runner.cleanup_end = 1.0
        rejected(cleanup_runner.cleanup_budget, 'ABSOLUTE_DEADLINE_EXPIRED')
        expired_actor = object.__new__(Actor)
        expired_actor.runner = cleanup_runner
        expired_actor.process = FakeProcess()
        rejected(expired_actor.close, 'ABSOLUTE_DEADLINE_EXPIRED')
        require(expired_actor.process.killed and not expired_actor.process.reaped,
                'SELFCHECK_EXPIRED_REAP_CLAIM')
        IO_DEADLINE = 1.0
        rejected(lambda: digest(LogPath()), 'ABSOLUTE_DEADLINE_EXPIRED')
        clock[0] = 0.0

        class LateRead(io.BytesIO):
            def read(self, size):
                clock[0] = 2.0
                return super().read(size)

        late_path = SimpleNamespace(open=lambda mode: LateRead(b'bytes'))
        rejected(lambda: digest(late_path), 'ABSOLUTE_DEADLINE_EXPIRED')
    IO_DEADLINE = saved_deadline
    tests.extend(('late_ready_rejected', 'late_materialized_status_rejected',
                  'expired_cleanup_budget_rejected', 'expired_hash_budget_rejected',
                  'late_hash_read_rejected', 'expired_cleanup_no_reap_claim'))

    for name in ('fresh_s1', 'stale_s0', *INJECTIONS):
        injection, error = case_injection(name)
        job = {'name': name, 'injection': injection, 'expected_error': error}
        validate_case_job(name, job)
        rejected(lambda: validate_case_job('other', job), 'CASE_NAME_MISMATCH')
        if injection:
            for field, value in (('file', 'node0.id'), ('mutation', 'repair'),
                                 ('offset', -1)):
                bad = {**job, 'injection': {**injection, field: value}}
                rejected(lambda: validate_case_job(name, bad), 'CASE_INJECTION_NOT_WHITELISTED')
            rejected(lambda: validate_case_job(name, {**job, 'expected_error': 'OTHER'}),
                     'CASE_INJECTION_NOT_WHITELISTED')
    same = SimpleNamespace(st_dev=1, st_ino=2)
    rejected(lambda: validate_copy_identity(same, same), 'CASE_COPY_IS_ORIGINAL_LIVE')
    validate_copy_identity(SimpleNamespace(st_dev=1, st_ino=3), same)
    tests.extend(('case_job_whitelist', 'original_live_as_copy_rejected'))
    application_error_exit(1)
    for code in (0, -9, -15):
        rejected(lambda: application_error_exit(code), 'INJECTED_CASE_NOT_NORMAL_ERROR_EXIT')
    meta = SimpleNamespace(st_mode=stat.S_IFDIR | 0o700, st_uid=os.geteuid())
    protected(SimpleNamespace(lstat=lambda: meta), directory=True)
    for mode, uid in ((stat.S_IFDIR | 0o755, os.geteuid()),
                      (stat.S_IFDIR | 0o700, os.geteuid() + 1),
                      (stat.S_IFLNK | 0o700, os.geteuid())):
        bad_meta = SimpleNamespace(st_mode=mode, st_uid=uid)
        rejected(lambda: protected(SimpleNamespace(lstat=lambda: bad_meta), directory=True),
                 'UNPROTECTED_PRIVATE_PATH')
    tests.extend(('signalled_member_exit_rejected', 'unsafe_copy_root_rejected'))
    return tests


def main():
    sys.dont_write_bytecode = True
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group()
    group.add_argument('--selfcheck', action='store_true')
    group.add_argument('--execute', action='store_true')
    group.add_argument('--case-job', type=Path, help=argparse.SUPPRESS)
    parser.add_argument('--binary', type=Path)
    parser.add_argument('--binary-sha256')
    parser.add_argument('--fixture-binary', type=Path)
    parser.add_argument('--fixture-sha256')
    parser.add_argument('--directory', type=Path)
    parser.add_argument('--host-config', type=Path)
    args = parser.parse_args()
    if not (args.execute or args.case_job):
        require(not any((args.binary, args.binary_sha256, args.fixture_binary,
                         args.fixture_sha256, args.directory, args.host_config)),
                'EXECUTE_REQUIRED_FOR_ARGUMENTS')
        return selfcheck()
    # 控制 socket 独立于快照目录，短路径留出 sockaddr_un 的空间。
    with tempfile.TemporaryDirectory(prefix='br-') as directory:
        if args.case_job:
            return case_child(args.case_job, Path(directory))
        require(all((args.binary, args.binary_sha256, args.fixture_binary,
                     args.fixture_sha256, args.directory)), 'EXPLICIT_EXECUTE_ARGUMENTS_REQUIRED')
        return execute(args, Path(directory))


if __name__ == '__main__':
    try:
        sys.exit(main())
    except Failure as error:
        code = str(error)
        status = 'FAIL' if 'DEADLINE' in code or 'INTERRUPTED' in code else 'BLOCKED'
        print(json.dumps({'status': status, 'error': code,
                          'safe_rejoin_proven': False}), file=sys.stderr)
        sys.exit(1)
    except Exception:
        # Tracebacks can include raw private JSON; never print them to a public terminal.
        print(json.dumps({'status': 'FAIL', 'error': 'INTERNAL_SETUP_ERROR'}), file=sys.stderr)
        sys.exit(1)
