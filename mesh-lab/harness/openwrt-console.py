#!/usr/bin/env python3
"""Boot one no-NIC OpenWrt KVM guest and ask it what it trusts in a local file repository.

Not a VM framework: base image, read-only payload and the private QEMU are fixed, the only
case is the APK repository-proof diagnosis, and the whole serial session shares one 90 s
deadline. The guest is asked to mount the read-only payload, to prove the files by digest, to
load two file:// indexes and to name the candidate version that index offers. An APK that 002
already saw rejected is not verified again: this slice only collects repository evidence.
Everything that decides a result lives in Plan, so --selfcheck drives it from a scripted
console without QEMU, a network or a namespace.
"""
import argparse
import collections
import contextlib
import json
import os
from pathlib import Path
import re
import selectors
import signal
import subprocess
import sys
import time
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
LAB = ROOT / 'target/openwrt-lab'
BASE = LAB / 'images/25.12.5/x86-64/openwrt-25.12.5-x86-64-generic-ext4-combined.img'
PAYLOAD = LAB / 'boot/003-apk-trust-diagnosis/payload.img'
QEMU_ROOT = LAB / 'tools/qemu/usr'
SESSION_SECONDS = 90.0
STOP_GRACE = 5.0
STOP_SETTLE = 5.0
POLL = 0.2
MAX_CONSOLE_BYTES = 4 * 1024 * 1024
# 004 typed 646 bytes into this guest and only 510 arrived, so the end marker was lost. Every
# frame we send (line, marker and newline) stays well under that, and an over-long one is
# refused before it is sent instead of being truncated or cut at a semicolon.
MAX_SEND_BYTES = 400
PRESS_ENTER = rb'Please press Enter'
ROOT_PROMPT = rb'root@\(none\):~#'
LOCAL_REPOS = ('base', 'packages')                # one payload directory per local feed
# The official feed lines end in packages.adb, not in a directory (this image's own
# /etc/apk/repositories.d/distfeeds.list), so each local repository points at the index file.
REPO_INDEXES = tuple(name + '/packages.adb' for name in LOCAL_REPOS)
PACKAGES_FEED = REPO_INDEXES[1]                  # the feed the candidate package comes from
TARGET_PACKAGE = 'miniupnpd-nftables'
# The candidate the local index has to name. It never appears in a command line we type, so
# only guest output can put it in the transcript; the tty echo cannot manufacture this answer.
TARGET_VERSION = '2.3.9-r2'
NEW_REPOS_FILE = '/tmp/repositories'
KEY_GLOB = '/etc/apk/keys/*.pem'
PAYLOAD_FILES = (
    'base/packages.adb',
    'packages/packages.adb',
    'packages/libmnl0-1.0.5-r1.apk',
    'packages/libnftnl11-1.3.1-r1.apk',
    'packages/miniupnpd-nftables-2.3.9-r2.apk',
)
# What attempt-002's guest printed with sha256sum over this same payload, in this order. It
# proves the payload image still holds the files 003 reviewed; it says nothing about the
# signature of an APK or of an index.
EXPECTED_SHA256 = {
    'base/packages.adb':
        'dc4be2fba0850a10f380d4f8aff82a29a31e4582df88170809bf1d8771a8f35f',
    'packages/packages.adb':
        'ac8377da9ab93899fc7f693e785b221834d251166dbd3efde5437d0b6823f344',
    'packages/libmnl0-1.0.5-r1.apk':
        '971eb9cffd0f85f0b2efb285cc1e2aeaef53c57d4f91fc0c8465e347592d5411',
    'packages/libnftnl11-1.3.1-r1.apk':
        '698ce141395be09db008ddcd2a520a2d07c5062b5c13371430a64fc87c0e7454',
    'packages/miniupnpd-nftables-2.3.9-r2.apk':
        'c231cdf1f25b6a08f1c6f2f3a44cd5ece3eb9a7219b31465a0d45d65e4d1eed9',
}
# Never reaches the guest: each of these would manufacture a trust answer instead of reading
# one. The candidate version is barred from the apk calls only (see Plan.apk_stage): the
# precheck has to name the payload file that carries it, and a name is not an answer.
FORBIDDEN = (b'--allow-untrusted', b'--force', b'apk add', b'keys-dir', b'--simulate')
# What may be called a cryptographic refusal, what is only a repository that is not there, and
# what is a generic error that blocks proof without naming a cause. None of them may be read as
# trust, and none may hinge on the case apk happens to print.
CRYPTO_REFUSED = re.compile(r'UNTRUSTED|BAD signature|invalid signature|missing signature', re.I)
MISSING_INDEX = re.compile(r'No such file|can.t open|cannot open|unable to open', re.I)
ERROR_LINE = re.compile(r'ERROR|failed', re.I)
UNAVAILABLE = re.compile(r'unrecognized option|unknown option|invalid option|'
                         r'unrecognized command|unknown command|usage:', re.I)


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


class CommandFailed(RuntimeError):
    """A guest command returned a non-zero status, so nothing after it may run."""

    def __init__(self, stage, rc):
        self.stage, self.rc = stage, rc
        super().__init__(f'{stage} returned {rc}')


class PrecheckFailed(RuntimeError):
    """The disk precheck did not produce the facts the APK stages depend on."""


class ConsoleTimeout(RuntimeError):
    pass


class ConsoleEOF(RuntimeError):
    pass


class ConsoleTooLarge(RuntimeError):
    pass


class Serial:
    """QEMU's stdio serial over two pipes: no read ever blocks past its timeout."""

    def __init__(self, reader, writer):
        self.reader, self.writer = reader, writer
        self.eof = False
        self.selector = selectors.DefaultSelector()
        self.selector.register(self.reader, selectors.EVENT_READ)

    def read(self, timeout):
        if not self.selector.select(timeout):
            return b''
        chunk = os.read(self.reader, 65536)
        if not chunk:
            self.eof = True
        return chunk

    def write(self, data):
        os.write(self.writer, data)


class Console:
    """One serial line discipline: every wait ends at the session deadline, never at a sleep."""

    def __init__(self, link, deadline, clock=time.monotonic):
        self.link, self.deadline, self.clock = link, deadline, clock
        self.text = b''
        self.pos = 0
        self.index = 0
        self.steps = []

    def send(self, data):
        self.link.write(data)

    def wait(self, pattern, what):
        regex = re.compile(pattern)
        while True:
            match = regex.search(self.text, self.pos)
            if match:
                self.pos = match.end()
                return match
            self.fill(what)

    def fill(self, what):
        left = self.deadline - self.clock()
        if left <= 0:
            raise ConsoleTimeout(f'no {what} before the session deadline')
        chunk = self.link.read(min(left, POLL))
        if not chunk:
            if self.link.eof:
                raise ConsoleEOF(f'serial EOF while waiting for {what}')
            return
        self.text += chunk
        if len(self.text) > MAX_CONSOLE_BYTES:
            raise ConsoleTooLarge(f'console exceeded {MAX_CONSOLE_BYTES} bytes')

    def command(self, line, stage):
        """Send one line and wait for that line's own end marker and number.

        The marker is line-anchored and must be followed by digits, so neither the tty echo of
        the command (`...=$?`) nor a wrapped fragment of it can be read as completion.
        """
        self.index += 1
        marker = f'__RT_CONSOLE_{self.index}_DONE__'.encode()
        start = len(self.text)
        data = line.encode() + b'; echo ' + marker + b'=$?\n'
        require(not any(bad in data for bad in FORBIDDEN), f'refused shortcut in {stage}')
        require(len(data) <= MAX_SEND_BYTES,
                f'{stage} frame is {len(data)} bytes, above the {MAX_SEND_BYTES}-byte serial line')
        self.send(data)
        match = self.wait(rb'(?m)^' + marker + rb'=(\d+)\r?$', f'{stage} end marker')
        rc = int(match.group(1))
        self.steps.append({'stage': stage, 'line': line, 'rc': rc, 'bytes': len(data),
                           'marker': marker.decode(), 'start': start, 'end': self.pos})
        if rc != 0:
            raise CommandFailed(stage, rc)
        return rc


def file_check(name):
    """One payload file: non-empty, and its digest is what the guest prints back."""
    path = '/mnt/pkg/' + name
    return f'test -s {path} && sha256sum {path}'


def precheck_steps():
    """The disk precheck as short commands, in the only order that can produce evidence.

    Each step is one line with its own marker and rc, because a longer line loses its marker
    on this guest (004). A step that fails stops the plan; the digests are checked afterwards.
    """
    steps = [('precheck_mkdir', 'mkdir -p /mnt/pkg'),
             ('precheck_mount', 'mount -o ro /dev/vdb /mnt/pkg; rc=$?; '
                                'echo MOUNT_RC=$rc; test $rc -eq 0'),
             ('precheck_ro', "grep -q ' /mnt/pkg ext4 ro' /proc/mounts; ro=$?; "
                             'echo MNT_RO=$ro; test $ro -eq 0')]
    for name in PAYLOAD_FILES:
        steps.append((f'file:{name}', file_check(name)))
    return steps


# 005 showed this guest's apk3 rejecting --no-scripts while parsing the command line, so it is
# gone; --no-network and --repositories-file are left exactly as they were. Only these two
# read-only calls may reach the guest, and nothing else can be smuggled into them.
APK_FLAGS = f'--no-network --repositories-file {NEW_REPOS_FILE}'
APK_COMMANDS = (f'apk {APK_FLAGS} update',
                f'apk {APK_FLAGS} policy {TARGET_PACKAGE}')


def apk_command(subcommand):
    """One of the two read-only apk calls; anything else is refused before it is built."""
    command = f'apk {APK_FLAGS} {subcommand}'
    require(command in APK_COMMANDS, f'apk call outside the read-only whitelist: {command}')
    return command


def repo_urls():
    """The two index files themselves; the payload layout decides the paths, not apk."""
    return tuple('file:///mnt/pkg/' + name for name in REPO_INDEXES)


def last_number(text, pattern):
    found = re.findall(pattern, text)
    return int(found[-1]) if found else None


def digests_in(text):
    """The sha256sum lines one command printed, keyed by path; nothing else can look like one."""
    found = {}
    for line in text.splitlines():
        match = re.fullmatch(r'([0-9a-f]{64})  (\S+)', line.strip())
        if match:
            found[match.group(2)] = match.group(1)
    return found


class Plan:
    """The one fixed plan: prove the disk, then ask the guest what the local index offers."""

    def __init__(self, console):
        self.console = console
        self.facts = {'stages': {}, 'mount_rc': None, 'mount_ro': None,
                      'sha256': {}, 'keys_before': {}, 'keys_after': {}, 'stopped': None}

    def run(self):
        try:
            self.activate()
            self.precheck()
            self.keys('keys_before')
            self.local_repository()
            self.update()
            self.policy()
            self.keys('keys_after')
        except CommandFailed as failure:
            self.facts['stopped'] = {'stage': failure.stage, 'rc': failure.rc}
        except PrecheckFailed as failure:
            self.facts['stopped'] = {'stage': 'precheck', 'reason': str(failure)}
        return self.diagnosis()

    def activate(self):
        self.console.wait(PRESS_ENTER, 'console activation prompt')
        # The console eats one keystroke to switch to the login shell; a bare Enter is not a
        # command, and sending a command with it is exactly how boot1 lost its first mount.
        self.console.send(b'\n')
        self.console.wait(ROOT_PROMPT, 'root prompt')

    def precheck(self):
        try:
            for name, command in precheck_steps():
                self.stage(command, name)
        finally:
            self.record_precheck()
        self.check_precheck()

    def check_precheck(self):
        """Only a 5/5 digest match with a read-only mount lets the apk stages start."""
        for name in PAYLOAD_FILES:
            fact = self.facts['sha256'][name]
            if not fact['match']:
                raise PrecheckFailed(f'sha256 mismatch on {name}: guest={fact["guest"]} '
                                     f'host={fact["expected"]}')

    def record_precheck(self):
        """What the precheck really printed, kept even when a command rejected it."""
        text = self.console.text
        self.facts['mount_rc'] = last_number(text, rb'MOUNT_RC=(\d+)')
        self.facts['mount_ro'] = last_number(text, rb'MNT_RO=(\d+)')
        observed = {match.group(2).decode(): match.group(1).decode() for match in
                    re.finditer(rb'(?m)^([0-9a-f]{64})  (/mnt/pkg/\S+)\r?$', text)}
        for name in PAYLOAD_FILES:
            guest = observed.get('/mnt/pkg/' + name)
            expected = EXPECTED_SHA256[name]
            self.facts['sha256'][name] = {'guest': guest, 'expected': expected,
                                          'match': guest == expected}

    def keys(self, stage):
        """The guest's own key digests: taken before and after, so a change cannot hide."""
        self.stage(f'sha256sum {KEY_GLOB}', stage)
        self.facts[stage] = digests_in(self.stage_output(stage))

    def local_repository(self):
        repos = ' '.join(repo_urls())
        self.stage(f"printf '%s\\n' {repos} > {NEW_REPOS_FILE}; cat {NEW_REPOS_FILE}",
                   'repositories')

    def update(self):
        self.apk_stage('update', 'apk_update')

    def policy(self):
        self.apk_stage(f'policy {TARGET_PACKAGE}', 'apk_policy')

    def apk_stage(self, subcommand, name):
        """Run one apk call; the candidate version must be asked for, never typed."""
        line = apk_command(subcommand)
        require(TARGET_VERSION not in line, f'{name} must not name the candidate version')
        self.stage(line, name)

    def stage(self, line, name):
        """Run one stage, and keep its frame and rc even when the guest rejects it."""
        try:
            self.console.command(line, name)
        finally:
            step = next((step for step in self.console.steps if step['stage'] == name), None)
            self.facts['stages'][name] = {'rc': step['rc'] if step else None,
                                          'output': self.frame(step)}

    def frame(self, step):
        """One stage's bytes as the guest printed them, without the lines around them."""
        if step is None:
            return ''
        return self.console.text[step['start']:step['end']].decode('utf-8', 'replace')

    def stage_rc(self, name):
        return self.facts['stages'].get(name, {}).get('rc')

    def stage_output(self, name):
        return self.facts['stages'].get(name, {}).get('output', '')

    def diagnosis(self):
        """The most this transcript proves; everything unproven is named as unproven."""
        update, policy = self.stage_output('apk_update'), self.stage_output('apk_policy')
        apk_output = update + policy
        refused = sorted(set(CRYPTO_REFUSED.findall(apk_output)))
        missing = sorted(set(MISSING_INDEX.findall(apk_output)))
        errors = sorted(set(ERROR_LINE.findall(apk_output)))
        unavailable = sorted(set(UNAVAILABLE.findall(apk_output)))
        facts = self.facts
        facts['keys_unchanged'] = (bool(facts['keys_before'])
                                  and facts['keys_before'] == facts['keys_after'])
        if facts['keys_after'] and not facts['keys_unchanged']:
            refused.append('apk keys changed during the run')
        # Whatever the label, a warning or an ERROR line blocks proof; only the label differs.
        blocked = bool(refused or missing or errors or unavailable)
        # A bare `OK: 182 packages` is what an empty repository set prints, so the update only
        # counts as loaded when it also named the two indexes it was told to read.
        facts['repository_loaded'] = (self.stage_rc('apk_update') == 0 and not blocked
                                      and all(url in update for url in repo_urls()))
        # The candidate version is never typed, and the source has to be the inserted feed.
        facts['proven_target_policy'] = (self.stage_rc('apk_policy') == 0 and not blocked
                                         and facts['keys_unchanged']
                                         and TARGET_VERSION in policy
                                         and 'file:///mnt/pkg/' + PACKAGES_FEED in policy)
        stop = facts['stopped'] or {}
        stage = stop.get('stage') or ''
        if stage.startswith('precheck') or stage.startswith('file:'):
            verdict = 'mount_digest_failed'
        elif unavailable:
            verdict = 'command_unavailable'
        elif refused:
            verdict = 'trust_refused'
        elif missing:
            verdict = 'repository_unavailable'
        elif facts['proven_target_policy']:
            verdict = 'proven_target_policy'
        elif facts['repository_loaded']:
            verdict = 'repository_loaded'
        else:
            verdict = 'incomplete'
        return {'verdict': verdict, 'stopped': facts['stopped'],
                'repository_loaded': facts['repository_loaded'],
                'proven_target_policy': facts['proven_target_policy'],
                'warnings': refused, 'repository_unavailable': missing, 'errors': errors,
                'command_unavailable': unavailable, 'keys_unchanged': facts['keys_unchanged']}


def inside(path):
    """One path, resolved, that still lives in this lab; a symlink out is refused."""
    resolved = Path(path).resolve()
    require(resolved.is_relative_to(LAB.resolve()), f'path escapes target/openwrt-lab: {path}')
    return resolved


def fixed():
    paths = {'base': inside(BASE), 'payload': inside(PAYLOAD),
             'qemu': inside(QEMU_ROOT / 'bin/qemu-system-x86_64'),
             'qemu_img': inside(QEMU_ROOT / 'bin/qemu-img'),
             'lib': inside(QEMU_ROOT / 'lib'), 'bios': inside(QEMU_ROOT / 'share/qemu')}
    for name in ('base', 'payload', 'qemu', 'qemu_img'):
        require(paths[name].is_file(), f'{name} is not a file: {paths[name]}')
    for name in ('lib', 'bios'):
        require(paths[name].is_dir(), f'{name} is not a directory: {paths[name]}')
    return paths


def new_run_directory(value):
    target = inside(value)
    require(target != LAB.resolve() and not target.exists(),
            f'run directory must be new, under target/openwrt-lab: {target}')
    target.mkdir(mode=0o700, parents=True)
    return target


def qemu_env(paths):
    env = dict(os.environ)
    env['LD_LIBRARY_PATH'] = str(paths['lib'])
    return env


def create_overlay(overlay, paths):
    """A fresh qcow2 over the untouched base: the guest writes nowhere near 001 or 003."""
    argv = [str(paths['qemu_img']), 'create', '-q', '-f', 'qcow2',
            '-b', str(paths['base']), '-F', 'raw', str(overlay)]
    result = subprocess.run(argv, env=qemu_env(paths), capture_output=True, text=True, timeout=60)
    require(result.returncode == 0, f'overlay creation failed: {result.stderr.strip()}')
    return {'argv': argv, 'returncode': result.returncode, 'stderr': result.stderr}


def qemu_argv(paths, overlay):
    return [str(paths['qemu']), '-name', 'openwrt-lab-console-trust', '-machine', 'pc',
            '-accel', 'kvm', '-cpu', 'host', '-smp', '2', '-m', '256',
            '-drive', f'file={overlay},format=qcow2,if=virtio,cache=writeback',
            '-drive', f'file={paths["payload"]},format=raw,if=virtio,readonly=on',
            '-L', str(paths['bios']), '-display', 'none', '-serial', 'stdio',
            '-monitor', 'none', '-nic', 'none', '-no-reboot']


def stop_qemu(process, grace=STOP_GRACE):
    """End the session we started and report what actually happened to it.

    A group signal is only sent while the child is provably the leader of its own group; a
    child we cannot address that way is signalled by pid (still ours until it is reaped) and
    the stop is written up as failed instead of pretending the session was released. Whether
    anything is left is read from the Popen itself, so an unproven cleanup is never reported
    as released. Nothing here raises: a failed stop must not replace the run's own error.
    """
    facts = {'signals': [], 'escalated': False, 'returncode': None, 'still_alive': True,
             'released': False, 'error': None,
             'method': 'SIGTERM to the owned session, SIGKILL only after the grace'}
    try:
        leader = os.getpgid(process.pid) == process.pid
    except ProcessLookupError:
        leader = None                                 # already gone: nothing left to address
    except OSError:
        leader = False                                # unknown: never signal a group we cannot prove
    if leader is None:
        facts['signals'].append('none_needed')
    elif leader:
        try:
            os.killpg(process.pid, signal.SIGTERM)
            facts['signals'].append('SIGTERM')
        except ProcessLookupError:
            facts['signals'].append('SIGTERM_absent')
        except OSError as error:
            facts['error'] = f'SIGTERM failed: {error}'
    else:
        # Not provably the leader, so a group signal could address something we did not start.
        facts['error'] = 'child is not its own process group; no group signal sent'
        try:
            process.terminate()
            facts['signals'].append('SIGTERM_child')
        except ProcessLookupError:
            facts['signals'].append('SIGTERM_absent')
        except OSError as error:
            facts['error'] = f'SIGTERM to the child failed: {error}'
    try:
        process.wait(timeout=grace)
    except subprocess.TimeoutExpired:
        try:
            if leader:
                os.killpg(process.pid, signal.SIGKILL)
            else:
                process.kill()
            facts['signals'].append('SIGKILL')
            facts['escalated'] = True
        except ProcessLookupError:
            pass
        except OSError as error:
            facts['error'] = f'SIGKILL failed: {error}'
        try:
            process.wait(timeout=STOP_SETTLE)
        except subprocess.TimeoutExpired:
            facts['error'] = 'still running after SIGKILL'
        except OSError as error:
            facts['error'] = f'wait failed: {error}'
    except OSError as error:
        facts['error'] = f'wait failed: {error}'
    try:
        code = process.poll()
    except OSError as error:
        code = None                                   # unknown counts as alive, never as released
        facts['error'] = f'poll failed: {error}'
    facts['returncode'] = code
    facts['still_alive'] = code is None
    facts['released'] = code is not None and facts['error'] is None
    return facts


def passed(diagnosis, cleanup):
    """A run passes only when the guest proved the target policy and nothing is left behind."""
    return (diagnosis.get('verdict') == 'proven_target_policy'
            and cleanup.get('released') is True)


def write_json(path, data):
    with path.open('x', encoding='utf-8') as output:
        json.dump(data, output, indent=2)
        output.write('\n')


def run(value):
    os.umask(0o077)
    paths = fixed()
    directory = new_run_directory(value)
    overlay = directory / 'overlay.qcow2'
    summary = {'directory': str(directory), 'deadline_s': SESSION_SECONDS, 'steps': [],
               'guest': {}, 'diagnosis': {'verdict': 'incomplete', 'stopped': None},
               'base': str(paths['base']), 'payload': str(paths['payload'])}
    process = serial = console = plan = None
    try:
        summary['overlay'] = create_overlay(overlay, paths)
        summary['argv'] = qemu_argv(paths, overlay)
        process = subprocess.Popen(summary['argv'], stdin=subprocess.PIPE,
                                   stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                   bufsize=0, env=qemu_env(paths), cwd=str(directory),
                                   start_new_session=True, close_fds=True)
        summary['pid'] = process.pid
        write_json(directory / 'launch.json',
                   {'argv': summary['argv'], 'pid': process.pid, 'directory': str(directory),
                    'LD_LIBRARY_PATH': str(paths['lib']), 'base': str(paths['base']),
                    'payload': str(paths['payload']), 'overlay': summary['overlay']})
        serial = Serial(process.stdout.fileno(), process.stdin.fileno())
        console = Console(serial, time.monotonic() + SESSION_SECONDS)
        plan = Plan(console)
        summary['diagnosis'] = plan.run()
    except (RuntimeError, OSError, subprocess.SubprocessError) as error:
        summary['diagnosis'] = {'verdict': 'incomplete', 'stopped': None,
                                'error': f'{type(error).__name__}: {error}'}
    finally:
        # A failing stop, log or summary write must never replace the run's own error, and a
        # stop we could not complete is written up as such instead of counting as released.
        try:
            summary['stop'] = (stop_qemu(process) if process is not None else
                               {'released': False, 'still_alive': None, 'signals': [],
                                'error': 'no process was started'})
        except OSError as error:
            summary['stop'] = {'released': False, 'still_alive': None, 'signals': [],
                               'error': f'{type(error).__name__}: {error}'}
        if console is not None:
            summary['steps'] = console.steps
            summary['guest'] = plan.facts if plan is not None else {}
            summary['console'] = {'bytes': len(console.text), 'eof': serial.eof}
            try:
                (directory / 'console.log').write_bytes(console.text)
            except OSError as error:
                print(f'console.log not written: {error}', file=sys.stderr)
        if process is not None:
            for stream in (process.stdin, process.stdout):
                try:
                    stream.close()
                except OSError as error:
                    print(f'serial pipe not closed: {error}', file=sys.stderr)
        summary['cleanup'] = {'released': summary['stop'].get('released') is True,
                              'still_alive': summary['stop'].get('still_alive'),
                              'error': summary['stop'].get('error')}
        summary['passed'] = passed(summary['diagnosis'], summary['cleanup'])
        try:
            write_json(directory / 'run.summary.json', summary)
        except OSError as error:
            print(f'run.summary.json not written: {error}', file=sys.stderr)
    return summary


class FakeClock:
    def __init__(self):
        self.now = 0.0

    def __call__(self):
        return self.now


class FakeGuest:
    """A scripted console: it echoes what the harness types and answers only what a test says.

    `line_limit` is the guest's input line, the way 004 showed it: whatever arrives past the
    limit is dropped, and with it the end marker, so an over-long frame simply times out.
    """

    def __init__(self, clock, line_limit=MAX_SEND_BYTES):
        self.clock = clock
        self.limit = line_limit
        self.incoming = collections.deque()
        self.rules = []
        self.writes = []
        self.eof = False

    def push(self, *chunks):
        self.incoming.extend(chunks)

    def rule(self, needle, extra=(), rc=0):
        self.rules.append([needle, list(extra), rc])

    def write(self, data):
        self.writes.append(data)
        marker = re.search(rb'echo (\S+)=\$\?\n$', data)
        if marker is not None and len(data) > self.limit:
            # A command longer than this guest's input line loses its tail, marker included; it
            # is echoed only as far as it was accepted and never answered. Only command frames
            # are cut: the bare Enter of the activation carries no marker and is not a command.
            self.incoming.append(data[:self.limit])
            return
        self.incoming.append(data)                       # the tty echoes the whole line
        for rule in list(self.rules):
            if rule[0] in data:
                self.rules.remove(rule)
                self.incoming.extend(rule[1])
                if rule[2] is not None and marker is not None:
                    self.incoming.append(b'\r\n' + marker.group(1) + b'='
                                         + str(rule[2]).encode() + b'\r\n')
                return

    def read(self, timeout):
        if self.incoming:
            return self.incoming.popleft()
        if self.eof:
            return b''
        self.clock.now += 1.0                            # silence costs the deadline, as it does live
        return b''


class FakeProcess:
    """A Popen stand-in, so the cleanup branches are covered without signalling anything."""

    def __init__(self, exits=True):
        self.pid = 4242
        self.returncode = None
        self.exits = exits
        self.signalled = []

    def wait(self, timeout=None):
        if not self.exits:
            raise subprocess.TimeoutExpired('qemu', timeout)
        self.returncode = 0
        return 0

    def poll(self):
        return self.returncode

    def terminate(self):
        self.signalled.append('SIGTERM_child')
        self.returncode = 0

    def kill(self):
        self.signalled.append('SIGKILL')
        self.returncode = 0


@contextlib.contextmanager
def raised(kind):
    try:
        yield
    except kind:
        return
    raise AssertionError(f'{kind.__name__} was not raised')


def expect(condition, message):
    if not condition:
        raise AssertionError(message)


KEY_PATH = '/etc/apk/keys/openwrt-25.12.pem'
KEY_DIGEST = '27d61d827d64ccf2f46dce5f52aec6279404d4a00686dafb22f52f3b4ee675f8'
LOADED_INDEXES = [b'fetch file:///mnt/pkg/base/packages.adb\r\n',
                  b'fetch file:///mnt/pkg/packages/packages.adb\r\n',
                  b'OK: 182 packages\r\n']
TARGET_POLICY = [b'miniupnpd-nftables:\r\n', b' 2.3.9-r2:\r\n',
                 b'  file:///mnt/pkg/packages/packages.adb\r\n']


def happy_guest(clock, mount_rc=0, digests=None, update=None, policy=None,
                keys_after=None, update_rc=0, policy_rc=0, line_limit=MAX_SEND_BYTES):
    """One guest that answers every stage the way a working run would, unless a test says not."""
    digests = ({name: EXPECTED_SHA256[name] for name in PAYLOAD_FILES}
               if digests is None else digests)
    guest = FakeGuest(clock, line_limit)
    guest.push(b'Please press Enter to activate this console.\r\n')
    guest.rule(b'\n', [b'root@(none):~', b'# '], None)   # the prompt arrives in two reads
    guest.rule(b'mkdir -p /mnt/pkg', [])
    guest.rule(b'mount -o ro /dev/vdb /mnt/pkg', [f'MOUNT_RC={mount_rc}\r\n'.encode()],
               rc=0 if mount_rc == 0 else 1)
    guest.rule(b"grep -q ' /mnt/pkg ext4 ro'",
               [f'MNT_RO={0 if mount_rc == 0 else 1}\r\n'.encode()],
               rc=0 if mount_rc == 0 else 1)
    for name in PAYLOAD_FILES:
        guest.rule(f'test -s /mnt/pkg/{name}'.encode(),
                   [f'{digests[name]}  /mnt/pkg/{name}\r\n'.encode()])
    guest.rule(b'sha256sum /etc/apk/keys/', [f'{KEY_DIGEST}  {KEY_PATH}\r\n'.encode()])
    guest.rule(b'/tmp/repositories',
               [b'file:///mnt/pkg/base/packages.adb\r\n',
                b'file:///mnt/pkg/packages/packages.adb\r\n'])
    guest.rule(b' update', LOADED_INDEXES if update is None else update, rc=update_rc)
    guest.rule(b'policy miniupnpd-nftables', TARGET_POLICY if policy is None else policy,
               rc=policy_rc)
    guest.rule(b'sha256sum /etc/apk/keys/',
               [f'{keys_after or KEY_DIGEST}  {KEY_PATH}\r\n'.encode()])
    return guest


def plan_for(guest, clock, seconds=8.0):
    return Plan(Console(guest, clock.now + seconds, clock))


def test_first_enter_is_bare():
    clock = FakeClock()
    guest = FakeGuest(clock)
    guest.push(b'Please press Enter to activate this console.\r\n')
    with raised(ConsoleTimeout):
        plan_for(guest, clock).run()
    expect(guest.writes == [b'\n'], 'the activation sends one bare Enter and no command at all')


def test_activation_is_not_a_command_frame():
    """The bare Enter has no end marker, so it still has to trigger the activation rule."""
    clock = FakeClock()
    guest = happy_guest(clock)
    console = Console(guest, clock.now + 8.0, clock)
    Plan(console).activate()
    expect(guest.writes == [b'\n'], 'the activation sends one bare newline and nothing else')
    expect(b'__RT_CONSOLE_' not in guest.writes[0], 'it carries no end marker')
    expect(b'root@(none):~#' in console.text,
           'a marker-less activation write still reaches its rule')


def test_prompt_split_across_reads():
    clock = FakeClock()
    guest = happy_guest(clock)
    diagnosis = plan_for(guest, clock).run()
    expect(diagnosis['verdict'] == 'proven_target_policy', f'not proven: {diagnosis}')
    expect(b'mkdir -p /mnt/pkg' in guest.writes[1],
           'precheck is the first command after the split prompt')


def test_command_echo_is_not_completion():
    clock = FakeClock()
    guest = happy_guest(clock)
    guest.rules = [rule for rule in guest.rules if b'mkdir -p' not in rule[0]]
    plan = plan_for(guest, clock)
    with raised(ConsoleTimeout):
        plan.run()
    expect(b'__RT_CONSOLE_1_DONE__=$?' in plan.console.text,
           'the echoed command line was seen and must not complete anything')
    expect(len(guest.writes) == 2, 'only the first precheck line was typed')


def test_guest_line_limit_rejects_long_frames():
    """004 took 510 bytes of a 646-byte line; a frame over the limit loses its marker."""
    clock = FakeClock()
    guest = happy_guest(clock)
    expect(plan_for(guest, clock).run()['verdict'] == 'proven_target_policy',
           'no command may exceed the guest input line limit')
    clock = FakeClock()
    guest = happy_guest(clock, line_limit=110)
    with raised(ConsoleTimeout):
        plan_for(guest, clock).run()
    expect(any(len(write) > guest.limit for write in guest.writes),
           'a frame really was longer than that guest takes')


def test_mount_failure_blocks_apk():
    clock = FakeClock()
    guest = happy_guest(clock, mount_rc=255)
    plan = plan_for(guest, clock)
    diagnosis = plan.run()
    expect(diagnosis['verdict'] == 'mount_digest_failed', f'unexpected verdict: {diagnosis}')
    expect(plan.facts['mount_rc'] == 255, 'the real mount rc is kept')
    expect(not any(b'apk --no-network' in write for write in guest.writes),
           'no apk stage after a failed mount')


def test_digest_mismatch_blocks_apk():
    clock = FakeClock()
    digests = {name: EXPECTED_SHA256[name] for name in PAYLOAD_FILES}
    digests[PAYLOAD_FILES[0]] = '0' * 64
    guest = happy_guest(clock, digests=digests)
    plan = plan_for(guest, clock)
    diagnosis = plan.run()
    expect(diagnosis['verdict'] == 'mount_digest_failed', f'unexpected verdict: {diagnosis}')
    expect(plan.facts['sha256'][PAYLOAD_FILES[0]]['match'] is False, 'the mismatch is recorded')
    expect(not any(b'apk --no-network' in write for write in guest.writes),
           'no apk stage before every payload digest matches')


def test_payload_name_is_not_a_forbidden_shortcut():
    """The precheck names the .apk that carries the candidate version, so only apk is barred."""
    command = ' '.join(command for _, command in precheck_steps())
    expect(TARGET_VERSION in command, 'the payload file name really carries the candidate version')
    clock = FakeClock()
    guest = happy_guest(clock)
    diagnosis = plan_for(guest, clock).run()
    expect(diagnosis['verdict'] == 'proven_target_policy', f'the precheck was refused: {diagnosis}')
    apk_writes = [write for write in guest.writes if write.startswith(b'apk ')]
    expect(len(apk_writes) == 2, 'both apk calls reached the guest')
    expect(not any(TARGET_VERSION.encode() in write for write in apk_writes),
           'no apk command may type the candidate version')
    guard = Plan(Console(FakeGuest(clock), clock.now + 8.0, clock))
    with raised(RuntimeError):
        guard.apk_stage(f'policy {TARGET_PACKAGE} {TARGET_VERSION}', 'apk_policy')


def test_update_before_policy():
    clock = FakeClock()
    guest = happy_guest(clock)
    plan_for(guest, clock).run()
    writes = [write.decode() for write in guest.writes]
    order = [next(index for index, line in enumerate(writes) if needle in line)
             for needle in ('/tmp/repositories', ' update', 'policy miniupnpd-nftables')]
    expect(order == sorted(order), f'update must come before policy: {writes}')
    repos = writes[order[0]]
    expect(repos.count('file://') == 2, 'only the two local file:// indexes are offered')
    expect(not any(TARGET_VERSION in write for write in writes if write.startswith('apk ')),
           'no apk command types the candidate version; only guest output can name it')


def test_configured_repository_lines_are_index_files():
    """Official feed lines name packages.adb, so the two local lines are the index files."""
    expect(repo_urls() == ('file:///mnt/pkg/base/packages.adb',
                           'file:///mnt/pkg/packages/packages.adb'),
           f'index files, not directories: {repo_urls()}')
    expect(set(REPO_INDEXES) <= set(PAYLOAD_FILES),
           'both feed indexes are payload files the digest check already covers')
    clock = FakeClock()
    guest = happy_guest(clock)
    plan_for(guest, clock).run()
    line = next(write.decode() for write in guest.writes if b'/tmp/repositories' in write)
    expect(line.count('file://') == 2 and 'file:///mnt/pkg/base/packages.adb' in line
           and f'file:///mnt/pkg/{PACKAGES_FEED}' in line,
           f'both local feeds are written as index files: {line}')
    expect(len(line.encode()) <= MAX_SEND_BYTES, 'the repositories line still fits the serial line')


def test_missing_index_warning_is_repository_unavailable():
    """006's `No such file` is a feed that is not there, never a signature refusal."""
    clock = FakeClock()
    guest = happy_guest(clock, update=[b'WARNING: No such file or directory: '
                                       b'file:///mnt/pkg/base/packages.adb\r\n',
                                       b'OK: 182 packages\r\n'], policy=[])
    diagnosis = plan_for(guest, clock).run()
    expect(diagnosis['verdict'] == 'repository_unavailable', f'unexpected verdict: {diagnosis}')
    expect(diagnosis['proven_target_policy'] is False, 'a missing index proves nothing')
    expect(diagnosis['warnings'] == [], 'a missing path is not a cryptographic refusal')
    expect(diagnosis['repository_unavailable'], 'the missing path is recorded as such')


def test_foreign_source_is_not_proof():
    """A version attributed to some other feed is not the local index's candidate."""
    clock = FakeClock()
    guest = happy_guest(clock, policy=[b'miniupnpd-nftables:\r\n', b' 2.3.9-r2:\r\n',
                                      b'  https://downloads.openwrt.org/releases/x86_64/'
                                      b'packages/packages.adb\r\n'])
    diagnosis = plan_for(guest, clock).run()
    expect(diagnosis['proven_target_policy'] is False, 'a non-local source proves nothing')
    expect(diagnosis['verdict'] == 'repository_loaded', f'unexpected verdict: {diagnosis}')


def test_ok182_alone_is_not_repository_loaded():
    clock = FakeClock()
    guest = happy_guest(clock, update=[b'OK: 182 packages\r\n'], policy=[])
    diagnosis = plan_for(guest, clock).run()
    expect(diagnosis['repository_loaded'] is False, 'a bare OK line is not a loaded index')
    expect(diagnosis['proven_target_policy'] is False, 'nothing was proven')
    expect(diagnosis['verdict'] == 'incomplete', f'unexpected verdict: {diagnosis}')


def test_no_target_version_is_not_proof():
    clock = FakeClock()
    guest = happy_guest(clock, policy=[b'miniupnpd-nftables:\r\n', b' 2.3.9-r1:\r\n',
                                      b'  file:///mnt/pkg/packages/packages.adb\r\n'])
    diagnosis = plan_for(guest, clock).run()
    expect(diagnosis['proven_target_policy'] is False, 'another version is not the target')
    expect(diagnosis['verdict'] == 'repository_loaded', f'unexpected verdict: {diagnosis}')


def test_target_version_without_repo_source_is_not_proof():
    clock = FakeClock()
    guest = happy_guest(clock, policy=[b'miniupnpd-nftables:\r\n', b' 2.3.9-r2:\r\n'])
    diagnosis = plan_for(guest, clock).run()
    expect(diagnosis['proven_target_policy'] is False,
           'a candidate version without its repository source proves nothing')
    expect(diagnosis['verdict'] == 'repository_loaded', f'unexpected verdict: {diagnosis}')


def test_policy_echo_cannot_prove():
    clock = FakeClock()
    guest = happy_guest(clock, policy=[])
    diagnosis = plan_for(guest, clock).run()
    expect(diagnosis['proven_target_policy'] is False,
           'the echo of the policy command must never prove a candidate')
    expect(diagnosis['verdict'] == 'repository_loaded', f'unexpected verdict: {diagnosis}')


def test_trust_warning_is_refused():
    clock = FakeClock()
    guest = happy_guest(clock, policy=TARGET_POLICY + [b'WARNING: UNTRUSTED signature\r\n'])
    diagnosis = plan_for(guest, clock).run()
    expect(diagnosis['verdict'] == 'trust_refused', f'unexpected verdict: {diagnosis}')
    expect(diagnosis['proven_target_policy'] is False, 'a warning can never be a proof')
    expect('UNTRUSTED' in diagnosis['warnings'], 'the warning is kept as a fact')


def test_lowercase_refusal_is_not_proof():
    clock = FakeClock()
    guest = happy_guest(clock, policy=TARGET_POLICY + [b'warning: untrusted signature\r\n'])
    diagnosis = plan_for(guest, clock).run()
    expect(diagnosis['verdict'] == 'trust_refused', f'unexpected verdict: {diagnosis}')
    expect(diagnosis['proven_target_policy'] is False, 'a lowercase refusal proves nothing')
    expect(any('untrusted' in warning for warning in diagnosis['warnings']),
           'the lowercase warning is kept as a fact')


def test_changed_keys_are_refused():
    clock = FakeClock()
    guest = happy_guest(clock, keys_after='b' * 64)
    diagnosis = plan_for(guest, clock).run()
    expect(diagnosis['keys_unchanged'] is False, 'a changed key digest is recorded')
    expect(diagnosis['verdict'] == 'trust_refused', f'unexpected verdict: {diagnosis}')
    expect(diagnosis['proven_target_policy'] is False, 'a changed key proves nothing')


def test_command_unavailable():
    clock = FakeClock()
    guest = happy_guest(clock, update=[b'apk: unrecognized option: --no-network\r\n'],
                        update_rc=1)
    diagnosis = plan_for(guest, clock).run()
    expect(diagnosis['verdict'] == 'command_unavailable', f'unexpected verdict: {diagnosis}')
    expect(diagnosis['proven_target_policy'] is False, 'an unsupported option proves nothing')


def test_nonzero_stops_later_stages():
    clock = FakeClock()
    guest = happy_guest(clock, update=[b'ERROR: file:///mnt/pkg/base/packages.adb: No such file\r\n'],
                        update_rc=1)
    diagnosis = plan_for(guest, clock).run()
    expect(diagnosis['verdict'] == 'repository_unavailable', f'unexpected verdict: {diagnosis}')
    expect(diagnosis['stopped']['stage'] == 'apk_update', 'the failing stage is named')
    expect(not any(b'policy miniupnpd-nftables' in write for write in guest.writes),
           'no policy after a failed update')
    expect(sum(b'sha256sum /etc/apk/keys/' in write for write in guest.writes) == 1,
           'the keys are read once, before the plan stopped')


def test_apk_command_is_local_and_offline():
    update, policy = apk_command('update'), apk_command(f'policy {TARGET_PACKAGE}')
    for command in (update, policy):
        expect('--no-network' in command, f'apk runs offline: {command}')
        expect(f'--repositories-file {NEW_REPOS_FILE}' in command,
               f'apk reads only the local repository file: {command}')
        expect('--no-scripts' not in command,
               f'005 showed this guest rejects --no-scripts: {command}')
        for forbidden in FORBIDDEN:
            expect(forbidden.decode() not in command, f'{forbidden!r} in {command}')
    expect(TARGET_VERSION not in policy, 'the candidate version is never requested')
    expect('policy ' + TARGET_PACKAGE in policy, 'policy asks for the package, not a version')


def test_apk_calls_are_a_read_only_whitelist():
    expect(apk_command('update') in APK_COMMANDS, 'update is one whitelisted line')
    expect(apk_command(f'policy {TARGET_PACKAGE}') in APK_COMMANDS, 'policy is the other one')
    for subcommand in ('add miniupnpd-nftables',
                       f'policy {TARGET_PACKAGE} {TARGET_VERSION}',
                       'update --allow-untrusted',
                       'simulate update',
                       'verify /mnt/pkg/base/packages.adb',
                       'update; mount -o rw,remount /',
                       'update > /tmp/out'):
        with raised(RuntimeError):
            apk_command(subcommand)


def test_precheck_order_and_content():
    steps = precheck_steps()
    commands = ' '.join(command for _, command in steps)
    order = [commands.index(part) for part in ('mkdir -p /mnt/pkg',
                                              'mount -o ro /dev/vdb /mnt/pkg',
                                              '/proc/mounts', 'sha256sum')]
    expect(order == sorted(order), 'mkdir, mount, ro check then digest, in that order')
    expect(all('/mnt/pkg/' + name in commands for name in PAYLOAD_FILES),
           'every payload file is size-tested and digested')
    expect(sum('test -s /mnt/pkg/' in command for _, command in steps) == len(PAYLOAD_FILES),
           'one size test per payload file, each on its own line')
    expect(not any('apk verify' in command for _, command in steps),
           'the precheck is size tests and digests only')


def test_timeout_and_eof_stop():
    clock = FakeClock()
    guest = FakeGuest(clock)
    guest.eof = True
    guest.push(b'Please press Enter to activate this console.\r\n')
    with raised(ConsoleEOF):
        plan_for(guest, clock).run()
    guest = FakeGuest(clock)
    guest.push(b'x' * (MAX_CONSOLE_BYTES + 1))
    with raised(ConsoleTooLarge):
        plan_for(guest, clock).run()


def test_no_untrusted_shortcut():
    clock = FakeClock()
    guest = happy_guest(clock)
    plan_for(guest, clock).run()
    for write in guest.writes:
        for forbidden in FORBIDDEN:
            expect(forbidden not in write, f'{forbidden!r} must never reach the guest')


def test_every_sent_frame_fits_the_line_limit():
    clock = FakeClock()
    guest = happy_guest(clock)
    plan_for(guest, clock).run()
    expect(guest.writes, 'the plan really sent commands')
    for write in guest.writes:
        expect(len(write) <= MAX_SEND_BYTES, f'{len(write)} bytes sent: {write[:40]!r}')
    console = Console(FakeGuest(clock), clock.now + 8.0, clock)
    with raised(RuntimeError):
        console.command('x' * MAX_SEND_BYTES, 'too_long')
    expect(not console.link.writes, 'an over-long frame is refused before it is sent')


def test_last_file_digest_failure_blocks_apk():
    clock = FakeClock()
    digests = {name: EXPECTED_SHA256[name] for name in PAYLOAD_FILES}
    last = PAYLOAD_FILES[-1]
    digests[last] = 'c' * 64
    guest = happy_guest(clock, digests=digests)
    plan = plan_for(guest, clock)
    diagnosis = plan.run()
    expect(diagnosis['verdict'] == 'mount_digest_failed', f'unexpected verdict: {diagnosis}')
    expect(plan.facts['sha256'][last]['match'] is False, 'the last mismatch is recorded')
    expect(not any(b'apk --no-network' in write for write in guest.writes),
           'no apk stage after the last payload digest mismatch')
    expect(not any(b'/tmp/repositories' in write for write in guest.writes),
           'no repository file after a failed payload digest')


def test_cleanup_unknown_is_not_released():
    with mock.patch('os.getpgid', return_value=4242), mock.patch('os.killpg'):
        facts = stop_qemu(FakeProcess(exits=False), grace=0.0)
    expect(facts['still_alive'] is True, 'a process nobody saw exit is reported alive')
    expect(facts['released'] is False, 'an unknown cleanup is never a release')
    expect('SIGKILL' in facts['signals'], 'the grace expired, so the stop escalated')


def test_cleanup_without_group_signal_fails():
    with mock.patch('os.getpgid', return_value=999), mock.patch('os.killpg') as killpg:
        facts = stop_qemu(FakeProcess(), grace=0.0)
    expect(not killpg.called, 'no group signal when the child is not provably its own group')
    expect(facts['error'], 'that stop is reported as failed instead of released')
    expect(facts['released'] is False, 'an explicit failure is not a release')
    expect(facts['still_alive'] is False, 'but the exit is read from the Popen, not assumed')


def test_clean_stop_is_released():
    with mock.patch('os.getpgid', return_value=4242), mock.patch('os.killpg') as killpg:
        facts = stop_qemu(FakeProcess(), grace=0.0)
    expect(killpg.called, 'the group gets SIGTERM')
    expect(facts['signals'] == ['SIGTERM'] and facts['released'] is True,
           f'a clean stop is a release: {facts}')
    expect(facts['still_alive'] is False, 'the reaped child is not alive')


def test_cleanup_of_gone_process_is_released():
    with mock.patch('os.getpgid', side_effect=ProcessLookupError), \
            mock.patch('os.killpg') as killpg:
        facts = stop_qemu(FakeProcess(), grace=0.0)
    expect(not killpg.called, 'a process that already left gets no group signal')
    expect(facts['released'] is True and facts['still_alive'] is False,
           f'a gone process is a released session: {facts}')


def test_refused_signal_is_recorded_without_raising():
    with mock.patch('os.getpgid', return_value=4242), \
            mock.patch('os.killpg', side_effect=PermissionError):
        facts = stop_qemu(FakeProcess(), grace=0.0)
    expect(facts['error'], 'a signal the kernel refuses is recorded, never raised')
    expect(facts['released'] is False, 'a stop that could not signal is not a release')
    expect(facts['still_alive'] is False, 'the Popen still reports the real exit')


def test_cleanup_unknown_cannot_pass():
    proven = {'verdict': 'proven_target_policy'}
    expect(passed(proven, {'released': True}) is True, 'a proven run with a released session passes')
    expect(passed(proven, {'released': False}) is False, 'an unproven cleanup cannot pass')
    expect(passed(proven, {'released': None}) is False, 'an unknown cleanup cannot pass')
    expect(passed({'verdict': 'trust_refused'}, {'released': True}) is False,
           'a refused repository can never pass')


def selfcheck():
    tests = [test_first_enter_is_bare, test_activation_is_not_a_command_frame,
             test_prompt_split_across_reads,
             test_command_echo_is_not_completion, test_guest_line_limit_rejects_long_frames,
             test_mount_failure_blocks_apk,
             test_digest_mismatch_blocks_apk, test_last_file_digest_failure_blocks_apk,
             test_nonzero_stops_later_stages,
             test_update_before_policy, test_configured_repository_lines_are_index_files,
             test_payload_name_is_not_a_forbidden_shortcut,
             test_ok182_alone_is_not_repository_loaded,
             test_missing_index_warning_is_repository_unavailable,
             test_no_target_version_is_not_proof, test_foreign_source_is_not_proof,
             test_target_version_without_repo_source_is_not_proof,
             test_policy_echo_cannot_prove, test_trust_warning_is_refused,
             test_lowercase_refusal_is_not_proof, test_changed_keys_are_refused,
             test_command_unavailable, test_apk_command_is_local_and_offline,
             test_apk_calls_are_a_read_only_whitelist,
             test_precheck_order_and_content, test_timeout_and_eof_stop,
             test_no_untrusted_shortcut, test_every_sent_frame_fits_the_line_limit,
             test_cleanup_unknown_is_not_released,
             test_cleanup_without_group_signal_fails, test_clean_stop_is_released,
             test_refused_signal_is_recorded_without_raising,
             test_cleanup_of_gone_process_is_released, test_cleanup_unknown_cannot_pass]
    for test in tests:
        test()
        print(f'ok {test.__name__}')
    print(f'{len(tests)} selfchecks passed, no QEMU and no network involved')
    return 0


def main():
    parser = argparse.ArgumentParser(
        description='One no-NIC OpenWrt KVM boot that only asks the local repository questions.')
    parser.add_argument('--directory', help='new directory under target/openwrt-lab')
    parser.add_argument('--selfcheck', action='store_true',
                        help='run the offline console state machine tests')
    args = parser.parse_args()
    if args.selfcheck:
        return selfcheck()
    if not args.directory:
        parser.error('--directory is required')
    try:
        summary = run(args.directory)
    except RuntimeError as error:
        parser.error(str(error))
    print(json.dumps({'directory': summary['directory'], 'diagnosis': summary['diagnosis'],
                      'cleanup': summary['cleanup'], 'passed': summary['passed']}, indent=2))
    return 0 if summary['passed'] else 1


if __name__ == '__main__':
    sys.exit(main())
