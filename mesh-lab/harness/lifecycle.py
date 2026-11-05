#!/usr/bin/env python3
"""Namespace init for the three B-10 lifecycle cases, and for nothing else.

The fixture setup script ends with `exec python3 lifecycle.py`, so this file runs as PID 1 inside
the same private user/net/mount/pid namespace and keeps everything the setup already installed: the
nftables table, the loopback aliases, the sealed payload descriptor and the ruleset dump target.

It exists for one reason. Namespace init has no handler for SIGTERM, so the kernel's default
disposition for it is "terminate"; when it terminates the kernel also kills every other process in
that PID namespace. A graceful SDK join inside the payload would then never be observed, and the
stop would look like an OS kill. A caught handler would not help either if it were `SIG_IGN`,
because an ignored disposition survives `exec`. So this process installs a real handler that only
stores one flag, waits for the child it created, and exits after the child is reaped. It only ever
signals that one child, only while the child is unreaped, and only in the case that asks for it.

Usage (all descriptors are inherited, none is opened by this file):

    lifecycle.py --case <test path> --stop sigterm|cancel|timeout \
                 --executable <fd> --size <bytes> --post <fd> --facts <path>

The facts file is the run's evidence; the harness reads it back and never trusts this process's
exit status alone.
"""
import argparse
import fcntl
import json
import os
import select
import signal
import socket
import stat
import subprocess
import sys
import time

# memfd seals the launcher already applied; re-checked here instead of trusted.
SEALS = fcntl.F_SEAL_WRITE | fcntl.F_SEAL_GROW | fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_SEAL
# The two fixture ports the payload binds, in the order they are witnessed.
PROBES = ('11.0.0.1:6883', '11.0.0.1:47817')
# The payload arms a few hundred milliseconds after it starts; this bound only catches a hang.
ARM_WAIT = 15.0
STOPS = ('sigterm', 'cancel', 'timeout')
# The sealed descriptor is executed exactly as the fixture launcher always executed it.
PAYLOAD = ('import os,sys; os.execve(int(sys.argv[1]), ["native-mapping", "--ignored", '
           '"--exact", sys.argv[2], "--nocapture", "--test-threads=1", "--format=terse"], os.environ)')

TERM_SEEN = False


def require(value, message):
    if not value:
        raise RuntimeError(message)


def note_term(*_):
    """Async-signal-safe: one flag store, no allocation and no log."""
    global TERM_SEEN
    TERM_SEEN = True


def executable(fd, expected_size):
    """The inherited sealed payload: a regular file of ours, still fully sealed, and exactly the
    size the harness measured on this same descriptor.

    `expected_size` is that measurement, never a limit the caller may widen: a fixed cap either
    turns red on a larger fixture binary (the 003 failure) or accepts any sealed file.
    """
    info = os.fstat(fd)
    require(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
            and info.st_mode & stat.S_IXUSR, 'payload descriptor identity')
    require(expected_size > 0 and info.st_size == expected_size, 'payload descriptor size')
    require(fcntl.fcntl(fd, fcntl.F_GET_SEALS) & SEALS == SEALS, 'payload descriptor not sealed')
    return fd


def dump_target(fd):
    """The ruleset dump file the harness already reads; this process only appends to it."""
    info = os.fstat(fd)
    require(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid(), 'dump target identity')
    return fd


def dump_ruleset(fd):
    os.lseek(fd, 0, os.SEEK_SET)
    with os.fdopen(os.dup(fd), 'wb') as output:
        subprocess.run(['nft', 'list', 'ruleset'], stdout=output, check=True)
        output.flush()
        os.fsync(output.fileno())


def armed(read_fd, seconds):
    """Wait for the payload's single `armed` line; True only for the exact bytes."""
    deadline = time.monotonic() + seconds
    data = b''
    while True:
        left = deadline - time.monotonic()
        if left <= 0:
            return False
        if not select.select([read_fd], [], [], left)[0]:
            return False
        chunk = os.read(read_fd, 64)
        if not chunk:
            # EOF without the line is a refusal, never an arm.
            return False
        data += chunk
        if data == b'armed\n':
            return True
        if not b'armed\n'.startswith(data):
            return False


def group_membership(getpgid, pid, own):
    """Whether the child really shares the supervised group: True, False, or None when unproven.

    A child that already exited cannot answer for its group, and a vanished pid may be reused, so
    the missing answer is `None` and never a guessed `True`.
    """
    try:
        return getpgid(pid) == own
    except OSError:
        return None


def signal_owner(child, is_armed, stop, send=os.kill):
    """SIGTERM the child this supervisor created, once, and only while it is unreaped.

    An unarmed child may not be stopped (the lookup is not proven in flight), a different stop mode
    may not be signalled (the API and deadline cases own their own trigger), a reaped child is
    never signalled at all, and neither is a pid that could be namespace init or a stranger.
    """
    if not is_armed or stop != 'sigterm' or child.pid <= 1 or child.returncode is not None:
        return False
    send(child.pid, signal.SIGTERM)
    return True


def probe():
    """Bind each fixture port once the child is gone; one boolean per address, never a retry."""
    released = {}
    for address in PROBES:
        host, port = address.rsplit(':', 1)
        handle = None
        try:
            handle = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            handle.bind((host, int(port)))
            released[address] = True
        except OSError:
            released[address] = False
        finally:
            if handle is not None:
                handle.close()
    return released


def write_facts(path, record):
    with open(path, 'x', encoding='utf-8') as output:
        json.dump(record, output, indent=2)
        output.write('\n')
        output.flush()
        os.fsync(output.fileno())
    os.chmod(path, 0o600)


def supervise(case, stop, executable_fd, post_fd, facts_path, artifact_size):
    require(os.getpid() == 1, 'not the namespace init')
    executable(executable_fd, artifact_size)
    dump_target(post_fd)
    signal.signal(signal.SIGTERM, note_term)
    record = {'supervisor': 'lifecycle', 'pid': os.getpid(), 'stop': stop,
              'armed': False, 'term_seen': False, 'signal_sent': False, 'child_exit': None,
              'child_pgid_shared': False, 'probes': {}}
    read_fd, write_fd = os.pipe2(os.O_CLOEXEC)
    child = None
    try:
        child = subprocess.Popen(
            ['setpriv', '--bounding-set=-all', '--inh-caps=-all', '--ambient-caps=-all',
             '--no-new-privs', 'python3', '-c', PAYLOAD, str(executable_fd), case],
            env={**os.environ, 'BEE_NATIVE_LIFECYCLE_ARMED_FD': str(write_fd)},
            close_fds=True, pass_fds=(executable_fd, write_fd))
        # The payload has to stay in the supervised group, or a group stop would miss it.
        record['child_pgid_shared'] = group_membership(os.getpgid, child.pid, os.getpgid(0))
        if record['child_pgid_shared'] is None:
            # Already gone: reap the real status, and never signal a pid whose group is unproven.
            record['child_exit'] = child.poll()
        require(record['child_pgid_shared'] is True, 'payload group not supervised')
        os.close(write_fd)
        write_fd = None
        record['armed'] = armed(read_fd, ARM_WAIT)
        os.close(read_fd)
        read_fd = None
        record['signal_sent'] = signal_owner(child, record['armed'], stop)
        # Waiting for the child is the whole point: nothing here may exit first.
        child.wait()
        record['child_exit'] = child.returncode
        record['term_seen'] = TERM_SEEN
        # Post-run witness, taken after the payload is gone and before this process exits.
        dump_ruleset(post_fd)
        record['probes'] = probe()
    finally:
        for fd in (read_fd, write_fd):
            if fd is not None:
                try:
                    os.close(fd)
                except OSError:
                    pass
        if child is not None and child.returncode is None and child.pid > 1:
            # Still our unreaped child, so this id cannot have been reused.
            child.kill()
            child.wait()
            record['child_exit'] = child.returncode
        record['term_seen'] = TERM_SEEN
        write_facts(facts_path, record)
    return record


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--case', required=True)
    parser.add_argument('--stop', required=True, choices=STOPS)
    parser.add_argument('--executable', required=True, type=int)
    parser.add_argument('--size', required=True, type=int)
    parser.add_argument('--post', required=True, type=int)
    parser.add_argument('--facts', required=True)
    args = parser.parse_args()
    record = supervise(args.case, args.stop, args.executable, args.post, args.facts, args.size)
    return 0 if record['child_exit'] == 0 else 1


if __name__ == '__main__':
    try:
        sys.exit(main())
    except RuntimeError as error:
        # Every require() message here is a fixed literal, so the value is safe to print and is
        # what makes a red locatable. Other exception types stay type-only to avoid dumping bodies.
        print(f'lifecycle supervisor failed closed: RuntimeError: {error}', file=sys.stderr)
        sys.exit(125)
    except Exception as error:
        print(f'lifecycle supervisor failed closed: {type(error).__name__}', file=sys.stderr)
        sys.exit(125)
