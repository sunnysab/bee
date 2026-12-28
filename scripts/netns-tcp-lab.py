#!/usr/bin/env python3
"""Owned-user/netns service kernel TCP coordinator; default performs no experiment."""

import argparse
import ast
import base64
import hashlib
import ipaddress
import json
import os
import queue
import select
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from control_protocol import decode, request
from toml_config import dumps as config_toml

MAX_LINE = 64 * 1024
# Retained stdout is bounded per role: MAX_OUTPUT for ordinary rows plus one MAX_TERMINAL_LINE
# closing row, so a role's retained text never exceeds MAX_OUTPUT + MAX_TERMINAL_LINE. The
# closing `stopped`/`guest_stopped` row is both the largest row a role writes and the only
# receipt of a clean shutdown, so it alone may draw on the smaller terminal allowance. The
# reproduced field loss was a 258668-character prefix that dropped a 3749-character `stopped`
# row; the allowance stays at 8 KiB, above that real row and far below one full MAX_LINE. Every
# other overflow is recorded and refused instead of being cut into a clean run.
MAX_OUTPUT = 256 * 1024
MAX_TERMINAL_LINE = 8 * 1024
TERMINAL_EVENTS = ('stopped', 'guest_stopped')
DEADLINE = 180
COMMAND_LOG = None


def require(condition, code):
    if not condition:
        raise RuntimeError(code)


def checked(args, *, allowed_exits=(0,), **kwargs):
    started = time.monotonic()
    try:
        completed = subprocess.run(
            args, check=False, capture_output=True, text=True, timeout=45, **kwargs
        )
    except subprocess.TimeoutExpired as error:
        if COMMAND_LOG is not None:
            row = {
                'argv': args,
                'elapsed_seconds': time.monotonic() - started,
                'timeout': True,
            }
            for key, value in [('stdout', error.stdout), ('stderr', error.stderr)]:
                if isinstance(value, bytes):
                    row[key + '_base64'] = base64.b64encode(value).decode('ascii')
                else:
                    row[key] = value
            with COMMAND_LOG.open('a') as log:
                log.write(json.dumps(row) + '\n')
        raise
    if COMMAND_LOG is not None:
        with COMMAND_LOG.open('a') as log:
            log.write(
                json.dumps(
                    {
                        'argv': args,
                        'elapsed_seconds': time.monotonic() - started,
                        'exit': completed.returncode,
                        'stdout': completed.stdout,
                        'stderr': completed.stderr,
                    }
                )
                + '\n'
            )
    if completed.returncode not in allowed_exits:
        raise RuntimeError(
            f'OWNED_COMMAND_EXIT:{completed.returncode}:{completed.stderr[:2048]}'
        )
    return completed.stdout


def owned_child(address=None, port=None):
    if Path('/proc/self/uid_map').read_text().split() == [
        '0',
        '0',
        '4294967295',
    ] or os.readlink('/proc/self/ns/net') == os.readlink(
        f'/proc/{os.getppid()}/ns/net'
    ):
        raise RuntimeError('OWNED_BUSINESS_NAMESPACE_REQUIRED')
    if address is not None:
        ip = ipaddress.ip_address(address)
        if port not in (8080, 8443) or not any(
            ip in ipaddress.ip_network(prefix)
            for prefix in (
                '172.29.0.0/16',
                '198.18.0.0/16',
                'fd42:6::/64',
                'fd6e:6d36::/96',
            )
            if ip.version == ipaddress.ip_network(prefix).version
        ):
            raise RuntimeError('FIXED_TEST_ADDRESS_OR_PORT_REQUIRED')


def hold(timeout):
    print(
        json.dumps({'pid': os.getpid(), 'inode': os.stat('/proc/self/ns/net').st_ino}),
        flush=True,
    )
    ready, _, _ = select.select([sys.stdin], [], [], timeout)
    if ready:
        sys.stdin.readline()


def pause_receive(client, label, restore_window=False):
    original = client.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF)
    client.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
    paused = time.monotonic()
    print(json.dumps({'event': 'stall_started', 'backend': label,
                      'rcvbuf_before': original,
                      'rcvbuf_paused': client.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF)}), flush=True)
    threading.Event().wait(3)
    if restore_window:
        # Linux reports twice the requested receive buffer size.
        client.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, original // 2)
    print(json.dumps({'event': 'stall_finished', 'backend': label,
                      'elapsed_seconds': time.monotonic() - paused,
                      'rcvbuf_after': client.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF),
                      'window_restored': restore_window}), flush=True)


def backend(address, port, label, io_timeout=90, restore_window=False):
    require(0 < io_timeout <= 90, 'BACKEND_IO_DEADLINE')
    listener = socket.socket(
        socket.AF_INET6 if ':' in address else socket.AF_INET, socket.SOCK_STREAM
    )
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind((address, port))
    listener.listen(16)
    listener.settimeout(0.2)
    print(json.dumps({'event': 'backend_ready'}), flush=True)
    until = time.monotonic() + DEADLINE
    workers = []

    def serve(client):
        with client:
            client.settimeout(io_timeout)
            digest = hashlib.sha256()
            total = 0
            try:
                client.sendall(label.encode().ljust(16, b' '))
                while True:
                    part = client.recv(16384)
                    if not part:
                        break
                    if total == 0 and part[0] == 33:
                        pause_receive(client, label, restore_window)
                    total += len(part)
                    if total > 16 * 1024 * 1024:
                        return
                    digest.update(part)
                client.sendall(digest.digest() + total.to_bytes(8, 'big'))
            except OSError:
                return

    try:
        while time.monotonic() < until:
            try:
                client, _ = listener.accept()
            except TimeoutError:
                continue
            workers = [worker for worker in workers if worker.is_alive()]
            if len(workers) >= 16:
                client.close()
                continue
            worker = threading.Thread(target=serve, args=(client,), daemon=True)
            worker.start()
            workers.append(worker)
    finally:
        listener.close()


def receive(stream, count):
    data = b''
    while len(data) < count:
        part = stream.recv(count - len(data))
        if not part:
            break
        data += part
    return data


def verify(received, data):
    if (
        len(received) != 56
        or received[16:48] != hashlib.sha256(data).digest()
        or int.from_bytes(received[48:], 'big') != len(data)
    ):
        raise RuntimeError('TCP_DIGEST_OR_FIN_MISMATCH')
    return {
        'backend': received[:16].decode().strip(),
        'bytes': len(data),
        'sha256': hashlib.sha256(data).hexdigest(),
    }


def client(address, port, rounds, length):
    results = []
    for number in range(rounds):
        data = bytes([number % 251]) * length
        with socket.create_connection((address, port), timeout=15) as stream:
            stream.settimeout(60)
            stream.sendall(data)
            stream.shutdown(socket.SHUT_WR)
            results.append(verify(receive(stream, 56), data))
            require(stream.recv(1) == b'', 'BACKEND_FIN_NOT_PROPAGATED')
    print(json.dumps(results), flush=True)


def exercise(name, address, port):
    if name in ('long', 'fault'):
        with socket.create_connection((address, port), timeout=15) as stream:
            stream.settimeout(3 if name == 'fault' else 15)
            label = receive(stream, 16)
            if len(label) != 16:
                raise RuntimeError('LONG_BACKEND_LABEL_MISSING')
            first = b'a' * 131072
            second = b'b' * 131072
            stream.sendall(first)
            print(
                json.dumps({'event': 'long_open', 'backend': label.decode().strip()}),
                flush=True,
            )
            ready, _, _ = select.select([sys.stdin], [], [], 20)
            if not ready:
                raise RuntimeError('LONG_CONTROL_DEADLINE')
            sys.stdin.readline()
            try:
                stream.sendall(second)
                stream.shutdown(socket.SHUT_WR)
                reply = label + receive(stream, 40)
                if name == 'fault':
                    if len(reply) == 56:
                        raise RuntimeError('FAILED_BACKEND_DID_NOT_FAIL')
                    print(
                        json.dumps(
                            {'event': 'fault_observed', 'detail': 'incomplete_reply'}
                        ),
                        flush=True,
                    )
                else:
                    result = verify(reply, first + second)
                    require(stream.recv(1) == b'', 'LONG_BACKEND_FIN_NOT_PROPAGATED')
                    print(json.dumps({'event': 'long_done', **result}), flush=True)
            except TimeoutError as error:
                raise RuntimeError('FAULT_CONNECTION_DID_NOT_CLOSE') from error
            except (
                ConnectionResetError,
                BrokenPipeError,
                ConnectionAbortedError,
            ) as error:
                if name != 'fault':
                    raise
                print(
                    json.dumps({'event': 'fault_observed', 'errno': error.errno}),
                    flush=True,
                )
    elif name == 'rst':
        with socket.create_connection((address, port), timeout=5) as stream:
            if len(receive(stream, 16)) != 16:
                raise RuntimeError('RST_NEVER_REACHED_BACKEND')
            stream.setsockopt(
                socket.SOL_SOCKET, socket.SO_LINGER, struct.pack('ii', 1, 0)
            )
        print(json.dumps({'event': 'rst_sent'}), flush=True)
    elif name == 'resources':
        streams = []
        try:
            for _ in range(16):
                stream = socket.create_connection((address, port), timeout=5)
                streams.append(stream)
                stream.settimeout(5)
                if len(receive(stream, 16)) != 16:
                    raise RuntimeError('LIMIT_REJECTED_BELOW_BUDGET')
            with socket.create_connection((address, port), timeout=5) as extra:
                extra.settimeout(2)
                try:
                    reply = extra.recv(16)
                except (ConnectionResetError, BrokenPipeError):
                    reply = b''
                if reply:
                    raise RuntimeError('LIMIT_EXCEEDED')
            print(
                json.dumps(
                    {'event': 'limit_reached', 'held': 16, 'extra_rejected': True}
                ),
                flush=True,
            )
            ready, _, _ = select.select([sys.stdin], [], [], 15)
            if not ready:
                raise RuntimeError('LIMIT_CONTROL_DEADLINE')
            sys.stdin.readline()
        finally:
            for stream in streams:
                stream.close()
        print(json.dumps({'event': 'limit_closed'}), flush=True)
    elif name == 'idle':
        with socket.create_connection((address, port), timeout=5) as stream:
            stream.settimeout(35)
            require(len(receive(stream, 16)) == 16, 'IDLE_BACKEND_UNREACHED')
            started = time.monotonic()
            require(stream.recv(1) == b'', 'IDLE_UNEXPECTED_DATA')
            elapsed = time.monotonic() - started
            require(25 <= elapsed < 35, 'IDLE_DEADLINE_MISMATCH')
        print(
            json.dumps({'event': 'idle_closed', 'elapsed_seconds': elapsed}), flush=True
        )
    elif name == 'backpressure':
        data = b'!' * (4 * 1024 * 1024)
        with socket.create_connection((address, port), timeout=5) as stream:
            stream.settimeout(40)
            stream.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4096)
            started = time.monotonic()
            stream.sendall(data)
            elapsed = time.monotonic() - started
            stream.shutdown(socket.SHUT_WR)
            result = verify(receive(stream, 56), data)
            require(stream.recv(1) == b'', 'BACKPRESSURE_FIN_MISSING')
            require(elapsed >= 2, 'BACKPRESSURE_NOT_OBSERVED')
        print(
            json.dumps({'event': 'backpressure', 'send_seconds': elapsed, **result}),
            flush=True,
        )
    elif name == 'denied':
        try:
            with socket.create_connection((address, port), timeout=3) as stream:
                stream.settimeout(3)
                reply = stream.recv(16)
                if reply:
                    raise RuntimeError('DENIED_SERVICE_FORWARDED')
        except (ConnectionRefusedError, ConnectionResetError, BrokenPipeError):
            pass
        print(json.dumps({'event': 'denied'}), flush=True)
    else:
        raise RuntimeError('UNKNOWN_EXERCISE')


def definition_body(service, members):
    delegates = sorted(
        bytes.fromhex(member['node']) + struct.pack('>H', 8080)
        for member in members[1:]
    )
    return (
        bytes.fromhex(service['id'])
        + bytes.fromhex(service['namespace'])
        + struct.pack('>HB', service['port'], len(delegates))
        + b''.join(delegates)
    )


def instance_body(service, member, index, definition):
    return (
        bytes.fromhex(service['id'])
        + bytes([index]) * 16
        + bytes.fromhex(definition)
        + bytes.fromhex(member['node'])
        + struct.pack('>HH', 8080, 1)
    )


def wait_until(check, description, timeout=15):
    until = time.monotonic() + timeout
    while True:
        result = check()
        if result:
            return result
        if time.monotonic() >= until:
            raise RuntimeError('CONDITION_DEADLINE:' + description)
        threading.Event().wait(0.1)


class Actor:
    def __init__(self, args, directory, name, pass_fds=(), stdin=subprocess.PIPE):
        self.name = name
        self.lines = queue.Queue(64)
        self.output = []
        self.terminal_line = None
        self.overflow = None
        self.stderr = (directory / (name + '.stderr.log')).open('w')
        self.process = subprocess.Popen(
            args,
            stdin=stdin,
            stdout=subprocess.PIPE,
            stderr=self.stderr,
            text=True,
            pass_fds=pass_fds,
            bufsize=1,
        )
        self.reader = threading.Thread(target=self._read, daemon=True)
        self.reader.start()

    @staticmethod
    def _terminal_overflow(line):
        """The refusal code for one over-budget row, or `None` when it is the terminal row.

        Length and the terminating newline are checked before any parsing, so only a
        complete row inside the terminal allowance is ever decoded. A malformed or
        pathologically nested row is refused here rather than escaping into the reader
        thread and letting a stopped child look clean.
        """
        if len(line) > MAX_TERMINAL_LINE:
            return 'TERMINAL_LIMIT'
        if not line.endswith('\n'):
            return 'TERMINAL_INCOMPLETE'
        try:
            row = json.loads(line)
        except (ValueError, RecursionError):
            return 'TERMINAL_MALFORMED'
        if not isinstance(row, dict) or row.get('event') not in TERMINAL_EVENTS:
            return 'OUTPUT_LIMIT'
        return None

    def _retain_over_budget(self, line):
        """Whether one final terminal row may exceed the ordinary retained-output budget."""
        if self.terminal_line is not None:
            self.overflow = 'TERMINAL_NOT_LAST'
        else:
            self.overflow = self._terminal_overflow(line)
            if self.overflow is None:
                self.terminal_line = line
                return True
        return False

    def _read(self):
        try:
            total = 0
            while True:
                line = self.process.stdout.readline(MAX_LINE + 1)
                if not line:
                    break
                if len(line) > MAX_LINE:
                    self.overflow = 'LINE_LIMIT'
                    break
                if total + len(line) > MAX_OUTPUT and not self._retain_over_budget(line):
                    break
                total += len(line)
                self.output.append(line)
                try:
                    self.lines.put(line, timeout=0.5)
                except queue.Full:
                    self.overflow = 'QUEUE_LIMIT'
                    break
        except (OSError, ValueError, RecursionError):
            # A reader that stops here must not look like a clean child: the EOF receipt
            # below is still delivered, and `wait`/`stop` refuse the recorded overflow.
            if self.overflow is None:
                self.overflow = 'READER_ERROR'
        finally:
            try:
                self.lines.put_nowait(None)
            except queue.Full:
                pass

    def _check_output(self):
        """A cut, oversized or misplaced row is a failure, never a clean run."""
        require(
            self.overflow is None,
            'OWNED_CHILD_OUTPUT_OVERFLOW:' + str(self.overflow),
        )

    def wait(self, event=None, timeout=20):
        until = time.monotonic() + timeout
        while True:
            # A recorded overflow is reported as such before any queued row is trusted:
            # a stopped reader must never look like a quiet deadline or a clean exit.
            self._check_output()
            left = until - time.monotonic()
            if left <= 0:
                raise RuntimeError('OWNED_CHILD_DEADLINE')
            line = self.lines.get(timeout=max(0.01, left))
            if line is None:
                self._check_output()
                raise RuntimeError('OWNED_CHILD_EXITED')
            row = json.loads(line)
            if row.get('event') == 'command_error':
                raise RuntimeError('MEMBER_COMMAND:' + row['reason'])
            if event is None or row.get('event') == event:
                return row

    def command(self, command, event):
        self.process.stdin.write(json.dumps(command) + '\n')
        self.process.stdin.flush()
        return self.wait(event)

    def stop(self):
        try:
            if self.process.poll() is None:
                try:
                    if self.process.stdin is None:
                        self.process.terminate()
                    else:
                        self.process.stdin.close()
                    self.process.wait(timeout=5)
                except (OSError, subprocess.TimeoutExpired):
                    self.process.terminate()
                    try:
                        self.process.wait(timeout=3)
                    except subprocess.TimeoutExpired:
                        self.process.kill()
                        self.process.wait(timeout=3)
        finally:
            self.reader.join(timeout=2)
            self.stderr.close()
            if not self.reader.is_alive():
                self.process.stdout.close()
        require(not self.reader.is_alive(), 'CHILD_READER_NOT_STOPPED')
        self._check_output()
        return self.process.returncode


class MemberActor(Actor):
    def __init__(self, binary, keeper, config, control_socket, output, name):
        self.control_argv = [str(binary), 'tools', 'control', '--json', str(control_socket)]
        super().__init__(ns_command(keeper, str(binary), 'member', 'run', '--json', '--mode',
                                    'host', str(config)), output, name,
                         stdin=subprocess.DEVNULL)

    def command(self, method, event=None, params=None):
        reply = json.loads(
            checked([*self.control_argv, json.dumps(request(method, params))], allowed_exits=(0, 3))
        )
        row = decode(reply, method)
        if row['event'] == 'command_error':
            raise RuntimeError('MEMBER_COMMAND:' + row['reason'])
        if event is not None:
            require(row['event'] == event, 'MEMBER_COMMAND_EVENT:' + row['event'])
        return row


def requires_graceful_exit(args):
    if not isinstance(args, (list, tuple)):
        return False
    if args and args[0] == 'nsenter' and '--' in args:
        args = args[args.index('--') + 1:]
    return len(args) >= 3 and args[2] == 'run' and args[1] in ('member', 'guest')


def cleanup(actors, fixture, work, output, report):
    errors = []
    for index, actor in enumerate(reversed(actors)):
        entry = {'owned_pid': actor.process.pid, 'exit': None,
                 'argv': actor.process.args,
                 'stdout_log': f'child-{len(actors) - index - 1}.stdout.log'}
        try:
            entry['exit'] = actor.stop()
            if requires_graceful_exit(actor.process.args) and entry['exit'] != 0:
                raise RuntimeError(f'RUST_ROLE_UNCLEAN_EXIT:{actor.name}:{entry["exit"]}')
        except (OSError, RuntimeError, subprocess.SubprocessError) as error:
            entry['error'] = str(error)
            errors.append(f'pid{actor.process.pid}:{error}')
        report['cleanup'].append(entry)
    for index in range(3):
        try:
            (fixture / f'node{index}.id').unlink(missing_ok=True)
        except OSError as error:
            errors.append(f'private_role{index}:{error}')
    for index, actor in enumerate(actors):
        try:
            (output / f'child-{index}.stdout.log').write_text(''.join(actor.output))
        except OSError as error:
            errors.append(f'log{index}:{error}')
    report['private_role_ids_retired'] = not any(
        (fixture / f'node{i}.id').exists() for i in range(3)
    )
    report['work_directory'] = str(work)
    try:
        shutil.rmtree(work)
    except OSError as error:
        errors.append(f'work_cleanup:{error}')
    report['work_directory_removed'] = not work.exists()
    report['owned_pids_absent'] = all(
        not Path(f'/proc/{actor.process.pid}').exists() for actor in actors
    )
    report['cleanup_errors'] = errors
    if errors or not all(
        report[k]
        for k in [
            'private_role_ids_retired',
            'work_directory_removed',
            'owned_pids_absent',
        ]
    ):
        report['status'] = 'FAIL_CLEANUP'
    (output / 'result.json').write_text(json.dumps(report, indent=2) + '\n')


def ns_command(keeper, *args):
    return ['nsenter', f'--net=/proc/{keeper["pid"]}/ns/net', '--', *args]


def finish_cleanup(actors, fixture, work, output, report):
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
        cleanup(actors, fixture, work, output, report)
    finally:
        signal.pthread_sigmask(signal.SIG_BLOCK, watched)
        for number, handler in previous.items():
            signal.signal(number, handler)
        signal.pthread_sigmask(signal.SIG_SETMASK, mask)


def startup_udp_snapshot(actors):
    """Best-effort failure evidence, not attribution of a historical bind owner."""
    argv = ['ss', '-H', '-uanpe', '( sport = :47817 or sport = :47819 or sport = :47821 )']
    snapshot = {'argv': argv, 'stdout': None, 'stderr': None, 'exit': None,
                'monotonic_seconds': time.monotonic(), 'self_netns_inode': None,
                'actors': []}
    try:
        snapshot['self_netns_inode'] = os.stat('/proc/self/ns/net').st_ino
        snapshot['actors'] = [
            {'name': actor.name, 'owned_pid': actor.process.pid,
             'running': actor.process.poll() is None} for actor in actors]
        completed = subprocess.run(argv, check=False, shell=False, stdin=subprocess.DEVNULL,
                                   capture_output=True, text=True, timeout=2)
        snapshot.update(stdout=completed.stdout, stderr=completed.stderr, exit=completed.returncode)
        if completed.returncode:
            snapshot['diagnostic_error'] = f'SS_EXIT:{completed.returncode}'
    except (OSError, UnicodeError, subprocess.SubprocessError) as error:
        snapshot['diagnostic_error'] = type(error).__name__ + ':' + str(error)
        if isinstance(error, subprocess.TimeoutExpired):
            for key, value in [('stdout', error.stdout), ('stderr', error.stderr)]:
                if isinstance(value, bytes):
                    snapshot[key + '_base64'] = base64.b64encode(value).decode('ascii')
                else:
                    snapshot[key] = value
    return snapshot


def execute(binary, output, ipv6=False, scenario=None, configure_member=None):
    """运行实验；bee-lab 必须与指定的 bee 位于同一目录。"""
    if Path('/proc/self/uid_map').read_text().split() == ['0', '0', '4294967295']:
        raise RuntimeError('OWNED_USER_NAMESPACE_REQUIRED')
    output.mkdir(mode=0o700, parents=False, exist_ok=False)
    global COMMAND_LOG
    COMMAND_LOG = output / 'commands.jsonl'
    report = {
        'scope': 'local owned kernel TCP component, not physical/native acceptance',
        'status': 'FAIL',
        'binary_sha256': hashlib.sha256(binary.read_bytes()).hexdigest(),
        'base_driver_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        'cases': {},
        'cleanup': [],
    }
    actors = []
    work = Path(tempfile.mkdtemp(prefix='bee-kernel-'))
    fixture = work / 'fixture'
    script = str(Path(__file__).resolve())

    def interrupted(signum, frame):
        raise KeyboardInterrupt(f'bounded experiment signal {signum}')

    signal.signal(signal.SIGTERM, interrupted)
    signal.signal(signal.SIGALRM, interrupted)
    signal.alarm(DEADLINE)
    try:
        checked([str(binary.with_name('bee-lab')), 'fixture', str(fixture), '3'])
        public = json.loads((fixture / 'public.json').read_text())
        members = public['members']
        address_key = 'ipv6' if ipv6 else 'ipv4'
        vip_key = 'vip6' if ipv6 else 'vip4'
        require(
            all(
                len({m[key] for m in members}) == len(members)
                for key in ['ipv4', 'ipv6']
            ),
            'NODE_ADDRESS_COLLISION',
        )
        report['inner_family'] = 6 if ipv6 else 4

        def new_namespace(name):
            keeper = Actor(
                ['unshare', '--net', '--', sys.executable, '-B', script, '--hold'],
                output, name,
            )
            actors.append(keeper)
            info = keeper.wait()
            require(info['pid'] == keeper.process.pid, 'KEEPER_PID_MISMATCH')
            checked(ns_command(info, 'ip', 'link', 'set', 'lo', 'up'))
            return info

        # 把 underlay 放在独立的 namespace。网桥没有 IP 地址或宿主上联。
        switch = new_namespace('underlay')
        checked(ns_command(switch, 'ip', 'link', 'add', 'lab-bridge', 'type', 'bridge'))
        checked(ns_command(switch, 'ip', 'link', 'set', 'lab-bridge', 'up'))
        keepers = []
        running = []
        root_ready = None
        for index, member in enumerate(members):
            info = new_namespace(f'keeper-{index}')
            keepers.append(info)
            uplink = f'uplink{index}'
            underlay_ip = f'10.200.0.{index + 1}'
            checked(ns_command(switch, 'ip', 'link', 'add', uplink, 'type', 'veth',
                               'peer', 'name', 'underlay0', 'netns', str(info['pid'])))
            checked(ns_command(switch, 'ip', 'link', 'set', uplink, 'master', 'lab-bridge'))
            checked(ns_command(switch, 'ip', 'link', 'set', uplink, 'up'))
            checked(ns_command(info, 'ip', 'address', 'add', underlay_ip + '/24',
                               'dev', 'underlay0'))
            checked(ns_command(info, 'ip', 'link', 'set', 'underlay0', 'up'))
            directory = work / f'state-{index}'
            directory.mkdir(mode=0o700)
            control_socket = directory / 'member.sock'
            config = {
                'identity_file': member['identity_file'],
                'ticket_file': member['ticket_file'],
                'roots': public['roots'],
                'state_dir': str(directory),
                'management': member['management'],
                'bind': [f'{underlay_ip}:{(47817, 47819, 47821)[index]}'],
                'control_socket': str(control_socket),
                'initialize': True,
                'bootstraps': [],
            }
            if scenario is not None:
                config['exposure_enabled'] = index == 0
            if index:
                config['bootstraps'] = [
                    {
                        'ticket_file': members[0]['ticket_file'],
                        'endpoints': root_ready['bind'],
                    }
                ]
            if configure_member is not None:
                # <BROKEN> 覆盖 bind 为 loopback 的调用方仍依赖共享 namespace；
                # 跨成员的 bootstrap 和传输端点必须使用 veth 地址。
                configure_member(index, config)
            path = work / f'config-{index}.toml'
            path.write_text(config_toml(config), encoding='utf-8')
            path.chmod(0o600)
            member_actor = MemberActor(binary, info, path, control_socket, output, f'member-{index}')
            actors.append(member_actor)
            ready = member_actor.wait('ready')
            require(ready['mode'] == 'host' and ready['tun'], 'HOST_TUN_NOT_READY')
            if not index:
                root_ready = ready
            running.append(member_actor)
        for keeper in keepers:
            checked(ns_command(keeper, 'ip', '-j', 'route', 'show'))
            checked(ns_command(keeper, 'ip', '-6', '-j', 'route', 'show'))
        for index in (1, 2):
            actor = Actor(
                ns_command(
                    keepers[index],
                    sys.executable,
                    '-B',
                    script,
                    '--backend',
                    members[index][address_key],
                    '8080',
                    f'backend-{index}',
                ),
                output,
                f'backend-{index}',
            )
            actors.append(actor)
            actor.wait('backend_ready')
        # Establish genuine kernel TCP via the existing TUN/E2E/Path, not a localhost substitute.
        raw = checked(
            ns_command(
                keepers[0],
                sys.executable,
                '-B',
                script,
                '--client',
                members[1][address_key],
                '8080',
                '1',
                '65536',
            )
        )
        report['cases']['node_ip_tcp'] = json.loads(raw)
        service = public['service']
        sid = service['id']
        body = definition_body(service, members)
        definition = running[0].command(
            'local.definition',
            'definition',
            {'body': body.hex(), 'expires': int(time.time()) + 150},
        )['id']
        for index in (1, 2):
            state = work / f'state-{index}' / 'service' / 'service.state'
            wait_until(
                lambda state=state: body in state.read_bytes(),
                'signed definition gossip',
            )
            running[index].command(
                'local.instance',
                'instance',
                {
                    'body': instance_body(
                        service, members[index], index, definition
                    ).hex(),
                },
            )

        def two_candidates():
            row = running[0].command('local.candidates', 'candidates', {'service': sid})
            return row if len(row['items']) == 2 else None

        candidates = wait_until(two_candidates, 'two signed instance candidates')
        report['cases']['signed_registry'] = candidates
        if scenario is not None:
            scenario(
                {
                    'running': running,
                    'keepers': keepers,
                    'public': public,
                    'actors': actors,
                    'output': output,
                    'work': work,
                    'report': report,
                    'binary': binary,
                }
            )
        else:
            checked(
                ns_command(
                    keepers[0],
                    'ip',
                    *(['-6'] if ipv6 else []),
                    'address',
                    'add',
                    service[vip_key] + ('/128' if ipv6 else '/32'),
                    'dev',
                    'lo',
                    *(['nodad'] if ipv6 else []),
                )
            )
            report['cases']['vip_listener'] = running[0].command(
                'local.proxy', 'proxy', {'service': sid, 'ipv6': ipv6}
            )

            def proxy_status():
                return running[0].command(
                    'local.proxy_status', 'proxy_status', {'service': sid}
                )

            def spawn_case(name):
                actor = Actor(
                    ns_command(
                        keepers[0],
                        sys.executable,
                        '-B',
                        script,
                        '--case',
                        name,
                        service[vip_key],
                        str(service['port']),
                    ),
                    output,
                    'client-' + name,
                )
                actors.append(actor)
                return actor

            probe_start = time.monotonic()
            wait_until(
                lambda: (
                    time.monotonic() - probe_start >= 3
                    and proxy_status()['healthy'] == 2
                ),
                'both real local TCP probes settled',
            )
            long_started = time.monotonic()
            long = spawn_case('long')
            opened = long.wait('long_open')
            report['cases']['long_open'] = opened
            short = json.loads(
                checked(
                    ns_command(
                        keepers[0],
                        sys.executable,
                        '-B',
                        script,
                        '--client',
                        service[vip_key],
                        str(service['port']),
                        '20',
                        '4096',
                    )
                )
            )
            report['cases']['vip20'] = short
            report['cases']['after_vip20'] = proxy_status()
            require(
                len(short) == 20
                and {row['backend'] for row in short} == {'backend-1', 'backend-2'},
                'VIP20_BACKEND_COVERAGE',
            )
            require(
                all(short[i]['backend'] != short[i + 1]['backend'] for i in range(19)),
                'VIP20_ROUND_ROBIN',
            )
            report['cases']['vip20'] = short
            wait_until(
                lambda: time.monotonic() - long_started >= 2.5,
                'long connection spans control lease renewals',
            )
            report['cases']['long_done'] = long.command({'finish': True}, 'long_done')
            require(
                report['cases']['long_done']['backend'] == opened['backend'],
                'LONG_BACKEND_CHANGED',
            )
            wait_until(
                lambda: proxy_status()['active'] == 0, 'completed connections drained'
            )
            report['cases']['large_file_fin'] = json.loads(
                checked(
                    ns_command(
                        keepers[0],
                        sys.executable,
                        '-B',
                        script,
                        '--client',
                        service[vip_key],
                        str(service['port']),
                        '1',
                        str(4 * 1024 * 1024),
                    )
                )
            )
            backpressure = spawn_case('backpressure')
            report['cases']['backpressure'] = backpressure.wait(
                'backpressure', timeout=45
            )
            wait_until(
                lambda: proxy_status()['active'] == 0, 'backpressure connection drained'
            )
            idle = spawn_case('idle')
            report['cases']['idle'] = idle.wait('idle_closed', timeout=40)
            wait_until(lambda: proxy_status()['active'] == 0, 'idle connection drained')
            rst = spawn_case('rst')
            report['cases']['rst'] = rst.wait('rst_sent')
            wait_until(lambda: proxy_status()['active'] == 0, 'RST reclaimed')
            limited = spawn_case('resources')
            report['cases']['limit'] = limited.wait('limit_reached')
            wait_until(
                lambda: proxy_status()['active'] == 16,
                '16 accepted connections accounted',
            )
            report['cases']['at_limit'] = proxy_status()
            require(
                report['cases']['at_limit']['active'] == 16, 'LIMIT_ACTIVE_MISMATCH'
            )
            limited.command({'close': True}, 'limit_closed')
            wait_until(
                lambda: proxy_status()['active'] == 0, 'limit connections drained'
            )
            fault = spawn_case('fault')
            opened_fault = fault.wait('long_open')
            report['cases']['before_fault'] = opened_fault
            killed = next(
                actor for actor in actors if actor.name == opened_fault['backend']
            )
            killed.process.terminate()
            killed.process.wait(timeout=5)
            report['cases']['existing_fault'] = fault.command(
                {'finish': True}, 'fault_observed'
            )
            wait_until(
                lambda: proxy_status()['healthy'] == 1, 'failed backend excluded'
            )
            wait_until(
                lambda: proxy_status()['active'] == 0, 'fault connection reclaimed'
            )
            after = json.loads(
                checked(
                    ns_command(
                        keepers[0],
                        sys.executable,
                        '-B',
                        script,
                        '--client',
                        service[vip_key],
                        str(service['port']),
                        '5',
                        '4096',
                    )
                )
            )
            require(
                all(row['backend'] != opened_fault['backend'] for row in after),
                'FAILED_BACKEND_REUSED',
            )
            report['cases']['new_after_fault'] = after
            wait_until(
                lambda: proxy_status()['active'] == 0,
                'final application connections drained',
            )
            report['cases']['proxy_final'] = proxy_status()

        report['members'] = [
            {
                key: value
                for key, value in member.items()
                if key not in ('identity_file', 'ticket_file')
            }
            for member in members
        ]
        report['namespace_inodes'] = [keeper['inode'] for keeper in keepers]
        report['status'] = (
            ('PASS_GUEST_DEVELOPMENT_COMPONENT_NOT_ACCEPTED'
             if report.get('component') == 'guest'
             else 'PASS_EXPOSURE_DEVELOPMENT_COMPONENT_NOT_ACCEPTED')
            if scenario is not None
            else 'PASS_VIP_DEVELOPMENT_COMPONENT_NOT_ACCEPTED'
        )
    except KeyboardInterrupt as error:
        report['status'] = 'FAIL_INTERRUPTED'
        report['reason'] = str(error)
    except (
        OSError,
        RuntimeError,
        ValueError,
        AssertionError,
        queue.Empty,
        subprocess.SubprocessError,
    ) as error:
        report['reason'] = type(error).__name__ + ':' + str(error)
        report['startup_udp_snapshot'] = startup_udp_snapshot(actors)
    finally:
        finish_cleanup(actors, fixture, work, output, report)
    print(
        json.dumps(
            {
                'status': report['status'],
                'result': str(output / 'result.json'),
                'reason': report.get('reason'),
            }
        )
    )
    return 0 if report['status'].startswith('PASS_') else 1


def self_test():
    service = {'id': '01' * 16, 'namespace': '02' * 16, 'port': 8443}
    members = [{'node': '03' * 32}, {'node': '05' * 32}, {'node': '04' * 32}]
    body = definition_body(service, members)
    assert (
        len(body) == 103 and body[34] == 2 and body[35:67] == bytes.fromhex('04' * 32)
    )
    assert len(instance_body(service, members[1], 1, '06' * 32)) == 100
    data = b'fin'
    reply = (
        b'backend-1'.ljust(16, b' ')
        + hashlib.sha256(data).digest()
        + len(data).to_bytes(8, 'big')
    )
    assert verify(reply, data)['backend'] == 'backend-1'
    try:
        verify(reply, b'tampered')
    except RuntimeError:
        pass
    else:
        raise AssertionError('digest mutation accepted')
    assert ns_command({'pid': 123}, 'ip', '-j', 'address') == [
        'nsenter',
        '--net=/proc/123/ns/net',
        '--',
        'ip',
        '-j',
        'address',
    ]
    source = ast.parse(Path(__file__).read_text())
    limit = next(
        n.lineno
        for n in source.body
        if isinstance(n, ast.FunctionDef) and n.name == 'self_test'
    )
    require(
        not any(
            isinstance(n, ast.Assert) and n.lineno < limit for n in ast.walk(source)
        ),
        'RUNTIME_ASSERT_CAN_BE_OPTIMIZED_AWAY',
    )
    from unittest.mock import patch

    class FakeActor:
        def __init__(self, name, pid, code):
            self.name, self.pid, self.code = name, pid, code
            self.process = self

        def poll(self):
            return self.code

    actors = [FakeActor('member-0', 123, None), FakeActor('member-2', 456, 1)]
    argv = ['ss', '-H', '-uanpe', '( sport = :47817 or sport = :47819 or sport = :47821 )']
    busy = 'UNCONN 0 0 127.0.0.1:47821 0.0.0.0:* users:(("owned",pid=123,fd=4))\n'
    report = {'status': 'FAIL', 'reason': 'RuntimeError:OWNED_CHILD_EXITED'}
    with patch.object(subprocess, 'run', return_value=subprocess.CompletedProcess(argv, 0, busy, '')) as run:
        before = time.monotonic()
        report['startup_udp_snapshot'] = startup_udp_snapshot(actors)
        snapshot = report['startup_udp_snapshot']
        run.assert_called_once_with(argv, check=False, shell=False, stdin=subprocess.DEVNULL,
                                    capture_output=True, text=True, timeout=2)
        assert snapshot['stdout'] == busy and snapshot['stderr'] == '' and snapshot['exit'] == 0
        assert snapshot['self_netns_inode'] == os.stat('/proc/self/ns/net').st_ino
        assert before <= snapshot['monotonic_seconds'] <= time.monotonic()
        assert snapshot['actors'] == [
            {'name': 'member-0', 'owned_pid': 123, 'running': True},
            {'name': 'member-2', 'owned_pid': 456, 'running': False}]
    with patch.object(subprocess, 'run', return_value=subprocess.CompletedProcess(argv, 1, busy, 'ss denied')):
        snapshot = startup_udp_snapshot(actors)
        assert snapshot['exit'] == 1 and snapshot['stdout'] == busy and snapshot['stderr'] == 'ss denied'
        assert snapshot['diagnostic_error'] == 'SS_EXIT:1'
    for error in (FileNotFoundError('ss unavailable'), PermissionError('ss denied'),
                  subprocess.TimeoutExpired(argv, 2, output=b'partial busy', stderr=b'partial error')):
        with patch.object(subprocess, 'run', side_effect=error) as run:
            report['startup_udp_snapshot'] = startup_udp_snapshot(actors)
            snapshot = report['startup_udp_snapshot']
            assert snapshot['diagnostic_error'].startswith(type(error).__name__ + ':')
            assert snapshot['exit'] is None and run.call_count == 1
            if isinstance(error, subprocess.TimeoutExpired):
                assert base64.b64decode(snapshot['stdout_base64']) == b'partial busy'
                assert base64.b64decode(snapshot['stderr_base64']) == b'partial error'
        assert report['status'] == 'FAIL' and report['reason'] == 'RuntimeError:OWNED_CHILD_EXITED'
    execute_node = next(n for n in source.body if isinstance(n, ast.FunctionDef) and n.name == 'execute')
    guarded = next(n for n in execute_node.body if isinstance(n, ast.Try))
    snapshot_calls = [n for n in ast.walk(execute_node) if isinstance(n, ast.Call)
                      and isinstance(n.func, ast.Name) and n.func.id == 'startup_udp_snapshot']
    assert len(snapshot_calls) == 1
    assert snapshot_calls[0] in list(ast.walk(guarded.handlers[-1]))
    assert guarded.handlers[-1].body[-2].targets[0].slice.value == 'reason'
    cleanup_call = guarded.finalbody[0].value
    assert cleanup_call.func.id == 'finish_cleanup' and snapshot_calls[0].lineno < cleanup_call.lineno
    with tempfile.TemporaryDirectory(prefix='bee-cleanup-self-') as directory:
        parent = Path(directory)
        work = parent / 'work'
        fixture = work / 'fixture'
        fixture.mkdir(parents=True)
        output = parent / 'output'
        output.mkdir()
        (fixture / 'node0.id').write_text('not-a-real-key')
        called = []

        class Fake:
            pid = -1
            output = ()

            def __init__(self, fail):
                self.process = self
                self.args = ['fake-test-role']
                self.fail = fail

            def stop(self):
                called.append(self.fail)
                if self.fail:
                    raise RuntimeError('simulated cleanup error')
                return 0

        report = {'status': 'PASS_TEST', 'cleanup': []}
        cleanup([Fake(False), Fake(True)], fixture, work, output, report)
        require(
            called == [True, False]
            and report['status'] == 'FAIL_CLEANUP'
            and not work.exists(),
            'CLEANUP_DID_NOT_CONTINUE_AFTER_ERROR',
        )
        require(
            {row['stdout_log'] for row in report['cleanup']}
            == {'child-0.stdout.log', 'child-1.stdout.log'}
            and all(row['argv'] == ['fake-test-role'] for row in report['cleanup']),
            'CLEANUP_ROLE_PROVENANCE_MISSING',
        )

        class ExitFake(Fake):
            def __init__(self, args):
                super().__init__(False)
                self.name = 'exit-self-test'
                self.args = args

            def stop(self):
                return -15

        for role, args, expected in (
            ('host', ns_command({'pid': 123}, '/tmp/bee', 'member', 'run', '--json', '--mode',
                                'host', 'config'), 'FAIL_CLEANUP'),
            ('userspace', ['/tmp/bee', 'member', 'run', '--json', '--mode', 'userspace',
                           'config'], 'FAIL_CLEANUP'),
            ('guest', ['/tmp/bee', 'guest', 'run', '--json', 'config'], 'FAIL_CLEANUP'),
            ('backend', ['python3', '-B', 'backend.py'], 'PASS_TEST'),
        ):
            role_work = parent / (role + '-work')
            role_fixture = role_work / 'fixture'
            role_fixture.mkdir(parents=True)
            role_output = parent / (role + '-output')
            role_output.mkdir()
            role_report = {'status': 'PASS_TEST', 'cleanup': []}
            cleanup([ExitFake(args)], role_fixture, role_work, role_output, role_report)
            require(role_report['status'] == expected, 'WRONG_GRACEFUL_EXIT_POLICY:' + role)
    # The owned Member is the one role whose closing `stopped` row is both its largest output and
    # the only receipt of a clean shutdown. These synthetic children prove exactly one such row
    # survives the ordinary retained-output budget, and that every other overflow is an
    # observable refusal instead of a child that merely looks clean.
    child_head = (
        "import json, select, sys\n"
        "def emit(**fields):\n"
        "    sys.stdout.write(json.dumps(fields) + '\\n')\n"
        "    sys.stdout.flush()\n"
        "emit(event='ready')\n"
    )
    child_tail = (
        "select.select([sys.stdin], [], [], 10)\n"
        "if not sys.stdin.readline():\n"
        "    raise SystemExit(97)\n"
    )
    ready_line = json.dumps({'event': 'ready'}) + '\n'
    # The field `stopped` row the reproduction dropped was 3749 characters, so the synthetic
    # terminal row has exactly that length instead of an arbitrary smaller one.
    field_terminal_chars = 3749
    terminal_shape = {'event': 'stopped', 'pad': '', 'last': True}
    terminal_pad = field_terminal_chars - len(json.dumps(terminal_shape) + '\n')
    terminal_line = json.dumps(
        {'event': 'stopped', 'pad': 'x' * terminal_pad, 'last': True}
    ) + '\n'
    # Filler rows that consume the ordinary retained-output budget exactly, so every later row
    # is decided by the over-budget path no matter how short it is. A short malformed row is
    # exactly the case a looser fixture would miss.
    fill_pad = MAX_LINE - 40
    fill_overhead = len(json.dumps({'event': 'filler', 'pad': ''}) + '\n')
    fill_row = fill_pad + fill_overhead
    fill_pads = []
    filled = len(ready_line)
    while MAX_OUTPUT - filled >= fill_row:
        fill_pads.append(fill_pad)
        filled += fill_row
    require(bool(fill_pads), 'SELF_TEST_OUTPUT_BUDGET_TOO_SMALL')
    remainder = MAX_OUTPUT - filled
    if remainder < fill_overhead:
        # Borrow from the previous row so the closing filler row keeps a non-negative pad.
        fill_pads[-1] -= fill_overhead - remainder
        filled -= fill_overhead - remainder
    fill_pads.append(MAX_OUTPUT - filled - fill_overhead)
    fill_lines = [
        json.dumps({'event': 'filler', 'pad': 'x' * pad}) + '\n' for pad in fill_pads
    ]
    fill_suffix = ''.join(
        "emit(event='filler', pad='x' * " + str(pad) + ')\n' for pad in fill_pads
    )
    terminal_suffix = (
        "emit(event='stopped', pad='x' * " + str(terminal_pad) + ', last=True)\n'
    )
    require(
        len(ready_line) + sum(len(line) for line in fill_lines) == MAX_OUTPUT
        and min(fill_pads) >= 0
        and max(len(line) for line in fill_lines) <= MAX_LINE
        and len(terminal_line) == field_terminal_chars
        and len(terminal_line) <= MAX_TERMINAL_LINE,
        'SELF_TEST_OUTPUT_BUDGET_SHAPE',
    )
    with tempfile.TemporaryDirectory(prefix='bee-output-self-') as directory:
        logs = Path(directory)

        def synthetic(name, suffix):
            return Actor(
                [sys.executable, '-B', '-c', child_head + suffix + child_tail],
                logs,
                name,
            )

        def rejected(name, suffix, code):
            actor = synthetic(name, suffix)
            try:
                until = time.monotonic() + 15
                while actor.overflow is None and time.monotonic() < until:
                    time.sleep(0.02)
                require(
                    actor.overflow == code,
                    'SELF_TEST_OVERFLOW_CODE:' + code + ':' + str(actor.overflow),
                )
                # The child is reaped first so the refusal below is about the recorded
                # overflow, not about a forced stop of a still-running writer.
                actor.process.kill()
                actor.process.wait(timeout=5)
                try:
                    actor.stop()
                except RuntimeError as error:
                    require(
                        str(error) == 'OWNED_CHILD_OUTPUT_OVERFLOW:' + code,
                        'SELF_TEST_OVERFLOW_REFUSAL:' + code + ':' + str(error),
                    )
                else:
                    raise AssertionError('overflow accepted as a clean stop: ' + code)
            finally:
                if actor.process.poll() is None:
                    actor.process.kill()
                    actor.process.wait(timeout=5)
                actor.reader.join(timeout=5)
                actor.stderr.close()

        terminal_actor = synthetic('actor-terminal', fill_suffix + terminal_suffix)
        require(terminal_actor.wait()['event'] == 'ready', 'SELF_TEST_READY_ROW')
        until = time.monotonic() + 10
        while len(terminal_actor.output) < len(fill_lines) + 2 and time.monotonic() < until:
            time.sleep(0.05)
        retained = ''.join(terminal_actor.output)
        require(
            terminal_actor.overflow is None
            and retained == ready_line + ''.join(fill_lines) + terminal_line
            and json.loads(terminal_actor.output[-1])['event'] == 'stopped',
            'SELF_TEST_TERMINAL_ROW_NOT_RETAINED',
        )
        require(
            MAX_OUTPUT < len(retained) <= MAX_OUTPUT + MAX_TERMINAL_LINE,
            'SELF_TEST_RETAINED_BOUND',
        )
        require(terminal_actor.stop() == 97, 'SELF_TEST_ACTOR_STOP_EXIT')
        for name, suffix, code in (
            (
                'actor-line',
                "sys.stdout.write('w' * "
                + str(MAX_LINE + 1000)
                + " + '\\n')\nsys.stdout.flush()\n",
                'LINE_LIMIT',
            ),
            (
                'actor-output',
                fill_suffix + "emit(event='filler', pad='y' * 8000)\n",
                'OUTPUT_LIMIT',
            ),
            (
                'actor-terminal-limit',
                fill_suffix
                + "emit(event='stopped', pad='x' * "
                + str(MAX_TERMINAL_LINE)
                + ')\n',
                'TERMINAL_LIMIT',
            ),
            (
                'actor-terminal-malformed',
                fill_suffix
                + "sys.stdout.write('{' + '\"event\": \"stopped\", \"oops\"' + '\\n')\n"
                + 'sys.stdout.flush()\n',
                'TERMINAL_MALFORMED',
            ),
            (
                'actor-terminal-not-last',
                fill_suffix + terminal_suffix + terminal_suffix,
                'TERMINAL_NOT_LAST',
            ),
            (
                'actor-queue',
                "for index in range(200):\n    emit(event='row', index=index)\n",
                'QUEUE_LIMIT',
            ),
        ):
            rejected(name, suffix, code)
        # A row the reader cannot decode must be refused exactly like an oversized one; the
        # depth limit is patched so this stays deterministic on any interpreter limit.
        with patch.object(json, 'loads', side_effect=RecursionError('deep row')):
            require(
                Actor._terminal_overflow('[' * 4000 + ']' * 4000 + '\n')
                == 'TERMINAL_MALFORMED',
                'SELF_TEST_TERMINAL_DEPTH_REFUSAL',
            )
        require(
            Actor._terminal_overflow(terminal_line) is None
            and Actor._terminal_overflow(terminal_line[:-1]) == 'TERMINAL_INCOMPLETE',
            'SELF_TEST_TERMINAL_LENGTH_ORDER',
        )

        # A reader that dies mid-stream keeps its EOF receipt, so a caller waiting on the
        # closed queue sees the recorded overflow instead of a clean exit.
        class BrokenStdout:
            def readline(self, size):
                raise OSError('owned stream closed')

        from types import SimpleNamespace

        broken = Actor.__new__(Actor)
        broken.lines, broken.output = queue.Queue(4), []
        broken.terminal_line, broken.overflow = None, None
        broken.process = SimpleNamespace(stdout=BrokenStdout())
        broken._read()
        require(
            broken.overflow == 'READER_ERROR' and broken.lines.get_nowait() is None,
            'SELF_TEST_READER_ERROR_EOF_RECEIPT',
        )
        try:
            broken._check_output()
        except RuntimeError as error:
            require(
                str(error) == 'OWNED_CHILD_OUTPUT_OVERFLOW:READER_ERROR',
                'SELF_TEST_READER_ERROR_REFUSAL',
            )
        else:
            raise AssertionError('reader error accepted as a clean child')
    with tempfile.TemporaryDirectory(prefix='bee-signal-self-') as directory:
        parent = Path(directory)
        work = parent / 'work'
        fixture = work / 'fixture'
        fixture.mkdir(parents=True)
        output = parent / 'output'
        output.mkdir()
        called = []

        class SignalFake(Fake):
            def stop(self):
                if self.fail:
                    os.kill(os.getpid(), signal.SIGTERM)
                called.append(self.fail)
                return 0

        report = {'status': 'PASS_TEST', 'cleanup': []}
        previous = signal.getsignal(signal.SIGTERM)
        finish_cleanup(
            [SignalFake(False), SignalFake(True)], fixture, work, output, report
        )
        require(
            called == [True, False]
            and report['cleanup_signal_count'] == 1
            and not work.exists()
            and report['status'] == 'FAIL_INTERRUPTED',
            'SIGNAL_INTERRUPTED_CLEANUP',
        )
        require(
            signal.getsignal(signal.SIGTERM) == previous, 'SIGNAL_HANDLER_NOT_RESTORED'
        )
    print('SELF_TEST PASS')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--self-test', action='store_true')
    parser.add_argument('--hold', nargs='?', type=int, const=DEADLINE, help=argparse.SUPPRESS)
    parser.add_argument('--backend', nargs=3, help=argparse.SUPPRESS)
    parser.add_argument('--client', nargs=4, help=argparse.SUPPRESS)
    parser.add_argument('--case', nargs=3, help=argparse.SUPPRESS)
    parser.add_argument('--execute', action='store_true')
    parser.add_argument('--ipv6', action='store_true')
    parser.add_argument('--binary', type=Path)
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    if args.self_test:
        self_test()
        return 0
    if args.hold is not None:
        owned_child()
        hold(args.hold)
        return 0
    if args.backend:
        owned_child(args.backend[0], int(args.backend[1]))
        backend(args.backend[0], int(args.backend[1]), args.backend[2])
        return 0
    if args.case:
        owned_child(args.case[1], int(args.case[2]))
        exercise(args.case[0], args.case[1], int(args.case[2]))
        return 0
    if args.client:
        owned_child(args.client[0], int(args.client[1]))
        if (
            not 1 <= int(args.client[2]) <= 20
            or not 0 < int(args.client[3]) <= 8 * 1024 * 1024
        ):
            raise RuntimeError('CLIENT_BUDGET')
        client(args.client[0], *map(int, args.client[1:]))
        return 0
    if not args.execute or not args.binary or not args.output:
        parser.error('explicit --execute, --binary and new --output required')
    if not args.binary.is_absolute() or not args.output.is_absolute():
        parser.error('binary and output must be absolute')
    return execute(args.binary, args.output, args.ipv6)


if __name__ == '__main__':
    raise SystemExit(main())
