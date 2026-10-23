#!/usr/bin/env python3
'''Owned M5 business namespace coordinator; never configures the host network.'''
import argparse
import hashlib
import importlib.util
import ipaddress
import json
import os
import re
import selectors
import signal
import socket
import stat
import subprocess
import sys
import time
from pathlib import Path

SPEC = importlib.util.spec_from_file_location('m5_ssh', Path(__file__).with_name('m5-ssh.py'))
BASE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(BASE)
BASE.MAX_STREAM = 256 * 1024
PAYLOAD = bytes(range(256)) * 1024
ADDRESSES = {'a': ('172.30.5.1', 'fd42:5::1'), 'b': ('172.30.5.2', 'fd42:5::2')}
DIRECTORY = re.compile(r'/tmp/bee-m5-physical-[0-9a-f]{16}-(?:a|b|r1)')
HARD_DEADLINE = 1200


def boundary_command(command):
    if command.startswith('watch_record '):
        return re.fullmatch('watch_record [0-9a-f]{64}', command) is not None
    return (command in ('boundary_status', 'quiet', 'loud', 'revoke_relay', 'floor_relay', 'try_send', 'record_receipt')
            or command.startswith(('record ', 'edge ', 'inject_batch ', 'self_links ')))


def emit(value):
    print('M5_ACTOR ' + json.dumps(value, separators=(',', ':')), flush=True)


def start_ticks(pid):
    return Path(f'/proc/{pid}/stat').read_text().rsplit(')', 1)[1].split()[19]


def remember(directory, name, process, binary=False):
    row = {'name': name, 'pid': process.pid, 'ticks': start_ticks(process.pid), 'binary': binary}
    with (directory / 'processes.jsonl').open('a', encoding='ascii') as handle:
        handle.write(json.dumps(row) + '\n')
    return row


def cleanup_processes(directory):
    '''Only our ledger, exact start ticks, and unique executable/argv path may authorize a signal.'''
    path = directory / 'processes.jsonl'
    if not path.exists():
        return []
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_size > 16384:
        raise ValueError('LEDGER_BOUND_OR_OWNER')
    rows = [json.loads(line) for line in path.read_text().splitlines()]
    if len(rows) > 32:
        raise ValueError('LEDGER_COUNT')
    results = []
    for row in reversed(rows):
        pid = row['pid']
        if type(pid) is not int or pid <= 1:
            raise ValueError('LEDGER_PID')
        proc = Path(f'/proc/{pid}')
        try:
            if start_ticks(pid) != row['ticks']:
                results.append({'pid': pid, 'state': 'reused_not_signalled'})
                continue
            argv = (proc / 'cmdline').read_bytes().split(b'\0')
            exe = os.readlink(proc / 'exe')
            owned = (exe.startswith(str(directory) + '/') if row['binary'] else
                     any(word.decode(errors='replace').startswith(str(directory) + '/') for word in argv))
            if not owned:
                results.append({'pid': pid, 'state': 'foreign_not_signalled'})
                continue
            # Every ledger child was started in its own session; never signal an inherited group.
            if os.getpgid(pid) != pid or os.getsid(pid) != pid:
                raise ValueError('LEDGER_SESSION_CHANGED')
            os.killpg(pid, signal.SIGKILL)
            deadline = time.monotonic() + 1
            while time.monotonic() < deadline:
                try:
                    if start_ticks(pid) != row['ticks'] or not (proc / 'cmdline').read_bytes():
                        break
                except FileNotFoundError:
                    break
                time.sleep(0.02)
            else:
                raise ValueError('OWNED_PROCESS_SURVIVED')
            results.append({'pid': pid, 'state': 'owned_terminated'})
        except (FileNotFoundError, ProcessLookupError):
            results.append({'pid': pid, 'state': 'dead'})
    return results


def validate_directory(text):
    if not DIRECTORY.fullmatch(text):
        raise ValueError('BUSINESS_DIRECTORY')
    path = Path(text)
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o777 != 0o700:
        raise ValueError('BUSINESS_DIRECTORY_OWNER_MODE')
    return path


def checked(argv):
    stdout, _stderr = BASE.run_command(argv, 'business-tool', time.monotonic() + 5, 1)
    return stdout


def namespace_links(links, addresses):
    names = sorted(row['ifname'] for row in links)
    if len(names) != len(set(names)):
        raise ValueError('NAMESPACE_DUPLICATE_LINK')
    by_name = {row['ifname']: row.get('addr_info', []) for row in addresses}
    inert = []
    defaults = {'gre0': 'gre', 'gretap0': 'gretap', 'erspan0': 'erspan'}
    for row in links:
        name = row['ifname']
        if name not in defaults:
            continue
        detail = row.get('linkinfo', {})
        data = detail.get('info_data', {})
        if (detail.get('info_kind') != defaults[name] or row.get('netns-immutable') is not True
                or 'UP' in row.get('flags', []) or row.get('operstate') != 'DOWN'
                or name not in by_name or by_name[name] or row.get('master') is not None
                or row.get('link') is not None or row.get('link_index') is not None
                or data.get('local') != 'any' or data.get('remote') != 'any'):
            raise ValueError('NAMESPACE_FALLBACK_NOT_INERT')
        inert.append(name)
    return {'links': names, 'business_links': sorted(set(names) - set(inert)),
            'inert_kernel_links': sorted(inert)}


def snapshot(namespace):
    def data(args):
        return json.loads(checked(['nsenter', f'--net={namespace}', '--', 'ip', '-j', *args]))
    return {**namespace_links(data(['-d', 'link', 'show']), data(['addr', 'show'])),
            'default4': data(['-4', 'route', 'show', 'default']),
            'default6': data(['-6', 'route', 'show', 'default']),
            'main4': data(['-4', 'route', 'show', 'table', 'main']),
            'main6': data(['-6', 'route', 'show', 'table', 'main'])}


def valid_main_routes(view, peer=None):
    for index, field in enumerate(('main4', 'main6')):
        business = []
        for route in view[field]:
            network = str(ipaddress.ip_network(route.get('dst', 'default'), strict=False))
            if (route.get('dev') == 'lo' and route.get('protocol') == 'kernel'
                    and network in ('127.0.0.0/8', '::1/128')):
                continue
            business.append((network, route.get('dev')))
        expected = [] if peer is None else [(str(ipaddress.ip_network(peer[index])), 'm5tun0')]
        if business != expected:
            return False
    return True


def recv_exact(connection, size):
    result = bytearray()
    while len(result) < size:
        part = connection.recv(min(size - len(result), 8192))
        if not part:
            raise ValueError('APP_SHORT_READ')
        result.extend(part)
    return bytes(result)


def require_application_namespace(args):
    current = Path('/proc/self/ns/net').stat().st_ino
    if (Path('/proc/self/uid_map').read_text().split() == ['0', '0', '4294967295']
            or args.application_inode is None or args.underlay_inode is None
            or current != args.application_inode or current == args.underlay_inode
            or 'm5tun0:' not in Path('/proc/self/net/dev').read_text()):
        raise ValueError('OWNED_BUSINESS_APPLICATION_NAMESPACE_REQUIRED')


def app_server():
    selector = selectors.DefaultSelector()
    listeners = []
    for family, address in [(socket.AF_INET, ADDRESSES['b'][0]), (socket.AF_INET6, ADDRESSES['b'][1])]:
        listener = socket.socket(family, socket.SOCK_STREAM)
        listener.bind((address, 2444))
        listener.listen(2)
        selector.register(listener, selectors.EVENT_READ)
        listeners.append(listener)
    emit({'event': 'app_server_ready'})
    deadline = time.monotonic() + HARD_DEADLINE
    try:
        while time.monotonic() < deadline:
            for key, _ in selector.select(1):
                connection, _peer = key.fileobj.accept()
                connection.settimeout(30)
                with connection:
                    token = recv_exact(connection, 16).decode('ascii')
                    if not re.fullmatch('[0-9a-f]{16}', token):
                        raise ValueError('APP_TOKEN')
                    digest = hashlib.sha256(recv_exact(connection, len(PAYLOAD))).hexdigest()
                    if digest != hashlib.sha256(PAYLOAD).hexdigest():
                        raise ValueError('APP_PAYLOAD_HASH')
                    connection.sendall(digest.encode())
                emit({'event': 'app_received', 'token': token, 'family': 6 if key.fileobj.family == socket.AF_INET6 else 4,
                      'bytes': len(PAYLOAD), 'sha256': digest})
    finally:
        selector.close()
        for listener in listeners:
            listener.close()


def app_client(family, token):
    if family not in (4, 6) or not re.fullmatch('[0-9a-f]{16}', token):
        raise ValueError('APP_CLIENT_ARGUMENT')
    address = ADDRESSES['b'][family == 6]
    start = time.monotonic_ns()
    with socket.create_connection((address, 2444), timeout=30) as connection:
        connection.settimeout(30)
        connection.sendall(token.encode() + PAYLOAD)
        connection.shutdown(socket.SHUT_WR)
        digest = recv_exact(connection, 64).decode('ascii')
    if digest != hashlib.sha256(PAYLOAD).hexdigest():
        raise ValueError('APP_DIGEST_MISMATCH')
    emit({'event': 'app_client', 'token': token, 'family': family, 'bytes': len(PAYLOAD),
          'sha256': digest, 'elapsed_ns': time.monotonic_ns() - start})


def coordinator(args):
    directory = validate_directory(args.directory)
    if Path(__file__).resolve().parent != directory:
        raise ValueError('COORDINATOR_SCRIPT_NOT_IN_OWNED_DIRECTORY')
    uid_map = Path('/proc/self/uid_map').read_text().split()
    if uid_map == ['0', '0', '4294967295']:
        raise ValueError('OWNED_USER_NAMESPACE_REQUIRED')
    binary = directory / args.binary
    if not BASE.SAFE_NAME.fullmatch(args.binary) or not binary.is_file():
        raise ValueError('BUSINESS_BINARY')
    if BASE.parse_bind(args.bind)[3] or (args.role != 'r1' and BASE.parse_bind(args.hub)[3]):
        raise ValueError('BUSINESS_BIND')
    deadline = time.monotonic() + HARD_DEADLINE
    holder = namespace_fd = actor = None
    baseline = {'inert_kernel_links': []}
    apps = []
    cleanup = {'actor': False, 'apps': False, 'namespace': False}
    previous = {sig: signal.signal(sig, BASE._interrupt) for sig in (signal.SIGINT, signal.SIGTERM)}
    try:
        namespace_meta = None
        if args.role != 'r1':
            # exec-mode unshare preserves a direct child, which the Rust fd opener re-verifies.
            holder = BASE.spawn(['unshare', '--net', '--', 'python3', str(Path(__file__).resolve()), '--hold'], 'business-holder', stdin=True)
            remember(directory, 'holder', holder)
            for _ in range(100):
                if holder.poll() is not None:
                    raise ValueError('NAMESPACE_HOLDER_EXIT')
                inode = Path(f'/proc/{holder.pid}/ns/net').stat().st_ino
                if inode != Path('/proc/self/ns/net').stat().st_ino:
                    break
                time.sleep(0.01)
            else:
                raise ValueError('NAMESPACE_HOLDER_DEADLINE')
            namespace_fd = os.open(f'/proc/{holder.pid}/ns/net', os.O_RDONLY | os.O_CLOEXEC)
            namespace = f'/proc/{os.getpid()}/fd/{namespace_fd}'
            baseline = snapshot(namespace)
            if baseline['business_links'] != ['lo'] or baseline['default4'] or baseline['default6'] or not valid_main_routes(baseline):
                raise ValueError('NAMESPACE_NOT_EMPTY')
            namespace_meta = {'holder_pid': holder.pid, 'inode': inode, 'host_inode': Path('/proc/self/ns/net').stat().st_ino}
        def start_node():
            nonlocal actor
            environment = {k: v for k, v in os.environ.items() if not k.startswith(('MESH_M5_', 'MESH_DURABLE_'))}
            environment.update(MESH_DURABLE_CHILD=args.role, MESH_DURABLE_DIR=str(directory), MESH_DURABLE_BIND=args.bind,
                               MESH_M5_PRIVATE_CELL='1', MESH_M5_PHYSICAL_TEST='1',
                               MESH_M5_BOOTSTRAPS=json.dumps([] if args.role == 'r1' else [['r1', args.hub]]))
            if holder:
                environment.update(MESH_M5_BUSINESS_PID=str(holder.pid), MESH_M5_BUSINESS_INODE=str(inode))
            process = subprocess.Popen([str(binary), '--exact', 'durable_process_actor', '--nocapture', '--test-threads=1'],
                                       env=environment, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                       bufsize=0, start_new_session=True)
            remember(directory, 'actor', process, binary=True)
            actor = BASE.Session(process, 'actor')
            try:
                ready = actor.next_event('ready', min(deadline, time.monotonic() + 20))
            except BASE.Stage as error:
                raise ValueError('ACTOR_STARTUP:' + str(error) + ':' + actor.stderr_tail()) from error
            if holder:
                local = ADDRESSES[args.role]
                peer = ADDRESSES['b' if args.role == 'a' else 'a']
                for command in [['link', 'set', 'lo', 'up'],
                                ['link', 'set', 'm5tun0', 'addrgenmode', 'none'],
                                ['link', 'set', 'm5tun0', 'up'],
                                ['addr', 'add', local[0] + '/32', 'dev', 'm5tun0', 'noprefixroute'],
                                ['-6', 'addr', 'add', local[1] + '/128', 'dev', 'm5tun0', 'nodad', 'noprefixroute'],
                                ['route', 'add', peer[0] + '/32', 'dev', 'm5tun0'],
                                ['-6', 'route', 'add', peer[1] + '/128', 'dev', 'm5tun0']]:
                    checked(['nsenter', f'--net={namespace}', '--', 'ip', *command])
                current = snapshot(namespace)
                if (current['business_links'] != ['lo', 'm5tun0'] or current['default4'] or current['default6']
                        or current['inert_kernel_links'] != baseline['inert_kernel_links']):
                    raise ValueError('BUSINESS_NAMESPACE_CONFIG')
                if not valid_main_routes(current, peer):
                    raise ValueError('BUSINESS_EXACT_MAIN_ROUTE:' + json.dumps({'main4': current['main4'], 'main6': current['main6']}))
                namespace_meta.update(current)
            ready.update(coordinator_pid=os.getpid(), business_namespace=namespace_meta)
            return ready

        ready = start_node()
        emit(ready)
        pending = bytearray()
        while time.monotonic() < deadline:
            actor.drain()
            if actor.failure or actor.process.poll() is not None:
                raise ValueError('ACTOR_EXIT_OR_BOUND:' + str(actor.failure) + ':' + actor.stderr_tail())
            while actor.events:
                emit(actor.events.popleft())
            for session in list(apps):
                session.drain()
                while session.events:
                    emit(session.events.popleft())
                if session.failure:
                    raise ValueError('APP_OUTPUT_BOUND')
                if session.process.poll() is not None:
                    code = session.process.returncode
                    BASE.reap(session.process, 1)
                    apps.remove(session)
                    if code != 0:
                        raise ValueError('APP_EXIT:' + str(code) + ':' + session.stderr_tail())
            selector = selectors.DefaultSelector()
            selector.register(sys.stdin, selectors.EVENT_READ)
            available = selector.select(0.005)
            selector.close()
            if not available:
                continue
            chunk = os.read(sys.stdin.fileno(), 256)
            if not chunk:
                break
            pending.extend(chunk)
            if len(pending) > 512:
                raise ValueError('COMMAND_BOUND')
            while b'\n' in pending:
                raw, _, remaining = pending.partition(b'\n')
                pending = bytearray(remaining)
                if len(raw) > 256:
                    raise ValueError('COMMAND_BOUND')
                command = raw.decode('ascii')
                if command == 'stop':
                    return
                if command == 'restart':
                    old = ready
                    actor.process.kill()
                    actor.process.wait(timeout=5)
                    if actor.process.returncode != -signal.SIGKILL:
                        raise ValueError('RESTART_OLD_ACTOR_NOT_KILLED')
                    BASE.reap(actor.process, 1)
                    if holder:
                        closed = snapshot(namespace)
                        if (closed['business_links'] != ['lo'] or closed['inert_kernel_links'] != baseline['inert_kernel_links']
                                or not valid_main_routes(closed)):
                            raise ValueError('RESTART_OLD_TUN_NOT_CLOSED')
                    ready = start_node()
                    if (ready['id'] != old['id'] or ready['pid'] == old['pid'] or ready['boot'] == old['boot']
                            or ready['sequence'] <= old['sequence']):
                        raise ValueError('DURABLE_RESTART_ID_BOOT_SEQUENCE')
                    emit({**ready, 'event': 'restarted', 'old_pid': old['pid'], 'old_boot': old['boot'],
                          'old_sequence': old['sequence'], 'old_exit': -signal.SIGKILL,
                          'identity_and_journal_directory_unchanged': True})
                    continue
                if command in ('send', 'send_two', 'send_after_loss', 'status', 'recover', 'revoke', 'floor', 'attempt'):
                    actor.send(command)
                    continue
                if boundary_command(command):
                    actor.send(command)
                    continue
                words = command.split()
                if not holder or len(apps) >= 4:
                    raise ValueError('APP_ROLE_OR_LIMIT')
                prefix = ['nsenter', f'--net={namespace}', '--']
                if command == 'app_server' and args.role == 'b':
                    argv = ['python3', str(Path(__file__).resolve()), '--server']
                elif len(words) == 3 and words[0] == 'app_client' and words[1] in ('4', '6') and re.fullmatch('[0-9a-f]{16}', words[2]) and args.role == 'a':
                    argv = ['python3', str(Path(__file__).resolve()), '--client', words[1], '--token', words[2]]
                elif command in ('ping4', 'ping6') and args.role == 'a':
                    family = 4 if command == 'ping4' else 6
                    argv = ['python3', str(Path(__file__).resolve()), '--ping', str(family)]
                else:
                    raise ValueError('COMMAND_NOT_ALLOWED')
                argv += ['--application-inode', str(inode), '--underlay-inode', str(namespace_meta['host_inode'])]
                child = BASE.spawn(prefix + argv, 'business-application')
                remember(directory, 'application', child)
                apps.append(BASE.Session(child, 'application'))
        raise ValueError('BUSINESS_DEADLINE')
    finally:
        for session in apps:
            BASE.reap(session.process, 1)
        cleanup['apps'] = all(session.process.poll() is not None for session in apps)
        if actor:
            try:
                actor.send('stop')
                actor.process.wait(timeout=3)
            except (BASE.Stage, subprocess.TimeoutExpired):
                pass
            BASE.reap(actor.process, 1)
            cleanup['actor'] = actor.process.poll() is not None
        if holder:
            BASE.reap(holder, 1)
        cleanup['holder'] = holder is None or holder.poll() is not None
        if namespace_fd is not None:
            try:
                cleanup['namespace_snapshot'] = snapshot(f'/proc/{os.getpid()}/fd/{namespace_fd}')
                view = cleanup['namespace_snapshot']
                cleanup['namespace'] = (cleanup['holder'] and view['business_links'] == ['lo']
                                        and not view['default4'] and not view['default6']
                                        and valid_main_routes(view)
                                        and view['inert_kernel_links'] == baseline['inert_kernel_links'])
            except (BASE.Stage, OSError, ValueError) as error:
                cleanup['namespace'] = False
                cleanup['namespace_error'] = str(error)[:256]
            finally:
                os.close(namespace_fd)
        else:
            cleanup['namespace'] = True
        emit({'event': 'business_cleanup', **cleanup})
        for sig, previous_handler in previous.items():
            signal.signal(sig, previous_handler)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--role', choices=('a', 'b', 'r1'))
    parser.add_argument('--directory')
    parser.add_argument('--binary')
    parser.add_argument('--bind')
    parser.add_argument('--hub')
    parser.add_argument('--hold', action='store_true')
    parser.add_argument('--server', action='store_true')
    parser.add_argument('--client', type=int)
    parser.add_argument('--token')
    parser.add_argument('--ping', type=int, choices=(4, 6))
    parser.add_argument('--cleanup', action='store_true')
    parser.add_argument('--application-inode', type=int)
    parser.add_argument('--underlay-inode', type=int)
    args = parser.parse_args()
    try:
        if args.hold:
            import select
            select.select([sys.stdin], [], [], HARD_DEADLINE + 60)
        elif args.server:
            require_application_namespace(args)
            app_server()
        elif args.client:
            require_application_namespace(args)
            app_client(args.client, args.token)
        elif args.ping:
            require_application_namespace(args)
            family = args.ping
            target = ADDRESSES['b'][family == 6]
            result = subprocess.run(['ping', '-' + str(family), '-n', '-c', '1', '-W', '2', '-M', 'do', '-s',
                                     '1252' if family == 4 else '1232', target], capture_output=True, timeout=5, check=False)
            if result.returncode:
                raise ValueError('PING_FAILED:' + str(family) + ':' + BASE.sanitize(result.stdout + result.stderr, 256))
            emit({'event': 'app_ping', 'family': family, 'inner_bytes': 1280, 'exit': 0})
        elif args.cleanup:
            processes = cleanup_processes(validate_directory(args.directory))
            ok = all(row['state'] in ('dead', 'owned_terminated') for row in processes)
            emit({'event': 'process_cleanup', 'processes': processes, 'ok': ok})
            if not ok:
                return 2
        elif args.role and args.directory and args.binary and args.bind:
            coordinator(args)
        else:
            emit({'event': 'blocked', 'reason': 'EXPLICIT_BUSINESS_ROLE_REQUIRED'})
            return 2
    except (ValueError, OSError, BASE.Stage, BASE.Interrupted) as error:
        emit({'event': 'business_failed', 'reason': str(error)[:512]})
        return 2
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
