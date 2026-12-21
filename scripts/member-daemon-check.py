#!/usr/bin/env python3
"""在独立 user/network namespace 中检查成员控制、停止和重启。

需要分别构建 bee-cli 和 bee-lab，并通过 --binary 和 --lab-binary 指定。
"""
import argparse
import concurrent.futures
import fcntl
import importlib.util
import json
import os
from pathlib import Path
import signal
import socket
import subprocess
import sys
import tempfile
import time

from control_protocol import decode, request
from toml_config import dumps as config_toml


def require(condition, reason):
    if not condition:
        raise RuntimeError(reason)


def checked(argv, timeout=20):
    result = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True,
                            text=True, timeout=timeout)
    require(result.returncode == 0, f'COMMAND_FAILED:{argv}:{result.stderr[:2048]}')
    return result.stdout


def inner(binary, lab_binary, outer_netns_fd):
    require(Path('/proc/self/uid_map').read_text().split() != ['0', '0', '4294967295'],
            'OWNED_USER_NAMESPACE_REQUIRED')
    require(outer_netns_fd is not None and
            os.readlink(f'/proc/self/fd/{outer_netns_fd}').startswith('net:[') and
            os.stat('/proc/self/ns/net').st_ino != os.fstat(outer_netns_fd).st_ino,
            'OWNED_NETWORK_NAMESPACE_REQUIRED')
    os.close(outer_netns_fd)
    checked(['ip', 'link', 'set', 'lo', 'up'])
    cases = {}
    with tempfile.TemporaryDirectory(prefix='bee-ctl-') as temporary:
        work = Path(temporary)
        fixture = work / 'fixture'
        checked([lab_binary, 'fixture', str(fixture), '2'])
        public = json.loads((fixture / 'public.json').read_text())
        member = public['members'][0]
        state = work / 'state'
        state.mkdir(mode=0o700)
        control_socket = work / 'member.sock'
        config = {
            'identity_file': member['identity_file'], 'ticket_file': member['ticket_file'],
            'roots': public['roots'], 'state_dir': str(state), 'bind': ['127.0.0.1:0'],
            'initialize': True, 'management': member['management'], 'bootstraps': [],
            'control_socket': str(control_socket),
        }
        config_path = work / 'member.toml'
        config_path.write_text(config_toml(config))
        config_path.chmod(0o600)
        processes = []
        logs = []

        def start(closed_stdout=False):
            log = open(work / f'member-{len(processes)}.log', 'w+')
            logs.append(log)
            if closed_stdout:
                read_end, write_end = os.pipe()
                os.close(read_end)
                output = write_end
            else:
                output = log
            try:
                process = subprocess.Popen([binary, 'member', 'run', '--json', '--mode', 'userspace',
                                            str(config_path)], stdin=subprocess.DEVNULL,
                                           stdout=output, stderr=log)
            finally:
                if closed_stdout:
                    os.close(write_end)
            processes.append(process)
            deadline = time.monotonic() + 20
            while time.monotonic() < deadline:
                if process.poll() is not None:
                    log.flush()
                    raise RuntimeError(f'MEMBER_EXITED:{process.returncode}:{log.name}:'
                                       f'{Path(log.name).read_text()[:2048]}')
                if control_socket.is_socket():
                    try:
                        control('local.status', 'status')
                        return process
                    except (RuntimeError, ValueError):
                        pass
                time.sleep(0.05)
            raise RuntimeError('MEMBER_START_TIMEOUT')

        def control(method, event, params=None):
            value = decode(
                json.loads(
                    checked([binary, 'tools', 'control', '--json', str(control_socket),
                             json.dumps(request(method, params))])
                ),
                method,
            )
            require(value.get('event') == event, f'UNEXPECTED_RESPONSE:{value}')
            return value

        def lock_available():
            with open(state / 'service/service.state', 'r+b') as locked:
                try:
                    fcntl.flock(locked, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError:
                    return False
                fcntl.flock(locked, fcntl.LOCK_UN)
                return True

        def stopped(process):
            require(process.wait(timeout=15) == 0, 'NONZERO_GRACEFUL_EXIT')
            require(not control_socket.exists(), 'SOCKET_NOT_REMOVED')
            require(lock_available(), 'SERVICE_STATE_LOCK_NOT_RELEASED')

        try:
            invalid_path = work / 'invalid.toml'
            invalid_path.write_text(config_toml(dict(config, bootstraps={})))
            invalid_path.chmod(0o600)
            invalid = subprocess.run([binary, 'member', 'run', '--json', '--mode', 'userspace',
                                      str(invalid_path)], stdin=subprocess.DEVNULL,
                                     capture_output=True, text=True, timeout=15)
            require(invalid.returncode != 0 and '$.bootstraps' in invalid.stderr,
                    'MALFORMED_CONFIG_ACCEPTED_OR_FIELD_MISSING')
            require(not any(state.iterdir()) and not control_socket.exists(),
                    'MALFORMED_CONFIG_LEFT_STATE')
            cases['malformed_config_has_no_state'] = True
            process = start()
            require(not lock_available(), 'SERVICE_STATE_LOCK_NOT_HELD')
            status = json.loads(checked([binary, 'member', 'status', '--socket',
                                         str(control_socket), '--json']))
            require(isinstance(status, dict), 'BAD_STATUS_RESPONSE')
            operations = [('local.status', 'status'), ('local.statistics', 'statistics'),
                          ('local.guest_status', 'guest_host_status'),
                          ('local.config_status', 'config_status'),
                          ('local.status', 'status'), ('local.statistics', 'statistics')]
            with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
                replies = list(pool.map(lambda item: control(*item), operations))
            require([reply['event'] for reply in replies] == [item[1] for item in operations],
                    'REPLIES_CROSSED')
            cases['status_and_concurrent_controls'] = True
            duplicate = subprocess.run([binary, 'member', 'run', '--json', '--mode', 'userspace',
                                        str(config_path)], stdin=subprocess.DEVNULL,
                                       capture_output=True, text=True, timeout=15)
            require(duplicate.returncode != 0 and control_socket.is_socket(),
                    'DUPLICATE_START_NOT_REJECTED')
            control('local.status', 'status')
            cases['concurrent_start_rejected_without_disturbing_owner'] = True
            response = json.loads(checked([binary, 'member', 'stop', '--json', '--socket',
                                           str(control_socket)]))
            require(response.get('event') == 'stopped', f'BAD_STOP_RESPONSE:{response}')
            stopped(process)
            cases['socket_stop_and_cleanup'] = True
            for sig in (signal.SIGINT, signal.SIGTERM):
                process = start()
                process.send_signal(sig)
                stopped(process)
                cases[sig.name.lower() + '_and_restart'] = True
            process = start(closed_stdout=True)
            time.sleep(1)
            require(process.poll() is None, 'MEMBER_EXITED_ON_CLOSED_STDOUT')
            control('local.status', 'status')
            control('local.stop', 'stopped')
            stopped(process)
            cases['closed_stdout_control_and_stop'] = True
            process = start()
            lab_path = Path(__file__).resolve().with_name('netns-tcp-lab.py')
            spec = importlib.util.spec_from_file_location('owned_vip', lab_path)
            lab = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(lab)
            service = public['service']
            body = lab.definition_body(service, list(reversed(public['members'])))
            definition = decode(
                json.loads(
                    checked([binary, 'tools', 'control', '--json', str(control_socket),
                             json.dumps(request('local.definition',
                                                {'body': body.hex(),
                                                 'expires': int(time.time()) + 150}))])
                ),
                'local.definition',
            )
            require(definition.get('event') == 'definition', f'BAD_DEFINITION:{definition}')
            service_state = state / 'service/service.state'
            require(body in service_state.read_bytes(), 'DEFINITION_NOT_DURABLE')
            instance = lab.instance_body(service, member, 1, definition['id'])
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as mutation, \
                    socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as stopping:
                mutation.settimeout(5)
                stopping.settimeout(5)
                mutation.connect(str(control_socket))
                mutation.sendall(
                    (json.dumps(request('local.instance', {'body': instance.hex()})) + '\n').encode()
                )
                stopping.connect(str(control_socket))
                stopping.sendall(
                    (json.dumps(request('local.stop')) + '\n').encode()
                )
                try:
                    with mutation.makefile('rb') as response:
                        line = response.readline(256 * 1024 + 1)
                except (TimeoutError, ConnectionResetError, ConnectionAbortedError):
                    line = b''
                require(len(line) <= 256 * 1024, 'CONCURRENT_RESPONSE_TOO_LARGE')
                changed = (
                    decode(json.loads(line), 'local.instance')
                    if line.endswith(b'\n')
                    else {'event': 'result_unknown'}
                )
                with stopping.makefile('rb') as response:
                    stop_result = decode(
                        json.loads(response.readline(256 * 1024 + 1)), 'local.stop'
                    )
                require(stop_result.get('event') == 'stopped', 'CONCURRENT_STOP_NOT_COMPLETE')
                persisted = instance in service_state.read_bytes()
                if changed.get('event') == 'instance':
                    require(persisted, 'CONCURRENT_SUCCESS_NOT_DURABLE')
                elif changed.get('event') != 'result_unknown':
                    require(changed == {'event': 'command_error', 'reason': 'CONTROL_STOPPING'},
                            f'CONCURRENT_RESULT_MISDELIVERED:{changed}')
            stopped(process)
            cases['persistent_request_with_concurrent_stop'] = {
                'delivery': changed['event'], 'persisted': persisted}
            process = start()
            process.kill()
            require(process.wait(timeout=5) == -signal.SIGKILL, 'SIGKILL_NEGATIVE_FAILED')
            require(control_socket.is_socket(), 'SIGKILL_SOCKET_MISSING')
            duplicate = subprocess.run([binary, 'member', 'run', '--json', '--mode', 'userspace',
                                        str(config_path)], stdin=subprocess.DEVNULL,
                                       capture_output=True, text=True, timeout=15)
            require(duplicate.returncode != 0 and control_socket.is_socket(),
                    'STALE_SOCKET_SILENTLY_REMOVED')
            control_socket.unlink()
            process = start()
            control('local.stop', 'stopped')
            stopped(process)
            cases['sigkill_stale_socket_and_restart'] = True
            print(json.dumps({'status': 'PASS_OWNED_MEMBER_CONTROL', 'cases': cases}), flush=True)
        finally:
            for process in reversed(processes):
                if process.poll() is None:
                    process.terminate()
                    try:
                        process.wait(timeout=15)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait(timeout=5)
            for log in logs:
                log.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--binary', type=Path, required=True)
    parser.add_argument('--lab-binary', type=Path, required=True, help='bee-lab 可执行文件')
    parser.add_argument('--run', action='store_true', help='在新建隔离 namespace 中运行')
    parser.add_argument('--inner', action='store_true', help=argparse.SUPPRESS)
    parser.add_argument('--outer-netns-fd', type=int, help=argparse.SUPPRESS)
    args = parser.parse_args()
    binary = str(args.binary.resolve(strict=True))
    lab_binary = str(args.lab_binary.resolve(strict=True))
    if args.inner:
        inner(binary, lab_binary, args.outer_netns_fd)
        return 0
    if not args.run:
        parser.error('必须显式指定 --run')
    with open('/proc/self/ns/net', 'rb') as outer_netns:
        result = subprocess.run(['unshare', '--user', '--map-root-user', '--net', '--',
                                 sys.executable, '-B', str(Path(__file__).resolve()),
                                 '--binary', binary, '--lab-binary', lab_binary, '--inner', '--outer-netns-fd',
                                 str(outer_netns.fileno())],
                                pass_fds=(outer_netns.fileno(),), timeout=150)
    return result.returncode


if __name__ == '__main__':
    sys.exit(main())
