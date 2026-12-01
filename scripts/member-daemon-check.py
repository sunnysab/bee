#!/usr/bin/env python3
"""Validate daemon lifecycle and TCP and dual-stack UDP/ICMP traffic in fresh owned user/network namespaces."""
import argparse
import concurrent.futures
import importlib.util
import json
import os
from pathlib import Path
from toml_config import dumps as config_toml
import signal
import socket
import subprocess
import sys
import tempfile
import time


def require(ok, reason):
    if not ok:
        raise RuntimeError(reason)


# `control` 退出码：0 接受，3 明确拒绝（配 command_error 结果），4 结果未知。
# 4 由 daemon_cli 测试覆盖，这里一律不重试。
CONTROL_REFUSED = 3


def checked(argv, timeout=20):
    result = subprocess.run(argv, capture_output=True, text=True, timeout=timeout,
                            stdin=subprocess.DEVNULL)
    require(result.returncode == 0, f'COMMAND_FAILED:{argv[0]}:{result.stderr[:1024]}')
    return result.stdout


def write(path, value):
    with open(path, 'x', opener=lambda name, flags: os.open(name, flags, 0o600)) as out:
        out.write(config_toml(value))


def inner(binary, outer_netns_fd):
    require(Path('/proc/self/uid_map').read_text().split() != ['0', '0', '4294967295'],
            'OWNED_USER_NAMESPACE_REQUIRED')
    require(outer_netns_fd is not None and os.readlink(f'/proc/self/fd/{outer_netns_fd}').startswith('net:['),
            'OUTER_NETNS_DESCRIPTOR_REQUIRED')
    require(os.stat('/proc/self/ns/net').st_ino != os.fstat(outer_netns_fd).st_ino,
            'OWNED_NETWORK_NAMESPACE_REQUIRED')
    os.close(outer_netns_fd)
    checked(['ip', 'link', 'set', 'lo', 'up'])
    script = Path(__file__).resolve().with_name('netns-tcp-lab.py')
    spec = importlib.util.spec_from_file_location('owned_vip', script)
    base = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(base)
    actors = []
    cases = {}
    with tempfile.TemporaryDirectory(prefix='bee-daemon-') as temporary:
        work = Path(temporary)
        try:
            fixture = work / 'fixture'
            checked([binary, 'tools', 'fixture', str(fixture), '2'])
            public = json.loads((fixture / 'public.json').read_text())
            members = public['members']
            keepers = []
            configs = []
            holders = []
            ports = []
            # Reserve both loopback endpoints until the configs are complete.
            for _ in members:
                holder = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                holder.bind(('127.0.0.1', 0))
                holders.append(holder)
                ports.append(holder.getsockname()[1])
            for index, member in enumerate(members):
                keeper = base.Actor(['unshare', '--net', '--', sys.executable, '-B', str(script), '--hold'],
                                    work, f'keeper-{index}')
                actors.append(keeper)
                info = keeper.wait()
                keepers.append(info)
                state = work / f'state-{index}'
                state.mkdir(mode=0o700)
                configs.append({
                    'identity_file': member['identity_file'], 'ticket_file': member['ticket_file'],
                    'roots': public['roots'], 'state_dir': str(state), 'scope': 'loopback',
                    'bind': [f'127.0.0.1:{ports[index]}'], 'initialize': True,
                    'business_pid': info['pid'], 'business_inode': info['inode'],
                    'bootstraps': [{'ticket_file': members[1-index]['ticket_file'],
                                    'endpoints': [f'127.0.0.1:{ports[1-index]}']}],
                    'control_socket': str(work / f'control-{index}.sock'),
                })
            for holder in holders:
                holder.close()

            serial = 0
            def start(index, config=None, ready=True, mode='daemon'):
                nonlocal serial
                serial += 1
                config = configs[index] if config is None else config
                path = work / f'config-{serial}.toml'
                write(path, config)
                actor = base.Actor(['sh', '-c', 'exec "$@" </dev/null', 'bee-daemon-check',
                                    binary, 'member', 'run', '--mode', mode, str(path)],
                                   work, f'member-{serial}')
                actors.append(actor)
                # The daemon must work with the same closed stdin as a service manager.
                actor.process.stdin.close()
                event = actor.wait('ready') if ready else None
                if ready and mode == 'daemon':
                    require(actor.process.poll() is None, 'DAEMON_EXITED_WITH_STDIN_EOF')
                    require(os.readlink(f'/proc/{actor.process.pid}/fd/0') == '/dev/null',
                            'DAEMON_STDIN_NOT_DEVNULL')
                return actor, event

            def start_without_stdout(index):
                # stdout 直接接到管道，读端随后关闭：daemon 每次都自己拿到 EPIPE，
                # 不依赖任何日志消费者。沿用同一个隔离环境与 fixture，不新建网络。
                # 用同 PID 的 Python 做 dup2+execv，而不是 `sh -c 1>&FD`：
                # 部分 /bin/sh 不认高编号 FD。stdin 同时指向 /dev/null，
                # 与其它用例一样验证关闭 stdin 不影响运行。
                nonlocal serial
                serial += 1
                path = work / f'config-{serial}.toml'
                write(path, configs[index])
                read, write_end = os.pipe()
                driver = ('import os,sys; null=os.open(os.devnull,os.O_RDONLY); os.dup2(null,0); '
                          'os.close(null); os.dup2(int(sys.argv[1]),1); os.close(int(sys.argv[1])); '
                          'os.execv(sys.argv[2],sys.argv[2:])')
                try:
                    actor = base.Actor([sys.executable, '-B', '-c', driver, str(write_end),
                                        binary, 'member', 'run', str(path)],
                                       work, f'member-{serial}', pass_fds=(write_end,))
                    actors.append(actor)
                    actor.process.stdin.close()
                finally:
                    os.close(write_end)
                    os.close(read)
                return actor

            def control(index, command, event=None):
                result = subprocess.run([binary, 'tools', 'control', configs[index]['control_socket'],
                                         json.dumps(command)], capture_output=True, text=True,
                                        timeout=20, stdin=subprocess.DEVNULL)
                # 退出码必须跟着交付的 JSON：拒绝为 3，其余为 0。
                require(result.returncode in (0, CONTROL_REFUSED),
                        f'CONTROL_EXIT_CODE:{result.returncode}:{result.stderr[:1024]}')
                value = json.loads(result.stdout)
                refused = value.get('event') == 'command_error'
                require(result.returncode == (CONTROL_REFUSED if refused else 0),
                        f'CONTROL_EXIT_CODE_MISMATCH:{result.returncode}:{value}')
                if event:
                    require(value.get('event') == event, f'UNEXPECTED_RESPONSE:{value}')
                return value

            def clean_exit(actor, index, how):
                if how == 'stop':
                    control(index, {'op': 'stop'}, 'stopped')
                elif how is not None:
                    actor.process.send_signal(how)
                require(actor.process.wait(timeout=10) == 0, 'NONZERO_GRACEFUL_EXIT')
                require(not Path(configs[index]['control_socket']).exists(), 'SOCKET_NOT_REMOVED')
                links = json.loads(checked(base.ns_command(keepers[index], 'ip', '-j', 'link', 'show')))
                require(all(link['ifname'] != 'bee0' for link in links), 'TUN_NOT_RELEASED')

            # 在首次启动前验证配置拒绝既不落盘，也不启动可选网络后端。
            state = Path(configs[0]['state_dir'])
            control_socket = Path(configs[0]['control_socket'])
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as stun:
                stun.bind(('127.0.0.1', 0))
                stun.setblocking(False)
                for invalid, field in [
                    (dict(configs[0], bootstraps={}), '$.bootstraps'),
                    (dict(configs[0], guest_bind='invalid', connectivity={
                        'stun': [{'socket': 0, 'server': '%s:%s' % stun.getsockname()}]}),
                     '$.guest_bind'),
                ]:
                    failed, _ = start(0, invalid, ready=False)
                    require(failed.process.wait(timeout=10) != 0, 'MALFORMED_CONFIG_ACCEPTED')
                    error = (work / f'{failed.name}.stderr.log').read_text()
                    require(field in error, 'MALFORMED_CONFIG_FIELD_NOT_REPORTED')
                    require(not any(state.iterdir()), 'MALFORMED_CONFIG_WROTE_STATE')
                    require(not control_socket.exists(), 'MALFORMED_CONFIG_SOCKET_LEAK')
                # 非零但不匹配的 inode 必须走到运行期失败，且还未启动 STUN。
                invalid = dict(configs[0], business_inode=keepers[0]['inode'] + 1,
                               connectivity={
                                   'stun': [{'socket': 0, 'server': '%s:%s' % stun.getsockname()}]})
                failed, _ = start(0, invalid, ready=False)
                require(failed.process.wait(timeout=10) != 0, 'BAD_NAMESPACE_ACCEPTED')
                error = (work / f'{failed.name}.stderr.log').read_text()
                require('TUN_NAMESPACE_INODE_MISMATCH' in error, 'LATE_NAMESPACE_CHECK_NOT_REACHED')
                try:
                    stun.recv(128)
                except BlockingIOError:
                    pass
                else:
                    require(False, 'FAILED_START_CONNECTIVITY_IO')
            cases['malformed_config_has_no_state'] = True
            cases['failed_start_does_not_activate_connectivity'] = True

            # 保留持久状态并实际重启，同时核对失败退出没有留下控制 socket 或 TUN。
            require(not control_socket.exists(), 'FAILED_START_SOCKET_LEAK')
            require((state / 'member.sequence').is_file()
                    and (state / 'member.sequence.auth').is_file()
                    and (state / 'service/service.state').is_file(), 'LATE_FAILURE_STATE_NOT_PRESERVED')
            links = json.loads(checked(base.ns_command(keepers[0], 'ip', '-j', 'link', 'show')))
            require(all(link['ifname'] != 'bee0' for link in links), 'FAILED_START_TUN_LEAK')
            configs[0]['initialize'] = False
            a, ready_a = start(0)
            b, ready_b = start(1)
            configs[1]['initialize'] = False
            cases['failed_start_cleanup_and_closed_stdin'] = True

            with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
                operations = ['status', 'statistics', 'guest_status', 'status', 'statistics', 'config_status']
                replies = list(pool.map(lambda op: control(0, {'op': op}), operations))
            expected = ['status', 'statistics', 'guest_host_status', 'status', 'statistics', 'command_error']
            require([r['event'] for r in replies] == expected, 'REPLIES_CROSSED')
            require(replies[-1]['reason'] == 'MANAGEMENT_NOT_ENABLED', 'MANAGEMENT_AUTHORIZATION_CHANGED')
            cases['concurrent_cli_reply_ownership'] = True

            def reachable():
                row = control(0, {'op': 'status'}, 'status')
                return any(item['active_paths'] for item in row['diagnostics']['reachable'])
            base.wait_until(reachable, 'authenticated daemon path', timeout=20)
            for index, ready in enumerate([ready_a, ready_b]):
                for argv in [
                    ['ip', 'link', 'set', 'lo', 'up'],
                    ['ip', 'address', 'add', ready['node_ipv4'] + '/32', 'dev', 'bee0'],
                    ['ip', '-6', 'address', 'add', members[index]['ipv6'] + '/128',
                     'dev', 'bee0', 'nodad'],
                    ['ip', 'link', 'set', 'bee0', 'up'],
                    ['ip', 'route', 'add', members[1-index]['ipv4'] + '/32', 'dev', 'bee0',
                     'advmss', '1096'],
                    ['ip', '-6', 'route', 'add', members[1-index]['ipv6'] + '/128',
                     'dev', 'bee0', 'advmss', '1096'],
                ]:
                    checked(base.ns_command(keepers[index], *argv))
            backend = base.Actor(base.ns_command(keepers[1], sys.executable, '-B', str(script),
                                                 '--backend', members[1]['ipv4'], '8080', 'daemon'),
                                 work, 'backend')
            actors.append(backend)
            backend.wait('backend_ready')
            traffic = json.loads(checked(base.ns_command(keepers[0], sys.executable, '-B', str(script),
                                                         '--client', members[1]['ipv4'], '8080', '1', '65536')))
            require(traffic[0]['bytes'] == 65536, 'TCP_PAYLOAD_NOT_DELIVERED')
            cases['authenticated_tcp_payload'] = traffic

            # Real kernel UDP sockets and ping exercise the production member bridge.
            udp_server = """
import json, socket, sys
family = socket.AF_INET6 if ':' in sys.argv[1] else socket.AF_INET
with socket.socket(family, socket.SOCK_DGRAM) as server:
    server.settimeout(10)
    server.bind((sys.argv[1], 0))
    print(json.dumps({'event': 'udp_ready', 'port': server.getsockname()[1]}), flush=True)
    data, peer = server.recvfrom(2048)
    server.sendto(data, peer)
    print(json.dumps({'event': 'udp_echoed', 'bytes': len(data)}), flush=True)
"""
            udp_client = """
import json, socket, sys
family = socket.AF_INET6 if ':' in sys.argv[1] else socket.AF_INET
payload = bytes(range(256)) * 4
with socket.socket(family, socket.SOCK_DGRAM) as client:
    client.settimeout(5)
    client.connect((sys.argv[1], int(sys.argv[2])))
    assert client.send(payload) == len(payload)
    received = client.recv(2048)
    assert received == payload, 'UDP_PAYLOAD_MISMATCH'
    print(json.dumps({'bytes': len(received), 'exact': True}))
"""
            for family in ['ipv4', 'ipv6']:
                destination = members[1][family]
                echo = base.Actor(base.ns_command(keepers[1], sys.executable, '-B', '-c',
                                                   udp_server, destination), work, 'udp-' + family)
                actors.append(echo)
                port = echo.wait('udp_ready')['port']
                result = json.loads(checked(base.ns_command(keepers[0], sys.executable, '-B',
                                                           '-c', udp_client, destination, str(port))))
                require(result == {'bytes': 1024, 'exact': True}, 'UDP_ECHO_INCOMPLETE')
                require(echo.wait('udp_echoed')['bytes'] == 1024, 'UDP_SERVER_INCOMPLETE')
                require(echo.process.wait(timeout=5) == 0, 'UDP_SERVER_FAILED')
                cases['authenticated_udp_' + family] = result
                checked(base.ns_command(keepers[0], 'ping', '-6' if family == 'ipv6' else '-4',
                                        '-n', '-c', '2', '-W', '3', destination))
                cases['authenticated_ping_' + family] = True

            service = public['service']
            body = base.definition_body(service, members)
            definition = control(0, {'op': 'definition', 'body': body.hex(),
                                     'expires': int(time.time()) + 150}, 'definition')
            require(body in (work / 'state-0/service/service.state').read_bytes(),
                    'SUCCESS_BEFORE_DURABLE_DEFINITION')
            base.wait_until(lambda: body in (work / 'state-1/service/service.state').read_bytes(),
                            'durable definition gossip')
            instance = base.instance_body(service, members[1], 1, definition['id'])
            control(1, {'op': 'instance', 'body': instance.hex()}, 'instance')
            require(instance in (work / 'state-1/service/service.state').read_bytes(),
                    'SUCCESS_BEFORE_DURABLE_INSTANCE')
            cases['durable_commands'] = True

            base.wait_until(lambda: len(control(0, {'op': 'candidates', 'service': service['id']},
                                                 'candidates')['items']) == 1,
                            'signed daemon backend')
            checked(base.ns_command(keepers[0], 'ip', 'address', 'add', service['vip4'] + '/32',
                                    'dev', 'lo'))
            control(0, {'op': 'proxy', 'service': service['id'], 'ipv6': False}, 'proxy')
            hold_flow = (
                'import json,socket,sys; '
                's=socket.create_connection((sys.argv[1],int(sys.argv[2])),5);s.settimeout(10); '
                'label=s.recv(16); '
                'print(json.dumps({"event":"flow_open","label_bytes":len(label)}),flush=True); '
                'end=s.recv(1); '
                'print(json.dumps({"event":"flow_closed","eof":end==b""}),flush=True)')
            flowing = base.Actor(base.ns_command(keepers[0], sys.executable, '-B', '-c', hold_flow,
                                                  service['vip4'], str(service['port'])), work, 'flow')
            actors.append(flowing)
            require(flowing.wait('flow_open')['label_bytes'] == 16, 'PROXY_FLOW_NOT_ESTABLISHED')
            require(control(0, {'op': 'proxy_status', 'service': service['id']},
                            'proxy_status')['active'] == 1, 'PROXY_FLOW_NOT_ACTIVE')
            clean_exit(a, 0, 'stop')
            require(flowing.wait('flow_closed')['eof'], 'STOP_DID_NOT_CLOSE_PROXY_FLOW')
            require(flowing.process.wait(timeout=5) == 0, 'PROXY_CLIENT_NOT_RELEASED')
            cases['active_proxy_shutdown'] = True
            for how in [signal.SIGINT, signal.SIGTERM]:
                a, _ = start(0)
                clean_exit(a, 0, how)
            cases['stop_sigint_sigterm_cleanup_and_restart'] = True

            # 日志消费者坏掉不能让常驻进程退出：stdout 唯一写端直接指向已关读端的管道，
            # 每次写日志都得到 EPIPE。控制 socket 仍是唯一的状态与停止通道。
            a = start_without_stdout(0)

            def answered_without_stdout():
                # 进程先退出就立即失败，不把“还没就绪”和“因日志断开退出”混为一谈。
                require(a.process.poll() is None, 'DAEMON_EXITED_ON_CLOSED_STDOUT')
                try:
                    return control(0, {'op': 'status'}, 'status')
                except (RuntimeError, ValueError):
                    # 仅本用例：命令未完成时重新询问，不推测它已接纳或已提交。
                    return None

            # 应答本身就是就绪证据：ready 行同样拿不到读者，不能当可靠信号。
            first = base.wait_until(answered_without_stdout, 'status with a closed stdout',
                                    timeout=20)
            require(first['members'] == 2, 'CLOSED_STDOUT_MEMBERS_MISMATCH')
            # 再跑一段维护轮询：日志写失败不能累积成退出，也不能停止应答。
            time.sleep(1)
            require(a.process.poll() is None, 'DAEMON_EXITED_ON_CLOSED_STDOUT')
            again = control(0, {'op': 'status'}, 'status')
            require(again['members'] == first['members'], 'CLOSED_STDOUT_STATE_CHANGED')
            clean_exit(a, 0, 'stop')
            cases['closed_stdout_logs_do_not_stop_daemon'] = True

            # A real unclean exit must leave the control socket, never be called graceful.
            a, _ = start(0)
            a.process.kill()
            require(a.process.wait(timeout=5) == -signal.SIGKILL, 'SIGKILL_NEGATIVE_FAILED')
            leftover = Path(configs[0]['control_socket'])
            require(leftover.is_socket(), 'SIGKILL_CLAIMED_GRACEFUL_CLEANUP')
            collision, _ = start(0, ready=False)
            require(collision.process.wait(timeout=5) != 0, 'STALE_SOCKET_SILENTLY_REMOVED')
            require(leftover.is_socket(), 'STALE_SOCKET_DELETED')
            leftover.unlink()  # Only this coordinator's explicitly confirmed dead child.
            cases['sigkill_and_stale_socket_negative'] = True
            a, _ = start(0)
            clean_exit(a, 0, 'stop')
            # Queue a real persistent service command and stop without awaiting the first
            # reply. The result remains attached to its own connection across the commit.
            mutation = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            stopping = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            try:
                mutation.settimeout(5)
                stopping.settimeout(5)
                mutation.connect(configs[1]['control_socket'])
                next_instance = base.instance_body(service, members[1], 2, definition['id'])
                mutation.sendall((json.dumps({'op': 'instance', 'body': next_instance.hex()}) + '\n').encode())
                stopping.connect(configs[1]['control_socket'])
                stopping.sendall(b'{"op":"stop"}\n')
                try:
                    with mutation.makefile('rb') as response:
                        line = response.readline(256 * 1024 + 1)
                except (TimeoutError, ConnectionResetError, ConnectionAbortedError):
                    line = b''
                require(len(line) <= 256 * 1024, 'CONCURRENT_RESPONSE_TOO_LARGE')
                changed = json.loads(line) if line.endswith(b'\n') else {'event': 'result_unknown'}
                with stopping.makefile('rb') as response:
                    stopped = json.loads(response.readline(256 * 1024 + 1))
                require(stopped['event'] == 'stopped', 'CONCURRENT_STOP_NOT_COMPLETE')
                persisted = next_instance in (work / 'state-1/service/service.state').read_bytes()
                if changed['event'] == 'instance':
                    require(persisted, 'CONCURRENT_SUCCESS_NOT_DURABLE')
                elif changed['event'] != 'result_unknown':
                    require(changed == {'event': 'command_error', 'reason': 'CONTROL_STOPPING'},
                            'CONCURRENT_RESULT_MISDELIVERED')
                # 缺失交付不能推断 owner 已接纳或命令已提交。
                cases['persistent_request_with_concurrent_stop'] = {
                    'delivery': changed['event'], 'persisted': persisted}

            finally:
                mutation.close()
                stopping.close()
            clean_exit(b, 1, None)

            legacy = dict(configs[0], duration_seconds=1)
            del legacy['control_socket']
            old, _ = start(0, legacy, mode='once')
            require(old.process.wait(timeout=10) == 0, 'LEGACY_EOF_CHANGED')
            cases['legacy_member_eof'] = True
            managed_fixture = work / 'managed-fixture'
            checked([binary, 'tools', 'fixture', str(managed_fixture), '2'])
            managed_public = json.loads((managed_fixture / 'public.json').read_text())
            managed_member = managed_public['members'][0]
            governance_file = work / 'governance.identity'
            governance = json.loads(checked([binary, 'identity', 'create', str(governance_file)]))
            managed_state = work / 'managed-state'
            managed_state.mkdir(mode=0o700)
            managed_config = dict(configs[0], initialize=True,
                                  identity_file=managed_member['identity_file'],
                                  ticket_file=managed_member['ticket_file'],
                                  roots=managed_public['roots'], state_dir=str(managed_state),
                                  bootstraps=[], management={
                                      'state_file': str(managed_state / 'management.state'),
                                      'root': governance['public'], 'epoch': 1,
                                      'realm': '01' * 16, 'signer_file': str(governance_file)})
            a, _ = start(0, managed_config)
            control(0, {'op': 'config_status'}, 'config_status')
            clean_exit(a, 0, 'stop')
            cases['managed_config_status_and_shutdown'] = True
            print(json.dumps({'status': 'PASS_OWNED_DAEMON', 'cases': cases}), flush=True)
        except Exception:
            for logfile in work.glob("member-*.stderr.log"):
                detail = logfile.read_text()[:2048]
                if detail:
                    print(logfile.name + ": " + detail, file=sys.stderr)
            raise
        finally:
            failures = []
            for actor in reversed(actors):
                try:
                    actor.stop()
                except Exception as error:
                    failures.append(f'{actor.name}:{type(error).__name__}:{error}')
            require(not failures, 'CLEANUP_FAILED:' + ';'.join(failures))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--binary', type=Path, required=True)
    parser.add_argument('--run', action='store_true', help='Run only in newly created owned namespaces')
    parser.add_argument('--inner', action='store_true', help=argparse.SUPPRESS)
    parser.add_argument('--outer-netns-fd', type=int, help=argparse.SUPPRESS)
    args = parser.parse_args()
    binary = str(args.binary.resolve(strict=True))
    if args.inner:
        inner(binary, args.outer_netns_fd)
    elif args.run:
        with open('/proc/self/ns/net', 'rb') as outer_netns:
            result = subprocess.run(['unshare', '--user', '--map-root-user', '--net', '--',
                                     sys.executable, '-B', str(Path(__file__).resolve()),
                                     '--binary', binary, '--inner', '--outer-netns-fd', str(outer_netns.fileno())],
                                    pass_fds=(outer_netns.fileno(),), timeout=150)
        return result.returncode
    else:
        parser.error('Explicit --run is required; no experiment was executed')
    return 0


if __name__ == '__main__':
    sys.exit(main())
