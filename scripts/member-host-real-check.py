#!/usr/bin/env python3
"""Owner-authorized beehost0 check in the original host network namespace.

Only --run performs work. A private mount/PID namespace bounds descendants without
unsharing the host network. The legacy peer owns a separate user/business namespace;
only the host-mode member creates host addresses/routes. No Native, firewall, default
route, DNS or router change is performed. Existing helpers retain their own checks.
"""
import argparse
import base64
import fcntl
import importlib.util
import json
import os
from pathlib import Path
import signal
import socket
import stat
import subprocess
import sys
import time
import tomllib

HERE = Path(__file__).resolve()
_spec = importlib.util.spec_from_file_location('host_check', HERE.with_name('member-host-check.py'))
h = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(h)
base = h.vip_module()
NAME = 'beehost0'
PORTS = (47817, 47818)
DEADLINE = 150
DYNAMIC = {'valid_life_time', 'preferred_life_time', 'expires', 'cache', 'stats',
           'stats64', 'packets', 'bytes', 'lastuse', 'used'}


def normalized(value):
    if isinstance(value, dict):
        return {key: normalized(item) for key, item in value.items() if key not in DYNAMIC}
    if isinstance(value, list):
        return sorted((normalized(item) for item in value), key=lambda item: json.dumps(item, sort_keys=True))
    return value


def snapshot():
    result = {}
    for key, args in [('links', ['link', 'show']), ('addresses', ['address', 'show']),
                      ('routes4', ['-4', 'route', 'show', 'table', 'all']),
                      ('routes6', ['-6', 'route', 'show', 'table', 'all']),
                      ('rules4', ['-4', 'rule', 'show']), ('rules6', ['-6', 'rule', 'show'])]:
        result[key] = h.checked_json([h.program('ip'), '-j', *args], timeout=5)
    result['firewall'] = h.checked_json([h.program('nft'), '-j', 'list', 'ruleset'], timeout=5)
    return result


def emit(row):
    print(json.dumps(row), flush=True)


def complete_host_view(view, own, other):
    # A real host already has default routes; only the new TUN may not own one.
    return bool(view) and (view['mtu'] == 1280
        and set(own).issubset(view['local'])
        and other[0] in view['device_routes_ipv4']
        and other[1] in view['device_routes_ipv6']
        and 'default' not in view['device_routes_ipv4'] + view['device_routes_ipv6'])


def peer(config_path, anchor):
    """Legacy member protocol stays on host loopback; its TUN never enters the host."""
    mapping = Path('/proc/self/uid_map').read_text().split()
    h.require(mapping == ['0', str(h.UID), '1'] and os.geteuid() == 0, 'PEER_USER_NAMESPACE')
    h.require(fcntl.ioctl(anchor, 0xB703) == 0x40000000, 'PEER_NETNS_FD')
    h.require(os.fstat(anchor).st_ino == os.stat('/proc/self/ns/net').st_ino, 'PEER_HOST_NETNS')
    os.close(anchor)
    config = tomllib.loads(config_path.read_text(encoding='utf-8'))
    h.require(set(config) == {'binary', 'member', 'own', 'other'}, 'PEER_CONFIG_KEYS')
    directory = config_path.parent
    actors = []
    keeper = member = None
    try:
        keeper = h.spawn(actors, base, [h.program('unshare'), '--net', '--', sys.executable,
                                       '-B', str(HERE.with_name('member-host-check.py')), '--hold'],
                         directory, 'keeper')
        info = keeper.wait()
        h.require(info['inode'] != os.stat('/proc/self/ns/net').st_ino, 'PEER_OWNED_NETNS')
        value = dict(config['member'], business_pid=info['pid'], business_inode=info['inode'],
                     duration_seconds=140)
        path = directory / 'member.toml'
        h.write_toml(path, value, 0o600, 0, 0)
        member = h.spawn(actors, base, [config['binary'], 'member', 'run', '--mode', 'once', str(path)], directory, 'member')
        ready = member.wait('ready')
        h.require((ready['node_ipv4'], ready['node_ipv6']) == tuple(config['own']), 'PEER_NODE_IP')
        ip = h.program('ip')
        for args in [('link', 'set', 'lo', 'up'),
                     ('address', 'add', config['own'][0] + '/32', 'dev', 'bee0'),
                     ('-6', 'address', 'add', config['own'][1] + '/128', 'dev', 'bee0', 'nodad'),
                     ('link', 'set', 'bee0', 'up'),
                     ('route', 'add', config['other'][0] + '/32', 'dev', 'bee0', 'advmss', '1096'),
                     ('-6', 'route', 'add', config['other'][1] + '/128', 'dev', 'bee0', 'advmss', '1096')]:
            h.checked(h.ns(info['pid'], ip, *args), timeout=5)
        emit({'event': 'peer_ready', 'pid': os.getpid(), 'business': info,
              'protocol_pid': member.process.pid, 'ready': ready})
        for line in sys.stdin:
            h.require(len(line) <= 1024, 'PEER_COMMAND_SIZE')
            command = json.loads(line)
            h.require(set(command) <= {'op', 'family'}, 'PEER_COMMAND_KEYS')
            op = command.get('op')
            if op == 'stop':
                member.command({'op': 'stop'}, 'stopped')
                h.require(member.process.wait(timeout=15) == 0, 'PEER_STOP_EXIT')
                emit({'event': 'peer_stopped'})
                break
            family = command.get('family')
            h.require(family in ('ipv4', 'ipv6'), 'PEER_FAMILY')
            address = config['own'][0 if family == 'ipv4' else 1]
            if op == 'backend':
                actor = h.spawn(actors, base, h.ns(info['pid'], sys.executable, '-B', '-c',
                                 h.BACKEND_DRIVER, str(HERE.with_name('netns-tcp-lab.py')), address,
                                 str(h.TCP_PORT), 'host-peer'), directory, 'tcp-' + family)
                actor.wait('backend_ready')
                emit({'event': 'backend_ready', 'family': family})
            elif op == 'udp':
                actor = h.spawn(actors, base, h.ns(info['pid'], sys.executable, '-B', '-c',
                                 h.UDP_SERVER, address), directory, 'udp-' + family)
                emit(dict(actor.wait('udp_ready'), family=family))
            else:
                raise RuntimeError('PEER_COMMAND_DENIED')
    finally:
        for actor in reversed(actors):
            actor.stop()
        for actor in actors:
            emit({'event': 'peer_actor_output', 'name': actor.name, 'stdout': actor.output,
                  'stderr_base64': base64.b64encode(Path(actor.stderr.name).read_bytes()).decode()})


def inner(binary, digest, anchor):
    report = {'scope': 'owner-authorized original host netns beehost0 Node-IP only',
              'status': 'FAIL', 'complete': False, 'host_acceptance': False,
              'native_permit_used': False, 'service_vip_covered': False,
              'deadline_seconds': DEADLINE, 'binary_sha256': digest,
              'script_sha256': h.file_sha256(HERE), 'cases': {}, 'cleanup': []}
    actors, extras = [], []
    box = None
    sentinel = []
    before = None

    def interrupted(number, frame):
        raise KeyboardInterrupt('HOST_CHECK_SIGNAL:' + str(number))

    for number in (signal.SIGTERM, signal.SIGINT, signal.SIGALRM):
        signal.signal(number, interrupted)
    signal.alarm(DEADLINE - h.LATE_PHASE_MARGIN)
    try:
        h.guard_initial_root(Path('/proc/self/uid_map').read_text(),
                             Path('/proc/self/gid_map').read_text(), os.geteuid())
        h.require(os.getpid() == 1 and fcntl.ioctl(anchor, 0xB703) == 0x40000000, 'HOST_PID_NETNS_ANCHOR')
        inode = os.stat('/proc/self/ns/net').st_ino
        h.require(os.fstat(anchor).st_ino == inode, 'ORIGINAL_HOST_NETNS_REQUIRED')
        h.require(h.file_sha256(binary) == digest, 'BINARY_SHA256_MISMATCH')
        h.checked(h.root_mount_command(), timeout=5)
        report['cases']['original_network_namespace'] = {'inode': inode, 'anchor_equal': True}
        before = snapshot()
        report['before'] = before
        h.require(not any(row['ifname'] == NAME for row in before['links']), 'HOST_TUN_ALREADY_EXISTS')
        for port in PORTS:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as check:
                check.bind(('127.0.0.1', port))
        listener = socket.create_server(('127.0.0.1', 0))
        sentinel.append(listener)
        client = socket.create_connection(listener.getsockname(), timeout=2)
        server, _ = listener.accept()
        sentinel.extend([client, server])
        server.settimeout(2)

        def connection_alive():
            client.sendall(b'host-sentinel')
            h.require(base.receive(server, len(b'host-sentinel')) == b'host-sentinel',
                      'EXISTING_CONNECTION_INTERRUPTED')
            server.sendall(b'ok')
            h.require(base.receive(client, 2) == b'ok', 'EXISTING_CONNECTION_REPLY')

        connection_alive()
        box = h.create_box()
        report['box_identity'] = h.box_identity(box)
        emit({'event': 'owned_host_box', 'path': str(box), 'identity': report['box_identity']})
        work, logs = box / 'run', box / 'logs'
        h.owned_directory(work, 0o700, h.UID, h.GID)
        h.owned_directory(logs, 0o700, 0, 0)
        os.chdir(work)
        product, _ = h.copy_product(box, binary, digest)
        fixture = work / 'fixture'
        h.checked(h.demoted(str(product), 'tools', 'fixture', str(fixture), '2'), cwd=work, timeout=10)
        public = json.loads((fixture / 'public.json').read_text())
        members = public['members']
        own, other = [h.derive_addresses(member['node']) for member in members]
        h.require(own[0] != other[0] and own[1] != other[1], 'NODE_IP_COLLISION')
        h.require(all((member['ipv4'], member['ipv6']) == derived
                      for member, derived in zip(members, (own, other))), 'NODE_IP_DERIVATION')
        configs = []
        for index, member in enumerate(members):
            directory = work / ('node-' + str(index))
            h.owned_directory(directory, 0o700, h.UID, h.GID)
            configs.append({'identity_file': member['identity_file'], 'ticket_file': member['ticket_file'],
                            'roots': public['roots'], 'state_dir': str(directory),
                            'bind': ['127.0.0.1:' + str(PORTS[index])], 'scope': 'loopback',
                            'bootstraps': [{'ticket_file': members[1-index]['ticket_file'],
                                            'endpoints': ['127.0.0.1:' + str(PORTS[1-index])]}],
                            'initialize': True, 'exposure_enabled': False})
        control_path = work / 'host.sock'
        configs[0]['control_socket'] = str(control_path)
        member_path = work / 'host-member.toml'
        h.write_toml(member_path, configs[0], 0o600, h.UID, h.GID)
        policy_path = box / 'host.toml'
        h.write_toml(policy_path, {'member_config': str(member_path), 'runtime_uid': h.UID,
                                  'runtime_gid': h.GID, 'tun_name': NAME,
                                  'allowed_prefixes': h.POLICY_PREFIXES}, 0o600, 0, 0)
        peer_dir = work / 'peer'
        h.owned_directory(peer_dir, 0o700, h.UID, h.GID)
        peer_path = peer_dir / 'peer.toml'
        h.write_toml(peer_path, {'binary': str(product), 'member': configs[1],
                                 'own': other, 'other': own}, 0o600, h.UID, h.GID)
        runner = base.Actor(h.demoted(h.program('unshare'), '--user', '--map-root-user', '--',
                            sys.executable, '-B', str(HERE), '--peer', str(peer_path),
                            '--anchor-fd', str(anchor)), logs, 'peer', pass_fds=(anchor,))
        actors.append(runner)
        report['cases']['peer'] = runner.wait('peer_ready', timeout=30)
        os.close(anchor)
        anchor = None
        host = None

        def start_host():
            actor = h.spawn(actors, base, [str(product), 'member', 'run', '--mode', 'host', str(policy_path)], logs, 'host')
            ready = actor.wait('ready', timeout=25)
            h.require(ready['tun'] == NAME and ready['business_pid'] is None, 'HOST_READY_SHAPE')
            base.wait_until(lambda: complete_host_view(h.interface_state(os.getpid(), NAME),
                            own, other), 'host product materialization', timeout=10)
            children = h.protocol_children(actor.process.pid)
            h.require(len(children) == 1, 'HOST_PROTOCOL_CHILD')
            child = children[0]
            extras.append((child, h.starttime(child)))
            h.guard_parent_root(actor.process.pid)
            demotion = h.guard_demoted_process(child, h.UID, h.GID)
            h.guard_parent_open_files(actor.process.pid, work)
            report['cases'].setdefault('instances', []).append({'ready': ready, 'demotion': demotion,
                'materialized': h.interface_state(os.getpid(), NAME)})
            connection_alive()
            return actor, child

        def control(command, event):
            row = h.checked_json(h.demoted(str(product), 'tools', 'control', str(control_path), json.dumps(command)), timeout=10)
            h.require(row['event'] == event, 'HOST_CONTROL_REPLY:' + str(row))
            return row

        def gone():
            h.require(not any(row['ifname'] == NAME for row in snapshot()['links']), 'HOST_TUN_NOT_REMOVED')
            connection_alive()

        def tcp(family, start_backend=True):
            index = 0 if family == 'ipv4' else 1
            if start_backend:
                runner.command({'op': 'backend', 'family': family}, 'backend_ready')
            rows = json.loads(h.checked(h.demoted(sys.executable, '-B', '-c', h.CLIENT_DRIVER,
                                  str(HERE.with_name('netns-tcp-lab.py')), other[index], str(h.TCP_PORT),
                                  '1', str(h.TCP_BYTES)), timeout=20))
            import hashlib
            h.require(len(rows) == 1 and rows[0]['bytes'] == h.TCP_BYTES
                      and rows[0]['sha256'] == hashlib.sha256(bytes(h.TCP_BYTES)).hexdigest(), 'HOST_TCP_DIGEST')
            return rows[0]

        host, child = start_host()
        report['cases']['tcp'] = {family: tcp(family) for family in ('ipv4', 'ipv6')}
        for family, address in zip(('ipv4', 'ipv6'), other):
            port = runner.command({'op': 'udp', 'family': family}, 'udp_ready')['port']
            report['cases']['udp_' + family] = h.checked_json(h.demoted(sys.executable, '-B', '-c',
                                    h.UDP_CLIENT, address, str(port)), timeout=15)
            report['cases']['ping_' + family] = h.checked(h.demoted(h.program('ping'),
                            '-4' if family == 'ipv4' else '-6', '-n', '-c', '2', '-W', '3', address), timeout=10)
        control({'op': 'stop'}, 'stopped')
        h.require(host.process.wait(timeout=15) == 0, 'HOST_STOP_EXIT')
        base.wait_until(lambda: not h.alive(child), 'stopped protocol child', timeout=5)
        gone()
        report['cases']['normal_stop'] = True
        configs[0]['initialize'] = False
        h.write_toml(member_path, configs[0], 0o600, h.UID, h.GID, exclusive=False)
        host, child = start_host()
        host.process.send_signal(signal.SIGTERM)
        h.require(host.process.wait(timeout=15) == 0, 'HOST_SIGTERM_EXIT')
        base.wait_until(lambda: not h.alive(child), 'terminated protocol child', timeout=5)
        gone()
        report['cases']['sigterm_recovery'] = True
        host, child = start_host()
        host.process.kill()
        h.require(host.process.wait(timeout=10) == -signal.SIGKILL, 'HOST_SIGKILL_EXIT')
        h.require(h.wait_gone([child], timeout=10), 'HOST_ORPHAN_NOT_REAPED')
        gone()
        stale = control_path.lstat()
        h.require(stat.S_ISSOCK(stale.st_mode) and stale.st_uid == h.UID, 'OWNED_STALE_SOCKET')
        refused = h.expect_failure([str(product), 'member', 'run', '--mode', 'host', str(policy_path)], timeout=10)
        report['cases']['stale_socket_refusal'] = refused
        h.require(refused['exit'] != 0 and 'CONTROL_SOCKET_EXISTS' in refused['detail'],
                  'WRONG_STALE_SOCKET_REFUSAL')
        gone()
        current = control_path.lstat()
        h.require((current.st_dev, current.st_ino, current.st_uid) ==
                  (stale.st_dev, stale.st_ino, stale.st_uid), 'STALE_SOCKET_CHANGED')
        # The operator removes only this run's exact socket after all owners are gone.
        control_path.unlink()
        host, child = start_host()
        control({'op': 'status'}, 'status')
        report['cases']['tcp_after_recovery'] = tcp('ipv4', start_backend=False)
        control({'op': 'stop'}, 'stopped')
        h.require(host.process.wait(timeout=15) == 0, 'HOST_RESTART_EXIT')
        gone()
        report['cases']['sigkill_explicit_recovery'] = {'child_gone': True, 'socket_refused': True,
                                                       'owned_socket_explicitly_removed': True, 'restart': True}
        runner.command({'op': 'stop'}, 'peer_stopped')
        h.require(runner.process.wait(timeout=15) == 0, 'PEER_RUNNER_EXIT')
        report['status'], report['complete'] = 'PASS_REAL_HOST_NODE_IP', True
    except BaseException as error:
        report['reason'] = type(error).__name__ + ':' + str(error)
    finally:
        if anchor is not None:
            os.close(anchor)
        os.chdir('/run')
        h.cleanup(actors, extras, box, report)
        for stream in reversed(sentinel):
            stream.close()
        if before is not None:
            try:
                report['after'] = snapshot()
                report['host_network_restored'] = normalized(before) == normalized(report['after'])
                h.require(report['host_network_restored'], 'HOST_NETWORK_CHANGED')
            except BaseException as error:
                report['status'], report['complete'] = 'FAIL', False
                report['snapshot_error'] = type(error).__name__ + ':' + str(error)
        report['host_acceptance'] = (report['status'] == 'PASS_REAL_HOST_NODE_IP'
                                     and report.get('host_network_restored') is True
                                     and report.get('owned_pids_absent') is True
                                     and report.get('box_removed') is True)
        emit(report)
    return 0 if report['host_acceptance'] else 1


def outer(binary, digest):
    h.guard_initial_root(Path('/proc/self/uid_map').read_text(),
                         Path('/proc/self/gid_map').read_text(), os.geteuid())
    h.require(h.file_sha256(binary) == digest, 'BINARY_SHA256_MISMATCH')
    fd = os.open('/proc/self/ns/net', os.O_RDONLY | os.O_CLOEXEC)
    args = [h.program('unshare'), '--mount', '--propagation', 'private', '--pid', '--fork',
            '--mount-proc', '--kill-child=SIGKILL', '--', sys.executable, '-B', str(HERE),
            '--inner', '--binary', str(binary), '--binary-sha256', digest, '--anchor-fd', str(fd)]
    try:
        process = subprocess.Popen(args, pass_fds=(fd,), start_new_session=True, stdin=subprocess.DEVNULL)
    finally:
        os.close(fd)
    try:
        return process.wait(timeout=DEADLINE)
    except subprocess.TimeoutExpired:
        os.killpg(process.pid, signal.SIGKILL)
        process.wait(timeout=20)
        emit({'status': 'FAIL_TIMEOUT', 'host_acceptance': False, 'deadline_seconds': DEADLINE})
        return 1


def self_test():
    original = {'routes': [{'dst': '172.29.1.1', 'expires': 10}], 'counter': {'packets': 1}}
    changed = {'routes': [{'dst': '172.29.1.1', 'expires': 9}], 'counter': {'packets': 2}}
    assert normalized(original) == normalized(changed)
    changed['routes'][0]['dst'] = '172.29.1.2'
    assert normalized(original) != normalized(changed)
    assert '--net' not in outer.__code__.co_consts
    view = {'mtu': 1280, 'local': ['172.29.1.1', 'fd42:6::1'],
            'device_routes_ipv4': ['172.29.1.2'], 'device_routes_ipv6': ['fd42:6::2'],
            'default_ipv4': True, 'default_ipv6': True}
    assert complete_host_view(view, ['172.29.1.1', 'fd42:6::1'], ['172.29.1.2', 'fd42:6::2'])
    view['device_routes_ipv4'].append('default')
    assert not complete_host_view(view, ['172.29.1.1', 'fd42:6::1'], ['172.29.1.2', 'fd42:6::2'])
    assert NAME == 'beehost0' and PORTS == (47817, 47818) and DEADLINE == 150
    print('SELF_TEST PASS')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--run', action='store_true')
    parser.add_argument('--self-test', action='store_true')
    parser.add_argument('--binary', type=Path)
    parser.add_argument('--binary-sha256')
    parser.add_argument('--inner', action='store_true', help=argparse.SUPPRESS)
    parser.add_argument('--peer', type=Path, help=argparse.SUPPRESS)
    parser.add_argument('--anchor-fd', type=int, help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.self_test:
        self_test()
        return 0
    if args.peer is not None:
        h.require(args.anchor_fd is not None, 'PEER_ANCHOR_REQUIRED')
        peer(args.peer, args.anchor_fd)
        return 0
    h.require(args.binary is not None and args.binary.is_absolute(), 'ABSOLUTE_BINARY_REQUIRED')
    digest = args.binary_sha256 or ''
    h.require(len(digest) == 64 and all(c in '0123456789abcdef' for c in digest), 'BINARY_SHA256_REQUIRED')
    if args.inner:
        h.require(args.anchor_fd is not None, 'HOST_ANCHOR_REQUIRED')
        return inner(args.binary.resolve(strict=True), digest, args.anchor_fd)
    h.require(args.run, 'EXPLICIT_RUN_REQUIRED')
    return outer(args.binary.resolve(strict=True), digest)


if __name__ == '__main__':
    raise SystemExit(main())
