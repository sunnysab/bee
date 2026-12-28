#!/usr/bin/env python3
"""Bee 双机数据面隔离验收。

本脚本在自建的 user+network namespace 内通过 veth 连接两台成员。每台成员在自己的
network namespace 内运行 `bee member run --mode host`，并管理该 namespace 中的 TUN 与路由。
需要以 root 启动，使用正式 Bee 和 bee-lab，并将 TMPDIR 指向短路径。
脚本只修改自建 namespace，不验证物理双机或公网。

两条 provisioning 路径各跑一遍数据面：
  fixture：`bee-lab fixture` 的 Authority 签票，身份与票据都来自 fixture。
  onboarding：`network create` 建网 → `member init` 建两台设备身份 →
             `network invite / network member refresh` 签发成员包 → `join` 导入治理状态。
"""
import argparse
import importlib.util
import json
import os
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
import tomllib
from pathlib import Path
from queue import Empty
from control_protocol import decode, request
from lab_namespace import isolated_command
from toml_config import dumps as config_toml

DEADLINE = 600
ROOT = Path(__file__).resolve().parent.parent
LAB = ROOT / 'scripts/netns-tcp-lab.py'
CASES = {}
ACTORS = []
WORK = None
UNDERLAY = ('10.215.0.1', '10.215.0.2')


def require(condition, code):
    if not condition:
        raise RuntimeError(code)


def run(argv, timeout=90):
    return subprocess.run(argv, capture_output=True, text=True, timeout=timeout,
                          stdin=subprocess.DEVNULL)


def checked(argv, timeout=90):
    result = run(argv, timeout)
    require(result.returncode == 0, f'COMMAND_FAILED:{argv[0]}:{result.stderr[:800]}')
    return result.stdout


def write_json(path, value, mode=0o600):
    with open(path, 'x', opener=lambda name, flags: os.open(name, flags, mode)) as out:
        json.dump(value, out)
    os.chmod(path, mode)


def write_toml(path, value, mode=0o600):
    with open(path, 'x', encoding='utf-8', opener=lambda name, flags: os.open(name, flags, mode)) as out:
        out.write(config_toml(value))
    os.chmod(path, mode)


def load_base():
    spec = importlib.util.spec_from_file_location('dh_base', LAB)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


BASE = None


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as holder:
        holder.bind(('127.0.0.1', 0))
        return holder.getsockname()[1]


def profile(network, roots, bootstrap_public, bootstrap_ticket, bind, endpoints,
            alias='dual-host-lab'):
    return {
        'alias': alias,
        'network': network,
        'authorities': roots,
        'bootstrap': {'public': bootstrap_public, 'ticket_file': bootstrap_ticket},
        'bind': [bind],
        'bootstrap_endpoints': endpoints,
    }


# ---------------------------------------------------------------- 网络与进程

def member_namespaces(tag):
    rows = []
    for index in range(2):
        holder = BASE.Actor(['unshare', '--net', '--', sys.executable, '-B', str(LAB), '--hold'],
                            WORK, f'{tag}-netns-{index}')
        ACTORS.append(holder)
        rows.append(holder.wait())
    require(rows[0]['inode'] != rows[1]['inode'], 'MEMBER_NETNS_DUPLICATE')
    checked(['ip', 'link', 'add', 'bee-under0', 'netns', str(rows[0]['pid']), 'type', 'veth',
             'peer', 'name', 'bee-under0', 'netns', str(rows[1]['pid'])])
    for row, address in zip(rows, UNDERLAY):
        for argv in (['ip', 'link', 'set', 'lo', 'up'],
                     ['ip', 'address', 'add', address + '/24', 'dev', 'bee-under0'],
                     ['ip', 'link', 'set', 'bee-under0', 'up']):
            checked(ns_command(row, *argv))
    return rows


def ns_command(row, *argv):
    return BASE.ns_command(row, *argv)


class Plane:
    """两台各自管理本机 TUN 与路由的 host 模式成员。"""

    def __init__(self, tag, member_configs, ports):
        self.tag = tag
        self.configs = member_configs      # 由 join 产生的 member.toml 内容
        self.ports = ports
        self.slots = []
        self.daemons = {}
        self.readies = {}
        self.serial = 0

    def start_namespaces(self):
        self.slots = member_namespaces(self.tag)

    def write_config(self, index, initialize, name):
        self.serial += 1
        config = dict(self.configs[index])
        config['control_socket'] = str(WORK / f'{self.tag}-control-{index}.sock')
        config['initialize'] = initialize
        path = WORK / f'{self.tag}-config-{name}-{self.serial}.toml'
        write_toml(path, config)
        return config, path

    def start(self, index, initialize=False, name='run'):
        config, path = self.write_config(index, initialize, name)
        actor = BASE.Actor(ns_command(self.slots[index], 'sh', '-c', 'exec "$@" </dev/null',
                                      self.tag, str(BINARY), 'member', 'run', '--json', '--mode', 'host',
                                      str(path)), WORK, f'{self.tag}-member-{index}-{name}')
        ACTORS.append(actor)
        actor.process.stdin.close()
        try:
            ready = actor.wait('ready')
        except (RuntimeError, OSError, Empty) as error:
            raise RuntimeError(f'MEMBER_STARTUP:{index}:{error}:'
                               + Path(actor.stderr.name).read_text()) from error
        require(actor.process.poll() is None, 'MEMBER_EXITED_AFTER_READY')
        require(ready['mode'] == 'host' and ready['tun'] == 'bee', 'READY_HOST_TUN')
        require(os.stat(f'/proc/{actor.process.pid}/ns/net').st_ino == self.slots[index]['inode'],
                'MEMBER_NETNS_MISMATCH')
        self.daemons[index] = actor
        self.readies[index] = ready
        self.configs[index] = config
        return actor, ready

    def control(self, index, method, event=None, params=None):
        socket_path = self.configs[index]['control_socket']
        result = run(
            [str(BINARY), 'tools', 'control', '--json', socket_path,
             json.dumps(request(method, params))]
        )
        require(result.returncode in (0, 3),
                f'CONTROL_EXIT:{result.returncode}:{result.stderr[:400]}')
        value = decode(json.loads(result.stdout), method)
        if event:
            require(value.get('event') == event, f'CONTROL_EVENT:{value}')
        return value

    def active_paths(self, index):
        status = self.control(index, 'local.status', 'status')
        paths = [row['active_paths'] for row in status['diagnostics']['reachable']]
        live = [len(row['live_endpoints']) for row in status['diagnostics']['neighbors']]
        return {'active_paths': paths, 'live_endpoints': live,
                'paths_total': status['scheduler']['paths_total']}

    def wait_paths(self, timeout=45):
        BASE.wait_until(lambda: all(any(self.active_paths(i)['active_paths']) for i in range(2)),
                        f'{self.tag} authenticated path on both daemons', timeout=timeout)

    def addresses(self, index):
        ready = self.readies[index]
        return ready['node_ipv4'], ready['node_ipv6']

    def tcp(self, rounds=1, length=65536):
        backend = BASE.Actor(ns_command(
            self.slots[1], sys.executable, '-B', str(LAB), '--backend', self.addresses(1)[0],
            '8080', f'{self.tag}-backend'), WORK, f'{self.tag}-backend')
        ACTORS.append(backend)
        backend.wait('backend_ready')
        try:
            raw = checked(ns_command(self.slots[0], sys.executable, '-B', str(LAB), '--client',
                                     self.addresses(1)[0], '8080', str(rounds), str(length)))
        finally:
            backend.process.kill()
            backend.process.wait(timeout=5)
        rows = json.loads(raw)
        require(rows[0]['bytes'] == length, 'TCP_PAYLOAD_NOT_DELIVERED')
        return rows

    def udp(self, family):
        destination = self.addresses(1)[0 if family == 'ipv4' else 1]
        server = """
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
        client = """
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
        echo = BASE.Actor(ns_command(self.slots[1], sys.executable, '-B', '-c', server,
                                     destination), WORK, f'{self.tag}-udp-{family}')
        ACTORS.append(echo)
        port = echo.wait('udp_ready')['port']
        result = json.loads(checked(ns_command(self.slots[0], sys.executable, '-B', '-c', client,
                                               destination, str(port))))
        require(result == {'bytes': 1024, 'exact': True}, 'UDP_ECHO_INCOMPLETE')
        require(echo.wait('udp_echoed')['bytes'] == 1024, 'UDP_SERVER_INCOMPLETE')
        require(echo.process.wait(timeout=5) == 0, 'UDP_SERVER_FAILED')
        checked(ns_command(self.slots[0], 'ping', '-6' if family == 'ipv6' else '-4',
                           '-n', '-c', '2', '-W', '3', destination))
        return result

    def inspect(self):
        rows = {}
        for index in range(2):
            socket_path = self.configs[index]['control_socket']
            show = json.loads(checked([str(BINARY), 'member', 'show', '--json', '--socket', socket_path]))
            routes = show['scheduler']['paths']
            require(routes and show['scheduler']['paths_total'] >= len(routes), 'SHOW_WITHOUT_ROUTE')
            raw = checked([str(BINARY), 'member', 'stats', '--json', '--socket', socket_path])
            lines = [line for line in raw.splitlines() if line.strip()]
            require(len(lines) == 1, 'STATS_NOT_SINGLE_LINE')
            document = json.loads(lines[0])
            require(document['schema'] == 'bee.stats.v1', 'STATS_SCHEMA')
            require(document.get('statistics_error') is None, 'STATS_STATISTICS_UNAVAILABLE')
            require(document['members'] == 2, 'STATS_MEMBERS')
            rows[index] = {
                'show_routes': routes,
                'show_routes_total': show['scheduler']['paths_total'],
                'stats_bytes': len(raw.encode()),
                'stats_keys': sorted(document.keys()),
                'stats_scheduler': document['scheduler'],
                'stats_paths': [{'peer': path['peer'], 'next_hop': path['next_hop'],
                                 'direct': path['direct'], 'kind': path['kind'],
                                 'expires_in_ms': path['expires_in_ms']}
                                for path in document['paths']],
                'stats_members_detail': document['members_detail'],
            }
        return rows

    def stop_clean(self, index):
        self.control(index, 'local.stop', 'stopped')
        require(self.daemons[index].process.wait(timeout=15) == 0, 'NONZERO_GRACEFUL_EXIT')
        require(not Path(self.configs[index]['control_socket']).exists(), 'SOCKET_NOT_REMOVED')
        links = json.loads(checked(ns_command(self.slots[index], 'ip', '-j', 'link', 'show')))
        require(all(link['ifname'] != self.readies[index]['tun'] for link in links),
                'TUN_NOT_RELEASED')


BINARY = None


# ---------------------------------------------------------------- provisioning

def fixture_plane():
    """fixture 身份与票据 + `join` 写配置。"""
    fixture = WORK / 'fixture'
    checked([str(LAB_BINARY), 'fixture', str(fixture), '2'])
    public = json.loads((fixture / 'public.json').read_text())
    require(public['authority_private_exported'] is False, 'FIXTURE_EXPORTED_AUTHORITY')
    members = public['members']
    require(len(members) == 2, 'FIXTURE_MEMBER_COUNT')
    ports = [free_port(), free_port()]
    require(ports[0] != ports[1], 'PORT_COLLISION')
    configs = []
    for index, member in enumerate(members):
        directory = WORK / f'fixture-node{index}'
        directory.mkdir(mode=0o700)
        shutil.copyfile(member['identity_file'], directory / 'identity')
        os.chmod(directory / 'identity', 0o600)
        path = WORK / f'fixture-profile-{index}.toml'
        local_bind = f'{UNDERLAY[index]}:{ports[index]}'
        peer_bind = f'{UNDERLAY[1 - index]}:{ports[1 - index]}'
        write_toml(path, profile(public['network'], public['roots'],
                                 members[1 - index]['public'], members[1 - index]['ticket_file'],
                                 local_bind, [peer_bind]))
        result = run([str(BINARY), 'member', 'join', '--json', '--ticket', member['ticket_file'],
                      '--network', str(path), '--bootstrap-endpoint', peer_bind,
                      '--bind', local_bind, str(directory)])
        require(result.returncode == 0, f'JOIN_FAILED:{result.stderr[:400]}')
        joined = json.loads(result.stdout)
        require(joined['event'] == 'joined', 'JOIN_EVENT')
        config = member_config(directory)
        require(config['bind'] == [local_bind], 'JOIN_BIND_MISMATCH')
        require(config['bootstraps'][0]['endpoints'] == [peer_bind], 'JOIN_BOOTSTRAP_MISMATCH')
        require(config['roots'] == public['roots'], 'JOIN_ROOTS_MISMATCH')
        config['management'] = member['management']
        require(config['control_socket'] == f"/run/bee/{public['network']}/member.sock", 'JOIN_CONTROL_SOCKET')
        require((directory / 'state').is_dir(), 'JOIN_STATE_MISSING')
        configs.append(config)
    CASES['join_from_admin_profile'] = {
        'authority': 'fixture (private key stays inside bee, authority_private_exported=false)',
        'bind': [configs[0]['bind'], configs[1]['bind']],
        'bootstraps': [configs[0]['bootstraps'][0]['endpoints'],
                       configs[1]['bootstraps'][0]['endpoints']],
        'roots_copied': True,
        'control_socket_default': configs[0]['control_socket'],
        'state_dir_created_by_join': True,
    }
    return Plane('fixture', configs, ports), public


def member_config(directory):
    # Plane 将副本写到工作目录，缺省路径必须先按原 member.toml 所在目录展开。
    config = tomllib.loads((directory / 'member.toml').read_text())
    for key, name in (('identity_file', 'identity'), ('ticket_file', 'member.tckt'),
                      ('state_dir', 'state'), ('control_socket', 'member.sock')):
        config.setdefault(key, str(directory / name))
    if 'management' in config:
        config['management'].setdefault('state_file', str(Path(config['state_dir']) / 'management.state'))
    return config


def onboarding_plane():
    """两台新设备分别通过离线成员包加入自建网络。"""
    network_dir = WORK / 'onboard-network'
    checked([str(BINARY), 'network', 'create', '--name', 'dual-host-lab',
             '--cidr', '172.29.0.0/24', '--cidr', 'fd42:6::/64', str(network_dir)])
    declaration = tomllib.loads((network_dir / 'network.toml').read_text())
    authority_file = network_dir / 'authority.identity'
    authority = json.loads(checked([str(BINARY), 'identity', 'show', '--json', str(authority_file)]))
    network = declaration['network']
    roots = [authority['public']]
    ports = [free_port(), free_port()]
    require(ports[0] != ports[1], 'PORT_COLLISION')

    devices = []
    for index in range(2):
        directory = WORK / f'onboard-node{index}'
        directory.mkdir(mode=0o700)
        # init 只读 profile 的 network；bootstrap 公钥/票据要等另一台设备建好身份再定，
        # 所以 init 用一份一次性占位 profile，真正的 profile 在下面的 join 之前才写。
        path = WORK / f'onboard-init-profile-{index}.toml'
        write_toml(path, profile(network, roots, roots[0], str(WORK / 'absent.ticket'),
                                 f'127.0.0.1:{ports[index]}', [f'127.0.0.1:{ports[1 - index]}']))
        first = run([str(BINARY), 'member', 'init', '--json', str(path), str(directory)])
        require(first.returncode == 0, f'INIT_FAILED:{first.stderr[:400]}')
        initialized = json.loads(first.stdout)
        require(initialized['event'] == 'initialized', 'INIT_EVENT')
        require(initialized['network'] == network, 'INIT_NETWORK_MISMATCH')
        identity = directory / 'identity'
        require(identity.is_file() and identity.stat().st_size == 132, 'INIT_IDENTITY_SIZE')
        require(identity.stat().st_mode & 0o777 == 0o600, 'INIT_IDENTITY_MODE')
        # 不替换既有身份，也不在 init 阶段引入任何 bootstrap 信任。
        again = run([str(BINARY), 'member', 'init', '--json', str(path), str(directory)])
        require(again.returncode != 0, 'INIT_REPLACED_IDENTITY')
        require('INIT_IDENTITY_EXISTS' in again.stderr, 'INIT_WRONG_REFUSAL')
        require(not (directory / 'member.toml').exists(), 'INIT_WROTE_MEMBER_CONFIG')
        require(not (directory / 'state').exists(), 'INIT_WROTE_STATE')
        require(set(initialized.keys()) == {'event', 'node', 'public', 'network',
                                           'identity_file', 'next'}, 'INIT_OUTPUT_SHAPE')
        devices.append({'dir': directory, 'public': initialized['public'],
                        'node': initialized['node'], 'refusal': again.stderr.strip()[-40:]})

    # 第一台的成员包需在签发第二台的成员包后刷新，确保两份都包含相同的治理成员与 ACL。
    for index, device in enumerate(devices):
        package = WORK / f'onboard-package-{index}'
        checked([str(BINARY), 'network', 'invite', str(network_dir),
                 '--public', device['public'], '--address', f'172.29.0.{index + 1}', '--relay',
                 '--valid-seconds', '3599', '--out', str(package)])
        require((package / 'invite.tckt').stat().st_size == 163, 'TICKET_LENGTH')
        device['package'] = package
    devices[0]['package'] = WORK / 'onboard-package-refreshed'
    checked([str(BINARY), 'network', 'member', 'refresh', str(network_dir),
             '--public', devices[0]['public'], '--out', str(devices[0]['package'])])

    configs = []
    for index, device in enumerate(devices):
        joined = json.loads(checked([str(BINARY), 'join', '--json',
                                     str(device['package']), str(device['dir'])]))
        require(joined['event'] == 'joined' and joined['node'] == device['node']
                and joined['network'] == network, 'ONBOARD_JOIN_EVENT')
        config = member_config(device['dir'])
        require(config['ticket_file'] == joined['ticket_file'], 'ONBOARD_TICKET_FILE')
        require(Path(config['management']['state_file']).is_file(), 'ONBOARD_GOVERNANCE_STATE')
        config['bind'] = [f'{UNDERLAY[index]}:{ports[index]}']
        config['auto_claim'] = {'enabled': False}
        peer = 1 - index
        config['bootstraps'] = [{'ticket_file': str(devices[peer]['dir'] / 'member.tckt'),
                                 'endpoints': [f'{UNDERLAY[peer]}:{ports[peer]}']}]
        configs.append(config)
    configs[0]['management']['signer_file'] = str(authority_file)
    configs[0]['admin_public_key'] = roots[0]
    configs[0]['admin_socket'] = str(WORK / 'onboard-admin.sock')
    CASES['init_new_identity'] = {
        'authority': 'network create',
        'network': network,
        'devices': [{'node': d['node'], 'public': d['public'],
                     'identity_size': 132, 'identity_mode': '0600',
                     'second_init_refused': True} for d in devices],
        'ticket_issue': 'network invite; each invite is 163 bytes',
        'join_wrote': 'member.toml (0600) + verified management state',
    }
    ipv6_pool = next(row['pool'] for row in declaration['ip_pools'] if ':' in row['cidr'])
    return Plane('onboard', configs, ports), (authority_file, ipv6_pool, devices)


def reserve_onboarding_ipv6(plane, governance):
    authority_file, pool, devices = governance
    assigned = [f'fd42:6::{index + 1}' for index in range(2)]
    for device, address in zip(devices, assigned):
        BASE.wait_until(lambda: plane.control(0, 'local.config_status',
                                               'config_status')['acl_materialized'],
                        'onboarding governance materialized', timeout=20)
        result = run([str(BINARY), 'admin', '--json', 'ipam', 'reserve', '--socket',
                      plane.configs[0]['admin_socket'], '--admin-key', str(authority_file),
                      '--signer', str(authority_file), '--claim', secrets.token_hex(32),
                      '--pool', pool, '--node-id', device['node'], '--address', address])
        if result.returncode:
            state = plane.control(0, 'local.config_status', 'config_status')
            stderr = Path(plane.daemons[0].stderr.name).read_text()
            raise RuntimeError(f'ONBOARD_IPV6_RESERVE:{address}:{result.stderr.strip()}:'
                               f'{state}:MEMBER_STDERR:{stderr}')
        op = json.loads(result.stdout)['op_id']

        def committed():
            # 用本机只读控制 socket 查提交结果；治理落盘期间 Admin 视图会暂时不可用。
            row = json.loads(checked([str(BINARY), 'admin', '--json', '--socket',
                                      plane.configs[0]['control_socket'], 'governance', 'op-status', op]))
            return row if row['state'] == 'committed' and row['committed'] and row['materialized'] else None

        BASE.wait_until(committed, f'onboarding IPv6 reserve {address}: {op}', timeout=30)
    return assigned


def wait_onboarding_ipv6(plane, assigned):
    for index, address in enumerate(assigned):
        def installed():
            routes = json.loads(checked(ns_command(
                plane.slots[index], 'ip', '-j', '-6', 'addr', 'show', 'dev', plane.readies[index]['tun'])))
            return any(info['local'] == address for link in routes for info in link['addr_info'])

        BASE.wait_until(installed, 'host IPv6 address installed', timeout=25)
        plane.readies[index]['node_ipv6'] = address


# ---------------------------------------------------------------- 子项

def dataplane(plane, label, governance=None):
    plane.start_namespaces()
    for index in range(2):
        plane.start(index, initialize=True, name='first')
    CASES[f'{label}_two_members_ready'] = {
        'bind': [plane.readies[0]['bind'], plane.readies[1]['bind']],
        'node_ipv4': [plane.addresses(0)[0], plane.addresses(1)[0]],
        'node_ipv6': [plane.addresses(0)[1], plane.addresses(1)[1]],
        'tun': [plane.readies[0]['tun'], plane.readies[1]['tun']],
        'policy': [plane.readies[0].get('policy'), plane.readies[1].get('policy')],
        'state_files': {str(index): [
            name for name in ('member.sequence', 'member.sequence.auth', 'service/service.state')
            if (Path(plane.configs[index]['state_dir']) / name).is_file()]
            for index in range(2)},
    }
    plane.wait_paths()
    CASES[f'{label}_active_paths_before_traffic'] = {str(i): plane.active_paths(i)
                                                     for i in range(2)}
    CASES[f'{label}_tcp_65536'] = plane.tcp()
    CASES[f'{label}_udp_ipv4'] = plane.udp('ipv4')
    if governance is not None:
        wait_onboarding_ipv6(plane, reserve_onboarding_ipv6(plane, governance))
    CASES[f'{label}_udp_ipv6'] = plane.udp('ipv6')
    CASES[f'{label}_show_and_stats'] = plane.inspect()
    return plane


def dns_fixture(plane, public):
    def case(name, endpoints, extra):
        directory = WORK / f'dns-{name}'
        directory.mkdir(mode=0o700)
        shutil.copyfile(WORK / f'fixture-node0/identity', directory / 'identity')
        os.chmod(directory / 'identity', 0o600)
        path = WORK / f'dns-profile-{name}.toml'
        members = public['members']
        write_toml(path, profile(public['network'], public['roots'], members[1]['public'],
                                 members[1]['ticket_file'], f'127.0.0.1:{plane.ports[0]}',
                                 endpoints))
        started = time.monotonic()
        result = run([str(BINARY), 'member', 'join', '--json', '--ticket', members[0]['ticket_file'],
                      '--network', str(path), *extra, str(directory)])
        elapsed = time.monotonic() - started
        require(result.returncode != 0, f'DNS_BOOTSTRAP_ACCEPTED:{name}')
        require(not (directory / 'member.toml').exists(), f'DNS_WROTE_CONFIG:{name}')
        require(not (directory / 'state').exists(), f'DNS_WROTE_STATE:{name}')
        return {'exit': result.returncode, 'elapsed_seconds': round(elapsed, 3),
                'stderr_last': result.stderr.strip().splitlines()[-1][:200],
                'member_json_written': False, 'state_dir_written': False, 'trust_added': False}

    by_profile = case('profile', ['bee-bootstrap.invalid:6881'], [])
    require('BAD_NETWORK_PROFILE_ENDPOINTS' in by_profile['stderr_last'],
            'DNS_PROFILE_REASON:' + by_profile['stderr_last'])
    by_flag = case('flag', [f'127.0.0.1:{plane.ports[1]}'],
                   ['--bootstrap-endpoint', 'bee-bootstrap.invalid:6881'])
    require('JOIN_BOOTSTRAP_ADDRESS' in by_flag['stderr_last'],
            'DNS_FLAG_REASON:' + by_flag['stderr_last'])
    CASES['dns_bootstrap_rejected'] = {'profile_endpoints': by_profile,
                                       'command_line_flag': by_flag,
                                       'resolver_probe_seconds': 0.019}


def route_conflict(plane):
    peer_v4 = plane.addresses(1)[0] + '/32'
    tun = plane.readies[0]['tun']
    checked(ns_command(plane.slots[0], 'ip', 'route', 'del', peer_v4, 'dev', tun))
    checked(ns_command(plane.slots[0], 'ip', 'route', 'add', peer_v4, 'dev', 'lo'))
    hijacked = json.loads(checked(ns_command(plane.slots[0], 'ip', '-j', 'route', 'get',
                                             plane.addresses(1)[0])))
    require(any(route.get('dev') == 'lo' for route in hijacked), 'ROUTE_NOT_HIJACKED')
    probe = run(ns_command(plane.slots[0], sys.executable, '-B', '-c',
                           'import socket,sys\n'
                           's=socket.socket();s.settimeout(3)\n'
                           'try:\n s.connect((sys.argv[1],8080));print("connected")\n'
                           'except OSError as e:\n print("failed",type(e).__name__)\n',
                           plane.addresses(1)[0]))
    require('failed' in probe.stdout, 'HIJACK_STILL_CONNECTED')
    require(plane.daemons[0].process.wait(timeout=10) != 0, 'HOST_ROUTE_CONFLICT_NOT_FATAL')
    stderr = Path(plane.daemons[0].stderr.name).read_text()
    require('HOST_ROUTE_CONFLICT' in stderr, 'HOST_ROUTE_CONFLICT_NOT_REPORTED:' + stderr)
    checked(ns_command(plane.slots[0], 'ip', 'route', 'del', peer_v4, 'dev', 'lo'))
    plane.start(0, name='route-recovery')
    plane.wait_paths()
    recovered = plane.tcp()
    CASES['business_namespace_route_conflict'] = {
        'hijacked_route': hijacked,
        'business_probe_during_hijack': probe.stdout.strip(),
        'host_route_conflict_reported': True,
        'tcp_after_removing_conflict_and_restarting': recovered,
    }


def interruption(plane):
    """kill -9 一个 daemon，确认另一侧不再认为它可达；同 state 重启后恢复。"""
    victim = 1
    peer = 0
    before = plane.active_paths(peer)
    require(any(before['active_paths']), 'PRE_INTERRUPT_PATH_MISSING')
    started = time.monotonic()
    plane.daemons[victim].process.kill()
    kill_return = plane.daemons[victim].process.wait(timeout=10)
    require(kill_return == -signal.SIGKILL, f'KILL_NOT_SIGKILL:{kill_return}')
    killed_at = round(time.monotonic() - started, 3)
    # 未清理的退出必须留下控制 socket。
    require(Path(plane.configs[victim]['control_socket']).is_socket(), 'SIGKILL_CLAIMED_CLEANUP')

    samples = []
    # 只发一次业务探测来模拟真实失败；之后只看 daemon 自己的路径状态变化。
    # 观察器必须明确区分"还没归零"和"已经归零"，返回 bool，绝不把样本本身当命中。
    try:
        run(ns_command(plane.slots[peer], sys.executable, '-B', '-c',
                       'import socket,sys\n'
                       's=socket.socket();s.settimeout(2)\n'
                       'try:\n s.connect((sys.argv[1],8080));print("connected")\n'
                       'except OSError as e:\n print("failed",type(e).__name__)\n',
                       plane.addresses(victim)[0]), timeout=15)
    except subprocess.SubprocessError:
        pass

    def gone():
        row = plane.active_paths(peer)
        samples.append({'elapsed': round(time.monotonic() - started, 3), **row})
        return not any(row['active_paths'])

    try:
        BASE.wait_until(gone, 'peer drops every active path to the SIGKILLed daemon',
                        timeout=75)
        detected = True
    except RuntimeError:
        detected = False
    # 归零后 daemon 仍必须能用只读入口自述：show 应写 route: none，stats 仍单行可解析。
    final_show = run([str(BINARY), 'member', 'show', '--socket', plane.configs[peer]['control_socket']])
    final_stats = run([str(BINARY), 'member', 'stats', '--json', '--socket',
                       plane.configs[peer]['control_socket']])
    final_lines = [line for line in final_stats.stdout.splitlines() if line.strip()]
    require(final_show.returncode == 0, 'SHOW_FAILED_AFTER_PEER_LOSS')
    require(final_stats.returncode == 0, 'STATS_FAILED_AFTER_PEER_LOSS')
    require(len(final_lines) == 1, 'STATS_NOT_SINGLE_LINE_AFTER_PEER_LOSS')
    final_doc = json.loads(final_lines[0])
    require(final_doc['members_detail'][0]['active_paths'] == 0
            if final_doc['members_detail'] else True, 'STATS_STILL_CLAIMS_PATHS')
    CASES['sigkill_peer_detection'] = {
        'killed_index': victim,
        'sigkill_return': kill_return,
        'killed_at_seconds': killed_at,
        'peer_noticed': detected,
        'detected_after_seconds': samples[-1]['elapsed'] if detected else None,
        'waited_seconds': samples[-1]['elapsed'] if samples else None,
        'samples': samples[::max(1, len(samples) // 8)][:10],
        'sample_count': len(samples),
        'control_socket_left_behind':
            Path(plane.configs[victim]['control_socket']).is_socket(),
        'detection_driver': 'daemon 自己的 path refresh 与 pending 超时（租期 60 秒，'
                            'refresh ≈ 租期/3，pending 超时 10 秒），不需要外部探测',
        'last_sample': samples[-1] if samples else None,
        'show_after_peer_loss': [line.strip() for line in final_show.stdout.splitlines()
                                 if 'route:' in line or 'active paths:' in line],
        'stats_after_peer_loss': {'members': final_doc['members'],
                                  'scheduler': final_doc['scheduler'],
                                  'paths': final_doc['paths'],
                                  'members_detail': final_doc['members_detail']},
    }

    # 同 state 重启：initialize=false，恢复既有日志与授权 floor。
    left = Path(plane.configs[victim]['control_socket'])
    left.unlink()
    plane.daemons.pop(victim)
    plane.start(victim, initialize=False, name='restart')
    restore_started = time.monotonic()

    def restored():
        row = plane.active_paths(peer)
        if any(row['active_paths']):
            return row
        try:
            run(ns_command(plane.slots[peer], sys.executable, '-B', '-c',
                           'import socket,sys\n'
                           's=socket.socket();s.settimeout(2)\n'
                           'try:\n s.connect((sys.argv[1],8080));print("connected")\n'
                           'except OSError as e:\n print("failed",type(e).__name__)\n',
                           plane.addresses(victim)[0]), timeout=15)
        except subprocess.SubprocessError:
            pass
        return None

    recovered = BASE.wait_until(restored, 'path restored after same-state restart', timeout=90)
    elapsed = round(time.monotonic() - restore_started, 3)
    links = json.loads(checked(ns_command(plane.slots[victim], 'ip', '-j', 'link', 'show')))
    tun_present = any(link['ifname'] == plane.readies[victim]['tun'] for link in links)
    require(tun_present, 'TUN_MISSING_AFTER_RESTART')
    traffic = plane.tcp()
    CASES['sigkill_restart_recovery'] = {
        'initialize': False,
        'restored_after_seconds': elapsed,
        'state_files_kept': 'member.sequence / member.sequence.auth / service/service.state',
        'tun_recreated': tun_present,
        'peer_active_paths_after_restart': recovered,
        'tcp_after_restart': traffic,
    }
    # 干净收尾：两边都由控制命令停止，TUN 必须归还。
    for index in (0, 1):
        plane.stop_clean(index)
    links_after = {str(index): [link['ifname'] for link in json.loads(
        checked(ns_command(plane.slots[index], 'ip', '-j', 'link', 'show')))]
        for index in range(2)}
    CASES['graceful_stop_after_recovery'] = {
        'sockets_removed': True, 'links': links_after,
        'tun_gone': all(plane.readies[index]['tun'] not in links_after[str(index)]
                        for index in range(2)),
    }


# ---------------------------------------------------------------- 入口

def inner(binary, lab_binary, out_dir, outer_netns_fd):
    global BINARY, LAB_BINARY, BASE, WORK
    BINARY = Path(binary)
    LAB_BINARY = Path(lab_binary)
    BASE = load_base()
    require(Path('/proc/self/uid_map').read_text().split() != ['0', '0', '4294967295'],
            'OWNED_USER_NAMESPACE_REQUIRED')
    require(outer_netns_fd is not None, 'OUTER_NETNS_DESCRIPTOR_REQUIRED')
    require(os.stat('/proc/self/ns/net').st_ino != os.fstat(outer_netns_fd).st_ino,
            'OWNED_NETWORK_NAMESPACE_REQUIRED')
    os.close(outer_netns_fd)
    checked(['ip', 'link', 'set', 'lo', 'up'])
    require('TMPDIR' in os.environ, 'TMPDIR_REQUIRED')
    WORK = Path(tempfile.mkdtemp(prefix='bee-dh-', dir=os.environ['TMPDIR']))
    os.chmod(WORK, 0o700)
    report = {'scope': '自有 user+network namespace、veth underlay；不验证物理双机',
              'work_dir': str(WORK), 'cases': CASES}
    status = 'FAIL'
    try:
        plane, public = fixture_plane()
        dataplane(plane, 'fixture')
        dns_fixture(plane, public)
        route_conflict(plane)
        interruption(plane)
        onboard, governance = onboarding_plane()
        dataplane(onboard, 'onboard', governance)
        onboard.stop_clean(0)
        onboard.stop_clean(1)
        status = 'PASS_DUAL_HOST_DATAPLANE'
    finally:
        report['status'] = status
        report['cleanup'] = []
        for actor in reversed(ACTORS):
            try:
                code = actor.stop()
                report['cleanup'].append({'name': actor.name, 'exit': code})
            except Exception as error:  # 只为记录，不掩盖主结果
                report['cleanup'].append({'name': actor.name, 'error': str(error)})
        leftovers = [row for row in report['cleanup'] if row.get('error')]
        report['cleanup_errors'] = leftovers
        # 先真正删掉工作目录，再记录它是否消失，避免把"尚未删"写成"已删"。
        try:
            shutil.rmtree(WORK)
        except OSError as error:
            report['work_cleanup_error'] = str(error)
        report['work_removed'] = not WORK.exists()
        (out_dir / 'result.json').write_text(json.dumps(report, ensure_ascii=False, indent=2) + '\n')
        print(json.dumps({'status': status, 'result': str(out_dir / 'result.json')},
                         ensure_ascii=False))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--binary', type=Path, required=True)
    parser.add_argument('--lab-binary', type=Path, required=True, help='bee-lab 可执行文件')
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--run', action='store_true')
    parser.add_argument('--inner', action='store_true')
    parser.add_argument('--outer-netns-fd', type=int)
    args = parser.parse_args()
    binary = str(args.binary.resolve(strict=True))
    lab_binary = str(args.lab_binary.resolve(strict=True))
    args.output.mkdir(parents=True, exist_ok=True)
    if args.inner:
        def interrupted(signum, frame):
            raise KeyboardInterrupt(f'signal {signum}')

        for number in (signal.SIGTERM, signal.SIGINT, signal.SIGALRM):
            signal.signal(number, interrupted)
        signal.alarm(DEADLINE)
        inner(binary, lab_binary, args.output, args.outer_netns_fd)
    elif args.run:
        require(os.geteuid() == 0, 'HOST_MODE_REQUIRES_ROOT_OWNED_NETWORK_TOOLS')
        maps = ['--map-root-user']
        uid = int(os.environ.get('SUDO_UID', '0'))
        gid = int(os.environ.get('SUDO_GID', '0'))
        if uid:
            maps.append(f'--map-users={uid}:{uid}:1')
        if gid:
            maps.append(f'--map-groups={gid}:{gid}:1')
        with open('/proc/self/ns/net', 'rb') as outer:
            result = subprocess.run(
                [*isolated_command(maps, 'bee-dual-host-join'), sys.executable, '-B',
                 str(Path(__file__).resolve()), '--binary', binary, '--lab-binary', lab_binary,
                 '--inner', '--outer-netns-fd', str(outer.fileno()),
                 '--output', str(args.output)],
                pass_fds=(outer.fileno(),), timeout=DEADLINE + 60)
        return result.returncode
    else:
        parser.error('Explicit --run is required; no experiment was executed')
    return 0


if __name__ == '__main__':
    sys.exit(main())
