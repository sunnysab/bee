#!/usr/bin/env python3
"""Bee 私有 DHT 进程发现与数据面验收。

脚本在自建的 user+network namespace 内运行，需要以 root 启动。两台 host 模式成员各用独立
network namespace 管理 TUN，通过隔离 veth 网络互通。测试夹具公布 loopback UDP 端点，脚本
在隔离 namespace 内用 nftables 地址转换保留这些端点。需要构建 bee 和 bee-lab，
以 `connectivity-dht` feature 构建 bee-lab 的 `dht-private-lab`，并将 TMPDIR 指向短路径。
这不验证物理双机或公网。

工作线只有一条：成员静态配置里没有任何对端端点，两台成员只能通过共享密钥的私有 DHT 记录
找到彼此，完成身份认证、安装邻居与路径，并跑通业务面 UDP 字节回显。负控在同一进程生命周期
内先证明：合规 key 下没有记录时不会成连；foreign key 下有记录时同样不会成连，此时应答方
仍然活着、DHT 里也确有记录。
"""
import argparse
import importlib.util
import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
import tomllib
import traceback
from toml_config import dumps as config_toml
from pathlib import Path
from queue import Empty
from control_protocol import decode, request
from lab_namespace import isolated_command

DEADLINE = 600
ROOT = Path(__file__).resolve().parent.parent
LAB = ROOT / 'scripts/netns-tcp-lab.py'
TICKET_LEN = 163
SECRET_LEN = 74
UNDERLAY = ('10.217.0.1', '10.217.0.2', '10.217.0.3')
# 只采集发现、认证和路径建立相关的计数。
MONITORED = (
    'dht_lookup_attempts_total',
    'dht_announce_attempts_total',
    'dht_bootstrap_failures_total',
    'discovery_candidates_authenticated_total',
    'discovery_candidates_rejected_total',
    'dial_timeouts_total',
    'candidate_to_path_success_total',
)
CASES = {}
ACTORS = []
WORK = None
BINARY = None
BASE = None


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


def publish(router, command, timeout=60):
    """向 router 发一条 publish；fixture 一次发布可能明显超过 base Actor.command 的 20 秒。"""
    started = time.monotonic()
    router.process.stdin.write(json.dumps(command) + '\n')
    router.process.stdin.flush()
    event = router.wait('published', timeout=timeout)
    elapsed = time.monotonic() - started
    return event, elapsed


def load_base():
    spec = importlib.util.spec_from_file_location('dht_proc_base', LAB)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as holder:
        holder.bind(('127.0.0.1', 0))
        return holder.getsockname()[1]


def free_ports(count, attempts=32):
    ports = []
    for _ in range(attempts):
        if len(ports) == count:
            break
        port = free_port()
        if port not in ports:
            ports.append(port)
    require(len(ports) == count, 'PORT_RESERVATION_FAILED')
    return ports


def profile(network, roots, bootstrap_public, bootstrap_ticket, bind, dht_bootstrap, alias):
    # bootstrap_endpoints 故意省略：本用例不提供任何静态对端候选地址。
    return {
        'alias': alias,
        'network': network,
        'authorities': roots,
        'bootstrap': {'public': bootstrap_public, 'ticket_file': bootstrap_ticket},
        'bind': [bind],
        'scope': 'loopback',
        'dht_bootstrap': dht_bootstrap,
    }


def mode_of(path):
    return oct(path.stat().st_mode & 0o777)


# ---------------------------------------------------------------- 网络与进程

def member_namespaces(ports, bootstrap):
    rows = []
    checked(['ip', 'link', 'add', 'bee-underlay', 'type', 'bridge'])
    checked(['ip', 'address', 'add', UNDERLAY[2] + '/24', 'dev', 'bee-underlay'])
    checked(['ip', 'link', 'set', 'bee-underlay', 'up'])
    checked(['sysctl', '-qw', 'net.ipv4.conf.bee-underlay.route_localnet=1'])
    routers = '{' + ','.join(endpoint.rsplit(':', 1)[1] for endpoint in bootstrap) + '}'
    install_nat([], [
        f'add rule ip bee_test pre ip daddr {UNDERLAY[2]} udp dport {routers} '
        'dnat to 127.0.0.1',
    ])
    for index in range(2):
        actor = BASE.Actor(['unshare', '--net', '--', sys.executable, '-B', str(LAB), '--hold', str(DEADLINE)],
                           WORK, f'dht-netns-{index}')
        ACTORS.append(actor)
        row = actor.wait()
        rows.append(row)
        local, peer = UNDERLAY[index], UNDERLAY[1 - index]
        iface = f'under{index}'
        checked(['ip', 'link', 'add', iface, 'type', 'veth', 'peer', 'name', 'eth0',
                 'netns', str(row['pid'])])
        checked(['ip', 'link', 'set', iface, 'master', 'bee-underlay'])
        checked(['ip', 'link', 'set', iface, 'up'])
        for argv in (['ip', 'link', 'set', 'lo', 'up'],
                     ['ip', 'address', 'add', local + '/24', 'dev', 'eth0'],
                     ['ip', 'link', 'set', 'eth0', 'up'],
                     # Mesh 按监听地址绑定设备。仅在自建成员 netns 内让 veth 持有
                     # 夹具公布的地址，否则即使 DNAT 成功，握手包仍从 lo 发出。
                     ['ip', 'address', 'del', '127.0.0.1/8', 'dev', 'lo'],
                     ['ip', 'address', 'add', '127.0.0.1/32', 'dev', 'eth0'],
                     ['sysctl', '-qw', 'net.ipv4.conf.eth0.route_localnet=1']):
            checked(ns_command(row, *argv))
        install_nat(ns_command(row), [
            f'add rule ip bee_test out ip daddr 127.0.0.1 udp dport {routers} '
            f'dnat to {UNDERLAY[2]}',
            f'add rule ip bee_test out ip daddr 127.0.0.1 udp dport {ports[1 - index]} '
            f'dnat to {peer}',
            f'add rule ip bee_test post oifname "eth0" ip saddr 127.0.0.1 snat to {local}',
            f'add rule ip bee_test pre ip daddr {local} udp dport {ports[index]} '
            'dnat to 127.0.0.1',
            f'add rule ip bee_test in ip saddr {peer} udp dport {ports[index]} '
            'snat to 127.0.0.1',
        ])
    require(rows[0]['inode'] != rows[1]['inode'], 'MEMBER_NETNS_DUPLICATE')
    return rows


def install_nat(prefix, rules):
    # 转换只用于私有 fixture 的 UDP underlay；业务 IP 包仍通过 Bee 自己的 TUN。
    commands = ['add table ip bee_test']
    for name, hook, priority in (
        ('pre', 'prerouting', 'dstnat'), ('out', 'output', 'dstnat'),
        ('post', 'postrouting', 'srcnat'), ('in', 'input', 'srcnat'),
    ):
        commands.append(f'add chain ip bee_test {name} '
                        f'{{ type nat hook {hook} priority {priority}; }}')
    result = subprocess.run([*prefix, 'nft', '-f', '-'], text=True, capture_output=True,
                            input='\n'.join([*commands, *rules]) + '\n', timeout=20)
    require(result.returncode == 0, 'DHT_UNDERLAY_NAT:' + result.stderr)


def ns_command(row, *argv):
    return BASE.ns_command(row, *argv)


class Plane:
    """两台真实 host 模式成员；只从共享私有 DHT 获得对端端点。"""

    def __init__(self, public, bootstrap, ports, directories):
        self.public = public
        self.bootstrap = bootstrap
        self.ports = ports
        self.directories = directories
        self.slots = []
        self.configs = {}
        self.daemons = {}
        self.readies = {}

    def start_namespaces(self):
        self.slots = member_namespaces(self.ports, self.bootstrap)

    def write_config(self, index):
        member = self.public['members'][index]
        directory = self.directories[index]
        config = {
            'identity_file': str(directory / 'identity'),
            'ticket_file': member['ticket_file'],
            'roots': self.public['roots'],
            'state_dir': str(directory / 'state'),
            'bind': [f'127.0.0.1:{self.ports[index]}'],
            'bootstraps': [],
            'management': member['management'],
            'initialize': True,
            'control_socket': str(WORK / f'control-{index}.sock'),
            'connectivity': {
                'dht': {
                    'secret_file': str(directory / 'discovery.secret'),
                    'seeds_file': str(directory / 'discovery.seeds'),
                    'bootstrap': self.bootstrap,
                    'announce': False,
                },
            },
        }
        path = directory / 'member.toml'
        write_toml(path, config)
        self.configs[index] = config
        return config, path

    def start(self, index):
        path = self.directories[index] / 'member.toml'
        actor = BASE.Actor(ns_command(self.slots[index], 'sh', '-c', 'exec "$@" </dev/null',
                                      'dht-process-check', str(BINARY), 'member', 'run', '--json',
                                      '--mode', 'host', str(path)), WORK, f'dht-member-{index}')
        ACTORS.append(actor)
        actor.process.stdin.close()
        try:
            ready = actor.wait('ready', timeout=60)
        except (RuntimeError, OSError, Empty) as error:
            raise RuntimeError(f'MEMBER_STARTUP:{index}:{error}:'
                               + Path(actor.stderr.name).read_text()) from error
        require(actor.process.poll() is None, f'MEMBER_EXITED_AFTER_READY:{index}')
        require(ready['mode'] == 'host' and ready['tun'] == 'bee', f'READY_HOST_TUN:{index}')
        require(os.stat(f'/proc/{actor.process.pid}/ns/net').st_ino == self.slots[index]['inode'],
                f'MEMBER_NETNS_MISMATCH:{index}')
        require(os.readlink(f'/proc/{actor.process.pid}/fd/0') == '/dev/null',
                f'DAEMON_STDIN_NOT_DEVNULL:{index}')
        self.daemons[index] = actor
        self.readies[index] = ready
        return ready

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

    def status(self, index):
        return self.control(index, 'local.status', 'status')

    def wait_control(self, timeout=20):
        """有界等待两侧控制 socket 都能应答，确认成员已进入处理循环。"""
        started = time.monotonic()
        last = None
        while True:
            try:
                return [self.status(index) for index in range(2)]
            except (RuntimeError, ValueError) as error:
                last = error
                if time.monotonic() >= started + timeout:
                    raise last
                time.sleep(0.2)

    def stats(self, index):
        """一条 `stats --json`；返回文档、需要的计数器与那一行原文。"""
        socket_path = self.configs[index]['control_socket']
        raw = checked([str(BINARY), 'member', 'stats', '--json', '--socket', socket_path])
        lines = [line for line in raw.splitlines() if line.strip()]
        require(len(lines) == 1, f'STATS_NOT_SINGLE_LINE:{index}')
        document = json.loads(lines[0])
        require(document.get('schema') == 'bee.stats.v1', f'STATS_SCHEMA:{index}')
        require(document.get('statistics_error') is None,
                f'STATS_STATISTICS_UNAVAILABLE:{index}')
        require('counters' in document, f'STATS_COUNTERS_MISSING:{index}')
        require(document['members'] == 2, f'STATS_MEMBERS:{index}')
        values = {row['name']: row['value'] for row in document['counters']}
        missing = [name for name in MONITORED if name not in values]
        require(not missing, f'STATS_COUNTER_MISSING:{index}:{",".join(missing)}')
        return document, values, lines[0]

    def observe(self, index):
        """一次只读采样：DHT 是否启用、lookup 次数、邻居、可达行与关键计数。"""
        status = self.status(index)
        stats, counters, _ = self.stats(index)
        connectivity = status['connectivity']['dht']
        return {
            'dht_enabled': connectivity['enabled'],
            'dht': connectivity,
            'drops': {item['name']: item['value'] for item in stats.get('drops', []) if item['value']},
            'lookup_attempts': counters['dht_lookup_attempts_total'],
            'neighbors': status['diagnostics']['neighbors'],
            'reachable': status['diagnostics']['reachable'],
            'counters': {name: counters[name] for name in MONITORED},
        }

    def observe_both(self):
        return {index: self.observe(index) for index in range(2)}

    def inspect(self, index, peer):
        socket_path = self.configs[index]['control_socket']
        text = checked([str(BINARY), 'member', 'show', peer, '--socket', socket_path])
        route_lines = [line.strip() for line in text.splitlines()
                       if line.split() == ['已安装路由', '直连']]
        require(route_lines, f'SHOW_WITHOUT_ROUTE:{index}')
        _, _, line = self.stats(index)
        return {'route_lines': route_lines, 'stats_line': line}

    def addresses(self, index):
        ready = self.readies[index]
        return ready['node_ipv4'], ready['node_ipv6']

    def stop_clean(self, index):
        reply = self.control(index, 'local.stop', 'stopped')
        try:
            code = self.daemons[index].process.wait(timeout=20)
        except subprocess.TimeoutExpired:
            raise RuntimeError(f'DAEMON_STOP_DEADLINE:{index}') from None
        require(code == 0, f'NONZERO_GRACEFUL_EXIT:{index}:{code}')
        require(not Path(self.configs[index]['control_socket']).exists(),
                f'SOCKET_NOT_REMOVED:{index}')
        links = json.loads(checked(ns_command(self.slots[index], 'ip', '-j', 'link', 'show')))
        tun = self.readies[index]['tun']
        require(all(link['ifname'] != tun for link in links), f'TUN_NOT_RELEASED:{index}')
        return {'index': index, 'stop_event': reply.get('event'), 'exit': code,
                'control_socket_removed': True, 'tun_released': True}


# ---------------------------------------------------------------- 固定输入

def fixture():
    directory = WORK / 'fixture'
    checked([str(LAB_BINARY), 'fixture', str(directory), '2'])
    public = json.loads((directory / 'public.json').read_text())
    require(public['authority_private_exported'] is False, 'FIXTURE_EXPORTED_AUTHORITY')
    require(len(public['members']) == 2, 'FIXTURE_MEMBER_COUNT')
    require(public['members'][0]['node'] != public['members'][1]['node'],
            'FIXTURE_NODE_COLLISION')
    return public


def prepare(public, bootstrap, ports):
    """身份、profile、discovery 材料与共享 secret；不写任何成员连接配置。"""
    members = public['members']
    network = public['network']
    directories = []
    profiles = []
    for index, member in enumerate(members):
        directory = WORK / f'node{index}'
        directory.mkdir(mode=0o700)
        os.chmod(directory, 0o700)
        identity = directory / 'identity'
        shutil.copyfile(member['identity_file'], identity)
        os.chmod(identity, 0o600)
        state = directory / 'state'
        state.mkdir(mode=0o700)
        os.chmod(state, 0o700)
        path = WORK / f'profile-{index}.toml'
        write_toml(path, profile(network, public['roots'], members[1 - index]['public'],
                                 members[1 - index]['ticket_file'],
                                 f'127.0.0.1:{ports[index]}', bootstrap,
                                 f'dht-proc-node{index}'))
        parsed = tomllib.loads(path.read_text(encoding='utf-8'))
        require('bootstrap_endpoints' not in parsed,
                f'PROFILE_HAS_BOOTSTRAP_ENDPOINTS:{index}')
        require(parsed['bootstrap']['public'] == members[1 - index]['public'],
                f'PROFILE_BOOTSTRAP_PUBLIC:{index}')
        require(mode_of(path) == '0o600', f'PROFILE_MODE:{index}')
        discovered = json.loads(checked([str(BINARY), 'member', 'discovery', '--json', str(path),
                                         str(directory)]))
        require(discovered['event'] == 'discovery_ready', f'DISCOVERY_EVENT:{index}')
        require(discovered['network'] == network, f'DISCOVERY_NETWORK:{index}')
        require(discovered['bootstrap'] == bootstrap, f'DISCOVERY_BOOTSTRAP:{index}')
        require(all(endpoint.startswith('127.0.0.1:') for endpoint in discovered['bootstrap']),
                f'DISCOVERY_BOOTSTRAP_NOT_LOOPBACK:{index}')
        require(discovered['announce'] is False, f'DISCOVERY_ANNOUNCE:{index}')
        require(discovered['secret_file'] == str(directory / 'discovery.secret'),
                f'DISCOVERY_SECRET_PATH:{index}')
        require(discovered['seeds_file'] == str(directory / 'discovery.seeds'),
                f'DISCOVERY_SEEDS_PATH:{index}')
        directories.append(directory)
        profiles.append(path)

    # 一份网络 key，三份独立文件：两个 daemon 与 router 的锁互不冲突，查询落在同一 key 上。
    source_path = directories[0] / 'discovery.secret'
    secret = source_path.read_bytes()
    require(len(secret) == SECRET_LEN, 'DISCOVERY_SECRET_LENGTH')
    require(secret[:4] == b'SECR', 'DISCOVERY_SECRET_MAGIC')
    require(secret[4:10] == bytes.fromhex(network), 'DISCOVERY_SECRET_NETWORK')
    copies = [directories[1] / 'discovery.secret', WORK / 'router.secret']
    for path in copies:
        with open(path, 'wb') as out:
            out.write(secret)
        os.chmod(path, 0o600)
    secret_files = [source_path, *copies]
    for path in secret_files:
        require(mode_of(path) == '0o600', f'SECRET_MODE:{path.name}:{mode_of(path)}')
        require(path.read_bytes() == secret, f'SECRET_CONTENT:{path}')
    require(len({path.stat().st_ino for path in secret_files}) == 3,
            'SECRET_FILES_SHARE_INODE')
    require(source_path != copies[0], 'SECRET_COPY_SAME_PATH')

    seeds = []
    for index, directory in enumerate(directories):
        member = members[index]
        peer = members[1 - index]
        ticket = Path(peer['ticket_file']).read_bytes()
        require(len(ticket) == TICKET_LEN, f'FIXTURE_TICKET_LENGTH:{index}')
        path = directory / 'discovery.seeds'
        raw = path.read_bytes()
        require(mode_of(path) == '0o600', f'SEEDS_MODE:{index}')
        require(raw[:4] == b'SEED', f'SEEDS_MAGIC:{index}')
        require(raw[4:10] == bytes.fromhex(network), f'SEEDS_NETWORK:{index}')
        require(raw[10:42] == bytes.fromhex(member['node']), f'SEEDS_OWNER:{index}')
        require(raw[42] == 1, f'SEEDS_TICKET_COUNT:{index}')
        require(raw[43:43 + TICKET_LEN] == ticket, f'SEEDS_PEER_TICKET:{index}')
        require(len(raw) == 43 + TICKET_LEN + 32, f'SEEDS_LENGTH:{index}')
        seeds.append({'owner': member['node'], 'peer': peer['node'], 'tickets': 1,
                      'only_peer_ticket': True, 'bytes': len(raw), 'mode': '0600'})
    require(seeds[0]['owner'] != seeds[1]['owner'], 'SEEDS_OWNER_COLLISION')

    return {
        'directories': directories,
        'profiles': profiles,
        'secret': {'bytes': len(secret), 'files': [str(path) for path in secret_files],
                   'identical': True, 'modes': ['0600', '0600', '0600']},
        'seeds': seeds,
    }


# ---------------------------------------------------------------- 判定

def discovery_evidence(row):
    dht = row['dht']
    fields = ('state', 'querying', 'sequence', 'generation', 'hints_count', 'error')
    result = {key: dht.get(key) for key in ('read_only', 'sequence', 'generation', 'hints_count', 'last_error')}
    for family in ('ipv4', 'ipv6'):
        view = dht.get(family) or {}
        result[family] = {key: view.get(key) for key in fields}
    result['drops'] = row['drops']
    result['counters'] = row['counters']
    return result


def side_evidence(rows):
    return {
        str(index): {
            'dht_enabled': row['dht_enabled'],
            'discovery': discovery_evidence(row),
            'lookup_attempts': row['lookup_attempts'],
            'neighbors': row['neighbors'],
            'reachable': row['reachable'],
            'counters': row['counters'],
        }
        for index, row in rows.items()
    }


def require_no_connection(rows, code):
    """负控断言：没有已认证候选、没有路径、没有邻居，但 DHT 查询确实在跑。"""
    for index, row in rows.items():
        require(row['dht_enabled'] is True, f'{code}_DHT_DISABLED:{index}')
        require(row['lookup_attempts'] >= 1, f'{code}_NO_LOOKUP:{index}')
        # lookup 计数在真正调用前就 +1；只有 bootstrap 零失败才能排除 DHT 打不开。
        require(row['counters']['dht_bootstrap_failures_total'] == 0,
                f'{code}_BOOTSTRAP_FAILURE:{index}')
        require(row['neighbors'] == [], f'{code}_NEIGHBORS:{index}')
        require(all(item['active_paths'] == 0 for item in row['reachable']),
                f'{code}_ACTIVE_PATHS:{index}')
        require(row['counters']['discovery_candidates_authenticated_total'] == 0,
                f'{code}_AUTHENTICATED_CANDIDATE:{index}')
        require(row['counters']['candidate_to_path_success_total'] == 0,
                f'{code}_CANDIDATE_PATH:{index}')


def positive_problems(rows, ports, members):
    """正控判定；返回具体错误码，空列表表示全部满足。"""
    problems = []
    for index in range(2):
        row = rows[index]
        peer = members[1 - index]['node'].lower()
        neighbors = [item for item in row['neighbors'] if item['peer'].lower() == peer]
        if len(neighbors) != 1:
            problems.append(f'POSITIVE_NEIGHBOR_MISSING:{index}')
            continue
        neighbor = neighbors[0]
        counters = row['counters']
        initiator = counters['discovery_candidates_authenticated_total'] >= 1
        allowed = {f'127.0.0.1:{ports[1 - index]}'}
        # 任何一侧的 configured 只允许是对方真实 bind 地址的子集。
        if any(address not in allowed for address in neighbor['configured']):
            problems.append(f'POSITIVE_FOREIGN_CONFIGURED_ENDPOINT:{index}')
        # 只有本轮自己发现并认证候选的一侧才必须完全没有 configured 端点；
        # responder 侧的 configured 来自入站认证 tuple，不是静态配置。
        if initiator and neighbor['configured'] != []:
            problems.append(f'POSITIVE_CONFIGURED_ENDPOINT:{index}')
        if neighbor['hop_epoch_installed'] is not True:
            problems.append(f'POSITIVE_HOP_EPOCH:{index}')
        if f'127.0.0.1:{ports[1 - index]}' not in neighbor['live_endpoints']:
            problems.append(f'POSITIVE_LIVE_ENDPOINT:{index}')
        reachable = [item for item in row['reachable'] if item['peer'].lower() == peer]
        if len(reachable) != 1 or reachable[0]['active_paths'] < 1:
            problems.append(f'POSITIVE_ACTIVE_PATHS:{index}')
        if counters['dht_announce_attempts_total'] != 0:
            problems.append(f'POSITIVE_ANNOUNCE_COUNTER:{index}')
        if counters['dht_bootstrap_failures_total'] != 0:
            problems.append(f'POSITIVE_BOOTSTRAP_FAILURE_COUNTER:{index}')
    # 交叉拨号只会让一侧成为发现拨号的发起方；这两个计数按两侧合计至少为 1。
    totals = counter_totals(rows)
    if totals['discovery_candidates_authenticated_total'] < 1:
        problems.append('POSITIVE_AUTHENTICATED_COUNTER_TOTAL')
    if totals['candidate_to_path_success_total'] < 1:
        problems.append('POSITIVE_PATH_COUNTER_TOTAL')
    return problems


def counter_totals(rows):
    return {
        name: sum(row['counters'][name] for row in rows.values())
        for name in ('discovery_candidates_authenticated_total',
                     'candidate_to_path_success_total')
    }


def udp_ipv4(plane):
    """业务面：成员 1 的 node_ipv4 上回显 1024 字节，客户端在成员 0 的 netns。"""
    destination = plane.addresses(1)[0]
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
    echo = BASE.Actor(ns_command(plane.slots[1], sys.executable, '-B', '-c', server,
                                 destination), WORK, 'dht-udp-ipv4')
    ACTORS.append(echo)
    port = echo.wait('udp_ready')['port']
    result = json.loads(checked(ns_command(plane.slots[0], sys.executable, '-B', '-c', client,
                                           destination, str(port))))
    require(result == {'bytes': 1024, 'exact': True}, 'UDP_ECHO_INCOMPLETE')
    require(echo.wait('udp_echoed')['bytes'] == 1024, 'UDP_SERVER_INCOMPLETE')
    require(echo.process.wait(timeout=5) == 0, 'UDP_SERVER_FAILED')
    return {'destination': destination, 'server_namespace': 'member-1', 'bytes': 1024,
            'exact': True, 'server_event_bytes': 1024}


# ---------------------------------------------------------------- 入口

def inner(binary, lab_binary, router, out_dir, outer_netns_fd):
    global BINARY, LAB_BINARY, BASE, WORK
    BINARY = Path(binary)
    LAB_BINARY = Path(lab_binary)
    BASE = load_base()
    require(Path('/proc/self/uid_map').read_text().split() != ['0', '0', '4294967295'],
            'OWNED_USER_NAMESPACE_REQUIRED')
    require(outer_netns_fd is not None, 'OUTER_NETNS_DESCRIPTOR_REQUIRED')
    require(os.readlink(f'/proc/self/fd/{outer_netns_fd}').startswith('net:['),
            'OUTER_NETNS_DESCRIPTOR_REQUIRED')
    outer_inode = os.fstat(outer_netns_fd).st_ino
    current_inode = os.stat('/proc/self/ns/net').st_ino
    require(current_inode != outer_inode, 'OWNED_NETWORK_NAMESPACE_REQUIRED')
    os.close(outer_netns_fd)
    checked(['ip', 'link', 'set', 'lo', 'up'])
    require('TMPDIR' in os.environ, 'TMPDIR_REQUIRED')
    require(os.path.isabs(os.environ['TMPDIR']), 'TMPDIR_NOT_ABSOLUTE')
    WORK = Path(tempfile.mkdtemp(prefix='bee-dht-', dir=os.environ['TMPDIR']))
    os.chmod(WORK, 0o700)
    report = {
        'scope': '自有 user+network namespace、veth underlay、私有 DHT fixture；不验证物理双机或公网',
        'namespace': {
            'uid_map': Path('/proc/self/uid_map').read_text().split(),
            'netns_inode': current_inode,
            'outer_netns_inode': outer_inode,
            'work_dir_mode': mode_of(WORK),
        },
        'work_dir': str(WORK),
        'daemons': [],
        'cases': CASES,
    }
    status = 'FAIL'
    try:
        public = fixture()
        report['network'] = public['network']
        report['members'] = [{'node': member['node'], 'ipv4': member['ipv4'],
                              'ipv6': member['ipv6']} for member in public['members']]
        members = public['members']

        router_actor = BASE.Actor([router], WORK, 'dht-router')
        ACTORS.append(router_actor)
        ready = router_actor.wait('router_ready', timeout=60)
        require(ready.get('scope') == 'loopback-fixture', 'ROUTER_SCOPE')
        bootstrap = ready.get('bootstrap')
        require(isinstance(bootstrap, list) and 1 <= len(bootstrap) <= 4,
                'ROUTER_BOOTSTRAP')
        for endpoint in bootstrap:
            require(isinstance(endpoint, str) and endpoint.startswith('127.0.0.1:'),
                    f'ROUTER_BOOTSTRAP_NOT_LOOPBACK:{endpoint}')
            port = endpoint.rsplit(':', 1)[1]
            require(port.isdigit() and int(port) > 0, f'ROUTER_BOOTSTRAP_PORT:{endpoint}')
        report['router_bootstrap'] = bootstrap

        ports = free_ports(2)
        require(ports[0] != ports[1], 'PORT_COLLISION')
        report['ports'] = ports
        materials = prepare(public, bootstrap, ports)
        directories = materials['directories']

        plane = Plane(public, bootstrap, ports, directories)
        plane.start_namespaces()
        configs = {}
        for index in range(2):
            configs[index], member_path = plane.write_config(index)
            require(configs[index]['bootstraps'] == [],
                    f'MEMBER_BOOTSTRAP_NOT_EMPTY:{index}')
            require(configs[index]['connectivity']['dht']['announce'] is False,
                    f'MEMBER_ANNOUNCE:{index}')
            require(configs[index]['connectivity']['dht']['bootstrap'] == bootstrap,
                    f'MEMBER_DHT_BOOTSTRAP:{index}')
            require(mode_of(member_path) == '0o600', f'MEMBER_CONFIG_MODE:{index}')
            require(mode_of(directories[index] / 'state') == '0o700',
                    f'STATE_DIR_MODE:{index}')

        CASES['static_configuration_without_endpoints'] = {
            'profile_fields': ['alias', 'network', 'authorities', 'bootstrap', 'bind',
                               'scope', 'dht_bootstrap'],
            'profile_bootstrap_endpoints': 'omitted',
            'profile_bootstrap': 'the peer public key and ticket file only',
            'member_bootstraps': [configs[index]['bootstraps'] for index in range(2)],
            'member_bind': [configs[index]['bind'][0] for index in range(2)],
            'dht_bootstrap': bootstrap,
            'dht_announce': False,
            'dht_secret': materials['secret'],
            'dht_seeds': materials['seeds'],
            'file_modes': {
                'work_dir': report['namespace']['work_dir_mode'],
                'identity': [mode_of(directories[index] / 'identity') for index in range(2)],
                'profile': [mode_of(materials['profiles'][index]) for index in range(2)],
                'member_json': [mode_of(directories[index] / 'member.toml')
                                for index in range(2)],
                'state_dir': [mode_of(directories[index] / 'state') for index in range(2)],
            },
        }

        for index in range(2):
            ready = plane.start(index)
            report['daemons'].append({
                'index': index,
                'bind': ready['bind'],
                'mode': ready['mode'],
                'netns_inode': plane.slots[index]['inode'],
                'tun': ready['tun'],
                'stdin': '/dev/null',
                'node_ipv4': ready['node_ipv4'],
                'node_ipv6': ready['node_ipv6'],
            })
        plane.wait_control()

        # 负控前置：DHT 查询必须真的开始，否则“没有记录”没有意义。
        started = time.monotonic()
        rows = None
        while True:
            rows = plane.observe_both()
            if all(row['dht_enabled'] is True and row['lookup_attempts'] >= 1
                   for row in rows.values()):
                break
            if time.monotonic() >= started + 60:
                CASES['negative_no_compliant_record'] = {'deadline_snapshot': side_evidence(rows)}
                raise RuntimeError('DHT_LOOKUP_DEADLINE')
            time.sleep(1)
        lookup_elapsed = time.monotonic() - started

        # 没有任何合规记录时：等过一个请求超时窗口，两侧都不能成连。
        waited_started = time.monotonic()
        time.sleep(10)
        rows = plane.observe_both()
        require_no_connection(rows, 'NEGATIVE')
        CASES['negative_no_compliant_record'] = {
            'records_published': False,
            'lookup_started_seconds': round(lookup_elapsed, 3),
            'waited_seconds': round(time.monotonic() - waited_started, 3),
            'per_side': side_evidence(rows),
            'assertions': {
                'dht_enabled': True,
                'lookup_attempts_at_least_1': True,
                'neighbors_empty': True,
                'active_paths_zero': True,
                'authenticated_candidates_zero': True,
                'candidate_paths_zero': True,
                'bootstrap_failures_zero': True,
            },
        }

        # foreign key 负控：应答方活着、DHT 里也确有记录，但不在合规 key 下。
        # 先记下两侧当前的 lookup 计数：foreign 记录只有被一次新查询真正覆盖才算测到。
        baseline_rows = plane.observe_both()
        lookup_before = {index: row['lookup_attempts']
                         for index, row in baseline_rows.items()}
        foreign_reply, foreign_publish_seconds = publish(router_actor, {
            'op': 'publish',
            'secret': str(WORK / 'router.secret'),
            'network': public['network'],
            'ports': ports,
            'foreign': True,
        }, timeout=60)
        require(foreign_reply.get('verified') is True,
                'ROUTER_FOREIGN_NOT_VERIFIED:' + str(foreign_reply.get('reason')))
        require(foreign_reply.get('compliant') is False, 'ROUTER_FOREIGN_CLAIMED_COMPLIANT')

        # 最多等 90 秒，直到两侧都开始了一次新 lookup（LOOKUP_PERIOD_MS=60s）。
        coverage_started = time.monotonic()
        coverage_deadline = coverage_started + 90
        while True:
            covered_rows = plane.observe_both()
            if all(row['lookup_attempts'] > lookup_before[index]
                   for index, row in covered_rows.items()):
                break
            if time.monotonic() >= coverage_deadline:
                CASES['negative_foreign_key'] = {
                    'publish': foreign_reply,
                    'publish_seconds': round(foreign_publish_seconds, 3),
                    'lookup_attempts_before': lookup_before,
                    'lookup_attempts_at_deadline': {
                        index: row['lookup_attempts']
                        for index, row in covered_rows.items()},
                    'covered_lookup': False,
                    'deadline_snapshot': side_evidence(covered_rows),
                }
                raise RuntimeError('FOREIGN_LOOKUP_DEADLINE')
            time.sleep(1)
        coverage_elapsed = time.monotonic() - coverage_started
        lookup_after = {index: row['lookup_attempts']
                        for index, row in covered_rows.items()}

        # 新 lookup 出现后，再等过一个请求超时窗口（2 秒）与发布窗口，才采样。
        waited_started = time.monotonic()
        time.sleep(10)
        rows = plane.observe_both()
        require_no_connection(rows, 'FOREIGN')
        CASES['negative_foreign_key'] = {
            'publish': foreign_reply,
            'publish_seconds': round(foreign_publish_seconds, 3),
            'lookup_attempts_before': lookup_before,
            'lookup_attempts_at_coverage': lookup_after,
            'lookup_attempts_after': {index: row['lookup_attempts']
                                     for index, row in rows.items()},
            'lookup_coverage_seconds': round(coverage_elapsed, 3),
            'waited_seconds': round(time.monotonic() - waited_started, 3),
            'covered_lookup': True,
            'per_side': side_evidence(rows),
            'assertions': {
                'router_verified': True,
                'new_lookup_after_foreign_publish': True,
                'neighbors_empty': True,
                'active_paths_zero': True,
                'authenticated_candidates_zero': True,
                'candidate_paths_zero': True,
                'bootstrap_failures_zero': True,
            },
        }

        # 正控：合规记录出现后，两侧只靠 DHT 找到彼此。
        CASES['before_publish'] = {str(i): discovery_evidence(row) for i, row in rows.items()}
        changes = CASES['positive_lookup_changes'] = []
        positive_reply, positive_publish_seconds = publish(router_actor, {
            'op': 'publish',
            'secret': str(WORK / 'router.secret'),
            'network': public['network'],
            'ports': ports,
            'foreign': False,
        }, timeout=60)
        require(positive_reply.get('verified') is True,
                'ROUTER_PUBLISH_NOT_VERIFIED:' + str(positive_reply.get('reason')))
        require(positive_reply.get('compliant') is True, 'ROUTER_PUBLISH_NOT_COMPLIANT')
        started = time.monotonic()
        # 正控可能赶上正在进行的一次查询，所以留出两个 60 秒周期以上的窗口。
        deadline = started + 150
        while True:
            rows = plane.observe_both()
            sample = {str(i): discovery_evidence(row) for i, row in rows.items()}
            if not changes or changes[-1]['sides'] != sample:
                changes.append({'seconds': round(time.monotonic() - started, 3), 'sides': sample})
            problems = positive_problems(rows, ports, members)
            if not problems:
                break
            if time.monotonic() >= deadline:
                CASES['positive_dht_discovery'] = {
                    'publish': positive_reply,
                    'publish_seconds': round(positive_publish_seconds, 3),
                    'deadline_snapshot': side_evidence(rows),
                    'counter_totals': counter_totals(rows),
                    'problems': problems,
                }
                raise RuntimeError('POSITIVE_DISCOVERY_DEADLINE:' + problems[0])
            time.sleep(1)
        waited = time.monotonic() - started

        evidence = {}
        discoverers = []
        totals = counter_totals(rows)
        require(totals['discovery_candidates_authenticated_total'] >= 1,
                'POSITIVE_AUTHENTICATED_COUNTER_TOTAL')
        require(totals['candidate_to_path_success_total'] >= 1,
                'POSITIVE_PATH_COUNTER_TOTAL')
        for index in range(2):
            row = rows[index]
            peer = members[1 - index]['node'].lower()
            neighbors = [item for item in row['neighbors'] if item['peer'].lower() == peer]
            reachable = [item for item in row['reachable'] if item['peer'].lower() == peer]
            # positive_problems 已保证选择唯一；这里再断言给出具体错误码。
            require(len(neighbors) == 1, f'POSITIVE_NEIGHBOR_MISSING:{index}')
            require(neighbors[0]['hop_epoch_installed'] is True,
                    f'POSITIVE_HOP_EPOCH:{index}')
            counters = row['counters']
            initiator = counters['discovery_candidates_authenticated_total'] >= 1
            if initiator:
                discoverers.append(index)
            configured = neighbors[0]['configured']
            allowed = [f'127.0.0.1:{ports[1 - index]}']
            # 任何一侧的 configured 都只能是对方真实 bind 地址的子集；别的地址才是静态/外来端点。
            require(all(address in allowed for address in configured),
                    f'POSITIVE_FOREIGN_CONFIGURED_ENDPOINT:{index}')
            # 只有自己发现并认证候选的一侧必须没有 configured 端点；responder 侧允许入站 tuple。
            if initiator:
                require(configured == [], f'POSITIVE_CONFIGURED_ENDPOINT:{index}')
            require(f'127.0.0.1:{ports[1 - index]}' in neighbors[0]['live_endpoints'],
                    f'POSITIVE_LIVE_ENDPOINT:{index}')
            require(len(reachable) == 1 and reachable[0]['active_paths'] >= 1,
                    f'POSITIVE_ACTIVE_PATHS:{index}')
            require(counters['dht_announce_attempts_total'] == 0,
                    f'POSITIVE_ANNOUNCE_COUNTER:{index}')
            require(counters['dht_bootstrap_failures_total'] == 0,
                    f'POSITIVE_BOOTSTRAP_FAILURE_COUNTER:{index}')
            inspected = plane.inspect(index, peer)
            evidence[str(index)] = {
                'peer': peer,
                'discovery_initiator': initiator,
                'configured': configured,
                'configured_allowed_peer_bind': allowed,
                'neighbor': neighbors[0],
                'reachable': reachable[0],
                'counters': counters,
                'show_route_lines': inspected['route_lines'],
                'stats_line': inspected['stats_line'],
            }
        CASES['positive_dht_discovery'] = {
            'publish': positive_reply,
            'publish_seconds': round(positive_publish_seconds, 3),
            'waited_seconds': round(waited, 3),
            'per_side': evidence,
            'discovery_initiators': discoverers,
            'counter_totals': totals,
            'configured_note': 'responder 侧 neighbor.configured 的地址来自入站认证 tuple，'
                               '由 src/lib.rs 的 dynamic add_peer 分支写入，'
                               '不是静态配置；两侧 member.toml 的 bootstraps=[] 已单独断言。',
            'assertions': {
                'hop_epoch_installed': True,
                'discovery_initiator_configured_empty': True,
                'configured_only_peer_bind_addresses': True,
                'live_endpoint_is_peer_loopback_port': True,
                'active_paths_at_least_1': True,
                'authenticated_candidates_at_least_1': True,
                'candidate_paths_at_least_1': True,
                'announce_attempts_zero': True,
                'bootstrap_failures_zero': True,
            },
        }

        # host 模式已按治理状态安装 TUN 地址和对端路由，此处验证实际 UDP 交付。
        CASES['udp_echo_ipv4'] = udp_ipv4(plane)

        stops = [plane.stop_clean(0), plane.stop_clean(1)]
        router_actor.process.stdin.close()
        try:
            router_exit = router_actor.process.wait(timeout=30)
        except subprocess.TimeoutExpired:
            raise RuntimeError('ROUTER_EXIT_DEADLINE') from None
        require(router_exit == 0, f'ROUTER_NONZERO_EXIT:{router_exit}')
        CASES['cleanup'] = {
            'daemons': stops,
            'router_stdin_closed': True,
            'router_exit': router_exit,
            'control_sockets_removed': True,
            'tun_released': True,
        }
        status = 'PASS_DHT_PROC_DATAPLANE'
    except KeyboardInterrupt as error:
        report['reason'] = f'INTERRUPTED:{error}'
    except Exception as error:  # 记录失败码，绝不因清理掩盖主结果
        report['reason'] = type(error).__name__ + ':' + str(error)
        if not isinstance(error, RuntimeError):
            report['traceback'] = traceback.format_exc(limit=8)
    finally:
        signal.alarm(0)
        report['status'] = status
        report['cleanup'] = []
        for actor in reversed(ACTORS):
            try:
                report['cleanup'].append({'name': actor.name, 'exit': actor.stop()})
            except Exception as error:  # 只为记录，不掩盖主结果
                report['cleanup'].append({'name': actor.name, 'error': str(error)})
        report['cleanup_errors'] = [row for row in report['cleanup'] if row.get('error')]
        try:
            shutil.rmtree(WORK)
        except OSError as error:
            report['work_cleanup_error'] = str(error)
            report['cleanup_errors'].append({'work_cleanup_error': str(error)})
        # 先真正删掉工作目录，再记录它是否消失，避免把“尚未删”写成“已删”。
        report['work_removed'] = not WORK.exists()
        # 主流程 PASS 但清理不完整时降级；已有的 FAIL 原因保留，不被覆盖。
        if status == 'PASS_DHT_PROC_DATAPLANE' and (
                report['cleanup_errors'] or not report['work_removed']):
            status = 'FAIL_CLEANUP'
            report['status'] = status
            report['cleanup_downgrade'] = {
                'from': 'PASS_DHT_PROC_DATAPLANE',
                'to': 'FAIL_CLEANUP',
                'cleanup_errors': len(report['cleanup_errors']),
                'work_removed': report['work_removed'],
            }
        (out_dir / 'result.json').write_text(
            json.dumps(report, ensure_ascii=False, indent=2) + '\n')
        print(json.dumps({'status': status, 'result': str(out_dir / 'result.json')},
                         ensure_ascii=False))
    return status


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--binary', type=Path, required=True,
                        help='bee binary under test')
    parser.add_argument('--router', type=Path, required=True,
                        help='local DHT router fixture: prints router_ready and accepts publish')
    parser.add_argument('--lab-binary', type=Path, required=True, help='bee-lab 可执行文件')
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--run', action='store_true')
    parser.add_argument('--inner', action='store_true', help=argparse.SUPPRESS)
    parser.add_argument('--outer-netns-fd', type=int, help=argparse.SUPPRESS)
    args = parser.parse_args()
    binary = str(args.binary.resolve(strict=True))
    lab_binary = str(args.lab_binary.resolve(strict=True))
    router = str(args.router.resolve(strict=True))
    args.output.mkdir(parents=True, exist_ok=True)
    output = args.output.resolve()
    if args.inner:
        def interrupted(signum, frame):
            raise KeyboardInterrupt(f'signal {signum}')

        for number in (signal.SIGTERM, signal.SIGINT, signal.SIGALRM):
            signal.signal(number, interrupted)
        signal.alarm(DEADLINE)
        status = inner(binary, lab_binary, router, output, args.outer_netns_fd)
        return 0 if status.startswith('PASS_') else 1
    if args.run:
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
                [*isolated_command(maps, 'bee-dht-process-check'), sys.executable, '-B',
                 str(Path(__file__).resolve()),
                 '--binary', binary, '--lab-binary', lab_binary, '--router', router,
                 '--inner', '--outer-netns-fd', str(outer.fileno()),
                 '--output', str(output)],
                pass_fds=(outer.fileno(),), timeout=DEADLINE + 60)
        return result.returncode
    parser.error('Explicit --run is required; no experiment was executed')
    return 0


if __name__ == '__main__':
    sys.exit(main())
