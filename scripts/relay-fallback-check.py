#!/usr/bin/env python3
"""隔离三节点 Relay 回退检查。

在脚本自己新建的 user+network namespace 内，用真实内核网络、真实 TUN 和三个真实
`bee member run` 验证：

  1. a↔b 的外层 UDP 被丢弃时，a↔b 的业务仍经 home 中继逐字节交付；
  2. 恢复 a↔b 的外层 UDP 后，路径自动升级为直连；
  3. 再次丢弃后回退中继，再次恢复后回到直连。

每个阶段输出一行 JSON 观测（peer / next_hop / kind / home 中继转发计数 /
a、b 的 wire_sent_data / 业务回显字节数与 exact）。任何断言失败都抛
RuntimeError('RELAY_FALLBACK:...')，不降级为警告。调用者不需要手工加 unshare 参数：
脚本检测到自己不在自有的 user+network namespace 里时，会自己在 unshare 里重跑自己，
并把外层 netns 的 fd 交给子进程复核 inode。需要以 root 启动，使用正式 Bee 和 bee-lab，并将 TMPDIR 指向短路径。
"""
import argparse
import importlib.util
import json
import os
from pathlib import Path
from control_protocol import decode, request
from toml_config import dumps as config_toml
import queue
import select
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time

DEADLINE = 300
HOLD_DEADLINE = 900
HOST_UID_MAP = ['0', '0', '4294967295']
HOME = 0
A = 1
B = 2
ECHO_PORT = 9400
RELAY_COUNTER = 'forwarded_packets_total'
BLOCK_TAG = 'bee_relay_fallback'
BLOCK_CHAIN = 'BEE_RELAY_FB'
ROLES = {HOME: 'home', A: 'a', B: 'b'}
UNDERLAY = ('10.216.0.1', '10.216.0.2', '10.216.0.3')


def require(ok, reason):
    if not ok:
        raise RuntimeError(reason)


def require_relay_delta(phase, expected, delta):
    """中继阶段必须真有转发，直连阶段一个包都不许经 home 中继。"""
    require(isinstance(delta, int) and not isinstance(delta, bool),
            'RELAY_FALLBACK:RELAY_DELTA_MISSING:' + phase)
    if expected == 'relay':
        require(delta > 0, 'RELAY_FALLBACK:RELAY_DELTA_ZERO:' + phase)
    else:
        require(delta == 0, 'RELAY_FALLBACK:DIRECT_USED_RELAY:' + phase)


def require_flows(phase, flows, sender, wanted):
    """这次主动发包那一侧的 flow 绑定必须存在、已解析，且落在本阶段的具体下一跳。

    `sender` 是主动发包的一侧，`wanted` 是本阶段应有的下一跳角色名（中继阶段是 `home`，
    直连阶段是对端本身）。只回包的一侧允许暂时没有条目，不参与判定；反过来，缺少发送侧
    条目、空集合、`next_hop` 未解析都不能通过，直连阶段也不能只靠「不是 home」成立。
    """
    require(isinstance(flows, dict) and sender in flows,
            'RELAY_FALLBACK:FLOW_SENDER_MISSING:' + phase + ':' + sender)
    rows = flows[sender]
    require(isinstance(rows, list),
            'RELAY_FALLBACK:FLOW_SHAPE:' + phase + ':' + sender)
    require(len(rows) > 0,
            'RELAY_FALLBACK:FLOW_MISSING:' + phase + ':' + sender)
    for row in rows:
        require(isinstance(row, dict) and 'next_hop' in row,
                'RELAY_FALLBACK:FLOW_SHAPE:' + phase + ':' + sender + ':' + str(row))
        hop = row['next_hop']
        require(hop is not None,
                'RELAY_FALLBACK:FLOW_HOP_UNRESOLVED:' + phase + ':' + sender
                + ':' + str(row.get('path')))
        require(hop == wanted,
                'RELAY_FALLBACK:FLOW_WRONG_HOP:' + phase + ':' + sender + ':'
                + str(hop) + ':' + wanted)


def checked(argv, timeout=20):
    result = subprocess.run(argv, capture_output=True, text=True, timeout=timeout,
                            stdin=subprocess.DEVNULL)
    require(result.returncode == 0,
            f'RELAY_FALLBACK:COMMAND_FAILED:{argv[0]}:{result.stderr[:1024]}')
    return result.stdout


def run(argv, timeout=20):
    return subprocess.run(argv, capture_output=True, text=True, timeout=timeout,
                          stdin=subprocess.DEVNULL)


def write_toml(path, value):
    with open(path, 'x', opener=lambda name, flags: os.open(name, flags, 0o600)) as out:
        out.write(config_toml(value))


def named_payload(tag):
    """64 字节具名负载，内容带上阶段标记，逐字节比较时可定位。"""
    data = ('relay-fallback:' + tag + '|').encode('ascii').ljust(64, b'.')
    require(len(data) == 64, 'RELAY_FALLBACK:PAYLOAD_SIZE')
    return data


def counter_by_name(document, name):
    snapshot = document.get('snapshot')
    names = document.get('counter_names')
    values = snapshot.get('counters') if isinstance(snapshot, dict) else None
    if isinstance(names, list) and isinstance(values, list) and name in names:
        index = names.index(name)
        if index < len(values) and isinstance(values[index], int) \
                and not isinstance(values[index], bool):
            return values[index]
    return None


def load_base():
    """netns-tcp-lab.py 提供 Actor、ns_command 与固定工作目录写法。"""
    script = Path(__file__).resolve()
    candidates = [Path(__file__).resolve().with_name('netns-tcp-lab.py')]
    for level in range(1, 5):
        root = script
        for _ in range(level):
            root = root.parent
        candidates.append(root / 'scripts' / 'netns-tcp-lab.py')
    for path in candidates:
        if path.is_file():
            spec = importlib.util.spec_from_file_location('relay_fallback_lab', path)
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            return module
    raise RuntimeError('RELAY_FALLBACK:LAB_HELPER_MISSING:'
                       + ','.join(str(path) for path in candidates))


class Blocker:
    """在 a、b 各自的隔离 netns 内阻断对端 UDP，不影响与 home 的流量。"""

    def __init__(self, base, namespaces, ports):
        self.base = base
        self.namespaces = namespaces
        self.ports = ports
        self.nft = shutil.which('nft')
        self.iptables = shutil.which('iptables')
        require(self.nft is not None or self.iptables is not None,
                'RELAY_FALLBACK:FIREWALL_COMMAND_MISSING:nft,iptables')

    @property
    def tool(self):
        return 'nft' if self.nft is not None else 'iptables'

    def _call(self, index, argv, tolerate=False):
        result = run(self.base.ns_command(self.namespaces[index], *argv))
        if not tolerate:
            require(result.returncode == 0,
                    f'RELAY_FALLBACK:FIREWALL_FAILED:{" ".join(argv)}:{result.stderr[:400]}')

    def start(self):
        self.clear()
        for source, target in ((A, B), (B, A)):
            if self.nft is not None:
                self._call(source, [self.nft, 'add', 'table', 'inet', BLOCK_TAG])
                self._call(source, [self.nft, 'add', 'chain', 'inet', BLOCK_TAG, 'output',
                                    '{ type filter hook output priority 0 ; }'])
                self._call(source, [self.nft, 'add', 'rule', 'inet', BLOCK_TAG, 'output',
                                    'udp', 'sport', str(self.ports[source]),
                                    'udp', 'dport', str(self.ports[target]),
                                    'ip', 'saddr', UNDERLAY[source],
                                    'ip', 'daddr', UNDERLAY[target], 'drop'])
            else:
                self._call(source, [self.iptables, '-N', BLOCK_CHAIN])
                self._call(source, [self.iptables, '-I', 'OUTPUT', '-j', BLOCK_CHAIN])
                self._call(source, [self.iptables, '-A', BLOCK_CHAIN, '-p', 'udp',
                                    '-s', UNDERLAY[source], '--sport', str(self.ports[source]),
                                    '-d', UNDERLAY[target], '--dport', str(self.ports[target]),
                                    '-j', 'DROP'])

    def clear(self):
        for index in (A, B):
            if self.nft is not None:
                self._call(index, [self.nft, 'delete', 'table', 'inet', BLOCK_TAG], tolerate=True)
            else:
                self._call(index, [self.iptables, '-D', 'OUTPUT', '-j', BLOCK_CHAIN], tolerate=True)
                self._call(index, [self.iptables, '-F', BLOCK_CHAIN], tolerate=True)
                self._call(index, [self.iptables, '-X', BLOCK_CHAIN], tolerate=True)


ECHO_SERVER = """
import json, socket, sys
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as server:
    server.settimeout(10)
    server.bind((sys.argv[1], int(sys.argv[2])))
    print(json.dumps({'event': 'udp_ready', 'port': server.getsockname()[1]}), flush=True)
    try:
        data, peer = server.recvfrom(2048)
    except TimeoutError:
        print(json.dumps({'event': 'udp_timeout'}), flush=True)
        raise SystemExit(3)
    server.sendto(data, peer)
    print(json.dumps({'event': 'udp_echoed', 'bytes': len(data), 'payload': data.hex()}),
          flush=True)
"""

ECHO_CLIENT = """
import json, socket, sys
payload = bytes.fromhex(sys.argv[3])
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
    client.settimeout(float(sys.argv[4]))
    client.connect((sys.argv[1], int(sys.argv[2])))
    if client.send(payload) != len(payload):
        raise SystemExit(4)
    received = client.recv(2048)
    print(json.dumps({'bytes': len(received), 'exact': received == payload}), flush=True)
"""


def hold(seconds):
    """报告 fixture 子进程的 PID 与 netns inode，再等 stdin 关闭。"""
    require(60 <= seconds <= HOLD_DEADLINE, 'RELAY_FALLBACK:HOLD_DEADLINE')
    print(json.dumps({'pid': os.getpid(), 'inode': os.stat('/proc/self/ns/net').st_ino}),
          flush=True)
    until = time.monotonic() + seconds
    while True:
        left = until - time.monotonic()
        if left <= 0:
            return 1
        ready, _, _ = select.select([sys.stdin], [], [], min(left, 30))
        if ready and not sys.stdin.readline():
            return 0


def owned_namespace():
    """自有 user+network namespace：uid_map 不是整张宿主映射，netns 也与父进程不同。"""
    if Path('/proc/self/uid_map').read_text().split() == HOST_UID_MAP:
        return False
    try:
        parent_inode = os.stat(f'/proc/{os.getppid()}/ns/net').st_ino
    except OSError:
        # 读不到父进程的 netns 就无法证明已隔离，按未隔离处理。
        return False
    return os.stat('/proc/self/ns/net').st_ino != parent_inode


def inner(binary, lab_binary, deadline, outer_netns_fd):
    require(Path('/proc/self/uid_map').read_text().split() != HOST_UID_MAP,
            'RELAY_FALLBACK:OWNED_USER_NAMESPACE_REQUIRED')
    if outer_netns_fd is None:
        # 调用者手工加了 unshare 时没有外层 fd，改用它父进程 netns 的 inode 复核。
        try:
            outer_inode = os.stat(f'/proc/{os.getppid()}/ns/net').st_ino
        except OSError as error:
            raise RuntimeError('RELAY_FALLBACK:OWNED_NETWORK_NAMESPACE_REQUIRED:'
                               f'PARENT_NETNS_UNREADABLE:{error}') from error
    else:
        outer_inode = os.fstat(outer_netns_fd).st_ino
        os.close(outer_netns_fd)
    require(os.stat('/proc/self/ns/net').st_ino != outer_inode,
            'RELAY_FALLBACK:OWNED_NETWORK_NAMESPACE_REQUIRED')
    base = load_base()
    checked(['ip', 'link', 'set', 'lo', 'up'])

    def interrupted(signum, frame):
        raise RuntimeError(f'RELAY_FALLBACK:INTERRUPTED:{signum}')

    for number in (signal.SIGALRM, signal.SIGTERM, signal.SIGINT):
        signal.signal(number, interrupted)
    signal.alarm(deadline)

    script = str(Path(__file__).resolve())
    actors = []
    daemons = {}
    readies = {}
    configs = []
    keepers = []
    holders = []
    blocker = None

    with tempfile.TemporaryDirectory(prefix='bee-relay-') as temporary:
        work = Path(temporary)

        def control(index, method, event=None, params=None):
            result = subprocess.run(
                [binary, 'tools', 'control', '--json', configs[index]['control_socket'],
                 json.dumps(request(method, params))],
                capture_output=True, text=True, timeout=20, stdin=subprocess.DEVNULL)
            require(result.returncode in (0, 3),
                    f'RELAY_FALLBACK:CONTROL_EXIT:{result.returncode}:{result.stderr[:400]}')
            value = decode(json.loads(result.stdout), method)
            refused = value.get('event') == 'command_error'
            require(result.returncode == (3 if refused else 0),
                    f'RELAY_FALLBACK:CONTROL_EXIT_CODE_MISMATCH:{result.returncode}:{value}')
            if event is not None:
                require(value.get('event') == event,
                        f'RELAY_FALLBACK:CONTROL_EVENT:{value}')
            return value

        def status(index):
            return control(index, 'local.status', 'status')

        def name_of(node_id):
            for index, member in enumerate(members):
                if member['node'] == node_id:
                    return ROLES[index]
            return node_id[:16]

        def find_paths(document, peer_node):
            """同一 peer 可能同时存在中继与直连候选路径，全部返回。"""
            scheduler = document.get('scheduler')
            require(isinstance(scheduler, dict), 'RELAY_FALLBACK:SCHEDULER_MISSING')
            rows = scheduler.get('paths')
            require(isinstance(rows, list), 'RELAY_FALLBACK:SCHEDULER_PATHS_MISSING')
            found = []
            for row in rows:
                require(isinstance(row, dict) and 'peer' in row and 'next_hop' in row,
                        f'RELAY_FALLBACK:PATH_SHAPE:{row}')
                if row['peer'] == peer_node:
                    require('kind' in row, f'RELAY_FALLBACK:PATH_KIND_MISSING:{row}')
                    found.append(row)
            return found

        def flow_hops(document, peer_node):
            """业务 flow 实际绑定的 path 与 next_hop。"""
            scheduler = document.get('scheduler')
            if not isinstance(scheduler, dict):
                return []
            rows = {row.get('path'): row for row in (scheduler.get('paths') or [])
                    if isinstance(row, dict)}
            peer_ip = next((m['ipv4'] for m in members if m['node'] == peer_node), None)
            result = []
            for flow in scheduler.get('flows') or []:
                if not isinstance(flow, dict) or flow.get('destination') != peer_ip:
                    continue
                row = rows.get(flow.get('path'))
                result.append({
                    'path': flow.get('path'),
                    'protocol': flow.get('protocol'),
                    'destination_port': flow.get('destination_port'),
                    'next_hop': None if row is None else name_of(row['next_hop']),
                })
            return result

        forwarding = {'value': None}

        def home_relay_forwarded():
            document = control(HOME, 'local.statistics', 'statistics')
            value = counter_by_name(document, RELAY_COUNTER)
            require(isinstance(value, int) and not isinstance(value, bool),
                    'RELAY_FALLBACK:RELAY_COUNTER_MISSING')
            previous = forwarding['value']
            require(previous is None or value >= previous,
                    f'RELAY_FALLBACK:RELAY_COUNTER_REGRESSED:{previous}->{value}')
            forwarding['value'] = value
            return value

        echo_serial = 0

        def exchange(tag, tolerate=False, timeout=20):
            """在 b 的 netns 内启动 UDP 回显，在 a 的 netns 内发送具名负载。"""
            nonlocal echo_serial
            echo_serial += 1
            payload = named_payload(tag)
            before = home_relay_forwarded()
            destination = members[B]['ipv4']
            server = None
            try:
                server = base.Actor(
                    base.ns_command(keepers[B], sys.executable, '-B', '-c', ECHO_SERVER,
                                    destination, str(ECHO_PORT)),
                    work, f'echo-{echo_serial}')
                actors.append(server)
                server.wait('udp_ready', timeout=10)
                result = run(base.ns_command(keepers[A], sys.executable, '-B', '-c', ECHO_CLIENT,
                                             destination, str(ECHO_PORT), payload.hex(),
                                             str(timeout)), timeout=timeout + 10)
                if result.returncode != 0 and not tolerate:
                    for index in (A, B, HOME):
                        document = status(index)
                        print(json.dumps({'role': ROLES[index], 'bridge': document['bridge'],
                                          'mesh': document['mesh'],
                                          'reachable': document['diagnostics']['reachable']},
                                         ensure_ascii=False), file=sys.stderr, flush=True)
                require(result.returncode == 0,
                        f'RELAY_FALLBACK:ECHO_EXIT:{tag}:{result.returncode}:'
                        f'{result.stderr[-400:]}')
                reply = json.loads(result.stdout)
                require(reply.get('bytes') == len(payload),
                        f'RELAY_FALLBACK:ECHO_BYTES:{tag}:{reply}')
                require(reply.get('exact') is True, f'RELAY_FALLBACK:ECHO_MISMATCH:{tag}')
                echoed = server.wait('udp_echoed', timeout=5)
                require(echoed.get('bytes') == len(payload),
                        f'RELAY_FALLBACK:ECHO_SERVER_BYTES:{tag}:{echoed}')
                require(echoed.get('payload') == payload.hex(),
                        f'RELAY_FALLBACK:ECHO_SERVER_MISMATCH:{tag}')
                after = home_relay_forwarded()
                return {'bytes': reply['bytes'], 'exact': reply['exact'],
                        'relay_forwarded_delta': after - before}
            except (RuntimeError, OSError, ValueError, queue.Empty,
                    subprocess.SubprocessError):
                if tolerate:
                    return None
                raise
            finally:
                if server is not None:
                    try:
                        server.process.wait(timeout=10)
                    except subprocess.TimeoutExpired:
                        try:
                            server.stop()
                        except (RuntimeError, OSError, subprocess.SubprocessError):
                            pass
                    try:
                        server.process.stdin.close()
                    except OSError:
                        pass

        def wait_routes(phase, expectations, timeout):
            """轮询 scheduler.paths；等待期间用一次完整回显制造双向业务需求。"""
            started = time.monotonic()
            last_warm = started
            serial = 0
            while True:
                samples = []
                pending = []
                for source, peer, expected in expectations:
                    document = status(source)
                    paths = find_paths(document, members[peer]['node'])
                    flows = flow_hops(document, members[peer]['node'])
                    samples.append({
                        'direction': f'{ROLES[source]}->{ROLES[peer]}',
                        'expected': ROLES[expected],
                        'next_hops': [name_of(row['next_hop']) for row in paths],
                        'kinds': [row['kind'] for row in paths],
                        'flows': flows,
                    })
                    # 路径存在还不够：业务 flow 若仍绑在失效的直连 path 上，
                    # 紧接着的回显会超时，必须等 flow 切到 expected 的 next_hop。
                    stale = [row for row in flows
                             if row['next_hop'] is not None
                             and row['next_hop'] != ROLES[expected]]
                    ready = any(row['next_hop'] == members[expected]['node']
                                for row in paths) and not stale
                    if not ready:
                        pending.append(f'{ROLES[source]}->{ROLES[peer]}')
                if not pending:
                    return samples
                now = time.monotonic()
                if now - started >= timeout:
                    raise RuntimeError('RELAY_FALLBACK:ROUTE_DEADLINE:' + phase + ':'
                                       + ','.join(pending) + ':' + json.dumps(samples))
                if now - last_warm >= 5:
                    last_warm = now
                    serial += 1
                    exchange(f'{phase}-warm-{serial}', tolerate=True, timeout=4)
                time.sleep(1)

        def sample(phase, payload):
            a_document = status(A)
            b_document = status(B)
            forwarded = home_relay_forwarded()
            rows = {'b': find_paths(a_document, members[B]['node']),
                    'a': find_paths(b_document, members[A]['node'])}
            require(all(len(paths) > 0 for paths in rows.values()),
                    'RELAY_FALLBACK:PATH_MISSING:' + phase)
            flows = {'b': flow_hops(a_document, members[B]['node']),
                     'a': flow_hops(b_document, members[A]['node'])}
            for key, document in (('a', a_document), ('b', b_document)):
                mesh = document.get('mesh')
                require(isinstance(mesh, dict) and isinstance(mesh.get('wire_sent_data'), int),
                        'RELAY_FALLBACK:STATUS_MESH_MISSING:' + key)
            record = {
                'phase': phase,
                'home_relay_forwarded': forwarded,
                'relay_forwarded_delta': payload.get('relay_forwarded_delta'),
                'a_wire_sent_data': a_document['mesh']['wire_sent_data'],
                'b_wire_sent_data': b_document['mesh']['wire_sent_data'],
                'payload_bytes': payload['bytes'],
                'exact': payload['exact'],
            }
            for role_name, paths in rows.items():
                for index, row in enumerate(paths):
                    print(json.dumps(dict(record, peer=role_name, candidate_index=index,
                                          peer_id=row['peer'],
                                          next_hop=name_of(row['next_hop']),
                                          next_hop_id=row['next_hop'], kind=row['kind'],
                                          flows=flow_summary(flows[role_name]))),
                          flush=True)
            return rows, flows

        def require_next_hop(phase, rows, expected):
            for role_name, paths in rows.items():
                wanted = members[expected[role_name]]['node']
                require(any(row['next_hop'] == wanted for row in paths),
                        'RELAY_FALLBACK:NEXT_HOP:' + phase + ':' + role_name + ':'
                        + ','.join(name_of(row['next_hop']) for row in paths))

        def flow_summary(rows):
            """按 next_hop 聚合 flow 数量；输出短且能证明实际下一跳。"""
            counts = {}
            for row in rows:
                hop = row['next_hop']
                counts[hop] = counts.get(hop, 0) + 1
            return counts

        def require_flow(phase, flows, expected):
            """A 是本次主动发包的一侧，检查它到 B 的绑定；B 的回显侧允许暂时为空。"""
            require_flows(phase, flows, 'b', 'home' if expected == 'relay' else 'b')

        def stop_daemon(index):
            control(index, 'local.stop', 'stopped')
            require(daemons[index].process.wait(timeout=15) == 0,
                    f'RELAY_FALLBACK:DAEMON_EXIT:{index}')
            require(not Path(configs[index]['control_socket']).exists(),
                    f'RELAY_FALLBACK:SOCKET_NOT_REMOVED:{index}')

        def cleanup():
            errors = []
            for holder in holders:
                try:
                    holder.close()
                except OSError as error:
                    errors.append(f'holder:{error}')
            for index in (B, A, HOME):
                actor = daemons.get(index)
                if actor is None or actor.process.poll() is not None:
                    continue
                try:
                    control(index, 'local.stop', 'stopped')
                    require(actor.process.wait(timeout=15) == 0,
                            f'RELAY_FALLBACK:DAEMON_EXIT:{index}')
                except Exception as error:  # 只为记录，不掩盖主结果
                    errors.append(f'daemon{index}:{type(error).__name__}:{error}')
            if blocker is not None:
                try:
                    blocker.clear()
                except Exception as error:
                    errors.append(f'blocker:{type(error).__name__}:{error}')
            for actor in reversed(actors):
                try:
                    actor.stop()
                except Exception as error:
                    errors.append(f'{actor.name}:{type(error).__name__}:{error}')
            return errors

        failure = None
        try:
            fixture = work / 'fixture'
            checked([lab_binary, 'fixture', str(fixture), '3'], timeout=60)
            public = json.loads((fixture / 'public.json').read_text())
            members = public['members']
            require(public.get('authority_private_exported') is False,
                    'RELAY_FALLBACK:FIXTURE_EXPORTED_AUTHORITY')
            require(len(members) == 3, 'RELAY_FALLBACK:FIXTURE_MEMBER_COUNT')

            # 预留三个独立 loopback UDP 端口，配置写完后立刻释放给 daemon。
            ports = []
            for _ in members:
                holder = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                holder.bind(('127.0.0.1', 0))
                holders.append(holder)
                ports.append(holder.getsockname()[1])
            require(len(set(ports)) == 3, 'RELAY_FALLBACK:PORT_COLLISION')

            # 每个成员在独立 netns 内同时管理 underlay UDP 和 TUN。
            checked(['ip', 'link', 'add', 'bee-underlay', 'type', 'bridge'])
            checked(['ip', 'link', 'set', 'bee-underlay', 'up'])
            for index, address in enumerate(UNDERLAY):
                holder = base.Actor(['unshare', '--net', '--', sys.executable, '-B', script,
                                     '--hold'], work, f'netns-{index}')
                actors.append(holder)
                row = holder.wait(timeout=30)
                keepers.append(row)
                interface = f'under{index}'
                checked(['ip', 'link', 'add', interface, 'type', 'veth', 'peer', 'name', 'eth0',
                         'netns', str(row['pid'])])
                checked(['ip', 'link', 'set', interface, 'master', 'bee-underlay'])
                checked(['ip', 'link', 'set', interface, 'up'])
                for cmd in (['ip', 'link', 'set', 'lo', 'up'],
                            ['ip', 'address', 'add', address + '/24', 'dev', 'eth0'],
                            ['ip', 'link', 'set', 'eth0', 'up']):
                    checked(base.ns_command(row, *cmd))
            require(len({row['inode'] for row in keepers}) == 3,
                    'RELAY_FALLBACK:MEMBER_NETNS_DUPLICATE')

            for index, member in enumerate(members):
                state = work / f'state-{index}'
                state.mkdir(mode=0o700)
                if index == HOME:
                    bootstraps = [
                        {'ticket_file': members[A]['ticket_file'],
                         'endpoints': [f'{UNDERLAY[A]}:{ports[A]}']},
                        {'ticket_file': members[B]['ticket_file'],
                         'endpoints': [f'{UNDERLAY[B]}:{ports[B]}']},
                    ]
                else:
                    bootstraps = [{'ticket_file': members[HOME]['ticket_file'],
                                   'endpoints': [f'{UNDERLAY[HOME]}:{ports[HOME]}']}]
                configs.append({
                    'identity_file': member['identity_file'],
                    'ticket_file': member['ticket_file'],
                    'roots': public['roots'],
                    'state_dir': str(state),
                    'bind': [f'{UNDERLAY[index]}:{ports[index]}'],
                    'initialize': True,
                    'management': member['management'],
                    'bootstraps': bootstraps,
                    'control_socket': str(work / f'control-{index}.sock'),
                })

            # 启动 daemon 前先阻断直连 UDP，只能经中继通信。
            blocker = Blocker(base, keepers, ports)
            blocker.start()
            print(json.dumps({'status': 'blocked_outer_udp', 'tool': blocker.tool,
                              'a_port': ports[A], 'b_port': ports[B]}), flush=True)
            for holder in holders:
                holder.close()
            holders.clear()

            for index in range(3):
                path = work / f'config-{index}.toml'
                write_toml(path, configs[index])
                actor = base.Actor(base.ns_command(
                    keepers[index], 'sh', '-c', 'exec "$@" </dev/null', 'relay-fallback',
                    binary, 'member', 'run', '--json', '--mode', 'host', str(path)), work, f'member-{index}')
                actors.append(actor)
                daemons[index] = actor
                actor.process.stdin.close()
                try:
                    ready = actor.wait('ready', timeout=30)
                except (RuntimeError, OSError, queue.Empty) as error:
                    raise RuntimeError(f'RELAY_FALLBACK:MEMBER_STARTUP:{index}:{error}:'
                                       + Path(actor.stderr.name).read_text()) from error
                require(actor.process.poll() is None,
                        f'RELAY_FALLBACK:MEMBER_EXITED_AFTER_READY:{index}')
                require(ready['mode'] == 'host' and ready['tun'] == 'bee',
                        f'RELAY_FALLBACK:READY_HOST_TUN:{index}')
                require(os.stat(f'/proc/{actor.process.pid}/ns/net').st_ino == keepers[index]['inode'],
                        f'RELAY_FALLBACK:MEMBER_NETNS_MISMATCH:{index}')
                require(ready.get('node_ipv4') == members[index]['ipv4'],
                        f'RELAY_FALLBACK:NODE_IPV4_MISMATCH:{index}')
                require(ready.get('node_ipv6') == members[index]['ipv6'],
                        f'RELAY_FALLBACK:NODE_IPV6_MISMATCH:{index}')
                readies[index] = ready

            # host 模式按治理状态自动安装本机地址和对端路由。
            # 双向中继都就绪后才发首个业务请求，避免把反向路径尚未建立误报为丢包。
            wait_routes('blocked_initial', [(A, B, HOME), (B, A, HOME)], 90)
            payload = exchange('blocked_initial')
            wait_routes('blocked_initial_reverse', [(A, B, HOME), (B, A, HOME)], 30)
            rows, flows = sample('blocked_initial', payload)
            require_relay_delta('blocked_initial', 'relay',
                               payload['relay_forwarded_delta'])
            require_next_hop('blocked_initial', rows, {'b': HOME, 'a': HOME})
            require_flow('blocked_initial', flows, 'relay')
            require(forwarding['value'] > 0, 'RELAY_FALLBACK:RELAY_COUNTER_ZERO')

            # 2. 恢复 a↔b 外层 UDP：路径自动升级为直连。
            blocker.clear()
            wait_routes('restored_direct', [(A, B, B), (B, A, A)], 90)
            payload = exchange('restored_direct')
            rows, flows = sample('restored_direct', payload)
            require_relay_delta('restored_direct', 'direct',
                               payload['relay_forwarded_delta'])
            require_next_hop('restored_direct', rows, {'b': B, 'a': A})
            require_flow('restored_direct', flows, 'direct')

            # 3. 再次阻断：回退中继。
            blocker.start()
            wait_routes('blocked_again', [(A, B, HOME), (B, A, HOME)], 90)
            payload = exchange('blocked_again')
            rows, flows = sample('blocked_again', payload)
            require_relay_delta('blocked_again', 'relay', payload['relay_forwarded_delta'])
            require_next_hop('blocked_again', rows, {'b': HOME, 'a': HOME})
            require_flow('blocked_again', flows, 'relay')

            # 4. 再次恢复：回到直连。
            blocker.clear()
            wait_routes('restored_direct_again', [(A, B, B), (B, A, A)], 90)
            payload = exchange('restored_direct_again')
            rows, flows = sample('restored_direct_again', payload)
            require_relay_delta('restored_direct_again', 'direct',
                               payload['relay_forwarded_delta'])
            require_next_hop('restored_direct_again', rows, {'b': B, 'a': A})
            require_flow('restored_direct_again', flows, 'direct')

            # 干净收尾：控制通道停 daemon，TUN 必须归还，阻断规则显式删除。
            for index in (A, B, HOME):
                stop_daemon(index)
            for index in range(3):
                links = json.loads(checked(base.ns_command(keepers[index], 'ip', '-j', 'link',
                                                           'show')))
                require(all(link['ifname'] != readies[index]['tun'] for link in links),
                        f'RELAY_FALLBACK:TUN_NOT_RELEASED:{index}')
            blocker.clear()
            print('PASS_RELAY_FALLBACK', flush=True)
        except (RuntimeError, OSError, ValueError, queue.Empty,
                subprocess.SubprocessError) as error:
            failure = error
            print(json.dumps({'status': 'FAIL', 'reason': str(error)}),
                  file=sys.stderr, flush=True)
        finally:
            signal.alarm(0)
            errors = cleanup()
            for number in (signal.SIGALRM, signal.SIGTERM, signal.SIGINT):
                signal.signal(number, signal.SIG_DFL)
            if failure is None and errors:
                raise RuntimeError('RELAY_FALLBACK:CLEANUP_FAILED:' + ';'.join(errors))
    return 0 if failure is None else 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--binary', type=Path, help='bee 可执行文件')
    parser.add_argument('--lab-binary', type=Path, help='bee-lab 可执行文件')
    parser.add_argument('--deadline', type=int, default=None,
                        help=f'整体限时秒数，60..{HOLD_DEADLINE}（常用 {DEADLINE}）')
    parser.add_argument('--outer-netns-fd', type=int, default=None, help=argparse.SUPPRESS)
    parser.add_argument('--hold', action='store_true', help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.hold:
        return hold(HOLD_DEADLINE)
    if args.binary is None or args.lab_binary is None or args.deadline is None:
        parser.error('--binary, --lab-binary and --deadline are required')
    if not 60 <= args.deadline <= HOLD_DEADLINE:
        parser.error(f'--deadline must be within 60 and {HOLD_DEADLINE} seconds')
    try:
        binary = str(args.binary.resolve(strict=True))
        lab_binary = str(args.lab_binary.resolve(strict=True))
    except OSError as error:
        parser.error(f'--binary or --lab-binary is not usable: {error}')
    if args.outer_netns_fd is None and owned_namespace():
        # 调用者已手工把进程放进自有的 user+network namespace，无需再进一层。
        return inner(binary, lab_binary, args.deadline, None)
    if args.outer_netns_fd is None:
        require(os.geteuid() == 0, 'RELAY_FALLBACK:HOST_MODE_REQUIRES_ROOT_OWNED_NETWORK_TOOLS')
        maps = ['--map-root-user']
        uid = int(os.environ.get('SUDO_UID', '0'))
        gid = int(os.environ.get('SUDO_GID', '0'))
        if uid:
            maps.append(f'--map-users={uid}:{uid}:1')
        if gid:
            maps.append(f'--map-groups={gid}:{gid}:1')
        outer = os.open('/proc/self/ns/net', os.O_RDONLY)
        try:
            result = subprocess.run(
                ['unshare', '--user', *maps, '--mount', '--net', '--', 'sh', '-ec',
                 'if [ -d /etc/bee ]; then mount -t tmpfs -o size=64k tmpfs /etc/bee; fi; '
                 'exec "$@"', 'bee-relay-fallback', sys.executable, '-B',
                 str(Path(__file__).resolve()),
                 '--binary', binary, '--lab-binary', lab_binary, '--deadline', str(args.deadline),
                 '--outer-netns-fd', str(outer)],
                stdin=subprocess.DEVNULL, pass_fds=(outer,))
        finally:
            os.close(outer)
        if result.returncode != 0:
            parser.error('RELAY_FALLBACK:UNSHARE_FAILED:' + str(result.returncode))
        return result.returncode
    return inner(binary, lab_binary, args.deadline, args.outer_netns_fd)


if __name__ == '__main__':
    sys.exit(main())
