#!/usr/bin/env python3
"""Coordinate source-bound M7 experiments on the explicitly authorized campus pair."""

import argparse
import hashlib
import importlib.util
import io
import json
import os
import re
import shlex
import shutil
import signal
import struct
import subprocess
import tarfile
import tempfile
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TARGET = ROOT / 'target/m7-local'
TOOLS = (
    'scripts/m7-native.py',
    'scripts/m7-native-remote.py',
    'scripts/m7-native-capture.py',
)
DEVICE = 'enp61s0f0np0'
HOSTS = {'a': 'root@100.111.170.110', 'b': 'root@100.125.228.11'}
IP4 = {'a': '219.218.158.30', 'b': '219.218.158.31'}
IP6 = {
    'a': '2001:da8:7009:6100:7aaa:82ff:fe38:f0d8',
    'b': '2001:da8:7009:6100:7aaa:82ff:fe38:ed96',
}
UDP = {'a': 48170, 'b': 48171}
TCP = {'a': 48172, 'b': 48173}
SSH_OPTIONS = [
    '-oBatchMode=yes',
    '-oStrictHostKeyChecking=yes',
    '-oUpdateHostKeys=no',
    '-oForwardAgent=no',
    '-oConnectTimeout=10',
    '-oServerAliveInterval=5',
    '-oServerAliveCountMax=2',
    '-oControlMaster=no',
    '-oControlPath=none',
    '-oControlPersist=no',
]


def require(value, reason):
    if not value:
        raise RuntimeError(reason)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def write(path, value):
    path.write_text(json.dumps(value, indent=2) + '\n')


def endpoint(ip, port):
    return f'[{ip}]:{port}' if ':' in ip else f'{ip}:{port}'


def ssh(side, command):
    if side == 'b':
        return [
            'ssh', *SSH_OPTIONS, '-oHostKeyAlias=100.125.228.11',
            '-J', HOSTS['a'], 'root@219.218.158.31', command,
        ]
    return ['ssh', *SSH_OPTIONS, HOSTS[side], command]


def checked(argv, timeout=60, **kwargs):
    done = subprocess.run(
        argv, capture_output=True, check=False, timeout=timeout, **kwargs
    )
    require(
        done.returncode == 0,
        'COMMAND_FAILED:' + repr(argv) + ':' + str(done.stderr)[-1000:],
    )
    return done.stdout


def input_paths(root):
    files = {root / 'Cargo.toml', root / 'Cargo.lock', *(root / name for name in TOOLS)}
    for name in ('apps/mesh-lab', 'crates', 'vendor'):
        require(not (root / name).is_symlink(), 'SOURCE_DIRECTORY_SYMLINK')
        for parent, directories, names in os.walk(root / name, followlinks=False):
            directories[:] = [d for d in directories if d not in ('target', '.git', '.tmp', '__pycache__')]
            require(not any((Path(parent) / d).is_symlink() for d in directories), 'SOURCE_DIRECTORY_SYMLINK')
            for filename in names:
                if filename.endswith(('.rs', '.toml', '.lock')):
                    path = Path(parent) / filename
                    require(not path.is_symlink(), 'SOURCE_FILE_SYMLINK')
                    files.add(path)
    return sorted(files)


def inputs():
    entries = {str(path.relative_to(ROOT)): sha(path.read_bytes()) for path in input_paths(ROOT)}
    require(bool(entries), 'EMPTY_SOURCE')
    return entries, sha(
        json.dumps(entries, sort_keys=True, separators=(',', ':')).encode()
    )


def build_environment(profile=False):
    environment = {key: os.environ[key] for key in ('HOME', 'PATH') if key in os.environ}
    environment.update(
        CARGO_TARGET_DIR=str(TARGET),
        CARGO_BUILD_JOBS='2',
        TMPDIR=str(ROOT / '.tmp'),
        TMP=str(ROOT / '.tmp'),
        TEMP=str(ROOT / '.tmp'),
        LANG='C',
        LC_ALL='C',
        RUSTC_WRAPPER='',
        RUSTC_WORKSPACE_WRAPPER='',
        RUSTFLAGS='',
        CARGO_ENCODED_RUSTFLAGS='-C\x1fforce-frame-pointers=yes' if profile else '',
    )
    return environment


def prepare(output, purpose, profile=False):
    staging = output / 'staging'
    staging.mkdir(mode=0o700)
    fixture = staging / 'fixture'
    entries, source = inputs()
    generator_environment = build_environment()
    generator_build = subprocess.run(
        ['cargo', 'build', '--release', '-p', 'mesh-lab', '--offline', '--locked'],
        cwd=ROOT,
        env=generator_environment,
        capture_output=True,
        timeout=240,
        check=False,
    )
    (output / 'fixture-generator-build.stdout').write_bytes(generator_build.stdout)
    (output / 'fixture-generator-build.stderr').write_bytes(generator_build.stderr)
    require(generator_build.returncode == 0, 'FIXTURE_GENERATOR_BUILD_FAILED')
    generator = TARGET / 'release/mesh-lab'
    generator_hash = sha(generator.read_bytes())
    checked([str(generator), 'fixture', str(fixture), '2'])
    public = json.loads((fixture / 'public.json').read_text())
    write(output / 'public.json', public)
    require(inputs() == (entries, source), 'FIXTURE_SOURCE_CHANGED')
    review = sha((ROOT / 'docs/adr/m7-native.md').read_bytes())
    run_id = 'm7-' + os.urandom(8).hex()
    remote = '/tmp/bee-' + run_id
    now = int(time.time())
    expires = now + 900
    hosts = [
        {
            'name': 'local' if side == 'a' else 'work',
            'network_group': 'local' if side == 'a' else 'work',
            'public_key': public['members'][index]['public'],
        }
        for index, side in enumerate(('a', 'b'))
    ]
    subjects = {}
    for index, side in enumerate(('a', 'b')):
        other = 'b' if side == 'a' else 'a'
        allowed = []
        listeners = []
        for addresses in (IP4, IP6):
            for role, host_name in (('a', 'local'), ('b', 'work')):
                for protocol, ports in (('udp', UDP), ('tcp', TCP)):
                    allowed.append(
                        {
                            'host': host_name,
                            'protocol': protocol,
                            'address': endpoint(addresses[role], ports[role]),
                        }
                    )
            for protocol, ports in (('udp', UDP), ('tcp', TCP)):
                listeners.append(
                    {
                        'protocol': protocol,
                        'address': endpoint(addresses[side], ports[side]),
                        'sources': [
                            {
                                'network': addresses[other],
                                'prefix': 128 if ':' in addresses[other] else 32,
                            }
                        ],
                    }
                )
        subjects[side] = {
            'local_node_id': public['members'][index]['node'],
            'interfaces': [
                {'name': DEVICE, 'index': 2, 'addresses': [IP4[side], IP6[side]]}
            ],
            'allowed_endpoints': allowed,
            'listeners': listeners,
            'max_connections': 8,
            'max_bytes_per_second': 1048576,
            'control_objects_per_second': 32,
            'cleanup_id': os.urandom(16).hex(),
        }
    document = {
        'version': 1,
        'purpose': 'real_network_test_authorization',
        'source_manifest_sha256': source,
        'network_id': public['network'],
        'created_at': now,
        'expires_at': expires,
        'hosts': hosts,
        'subjects': list(subjects.values()),
    }
    encoded = json.dumps(document, sort_keys=True, separators=(',', ':'))
    authorization = sha(encoded.encode())
    write(
        output / 'authorization.json',
        {
            'user_renewal': 'User explicitly allowed continuation and resumed the goal',
            'purpose': purpose,
            'scope_adr': 'docs/adr/m7-native.md',
            'document': document,
            'authorization_sha256': authorization,
            'public_deployment_allowed': False,
            'host_routes_qdisc_mtu_sysctl_changes_allowed': False,
            'firewall_scope': 'new owned inet table; exact peer INPUT UDP tuple only',
        },
    )
    os.chmod(output / 'authorization.json', 0o600)
    environment = build_environment(profile)
    environment.update(
        MESH_NATIVE_SOURCE_SHA256=source,
        MESH_NATIVE_REVIEW_SHA256=review,
        MESH_NATIVE_AUTHORIZATION_SHA256=authorization,
        MESH_NATIVE_AUTHORIZATION_JSON=encoded,
    )
    command = ['cargo', 'build', '--release', '-p', 'mesh-lab', '--offline', '--locked']
    built = subprocess.run(
        command,
        cwd=ROOT,
        env=environment,
        capture_output=True,
        timeout=240,
        check=False,
    )
    (output / 'build.stdout').write_bytes(built.stdout)
    (output / 'build.stderr').write_bytes(built.stderr)
    require(built.returncode == 0, 'NATIVE_BUILD_FAILED')
    binary = TARGET / 'release/mesh-lab'
    require(inputs() == (entries, source), 'SOURCE_CHANGED_DURING_BUILD')
    for side, subject in subjects.items():
        permit = dict(subject)
        permit.update(
            version=1,
            purpose='real_network_test',
            network_id=public['network'],
            source_manifest_sha256=source,
            review_sha256=review,
            operator_authorization_sha256=authorization,
            created_at=now,
            expires_at=expires,
            hosts=hosts,
        )
        write(staging / f'{side}-permit.json', permit)
        os.chmod(staging / f'{side}-permit.json', 0o600)
    write(
        output / 'source.json',
        {
            'inputs': entries,
            'source_manifest_sha256': source,
            'binary_sha256': sha(binary.read_bytes()),
            'fixture_generator_sha256': generator_hash,
            'fixture_generator_source_manifest_sha256': source,
            'review_sha256': review,
            'authorization_sha256': authorization,
            'head': checked(['git', 'rev-parse', 'HEAD'], text=True).strip(),
            'tools': {name: sha((ROOT / name).read_bytes()) for name in TOOLS},
            'input_scope': 'workspace/vendor Rust and Cargo inputs plus fixed Native harnesses',
            'profile_diagnostic_only': profile,
            'encoded_rustflags': environment['CARGO_ENCODED_RUSTFLAGS'],
            'build_argv': command,
            'expires_at': expires,
        },
    )
    return {
        'retain_evidence': set(),
        'staging': staging,
        'fixture': fixture,
        'public': public,
        'binary': binary,
        'remote': remote,
        'expires': expires,
        'run_id': run_id,
        'profile': profile,
    }


def deploy(plan, side):
    remote = plan['remote']
    require(re.fullmatch(r'/tmp/bee-m7-[0-9a-f]{16}', remote), 'BAD_REMOTE_DIRECTORY')
    code = 'import os,sys;os.mkdir(sys.argv[1],0o700)'
    checked(ssh(side, 'python3 -c ' + shlex.quote(code) + ' ' + shlex.quote(remote)))
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode='w:gz') as archive:
        files = [
            (plan['binary'], 'mesh-lab'),
            (ROOT / 'scripts/m7-native-remote.py', 'agent.py'),
            (plan['staging'] / f'{side}-permit.json', 'permit.json'),
        ]
        files += [
            (plan['fixture'] / f'node{i}.ticket', f'{name}.ticket')
            for i, name in enumerate(('a', 'b'))
        ]
        files += [
            (plan['fixture'] / f'node{0 if side == "a" else 1}.id', 'identity.id')
        ]
        for source, name in files:
            info = archive.gettarinfo(str(source), arcname=name)
            info.uid = info.gid = 0
            info.mode = 0o755 if name == 'mesh-lab' else 0o600
            archive.addfile(info, io.BytesIO(source.read_bytes()))
    checked(
        ssh(side, 'tar -xzf - -C ' + shlex.quote(remote)),
        input=stream.getvalue(),
        timeout=120,
    )
    actual = checked(ssh(side, 'sha256sum ' + remote + '/mesh-lab'), text=True).split()[
        0
    ]
    require(actual == sha(plan['binary'].read_bytes()), 'REMOTE_BINARY_HASH_MISMATCH')


class Agent:
    def __init__(self, side, config, output):
        self.side = side
        self.rows = []
        self.output = output
        self.log = (output / f'{side}.jsonl').open('w')
        self.errors = (output / f'{side}.stderr').open('w')
        path = config['work_dir'] + '/agent-config.json'
        encoded = json.dumps(config).encode()
        code = 'import os,sys;p=sys.argv[1];os.mkdir(os.path.dirname(p),0o700);fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600);os.write(fd,sys.stdin.buffer.read());os.close(fd)'
        checked(
            ssh(side, 'python3 -c ' + shlex.quote(code) + ' ' + shlex.quote(path)),
            input=encoded,
        )
        self.process = subprocess.Popen(
            ssh(
                side,
                'unshare --pid --fork --mount-proc --kill-child=TERM -- python3 -B '
                + config['agent_path']
                + ' --agent '
                + path,
            ),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=self.errors,
            text=True,
            bufsize=1,
        )
        self.thread = threading.Thread(target=self.pump, daemon=True)
        self.thread.start()

    def pump(self):
        total = 0
        for line in self.process.stdout:
            total += len(line)
            if len(line) > 131072 or total > 16 * 1024 * 1024:
                self.rows.append(
                    {'event': 'coordinator_error', 'reason': 'AGENT_LOG_BOUND'}
                )
                break
            self.log.write(line)
            self.log.flush()
            try:
                row = json.loads(line)
            except ValueError:
                continue
            if isinstance(row, dict):
                self.rows.append(row)

    def send(self, ctl, **fields):
        position = len(self.rows)
        self.process.stdin.write(
            json.dumps({'ctl': ctl, 'id': os.urandom(4).hex(), **fields}) + '\n'
        )
        self.process.stdin.flush()
        return position

    def wait(self, event, timeout=45, predicate=lambda _row: True, after=0):
        until = time.monotonic() + timeout
        position = after
        while time.monotonic() < until:
            for row in self.rows[position:]:
                position += 1
                if row.get('event') in (
                    'agent_failed',
                    'runner_failed',
                    'coordinator_error',
                    'owned_failed',
                    'helper_failed',
                    'capture_failed',
                    'output_bound',
                ):
                    raise RuntimeError('AGENT_FAILURE:' + json.dumps(row))
                if row.get('event') == event and predicate(row):
                    return row
            require(self.process.poll() is None, 'AGENT_EXIT:' + self.side)
            time.sleep(0.05)
        raise TimeoutError(f'{self.side}:{event}')

    def status(self):
        position = self.send('status')
        return self.wait('status', timeout=15, after=position)

    def stop(self):
        try:
            if self.process.poll() is None:
                self.send('stop')
                self.process.wait(timeout=45)
        except (OSError, subprocess.TimeoutExpired):
            self.process.terminate()
            try:
                self.process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait(timeout=5)
        self.thread.join(timeout=3)
        self.log.close()
        self.errors.close()


def config(plan, side, case, mode, family=None, tcp=False):
    other = 'b' if side == 'a' else 'a'
    index, peer_index = (0, 1) if side == 'a' else (1, 0)
    local, peer = (
        plan['public']['members'][index],
        plan['public']['members'][peer_index],
    )
    base = plan['remote']
    work = base + '/' + case
    addresses = [IP4, IP6] if family is None else ([IP4] if family == 4 else [IP6])
    sdk = {
        'identity_file': base + '/identity.id',
        'ticket_file': base + f'/{side}.ticket',
        'roots': plan['public']['roots'],
        'state_dir': work + '/state',
        'bind': [endpoint(a[side], UDP[side]) for a in addresses],
        'scope': 'native',
        'initialize': True,
        'duration_seconds': min(850, plan['expires'] - int(time.time()) - 5),
        'exposure_enabled': False,
        'bootstraps': [
            {
                'ticket_file': base + f'/{other}.ticket',
                'endpoints': [endpoint(a[other], UDP[other]) for a in addresses],
            }
        ],
        'path_mode': mode,
    }
    if mode == 'aggregate':
        sdk['aggregate'] = {
            'source': local['ipv4'],
            'destination': peer['ipv4'],
            'source_port': 20000,
            'destination_port': 8080,
            'capacity_bps': [4_000_000, 4_000_000],
            'latency_us': [1000, 1000],
        }
    if tcp:
        sdk['tcp'] = {
            'listen': [endpoint(a['a'], TCP['a']) for a in addresses]
            if side == 'a'
            else [],
            'dial': [
                {
                    'peer': peer['node'],
                    'source': endpoint(a['b'], TCP['b']),
                    'endpoint': endpoint(a['a'], TCP['a']),
                }
                for a in addresses
            ]
            if side == 'b'
            else [],
        }
    return {
        'case_id': case,
        'work_dir': work,
        'binary': base + '/mesh-lab',
        'agent_path': base + '/agent.py',
        'permit': base + '/permit.json',
        'device': DEVICE,
        'index': 2,
        'local4': IP4[side],
        'local6': IP6[side],
        'peer4': IP4[other],
        'peer6': IP6[other],
        'udp_local': {'address': IP4[side], 'port': UDP[side]},
        'udp_peer': {'address': IP4[other], 'port': UDP[other]},
        'tcp_local': {'address': IP4[side], 'port': TCP[side]},
        'tcp_peer': {'address': IP4[other], 'port': TCP[other]},
        'deadline': plan['expires'],
        'sdk': sdk,
        'nft_table': 'm7_'
        + sha((plan['run_id'] + ':' + case + ':' + side).encode())[:24],
        'business_local4': local['ipv4'],
        'business_local6': local['ipv6'],
        'business_peer4': peer['ipv4'],
        'business_peer6': peer['ipv6'],
    }


def direct_paths(status, peer):
    return [
        row
        for row in status['scheduler']['paths']
        if row['peer'] == peer and row['next_hop'] in (peer, 'peer')
    ]


def stable(agents, timeout=25):
    until = time.monotonic() + timeout
    prior = since = None
    while time.monotonic() < until:
        rows = {side: agent.status() for side, agent in agents.items()}
        signature = [
            (
                side,
                item['path'],
                item['metrics']['udp_sent_frames'],
                item['metrics']['udp_sent_bytes'],
                item['metrics']['tcp_sent_frames'],
            )
            for side, row in rows.items()
            for item in row['path_metrics']
        ]
        if signature == prior:
            if time.monotonic() - since >= 1:
                return rows
        else:
            prior, since = signature, time.monotonic()
        time.sleep(0.25)
    raise TimeoutError('DATA_NOT_STABLE')


def pcap(path):
    data = path.read_bytes()
    require(24 <= len(data) <= 64 * 1024 * 1024, 'PCAP_SIZE')
    require(data[:4] == b'\xd4\xc3\xb2\xa1', 'PCAP_MAGIC')
    link = struct.unpack_from('<I', data, 20)[0]
    frames, rows, offset = 0, [], 24
    while offset < len(data):
        require(offset + 16 <= len(data), 'PCAP_RECORD')
        _, _, length, original = struct.unpack_from('<IIII', data, offset)
        offset += 16
        require(length == original and offset + length <= len(data), 'PCAP_TRUNCATED')
        packet = data[offset : offset + length]
        offset += length
        frames += 1
        require(link == 1, 'NON_ETHERNET_PHYSICAL_CAPTURE')
        require(len(packet) >= 14, 'ETHERNET_SHORT')
        kind, ip = int.from_bytes(packet[12:14], 'big'), 14
        for _ in range(2):
            if kind not in (0x8100, 0x88A8):
                break
            require(len(packet) >= ip + 4, 'VLAN_SHORT')
            kind, ip = int.from_bytes(packet[ip + 2 : ip + 4], 'big'), ip + 4
        if kind == 0x0800:
            require(len(packet) >= ip + 20, 'IP4_SHORT')
            if packet[ip + 9] != 17:
                continue
            udp, family = ip + (packet[ip] & 15) * 4, 4
        elif kind == 0x86DD:
            require(len(packet) >= ip + 40, 'IP6_SHORT')
            if packet[ip + 6] != 17:
                continue
            udp, family = ip + 40, 6
        else:
            continue
        require(len(packet) >= udp + 8, 'UDP_SHORT')
        source, destination, length, _ = struct.unpack_from('>HHHH', packet, udp)
        require(length >= 8 and udp + length <= len(packet), 'UDP_LENGTH')
        payload = packet[udp + 8 : udp + length]
        if payload and payload[0] in (0x11, 0x12):
            require(len(payload) >= 12, 'DATA_SHORT')
            label, counter = struct.unpack_from('>HQ', payload, 2)
            rows.append(
                {
                    'family': family,
                    'source_port': source,
                    'destination_port': destination,
                    'label': label,
                    'counter': counter,
                    'mesh_bytes': len(payload),
                }
            )
    return frames, rows


def verify_capture(folder, agents, before, after, public, tcp=False):
    result = {}
    for side, agent in agents.items():
        root = folder / side
        physical_frames, records = pcap(root / 'physical.pcap')
        tcp_summary = None
        if tcp:
            require(not records, 'UDP_DATA_USED_DURING_REQUIRED_TCP_FALLBACK')
            spec = importlib.util.spec_from_file_location(
                'native_tcp_capture', ROOT / 'scripts/m7-native-capture.py'
            )
            decoder = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(decoder)
            tcp_summary = decoder.tcp_data(root / 'physical.pcap')
            records = tcp_summary['data']
        tail = (root / 'tailscale.pcap').read_bytes()
        require(len(tail) == 24, 'MESH_TRAFFIC_ON_TAILSCALE')
        cleanup = [
            row
            for row in agent.rows
            if row.get('event') == 'cleanup' and 'captures' in row
        ]
        require(cleanup and cleanup[-1].get('ok') is True, 'REMOTE_CLEANUP_FAILED')
        for capture in cleanup[-1]['captures']:
            require(
                '0 packets dropped by kernel' in capture['stderr_tail'],
                'CAPTURE_DROPS_UNKNOWN',
            )
        snapshots = [row for row in agent.rows if row.get('event') == 'status']
        mappings = {}
        metrics = {}
        for snapshot in snapshots:
            for path in snapshot['scheduler']['paths']:
                family = 6 if path['kind'] in ('Udp6', 'Tcp6') else 4
                key = (family, path['label'])
                previous = mappings.get(key)
                require(
                    previous is None or previous['path'] == path['path'],
                    'LABEL_MAPPING_AMBIGUOUS',
                )
                mappings[key] = path
            for item in snapshot['path_metrics']:
                old = metrics.get(item['path'], {})
                require(
                    item['metrics'].get('udp_sent_frames', 0)
                    >= old.get('udp_sent_frames', 0),
                    'METRIC_DECREASE',
                )
                metrics[item['path']] = item['metrics']
        counts, seen = {}, set()
        for record in records:
            key = (record['family'], record['label'])
            require(key in mappings, 'UNKNOWN_DATA_LABEL')
            path = mappings[key]
            ports = TCP if tcp else UDP
            require(
                record['source_port'] == ports[side]
                and record['destination_port'] == ports['b' if side == 'a' else 'a'],
                'CARRIER_TUPLE',
            )
            token = (path['peer'], path['epoch'], record['counter'])
            require(token not in seen, 'SESSION_COUNTER_REUSED')
            seen.add(token)
            value = counts.setdefault(path['path'], [0, 0])
            value[0] += 1
            value[1] += record['mesh_bytes'] + (2 if tcp else 0)
        for path, value in metrics.items():
            expected = (
                [value['tcp_sent_frames'], value['tcp_written_bytes']]
                if tcp
                else [value['udp_sent_frames'], value['udp_sent_bytes']]
            )
            require(
                counts.get(path, [0, 0]) == expected,
                'PATH_IO_CAPTURE_DISAGREES:' + path,
            )
        require(
            sum(x[0] for x in counts.values()) == len(records) > 0, 'NO_DATA_RECORDS'
        )
        require(
            after[side]['diagnostics']['resources']['reassembly_groups'] == 0,
            'REASSEMBLY_LEAK',
        )
        require(
            after[side]['diagnostics']['resources']['reassembly_reserved_bytes'] == 0,
            'REASSEMBLY_RESERVED',
        )
        require(
            after[side]['mesh']['drop_reasons'].get('REPLAY_OR_TOO_OLD', 0)
            == before[side]['mesh']['drop_reasons'].get('REPLAY_OR_TOO_OLD', 0),
            'REPLAY_DROP',
        )
        require(
            after[side]['bridge']['queued_packets'] == 0
            and after[side]['bridge']['queued_retained_bytes'] == 0,
            'BRIDGE_QUEUE_NOT_DRAINED',
        )
        if after[side]['scheduler']['mode'] == 'aggregate':
            index = 0 if side == 'a' else 1
            paths = direct_paths(after[side], public['members'][1 - index]['node'])
            require(
                {path['kind'] for path in paths} == {'Udp4', 'Udp6'},
                'AGGREGATE_DUAL_FAMILY',
            )
            require(
                len({path['epoch'] for path in paths}) == 1, 'AGGREGATE_COMMON_SESSION'
            )
            for path in paths:
                family = 6 if path['kind'] == 'Udp6' else 4
                require(
                    any(
                        record['family'] == family
                        and record['label'] == path['label']
                        and record['mesh_bytes'] >= 512
                        for record in records
                    ),
                    'AGGREGATE_FAMILY_WITHOUT_LARGE_DATA',
                )
        write(root / 'data.json', records)
        result[side] = {
            'physical_packets': physical_frames,
            'data_records': len(records),
            'unique_session_counters': len(seen),
            'path_counts': counts,
            'tailscale_packets': 0,
            'cleanup': cleanup[-1],
            'pcap_sha256': sha((root / 'physical.pcap').read_bytes()),
            'carrier': 'tcp' if tcp else 'udp',
            'tcp_summary': tcp_summary,
        }
    return result


def collect(plan, side, case, folder):
    destination = folder / side
    destination.mkdir(exist_ok=True)
    remote = plan['remote'] + '/' + case
    archive = checked(
        ssh(side, 'tar -czf - -C ' + shlex.quote(remote) + ' .'), timeout=120
    )
    with tarfile.open(fileobj=io.BytesIO(archive), mode='r:gz') as tar:
        tar.extractall(destination, filter='data')


def cleanup_deployment(plan, sides, output):
    rows, errors = {}, {}
    for side in sides:
        remote = plan['remote']
        code = (
            'import os,pathlib,shutil,sys; p=pathlib.Path(sys.argv[1]); '
            'assert p.parent==pathlib.Path("/tmp") and p.name.startswith("bee-m7-"); '
            'assert not p.exists() or (p.is_dir() and not p.is_symlink() and p.stat().st_uid==0 '
            'and p.stat().st_mode&0o777==0o700); '
            'shutil.rmtree(p) if p.exists() else None; print(not p.exists())'
        )
        if side in plan['retain_evidence']:
            code = (
                'import pathlib,sys;p=pathlib.Path(sys.argv[1]); '
                'assert p.parent==pathlib.Path("/tmp") and p.name.startswith("bee-m7-") '
                'and p.is_dir() and not p.is_symlink() and p.stat().st_uid==0; '
                '(p/"identity.id").unlink(missing_ok=True); '
                'print("EVIDENCE_RETAINED_PRIVATE_ID_REMOVED")'
            )
        try:
            rows[side] = checked(
                ssh(side, 'python3 -c ' + shlex.quote(code) + ' ' + remote), text=True
            ).strip()
        except (OSError, RuntimeError, subprocess.SubprocessError, KeyboardInterrupt) as error:
            errors[side] = type(error).__name__ + ':' + str(error)
    try:
        if plan['staging'].exists():
            shutil.rmtree(plan['staging'])
    except OSError as error:
        errors['local_staging'] = type(error).__name__ + ':' + str(error)
    write(
        output / 'deployment-cleanup.json',
        {
            'remote_removed': rows,
            'errors': errors,
            'evidence_retained_sides': sorted(plan['retain_evidence']),
            'local_private_staging_removed': not plan['staging'].exists(),
        },
    )
    require(not errors, 'DEPLOYMENT_CLEANUP_FAILED:' + json.dumps(errors, sort_keys=True))


def connection_kind(status, port):
    bindings = [
        row
        for row in status['scheduler']['flows']
        if row['protocol'] == 6 and row['source_port'] == port
    ]
    require(len(bindings) == 1, 'TCP_BINDING_NOT_UNIQUE')
    path = {row['path']: row for row in status['scheduler']['paths']}
    return path[bindings[0]['path']]['kind']


def recover(agents, ready, folder, round_number):
    require(type(round_number) is int and 0 <= round_number < 10, 'FORMAL_ROUND_RANGE')
    rounds = []
    for number in [round_number]:
        family = 4 if number % 2 == 0 else 6
        survivor = 'Udp6' if family == 4 else 'Udp4'
        item = {'round': number, 'family': family, 'status': 'IN_PROGRESS'}
        jobs = {
            side: [f'r{number}-{side}-{index}' for index in range(2)] for side in agents
        }
        ports = [20000 + number * 4 + index for index in range(2)]
        try:
            before = stable(agents)
            item['before'] = before
            for side, agent in agents.items():
                for index, job in enumerate(jobs[side]):
                    agent.send(
                        'client',
                        job_id=job,
                        source_port=ports[index],
                        bytes=512 * 1024,
                        pace_bps=65536,
                        family=4,
                    )
                for job in jobs[side]:
                    agent.wait(
                        'bulk_started',
                        predicate=lambda row, j=job: row.get('job_id') == j,
                    )
            started = {side: agent.status() for side, agent in agents.items()}
            item['initial_bindings'] = {
                side: [connection_kind(row, port) for port in ports]
                for side, row in started.items()
            }
            require(
                all(
                    set(kinds) == {'Udp4', 'Udp6'}
                    for kinds in item['initial_bindings'].values()
                ),
                'STREAMS_NOT_ON_BOTH_FAMILIES',
            )
            for agent in agents.values():
                position = agent.send('fault', family=str(family))
                require(
                    agent.wait('fault', after=position)['ok'], 'FAULT_INSTALL_FAILED'
                )
            marks = {side: len(agent.rows) for side, agent in agents.items()}
            fault_start = time.monotonic()
            until = fault_start + 70
            while time.monotonic() < until:
                current = {side: agent.status() for side, agent in agents.items()}
                if all(
                    {
                        path['kind']
                        for path in direct_paths(
                            row, ready['b' if side == 'a' else 'a']['node']
                        )
                    }
                    == {survivor}
                    for side, row in current.items()
                ):
                    break
                time.sleep(0.5)
            else:
                raise TimeoutError('FAILED_FAMILY_STILL_READY')
            item['autonomous_withdraw_ms'] = (time.monotonic() - fault_start) * 1000
            item['fault_status'] = current
            for side, agent in agents.items():
                job = f'r{number}-{side}-new'
                agent.send(
                    'client',
                    job_id=job,
                    source_port=20002 + number * 4,
                    bytes=65536,
                    pace_bps=65536,
                    family=4,
                )
                agent.wait(
                    'bulk_started', predicate=lambda row, j=job: row.get('job_id') == j
                )
                require(
                    connection_kind(agent.status(), 20002 + number * 4) == survivor,
                    'NEW_FLOW_DID_NOT_USE_SURVIVOR',
                )
                require(
                    not any(
                        row.get('event') == 'bulk_complete' and row.get('job_id') == job
                        for row in agent.rows
                    ),
                    'NEW_FLOW_COMPLETED_BEFORE_ACTIVE_SAMPLE',
                )
                agent.wait(
                    'bulk_complete',
                    timeout=45,
                    predicate=lambda row, j=job: row.get('job_id') == j,
                )
            item['clients'] = {
                side: [
                    agent.wait(
                        'bulk_complete',
                        timeout=65,
                        predicate=lambda row, j=job: row.get('job_id') == j,
                    )
                    for job in jobs[side]
                ]
                for side, agent in agents.items()
            }
            for side, agent in agents.items():
                for index, job in enumerate(jobs[side]):
                    completed = agent.wait(
                        'bulk_complete',
                        after=marks[side],
                        timeout=65,
                        predicate=lambda row, j=job: row.get('job_id') == j,
                    )
                    require(
                        completed['event'] == 'bulk_complete'
                        and completed['fin_eof']
                        and completed['bytes'] == 512 * 1024
                        and completed['sha256'] == sha(bytes([0x5A]) * (512 * 1024)),
                        'EXISTING_FLOW_CONTENT_OR_FIN_INVALID',
                    )
                    if item['initial_bindings'][side][index] == (
                        'Udp4' if family == 4 else 'Udp6'
                    ):
                        item.setdefault('interrupted_connections_completed', []).append(
                            {'side': side, 'job': job}
                        )
            require(
                len(item.get('interrupted_connections_completed', [])) == 2,
                'BOTH_DIRECTIONS_OF_FAILED_FAMILY_NOT_PROVEN',
            )
            item['status'] = 'PASS_DURING_FAULT'
        except (OSError, ValueError, RuntimeError, TimeoutError, KeyError) as error:
            item['status'] = 'FAIL'
            item['error'] = f'{type(error).__name__}:{error}'
        finally:
            for agent in agents.values():
                position = agent.send('fault', family='none')
                require(
                    agent.wait('fault', after=position)['ok'], 'FAULT_RESTORE_FAILED'
                )
            restore_start = time.monotonic()
            until = restore_start + 50
            while time.monotonic() < until:
                current = {side: agent.status() for side, agent in agents.items()}
                if all(
                    {
                        path['kind']
                        for path in direct_paths(
                            row, ready['b' if side == 'a' else 'a']['node']
                        )
                    }
                    == {'Udp4', 'Udp6'}
                    for side, row in current.items()
                ):
                    break
                time.sleep(0.5)
            else:
                item['status'] = 'FAIL'
                item['restore_error'] = 'DUAL_FAMILY_NOT_RECOVERED'
            item['restore_ms'] = (time.monotonic() - restore_start) * 1000
            item['after'] = current
            if 'before' in item:
                for side in agents:
                    old = {
                        p['epoch']
                        for p in direct_paths(
                            item['before'][side],
                            ready['b' if side == 'a' else 'a']['node'],
                        )
                    }
                    new = {
                        p['epoch']
                        for p in direct_paths(
                            current[side], ready['b' if side == 'a' else 'a']['node']
                        )
                    }
                    require(old == new, 'RECOVERY_CHANGED_BUSINESS_SESSION')
            # Finish any streams stalled during an unsuccessful fault before the next round.
            for side, agent in agents.items():
                for job in jobs[side]:
                    agent.wait(
                        'bulk_complete',
                        timeout=80,
                        predicate=lambda row, j=job: row.get('job_id') == j,
                    )
            if item['status'] == 'PASS_DURING_FAULT':
                item['status'] = 'PASS'
            rounds.append(item)
            write(folder / 'recovery-rounds.json', rounds)
    require(len(rounds) == 1, 'ONE_AUTHORIZED_ROUND_PER_LEASE')
    require(all(row['status'] == 'PASS' for row in rounds), 'RECOVERY_ROUND_FAILED')
    return rounds


def run_case(
    plan, output, case='pilot', mode='aggregate', family=None, tcp=False, recovery=None
):
    folder = output / case
    folder.mkdir()
    agents, ready = {}, {}
    result = {'case': case, 'mode': mode, 'family': family, 'status': 'IN_PROGRESS'}
    before = after = None
    try:
        for side in ('a', 'b'):
            selected_mode = (
                'flow_balance' if mode == 'aggregate' and side == 'b' else mode
            )
            agents[side] = Agent(
                side, config(plan, side, case, selected_mode, family, tcp), folder
            )
            if tcp:
                marker = agents[side].send('fault', family='both')
                require(
                    agents[side].wait('fault', after=marker)['ok'], 'UDP_DISABLE_FAILED'
                )
            agents[side].send('start')
        for side, agent in agents.items():
            agent.wait('capture_ready')
            ready[side] = agent.wait('ready')
            agent.send('tun')
            require(agent.wait('tun')['ok'], 'TUN_CONFIG_FAILED')
            agent.send('backend')
            agent.wait('backend_ready', predicate=lambda row: ':' not in row['address'])
        until = time.monotonic() + 60
        while time.monotonic() < until:
            current = {side: agent.status() for side, agent in agents.items()}
            wanted = (
                {'Tcp4' if family == 4 else 'Tcp6'}
                if tcp
                else (
                    {'Udp4', 'Udp6'}
                    if family is None
                    else {'Udp4' if family == 4 else 'Udp6'}
                )
            )
            available = {
                side: direct_paths(row, ready['b' if side == 'a' else 'a']['node'])
                for side, row in current.items()
            }
            if all(
                {p['kind'] for p in paths} == wanted for paths in available.values()
            ):
                require(
                    all(
                        len({p['epoch'] for p in paths}) == 1
                        for paths in available.values()
                    ),
                    'PATH_EPOCH_MISMATCH',
                )
                break
            time.sleep(0.5)
        else:
            raise TimeoutError('DUAL_NATIVE_READY')
        before = stable(agents)
        for side, row in before.items():
            write(folder / f'before-{side}.json', row)
            agents[side].send('cpu')
        cpu_before = {side: agent.wait('cpu') for side, agent in agents.items()}
        if recovery is not None:
            result['rounds'] = recover(agents, ready, folder, recovery)
        else:
            bulk_deadline = time.monotonic() + 100
            marker = agents['a'].send(
                'client',
                job_id=case,
                source_port=20000,
                bytes=4 * 1024 * 1024,
                pace_bps=0,
                family=4,
            )
            if plan['profile']:
                result['bulk_started'] = agents['a'].wait(
                    'bulk_started', after=marker,
                    timeout=max(0, min(15, bulk_deadline - time.monotonic())),
                    predicate=lambda row: row.get('job_id') == case,
                )
                positions = {side: agent.send('profile_start') for side, agent in agents.items()}
                for side, agent in agents.items():
                    started = agent.wait(
                        'profile_started', after=positions[side],
                        timeout=max(0, min(10, bulk_deadline - time.monotonic())),
                    )
                    require(started.get('ok'), 'PROFILE_START_FAILED:' + side)
            result['client'] = agents['a'].wait(
                'bulk_complete', after=marker,
                timeout=max(0, bulk_deadline - time.monotonic()),
                predicate=lambda row: row.get('job_id') == case,
            )
            if plan['profile']:
                for agent in agents.values():
                    agent.send('profile_stop')
                result['profiles'] = {
                    side: agent.wait('profile_complete', timeout=15)
                    for side, agent in agents.items()
                }
                require(all(row.get('ok') for row in result['profiles'].values()), 'PROFILE_FAILED')
                result['profile_diagnostic_only'] = True
        if tcp:
            result['extra_ipv6_business'] = {}
            for side, agent in agents.items():
                job = case + '-' + side + '-inner6'
                agent.send(
                    'client',
                    job_id=job,
                    source_port=20050,
                    bytes=65536,
                    pace_bps=0,
                    family=6,
                )
                result['extra_ipv6_business'][side] = agent.wait(
                    'bulk_complete',
                    timeout=60,
                    predicate=lambda row, j=job: row.get('job_id') == j,
                )
        result['cpu_before'] = cpu_before
        cpu_positions = {side: agent.send('cpu') for side, agent in agents.items()}
        result['cpu_after'] = {
            side: agent.wait('cpu', after=cpu_positions[side])
            for side, agent in agents.items()
        }
        after = stable(agents)
        for side, row in after.items():
            write(folder / f'after-{side}.json', row)
        result['ready'] = ready
        result['status'] = 'PASS_CASE_RUNTIME'
    except BaseException as error:
        result['status'] = 'FAIL'
        result['error'] = f'{type(error).__name__}:{error}'
        raise
    finally:
        for agent in agents.values():
            agent.stop()
        for side in agents:
            try:
                collect(plan, side, case, folder)
            except (
                OSError,
                RuntimeError,
                subprocess.SubprocessError,
                tarfile.TarError,
            ) as error:
                plan['retain_evidence'].add(side)
                result['status'] = 'FAIL_COLLECTION'
                result.setdefault('collection_errors', {})[side] = str(error)
        if result['status'] == 'PASS_CASE_RUNTIME':
            try:
                result['capture'] = verify_capture(
                    folder, agents, before, after, plan['public'], tcp=tcp
                )
                result['status'] = 'PASS_NATIVE_CASE'
            except (
                OSError,
                ValueError,
                RuntimeError,
                KeyError,
                TypeError,
                struct.error,
            ) as error:
                result['status'] = 'FAIL_CAPTURE_OR_CLEANUP'
                result['error'] = f'{type(error).__name__}:{error}'
        write(folder / 'result.json', result)
    require(
        result['status'] == 'PASS_NATIVE_CASE',
        result.get('error', 'NATIVE_CASE_FAILED'),
    )
    return result


def self_test():
    from unittest.mock import patch

    with tempfile.TemporaryDirectory(dir=ROOT / '.tmp', prefix='m7-cleanup-') as temporary:
        out = Path(temporary)
        staging = out / 'staging'
        staging.mkdir()
        plan = {'remote': '/tmp/bee-m7-' + 'a' * 16, 'retain_evidence': set(), 'staging': staging}
        with patch(__name__ + '.checked', side_effect=[RuntimeError('first side failed'), 'True\n']) as command:
            try:
                cleanup_deployment(plan, ('a', 'b'), out)
            except RuntimeError as error:
                require(str(error).startswith('DEPLOYMENT_CLEANUP_FAILED:'), 'CLEANUP_FAILURE_REASON')
            else:
                raise AssertionError('failed cleanup accepted')
            require(command.call_count == 2 and not staging.exists(), 'CLEANUP_SKIPPED_OTHER_SIDE')
            report = json.loads((out / 'deployment-cleanup.json').read_text())
            require('a' in report['errors'] and report['remote_removed']['b'] == 'True', 'CLEANUP_EVIDENCE')
    with tempfile.TemporaryDirectory(dir=ROOT / '.tmp', prefix='m7-source-') as temporary:
        root = Path(temporary)
        source = root / 'apps/mesh-lab/src/new-module.rs'
        source.parent.mkdir(parents=True)
        source.write_text('pub fn untracked() {}\n')
        require(source in input_paths(root), 'UNTRACKED_SOURCE_OMITTED')
        source.unlink()
        source.symlink_to(root / 'outside.rs')
        try:
            input_paths(root)
        except RuntimeError as error:
            require(str(error) == 'SOURCE_FILE_SYMLINK', 'SOURCE_SYMLINK_REASON')
        else:
            raise AssertionError('source symlink accepted')
    for profile in (False, True):
        environment = build_environment(profile)
        require(all(environment[key] == str(ROOT / '.tmp') for key in ('TMPDIR', 'TMP', 'TEMP')), 'TMP_ROOT')
        require(environment['CARGO_TARGET_DIR'] == str(TARGET), 'TARGET_ROOT')
        require(bool(environment['CARGO_ENCODED_RUSTFLAGS']) == profile, 'PROFILE_FRAME_POINTERS')
        if profile:
            require(environment['CARGO_ENCODED_RUSTFLAGS'].split('\x1f') == ['-C', 'force-frame-pointers=yes'], 'PROFILE_FLAGS')
    require(endpoint(IP6['a'], 48170) == '[' + IP6['a'] + ']:48170', 'IPV6_FORMAT')
    require(endpoint(IP4['b'], 48171) == '219.218.158.31:48171', 'IPV4_FORMAT')
    require(len(set(UDP.values()) | set(TCP.values())) == 4, 'DISTINCT_PORTS')
    require(
        all('tailscale' not in ip for ip in (*IP4.values(), *IP6.values())),
        'DATA_SCOPE',
    )
    payload = b'\x11\x00' + struct.pack('>HQ', 77, 123456) + bytes(32)
    udp = struct.pack('>HHHH', 48170, 48171, len(payload) + 8, 0) + payload
    ip = bytearray(20)
    ip[0], ip[9] = 0x45, 17
    frame = bytes(12) + b'\x08\x00' + ip + udp
    encoded = (
        struct.pack('<IHHIIII', 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
        + struct.pack('<IIII', 0, 0, len(frame), len(frame))
        + frame
    )
    with tempfile.TemporaryDirectory(prefix='m7-pcap-selftest-', dir=ROOT) as temporary:
        path = Path(temporary) / 'sample.pcap'
        path.write_bytes(encoded)
        count, records = pcap(path)
        require(
            count == 1
            and records[0]['counter'] == 123456
            and records[0]['label'] == 77,
            'PCAP_DECODE',
        )
        path.write_bytes(encoded[:-1])
        try:
            pcap(path)
        except RuntimeError as error:
            require(str(error) == 'PCAP_TRUNCATED', 'PCAP_TRUNCATION_REASON')
        else:
            raise AssertionError('truncated capture accepted')
    print(json.dumps({'status': 'PASS_SELF_TEST', 'network_executed': False}))


def execute_run(output, suite, round_number=None):
    plan, deployed = None, []
    try:
        purpose = (
            f'formal fixed-ten recovery round {round_number}; exact peer INPUT family drop'
            if suite == 'recovery'
            else (
                suite + ' UDP INPUT disabled and existing TCP fallback'
                if suite.startswith('fallback')
                else suite + ' native correctness/performance; no fault injection'
            )
        )
        plan = prepare(output, purpose)
        for side in ('a', 'b'):
            deployed.append(side)
            deploy(plan, side)
        required = {
            'pilot': 150,
            'performance': 650,
            'recovery': 350,
            'fallback4': 300,
            'fallback6': 300,
        }[suite]
        require(
            plan['expires'] - time.time() >= required,
            'INSUFFICIENT_REMAINING_SUITE_LEASE',
        )
        results = []
        if suite == 'pilot':
            results.append(run_case(plan, output))
        elif suite == 'recovery':
            results.append(
                run_case(
                    plan, output, 'recovery', 'flow_balance', recovery=round_number
                )
            )
        elif suite.startswith('fallback'):
            results.append(
                run_case(
                    plan,
                    output,
                    suite,
                    'failover',
                    4 if suite == 'fallback4' else 6,
                    tcp=True,
                )
            )
        else:
            for number in range(1, 4):
                for name, mode, family in [
                    ('single4', 'failover', 4),
                    ('single6', 'failover', 6),
                    ('aggregate', 'aggregate', None),
                ]:
                    require(
                        plan['expires'] - time.time() >= 120,
                        'LEASE_INSUFFICIENT_FOR_NEXT_CASE',
                    )
                    results.append(
                        run_case(plan, output, f'{name}-{number}', mode, family)
                    )
        report = {
            'status': 'PASS_NATIVE_SUITE',
            'suite': suite,
            'round_number': round_number,
            'cases': results,
            'public_deployment_allowed': False,
            'physical_network_claimed': True,
            'independent_capacity_claimed': False,
        }
        write(output / 'result.json', report)
        return report
    finally:
        if plan is not None:
            cleanup_deployment(plan, deployed, output)
        if (output / 'staging').exists():
            shutil.rmtree(output / 'staging')


def main():
    def interrupted(_signal, _frame):
        raise KeyboardInterrupt('coordinator termination requested')

    signal.signal(signal.SIGTERM, interrupted)
    parser = argparse.ArgumentParser()
    parser.add_argument('--self-test', action='store_true')
    parser.add_argument('--execute', action='store_true')
    parser.add_argument('--output', type=Path)
    parser.add_argument(
        '--suite',
        choices=('pilot', 'performance', 'recovery', 'fallback4', 'fallback6'),
        default='pilot',
    )
    args = parser.parse_args()
    if args.self_test or not args.execute:
        self_test()
        return
    require(
        args.output is not None
        and args.output.is_absolute()
        and not args.output.exists(),
        'NEW_ABSOLUTE_OUTPUT_REQUIRED',
    )
    args.output.mkdir(parents=True, mode=0o700)
    if args.suite != 'recovery':
        execute_run(args.output, args.suite)
        return
    rounds = []
    for number in range(10):
        output = args.output / f'round-{number:02}'
        output.mkdir(mode=0o700)
        try:
            report = execute_run(output, 'recovery', number)
            rounds.append(
                {'round': number, 'status': report['status'], 'directory': output.name}
            )
        except Exception as error:  # noqa: BLE001 - Record every failed fixed slot, but never swallow operator interruption.
            rounds.append(
                {
                    'round': number,
                    'status': 'FAIL',
                    'directory': output.name,
                    'error': str(error),
                }
            )
        write(args.output / 'formal-rounds.json', rounds)
    require(
        len(rounds) == 10 and {row['round'] for row in rounds} == set(range(10)),
        'EXACT_TEN_ROUNDS_REQUIRED',
    )
    write(
        args.output / 'result.json',
        {
            'status': 'PASS_FIXED_TEN_NATIVE_ROUNDS'
            if all(row['status'] == 'PASS_NATIVE_SUITE' for row in rounds)
            else 'FAIL_FIXED_TEN_NATIVE_ROUNDS',
            'rounds': rounds,
            'new_authorization_per_round': True,
            'lease_extended_in_place': False,
        },
    )
    require(
        all(row['status'] == 'PASS_NATIVE_SUITE' for row in rounds),
        'NATIVE_RECOVERY_FAILURE',
    )


if __name__ == '__main__':
    main()
