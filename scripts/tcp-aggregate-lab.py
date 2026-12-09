#!/usr/bin/env python3
"""Owned-namespace controlled single-TCP aggregate; default does nothing."""

import argparse
import hashlib
import importlib.util
import json
import os
import socket
import struct
import subprocess
import sys
import time
from pathlib import Path

FIXED_PORTS = (47817, 47819, 47821)
SOURCE_PORT = 20000
DESTINATION_PORT = 8080
BULK_BYTES = 4 * 1024 * 1024
MAX_BULK_BYTES = 8 * 1024 * 1024
TCP_MAXSEG_REQUEST = 1000
SOCKET_BUFFER_REQUEST = 256 * 1024
TASK_DEADLINE = 180
MODES = ('single4', 'single6', 'aggregate')
PROFILES = ('plain', 'independent', 'skew', 'shared')
MODE, PROFILE, CONFIGS = 'aggregate', 'plain', {}


def require(condition, code):
    if not condition:
        raise RuntimeError(code)


def load_helpers():
    path = Path(__file__).with_name('flow-balance-lab.py')
    spec = importlib.util.spec_from_file_location('flow_balance_driver', path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module, module.load_base()


def parse_tcp_info(raw):
    """Parse only the frozen Linux offsets; never label rtt as per-Path RTT."""
    if len(raw) < 104:
        return {'length': len(raw), 'raw_hex': raw.hex(), 'complete': False}
    return {
        'length': len(raw),
        'raw_hex': raw.hex(),
        'complete': True,
        'rtt_us': struct.unpack_from('<I', raw, 68)[0],
        'total_retrans': struct.unpack_from('<I', raw, 100)[0],
        'snd_mss': struct.unpack_from('<I', raw, 16)[0],
        'options': raw[5],
        'semantics': 'local TCP_INFO sample; not a per-Path RTT measurement',
    }


def tcp_info(sock):
    try:
        return parse_tcp_info(
            sock.getsockopt(socket.IPPROTO_TCP, getattr(socket, 'TCP_INFO', 11), 256)
        )
    except OSError as error:
        return {'error': f'{type(error).__name__}:{error}', 'complete': False}


def parse_cpu_stat(text, statm):
    require(')' in text, 'PROC_STAT_MALFORMED')
    rest = text[text.rfind(')') + 2 :].split()
    require(len(rest) >= 13, 'PROC_STAT_SHORT')
    return {
        'utime_ticks': int(rest[11]),
        'stime_ticks': int(rest[12]),
        'starttime_ticks': int(rest[19]) if len(rest) > 19 else None,
        'statm': statm.split()[:7],
    }


def read_cpu(pid):
    return parse_cpu_stat(
        Path(f'/proc/{pid}/stat').read_text(), Path(f'/proc/{pid}/statm').read_text()
    )


def cpu_delta(before, after):
    require(
        before.get('starttime_ticks') == after.get('starttime_ticks'), 'CPU_PID_REUSED'
    )
    ticks = (
        after['utime_ticks']
        + after['stime_ticks']
        - before['utime_ticks']
        - before['stime_ticks']
    )
    require(ticks >= 0, 'CPU_COUNTER_WENT_BACKWARDS')
    return {
        'ticks': ticks,
        'seconds': ticks / os.sysconf('SC_CLK_TCK'),
        'statm_before': before['statm'],
        'statm_after': after['statm'],
    }


def latency_for(profile):
    require(profile in PROFILES, 'UNKNOWN_PROFILE')
    return (
        [10000, 50000]
        if profile == 'skew'
        else ([0, 0] if profile == 'plain' else [10000, 10000])
    )


def expected_flow(mode, members):
    # The inner business flow is IPv4 for every case; only the underlay family changes.
    source, destination = members[0]['ipv4'], members[1]['ipv4']
    return {
        'source': source,
        'destination': destination,
        'source_port': SOURCE_PORT,
        'destination_port': DESTINATION_PORT,
    }


def validate_flow_fields(value, members, mode):
    require(isinstance(value, dict), 'AGGREGATE_FLOW_NOT_OBJECT')
    required = set(expected_flow(mode, members))
    require(set(value) == required, 'AGGREGATE_FLOW_SCHEMA')
    expected = expected_flow(mode, members)
    require(
        all(value[key] == expected[key] for key in required),
        'AGGREGATE_FLOW_NOT_WHITELISTED',
    )
    require(int(value['source_port']) == SOURCE_PORT, 'AGGREGATE_SOURCE_PORT_NOT_FIXED')
    require(
        int(value['destination_port']) == DESTINATION_PORT,
        'AGGREGATE_DEST_PORT_NOT_FIXED',
    )
    return expected


def member_bind(mode, index):
    port = FIXED_PORTS[index]
    bind4, bind6 = f'127.0.0.1:{port}', f'[::1]:{port}'
    if mode == 'single4':
        return [bind4]
    if mode == 'single6':
        return [bind6]
    return [bind4, bind6]


def member_profile(mode, profile, index, members):
    require(mode in MODES, 'UNKNOWN_MODE')
    require(profile in PROFILES, 'UNKNOWN_PROFILE')
    path_mode = 'failover'
    if mode == 'aggregate':
        path_mode = 'aggregate' if index == 0 else 'flow_balance'
    result = {
        'path_mode': path_mode,
        'bind': member_bind(mode, index),
        'exposure_enabled': False,
    }
    if mode == 'aggregate' and index == 0:
        result['aggregate'] = {
            **expected_flow(mode, members),
            'capacity_bps': [1500000, 1500000],
            'latency_us': latency_for(profile),
        }
    return result


def configure_member(index, config):
    public = json.loads(
        (Path(config['identity_file']).parent / 'public.json').read_text()
    )
    config.update(member_profile(MODE, PROFILE, index, public['members']))
    CONFIGS[index] = {
        key: config.get(key)
        for key in ('bind', 'path_mode', 'exposure_enabled', 'aggregate')
    }


def validate_measurement(row, expected_bytes):
    require(int(row.get('bytes', -1)) == expected_bytes, 'BULK_PAYLOAD_BYTES')
    require(int(row.get('source_port', -1)) == SOURCE_PORT, 'CLIENT_SOURCE_PORT')
    require(
        int(row.get('destination_port', -1)) == DESTINATION_PORT, 'CLIENT_DEST_PORT'
    )
    require(
        row.get('provenance') == 'measured_payload_bytes_and_wall_clock',
        'THROUGHPUT_PROVENANCE',
    )
    wall = float(row.get('wall_seconds', 0))
    require(wall > 0, 'BULK_WALL_CLOCK_NOT_POSITIVE')
    measured = int(row['bytes']) * 8 / wall
    require(
        abs(float(row.get('throughput_bps', -1)) - measured) <= max(1, measured * 0.01),
        'THROUGHPUT_INCONSISTENT_WITH_BYTES_AND_WALL',
    )
    require(row.get('fin_eof') is True, 'BACKEND_FIN_NOT_OBSERVED')
    return measured


def ratio_inputs(samples):
    """Parent-side guard: exactly three measured samples, never config capacity."""
    require(len(samples) == 3, 'RATIO_REQUIRES_THREE_MEASURED_SAMPLES')
    values = []
    for row in samples:
        require(
            row.get('provenance') == 'measured_payload_bytes_and_wall_clock',
            'RATIO_CONFIG_DERIVED_INPUT',
        )
        value = float(row.get('throughput_bps', -1))
        require(value > 0, 'RATIO_NONPOSITIVE_MEASURED_THROUGHPUT')
        values.append(value)
    return values


def run_client(base, source, destination, port):
    require(port in (8080, 8443), 'FIXED_CLIENT_PORT_REQUIRED')
    require((':' in source) == (':' in destination), 'CLIENT_FAMILY_MISMATCH')
    family = socket.AF_INET6 if ':' in source else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_STREAM)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, SOCKET_BUFFER_REQUEST)
        sock.setsockopt(
            socket.IPPROTO_TCP, getattr(socket, 'TCP_MAXSEG', 2), TCP_MAXSEG_REQUEST
        )
        sock.settimeout(40)
        sock.bind((source, SOURCE_PORT))
        connect_started = time.monotonic()
        sock.connect((destination, port))
        connect_seconds = time.monotonic() - connect_started
        local = sock.getsockname()
        label = base.receive(sock, 16)
        require(len(label) == 16, 'BACKEND_GREETING_SHORT')
        info_start = tcp_info(sock)
        data = bytes([0x5A]) * BULK_BYTES
        started = time.monotonic()
        sock.sendall(data)
        sock.shutdown(socket.SHUT_WR)
        reply = label + base.receive(sock, 40)
        verified = base.verify(reply, data)
        require(sock.recv(1) == b'', 'BACKEND_FIN_NOT_PROPAGATED')
        finished = time.monotonic()
        info_end = tcp_info(sock)
        sndbuf = sock.getsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF)
        mss = sock.getsockopt(socket.IPPROTO_TCP, getattr(socket, 'TCP_MAXSEG', 2))
    finally:
        sock.close()
    wall = finished - started
    require(wall > 0, 'BULK_WALL_CLOCK_NOT_POSITIVE')
    result = {
        'event': 'bulk_complete',
        'source': source,
        'destination': destination,
        'local_address': local[0],
        'source_port': int(local[1]),
        'destination_port': port,
        'backend': verified['backend'],
        'bytes': verified['bytes'],
        'sha256': verified['sha256'],
        'connect_seconds': connect_seconds,
        'wall_seconds': wall,
        'throughput_bps': verified['bytes'] * 8 / wall,
        'send_buffer_requested': SOCKET_BUFFER_REQUEST,
        'send_buffer_actual': sndbuf,
        'tcp_maxseg_requested': TCP_MAXSEG_REQUEST,
        'tcp_maxseg_actual': mss,
        'tcp_info_start': info_start,
        'tcp_info_end': info_end,
        'fin_eof': True,
        'drain_excluded_from_timing': True,
        'provenance': 'measured_payload_bytes_and_wall_clock',
    }
    print(json.dumps(result), flush=True)
    return result


def serve_backend(base, client, label, io_timeout):
    with client:
        client.settimeout(io_timeout)
        client.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, SOCKET_BUFFER_REQUEST)
        rcvbuf = client.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF)
        mss = client.getsockopt(socket.IPPROTO_TCP, getattr(socket, 'TCP_MAXSEG', 2))
        peer = client.getpeername()
        info_start = tcp_info(client)
        digest = hashlib.sha256()
        total = 0
        client.sendall(label.encode().ljust(16, b' '))
        while True:
            part = client.recv(16384)
            if not part:
                break
            total += len(part)
            if total > MAX_BULK_BYTES:
                print(
                    json.dumps({'event': 'backend_limit', 'bytes': total}), flush=True
                )
                return
            digest.update(part)
        info_end = tcp_info(client)
        client.sendall(digest.digest() + total.to_bytes(8, 'big'))
        print(
            json.dumps(
                {
                    'event': 'backend_done',
                    'backend': label,
                    'bytes': total,
                    'sha256': digest.hexdigest(),
                    'peer': peer[0],
                    'peer_port': peer[1],
                    'receive_buffer_requested': SOCKET_BUFFER_REQUEST,
                    'receive_buffer_actual': rcvbuf,
                    'tcp_maxseg': mss,
                    'tcp_info_start': info_start,
                    'tcp_info_end': info_end,
                }
            ),
            flush=True,
        )


def backend(base, address, port, label, io_timeout=90):
    require(0 < io_timeout <= 90, 'BACKEND_IO_DEADLINE')
    base.owned_child(address, port)
    family = socket.AF_INET6 if ':' in address else socket.AF_INET
    listener = socket.socket(family, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, SOCKET_BUFFER_REQUEST)
    listener.bind((address, port))
    listener.listen(4)
    listener.settimeout(0.2)
    print(json.dumps({'event': 'backend_ready'}), flush=True)
    until = time.monotonic() + TASK_DEADLINE
    try:
        while time.monotonic() < until:
            try:
                client, _ = listener.accept()
            except TimeoutError:
                continue
            serve_backend(base, client, label, io_timeout)
    finally:
        listener.close()


def status(actor):
    return actor.command({'op': 'status'}, 'status')


def observe_status(value):
    scheduler = value['scheduler']
    require(
        scheduler['paths_total']
        == len(scheduler['paths'])
        <= scheduler['path_report_limit'],
        'SCHEDULER_PATHS_TRUNCATED',
    )
    require(
        scheduler['flows_total']
        == len(scheduler['flows'])
        <= scheduler['flow_report_limit'],
        'SCHEDULER_FLOWS_TRUNCATED',
    )
    require(
        value['path_metrics_total']
        == len(value['path_metrics'])
        <= value['path_metrics_report_limit'],
        'PATH_METRICS_TRUNCATED',
    )


def validate_aggregate(value, mode, index, members):
    scheduler = value['scheduler']
    expected_mode = (
        'aggregate'
        if mode == 'aggregate' and index == 0
        else ('flow_balance' if mode == 'aggregate' else 'failover')
    )
    require(scheduler.get('mode') == expected_mode, 'SCHEDULER_MODE_MISMATCH')
    require('aggregate' in scheduler, 'SCHEDULER_AGGREGATE_FIELD_MISSING')
    if mode == 'aggregate' and index == 0:
        aggregate = scheduler['aggregate']
        require(isinstance(aggregate, dict), 'AGGREGATE_CONFIG_NOT_OBJECT')
        require(
            set(aggregate) == {'flow', 'capacity_bps', 'latency_us', 'latency_source'},
            'AGGREGATE_CONFIG_SCHEMA',
        )
        flow = aggregate['flow']
        require(
            set(flow) == {*expected_flow(mode, members), 'protocol'}
            and flow['protocol'] == 6,
            'AGGREGATE_FLOW_PROTOCOL',
        )
        validate_flow_fields(
            {key: flow[key] for key in expected_flow(mode, members)}, members, mode
        )
        require(aggregate['capacity_bps'] == [1500000, 1500000], 'AGGREGATE_CAPACITY')
        require(aggregate['latency_us'] == latency_for(PROFILE), 'AGGREGATE_LATENCY')
    else:
        require(scheduler['aggregate'] is None, 'UNEXPECTED_AGGREGATE_CONFIG')
    queue = scheduler.get('aggregate_queue')
    require(isinstance(queue, list), 'AGGREGATE_QUEUE_FIELD_MISSING')
    for row in queue:
        require(
            isinstance(row, dict)
            and isinstance(row.get('path'), str)
            and isinstance(row.get('estimated_wait_us'), int)
            and row['estimated_wait_us'] >= 0,
            'AGGREGATE_QUEUE_ROW',
        )
    bridge = value.get('bridge')
    require(isinstance(bridge, dict), 'BRIDGE_TELEMETRY_MISSING')
    for key in (
        'reads',
        'writes',
        'sent',
        'dropped',
        'queued_packets',
        'queued_retained_bytes',
        'queue_peak_bytes',
        'paced',
    ):
        require(
            isinstance(bridge.get(key), int) and bridge[key] >= 0, 'BRIDGE_FIELD:' + key
        )
    require(
        isinstance(value.get('mesh', {}).get('drop_reasons'), dict),
        'DROP_REASONS_MISSING',
    )
    require(bridge['queued_packets'] <= 64, 'BRIDGE_QUEUE_PACKET_BOUND')
    require(bridge['queued_retained_bytes'] <= 128 * 1024, 'BRIDGE_QUEUE_BYTE_BOUND')
    require(bridge['queue_peak_bytes'] <= 128 * 1024, 'BRIDGE_QUEUE_PEAK_BOUND')


def wait_ready(running, members, mode):
    def check():
        values = [status(actor) for actor in running]
        for value in values:
            observe_status(value)
        peer = members[1]['node']
        kinds = (
            ('Udp4', 'Udp6')
            if mode == 'aggregate'
            else (('Udp4',) if mode == 'single4' else ('Udp6',))
        )
        paths = [row for row in values[0]['scheduler']['paths'] if row['peer'] == peer]
        chosen = []
        for kind in kinds:
            family = [
                row
                for row in paths
                if row['kind'] == kind and row.get('next_hop') in ('peer', peer)
            ]
            if len(family) != 1:
                return None
            row = family[0]
            if row.get('next_hop') not in ('peer', peer):
                return None
            chosen.append(row)
        if len({row['epoch'] for row in chosen}) != 1:
            return None
        return chosen

    until = time.monotonic() + 45
    while True:
        found = check()
        if found is not None:
            return found
        require(time.monotonic() < until, 'CONTROLLED_READY_PATHS_NOT_FOUND')
        time.sleep(0.2)


def wait_stable(running, timeout=25, quiet=1.0):
    until = time.monotonic() + timeout
    last = since = None
    while True:
        values = [status(actor) for actor in running]
        rows = []
        for index, value in enumerate(values):
            observe_status(value)
            rows.extend(
                sorted(
                    (
                        index,
                        row['path'],
                        row['metrics']['udp_sent_frames'],
                        row['metrics']['udp_sent_bytes'],
                    )
                    for row in value['path_metrics']
                )
            )
        rows = tuple(rows)
        now = time.monotonic()
        if rows == last:
            if now - since >= quiet:
                return values
        else:
            last, since = rows, now
        require(now < until, 'ENDPOINT_DATA_NOT_STABLE')
        time.sleep(0.2)


def dump(output, name, value):
    (output / name).write_text(json.dumps(value, indent=2) + '\n')


def tc_argv(base, keeper, argv):
    return base.ns_command(keeper, *argv) if keeper is not None else argv


def tc_stats(base, keeper, kind):
    argv = ['tc', '-s', '-j', kind, 'show', 'dev', 'lo']
    raw = base.checked(tc_argv(base, keeper, argv))
    return {'argv': argv, 'raw': raw, 'json': json.loads(raw) if raw.strip() else None}


def shaping_argv(profile):
    require(profile in PROFILES, 'UNKNOWN_PROFILE')
    if profile == 'plain':
        return []
    parent = '1500kbit' if profile == 'shared' else '20mbit'
    delay6 = '50ms' if profile == 'skew' else '10ms'
    return [
        ['qdisc', 'add', 'dev', 'lo', 'root', 'handle', '1:', 'htb', 'default', '30'],
        [
            'class',
            'add',
            'dev',
            'lo',
            'parent',
            '1:',
            'classid',
            '1:1',
            'htb',
            'rate',
            parent,
            'ceil',
            parent,
        ],
        [
            'class',
            'add',
            'dev',
            'lo',
            'parent',
            '1:1',
            'classid',
            '1:10',
            'htb',
            'rate',
            '1500kbit',
            'ceil',
            '1500kbit',
        ],
        [
            'class',
            'add',
            'dev',
            'lo',
            'parent',
            '1:1',
            'classid',
            '1:20',
            'htb',
            'rate',
            '1500kbit',
            'ceil',
            '1500kbit',
        ],
        [
            'class',
            'add',
            'dev',
            'lo',
            'parent',
            '1:1',
            'classid',
            '1:30',
            'htb',
            'rate',
            '64kbit',
            'ceil',
            parent,
        ],
        [
            'qdisc',
            'add',
            'dev',
            'lo',
            'parent',
            '1:10',
            'handle',
            '10:',
            'netem',
            'delay',
            '10ms',
            'limit',
            '1024',
        ],
        [
            'qdisc',
            'add',
            'dev',
            'lo',
            'parent',
            '1:20',
            'handle',
            '20:',
            'netem',
            'delay',
            delay6,
            'limit',
            '1024',
        ],
        [
            'filter',
            'add',
            'dev',
            'lo',
            'parent',
            '1:',
            'protocol',
            'ip',
            'prio',
            '1',
            'flower',
            'ip_proto',
            'udp',
            'src_port',
            '47817',
            'dst_port',
            '47819',
            'classid',
            '1:10',
        ],
        [
            'filter',
            'add',
            'dev',
            'lo',
            'parent',
            '1:',
            'protocol',
            'ipv6',
            'prio',
            '2',
            'flower',
            'ip_proto',
            'udp',
            'src_port',
            '47817',
            'dst_port',
            '47819',
            'classid',
            '1:20',
        ],
    ]


def start_shaping(base, keeper, profile, analysis):
    info = {
        'profile': profile,
        'namespace': (
            'current owned loopback before base.execute'
            if keeper is None
            else 'source owned loopback'
        ),
        'before': {},
        'commands': [],
    }
    if profile == 'plain':
        info['qdisc'] = 'none'
        analysis['shaping'] = info
        return info
    try:
        info['before'] = {
            'qdisc': tc_stats(base, keeper, 'qdisc'),
            'class': tc_stats(base, keeper, 'class'),
        }
        for argv in shaping_argv(profile):
            info['commands'].append(
                {
                    'argv': argv,
                    'stdout': base.checked(tc_argv(base, keeper, ['tc', *argv])),
                }
            )
        info['after_setup'] = {
            'qdisc': tc_stats(base, keeper, 'qdisc'),
            'class': tc_stats(base, keeper, 'class'),
        }
    except BaseException:
        info['status'] = 'FAIL_SHAPING'
        analysis['shaping'] = info
        cleanup_shaping(base, keeper, info)
        raise
    analysis['shaping'] = info
    return info


def finish_shaping(base, keeper, info):
    if info['profile'] == 'plain':
        return
    info['after_bulk'] = {
        'qdisc': tc_stats(base, keeper, 'qdisc'),
        'class': tc_stats(base, keeper, 'class'),
    }


def cleanup_shaping(base, keeper, info):
    if info.get('profile') == 'plain' or not info.get('commands'):
        info['cleanup'] = {'status': 'NOT_INSTALLED'}
        return
    command = ['tc', 'qdisc', 'del', 'dev', 'lo', 'root', 'handle', '1:']
    try:
        output = base.checked(tc_argv(base, keeper, command))
        info['cleanup'] = {'status': 'PASS', 'argv': command, 'stdout': output}
    except (OSError, RuntimeError, subprocess.SubprocessError) as error:
        info['cleanup'] = {'status': 'FAIL', 'argv': command, 'error': str(error)}


def capture_buckets(records):
    buckets = {}
    for row in records:
        key = FLOW.count_key(row)
        bucket = buckets.setdefault(key, {'frames': 0, 'mesh_bytes': 0, 'large': False})
        bucket['frames'] += 1
        bucket['mesh_bytes'] += row['mesh_bytes']
        bucket['large'] = bucket['large'] or row['mesh_bytes'] >= 512
    return buckets


def check_tx_deltas(before, after, buckets, members):
    active, index = [], {}
    for number, (old_value, new_value) in enumerate(zip(before, after)):
        old = {row['path']: row['metrics'] for row in old_value['path_metrics']}
        new = {row['path']: row['metrics'] for row in new_value['path_metrics']}
        mapped = {row['path']: row for row in new_value['scheduler']['paths']}
        for path_id, metrics in old.items():
            if path_id not in new:
                require(
                    int(metrics['udp_sent_frames']) == 0
                    and int(metrics['udp_sent_bytes']) == 0,
                    'TX_PATH_RETIRED_WITHOUT_MAPPING:' + path_id,
                )
        for path_id, metrics in new.items():
            previous = old.get(path_id, {})
            delta = (
                int(metrics['udp_sent_frames'])
                - int(previous.get('udp_sent_frames', 0)),
                int(metrics['udp_sent_bytes']) - int(previous.get('udp_sent_bytes', 0)),
            )
            require(min(delta) >= 0, 'PATH_COUNTER_WENT_BACKWARDS')
            if delta != (0, 0):
                require(path_id in mapped, 'UNMAPPED_TX_PATH:' + path_id)
                actual = buckets.get(
                    FLOW.path_key(mapped[path_id]), {'frames': 0, 'mesh_bytes': 0}
                )
                require(
                    delta == (actual['frames'], actual['mesh_bytes']),
                    f'PATH_CAPTURE_COUNT_MISMATCH:{path_id}:{delta!r}',
                )
                active.append(
                    {
                        'node': members[number]['node'],
                        'path': path_id,
                        'frames': delta[0],
                        'mesh_bytes': delta[1],
                    }
                )
    for number, value in enumerate(after):
        for path in value['scheduler']['paths']:
            key = FLOW.path_key(path)
            require(key not in index, 'AMBIGUOUS_PATH_KEY')
            index[key] = (members[number]['node'], path['peer'], path['epoch'])
    FLOW.check_counters(CAPTURE_RECORDS, index)
    return active, index


def check_business_flow(value, mode, members):
    expected = expected_flow(mode, members)
    rows = [
        row
        for row in value['scheduler']['flows']
        if int(row['protocol']) == 6
        and row['source'] == expected['source']
        and row['destination'] == expected['destination']
        and int(row['source_port']) == SOURCE_PORT
        and int(row['destination_port']) == DESTINATION_PORT
    ]
    require(len(rows) == 1, f'BUSINESS_FLOW_COUNT:{len(rows)}')
    others = [
        row
        for row in value['scheduler']['flows']
        if int(row['source_port']) == SOURCE_PORT
        and int(row['destination_port']) == DESTINATION_PORT
        and (
            row['source'] != expected['source']
            or row['destination'] != expected['destination']
        )
    ]
    require(not others, 'EXTRA_FIXED_PORT_BUSINESS_FLOW')


CAPTURE_RECORDS = []
FLOW = None


def run_case(ctx, analysis):
    global CAPTURE_RECORDS
    base, running, keepers = ctx['base'], ctx['running'], ctx['keepers']
    members, output = ctx['public']['members'], ctx['output']
    source = expected_flow(MODE, members)
    analysis.update(mode=MODE, profile=PROFILE, configs=CONFIGS, keepers=keepers)
    dump(output, 'aggregate-configs.json', CONFIGS)
    target_rows = wait_ready(running, members, MODE)
    target_ids = [row['path'] for row in target_rows]
    analysis['target_paths'] = [
        {key: row[key] for key in ('path', 'kind', 'peer', 'epoch', 'next_hop')}
        for row in target_rows
    ]
    shaping = ctx['shaping']
    analysis['shaping'] = shaping
    before = wait_stable(running)
    for index, value in enumerate(before):
        validate_aggregate(value, MODE, index, members)
        dump(output, f'aggregate-before-node{index}.json', value)
    analysis['before_bridge'] = [value['bridge'] for value in before]
    analysis['before_scheduler'] = [
        {
            'aggregate': value['scheduler']['aggregate'],
            'aggregate_queue': value['scheduler']['aggregate_queue'],
        }
        for value in before
    ]
    cpu_before = {
        'source': read_cpu(running[0].process.pid),
        'receiver': read_cpu(running[1].process.pid),
    }
    capture = FLOW.Capture(output)
    try:
        capture.start()
    except BaseException as error:
        try:
            capture.finish()
        except BaseException as cleanup:  # noqa: BLE001 - Preserve cleanup and original failures.
            analysis['capture_cleanup_error'] = f'{type(cleanup).__name__}:{cleanup}'
        analysis['status'] = (
            'BLOCKED_ENVIRONMENT'
            if isinstance(error, PermissionError)
            else 'FAIL_CAPTURE'
        )
        analysis['error'] = f'{type(error).__name__}:{error}'
        dump(output, 'aggregate.json', analysis)
        raise
    try:
        wall_started = time.monotonic()
        raw = base.checked(
            base.ns_command(
                keepers[0],
                sys.executable,
                '-B',
                str(Path(__file__).resolve()),
                '--client',
                source['source'],
                source['destination'],
                str(DESTINATION_PORT),
            )
        )
        wall_finished = time.monotonic()
        measurement = json.loads(raw)
        validate_measurement(measurement, BULK_BYTES)
        analysis['client'] = measurement
        cpu_after = {
            'source': read_cpu(running[0].process.pid),
            'receiver': read_cpu(running[1].process.pid),
        }
        after = wait_stable(running)
        for previous, current in zip(before, after, strict=True):
            old_drops = previous['mesh']['drop_reasons']
            new_drops = current['mesh']['drop_reasons']
            require(
                new_drops.get('REPLAY_OR_TOO_OLD', 0)
                == old_drops.get('REPLAY_OR_TOO_OLD', 0),
                'VALID_DATA_REJECTED_BY_REPLAY_WINDOW',
            )
            resources = current['diagnostics']['resources']
            require(
                resources['reassembly_groups'] == 0
                and resources['reassembly_reserved_bytes'] == 0,
                'REASSEMBLY_RESOURCES_NOT_DRAINED',
            )
        finish_shaping(base, None, shaping)
        for index, value in enumerate(after):
            validate_aggregate(value, MODE, index, members)
            dump(output, f'aggregate-after-node{index}.json', value)
        analysis['after_bridge'] = [value['bridge'] for value in after]
        analysis['after_scheduler'] = [
            {
                'aggregate': value['scheduler']['aggregate'],
                'aggregate_queue': value['scheduler']['aggregate_queue'],
            }
            for value in after
        ]
        analysis['capture'] = capture.finish()
    except BaseException:
        try:
            analysis['capture'] = capture.finish()
        except BaseException as cleanup:  # noqa: BLE001 - Preserve the original failure after cleanup.
            analysis['capture_cleanup_error'] = f'{type(cleanup).__name__}:{cleanup}'
        dump(output, 'aggregate.json', analysis)
        raise
    CAPTURE_RECORDS = capture.records
    analysis['cpu'] = {
        'source': cpu_delta(cpu_before['source'], cpu_after['source']),
        'receiver': cpu_delta(cpu_before['receiver'], cpu_after['receiver']),
        'excludes': 'capture thread and helper processes; member PIDs only',
        'source_pid': running[0].process.pid,
        'receiver_pid': running[1].process.pid,
    }
    analysis['bulk_process_wall_seconds'] = wall_finished - wall_started
    check_business_flow(after[0], MODE, members)
    buckets = capture_buckets(capture.records)
    active, index = check_tx_deltas(before, after, buckets, members)
    analysis['tx_deltas'] = active
    analysis['counter_index'] = {
        f'{key[0]}|{key[1]}|{key[2]}|{key[3]}': value for key, value in index.items()
    }
    source_paths = {row['path']: row for row in after[0]['scheduler']['paths']}
    peer_paths = {
        key for key, row in source_paths.items() if row['peer'] == members[1]['node']
    }
    actual_forward = {
        row['path']
        for row in active
        if row['node'] == members[0]['node'] and row['path'] in peer_paths
    }
    require(actual_forward == set(target_ids), 'UNEXPECTED_FORWARD_PATH_OR_RELAY')
    for path_id in target_ids:
        require(path_id in source_paths, 'TARGET_PATH_DISAPPEARED:' + path_id)
        bucket = buckets.get(FLOW.path_key(source_paths[path_id]), {})
        require(bucket.get('large') is True, 'NO_LARGE_DATA_FRAME:' + path_id)
    analysis['capture']['large_frames_required'] = target_ids
    analysis['data_records'] = len(capture.records)
    analysis['hashes'] = {}
    for name in (
        [f'aggregate-before-node{i}.json' for i in range(3)]
        + [f'aggregate-after-node{i}.json' for i in range(3)]
        + ['aggregate-configs.json', 'capture.pcap', 'data.jsonl']
    ):
        path = output / name
        if path.exists():
            analysis['hashes'][name] = hashlib.sha256(path.read_bytes()).hexdigest()
    analysis['status'] = 'PASS_OWN_CHECKS'
    dump(output, 'aggregate.json', analysis)


def execute(binary, output, mode, profile):
    global MODE, PROFILE
    for index in range(len(FIXED_PORTS)):
        FLOW.reject_loopback_bind(member_bind(mode, index))
    MODE, PROFILE = mode, profile
    require(not output.exists(), 'OUTPUT_ALREADY_EXISTS')
    namespace = FLOW.require_owned_namespace()
    base = FLOW.load_base()
    stored = {}
    shape_analysis = {}
    try:
        shaping = start_shaping(base, None, profile, shape_analysis)
    except BaseException as error:  # noqa: BLE001 - Every setup failure is retained as FAIL evidence.
        output.mkdir(mode=0o700, parents=False, exist_ok=False)
        result = {
            'status': 'FAIL_SHAPING',
            'scope': 'owned_namespace_controlled_single_tcp_aggregate',
            'mode': mode,
            'profile': profile,
            'namespace': namespace,
            'physical_network_claimed': False,
            'error': f'{type(error).__name__}:{error}',
            'shaping': shape_analysis.get('shaping'),
        }
        dump(output, 'aggregate-result.json', result)
        print(
            json.dumps(
                {
                    'status': 'FAIL_SHAPING',
                    'result': str(output / 'aggregate-result.json'),
                }
            )
        )
        return 1

    def scenario(ctx):
        ctx['base'] = base
        ctx['shaping'] = shaping
        stored.update(ctx)
        case = ctx['report'].setdefault('cases', {}).setdefault('tcp_aggregate', {})
        try:
            run_case(ctx, case)
        except BaseException as error:
            case.setdefault('status', 'FAIL_AGGREGATE')
            case.setdefault('error', f'{type(error).__name__}:{error}')
            dump(ctx['output'], 'aggregate.json', case)
            raise

    original_actor = base.Actor

    class AggregatedBackendActor(original_actor):
        def __init__(self, args, directory, name, pass_fds=()):
            args = list(args)
            if '--backend' in args:
                position = args.index('--backend')
                require(
                    position > 0
                    and Path(args[position - 1]).resolve()
                    == Path(base.__file__).resolve(),
                    'UNEXPECTED_BACKEND_COMMAND',
                )
                args[position - 1] = str(Path(__file__).resolve())
            super().__init__(args, directory, name, pass_fds=pass_fds)

    base.Actor = AggregatedBackendActor
    try:
        exit_code = base.execute(
            binary,
            output,
            ipv6=False,
            scenario=scenario,
            configure_member=configure_member,
        )
    finally:
        base.Actor = original_actor
        cleanup_shaping(base, None, shaping)
    try:
        base_result = json.loads((output / 'result.json').read_text())
    except (OSError, ValueError) as error:
        base_result = {
            'status': 'FAIL_BASE_RESULT_UNREADABLE',
            'reason': f'{type(error).__name__}:{error}',
        }
    case = stored.get('report', {}).get('cases', {}).get('tcp_aggregate', {})
    receiver_rows = []
    for actor in stored.get('actors', []):
        for line in actor.output:
            try:
                row = json.loads(line)
            except ValueError:
                continue
            if (
                row.get('event') == 'backend_done'
                and row.get('peer_port') == SOURCE_PORT
            ):
                receiver_rows.append(row)
    receiver_ok = (
        len(receiver_rows) == 1
        and receiver_rows[0]['bytes'] == BULK_BYTES
        and receiver_rows[0]['receive_buffer_requested'] == SOCKET_BUFFER_REQUEST
        and SOCKET_BUFFER_REQUEST
        <= receiver_rows[0]['receive_buffer_actual']
        <= 2 * SOCKET_BUFFER_REQUEST
    )
    case['receiver_socket'] = (
        receiver_rows[0] if len(receiver_rows) == 1 else receiver_rows
    )
    case['receiver_buffer_verified'] = receiver_ok
    dump(output, 'aggregate.json', case)
    cleaned = (
        base_result.get('cleanup_errors') == []
        and base_result.get('private_role_ids_retired') is True
        and base_result.get('work_directory_removed') is True
        and base_result.get('owned_pids_absent') is True
    )
    passed = (
        exit_code == 0
        and str(base_result.get('status', '')).startswith('PASS_')
        and case.get('status') == 'PASS_OWN_CHECKS'
        and receiver_ok
        and shaping.get('cleanup', {}).get('status') in ('PASS', 'NOT_INSTALLED')
        and cleaned
    )
    status_text = (
        'PASS_AGGREGATE_ISOLATED'
        if passed
        else case.get('status', 'FAIL_CASE_OR_BASELINE')
    )
    if status_text == 'PASS_OWN_CHECKS':
        status_text = 'FAIL_BASE_DRIVER_OR_CLEANUP'
    result = {
        'status': status_text,
        'scope': 'owned_namespace_controlled_single_tcp_aggregate',
        'mode': mode,
        'profile': profile,
        'namespace': namespace,
        'physical_network_claimed': False,
        'aggregate_claimed': mode == 'aggregate',
        'throughput_source': 'measured_payload_bytes_and_wall_clock',
        'configured_capacity_used_for_throughput': False,
        'ratio_rule': 'parent compares three measured samples; no relaxation here',
        'base_status_semantics': 'legacy hook label only; Exposure remains disabled',
        'binary_sha256': hashlib.sha256(binary.read_bytes()).hexdigest(),
        'script_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        'base_driver_sha256': hashlib.sha256(
            Path(base.__file__).read_bytes()
        ).hexdigest(),
        'capture_helper_sha256': hashlib.sha256(
            Path(FLOW.__file__).read_bytes()
        ).hexdigest(),
        'base_exit': exit_code,
        'base_status': base_result.get('status'),
        'base_reason': base_result.get('reason'),
        'base_cleanup_ok': cleaned,
        'receiver_buffer_verified': receiver_ok,
        'aggregate_result': 'aggregate.json',
        'aggregate_status': case.get('status'),
        'aggregate_error': case.get('error'),
        'shaping': shaping,
    }
    dump(output, 'aggregate-result.json', result)
    print(
        json.dumps(
            {'status': status_text, 'result': str(output / 'aggregate-result.json')}
        )
    )
    return 0 if passed else 1


def self_test():
    members = [
        {'ipv4': '172.29.0.2', 'ipv6': 'fd42:6::2', 'node': '03' * 32},
        {'ipv4': '172.29.0.3', 'ipv6': 'fd42:6::3', 'node': '05' * 32},
        {'ipv4': '172.29.0.4', 'ipv6': 'fd42:6::4', 'node': '04' * 32},
    ]
    single4 = member_profile('single4', 'plain', 0, members)
    require(
        single4
        == {
            'path_mode': 'failover',
            'bind': ['127.0.0.1:47817'],
            'exposure_enabled': False,
        },
        'SINGLE4_CONFIG',
    )
    single6 = member_profile('single6', 'skew', 2, members)
    require(
        single6['bind'] == ['[::1]:47821']
        and single6['path_mode'] == 'failover'
        and 'aggregate' not in single6,
        'SINGLE6_CONFIG',
    )
    source = member_profile('aggregate', 'skew', 0, members)
    require(
        source['path_mode'] == 'aggregate'
        and source['bind'] == ['127.0.0.1:47817', '[::1]:47817']
        and source['aggregate']
        == {
            'source': '172.29.0.2',
            'destination': '172.29.0.3',
            'source_port': 20000,
            'destination_port': 8080,
            'capacity_bps': [1500000, 1500000],
            'latency_us': [10000, 50000],
        },
        'AGGREGATE_SOURCE_CONFIG',
    )
    other = member_profile('aggregate', 'plain', 1, members)
    require(
        other['path_mode'] == 'flow_balance' and 'aggregate' not in other,
        'AGGREGATE_PEER_CONFIG',
    )
    require(
        member_profile('aggregate', 'plain', 0, members)['aggregate']['latency_us']
        == [0, 0],
        'PLAIN_LATENCY',
    )
    require(latency_for('independent') == [10000, 10000], 'INDEPENDENT_LATENCY')
    validate_flow_fields(expected_flow('aggregate', members), members, 'aggregate')
    bad = dict(expected_flow('aggregate', members), source='172.29.9.9')
    for flow in (
        bad,
        dict(expected_flow('aggregate', members), source_port=0),
        dict(expected_flow('aggregate', members), destination_port=8443),
        dict(expected_flow('aggregate', members), protocol=6),
    ):
        try:
            validate_flow_fields(flow, members, 'aggregate')
        except RuntimeError:
            pass
        else:
            raise AssertionError('non-whitelisted flow accepted')
    stat = '1234 (weird ) name) S 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20\n'
    cpu = parse_cpu_stat(stat, '100 20 5 1 0 6 0\n')
    require(
        cpu['utime_ticks'] == 11
        and cpu['stime_ticks'] == 12
        and cpu['starttime_ticks'] == 19
        and cpu['statm'] == ['100', '20', '5', '1', '0', '6', '0'],
        'CPU_STAT_PARSE',
    )
    before = {'utime_ticks': 5, 'stime_ticks': 7, 'statm': ['1']}
    after = {'utime_ticks': 8, 'stime_ticks': 9, 'statm': ['2']}
    require(cpu_delta(before, after)['ticks'] == 5, 'CPU_DELTA')
    try:
        cpu_delta(after, before)
    except RuntimeError:
        pass
    else:
        raise AssertionError('negative CPU delta accepted')
    raw = bytearray(104)
    raw[5] = 0x0B
    struct.pack_into('<III', raw, 16, 1000, 0, 0)
    struct.pack_into('<I', raw, 68, 4321)
    struct.pack_into('<I', raw, 100, 3)
    info = parse_tcp_info(bytes(raw))
    require(
        info['complete'] is True
        and info['snd_mss'] == 1000
        and info['rtt_us'] == 4321
        and info['total_retrans'] == 3
        and info['options'] == 0x0B,
        'TCP_INFO_PARSE',
    )
    require(parse_tcp_info(b'short')['complete'] is False, 'TCP_INFO_SHORT')
    sample = {
        'bytes': 1024,
        'source_port': 20000,
        'destination_port': 8080,
        'wall_seconds': 0.5,
        'throughput_bps': 16384,
        'provenance': 'measured_payload_bytes_and_wall_clock',
        'fin_eof': True,
    }
    require(validate_measurement(sample, 1024) == 16384, 'MEASUREMENT_PARSE')
    for broken in (
        dict(sample, bytes=1),
        dict(sample, wall_seconds=0),
        dict(sample, throughput_bps=999999),
        dict(sample, fin_eof=False),
        dict(sample, provenance='configured_capacity'),
    ):
        try:
            validate_measurement(broken, 1024)
        except RuntimeError:
            pass
        else:
            raise AssertionError('invalid measurement accepted')
    require(ratio_inputs([sample] * 3) == [16384] * 3, 'RATIO_INPUTS')
    for rows in (
        [sample],
        [sample] * 2,
        [dict(sample, throughput_bps=0)] * 3,
        [dict(sample, provenance='configured_capacity')] * 3,
    ):
        try:
            ratio_inputs(rows)
        except RuntimeError:
            pass
        else:
            raise AssertionError('invalid ratio input accepted')
    require(shaping_argv('plain') == [], 'PLAIN_SHAPING_MUST_BE_EMPTY')
    skew = shaping_argv('skew')
    require(
        any('50ms' in row for row in skew)
        and sum('flower' in row for row in skew) == 2,
        'SHAPING_ARGV',
    )
    require(
        all(
            'src_port' in row
            and 'dst_port' in row
            and '47817' in row
            and '47819' in row
            for row in skew
            if 'flower' in row
        ),
        'SHAPING_FLOW_WHITELIST',
    )
    print('SELF_TEST PASS')


def main():
    global FLOW
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--self-test', action='store_true')
    parser.add_argument('--backend', nargs=3, help=argparse.SUPPRESS)
    parser.add_argument('--client', nargs=3, help=argparse.SUPPRESS)
    parser.add_argument('--execute', action='store_true')
    parser.add_argument('--binary', type=Path)
    parser.add_argument('--output', type=Path)
    parser.add_argument('--mode', choices=MODES, default='aggregate')
    parser.add_argument('--profile', choices=PROFILES, default='plain')
    args = parser.parse_args()
    if args.self_test:
        self_test()
        return 0
    FLOW, base = (
        load_helpers()
        if (args.backend or args.client or args.execute)
        else (None, None)
    )
    if args.backend:
        address, port, label = args.backend
        backend(base, address, int(port), label)
        return 0
    if args.client:
        source, destination, port = args.client
        base.owned_child(source, int(port))
        base.owned_child(destination, int(port))
        run_client(base, source, destination, int(port))
        return 0
    if not args.execute or not args.binary or not args.output:
        parser.error('explicit --execute, --binary and new --output required')
    if not args.binary.is_absolute() or not args.output.is_absolute():
        parser.error('binary and output must be absolute')
    return execute(args.binary, args.output, args.mode, args.profile)


if __name__ == '__main__':
    raise SystemExit(main())
