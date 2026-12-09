#!/usr/bin/env python3
"""Owned-namespace flow-balance DATA counting; default performs no experiment."""

import argparse
import fcntl
import hashlib
import importlib.util
import ipaddress
import json
import os
import socket
import struct
import subprocess
import sys
import threading
import time
from pathlib import Path

FIXED_PORTS = (47817, 47819, 47821)
DATA_PREFIXES = (0x11, 0x12)
HEADER_LEN = 12
PACKET_OUTGOING = 4
DATA_LIMIT = 20000
PCAP_LIMIT = 32 * 1024 * 1024
PCAP_GLOBAL = struct.pack('<IHHIIII', 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
ETH_P_ALL = 3


def require(condition, code):
    if not condition:
        raise RuntimeError(code)


def be16(value):
    return int.from_bytes(value, 'big')


def parse_frame(frame, packet_type):
    """Return the UDP view of one AF_PACKET frame, or None for ignore/no-UDP."""
    if packet_type != PACKET_OUTGOING:
        return None  # The loopback PACKET_HOST copy is never counted.
    require(len(frame) >= 14, 'SHORT_ETHERNET')
    ethertype = be16(frame[12:14])
    if ethertype == 0x0800:
        offset = 14
        require(len(frame) >= offset + 20, 'SHORT_IPV4')
        require(frame[offset] >> 4 == 4, 'BAD_IPV4_VERSION')
        ihl = (frame[offset] & 0x0F) * 4
        require(ihl >= 20 and len(frame) >= offset + ihl + 8, 'SHORT_IPV4')
        if frame[offset + 9] != 17:
            return None
        total = be16(frame[offset + 2 : offset + 4])
        require(
            be16(frame[offset + 6 : offset + 8]) & 0x3FFF == 0,
            'UNDERLAY_FRAGMENT_UNSUPPORTED',
        )
        ip_end = offset + total
        require(total >= ihl + 8 and offset + total <= len(frame), 'TRUNCATED_IPV4')
        family = 4
        source = socket.inet_ntop(socket.AF_INET, frame[offset + 12 : offset + 16])
        destination = socket.inet_ntop(socket.AF_INET, frame[offset + 16 : offset + 20])
        udp = offset + ihl
    elif ethertype == 0x86DD:
        offset = 14
        require(len(frame) >= offset + 40 + 8, 'SHORT_IPV6')
        require(frame[offset] >> 4 == 6, 'BAD_IPV6_VERSION')
        payload_length = be16(frame[offset + 4 : offset + 6])
        ip_end = offset + 40 + payload_length
        if frame[offset + 6] != 17:
            return None  # Extension headers are deliberately out of scope.
        require(
            payload_length >= 8 and offset + 40 + payload_length <= len(frame),
            'TRUNCATED_IPV6',
        )
        family = 6
        source = socket.inet_ntop(socket.AF_INET6, frame[offset + 8 : offset + 24])
        destination = socket.inet_ntop(
            socket.AF_INET6, frame[offset + 24 : offset + 40]
        )
        udp = offset + 40
    else:
        return None
    source_port = be16(frame[udp : udp + 2])
    destination_port = be16(frame[udp + 2 : udp + 4])
    udp_length = be16(frame[udp + 4 : udp + 6])
    require(udp_length >= 8 and udp + udp_length <= ip_end, 'TRUNCATED_UDP')
    return {
        'family': family,
        'source': source,
        'destination': destination,
        'source_port': source_port,
        'destination_port': destination_port,
        'payload': bytes(frame[udp + 8 : udp + udp_length]),
    }


def data_header(payload):
    """Recognise only a complete DATA v1 header; no plaintext is retained."""
    if not payload or payload[0] not in DATA_PREFIXES:
        return None
    require(len(payload) >= HEADER_LEN, 'TRUNCATED_DATA_HEADER')
    label = be16(payload[2:4])
    return {
        'prefix': payload[0],
        'label': label,
        'counter': be16(payload[4:12]),
        'mesh_bytes': len(payload),
    }


def path_key(path):
    local = int(path['local'].rsplit(':', 1)[1])
    remote = int(path['remote'].rsplit(':', 1)[1])
    return (path['kind'], local, remote, int(path['label']))


def count_key(record):
    return (
        f'Udp{record["family"]}',
        record['source_port'],
        record['destination_port'],
        record['label'],
    )


def check_counters(records, index):
    seen = set()
    for row in records:
        group = index.get(count_key(row))
        require(group is not None, 'UNKNOWN_OR_AMBIGUOUS_DATA_PATH')
        token = (group, row['counter'])
        require(token not in seen, 'DATA_COUNTER_REPLAY')
        seen.add(token)


def match_counts(expected, actual):
    require(expected == actual, f'PATH_CAPTURE_COUNT_MISMATCH:{expected!r}:{actual!r}')


def check_limits(data_count, pcap_bytes):
    require(data_count <= DATA_LIMIT, 'DATA_RECORD_LIMIT')
    require(pcap_bytes <= PCAP_LIMIT, 'PCAP_SIZE_LIMIT')


class Capture:
    def __init__(self, output):
        self.pcap_path = output / 'capture.pcap'
        self.jsonl_path = output / 'data.jsonl'
        self.stop = threading.Event()
        self.ready = threading.Event()
        self.error = None
        self.records = []
        self.pcap_bytes = len(PCAP_GLOBAL)
        self.thread = None
        self.sock = None

    def start(self):
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()
        require(self.ready.wait(3), 'CAPTURE_NOT_READY')
        if self.error is not None:
            raise self.error

    def _run(self):
        pcap = jsonl = None
        try:
            pcap = self.pcap_path.open('wb')
            jsonl = self.jsonl_path.open('w')
            pcap.write(PCAP_GLOBAL)
            self.sock = socket.socket(
                socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL)
            )
            self.sock.bind(('lo', 0))
            self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)
            self.receive_buffer = self.sock.getsockopt(
                socket.SOL_SOCKET, socket.SO_RCVBUF
            )
            self.sock.settimeout(0.25)
            self.ready.set()
            while not self.stop.is_set():
                try:
                    frame, address = self.sock.recvfrom(65535)
                except TimeoutError:
                    continue
                view = parse_frame(frame, address[2])
                if view is None:
                    continue
                if (
                    view['source_port'] not in FIXED_PORTS
                    and view['destination_port'] not in FIXED_PORTS
                ):
                    continue
                if self.pcap_bytes + 16 + len(frame) > PCAP_LIMIT:
                    raise RuntimeError('PCAP_SIZE_LIMIT')
                stamp = time.time()
                pcap.write(
                    struct.pack(
                        '<IIII',
                        int(stamp),
                        int((stamp % 1) * 1000000),
                        len(frame),
                        len(frame),
                    )
                    + frame
                )
                self.pcap_bytes += 16 + len(frame)
                header = data_header(view['payload'])
                if header is None:
                    continue
                if len(self.records) >= DATA_LIMIT:
                    raise RuntimeError('DATA_RECORD_LIMIT')
                row = {
                    'time_unix': stamp,
                    'family': view['family'],
                    'source': view['source'],
                    'destination': view['destination'],
                    'source_port': view['source_port'],
                    'destination_port': view['destination_port'],
                    'mesh_bytes': header['mesh_bytes'],
                    'prefix': header['prefix'],
                    'label': header['label'],
                    'counter': header['counter'],
                    'packet_sha256': hashlib.sha256(frame).hexdigest(),
                }
                self.records.append(row)
                jsonl.write(json.dumps(row) + '\n')
            check_limits(len(self.records), self.pcap_bytes)
        except Exception as error:  # noqa: BLE001 - The owner must receive every thread failure.
            self.error = error
            self.ready.set()
        finally:
            if self.sock is not None:
                self.sock.close()
            if pcap is not None:
                pcap.close()
            if jsonl is not None:
                jsonl.close()

    def finish(self):
        self.stop.set()
        self.thread.join(timeout=3)
        require(not self.thread.is_alive(), 'CAPTURE_THREAD_NOT_STOPPED')
        check_limits(len(self.records), self.pcap_bytes)
        if self.error is not None:
            raise self.error
        return {
            'status': 'stopped',
            'records': len(self.records),
            'pcap_bytes': self.pcap_bytes,
            'thread_stopped': True,
            'receive_buffer_bytes': self.receive_buffer,
            'direction': 'PACKET_OUTGOING only; loopback incoming copy excluded',
        }


def load_base():
    path = Path(__file__).with_name('netns-tcp-lab.py')
    spec = importlib.util.spec_from_file_location('netns_tcp_lab_driver', path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def require_owned_namespace():
    uid_map = Path('/proc/self/uid_map').read_text().split()
    require(uid_map != ['0', '0', '4294967295'], 'OWNED_USER_NAMESPACE_REQUIRED')
    netfd = os.open('/proc/self/ns/net', os.O_RDONLY | os.O_CLOEXEC)
    ownerfd = None
    try:
        ownerfd = fcntl.ioctl(
            netfd, 0xB701
        )  # NS_GET_USERNS: kernel-owned namespace relation.
        owner = os.fstat(ownerfd).st_ino
        current_userns = os.stat('/proc/self/ns/user').st_ino
        require(owner == current_userns, 'NETNS_NOT_OWNED_BY_CURRENT_USERNS')
    finally:
        if ownerfd is not None:
            os.close(ownerfd)
        os.close(netfd)
    completed = subprocess.run(
        ['ip', '-j', 'link', 'show'],
        check=False,
        capture_output=True,
        text=True,
        timeout=5,
    )
    require(completed.returncode == 0, 'INTERFACE_PROBE_FAILED')
    names = {row['ifname'] for row in json.loads(completed.stdout)}
    require(names == {'lo'}, 'ONLY_OWNED_LOOPBACK_REQUIRED')
    subprocess.run(['ip', 'link', 'set', 'lo', 'up'], check=True, timeout=5)
    return {
        'uid_map': uid_map,
        'netns': os.readlink('/proc/self/ns/net'),
        'owner_userns_inode': owner,
        'current_userns_inode': current_userns,
        'interfaces': sorted(names),
        'ownership_source': 'NS_GET_USERNS',
    }


def status(actor):
    return actor.command({'op': 'status'}, 'status')


def observe(value):
    scheduler = value['scheduler']
    require(scheduler['mode'] == 'flow_balance', 'FLOW_BALANCE_NOT_ENABLED')
    paths = scheduler['paths']
    flows = scheduler['flows']
    require(
        scheduler['paths_total'] == len(paths) <= scheduler['path_report_limit'],
        'SCHEDULER_PATHS_TRUNCATED',
    )
    require(
        scheduler['flows_total'] == len(flows) <= scheduler['flow_report_limit'],
        'SCHEDULER_FLOWS_TRUNCATED',
    )
    metrics = value['path_metrics']
    require(
        value['path_metrics_total']
        == len(metrics)
        <= value['path_metrics_report_limit'],
        'PATH_METRICS_TRUNCATED',
    )


def wait_for(check, code, timeout=45):
    until = time.monotonic() + timeout
    while True:
        found = check()
        if found is not None:
            return found
        require(time.monotonic() < until, code)
        time.sleep(0.2)


def pair_paths(value, peer):
    paths = [row for row in value['scheduler']['paths'] if row['peer'] == peer]
    udp4 = [row for row in paths if row['kind'] == 'Udp4']
    udp6 = [row for row in paths if row['kind'] == 'Udp6']
    if not udp4 or not udp6:
        return None
    epochs = {row['epoch'] for row in udp4 + udp6}
    if len(epochs) != 1:
        return None
    return udp4[0], udp6[0]


def wait_stable(actor, path_ids, timeout=20, quiet=1.0):
    until = time.monotonic() + timeout
    last = None
    since = None
    while True:
        value = status(actor)
        observe(value)
        rows = sorted(
            (
                row['path'],
                row['metrics']['udp_sent_frames'],
                row['metrics']['udp_sent_bytes'],
            )
            for row in value['path_metrics']
            if row['path'] in path_ids
        )
        now = time.monotonic()
        if rows == last:
            if now - since >= quiet:
                return value
        else:
            last, since = rows, now
        require(now < until, 'DATA_COUNTER_NOT_STABLE')
        time.sleep(0.2)


def dump(output, name, value):
    (output / name).write_text(json.dumps(value, indent=2) + '\n')


def business_flows(value, destination):
    return {
        (
            row['source'],
            row['destination'],
            row['source_port'],
            row['destination_port'],
            int(row['protocol']),
        ): row['path']
        for row in value['scheduler']['flows']
        if int(row['protocol']) == 6
        and row['destination'] == destination
        and int(row['destination_port']) == 8080
    }


def run_flow(ctx, analysis):
    base = ctx['base']
    running = ctx['running']
    keepers = ctx['keepers']
    members = ctx['public']['members']
    output = ctx['output']
    node0, node1 = members[0]['node'], members[1]['node']

    def ready():
        first = status(running[0])
        second = status(running[1])
        observe(first)
        observe(second)
        forward = pair_paths(first, node1)
        reverse = pair_paths(second, node0)
        if forward and reverse:
            return forward, reverse
        return None

    forward, reverse = wait_for(ready, 'SCHEDULER_UDP4_UDP6_PATHS_NOT_READY')
    target = (forward[0]['path'], forward[1]['path'])
    analysis['scheduler_ready'] = {
        'node0_to_node1': [forward[0], forward[1]],
        'node1_to_node0': [reverse[0], reverse[1]],
    }
    wait_stable(running[0], set(target))
    before = [status(actor) for actor in running]
    for index, value in enumerate(before):
        observe(value)
        dump(output, f'before-node{index}.json', value)
    analysis['before_metrics'] = {
        row['path']: row['metrics'] for row in before[0]['path_metrics']
    }

    capture = Capture(output)
    try:
        capture.start()
    except BaseException as error:
        try:
            capture.finish()
        except BaseException as cleanup:  # noqa: BLE001 - Preserve both cleanup and original failures.
            analysis['capture_cleanup_error'] = f'{type(cleanup).__name__}:{cleanup}'
        if isinstance(error, PermissionError) or getattr(error, 'errno', None) == 1:
            analysis['status'] = 'BLOCKED_ENVIRONMENT'
        else:
            analysis['status'] = 'FAIL_CAPTURE'
        analysis['error'] = f'{type(error).__name__}:{error}'
        dump(output, 'flow.json', analysis)
        raise

    def batch(number):
        raw = base.checked(
            base.ns_command(
                keepers[0],
                sys.executable,
                '-B',
                base.__file__,
                '--client',
                members[1]['ipv4'],
                '8080',
                '10',
                '65536',
            )
        )
        rows = json.loads(raw)
        require(len(rows) == 10, f'BATCH_{number}_SHORT')
        require(
            all(
                row['backend'] == 'backend-1' and row['bytes'] == 65536 for row in rows
            ),
            f'BATCH_{number}_VERIFY',
        )
        dump(output, f'batch{number}-client.json', rows)
        return rows

    try:
        analysis['batch1'] = batch(1)
        wait_stable(running[0], set(target))
        middle = [status(actor) for actor in running]
        for index, value in enumerate(middle):
            observe(value)
            dump(output, f'between-node{index}.json', value)
        analysis['batch2'] = batch(2)
        wait_stable(running[0], set(target))
        after = [status(actor) for actor in running]
        for index, value in enumerate(after):
            observe(value)
            dump(output, f'after-node{index}.json', value)
        analysis['capture'] = capture.finish()
    except BaseException:
        try:
            analysis['capture'] = capture.finish()
        except BaseException as error:  # noqa: BLE001 - Preserve the original failure after cleanup.
            analysis['capture_cleanup_error'] = f'{type(error).__name__}:{error}'
        raise

    previous = business_flows(middle[0], members[1]['ipv4'])
    current = business_flows(after[0], members[1]['ipv4'])
    require(previous, 'NO_FLOW_BINDINGS_AFTER_BATCH1')
    require(
        all(
            key in current and current[key] == value for key, value in previous.items()
        ),
        'FLOW_KEY_MIGRATED_OR_EVICTED',
    )
    businesses = {
        row['path'] for row in after[0]['scheduler']['paths'] if row['path'] in target
    }
    require(businesses == set(target), 'TARGET_PATH_DISAPPEARED')
    for path_id in target:
        require(
            any(value == path_id for value in current.values()),
            'TARGET_PATH_WITHOUT_FLOW:' + path_id,
        )

    captured = {}
    for row in capture.records:
        key = count_key(row)
        bucket = captured.setdefault(
            key, {'frames': 0, 'mesh_bytes': 0, 'large': False}
        )
        bucket['frames'] += 1
        bucket['mesh_bytes'] += row['mesh_bytes']
        bucket['large'] = bucket['large'] or row['mesh_bytes'] >= 512
    for path in after[0]['scheduler']['paths']:
        key = path_key(path)
        if path['path'] in target:
            require(
                captured.get(key, {}).get('large', False),
                'NO_LARGE_DATA_FRAME:' + path['path'],
            )

    active = []
    for number, value in enumerate(after):
        before_metrics = {
            row['path']: row['metrics'] for row in before[number]['path_metrics']
        }
        after_metrics = {row['path']: row['metrics'] for row in value['path_metrics']}
        mapped = {path['path'] for path in value['scheduler']['paths']}
        for path_id, new in after_metrics.items():
            old = before_metrics.get(path_id, {})
            delta = (
                int(new['udp_sent_frames']) - int(old.get('udp_sent_frames', 0)),
                int(new['udp_sent_bytes']) - int(old.get('udp_sent_bytes', 0)),
            )
            require(min(delta) >= 0, 'PATH_COUNTER_WENT_BACKWARDS')
            if delta != (0, 0):
                require(path_id in mapped, 'UNMAPPED_RETIRED_TX_PATH:' + path_id)
        for path in value['scheduler']['paths']:
            old = before_metrics.get(path['path'], {})
            new = after_metrics.get(path['path'], {})
            delta = (
                int(new.get('udp_sent_frames', 0)) - int(old.get('udp_sent_frames', 0)),
                int(new.get('udp_sent_bytes', 0)) - int(old.get('udp_sent_bytes', 0)),
            )
            actual = captured.get(path_key(path), {'frames': 0, 'mesh_bytes': 0})
            match_counts(delta, (actual['frames'], actual['mesh_bytes']))
            if delta != (0, 0):
                active.append(
                    {
                        'node': members[number]['node'],
                        'path': path['path'],
                        'frames': delta[0],
                        'mesh_bytes': delta[1],
                    }
                )
    require(
        set(target) <= {row['path'] for row in active}, 'TARGET_PATH_HAS_NO_TX_DELTA'
    )
    analysis['tx_deltas'] = active

    index = {}
    for number, value in enumerate(after):
        for path in value['scheduler']['paths']:
            key = path_key(path)
            require(key not in index, 'AMBIGUOUS_PATH_KEY')
            index[key] = (members[number]['node'], path['peer'], path['epoch'])
    check_counters(capture.records, index)
    analysis['data_records'] = len(capture.records)
    analysis['status'] = 'PASS_OWN_CHECKS'
    dump(output, 'flow.json', analysis)


def member_bind(index):
    port = FIXED_PORTS[index]
    return [f'127.0.0.1:{port}', f'[::1]:{port}']


def reject_loopback_bind(endpoints):
    for endpoint in endpoints:
        address = endpoint.rsplit(':', 1)[0].strip('[]')
        if ipaddress.ip_address(address).is_loopback:
            raise SystemExit(
                f'UNSUPPORTED_UNDERLAY_TOPOLOGY: member bind {endpoint} is loopback; '
                'the benchmark requires veth endpoints and capture across member namespaces'
            )


def configure_member(index, config):
    config['path_mode'] = 'flow_balance'
    config['bind'] = member_bind(index)
    config['exposure_enabled'] = False


def execute(binary, output):
    for index in range(len(FIXED_PORTS)):
        reject_loopback_bind(member_bind(index))
    namespace = require_owned_namespace()
    base = load_base()
    stored = {}

    def scenario(ctx):
        ctx['base'] = base
        stored.update(ctx)
        flow = ctx['report'].setdefault('cases', {}).setdefault('flow_balance', {})
        try:
            run_flow(ctx, flow)
        except BaseException as error:
            flow.setdefault('status', 'FAIL_FLOW_BALANCE')
            flow.setdefault('error', f'{type(error).__name__}:{error}')
            dump(ctx['output'], 'flow.json', flow)
            raise

    exit_code = base.execute(
        binary, output, scenario=scenario, configure_member=configure_member
    )
    try:
        base_result = json.loads((output / 'result.json').read_text())
    except (OSError, ValueError) as error:
        base_result = {
            'status': 'FAIL_BASE_RESULT_UNREADABLE',
            'reason': f'{type(error).__name__}:{error}',
        }
    flow = stored.get('report', {}).get('cases', {}).get('flow_balance', {})
    cleaned = (
        base_result.get('cleanup_errors') == []
        and base_result.get('private_role_ids_retired') is True
        and base_result.get('work_directory_removed') is True
        and base_result.get('owned_pids_absent') is True
    )
    passed = (
        exit_code == 0
        and str(base_result.get('status', '')).startswith('PASS_')
        and flow.get('status') == 'PASS_OWN_CHECKS'
        and cleaned
    )
    status_text = (
        'PASS_FLOW_BALANCE_ISOLATED'
        if passed
        else flow.get('status', 'FAIL_CASE_OR_BASELINE')
    )
    if status_text == 'PASS_OWN_CHECKS':
        status_text = 'FAIL_BASE_DRIVER_OR_CLEANUP'
    result = {
        'status': status_text,
        'scope': 'owned_namespace_real_tcp_flow_balance',
        'namespace': namespace,
        'counter_scope': 'source Node + peer + epoch, across all Path labels',
        'base_status_semantics': 'legacy hook label only; Exposure remains disabled',
        'physical_network_claimed': False,
        'aggregate_claimed': False,
        'binary_sha256': hashlib.sha256(binary.read_bytes()).hexdigest(),
        'script_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        'base_driver_sha256': hashlib.sha256(
            Path(base.__file__).read_bytes()
        ).hexdigest(),
        'base_exit': exit_code,
        'base_status': base_result.get('status'),
        'base_reason': base_result.get('reason'),
        'base_cleanup_ok': cleaned,
        'flow_result': 'flow.json',
        'flow_status': flow.get('status'),
        'flow_error': flow.get('error'),
    }
    dump(output, 'result.json', result)
    print(json.dumps({'status': status_text, 'result': str(output / 'result.json')}))
    return 0 if passed else 1


def self_test():
    payload = bytes([0x11, 4]) + struct.pack('>HQ', 77, 0x0102030405060708) + b'x' * 600
    udp = struct.pack('>HHHH', 47817, 47819, 8 + len(payload), 0) + payload
    ipv4 = (
        bytes([0x45, 0])
        + struct.pack('>H', 20 + len(udp))
        + b'\0\0\0\0'
        + bytes([64, 17])
        + b'\0\0'
        + socket.inet_aton('127.0.0.1')
        + socket.inet_aton('127.0.0.1')
    )
    frame4 = b'\0' * 12 + b'\x08\x00' + ipv4 + udp
    view = parse_frame(frame4, PACKET_OUTGOING)
    require(
        view['family'] == 4
        and view['source_port'] == 47817
        and view['destination_port'] == 47819,
        'IPV4_PARSE',
    )
    require(parse_frame(frame4, 0) is None, 'INCOMING_DEDUPE')
    header = data_header(view['payload'])
    require(
        header['label'] == 77
        and header['counter'] == 0x0102030405060708
        and header['mesh_bytes'] == len(payload),
        'DATA_HEADER',
    )
    ipv6 = (
        struct.pack('>IHBB', 6 << 28, len(udp), 17, 64)
        + socket.inet_pton(socket.AF_INET6, '::1') * 2
    )
    frame6 = b'\0' * 12 + b'\x86\xdd' + ipv6 + udp
    require(parse_frame(frame6, PACKET_OUTGOING)['family'] == 6, 'IPV6_PARSE')
    try:
        parse_frame(frame4[:80], PACKET_OUTGOING)
    except RuntimeError as error:
        require(str(error) == 'TRUNCATED_IPV4', 'TRUNCATION_DETECTION')
    else:
        raise AssertionError('truncated frame accepted')
    try:
        data_header(b'\x11')
    except RuntimeError as error:
        require(str(error) == 'TRUNCATED_DATA_HEADER', 'DATA_TRUNCATION_DETECTION')
    else:
        raise AssertionError('truncated DATA header accepted')
    for count, size in ((DATA_LIMIT + 1, 24), (1, PCAP_LIMIT + 1)):
        try:
            check_limits(count, size)
        except RuntimeError:
            pass
        else:
            raise AssertionError('capture limit accepted')
    try:
        match_counts((2, 100), (1, 100))
    except RuntimeError:
        pass
    else:
        raise AssertionError('count mismatch accepted')
    match_counts((2, 100), (2, 100))
    records = [
        {
            'family': 4,
            'source_port': 47817,
            'destination_port': 47819,
            'label': 1,
            'counter': 7,
        },
        {
            'family': 6,
            'source_port': 47817,
            'destination_port': 47819,
            'label': 2,
            'counter': 7,
        },
    ]
    index = {count_key(row): ('source', 'peer', 'epoch') for row in records}
    try:
        check_counters(records, index)
    except RuntimeError as error:
        require(str(error) == 'DATA_COUNTER_REPLAY', 'CROSS_PATH_REPLAY_DETECTION')
    else:
        raise AssertionError('same Session counter reused across two path labels')
    print('SELF_TEST PASS')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--self-test', action='store_true')
    parser.add_argument('--execute', action='store_true')
    parser.add_argument('--binary', type=Path)
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    if args.self_test:
        self_test()
        return 0
    if not args.execute or not args.binary or not args.output:
        parser.error('explicit --execute, --binary and new --output required')
    if not args.binary.is_absolute() or not args.output.is_absolute():
        parser.error('binary and output must be absolute')
    return execute(args.binary, args.output)


if __name__ == '__main__':
    raise SystemExit(main())
