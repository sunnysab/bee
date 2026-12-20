#!/usr/bin/env python3
"""Throughput runner for two fresh test processes in an owned, isolated lab pair."""
import argparse
import hashlib
import importlib.util
import ipaddress
import json
import os
from pathlib import Path
import re
import resource
import shutil
import signal
import stat
import subprocess
import sys
import time

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
from owned_runtime import OwnedProcess

ROOT = HERE.parents[1]
TEST = 'connectivity::join_tests::perf::'
MODES = ('OFF', 'ON')
CASE_TIMEOUT = 25
OUTER_TIMEOUT = 110
MAX_LOG = 2 * 1024 * 1024


def require(ok, code):
    if not ok:
        raise RuntimeError(code)


def permission_gate(allowed, isolated):
    require(allowed and isolated, 'OWNED_PERF_PERMISSION_REQUIRED')


def digest(path):
    with path.open('rb') as handle:
        return hashlib.file_digest(handle, 'sha256').hexdigest()


def path_kind(path):
    try:
        mode = path.lstat().st_mode
    except FileNotFoundError:
        return 'missing'
    if stat.S_ISLNK(mode):
        return 'symlink'
    if stat.S_ISREG(mode):
        return 'file'
    if stat.S_ISDIR(mode):
        return 'directory'
    return 'special'


def new_path_gate(kind):
    require(kind == 'missing', 'OUTPUT_ALREADY_EXISTS_OR_UNSAFE')


def pin_gate(actual, expected):
    require(isinstance(expected, str) and len(expected) == 64
            and all(char in '0123456789abcdef' for char in expected)
            and actual == expected, 'BINARY_SHA256_MISMATCH')


def new_file(path, binary=False):
    new_path_gate(path_kind(path))
    return path.open('xb' if binary else 'x')


def write_text_new(path, text):
    with new_file(path) as handle:
        handle.write(text)


def prepare_run(args):
    # Both CLI entries use this gate; the hidden switch never grants trust or reuse.
    directory = Path(os.path.abspath(args.output))
    new_path_gate(path_kind(directory))
    require(directory.parent == directory.parent.resolve(strict=True), 'OUTPUT_PARENT_SYMLINK')
    require(args.test_binary is not None and args.test_sha256 and args.gateway_sha256, 'PINNED_BINARIES_REQUIRED')
    gateway = Path(os.environ.get('CARGO_TARGET_DIR', ROOT / 'target')).resolve() / 'connectivity-audit/router-tooling/build/miniupnpd'
    sources = ((args.test_binary, 'mesh-lab-tests', args.test_sha256),
               (gateway, 'miniupnpd', args.gateway_sha256))
    for source, _, expected in sources:
        require(path_kind(source) == 'file', 'BINARY_NOT_REGULAR_FILE')
        pin_gate(digest(source), expected)
    directory.mkdir(mode=0o700, parents=False, exist_ok=False)
    for source, name, expected in sources:
        target = directory / name
        with source.open('rb') as original, new_file(target, binary=True) as copied:
            shutil.copyfileobj(original, copied)
        target.chmod(0o500)
        pin_gate(digest(target), expected)
    return directory


def record(path, value):
    with new_file(path) as handle:
        json.dump(value, handle, ensure_ascii=True, indent=2)
        handle.write('\n')


def mode_records(text, mode):
    values = [json.loads(line.partition('PERF_JSON ')[2])
              for line in text.splitlines() if 'PERF_JSON ' in line]
    require(len(values) == 1 and values[0].get('kind') == 'mode'
            and values[0].get('mode') == mode, 'MODE_JSON_COUNT_OR_ID')
    return values[0]


def worker_lookup_records(text):
    records = [json.loads(line.partition('DHT_LOOKUP_JSON ')[2])
               for line in text.splitlines() if 'DHT_LOOKUP_JSON ' in line]
    require(len(records) <= 16, 'WORKER_LOOKUP_RECORD_LIMIT')
    for value in records:
        require(all(type(value.get(key)) is int and value[key] > 0
                    for key in ('generation', 'query_sequence', 'elapsed_ns')),
                'WORKER_LOOKUP_TIMING_INVALID')
        require(type(value.get('started_ns')) is int and value['started_ns'] >= 0
                and type(value.get('returned_ns')) is int
                and value['returned_ns'] > value['started_ns']
                and value['elapsed_ns'] == value['returned_ns'] - value['started_ns'],
                'WORKER_LOOKUP_CLOCK_INVALID')
        require(type(value.get('hints')) is int and 0 <= value['hints'] <= 64
                and (value.get('error') is None or isinstance(value['error'], str)),
                'WORKER_LOOKUP_RESULT_INVALID')
        require(type(value.get('discarded')) is bool and type(value.get('retained')) is bool,
                'WORKER_LOOKUP_PUBLICATION_INVALID')
        sequence = value.get('published_sequence')
        require(sequence is None or type(sequence) is int and sequence > 0,
                'WORKER_LOOKUP_SEQUENCE_INVALID')
        require(not (value['discarded'] and (value['retained'] or sequence is not None))
                and not (value['retained'] and (sequence is not None or value['hints'] != 0
                                               or value['error'] is not None)),
                'WORKER_LOOKUP_STALE_ASSOCIATION')
    return records


def attach_worker_lookup(value, records):
    require(value['mode'] != 'OFF' or not records, 'OFF_RAN_WORKER_LOOKUP')
    first = records[0] if records else None
    value['worker_lookup_measurements'] = records
    value['worker_lookup_latency_ns'] = None if first is None else first['elapsed_ns']
    value['worker_lookup_status'] = ('OFF' if value['mode'] == 'OFF' else 'NOT_OBSERVED') if first is None else (
        'DISCARDED' if first['discarded'] else 'COMPLETED_ERROR' if first['error'] is not None else 'COMPLETED')
    if value.get('unresponsive_discovery') is True:
        request = value.get('silent_first_request_ns')
        received = value.get('data_after_request_received_ns')
        post = value.get('post_lookup_data_received_ns')
        require(request is None or type(request) is int and request >= 0,
                'SILENT_REQUEST_TIME_INVALID')
        require(isinstance(received, list) and len(received) <= 256
                and all(type(at) is int and request is not None and at >= request for at in received)
                and received == sorted(received), 'SILENT_DATA_TIME_INVALID')
        require(post is None or type(post) is int and post >= 0, 'SILENT_POST_DATA_TIME_INVALID')
        value['data_packets_during_lookup'] = None if first is None else sum(
            first['started_ns'] <= at < first['returned_ns'] for at in received)
    return value


def worker_lookup_matches_batch(value):
    records = value.get('worker_lookup_measurements', [])
    batch = value.get('measurements', {}).get('worker_lookup_batch')
    return bool(records and batch and value.get('worker_lookup_status') == 'COMPLETED'
                and records[0]['generation'] == batch['generation']
                and records[0]['published_sequence'] == batch['sequence']
                and records[0]['hints'] == batch['hints'])


def delta(before, after, hz):
    require(type(hz) is int and hz > 0, 'CLOCK_TICKS_INVALID')
    ticks = {key: after[key] - before[key] for key in ('user_ticks', 'system_ticks')}
    udp = {key: after['udp'][key] - value for key, value in before['udp'].items()}
    require(all(value >= 0 for value in [*ticks.values(), *udp.values()]), 'COUNTER_REGRESSION')
    return {**ticks, 'cpu_seconds': sum(ticks.values()) / hz,
            'user_seconds': ticks['user_ticks'] / hz, 'system_seconds': ticks['system_ticks'] / hz,
            'udp_datagrams': udp, 'rss_bytes': after['rss_bytes'], 'hwm_bytes': after['hwm_bytes']}


def unobserved_progress(error):
    return {'planned': 256, 'attempted': None, 'sent': None, 'received': None,
            'send_failure': None, 'receive_checks': None, 'unattempted': None,
            'abort_error': error, 'status': 'NOT_OBSERVED'}


def validate_progress(progress):
    require(progress['planned'] == 256, 'DATA_PLAN_MISMATCH')
    keys = ('attempted', 'sent', 'received', 'send_failure', 'receive_checks', 'unattempted')
    if progress['status'] == 'NOT_OBSERVED':
        require(all(progress[key] is None for key in keys), 'UNOBSERVED_DATA_NOT_NULL')
        return
    require(all(type(progress[key]) is int and 0 <= progress[key] <= 256 for key in keys), 'DATA_COUNT_INVALID')
    require(progress['sent'] + progress['send_failure'] == progress['attempted']
            and progress['attempted'] + progress['unattempted'] == 256
            and progress['received'] <= progress['sent']
            and progress['received'] <= progress['receive_checks'] <= progress['attempted'], 'DATA_COUNT_INCONSISTENT')
    require(progress['status'] in ('NOT_STARTED', 'COMPLETE', 'ABORTED'), 'DATA_STATUS_INVALID')
    if progress['status'] == 'NOT_STARTED':
        require(progress['attempted'] == 0, 'DATA_NOT_STARTED_WITH_ATTEMPTS')
    if progress['status'] == 'COMPLETE':
        require(progress['attempted'] == progress['receive_checks'] == 256, 'DATA_COMPLETE_WITH_UNATTEMPTED')
    if progress['status'] == 'ABORTED':
        require(isinstance(progress.get('abort_error'), str), 'DATA_ABORT_WITHOUT_ERROR')


def summarize(value, hz):
    progress = value['data_progress']
    validate_progress(progress)
    measured = value['measurements']
    require(isinstance(measured, dict), 'MODE_MEASUREMENTS_MISSING')
    boundaries = {'connection': (value.get('before'), measured.get('connection_after')),
                  'data': (measured.get('data_before'), measured.get('data_after')),
                  'idle': (measured.get('idle_before'), measured.get('idle_after'))}
    for phase, (before, after) in boundaries.items():
        measured[phase + '_resources'] = None if before is None or after is None else delta(before, after, hz)
        measured[phase + '_resources_status'] = 'NOT_MEASURED' if measured[phase + '_resources'] is None else 'MEASURED'
    attempted, received = progress['attempted'], progress['received']
    measured['data_success_rate'] = None if received is None else received / progress['planned']
    measured['data_attempted_success_rate'] = None if not attempted else received / attempted
    before, after = value.get('before'), value.get('after')
    value['total_resources'] = None if before is None or after is None else delta(before, after, hz)
    value['total_resources_status'] = 'NOT_MEASURED' if value['total_resources'] is None else 'MEASURED'
    return value


def needs_termination(returncode):
    return returncode is None


def interrupt(*_):
    raise KeyboardInterrupt


def checked(argv, timeout=10):
    result = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, check=False)
    require(result.returncode == 0, 'COMMAND_FAILED: ' + repr(argv) + ': ' + result.stderr[-512:])
    return result.stdout


def topology():
    return {'interfaces': checked(['ip', '-o', 'link', 'show']),
            'v4_default': checked(['ip', 'route', 'show', 'default']),
            'v6_default': checked(['ip', '-6', 'route', 'show', 'default'])}


def topology_unchanged(before, after):
    def configuration(snapshot):
        # RA route lifetimes count down without changing the route's configuration.
        return {**snapshot, 'v6_default': re.sub(r'\bexpires [0-9]+sec\b',
                                                'expires <countdown>sec', snapshot['v6_default'])}
    return configuration(before) == configuration(after)


def fixture_module():
    spec = importlib.util.spec_from_file_location('perf_owned_fixture', ROOT / 'scripts/harness/mesh-fixture.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def stop(process):
    require(OwnedProcess.stop(process, terminate_timeout=2, kill_timeout=2), 'PROCESS_NOT_REAPED')


def log_process(holder, fixture, directory, name, argv, **kwargs):
    with new_file(directory / (name + '.log')) as log:
        return holder.spawn(fixture, argv, stdout=log, stderr=subprocess.STDOUT, **kwargs)


def owned_pair(args, directory):
    # These bounds are inherited by holders, daemon and test processes, not production settings.
    resource.setrlimit(resource.RLIMIT_AS, (768 * 1024 * 1024, 768 * 1024 * 1024))
    resource.setrlimit(resource.RLIMIT_FSIZE, (MAX_LOG, MAX_LOG))
    resource.setrlimit(resource.RLIMIT_CPU, (45, 45))
    f = fixture_module()
    checks, problems = f.preflight()
    different = all(os.readlink('/proc/self/ns/' + name) != old for name, old in (
        ('user', args.host_userns), ('net', args.host_netns), ('mnt', args.host_mountns)))
    permission_gate(args.allow_owned_perf, different and not problems)
    fixture = f.Fixture()
    client = daemon = holder = None
    modes = ('ON',) if args.unresponsive_discovery else MODES
    report = {'status': 'INCOMPLETE', 'preflight': checks, 'modes': [],
              'discovery_fault': 'RECEIVE_WITHOUT_REPLY' if args.unresponsive_discovery else 'NONE',
              'test_sha256': args.test_sha256, 'gateway_sha256': args.gateway_sha256,
              'namespace_reused_within_pair': True, 'public_network_tested': False,
              'comparison_status': ('NOT_APPLICABLE_SINGLE_FAULT_MODE' if args.unresponsive_discovery
                                    else 'NOT_COMPARABLE_FAILED_MODE'),
              'clock_ticks_per_second': os.sysconf('SC_CLK_TCK'),
              'not_measured': ['worker_lookup_latency', 'candidate_new_session_conversion',
                               'backend_per_request_failure_counts', 'public_reachability', 'production_slo']}
    before = topology()
    report['isolated_parent_topology_before'] = before
    try:
        parent = f.netns_inode('self')
        client = f.start_netns(fixture, parent, 120)
        router = f.start_netns(fixture, parent, 120)
        require(client['inode'] != router['inode'], 'NAMESPACE_ALIAS')
        f.setup(client, router)

        def command(target, argv):
            answer = target.run(argv)
            require(answer is not None and answer.returncode == 0,
                    'OWNED_COMMAND_FAILED: ' + repr(argv) + ': ' + ('' if answer is None else answer.stderr[-512:]))
            return answer.stdout

        command(router, ['ip', 'link', 'add', 'gw_wan0', 'type', 'dummy'])
        command(router, ['ip', 'addr', 'add', '198.18.44.1/24', 'dev', 'gw_wan0'])
        command(router, ['ip', 'link', 'set', 'gw_wan0', 'up'])
        command(router, ['sysctl', '-qw', 'net.ipv4.ip_forward=1'])
        rules = directory / 'gateway.nft'
        write_text_new(rules, '''table inet filter {
 chain forward { type filter hook forward priority 0; policy accept; jump miniupnpd; }
 chain miniupnpd {}
 chain prerouting { type nat hook prerouting priority -100; policy accept; jump prerouting_miniupnpd; }
 chain postrouting { type nat hook postrouting priority 100; policy accept; jump postrouting_miniupnpd; }
 chain prerouting_miniupnpd {}
 chain postrouting_miniupnpd {}
 chain output { type filter hook output priority 0; policy drop;
  ip daddr 10.77.0.1 tcp sport 47890 accept
  meta l4proto udp limit rate 2000/second burst 2048 packets accept
 }
}
''')
        command(router, ['nft', '-f', str(rules)])
        # Only this newly owned client gets a fixed private default for the SDK gateway check.
        command(client, ['ip', 'route', 'add', 'default', 'via', f.ADDR_B, 'dev', f.IF_A])
        expected_default = [f'default via {f.ADDR_B} dev {f.IF_A}']
        require(f.inspect(client)['default_routes'] == expected_default, 'OWNED_DEFAULT_ROUTE_MISMATCH')
        command(client, ['ip', 'route', 'add', '239.255.255.250/32', 'dev', f.IF_A, 'src', f.ADDR_A])
        client_rules = directory / 'client.nft'
        write_text_new(client_rules, '''table inet perf_owned {
 chain output { type filter hook output priority 0; policy drop;
  meta l4proto udp limit rate 2000/second burst 2048 packets jump udp_owned
  ip daddr 10.77.0.2 tcp dport 47890 accept
 }
 chain udp_owned {
  oifname "lo" ip daddr { 127.0.0.1, 10.77.0.1 } accept
  oifname "veth-a" ip daddr 10.77.0.2 udp dport 5351 accept
  oifname "veth-a" ip daddr 239.255.255.250 udp dport 1900 accept
 }
}
''')
        command(client, ['nft', '-f', str(client_rules)])
        cfg = directory / 'gateway.conf'
        write_text_new(cfg,
            f'ext_ifname=gw_wan0\nlistening_ip={f.IF_B}\next_allow_private_ipv4=yes\n'
            'enable_pcp_pmp=yes\nenable_upnp=yes\nsecure_mode=yes\nhttp_port=47890\n'
            'notify_interval=900\nclean_ruleset_interval=0\n'
            'uuid=01020304-0506-0708-090a-0b0c0d0e0f10\n'
            f'allow 1024-65535 {f.ADDR_A}/32 47881-47881\n'
            'deny 0-65535 0.0.0.0/0 0-65535\n')
        daemon = log_process(router, fixture, directory, 'gateway',
            [str(directory / 'miniupnpd'), '-d', '-f', str(cfg)])
        input_dir = directory / 'input'
        input_dir.mkdir(mode=0o700)
        environment = ['env', 'BEE_PERF_ALLOW=owned', f'BEE_PERF_NETNS={client["inode"]}',
                       f'BEE_PERF_USERNS={os.stat("/proc/self/ns/user").st_ino}',
                       f'BEE_PERF_INPUT={input_dir}']
        executable = directory / 'mesh-lab-tests'

        def test_argv(case, mode=None):
            return (environment + ([] if mode is None else [f'BEE_PERF_MODE={mode}'])
                    + [str(executable), TEST + case, '--exact', '--ignored', '--nocapture', '--test-threads=1'])

        mode_test = 'owned_unresponsive_mode' if args.unresponsive_discovery else 'owned_mode'
        for test in ('owned_holder', mode_test):
            output = command(client, environment + [str(executable), TEST + test,
                             '--exact', '--ignored', '--list'])
            require([line for line in output.splitlines()
                     if line.endswith((': test', ': benchmark'))] == [TEST + test + ': test'],
                    'OWNED_TEST_NOT_FOUND_OR_NOT_IGNORED: ' + TEST + test)
        holder_argv = test_argv('owned_holder')
        report['holder_argv'] = client.command(holder_argv)[0]
        holder = log_process(client, fixture, directory, 'holder', holder_argv)
        deadline = time.monotonic() + 15
        while not (input_dir / 'ready.json').exists():
            require(holder.poll() is None and time.monotonic() < deadline, 'DHT_HOLDER_NOT_READY')
            time.sleep(.05)
        ready = json.loads((input_dir / 'ready.json').read_text())
        for address in ready['bootstrap']:
            host, port = address.rsplit(':', 1)
            require(ipaddress.ip_address(host).is_loopback and 0 < int(port) <= 65535, 'DHT_BOOTSTRAP_SCOPE')
        report['component_lookup'] = ready

        def sockets():
            source = ('from pathlib import Path; import json; '
                      'print(json.dumps({p: sorted(line.split()[1] for line in Path(p).read_text().splitlines()[1:]) '
                      'for p in ("/proc/net/udp", "/proc/net/udp6")}))')
            return json.loads(command(client, [sys.executable, '-c', source]))

        baseline = sockets()
        gateway_baseline = command(router, ['nft', 'list', 'table', 'inet', 'filter'])
        for mode in modes:
            require(holder.poll() is None and daemon.poll() is None, 'FIXTURE_PROCESS_EXITED')
            require(f.inspect(client)['default_routes'] == expected_default, 'OWNED_DEFAULT_ROUTE_MISMATCH')
            require(sockets() == baseline, 'PREVIOUS_MODE_SOCKET_LEAK')
            if mode == 'ON':
                require(command(router, ['nft', 'list', 'table', 'inet', 'filter']) == gateway_baseline,
                        'OFF_CHANGED_GATEWAY_RULES')
            argv = test_argv(mode_test, mode)
            entry = {'mode': mode, 'argv': client.command(argv)[0], 'status': 'FAILED', 'result': None,
                     'data_progress': unobserved_progress('NO_MODE_REPORT')}
            report['modes'].append(entry)
            process = log_process(client, fixture, directory, mode.lower(), argv)
            try:
                process.wait(timeout=CASE_TIMEOUT)
            except subprocess.TimeoutExpired:
                entry['error'] = 'CASE_TIMEOUT'
                entry['data_progress'] = unobserved_progress('CASE_TIMEOUT')
                stop(process)
            entry['returncode'] = process.poll()
            text = (directory / (mode.lower() + '.log')).read_text()
            try:
                entry['worker_lookup_measurements'] = worker_lookup_records(text)
                result = attach_worker_lookup(mode_records(text, mode), entry['worker_lookup_measurements'])
                entry['result'] = result
                if result['worker_lookup_latency_ns'] is not None:
                    report['not_measured'] = [key for key in report['not_measured'] if key != 'worker_lookup_latency']
                entry['data_progress'] = result['data_progress']
                summarize(result, report['clock_ticks_per_second'])
                measured = result['measurements']
                progress = result['data_progress']
                good = (process.returncode == 0 and result.get('error') is None
                        and result.get('cleanup_confirmed') is True and progress['status'] == 'COMPLETE'
                        and progress['attempted'] == progress['sent'] == progress['received'] == progress['planned']
                        and progress['send_failure'] == 0 and result['total_resources'] is not None
                        and all(measured[phase + '_resources'] is not None for phase in ('connection', 'data', 'idle'))
                        and (mode == 'OFF' or measured['mapping_successes'] == 1)
                        and (mode == 'OFF' or worker_lookup_matches_batch(result))
                        and (not args.unresponsive_discovery or (
                            result.get('unresponsive_discovery') is True
                            and result.get('silent_worker_requests', 0) > 0
                            and result.get('silent_fixture_replies') == 0
                            and result.get('data_packets_during_lookup', 0) > 0
                            and result.get('post_lookup_data_delivered') is True
                            and result.get('post_lookup_data_received_ns', 0)
                                > result['worker_lookup_measurements'][0]['returned_ns'])))
                entry['status'] = 'RECORDED' if good else 'FAILED'
            except (ValueError, KeyError, TypeError, RuntimeError) as error:
                entry.setdefault('error', repr(error))
                if entry['data_progress']['status'] == 'NOT_OBSERVED':
                    entry['data_progress'] = unobserved_progress(entry['error'])
            require(sockets() == baseline, 'MODE_SOCKET_LEAK')
            require(f.inspect(client)['default_routes'] == expected_default, 'OWNED_DEFAULT_ROUTE_MISMATCH')
        report['gateway_rules_after_on'] = command(router, ['nft', 'list', 'table', 'inet', 'filter'])
        if len(report['modes']) == 2 and all(entry['status'] == 'RECORDED' for entry in report['modes']):
            off, on = (entry['result'] for entry in report['modes'])
            require(off['pid'] != on['pid'] and off['features'] == on['features']
                    and off['bootstrap'] == on['bootstrap'], 'MODE_INPUT_OR_PROCESS_MISMATCH')
            if off['measurements'] is not None and on['measurements'] is not None:
                left, right = off['measurements'], on['measurements']
                require(off['data_progress']['planned'] == on['data_progress']['planned']
                        and all(left[key] == right[key] for key in ('packet_bytes', 'payload_bytes')),
                        'BUSINESS_INPUT_MISMATCH')
                report['comparison_status'] = 'COMPARABLE'
                report['on_minus_off'] = {key: right[key] - left[key] for key in
                                          ('connection_total_ns', 'data_wall_ns', 'idle_wall_ns')}
                report['on_minus_off']['resources'] = {
                    phase: {key: on[phase][key] - off[phase][key] for key in
                            ('user_ticks', 'system_ticks', 'cpu_seconds', 'rss_bytes', 'hwm_bytes')}
                    for phase in ('total_resources',)}
                report['on_minus_off']['idle_udp_datagrams'] = {
                    key: right['idle_resources']['udp_datagrams'][key] - value
                    for key, value in left['idle_resources']['udp_datagrams'].items()}
        report['status'] = 'RECORDED' if all(entry['status'] == 'RECORDED' for entry in report['modes']) else 'FAILED'
    except (Exception, KeyboardInterrupt) as error:
        report['status'] = 'FAILED'
        report['error'] = repr(error)
    finally:
        for sig in (signal.SIGINT, signal.SIGTERM):
            signal.signal(sig, signal.SIG_IGN)
        # Lease removal is best effort; killing the owned router namespace removes any remainder.
        try:
            if holder is not None:
                write_text_new(directory / 'input/stop', '')
                try:
                    holder.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    stop(holder)
        except (OSError, RuntimeError, subprocess.SubprocessError) as error:
            report['holder_cleanup_error'] = repr(error)
        report['planned_modes'] = len(modes)
        report['attempted_modes'] = len(report['modes'])
        report['unattempted_modes'] = len(modes) - len(report['modes'])
        report['successful_modes'] = sum(entry['status'] == 'RECORDED' for entry in report['modes'])
        report['mode_success_rate'] = report['successful_modes'] / len(modes)
        report['cleanup'] = f.cleanup(fixture, client)
        try:
            report['isolated_parent_topology_after'] = topology()
            report['isolated_parent_unchanged'] = topology_unchanged(before, report['isolated_parent_topology_after'])
        except (OSError, RuntimeError, subprocess.SubprocessError):
            report['isolated_parent_unchanged'] = False
        if not report['cleanup']['reaped'] or not report['isolated_parent_unchanged']:
            report['status'] = 'FAILED'
        record(directory / 'pair.json', report)
    return 0 if report['status'] == 'RECORDED' else 1


def self_check():
    assert MODES == ('OFF', 'ON') and CASE_TIMEOUT * len(MODES) < OUTER_TIMEOUT < 120
    for allowed, isolated in ((False, False), (False, True), (True, False)):
        try:
            permission_gate(allowed, isolated)
        except RuntimeError:
            pass
        else:
            assert False, 'permission gate accepted unsafe input'
    permission_gate(True, True)
    measured_lookup = {'generation': 1, 'query_sequence': 1, 'elapsed_ns': 123,
                       'started_ns': 1000, 'returned_ns': 1123,
                       'hints': 0, 'error': None, 'discarded': False,
                       'published_sequence': 1, 'retained': False}
    observed = worker_lookup_records('DHT_LOOKUP_JSON ' + json.dumps(measured_lookup))
    attached = attach_worker_lookup({'mode': 'ON', 'measurements': {'worker_lookup_batch':
                                    {'generation': 1, 'sequence': 1, 'hints': 0}}}, observed)
    assert attached['worker_lookup_latency_ns'] == 123 and worker_lookup_matches_batch(attached)
    assert attach_worker_lookup({'mode': 'OFF'}, [])['worker_lookup_latency_ns'] is None
    assert attach_worker_lookup({'mode': 'ON'}, [])['worker_lookup_status'] == 'NOT_OBSERVED'
    receptions = {'mode': 'ON', 'unresponsive_discovery': True, 'silent_first_request_ns': 900,
                  'data_after_request_received_ns': [999, 1000, 1122, 1123, 1200],
                  'post_lookup_data_received_ns': 1200}
    assert attach_worker_lookup(receptions, observed)['data_packets_during_lookup'] == 2
    assert attach_worker_lookup({**receptions, 'data_after_request_received_ns': [1123]}, observed)[
        'data_packets_during_lookup'] == 0
    assert attach_worker_lookup({**receptions, 'data_after_request_received_ns': [1124]}, observed)[
        'data_packets_during_lookup'] == 0
    for change, status in (({'error': 'DISCOVERY_LOOKUP_FAILED'}, 'COMPLETED_ERROR'),
                           ({'discarded': True, 'published_sequence': None}, 'DISCARDED'),
                           ({'retained': True, 'published_sequence': None}, 'COMPLETED')):
        records = worker_lookup_records('DHT_LOOKUP_JSON ' + json.dumps({**measured_lookup, **change}))
        value = attach_worker_lookup({'mode': 'ON'}, records)
        assert value['worker_lookup_latency_ns'] == 123 and value['worker_lookup_status'] == status
        assert not worker_lookup_matches_batch(value)
    for change in ({'elapsed_ns': None}, {'elapsed_ns': 0}, {'generation': True},
                   {'started_ns': 1123}, {'returned_ns': 1122},
                   {'discarded': True}, {'retained': True}, {'hints': 65}):
        try:
            worker_lookup_records('DHT_LOOKUP_JSON ' + json.dumps({**measured_lookup, **change}))
        except RuntimeError:
            pass
        else:
            assert False, 'invalid worker timing or batch association accepted'
    try:
        attach_worker_lookup({'mode': 'OFF'}, observed)
    except RuntimeError:
        pass
    else:
        assert False, 'OFF accepted a worker lookup'
    topology_before = {'interfaces': 'lo eno1', 'v4_default': 'default via 192.0.2.1 dev eno1',
                       'v6_default': 'default via fe80::1 dev eno1 metric 1024 expires 1745sec hoplimit 64\n'}
    topology_after = {**topology_before,
                      'v6_default': topology_before['v6_default'].replace('1745sec', '1737sec')}
    assert topology_unchanged(topology_before, topology_after)
    assert topology_before != topology_after, 'raw countdown evidence must remain unchanged'
    for key, value in (
            ('interfaces', 'lo'), ('v4_default', ''), ('v6_default', ''),
            ('v6_default', topology_before['v6_default'] * 2),
            ('v6_default', topology_before['v6_default'].replace('fe80::1', 'fe80::2')),
            ('v6_default', topology_before['v6_default'].replace('eno1', 'eno2')),
            ('v6_default', topology_before['v6_default'].replace('1024', '100')),
            ('v6_default', topology_before['v6_default'].replace('expires 1745sec ', '')),
            ('v6_default', topology_before['v6_default'].replace('hoplimit 64', 'hoplimit 63'))):
        assert not topology_unchanged(topology_before, {**topology_after, key: value}), key
    from unittest.mock import patch
    pinned = hashlib.sha256(b'fixed-binary').hexdigest()
    pin_gate(pinned, pinned)
    for actual, expected in ((pinned, '0' * 64), (hashlib.sha256(b'changed-copy').hexdigest(), pinned)):
        try:
            pin_gate(actual, expected)
        except RuntimeError:
            pass
        else:
            assert False, 'wrong source or copied binary SHA accepted'
    for label, kind in (('direct-internal-old-dir', 'directory'),
                        ('partially-existing-run', 'directory'),
                        ('output-symlink', 'symlink'), ('output-special-node', 'special')):
        args = argparse.Namespace(output=Path('/owned-perf-rejected'), owned_pair=True)
        with patch.dict(globals(), {'path_kind': lambda _path: kind}):
            try:
                prepare_run(args)
            except RuntimeError as error:
                assert str(error) == 'OUTPUT_ALREADY_EXISTS_OR_UNSAFE', label
            else:
                assert False, label
    with patch.dict(globals(), {'path_kind': lambda _path: 'symlink'}):
        try:
            write_text_new(Path('/owned-perf-sidecar/gateway.conf'), 'must-not-write')
        except RuntimeError:
            pass
        else:
            assert False, 'sidecar symlink accepted'
    text = 'PERF_JSON ' + json.dumps({'kind': 'mode', 'mode': 'OFF'})
    assert mode_records(text, 'OFF')['mode'] == 'OFF'
    assert mode_records('test fixture ... ' + text, 'OFF')['mode'] == 'OFF'
    for invalid in ('', text + '\n' + text, text.replace('OFF', 'ON')):
        try:
            mode_records(invalid, 'OFF')
        except RuntimeError:
            pass
        else:
            assert False, 'invalid record count or mode accepted'
    before = {'user_ticks': 4, 'system_ticks': 2, 'udp': {'OutDatagrams': 8}, 'rss_bytes': 1024, 'hwm_bytes': 2048}
    after = {**before, 'user_ticks': 6, 'system_ticks': 3, 'udp': {'OutDatagrams': 11}}
    result = delta(before, after, 250)
    assert result['cpu_seconds'] == 3 / 250 and result['udp_datagrams']['OutDatagrams'] == 3
    assert result['rss_bytes'] == 1024 and result['hwm_bytes'] == 2048
    assert needs_termination(None) and not needs_termination(0) and not needs_termination(-15)

    class FakeProcess:
        def __init__(self, returncode):
            self.returncode, self.actions = returncode, []

        def poll(self):
            return self.returncode

        def terminate(self):
            self.actions.append('terminate')

        def kill(self):
            self.actions.append('kill')
            self.returncode = -9

        def wait(self, timeout):
            if self.returncode is None:
                raise subprocess.TimeoutExpired('pure-fake', timeout)
            return self.returncode

    live, exited = FakeProcess(None), FakeProcess(0)
    stop(live)
    stop(exited)
    assert live.actions == ['terminate', 'kill'] and exited.actions == []
    assert json.loads(json.dumps({'not_measured': None}))['not_measured'] is None
    unknown = unobserved_progress('CASE_TIMEOUT')
    validate_progress(unknown)
    assert unknown['attempted'] is None and unknown['received'] is None
    for attempted, sent, received, failures, error in (
            (0, 0, 0, 0, 'SAMPLE_BEFORE_FAILED'),
            (2, 1, 1, 1, 'MID_DATA_FAILED'),
            (256, 255, 255, 1, 'SAMPLE_AFTER_FAILED')):
        progress = {'planned': 256, 'attempted': attempted, 'sent': sent, 'received': received,
                    'send_failure': failures, 'receive_checks': attempted, 'unattempted': 256 - attempted,
                    'abort_error': error, 'status': 'ABORTED'}
        payload = {'kind': 'mode', 'mode': 'OFF', 'data_progress': progress,
                   'measurements': {}, 'before': None, 'after': None}
        parsed = mode_records('PERF_JSON ' + json.dumps(payload), 'OFF')
        summarized = summarize(parsed, 250)
        assert summarized['data_progress'] == progress
        assert summarized['total_resources'] is None and summarized['total_resources_status'] == 'NOT_MEASURED'
        assert summarized['measurements']['data_resources'] is None
        assert summarized['measurements']['data_resources_status'] == 'NOT_MEASURED'
        assert summarized['measurements']['data_success_rate'] == received / 256
        assert summarized['measurements']['data_attempted_success_rate'] == (received / attempted if attempted else None)
    try:
        validate_progress({**progress, 'sent': 256})
    except RuntimeError:
        pass
    else:
        assert False, 'inconsistent JSON progress accepted'
    for old, new, hz in ((after, before, 250), (before, after, 0)):
        try:
            delta(old, new, hz)
        except RuntimeError:
            pass
        else:
            assert False, 'invalid counter or unit accepted'
    print(json.dumps({'status': 'SELF_CHECK_ONLY', 'network_started': False}))
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--self-check', action='store_true')
    parser.add_argument('--allow-owned-perf', action='store_true')
    parser.add_argument('--unresponsive-discovery', action='store_true',
                        help='run only the fixed ON case with a live receive-without-reply DHT fixture')
    parser.add_argument('--test-binary', type=Path)
    parser.add_argument('--test-sha256')
    parser.add_argument('--gateway-sha256')
    parser.add_argument('--output', type=Path)
    parser.add_argument('--owned-pair', action='store_true', help=argparse.SUPPRESS)
    parser.add_argument('--host-userns', help=argparse.SUPPRESS)
    parser.add_argument('--host-netns', help=argparse.SUPPRESS)
    parser.add_argument('--host-mountns', help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.self_check:
        return self_check()  # No fixture imports, subprocesses or network.
    permission_gate(args.allow_owned_perf, True)
    require(args.output is not None, 'OUTPUT_REQUIRED')
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, interrupt)
    directory = prepare_run(args)
    if args.owned_pair:
        return owned_pair(args, directory)
    head = checked(['git', '-C', str(ROOT), 'rev-parse', 'HEAD']).strip()
    source_diff = checked(['git', '-C', str(ROOT), 'diff', '--binary', 'HEAD', '--',
                           'crates/bee-node/src/connectivity/join_tests.rs', 'crates/bee-node/src/connectivity/seed_tests.rs'])
    before = topology()
    command = ['unshare', '--user', '--map-root-user', '--mount', '--net', '--', sys.executable,
               str(Path(__file__).resolve()), '--owned-pair', '--allow-owned-perf', '--output', str(directory / 'pair'),
               '--test-binary', str(directory / 'mesh-lab-tests'), '--test-sha256', args.test_sha256,
               '--gateway-sha256', args.gateway_sha256,
               '--host-userns', os.readlink('/proc/self/ns/user'), '--host-netns', os.readlink('/proc/self/ns/net'),
               '--host-mountns', os.readlink('/proc/self/ns/mnt')]
    if args.unresponsive_discovery:
        command.append('--unresponsive-discovery')
    manifest = {'status': 'INCOMPLETE', 'head': head, 'host_topology_before': before,
                'source_diff_sha256': hashlib.sha256(source_diff.encode()).hexdigest(),
                'test_sha256': args.test_sha256, 'gateway_sha256': args.gateway_sha256, 'argv': command,
                'source_sha256': {str(path.relative_to(ROOT)): digest(path) for path in (
                    ROOT / 'crates/bee-node/src/connectivity/perf_tests.rs',
                    ROOT / 'crates/bee-node/src/connectivity/discovery.rs',
                    ROOT / 'crates/bee-node/src/connectivity/join_tests.rs',
                    ROOT / 'crates/bee-node/src/connectivity/seed_tests.rs',
                    ROOT / 'Cargo.toml',
                    ROOT / 'scripts/harness/mesh-fixture.py',
                    ROOT / 'scripts/harness/owned_runtime.py',
                    Path(__file__).resolve())}}
    process = None
    try:
        with new_file(directory / 'runner.log') as log:
            process = subprocess.Popen(command, stdout=log, stderr=subprocess.STDOUT, start_new_session=True)
            process.wait(timeout=OUTER_TIMEOUT)
        manifest['returncode'] = process.returncode
        manifest['status'] = 'RECORDED' if process.returncode == 0 else 'FAILED'
    except (Exception, KeyboardInterrupt) as error:
        manifest['status'] = 'FAILED'
        manifest['error'] = repr(error)
    finally:
        for sig in (signal.SIGINT, signal.SIGTERM):
            signal.signal(sig, signal.SIG_IGN)
        # Kill the owned session even if its coordinator exited with surviving grandchildren.
        if process is not None:
            for sig in (signal.SIGTERM, signal.SIGKILL):
                try:
                    os.killpg(process.pid, sig)
                except ProcessLookupError:
                    break
                time.sleep(.1)
            try:
                process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                manifest['cleanup_error'] = 'OWNED_COORDINATOR_NOT_REAPED'
                manifest['status'] = 'FAILED'
        try:
            manifest['host_topology_after'] = topology()
            manifest['host_unchanged'] = topology_unchanged(before, manifest['host_topology_after'])
        except (OSError, RuntimeError, subprocess.SubprocessError) as error:
            manifest['host_unchanged'] = False
            manifest['host_guard_error'] = repr(error)
        if not manifest['host_unchanged']:
            manifest['status'] = 'FAILED'
        record(directory / 'manifest.json', manifest)
    print(json.dumps(manifest, ensure_ascii=True))
    return 0 if manifest['status'] == 'RECORDED' else 1


if __name__ == '__main__':
    raise SystemExit(main())
